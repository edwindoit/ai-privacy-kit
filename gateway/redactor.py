"""Deterministic structured PII & secret redactor and post-inference leak guard.

Standalone module (Python stdlib only). Designed to run AFTER local LLM extraction
and BEFORE any output is saved to a shared archive or handed to a frontier cloud model.

Design rules:
  - Prefer checksum-validated or prefix-typed detectors (ISO 13616 MOD-97 IBAN,
    IIN+Luhn payment cards, optional national-ID checksums such as Dutch BSN 11-proef)
    over naive numeric regexes that corrupt order numbers, business IDs, PRs, or CVEs.
  - Keep people and organization names intact when needed for work context; mask all
    non-preserved email addresses completely to `[EMAIL_REDACTED]` (never exposing
    third-party corporate or consumer domains) while preserving explicitly configured
    own-mailbox `preserve_emails`.
  - Strip credentials and sensitive auth/magic-link query or fragment parameters from
    URLs while keeping the safe base URL readable.
  - Idempotent across repeated calls.
"""

from __future__ import annotations

import re
import secrets
from typing import Any
import urllib.parse

CONSUMER_EMAIL_DOMAINS = frozenset({
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "outlook.nl",
    "hotmail.com",
    "hotmail.nl",
    "live.com",
    "live.nl",
    "msn.com",
    "icloud.com",
    "me.com",
    "mac.com",
    "yahoo.com",
    "yahoo.nl",
    "proton.me",
    "protonmail.com",
    "pm.me",
    "fastmail.com",
    "hey.com",
    "gmx.com",
    "gmx.net",
    "aol.com",
})

_NON_EMAIL_TLDS = frozenset({
    "py", "js", "ts", "tsx", "jsx", "mjs", "cjs", "json", "jsonl", "md", "yaml", "yml", "toml",
    "txt", "sh", "zsh", "bash", "css", "scss", "html", "xml", "svg", "png", "jpg", "jpeg", "webp",
    "gif", "pdf", "zip", "gz", "tar", "log", "sql", "sqlite", "db", "lock", "env", "conf", "cfg",
    "ini", "csv", "rs", "go", "rb", "java", "swift", "c", "h", "cpp",
})

# ISO 13616 IBAN lengths by country code (SEPA + major international countries).
IBAN_LENGTHS: dict[str, int] = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "BA": 20, "BE": 16, "BG": 22, "BH": 22, "BR": 29,
    "CH": 21, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "EE": 20, "ES": 24, "FI": 18, "FO": 18,
    "FR": 27, "GB": 22, "GI": 23, "GL": 18, "GR": 27, "HR": 21, "HU": 28, "IE": 22, "IL": 23,
    "IS": 26, "IT": 27, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "ME": 22, "MK": 19,
    "MT": 31, "NL": 18, "NO": 15, "PL": 28, "PT": 25, "RO": 24, "RS": 22, "SA": 24, "SE": 24,
    "SI": 19, "SK": 24, "SM": 27, "TR": 26, "UA": 29, "VA": 22,
}

_HSEP = r"[ \t\u00a0-]"

_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
    r"(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
    r"|(?:(?:(?:\\n|\r?\n)+|[ \t]+)(?:Proc-Type:[ \t]*[^\r\n\\]+|DEK-Info:[ \t]*[^\r\n\\]+|[A-Za-z0-9+/=_-]{10,}(?:…|\.{3})?))+)",
)
_URL_START_RE = re.compile(r"https?://", re.IGNORECASE)
_URL_USERINFO_RE = re.compile(r"^(https?://)([^/?#]+)@", re.IGNORECASE)
_URL_STOP_CHARS = frozenset("<>\"'`|")
_TEL_URI_RE = re.compile(r"\btel:((?:\+|\()?[0-9][0-9(). \t\u00a0-]{5,18}[0-9])(?![A-Za-z0-9_-])", re.IGNORECASE)
_MAILTO_URI_RE = re.compile(
    r"\bmailto:([A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(\?[^\s<>)\[\]\"'`|]+)?",
    re.IGNORECASE,
)
_SENSITIVE_URL_EXACT_PARAMS = frozenset({
    "token", "code", "key", "sig", "signature", "auth", "secret", "password", "passwd", "pwd",
    "otp", "jwt", "apikey", "accesstoken", "authcode", "clientsecret", "magic", "magiclink",
    "bearer", "sessionid", "session_id",
})
_SENSITIVE_URL_PART_TOKENS = frozenset({
    "token", "key", "sig", "signature", "auth", "secret", "password", "passwd", "pwd", "otp",
    "jwt", "bearer",
})
_SENSITIVE_URL_CODE_PREFIXES = frozenset({
    "auth", "verify", "verification", "login", "oauth", "otp", "access", "reset", "invite",
    "confirm", "confirmation", "session", "magic", "security", "2fa", "mfa",
})

_AUTH_HEADER_RE = re.compile(
    r"\b(Bearer|Basic)[ \t]+([A-Za-z0-9._~+/=-]{12,})(?![A-Za-z0-9._~+/=-])",
    re.IGNORECASE,
)
_REDACTED_PLACEHOLDER_RE = re.compile(r"^\[[A-Z0-9_]+_REDACTED(?:_\d+)?\]$")
_PURE_NUMERIC_VALUE_RE = re.compile(r"^[+-]?\d+(?:\.\d+)?$")
_LABELED_SECRET_RE = re.compile(
    r"\b(api[_-]?key|api[_-]?secret|client[_-]?secret|access[_-]?token|refresh[_-]?token|"
    r"auth[_-]?token|secret[_-]?key|private[_-]?key|password|passphrase)"
    r"([ \t]*[:=][ \t]*)"
    r"(?:([\"'])([^\"'\r\n]{6,})\3|()([^\s\"'`,;}]{6,}))",
    re.IGNORECASE,
)
_NON_SECRET_WORDS = frozenset({
    "none", "null", "true", "false", "empty", "missing", "redacted", "required", "optional",
    "set", "unset", "changed", "reset", "expired", "unknown", "invalid", "rotated", "enabled",
    "disabled",
})
_OTP_FORWARD_RE = re.compile(
    r"(\b(?:otp|one[- ]?time(?: pass(?:word|code)| code)?|verification code|"
    r"security code|2fa(?: code)?|mfa(?: code)?|"
    r"auth(?:entication)? code|login code|pin(?:code)?|sms[- ]?code|passcode)\b"
    r"(?:[ \t]+for[ \t]+\S+)?"
    r"(?:[ \t]*(?:is|[:=#-])[ \t]*|[ \t]+)"
    r"(?:\*\*|[`\"'*])?)"
    r"(?<!\d)(\d{4}[ \t\u00a0-]\d{4}|\d{3}[ \t\u00a0-]\d{3}|\d{4,8})(?!\d)",
    re.IGNORECASE,
)
_OTP_REVERSE_RE = re.compile(
    r"(?<!\d)(\d{4}[ \t\u00a0-]\d{4}|\d{3}[ \t\u00a0-]\d{3}|\d{6,8})(?!\d)"
    r"((?:\*\*|[`\"'*])?[ \t]+(?:is[ \t]+your[ \t]+(?:[\w-]+[ \t]+)?(?:otp|verification|"
    r"security|2fa|mfa|login|auth(?:entication)?)[ \t]*code\b))",
    re.IGNORECASE,
)

_IBAN_START_RE = re.compile(rf"(?<![A-Za-z0-9])([A-Za-z]{{2}}\d{{2}})(?={_HSEP}?[A-Za-z0-9])")
_CARD_CANDIDATE_RE = re.compile(
    rf"(?<![A-Za-z0-9._/#-])(?<!\d:)((?:\d{_HSEP}?){{12,18}}\d)(?![A-Za-z0-9_/-]|\.[A-Za-z0-9]|:\d)"
)
_CARD_GROUPING_RE = re.compile(
    rf"^(?:\d{{13,19}}|\d{{4}}(?:{_HSEP}\d{{4}}){{2,3}}(?:{_HSEP}\d{{1,3}})?|\d{{4}}{_HSEP}\d{{6}}{_HSEP}\d{{4,5}})$"
)
_PHONE_INTL_RE = re.compile(
    r"(?<![A-Za-z0-9._/#+-])(?<!\d:)"
    r"((?:\+|00)[1-9]\d{0,2}(?:[ \t\u00a0.-]{1,3}\(0\)|\(0\))?(?:[ \t\u00a0.-]{1,3}(?:\(\d{1,4}\)|\d{1,4})|\(\d{1,4}\)|\d{1,4}){2,5})"
    r"(?![A-Za-z0-9_/-]|\.[A-Za-z0-9]|:\d)"
)
_PHONE_DOMESTIC_RE = re.compile(
    r"(?<![A-Za-z0-9._/#+-])(?<!\d:)"
    r"((?:\(0[1-9]\d{0,2}\)[ \t\u00a0.-]{0,3}(?:\d{2,4}(?:[ \t\u00a0.-]{1,3}\d{2,4}){1,3}|\d{6,8})"
    r"|0[1-9]\d{0,2}[ \t\u00a0.-]{1,3}\d{6,8}"
    r"|0[1-9]\d{0,2}(?:[ \t\u00a0.-]{1,3}\d{2,4}){2,4}"
    r"|0[1-9]\d{8}"
    r"|\([2-9]\d{2}\)[ \t\u00a0.-]{0,3}\d{3}[ \t\u00a0.-]{1,3}\d{4}))"
    r"(?![A-Za-z0-9_/-]|\.[A-Za-z0-9]|:\d)"
)
_DATE_LIKE_RE = re.compile(r"^(?:\d{4}[-./]\d{2}[-./]\d{2}|\d{2}[-./]\d{2}[-./]\d{4})$")
_IPV4_OR_QUAD_RE = re.compile(r"^\d{1,4}(?:\.\d{1,4}){3}$")
_NON_PII_ID_PREFIX_RE = re.compile(
    r"\b(?:order|bestelling|bestel|invoice|factuur|klant|ticket|issue|pr|pull|commit|"
    r"ref|reference|referentie|dossier|polis|contract|project|tracking|track|parcel|pakket|"
    r"kvk|agb|ura|btw|vat|ein|port|pid|cve|inbox)"
    r"(?:[ \t-]*(?:number|nummer|nr\.?|no\.?|id))?(?:[ \t]*[:#-])?[ \t]*$",
    re.IGNORECASE,
)

# Optional national ID plugins
_NL_BSN_LABELED_RE = re.compile(
    r"(\b(?:bsn|burgerservicenummer)\b(?:[ \t-]+(?:nummer|nr\.?|number))?[ \t]*[:=#-]?[ \t]*)"
    r"(?<!\d)(\d{9}|\d{4}[ .\-]\d{2}[ .\-]\d{3})(?!\d)",
    re.IGNORECASE,
)
_NL_BSN_STANDALONE_RE = re.compile(r"(?<![A-Za-z0-9._/#+-])(?<!\d:)(\d{9})(?![A-Za-z0-9_/-]|\.[A-Za-z0-9]|:\d)")
_US_SSN_DASHED_RE = re.compile(r"(?<![A-Za-z0-9._/#+-])(\d{3}-\d{2}-\d{4})(?![A-Za-z0-9_/-]|\.[A-Za-z0-9])")

_EMAIL_MASK_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+)@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?![A-Za-z0-9_%+-]|\.[A-Za-z0-9])"
)


def _redact_provider_secrets(text: str) -> str:
    return redact_provider_secrets(text)


def is_valid_iban(raw: str) -> bool:
    """Validate IBAN country length and ISO 13616 MOD-97-10 checksum."""
    raw_s = raw or ""
    compact = re.sub(r"[ \t\u00a0-]+", "", raw_s)
    if not re.fullmatch(r"[A-Za-z]{2}\d{2}[A-Za-z0-9]{11,30}", compact):
        return False
    # Never match unseparated all-lowercase hex hashes; allow spaced/hyphenated lowercase IBANs.
    if compact == raw_s and compact.islower() and re.fullmatch(r"[0-9a-f]+", compact):
        return False
    upper = compact.upper()
    cc = upper[:2]
    if cc not in IBAN_LENGTHS or len(upper) != IBAN_LENGTHS[cc]:
        return False
    rearranged = upper[4:] + upper[:4]
    expanded = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    return int(expanded) % 97 == 1


def is_valid_nl_bsn(raw: str) -> bool:
    """Validate a 9-digit Dutch BSN using the official 11-proef (9..2, -1 weights)."""
    return _router_is_valid_nl_bsn(raw)


# Compatibility alias for downstream core and benchmark modules.
is_valid_bsn = is_valid_nl_bsn


def is_valid_us_ssn(raw: str) -> bool:
    """Validate dashed US SSN format (AAA-GG-SSSS) excluding invalid SSA prefixes/groups."""
    return _router_is_valid_us_ssn(raw)


def is_valid_luhn(raw: str) -> bool:
    """Validate payment card IIN prefix + Luhn checksum."""
    return _router_is_valid_luhn(raw)


def _is_sensitive_url_param(name: str) -> bool:
    raw = (name or "").strip()
    if not raw:
        return False
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", raw).lower()
    key = raw.lower()
    if key in _SENSITIVE_URL_EXACT_PARAMS or snake in _SENSITIVE_URL_EXACT_PARAMS:
        return True
    parts = [p for p in re.split(r"[_.-]+", snake) if p]
    if any(p in _SENSITIVE_URL_PART_TOKENS for p in parts):
        return True
    if "code" in parts and any(p in _SENSITIVE_URL_CODE_PREFIXES for p in parts):
        return True
    return False


def _mask_emails_in_text(text: str, preserve_emails: frozenset[str]) -> str:
    def repl(m: re.Match[str]) -> str:
        full = m.group(0)
        domain = m.group(2)
        if full.lower() in preserve_emails:
            return full
        tld = domain.rsplit(".", 1)[-1].lower()
        if tld in _NON_EMAIL_TLDS or len(tld) < 2 or len(tld) > 24 or not tld.isalpha():
            return full
        return "[EMAIL_REDACTED]"

    return _EMAIL_MASK_RE.sub(repl, text)


def _has_sensitive_query_blob(blob: str) -> bool:
    if not blob:
        return False
    parts = [blob]
    if "?" in blob:
        parts.extend(blob.split("?")[1:])
    for part in parts:
        if "=" not in part:
            continue
        for k, v in urllib.parse.parse_qsl(part, keep_blank_values=True):
            if _is_sensitive_url_param(k):
                return True
            if v and "?" in v:
                nested = v.split("?", 1)[1]
                if "=" in nested:
                    for nk, _nv in urllib.parse.parse_qsl(nested, keep_blank_values=True):
                        if _is_sensitive_url_param(nk):
                            return True
    return False


def _redact_url_token(raw_url: str, preserve_emails: frozenset[str]) -> tuple[str, bool]:
    """Redact credentials, secrets, sensitive query/fragment params, and emails inside one URL."""
    if not raw_url:
        return raw_url, False

    had_userinfo = False
    parse_target = raw_url
    m_ui = _URL_USERINFO_RE.match(raw_url)
    if m_ui:
        had_userinfo = True
        parse_target = f"{m_ui.group(1)}{raw_url[m_ui.end():]}"

    try:
        parsed = urllib.parse.urlsplit(parse_target)
    except ValueError:
        fallback_url = f"{m_ui.group(1)}[AUTH_REDACTED]@{raw_url[m_ui.end():]}" if m_ui else raw_url
        before_frag, has_frag, frag = fallback_url.partition("#")
        base_part, has_q, query_part = before_frag.partition("?")
        base_clean = _mask_emails_in_text(_redact_provider_secrets(base_part), preserve_emails)
        if _has_sensitive_query_blob(query_part) or _has_sensitive_query_blob(frag):
            return f"{base_clean}?[AUTH_REDACTED]", False
        q_clean = _mask_emails_in_text(_redact_provider_secrets(query_part), preserve_emails)
        f_clean = _mask_emails_in_text(_redact_provider_secrets(frag), preserve_emails)
        rebuilt = base_clean + (f"?{q_clean}" if has_q else "") + (f"#{f_clean}" if has_frag else "")
        return rebuilt, False

    netloc = f"[AUTH_REDACTED]@{parsed.netloc}" if had_userinfo else parsed.netloc
    base = urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))
    base = _redact_provider_secrets(base)
    base = _mask_emails_in_text(base, preserve_emails)

    if _has_sensitive_query_blob(parsed.query) or _has_sensitive_query_blob(parsed.fragment):
        return f"{base}?[AUTH_REDACTED]", True

    q = _mask_emails_in_text(_redact_provider_secrets(parsed.query), preserve_emails)
    frag = _mask_emails_in_text(_redact_provider_secrets(parsed.fragment), preserve_emails)
    rebuilt = base + (f"?{q}" if q else "") + (f"#{frag}" if frag else "")
    return rebuilt, True


def _scan_and_stash_urls(
    text: str,
    preserve_emails: frozenset[str],
    nonce: str,
    saved_urls: list[str],
) -> str:
    """Scan HTTP(S) URLs with balanced ()/[] tracking so Markdown links split cleanly."""
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _URL_START_RE.search(text, pos)
        if not m:
            out.append(text[pos:])
            break
        start = m.start()
        i = m.end()
        paren_depth = 0
        bracket_depth = 0
        while i < n:
            ch = text[i]
            if ch.isspace() or ch in _URL_STOP_CHARS:
                break
            if ch == "(":
                paren_depth += 1
            elif ch == ")":
                if paren_depth == 0:
                    break
                paren_depth -= 1
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]":
                if bracket_depth == 0:
                    break
                bracket_depth -= 1
            i += 1
        end = i
        while end > m.end() and text[end - 1] in ".,;:!?":
            end -= 1
        out.append(text[pos:start])
        if end == m.end():
            out.append(text[start:end])
        else:
            cleaned, should_stash = _redact_url_token(text[start:end], preserve_emails)
            if should_stash:
                idx = len(saved_urls)
                saved_urls.append(cleaned)
                out.append(f"\x00U{nonce}_{idx}\x00")
            else:
                out.append(cleaned)
        pos = end
    return "".join(out)


def _redact_ibans(text: str) -> str:
    """Scan for ISO 13616 IBANs by exact country length + MOD-97 without eating trailing prose."""
    out: list[str] = []
    pos = 0
    n = len(text)
    for m in _IBAN_START_RE.finditer(text):
        start = m.start()
        if start < pos:
            continue
        cc = m.group(1)[:2].upper()
        target_len = IBAN_LENGTHS.get(cc)
        if not target_len:
            continue
        i = m.end()
        alnum = 4
        valid_span = True
        while i < n and alnum < target_len:
            ch = text[i]
            if ch.isalnum() and ch.isascii():
                alnum += 1
                i += 1
            elif ch in " \t\u00a0-" and i + 1 < n and text[i + 1].isalnum() and text[i + 1].isascii():
                i += 1
            else:
                valid_span = False
                break
        if not valid_span or alnum != target_len:
            continue
        if i < n and text[i].isalnum():
            continue
        cand = text[start:i]
        if is_valid_iban(cand):
            out.append(text[pos:start])
            out.append("[IBAN_REDACTED]")
            pos = i
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


def _looks_like_auth_token(tok: str) -> bool:
    """Reject plain single-case English prose such as 'Bearer authentication'."""
    if _REDACTED_PLACEHOLDER_RE.fullmatch(tok):
        return False
    has_digit = any(c.isdigit() for c in tok)
    has_sym = any(c in "._~+/=-" for c in tok)
    has_mixed = any(c.isupper() for c in tok) and any(c.islower() for c in tok)
    return has_digit or has_sym or has_mixed


def _looks_like_secret_token(tok: str) -> bool:
    """Parity check for 6-7 char unquoted labeled secrets (matches `airlock._looks_like_secret_token`)."""
    has_digit = any(c.isdigit() for c in tok)
    has_sym = any(c in "._~+/=-!@#$%^&*" for c in tok)
    has_mixed = any(c.isupper() for c in tok) and any(c.islower() for c in tok)
    return has_digit or has_sym or has_mixed


def redact_pii_and_secrets(
    text: str,
    *,
    preserve_emails: frozenset[str] = frozenset(),
    national_id_validators: tuple[str, ...] = ("nl_bsn", "us_ssn"),
    enable_encoded_scanner: bool = True,
    preserve_code_syntax: bool = False,
) -> str:
    """Deterministic redaction of structured PII and secrets without pseudonymizing people/orgs.

    Preserves configured own-mailbox labels (`preserve_emails`), dates, non-auth URLs,
    PRs/CVEs/order IDs, and 8-digit business registration numbers while masking all
    third-party email addresses (including corporate domains) to `[EMAIL_REDACTED]`.
    Idempotent across repeated calls.
    """
    if not text:
        return text

    preserved = frozenset(e.lower() for e in preserve_emails)
    validators = {v.lower() for v in national_id_validators}

    out = _PEM_PRIVATE_KEY_RE.sub("[SECRET_REDACTED]", text)
    # Redact provider tokens (including full JWTs) BEFORE encoded-secret scanning so
    # JWT payload claims are never partially replaced before the whole JWT is stripped.
    out = _redact_provider_secrets(out)
    if enable_encoded_scanner:
        out = redact_encoded_secrets(
            out,
            replacement="[SECRET_REDACTED]",
            national_id_validators=national_id_validators,
        )

    # Step 1: Redact auth URLs and stash clean URLs past numeric steps so URL IDs do not false-positive.
    nonce = secrets.token_hex(6)
    saved_urls: list[str] = []

    def repl_mailto(m: re.Match[str]) -> str:
        masked_addr = _mask_emails_in_text(m.group(1), preserved)
        query = m.group(2) or ""
        if query and _has_sensitive_query_blob(query.lstrip("?")):
            return f"mailto:{masked_addr}?[AUTH_REDACTED]"
        return f"mailto:{masked_addr}{query}"

    out = _scan_and_stash_urls(out, preserved, nonce, saved_urls)
    out = _TEL_URI_RE.sub("tel:[PHONE_REDACTED]", out)
    out = _MAILTO_URI_RE.sub(repl_mailto, out)

    # Step 2: Provider tokens, Bearer/Basic headers, labeled secrets, and context-triggered OTPs.
    out = _redact_provider_secrets(out)

    def repl_auth_header(m: re.Match[str]) -> str:
        tok = m.group(2)
        trailing = ""
        while tok and tok[-1] == ".":
            trailing = "." + trailing
            tok = tok[:-1]
        if len(tok) < 12 or not _looks_like_auth_token(tok):
            return m.group(0)
        return f"{m.group(1)} [SECRET_REDACTED]{trailing}"

    out = _AUTH_HEADER_RE.sub(repl_auth_header, out)

    cached_line_start = -1
    cached_comment_pos = -1

    def repl_labeled_secret(m: re.Match[str]) -> str:
        nonlocal cached_line_start, cached_comment_pos
        quote = m.group(3) if m.group(3) is not None else ""
        raw_val = m.group(4) if m.group(4) is not None else m.group(6)
        trailing = ""
        val = raw_val
        if not quote:
            # Split query/fragment tails ONLY inside URL contexts (`?`/`&`/`#` prefix or `://`/`?` in the same URL token).
            prev_ch = out[m.start() - 1] if m.start() > 0 else ""
            in_url = prev_ch in {"?", "&", "#"}
            if not in_url and ("&" in val or "#" in val):
                tok_start = m.start()
                while tok_start > 0 and out[tok_start - 1] not in " \t\r\n\"'`<>()[]{}|":
                    tok_start -= 1
                tok_prefix = out[tok_start : m.start()]
                if "://" in tok_prefix or "?" in tok_prefix:
                    in_url = True
            if in_url:
                cut_positions = [idx for ch in ("&", "#") if (idx := val.find(ch)) != -1]
                if cut_positions:
                    cut = min(cut_positions)
                    trailing = val[cut:] + trailing
                    val = val[:cut]
            while val:
                if val[-1] in ".,;:":
                    trailing = val[-1] + trailing
                    val = val[:-1]
                elif val[-1] == ")" and val.count(")") > val.count("("):
                    trailing = val[-1] + trailing
                    val = val[:-1]
                else:
                    break
        if not val or len(val) < 6 or _REDACTED_PLACEHOLDER_RE.fullmatch(val) or val.lower() in _NON_SECRET_WORDS:
            return m.group(0)
        if not quote:
            if _PURE_NUMERIC_VALUE_RE.fullmatch(val):
                return m.group(0)
            eff_preserve = preserve_code_syntax
            if eff_preserve:
                line_start = out.rfind("\n", 0, m.start()) + 1
                if line_start != cached_line_start:
                    line_end = out.find("\n", line_start)
                    if line_end == -1:
                        line_end = len(out)
                    cached_line_start = line_start
                    cached_comment_pos = find_line_comment_start(out, line_start, line_end)
                if cached_comment_pos != -1 and cached_comment_pos < m.start():
                    eff_preserve = False
            val_end = m.end() - len(trailing)
            trailing_char = out[val_end] if val_end < len(out) else ""
            if is_non_secret_code_expr(
                m.group(1),
                val,
                trailing_char=trailing_char,
                preserve_code_syntax=eff_preserve,
            ):
                return m.group(0)
            if len(val) < 8 and not _looks_like_secret_token(val):
                return m.group(0)
        return f"{m.group(1)}{m.group(2)}{quote}[SECRET_REDACTED]{quote}{trailing}"

    out = _LABELED_SECRET_RE.sub(repl_labeled_secret, out)
    out = _OTP_FORWARD_RE.sub(r"\1[SECRET_REDACTED]", out)
    out = _OTP_REVERSE_RE.sub(r"[SECRET_REDACTED]\2", out)

    # Step 3: ISO 13616 MOD-97 validated IBANs.
    out = _redact_ibans(out)

    # Step 4: IIN + Luhn validated payment cards.
    def repl_card(m: re.Match[str]) -> str:
        cand = m.group(1)
        if not _CARD_GROUPING_RE.fullmatch(cand):
            return m.group(0)
        if _NON_PII_ID_PREFIX_RE.search(out[max(0, m.start() - 28) : m.start()]):
            return m.group(0)
        return "[CARD_REDACTED]" if is_valid_luhn(cand) else m.group(0)

    out = _CARD_CANDIDATE_RE.sub(repl_card, out)

    # Step 5: Phone numbers (international + 10-digit domestic).
    def repl_intl_phone(m: re.Match[str]) -> str:
        cand = m.group(1)
        if _DATE_LIKE_RE.fullmatch(cand) or _IPV4_OR_QUAD_RE.fullmatch(cand):
            return m.group(0)
        if _NON_PII_ID_PREFIX_RE.search(out[max(0, m.start() - 28) : m.start()]):
            return m.group(0)
        digits = re.sub(r"\D", "", cand)
        if cand.startswith("00"):
            if not (11 <= len(digits) <= 15):
                return m.group(0)
        elif not (9 <= len(digits) <= 15):
            return m.group(0)
        return "[PHONE_REDACTED]"

    def repl_domestic_phone(m: re.Match[str]) -> str:
        cand = m.group(1)
        if _DATE_LIKE_RE.fullmatch(cand) or _IPV4_OR_QUAD_RE.fullmatch(cand):
            return m.group(0)
        digits = re.sub(r"\D", "", cand)
        if len(digits) != 10:
            return m.group(0)
        if _NON_PII_ID_PREFIX_RE.search(out[max(0, m.start() - 28) : m.start()]):
            return m.group(0)
        return "[PHONE_REDACTED]"

    out = _PHONE_INTL_RE.sub(repl_intl_phone, out)
    out = _PHONE_DOMESTIC_RE.sub(repl_domestic_phone, out)

    # Step 6: Optional country-specific national IDs.
    if "us_ssn" in validators:
        out = _US_SSN_DASHED_RE.sub(
            lambda m: "[SSN_REDACTED]" if is_valid_us_ssn(m.group(1)) else m.group(0),
            out,
        )

    if "nl_bsn" in validators:
        out = _NL_BSN_LABELED_RE.sub(
            lambda m: f"{m.group(1)}[BSN_REDACTED]" if is_valid_nl_bsn(m.group(2)) else m.group(0),
            out,
        )

        def repl_standalone_bsn(m: re.Match[str]) -> str:
            if _NON_PII_ID_PREFIX_RE.search(out[max(0, m.start() - 28) : m.start()]):
                return m.group(0)
            return "[BSN_REDACTED]" if is_valid_nl_bsn(m.group(1)) else m.group(0)

        out = _NL_BSN_STANDALONE_RE.sub(repl_standalone_bsn, out)

    # Step 7: Mask all non-preserved email addresses completely (including third-party domains).
    out = _mask_emails_in_text(out, preserved)

    # Step 8: Restore stashed cleaned URLs.
    for idx, cleaned in enumerate(saved_urls):
        out = out.replace(f"\x00U{nonce}_{idx}\x00", cleaned)
    return out


def redact_canonical(
    obj: Any,
    *,
    preserve_emails: frozenset[str] = frozenset(),
    national_id_validators: tuple[str, ...] = ("nl_bsn", "us_ssn"),
) -> Any:
    """Recursively redact structured PII/secrets across EVERY string field in canonical JSON."""
    if isinstance(obj, str):
        return redact_pii_and_secrets(
            obj,
            preserve_emails=preserve_emails,
            national_id_validators=national_id_validators,
        )
    if isinstance(obj, list):
        return [
            redact_canonical(
                item,
                preserve_emails=preserve_emails,
                national_id_validators=national_id_validators,
            )
            for item in obj
        ]
    if isinstance(obj, dict):
        return {
            k: redact_canonical(
                v,
                preserve_emails=preserve_emails,
                national_id_validators=national_id_validators,
            )
            for k, v in obj.items()
        }
    return obj


def has_word(text: str, marker: str) -> bool:
    """Case-insensitive whole-word match for leak detection."""
    return bool(re.search(rf"(?i)(?<!\w){re.escape(marker)}(?!\w)", text))


def find_privacy_leaks(
    text: str,
    private_chat_ids: list[str],
    private_markers: list[str],
) -> tuple[int, int]:
    """Return `(matched_chat_id_count, matched_marker_count)`. Never echoes private strings."""
    id_hits = sum(1 for cid in private_chat_ids if cid and cid in text)
    marker_hits = sum(1 for marker in private_markers if marker and has_word(text, marker))
    return id_hits, marker_hits


def assert_no_leaks(
    serialized_json: str,
    markdown: str,
    private_chat_ids: list[str],
    private_markers: list[str],
) -> None:
    """Fail-closed check across both canonical JSON and rendered Markdown."""
    combined = serialized_json + "\n" + markdown
    id_hits, marker_hits = find_privacy_leaks(combined, private_chat_ids, private_markers)
    if id_hits or marker_hits:
        raise PrivacyLeakError(
            f"post-filter leak guard blocked output ({id_hits} private chat_id(s), "
            f"{marker_hits} private marker(s) matched)"
        )


# Imported after redactor symbols are defined so eager `gateway.core.__init__` loading
# never hits a partially-initialized `gateway.redactor` module while preserving a single
# canonical implementation of contracts in `gateway.core.contracts`, provider secret & sk-
# key detection in `gateway.core.router`, and encoded-secret scanning in
# `gateway.core.encoded_scanner`.
from gateway.core.contracts import PrivacyLeakError  # noqa: E402
from gateway.core.encoded_scanner import (  # noqa: E402
    redact_encoded_secrets,
)
from gateway.core.router import (  # noqa: E402
    PROVIDER_SECRET_RE as _PROVIDER_SECRET_RE,
    find_line_comment_start,
    is_non_secret_code_expr,
    is_probable_unprefixed_sk_key,
    is_valid_luhn as _router_is_valid_luhn,
    is_valid_nl_bsn as _router_is_valid_nl_bsn,
    is_valid_us_ssn as _router_is_valid_us_ssn,
    redact_provider_secrets,
)
