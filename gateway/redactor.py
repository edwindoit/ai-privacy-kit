"""Deterministic structured PII & secret redactor and post-inference leak guard.

Standalone module (Python stdlib only). Designed to run AFTER local LLM extraction
and BEFORE any output is saved to a shared archive or handed to a frontier cloud model.

Design rules:
  - Prefer checksum-validated or prefix-typed detectors (ISO 13616 MOD-97 IBAN,
    IIN+Luhn payment cards, optional national-ID checksums such as Dutch BSN 11-proef)
    over naive numeric regexes that corrupt order numbers, business IDs, PRs, or CVEs.
  - Keep people and organization names intact when needed for work context; mask raw
    email local parts (`[EMAIL_REDACTED]@company.com`) and collapse consumer domains
    (`gmail.com`, `icloud.com`, etc.) completely to `[EMAIL_REDACTED]`.
  - Strip credentials and sensitive auth/magic-link query or fragment parameters from
    URLs while keeping the safe base URL readable.
  - Idempotent across repeated calls.
"""

from __future__ import annotations

import re
import secrets
from typing import Any
import urllib.parse

from gateway.models import PrivacyLeakError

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

_PROVIDER_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_-])("
    r"gh[pousr]_[A-Za-z0-9_]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[bapser]-[A-Za-z0-9-]{10,}"
    r"|xapp-\d-[A-Za-z0-9-]{10,}"
    r"|sk-(?:ant-|proj-|live-|test-|svcacct-)[A-Za-z0-9_-]{16,}"
    r"|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|whsec_[A-Za-z0-9+/=_-]{16,}"
    r"|AIza[0-9A-Za-z_-]{30,}"
    r"|A(?:KIA|SIA)[0-9A-Z]{16}"
    r"|glpat-[A-Za-z0-9_-]{16,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|ph[cx]_[A-Za-z0-9]{20,}"
    r"|bot\d{8,11}:[A-Za-z0-9_-]{30,}"
    r"|(?i:https://hooks\.slack\.com/services/)T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{16,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r")(?![A-Za-z0-9_-])"
)
_SK_UNPREFIXED_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9_-])sk-([A-Za-z0-9_-]{16,})(?![A-Za-z0-9_-])"
)
_AUTH_HEADER_RE = re.compile(
    r"\b(Bearer|Basic)[ \t]+([A-Za-z0-9._~+/=-]{12,})(?![A-Za-z0-9._~+/=-])",
    re.IGNORECASE,
)
_REDACTED_PLACEHOLDER_RE = re.compile(r"^\[[A-Z0-9_]+_REDACTED(?:_\d+)?\]$")
_PURE_NUMERIC_VALUE_RE = re.compile(r"^[+-]?\d+(?:\.\d+)?$")
_CODE_EXPR_VALUE_RE = re.compile(
    r"^(?:"
    r"\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)"
    r"|[A-Za-z_][A-Za-z0-9_.]*[\(\[]"
    r"|[A-Za-z_][A-Za-z0-9_.]*\(\)"
    r"|[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z0-9_.]*\([^)\r\n]*\)"
    r"|(?:os|sys|env|process|settings|config|cfg|self|cls|this|app|ctx|req|request|"
    r"args|kwargs|params|options|opts|secrets|vault|creds|credentials)\.[A-Za-z_][A-Za-z0-9_.]*"
    r")$"
)
_QUERY_PARAM_SPLIT_RE = re.compile(r"&[A-Za-z_][A-Za-z0-9_.-]*=")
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
    r"(?:[ \t-]*(?:number|nummer|nr\.?|no\.?|id))?[ \t]*[:#-]?[ \t]*$",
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


def is_probable_unprefixed_sk_key(body: str) -> bool:
    """Return True if unprefixed `sk-<body>` looks like an API key rather than a lowercase slug."""
    if not body or len(body) < 16:
        return False
    has_upper = any("A" <= ch <= "Z" for ch in body)
    digit_count = sum(1 for ch in body if "0" <= ch <= "9")
    if has_upper:
        return True
    if "-" in body and digit_count == 0:
        return False
    if body.count("-") >= 2:
        segs = [seg for seg in body.split("-") if seg]
        if digit_count >= 4 or any(
            len(seg) >= 10 and any("0" <= ch <= "9" for ch in seg) for seg in segs
        ):
            return True
        non_hex_alpha_words = [
            seg
            for seg in segs
            if len(seg) >= 2 and seg.isalpha() and any(ch not in "abcdef" for ch in seg)
        ]
        if len(non_hex_alpha_words) >= 2:
            return False
    return True


def _redact_provider_secrets(text: str) -> str:
    if not text:
        return text
    out = _PROVIDER_SECRET_RE.sub("[SECRET_REDACTED]", text)
    if "sk-" in out:
        out = _SK_UNPREFIXED_CANDIDATE_RE.sub(
            lambda m: "[SECRET_REDACTED]" if is_probable_unprefixed_sk_key(m.group(1)) else m.group(0),
            out,
        )
    return out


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
    digits = re.sub(r"[ .\-]", "", raw or "")
    if len(digits) != 9 or not digits.isdigit() or len(set(digits)) == 1:
        return False
    weights = (9, 8, 7, 6, 5, 4, 3, 2, -1)
    total = sum(w * int(d) for w, d in zip(weights, digits))
    return total > 0 and total % 11 == 0


# Compatibility alias for downstream core and benchmark modules.
is_valid_bsn = is_valid_nl_bsn


def is_valid_us_ssn(raw: str) -> bool:
    """Validate dashed US SSN format (AAA-GG-SSSS) excluding invalid SSA prefixes/groups."""
    m = re.fullmatch(r"(\d{3})-(\d{2})-(\d{4})", (raw or "").strip())
    if not m:
        return False
    area, group, serial = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if area in (0, 666) or area >= 900:
        return False
    if group == 0 or serial == 0:
        return False
    return True


def _has_card_iin(digits: str) -> bool:
    if digits.startswith("4"):  # Visa
        return len(digits) in (13, 16, 19)
    p2 = int(digits[:2])
    p4 = int(digits[:4])
    if (51 <= p2 <= 55 or 2221 <= p4 <= 2720) and len(digits) == 16:  # Mastercard
        return True
    if p2 in (34, 37) and len(digits) == 15:  # Amex
        return True
    if (p4 == 6011 or 644 <= int(digits[:3]) <= 649 or p2 == 65) and len(digits) in (16, 19):  # Discover
        return True
    if (300 <= int(digits[:3]) <= 305 or p2 in (36, 38, 39)) and len(digits) in (14, 16, 19):  # Diners
        return True
    if 3528 <= p4 <= 3589 and 16 <= len(digits) <= 19:  # JCB
        return True
    if (p2 == 50 or 56 <= p2 <= 69) and 13 <= len(digits) <= 19:  # Maestro / UnionPay
        return True
    return False


def is_valid_luhn(raw: str) -> bool:
    """Validate payment card IIN prefix + Luhn checksum."""
    digits = re.sub(r"[ \t\u00a0-]+", "", raw or "")
    if not (13 <= len(digits) <= 19) or not digits.isdigit() or len(set(digits)) == 1:
        return False
    if not _has_card_iin(digits):
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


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
        if domain.lower() in CONSUMER_EMAIL_DOMAINS:
            return "[EMAIL_REDACTED]"
        return f"[EMAIL_REDACTED]@{domain}"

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


def redact_pii_and_secrets(
    text: str,
    *,
    preserve_emails: frozenset[str] = frozenset(),
    national_id_validators: tuple[str, ...] = ("nl_bsn", "us_ssn"),
) -> str:
    """Deterministic redaction of structured PII and secrets without pseudonymizing people/orgs.

    Preserves configured own-mailbox labels, work email domains (`[EMAIL_REDACTED]@company.com`),
    dates, non-auth URLs, PRs/CVEs/order IDs, and 8-digit business registration numbers.
    Idempotent across repeated calls.
    """
    if not text:
        return text

    preserved = frozenset(e.lower() for e in preserve_emails)
    validators = {v.lower() for v in national_id_validators}

    out = _PEM_PRIVATE_KEY_RE.sub("[SECRET_REDACTED]", text)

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

    def repl_labeled_secret(m: re.Match[str]) -> str:
        quote = m.group(3) if m.group(3) is not None else ""
        raw_val = m.group(4) if m.group(4) is not None else m.group(6)
        trailing = ""
        val = raw_val
        if not quote:
            # Skip `${VAR}` / `$VAR` env interpolations (where `}` immediately follows `${VAR`).
            if val.startswith("${") and m.end() < len(out) and out[m.end()] == "}":
                if _CODE_EXPR_VALUE_RE.fullmatch(val + "}"):
                    return m.group(0)
            # Split query/fragment tails (`&key=val`, or `&`/`#` after `?`/`&`/`#`).
            prev_ch = out[m.start() - 1] if m.start() > 0 else ""
            if prev_ch in {"?", "&", "#"}:
                cut_positions = [idx for ch in ("&", "#") if (idx := val.find(ch)) != -1]
                if cut_positions:
                    cut = min(cut_positions)
                    trailing = val[cut:] + trailing
                    val = val[:cut]
            else:
                q_m = _QUERY_PARAM_SPLIT_RE.search(val)
                if q_m:
                    trailing = val[q_m.start() :] + trailing
                    val = val[: q_m.start()]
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
            if _PURE_NUMERIC_VALUE_RE.fullmatch(val) or _CODE_EXPR_VALUE_RE.fullmatch(val):
                return m.group(0)
            if len(val) < 8 and not re.search(r"[\d!@#$%^&*_+=-]", val):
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

    # Step 7: Mask raw email local-parts (preserve work domains + configured mailbox labels).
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
