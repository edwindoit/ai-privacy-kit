"""Tiered Privacy-Intelligence Router (`local`, `safe-frontier`, `auto`)."""

from __future__ import annotations

import math
import re
import urllib.parse
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence

from .contracts import (
    ContractValidationError,
    EgressBlockedError,
    FORCED_LOCAL_FALLBACK,
    LocalUnavailableError,
    ModelPricing,
    Preset,
    RequestEnvelope,
    RoutingDecision,
    SensitivityLevel,
    SpendBudget,
    SpendError,
    Tier,
    TrustGuarantee,
    UnknownPricingError,
    normalize_preset,
)
from .egress import (
    Reservation,
    SpendGuard,
    enforce_local_fallback_policy,
)

_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
PROVIDER_SECRET_CORE_PATTERN = (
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
)
PROVIDER_SECRET_RE = re.compile(
    rf"(?<![A-Za-z0-9_-])({PROVIDER_SECRET_CORE_PATTERN})(?![A-Za-z0-9_-])"
)
PROVIDER_SECRET_AGGRESSIVE_RE = re.compile(
    rf"(?<![A-Za-z0-9])({PROVIDER_SECRET_CORE_PATTERN})(?![A-Za-z0-9_-])"
)
_SECRET_TOKEN_RE = PROVIDER_SECRET_RE
_SK_UNPREFIXED_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9_-])sk-([A-Za-z0-9_-]{16,})(?![A-Za-z0-9_-])"
)
_SK_UNPREFIXED_AGGRESSIVE_RE = re.compile(
    r"(?<![A-Za-z0-9])sk-([A-Za-z0-9_-]{16,})(?![A-Za-z0-9_-])"
)
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_BSN_LABELED_RE = re.compile(
    r"\b(?:bsn|burgerservicenummer)\b(?:[ \t-]+(?:nummer|nr\.?|number))?"
    r"[^0-9]{0,12}(?:\d{9}|\d{4}[ .-]\d{2}[ .-]\d{3})\b",
    re.IGNORECASE,
)

# ISO 13616 IBAN country lengths for strict MOD-97 validation.
_IBAN_COUNTRY_LENGTHS: Mapping[str, int] = {
    "AL": 28, "AD": 24, "AT": 20, "AZ": 28, "BH": 22, "BY": 28, "BE": 16, "BA": 20,
    "BR": 29, "BG": 22, "BI": 27, "CR": 22, "HR": 21, "CY": 28, "CZ": 24, "DK": 18,
    "DJ": 27, "DO": 28, "TL": 23, "EG": 29, "SV": 28, "EE": 20, "FK": 18, "FO": 18,
    "FI": 18, "FR": 27, "GE": 22, "DE": 22, "GI": 23, "GR": 27, "GL": 18, "GT": 28,
    "HU": 28, "IS": 26, "IQ": 23, "IE": 22, "IL": 23, "IT": 27, "JO": 30, "KZ": 20,
    "XK": 20, "KW": 30, "LV": 21, "LB": 28, "LY": 25, "LI": 21, "LT": 20, "LU": 20,
    "MK": 19, "MT": 31, "MR": 27, "MU": 30, "MC": 27, "MD": 24, "ME": 22, "MN": 20,
    "NL": 18, "NI": 28, "NO": 15, "OM": 23, "PK": 24, "PS": 29, "PL": 28, "PT": 25,
    "QA": 29, "RO": 24, "LC": 32, "SM": 27, "ST": 25, "SA": 24, "RS": 22, "SC": 31,
    "SK": 24, "SI": 19, "SO": 23, "ES": 24, "SD": 18, "SE": 24, "CH": 21, "TN": 24,
    "TR": 26, "UA": 29, "AE": 23, "GB": 22, "VA": 22, "VG": 24, "YE": 30,
}
_IBAN_START_RE = re.compile(r"(?<![A-Za-z0-9])([A-Za-z]{2}\d{2})(?=[ \t\u00a0-]{0,3}[A-Za-z0-9])")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+\d{1,3}[\s.-]?\(?\d{1,4}\)?(?:[\s.-]?\d{2,4}){2,4})(?!\d)")

_STRICT_DOMAIN_RE = re.compile(
    r"\b(?:ferritin|hba1c|creatinine|egfr|anti-dsdna|diagnosis|prescription|dosage|medication|"
    r"blood\s+panel|lab\s+results?|medical\s+record|biopsy|pathology|oncology|psychiatric|"
    r"tax\s+return|tax\s+filing|social\s+security|"
    r"bloedonderzoek|huisarts|ziekenhuis|belastingaangifte|salarisstrook|fiscaal|"
    r"diagnose|medisch|gezondheid|recept|pati[eë]nt|zorgverzekering)\b",
    re.IGNORECASE,
)
_HIGH_DOMAIN_RE = re.compile(
    r"\b(?:salary|payroll|lawsuit|legal\s+dispute|termination|severance|bank\s+statement|"
    r"mortgage|investment\s+portfolio|acquisition|m&a|confidential|board\s+dispute|hr\s+complaint)\b",
    re.IGNORECASE,
)
_MEDIUM_DOMAIN_RE = re.compile(
    r"\b(?:client|customer|invoice|contract|dpa|nda|redline|proposal|vendor|employee|"
    r"meeting\s+notes|budget|revenue|margin|pricing)\b",
    re.IGNORECASE,
)

_DEFAULT_INPUT_TOKENS = 2_000
_DEFAULT_OUTPUT_TOKENS = 1_000


@dataclass(frozen=True)
class TierAvailability:
    """Snapshot of available Local Engine, Schema-Exec, and Airlock frontier backends."""

    local_available: bool = True
    local_fast: bool = True
    local_model: str = "local-default"
    frontier_available: bool = True
    airlock_model: str = "frontier-airlock"
    schema_exec_available: bool = True
    schema_exec_model: str = "schema-local"
    pricing: Mapping[str, ModelPricing] = field(default_factory=dict)
    spend_guard: SpendGuard | None = None
    estimated_input_tokens: int | None = None
    estimated_output_tokens: int | None = None

    def __post_init__(self) -> None:
        for flag in (
            "local_available",
            "local_fast",
            "frontier_available",
            "schema_exec_available",
        ):
            if not isinstance(getattr(self, flag), bool):
                raise ContractValidationError(f"TierAvailability.{flag} must be a bool.")


def is_valid_iban(candidate: str) -> bool:
    """Validate an ISO 13616 IBAN using exact country-code length and MOD-97 checksum."""
    raw = candidate or ""
    compact = re.sub(r"[ \t\u00a0-]+", "", raw)
    # Never match unseparated all-lowercase hex digests whose BBAN contains hex letters a-f;
    # allow spaced/hyphenated lowercase IBANs and numeric-BBAN lowercase IBANs (e.g. de89..., be68...).
    if (
        compact == raw
        and compact.islower()
        and any("a" <= ch <= "f" for ch in compact[4:])
        and re.fullmatch(r"[0-9a-f]+", compact)
    ):
        return False
    cleaned = compact.upper()
    if len(cleaned) < 15 or len(cleaned) > 34 or not cleaned.isascii() or not cleaned.isalnum():
        return False
    cc = cleaned[:2]
    expected_len = _IBAN_COUNTRY_LENGTHS.get(cc)
    if expected_len is None or len(cleaned) != expected_len:
        return False
    if not (cc.isalpha() and cleaned[2:4].isdigit()):
        return False
    if not any(ch.isdigit() for ch in cleaned[4:]):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    remainder = 0
    for ch in rearranged:
        if ch.isdigit():
            remainder = (remainder * 10 + int(ch)) % 97
        else:
            val = ord(ch) - 55
            remainder = (remainder * 100 + val) % 97
    return remainder == 1


def iter_valid_iban_spans(text: str) -> list[tuple[int, int]]:
    """Return non-overlapping `(start, end)` spans of ISO 13616 MOD-97 valid IBANs in `text`.

    Allows up to 3 consecutive horizontal spaces/tabs/NBSPs/hyphens between IBAN groups
    so double-spaced OCR/table IBANs (e.g. `NL91  ABNA  0417  1643  00`) are caught without
    crossing newlines or prose.
    """
    if not text:
        return []
    spans: list[tuple[int, int]] = []
    pos = 0
    length = len(text)
    for m in _IBAN_START_RE.finditer(text):
        start = m.start()
        if start < pos:
            continue
        cc = m.group(1)[:2].upper()
        target_len = _IBAN_COUNTRY_LENGTHS.get(cc)
        if not target_len:
            continue
        i = m.end()
        alnum = 4
        sep_run = 0
        ok = True
        while i < length and alnum < target_len:
            ch = text[i]
            if ch.isascii() and ch.isalnum():
                alnum += 1
                sep_run = 0
                i += 1
            elif ch in " \t\u00a0-":
                sep_run += 1
                if sep_run > 3:
                    ok = False
                    break
                i += 1
            else:
                ok = False
                break
        if not ok or alnum != target_len or sep_run > 0 or (i < length and text[i].isalnum()):
            continue
        if is_valid_iban(text[start:i]):
            spans.append((start, i))
            pos = i
    return spans


def has_valid_iban(text: str) -> bool:
    """Return True if `text` contains at least one ISO 13616 MOD-97 valid IBAN."""
    return bool(iter_valid_iban_spans(text))


def is_valid_nl_bsn(raw: str) -> bool:
    """Validate a 9-digit Dutch BSN using the official 11-proef (9..2, -1 weights)."""
    digits = re.sub(r"[ .\-]", "", raw or "")
    if len(digits) != 9 or not digits.isdigit() or len(set(digits)) == 1:
        return False
    weights = (9, 8, 7, 6, 5, 4, 3, 2, -1)
    total = sum(w * int(d) for w, d in zip(weights, digits))
    return total > 0 and total % 11 == 0


def is_valid_us_ssn(raw: str) -> bool:
    """Validate dashed US SSN format (AAA-GG-SSSS) excluding invalid SSA prefixes/groups."""
    m = re.fullmatch(r"(\d{3})-(\d{2})-(\d{4})", (raw or "").strip())
    if not m:
        return False
    area, group, serial = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if area in (0, 666) or area >= 900:
        return False
    return group != 0 and serial != 0


def _has_card_iin(digits: str) -> bool:
    if digits.startswith("4"):  # Visa
        return len(digits) in (13, 16, 19)
    p2 = int(digits[:2])
    p3 = int(digits[:3])
    p4 = int(digits[:4])
    if (51 <= p2 <= 55 or 2221 <= p4 <= 2720) and len(digits) == 16:  # Mastercard
        return True
    if p2 in (34, 37) and len(digits) == 15:  # Amex
        return True
    if (p4 == 6011 or 644 <= p3 <= 649 or p2 == 65) and len(digits) in (16, 19):  # Discover
        return True
    if (300 <= p3 <= 305 or p2 in (36, 38, 39)) and len(digits) in (14, 16, 19):  # Diners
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


def is_probable_unprefixed_sk_key(body: str) -> bool:
    """Return True if unprefixed `sk-<body>` looks like an API key rather than a lowercase URL slug."""
    if not body or len(body) < 16:
        return False
    has_upper = any("A" <= ch <= "Z" for ch in body)
    digit_count = sum(1 for ch in body if "0" <= ch <= "9")
    if has_upper:
        return True
    # Pure lowercase word-hyphen phrase with no digits and no uppercase (e.g. `sk-hynix-announcement`).
    if "-" in body and digit_count == 0:
        return False
    # Lowercase multi-hyphen URL slug (e.g. `sk-hynix-completes-worlds-first-hbm4-dev`).
    # Keep treating multi-hyphen keys as secrets whenever `body` has >= 4 digits total OR any
    # segment has high-entropy secret shape (length >= 10 containing digits), or hex UUID-like shape.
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


def iter_sk_secret_token_spans(text: str) -> list[tuple[int, int]]:
    """Return `(start, end)` spans for unprefixed `sk-<token>` secrets matching API-key entropy shape."""
    if not text or "sk-" not in text:
        return []
    spans: list[tuple[int, int]] = []
    for m in _SK_UNPREFIXED_CANDIDATE_RE.finditer(text):
        if is_probable_unprefixed_sk_key(m.group(1)):
            spans.append((m.start(), m.end()))
    return spans


def has_sk_secret_token(text: str) -> bool:
    """Return True if `text` contains an unprefixed `sk-<token>` matching API-key entropy shape."""
    return bool(iter_sk_secret_token_spans(text))


def iter_provider_secret_spans(text: str) -> list[tuple[int, int]]:
    """Return sorted non-overlapping `(start, end)` spans for canonical provider tokens & sk- keys."""
    if not text:
        return []
    spans: list[tuple[int, int]] = [
        (m.start(1), m.end(1)) for m in PROVIDER_SECRET_RE.finditer(text)
    ]
    if "sk-" in text:
        for s_start, s_end in iter_sk_secret_token_spans(text):
            if not any(a <= s_start < b or a < s_end <= b for a, b in spans):
                spans.append((s_start, s_end))
    spans.sort()
    return spans


def has_provider_secret(text: str) -> bool:
    """Return True if `text` contains any canonical provider secret token, Slack webhook, or sk- key."""
    if not text:
        return False
    return bool(PROVIDER_SECRET_RE.search(text) or has_sk_secret_token(text))


def redact_provider_secrets(
    text: str,
    *,
    replacement: str = "[SECRET_REDACTED]",
    aggressive: bool = False,
) -> str:
    """Replace all canonical provider secret tokens, Slack webhooks, and sk- keys in `text`."""
    if not text:
        return text
    pattern = PROVIDER_SECRET_AGGRESSIVE_RE if aggressive else PROVIDER_SECRET_RE
    out = pattern.sub(replacement, text)
    if "sk-" in out:
        sk_pat = _SK_UNPREFIXED_AGGRESSIVE_RE if aggressive else _SK_UNPREFIXED_CANDIDATE_RE
        out = sk_pat.sub(
            lambda m: replacement if is_probable_unprefixed_sk_key(m.group(1)) else m.group(0),
            out,
        )
    return out


# Backward-compatible private aliases for internal callers/tests.
_is_valid_iban = is_valid_iban
_has_valid_iban = has_valid_iban
_is_probable_unprefixed_sk_key = is_probable_unprefixed_sk_key
_has_sk_secret_token = has_sk_secret_token


# ---------------------------------------------------------------------------
# Canonical URL / Query / Secret-Token Inspection Helpers
# ---------------------------------------------------------------------------

_ROUTER_REDACTED_PLACEHOLDER_RE = re.compile(r"^\[[A-Z0-9_]+_REDACTED(?:_\d+)?\]$")

SENSITIVE_URL_EXACT_PARAMS: frozenset[str] = frozenset({
    "token", "code", "key", "sig", "signature", "auth", "secret", "password", "passwd", "pwd",
    "otp", "jwt", "apikey", "accesstoken", "authcode", "clientsecret", "magic", "magiclink",
    "bearer", "sessionid", "session_id",
})
SENSITIVE_URL_PART_TOKENS: frozenset[str] = frozenset({
    "token", "key", "sig", "signature", "auth", "secret", "password", "passwd", "pwd", "otp",
    "jwt", "bearer",
})
SENSITIVE_URL_EXTENDED_PART_TOKENS: frozenset[str] = SENSITIVE_URL_PART_TOKENS | frozenset({
    "session", "magic",
})
SENSITIVE_URL_CODE_PREFIXES: frozenset[str] = frozenset({
    "auth", "verify", "verification", "login", "oauth", "otp", "access", "reset", "invite",
    "confirm", "confirmation", "session", "magic", "security", "2fa", "mfa",
})


def unquote_deep(value: str, *, passes: int = 2) -> str:
    """Percent-decode `value` up to `passes` times, stopping early at a fixed point."""
    cur = value
    for _ in range(passes):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def trim_balanced_url(raw: str) -> str:
    """Trim trailing sentence punctuation and unmatched closing parens/brackets from a URL."""
    url = raw
    while url:
        if url[-1] in ".,;:!?":
            url = url[:-1]
            continue
        if url[-1] == ")" and url.count(")") > url.count("("):
            url = url[:-1]
            continue
        if url[-1] == "]" and url.count("]") > url.count("["):
            url = url[:-1]
            continue
        break
    return url


def iter_raw_query_param_spans(blob: str, blob_offset: int) -> Iterator[tuple[str, str, int, int]]:
    """Yield `(raw_key, raw_val, val_start, val_end)` preserving exact offsets in raw URL text."""
    pos = 0
    n = len(blob)
    while pos < n:
        amp = blob.find("&", pos)
        semi = blob.find(";", pos)
        if amp == -1 and semi == -1:
            end = n
        elif amp == -1:
            end = semi
        elif semi == -1:
            end = amp
        else:
            end = min(amp, semi)
        seg = blob[pos:end]
        eq = seg.find("=")
        if eq != -1:
            raw_k = seg[:eq]
            raw_v = seg[eq + 1 :]
            if raw_v:
                yield raw_k, raw_v, blob_offset + pos + eq + 1, blob_offset + end
        pos = end + 1


def looks_like_secret_token(tok: str) -> bool:
    """Return True if `tok` has secret-like character diversity (digits, symbols, or mixed case)."""
    if not tok or _ROUTER_REDACTED_PLACEHOLDER_RE.fullmatch(tok):
        return False
    has_digit = any(c.isdigit() for c in tok)
    has_sym = any(c in "._~+/=-!@#$%^&*" for c in tok)
    has_mixed = any(c.isupper() for c in tok) and any(c.islower() for c in tok)
    return has_digit or has_sym or has_mixed


def is_sensitive_url_param(
    name: str,
    *,
    include_session_magic_parts: bool = False,
) -> bool:
    """Return True if a URL query/fragment parameter name indicates auth/secret material."""
    raw = (name or "").strip()
    if not raw:
        return False
    low = raw.lower()
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", raw).lower()
    if low in SENSITIVE_URL_EXACT_PARAMS or snake in SENSITIVE_URL_EXACT_PARAMS:
        return True
    parts = [p for p in re.split(r"[_.-]+", snake) if p]
    part_tokens = (
        SENSITIVE_URL_EXTENDED_PART_TOKENS
        if include_session_magic_parts
        else SENSITIVE_URL_PART_TOKENS
    )
    if any(p in part_tokens for p in parts):
        return True
    if "code" in parts and any(p in SENSITIVE_URL_CODE_PREFIXES for p in parts):
        return True
    return False


# ---------------------------------------------------------------------------
# Canonical Non-Secret Code Expression Classifier (Linear O(N), Zero ReDoS)
# ---------------------------------------------------------------------------

_CODE_EXPR_ROOTS: frozenset[str] = frozenset({
    "os",
    "sys",
    "env",
    "getenv",
    "process",
    "settings",
    "config",
    "cfg",
    "self",
    "cls",
    "this",
    "app",
    "ctx",
    "req",
    "request",
    "args",
    "kwargs",
    "params",
    "options",
    "opts",
    "secrets",
    "vault",
    "creds",
    "credentials",
})
_CODE_EXPR_ROOTS_PAT = (
    r"(?-i:"
    + "|".join(re.escape(root) for root in sorted(_CODE_EXPR_ROOTS, key=len, reverse=True))
    + r")"
)
_ENV_VAR_INTERP_RE = re.compile(
    r"^\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)$"
)
_KNOWN_CODE_ROOT_EXPR_RE = re.compile(
    rf"^(?:{_CODE_EXPR_ROOTS_PAT}(?:\.[A-Za-z_][A-Za-z0-9_]*)*[\(\[]"
    rf"|{_CODE_EXPR_ROOTS_PAT}(?:\.[A-Za-z_][A-Za-z0-9_]*)+)$"
)
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_DOTTED_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")
_TUPLE_ATTR_START_RE = re.compile(
    r"^\(+[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$"
)
_STRICT_LOWER_SNAKE_IDENT_RE = re.compile(r"^[a-z_][a-z0-9_]*$")
_STRICT_UPPER_SNAKE_IDENT_RE = re.compile(r"^_{0,2}[A-Z][A-Z0-9_]*$")
_ALLOWED_CAMELCASE_CODE_IDENTS: frozenset[str] = frozenset({
    "Path",
    "String",
    "Number",
    "Boolean",
    "Array",
    "Object",
    "Buffer",
    "Sequence",
    "Mapping",
    "MutableMapping",
    "Iterable",
    "Callable",
    "Optional",
    "Union",
    "Annotated",
    "ClassVar",
    "Final",
    "Literal",
    "Record",
    "Map",
    "Set",
    "Promise",
    "Partial",
    "Dict",
    "List",
    "Tuple",
    "FrozenSet",
    "Type",
    "Any",
})
_KNOWN_BUILTIN_CALLS: frozenset[str] = frozenset({
    "str",
    "bytes",
    "int",
    "float",
    "bool",
    "dict",
    "list",
    "tuple",
    "set",
    "Path",
    "getattr",
    "getenv",
    "open",
    "String",
    "Number",
    "Object",
    "Buffer",
})
_KNOWN_GENERIC_TYPES: frozenset[str] = frozenset({
    "dict",
    "list",
    "tuple",
    "set",
    "frozenset",
    "Dict",
    "List",
    "Tuple",
    "FrozenSet",
    "Type",
    "Sequence",
    "Mapping",
    "MutableMapping",
    "Iterable",
    "Callable",
    "Optional",
    "Union",
    "Annotated",
    "ClassVar",
    "Final",
    "Literal",
    "Record",
    "Array",
    "Map",
    "Set",
    "Promise",
    "Partial",
    "type",
})
_OPEN_DELIM_AFTER_OPEN_TRAILING_CHARS: frozenset[str] = frozenset({'"', "'", " ", "\t", "\n", "\r"})
_OPEN_DELIM_AFTER_ATOM_TRAILING_CHARS: frozenset[str] = frozenset({",", " ", "\t"})
_TUPLE_TRAILING_CHARS: frozenset[str] = frozenset({",", " ", "\t", "\n", "\r"})


def _is_ident_start(ch: str) -> bool:
    return ("A" <= ch <= "Z") or ("a" <= ch <= "z") or ch == "_"


def _is_ident_char(ch: str) -> bool:
    return ("A" <= ch <= "Z") or ("a" <= ch <= "z") or ("0" <= ch <= "9") or ch == "_"


def _is_strict_code_ident(tok: str) -> bool:
    """Allow only lower_snake, UPPER_SNAKE, or standard allowlisted CamelCase types/builtins."""
    return bool(
        _STRICT_LOWER_SNAKE_IDENT_RE.fullmatch(tok)
        or _STRICT_UPPER_SNAKE_IDENT_RE.fullmatch(tok)
        or tok in _ALLOWED_CAMELCASE_CODE_IDENTS
    )


def find_line_comment_start(text: str, line_start: int, line_end: int) -> int:
    """Return index of first unquoted `#` or non-URL `//` comment marker in `text[line_start:line_end]`, else -1."""
    in_quote = ""
    escape = False
    i = line_start
    while i < line_end:
        ch = text[i]
        if in_quote:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == in_quote:
                in_quote = ""
        else:
            if ch == "#":
                return i
            if ch == "/" and i + 1 < line_end and text[i + 1] == "/":
                if i == line_start or text[i - 1] != ":":
                    return i
            elif ch in ('"', "'"):
                in_quote = ch
        i += 1
    return -1


def _is_strict_identifier_call(val: str, trailing_char: str) -> bool:
    """Linear O(N) verifier for strict identifier-only function/method calls."""
    n = len(val)
    if n < 2 or "(" not in val or not _is_ident_start(val[0]):
        return False

    i = 0
    depth = 0
    call_frame_stack: list[bool] = []
    seen_lparen = False
    has_dot = False
    has_kwarg_eq = False
    has_private_callee = False
    has_arg_ident = False
    root_callee = ""
    prev_kind = "START"
    prev_ident = ""
    prev_was_bare_arg_ident = False

    while i < n:
        ch = val[i]
        if _is_ident_start(ch):
            if prev_kind not in ("START", "DOT", "LPAREN", "EQ", "COMMA"):
                return False
            start = i
            i += 1
            while i < n and _is_ident_char(val[i]):
                i += 1
            tok = val[start:i]
            if not _is_strict_code_ident(tok):
                return False
            if prev_kind == "START":
                root_callee = tok
            if depth > 0:
                has_arg_ident = True
            prev_was_bare_arg_ident = depth > 0 and prev_kind in ("LPAREN", "COMMA")
            prev_ident = tok
            prev_kind = "IDENT"
        elif ch == ".":
            if prev_kind not in ("IDENT", "RPAREN"):
                return False
            has_dot = True
            prev_was_bare_arg_ident = False
            prev_kind = "DOT"
            i += 1
        elif ch == "(":
            if prev_kind == "IDENT":
                if prev_ident.startswith("_"):
                    has_private_callee = True
                call_frame_stack.append(True)
            elif prev_kind in ("LPAREN", "EQ", "COMMA"):
                if depth == 0:
                    return False
                call_frame_stack.append(False)
            else:
                return False
            depth += 1
            seen_lparen = True
            prev_was_bare_arg_ident = False
            prev_kind = "LPAREN"
            i += 1
        elif ch == ")":
            if depth <= 0 or prev_kind not in ("IDENT", "LPAREN", "RPAREN"):
                return False
            depth -= 1
            call_frame_stack.pop()
            prev_was_bare_arg_ident = False
            prev_kind = "RPAREN"
            i += 1
        elif ch == "=":
            if (
                depth <= 0
                or not call_frame_stack[-1]
                or prev_kind != "IDENT"
                or not prev_was_bare_arg_ident
            ):
                return False
            has_kwarg_eq = True
            prev_was_bare_arg_ident = False
            prev_kind = "EQ"
            i += 1
        elif ch == ",":
            if depth <= 0 or prev_kind not in ("IDENT", "RPAREN"):
                return False
            prev_was_bare_arg_ident = False
            prev_kind = "COMMA"
            i += 1
        else:
            return False

    if not seen_lparen or prev_kind in ("DOT", "COMMA"):
        return False
    if prev_kind == "EQ":
        if depth <= 0 or trailing_char not in ('"', "'"):
            return False
    elif depth > 0:
        if prev_kind == "LPAREN":
            if trailing_char not in _OPEN_DELIM_AFTER_OPEN_TRAILING_CHARS:
                return False
        else:
            if trailing_char not in _OPEN_DELIM_AFTER_ATOM_TRAILING_CHARS:
                return False

    private_call_ok = has_private_callee and (
        has_arg_ident
        or has_dot
        or (depth > 0 and prev_kind == "LPAREN" and trailing_char in ("\n", "\r"))
    )
    return (
        has_dot
        or has_kwarg_eq
        or private_call_ok
        or (root_callee in _CODE_EXPR_ROOTS)
        or (root_callee in _KNOWN_BUILTIN_CALLS and has_arg_ident)
    )


def _is_strict_subscript_expr(val: str, trailing_char: str) -> bool:
    """Linear O(N) verifier for strict identifier-only subscript & generic type expressions."""
    n = len(val)
    if n < 2 or "[" not in val or not _is_ident_start(val[0]):
        return False

    i = 0
    depth = 0
    seen_lbrack = False
    root_ident = ""
    prev_kind = "START"

    while i < n:
        ch = val[i]
        if _is_ident_start(ch):
            if prev_kind not in ("START", "DOT", "LBRACK", "COMMA"):
                return False
            start = i
            i += 1
            while i < n and _is_ident_char(val[i]):
                i += 1
            tok = val[start:i]
            if not _is_strict_code_ident(tok):
                return False
            if prev_kind == "START":
                root_ident = tok
            prev_kind = "IDENT"
        elif ch == ".":
            if prev_kind not in ("IDENT", "RBRACK"):
                return False
            prev_kind = "DOT"
            i += 1
        elif ch == "[":
            if prev_kind not in ("IDENT", "RBRACK", "LBRACK", "COMMA"):
                return False
            if prev_kind in ("LBRACK", "COMMA") and depth == 0:
                return False
            depth += 1
            seen_lbrack = True
            prev_kind = "LBRACK"
            i += 1
        elif ch == "]":
            if depth <= 0 or prev_kind not in ("IDENT", "RBRACK"):
                return False
            depth -= 1
            prev_kind = "RBRACK"
            i += 1
        elif ch == ",":
            if depth <= 0 or prev_kind not in ("IDENT", "RBRACK"):
                return False
            prev_kind = "COMMA"
            i += 1
        else:
            return False

    if not seen_lbrack or prev_kind in ("DOT", "COMMA"):
        return False
    if depth > 0:
        if prev_kind == "LBRACK":
            if trailing_char not in _OPEN_DELIM_AFTER_OPEN_TRAILING_CHARS:
                return False
        else:
            if trailing_char not in _OPEN_DELIM_AFTER_ATOM_TRAILING_CHARS:
                return False

    return (
        (prev_kind == "LBRACK" and trailing_char in ('"', "'"))
        or (root_ident in _KNOWN_GENERIC_TYPES)
        or (root_ident in _CODE_EXPR_ROOTS)
    )


def is_non_secret_code_expr(
    key_name: str,
    val: str,
    *,
    trailing_char: str = "",
    preserve_code_syntax: bool = False,
) -> bool:
    """Return True if an UNQUOTED labeled value is a provably non-secret code expression.

    Security invariants:
    - Callers MUST only invoke this for unquoted values (quoted secrets are always redacted).
    - Always returns False immediately if `val` contains any canonical provider secret token.
    - When `preserve_code_syntax=False` (default for chat, Markdown, vault notes, `.env`,
      `.ini`, `.yaml`, `.toml`, `.json`, `.txt`), allows ONLY `$VAR` / `${VAR}` shell
      interpolations and known code-root expressions (`os.environ.get(`, `settings.x`, `config[`).
    - When `preserve_code_syntax=True` (strictly real source-code files such as `.py`, `.ts`,
      `.js`, `.go`, `.rs`), additionally allows strict identifier-only calls, subscripts /
      generic type annotations, dotted tuple elements, f-string `{IDENT}` interpolations,
      and self-referential compound identifier echoes (`api_key=api_key`), while rejecting
      all password symbols, arbitrary mixed-case/CamelCase password tokens, unclosed EOF/EOL
      calls, and digit-leading literals in O(N) linear time.
    """
    if not val or has_provider_secret(val):
        return False

    # (a-1) Shell variable interpolations: `$VAR`, `${VAR}` (including `${VAR` before `}`).
    if val[0] == "$":
        if _ENV_VAR_INTERP_RE.fullmatch(val):
            return True
        if val.startswith("${") and trailing_char == "}" and _ENV_VAR_INTERP_RE.fullmatch(val + "}"):
            return True
        return False

    # (c-1) Known code-root expressions (`os.environ.get(`, `settings.db_password`, `config[`).
    if _KNOWN_CODE_ROOT_EXPR_RE.fullmatch(val):
        return True

    if not preserve_code_syntax:
        return False

    # (a-2) Source-code f-string/format identifier interpolations: `{IDENT}` / `{IDENT.ATTR}`
    # ONLY when immediately closed by `}` and every identifier segment passes strict lexical gate.
    if val[0] == "{":
        inner = val[1:]
        return (
            trailing_char == "}"
            and bool(_DOTTED_IDENT_RE.fullmatch(inner))
            and all(_is_strict_code_ident(seg) for seg in inner.split("."))
        )

    # (f) Tuple element starting with `(`: `(st_dir.st_dev, st_dir.st_ino)`.
    if val[0] == "(":
        if trailing_char not in _TUPLE_TRAILING_CHARS or not _TUPLE_ATTR_START_RE.fullmatch(val):
            return False
        inner = val.lstrip("(")
        return all(_is_strict_code_ident(seg) for seg in inner.split("."))

    # (b) Self-referential compound identifier echo (`api_key=api_key`, `"client_secret": client_secret`).
    # Requires `_` or `-` in the normalized key name so bare `password=password` stays redacted.
    if _IDENT_RE.fullmatch(val):
        if not _is_strict_code_ident(val):
            return False
        raw_key = key_name.strip().strip("\"'")
        norm_key = raw_key.lstrip("_").replace("-", "_").lower()
        if "_" in norm_key:
            val_low = val.lower()
            if val_low == norm_key or val_low == raw_key.replace("-", "_").lower():
                return True
        return False

    # (d) Strict identifier-only function/method calls (`callee(args)`).
    if "(" in val:
        return _is_strict_identifier_call(val, trailing_char)

    # (e) Subscript / generic type expressions (`token_map["..."]`, `dict[tuple[str`, `list[str]`).
    if "[" in val:
        return _is_strict_subscript_expr(val, trailing_char)

    return False


def _has_hard_strict_secrets(text: str) -> bool:
    return bool(
        _PEM_RE.search(text)
        or has_provider_secret(text)
        or _SSN_RE.search(text)
        or _BSN_LABELED_RE.search(text)
        or has_valid_iban(text)
    )


def classify_sensitivity(envelope: RequestEnvelope) -> SensitivityLevel:
    """Deterministic, fail-closed sensitivity classifier.

    Hard secrets / validated national IDs / IBANs always force `STRICT` and cannot be
    downgraded by an explicit lower hint. Otherwise an explicit `envelope.sensitivity`
    is honored; when omitted, domain and identifier heuristics classify deterministically.
    """
    text = envelope.combined_text()
    if _has_hard_strict_secrets(text):
        return SensitivityLevel.STRICT

    if envelope.sensitivity is not None:
        return envelope.sensitivity

    if _STRICT_DOMAIN_RE.search(text):
        return SensitivityLevel.STRICT
    if envelope.multi_domain_context or _HIGH_DOMAIN_RE.search(text):
        return SensitivityLevel.HIGH
    if (
        envelope.identifier_heavy
        or _MEDIUM_DOMAIN_RE.search(text)
        or _EMAIL_RE.search(text)
        or _PHONE_RE.search(text)
    ):
        return SensitivityLevel.MEDIUM
    return SensitivityLevel.LOW


def _fits_schema_exec(envelope: RequestEnvelope) -> bool:
    if envelope.task_shape in ("structured_data", "template_fill"):
        return True
    return envelope.has_structured_data and envelope.is_declarative_task


def _fits_safe_frontier_schema_exec(envelope: RequestEnvelope) -> bool:
    if envelope.task_shape in ("structured_data", "template_fill"):
        return True
    return envelope.has_structured_data or envelope.is_declarative_task


def _estimate_tokens_for_envelope(
    envelope: RequestEnvelope, availability: TierAvailability
) -> tuple[int, int]:
    if availability.estimated_input_tokens is not None:
        in_tok = availability.estimated_input_tokens
    else:
        text_len = len(envelope.combined_text())
        in_tok = max(256, (text_len + 3) // 4) if text_len else _DEFAULT_INPUT_TOKENS
    if availability.estimated_output_tokens is not None:
        out_tok = availability.estimated_output_tokens
    elif envelope.budget is not None and envelope.budget.max_output_tokens is not None:
        out_tok = envelope.budget.max_output_tokens
    else:
        out_tok = _DEFAULT_OUTPUT_TOKENS
    return in_tok, out_tok


class PrivacyRouter:
    """Holistic Tiered Privacy-Intelligence Router enforcing fail-closed guarantees."""

    def __init__(self, *, spend_guard: SpendGuard | None = None) -> None:
        self._default_spend_guard = spend_guard

    def _shared_spend_guard(self, availability: TierAvailability) -> SpendGuard | None:
        if availability.spend_guard is not None:
            return availability.spend_guard
        return self._default_spend_guard

    def _effective_budget(
        self, envelope: RequestEnvelope, availability: TierAvailability
    ) -> SpendBudget | None:
        guard = self._shared_spend_guard(availability)
        if guard is not None and envelope.budget is not None:
            return guard.budget.stricter(envelope.budget)
        if guard is not None:
            return guard.budget
        return envelope.budget

    def _is_paid_schema_model(self, availability: TierAvailability) -> bool:
        schema_model = availability.schema_exec_model
        if schema_model in availability.pricing:
            return True
        shared_guard = self._shared_spend_guard(availability)
        if shared_guard is not None:
            try:
                shared_guard.get_pricing(schema_model)
                return True
            except UnknownPricingError:
                pass
        return schema_model not in ("schema-local", availability.local_model)

    def _check_schema_exec_cost(
        self,
        *,
        envelope: RequestEnvelope,
        availability: TierAvailability,
        reserve: bool = False,
    ) -> tuple[float, Reservation | None]:
        if not self._is_paid_schema_model(availability):
            return 0.0, None
        return self._check_remote_cost(
            envelope=envelope,
            availability=availability,
            model=availability.schema_exec_model,
            attempts=1,
            parallel_calls=1,
            reserve=reserve,
        )

    def _check_remote_cost(
        self,
        *,
        envelope: RequestEnvelope,
        availability: TierAvailability,
        model: str,
        attempts: int,
        parallel_calls: int,
        reserve: bool = False,
    ) -> tuple[float, Reservation | None]:
        """Verify pricing & budget for a paid external tier; fail closed on unknown pricing.

        Never defaults unknown pricing to `$0`. When `reserve=True`, atomically reserves
        worst-case spend on the active `SpendGuard` to prevent TOCTOU races.
        """
        in_tok, out_tok = _estimate_tokens_for_envelope(envelope, availability)
        shared_guard = self._shared_spend_guard(availability)
        if shared_guard is not None:
            if reserve:
                res = shared_guard.reserve(
                    model,
                    in_tok,
                    out_tok,
                    attempts=attempts,
                    parallel_calls=parallel_calls,
                    budget_override=envelope.budget,
                )
                return res.reserved_usd, res
            est = shared_guard.check_can_afford(
                model,
                in_tok,
                out_tok,
                attempts=attempts,
                parallel_calls=parallel_calls,
                budget_override=envelope.budget,
            )
            return est, None

        pricing = availability.pricing.get(model)
        if pricing is None:
            raise UnknownPricingError(
                f"No pricing registered for paid external model {model!r}; "
                f"failing closed instead of assuming $0."
            )

        if envelope.budget is not None:
            req_guard = SpendGuard(envelope.budget, pricing={model: pricing})
            if reserve:
                res = req_guard.reserve(
                    model,
                    in_tok,
                    out_tok,
                    attempts=attempts,
                    parallel_calls=parallel_calls,
                )
                return res.reserved_usd, res
            est = req_guard.check_can_afford(
                model,
                in_tok,
                out_tok,
                attempts=attempts,
                parallel_calls=parallel_calls,
            )
            return est, None

        est_dec = (
            (
                Decimal(in_tok) * Decimal(str(pricing.input_usd_per_1m))
                + Decimal(out_tok) * Decimal(str(pricing.output_usd_per_1m))
            )
            / Decimal(1_000_000)
        ) * Decimal(attempts) * Decimal(parallel_calls)
        est = float(est_dec)
        if Decimal(str(est)) < est_dec:
            est = math.nextafter(est, math.inf)
        if reserve:
            single_guard = SpendGuard(
                SpendBudget(
                    max_cost_usd=est,
                    max_attempts=attempts,
                    max_parallel_calls=parallel_calls,
                ),
                pricing={model: pricing},
            )
            res = single_guard.reserve(
                model,
                in_tok,
                out_tok,
                attempts=attempts,
                parallel_calls=parallel_calls,
            )
            return res.reserved_usd, res
        return est, None

    def route(
        self,
        envelope: RequestEnvelope,
        availability: TierAvailability | None = None,
        *,
        reserve: bool = False,
    ) -> RoutingDecision:
        """Select the safest tier meeting the request preset, sensitivity, and availability.

        When `reserve=True`, atomically pre-reserves worst-case spend on the active
        `SpendGuard` for paid external tiers and attaches the `SpendReservation` to
        `RoutingDecision.reservation`.
        """
        if not isinstance(envelope, RequestEnvelope):
            raise ContractValidationError("envelope must be a RequestEnvelope instance.")
        if not isinstance(reserve, bool):
            raise ContractValidationError("reserve must be a bool.")
        avail = availability if availability is not None else TierAvailability()
        if not isinstance(avail, TierAvailability):
            raise ContractValidationError("availability must be a TierAvailability instance or None.")

        preset = normalize_preset(envelope.preset)
        sensitivity = classify_sensitivity(envelope)

        if preset == Preset.LOCAL:
            return self._route_local(envelope, avail, sensitivity)
        if preset == Preset.SAFE_FRONTIER:
            return self._route_safe_frontier(envelope, avail, sensitivity, reserve=reserve)
        return self._route_auto(envelope, avail, sensitivity, reserve=reserve)

    def route_and_reserve(
        self,
        envelope: RequestEnvelope,
        availability: TierAvailability | None = None,
    ) -> RoutingDecision:
        """Atomically route and pre-reserve worst-case spend for paid external tiers."""
        return self.route(envelope, availability, reserve=True)

    def _route_local(
        self,
        envelope: RequestEnvelope,
        avail: TierAvailability,
        sensitivity: SensitivityLevel,
    ) -> RoutingDecision:
        forced_fallback = enforce_local_fallback_policy(
            "none", is_local_only=True, sensitivity=sensitivity
        )
        blocked: dict[str, str] = {}

        if _fits_schema_exec(envelope) and avail.schema_exec_available:
            local_schema_model = (
                "schema-local" if self._is_paid_schema_model(avail) else avail.schema_exec_model
            )
            return RoutingDecision(
                tier=Tier.TIER_0_SCHEMA_EXEC,
                preset=Preset.LOCAL,
                reason="Structured data and declarative task matched Tier 0 local schema execution.",
                leaves_machine_summary="Zero bytes leave this machine; declarative execution runs strictly locally.",
                fallback_policy=forced_fallback,
                estimated_max_cost_usd=0.0,
                detected_sensitivity=sensitivity,
                trust_guarantee=TrustGuarantee.LOCAL_ZERO_EGRESS,
                selected_model=local_schema_model,
                blocked_tiers=blocked,
            )

        if avail.local_available:
            return RoutingDecision(
                tier=Tier.TIER_1_LOCAL,
                preset=Preset.LOCAL,
                reason="Local preset routes strictly to on-device model inference with fallback='none'.",
                leaves_machine_summary="Zero bytes leave local hardware (on-device inference only; fallback=none).",
                fallback_policy=forced_fallback,
                estimated_max_cost_usd=0.0,
                detected_sensitivity=sensitivity,
                trust_guarantee=TrustGuarantee.LOCAL_ZERO_EGRESS,
                selected_model=avail.local_model,
                blocked_tiers=blocked,
            )

        raise LocalUnavailableError(
            "Local preset requested but local inference is unavailable; failing closed with fallback='none' "
            "(silent cloud escalation is forbidden)."
        )

    def _route_safe_frontier(
        self,
        envelope: RequestEnvelope,
        avail: TierAvailability,
        sensitivity: SensitivityLevel,
        *,
        origin_preset: Preset = Preset.SAFE_FRONTIER,
        reserve: bool = False,
    ) -> RoutingDecision:
        blocked: dict[str, str] = {}

        if _fits_safe_frontier_schema_exec(envelope) and avail.schema_exec_available:
            schema_model = avail.schema_exec_model
            est_cost, res = self._check_schema_exec_cost(
                envelope=envelope,
                availability=avail,
                reserve=reserve,
            )
            try:
                return RoutingDecision(
                    tier=Tier.TIER_0_SCHEMA_EXEC,
                    preset=origin_preset,
                    reason="Structured table or declarative rubric/template task handled via Tier 0 schema execution.",
                    leaves_machine_summary=(
                        "Only scrubbed schema, scrubbed task, and synthetic dummy rows may leave this machine; "
                        "zero real rows leave and execution results stay strictly local."
                    ),
                    fallback_policy=FORCED_LOCAL_FALLBACK,
                    estimated_max_cost_usd=est_cost,
                    detected_sensitivity=sensitivity,
                    trust_guarantee=TrustGuarantee.SCHEMA_ONLY_EGRESS,
                    selected_model=schema_model,
                    blocked_tiers=blocked,
                    reservation=res,
                )
            except Exception:
                if res is not None and res.status == "reserved":
                    res.release()
                raise

        eff_budget = self._effective_budget(envelope, avail)
        planned_attempts = (
            (
                eff_budget.max_attempts
                if eff_budget.max_attempts is not None
                else 1 + eff_budget.max_retries
            )
            if eff_budget is not None
            else 2
        )

        if avail.frontier_available:
            airlock_model = envelope.preferred_model or avail.airlock_model
            est_cost, res = self._check_remote_cost(
                envelope=envelope,
                availability=avail,
                model=airlock_model,
                attempts=planned_attempts,
                parallel_calls=1,
                reserve=reserve,
            )
            try:
                return RoutingDecision(
                    tier=Tier.TIER_3A_AIRLOCK,
                    preset=origin_preset,
                    reason=(
                        f"Local Airlock selected for {sensitivity.value} sensitivity frontier task."
                    ),
                    leaves_machine_summary=(
                        f"Reversibly pseudonymized prompt (identifiers masked, secrets hard-redacted) sent to "
                        f"frontier model ({airlock_model}); original values remain in local session vault."
                    ),
                    fallback_policy=FORCED_LOCAL_FALLBACK,
                    estimated_max_cost_usd=est_cost,
                    detected_sensitivity=sensitivity,
                    trust_guarantee=TrustGuarantee.PSEUDONYMIZED_FRONTIER,
                    selected_model=airlock_model,
                    blocked_tiers=blocked,
                    reservation=res,
                )
            except Exception:
                if res is not None and res.status == "reserved":
                    res.release()
                raise

        raise EgressBlockedError("safe-frontier failed closed: frontier backend is unavailable.")

    def _route_auto(
        self,
        envelope: RequestEnvelope,
        avail: TierAvailability,
        sensitivity: SensitivityLevel,
        *,
        reserve: bool = False,
    ) -> RoutingDecision:
        blocked: dict[str, str] = {}
        local_fallback = enforce_local_fallback_policy("none", is_local_only=True)

        # 1. Safest and cheapest: Tier 0 schema_exec for structured/declarative tasks.
        if _fits_schema_exec(envelope) and avail.schema_exec_available:
            est_cost, res = self._check_schema_exec_cost(
                envelope=envelope,
                availability=avail,
                reserve=reserve,
            )
            try:
                return RoutingDecision(
                    tier=Tier.TIER_0_SCHEMA_EXEC,
                    preset=Preset.AUTO,
                    reason="Auto router selected Tier 0 schema execution for structured declarative task.",
                    leaves_machine_summary=(
                        "Zero real rows leave this machine; only scrubbed schema/task may leave if needed "
                        "and execution results remain strictly local."
                    ),
                    fallback_policy=local_fallback,
                    estimated_max_cost_usd=est_cost,
                    detected_sensitivity=sensitivity,
                    trust_guarantee=TrustGuarantee.SCHEMA_ONLY_EGRESS,
                    selected_model=avail.schema_exec_model,
                    blocked_tiers=blocked,
                    reservation=res,
                )
            except Exception:
                if res is not None and res.status == "reserved":
                    res.release()
                raise

        # 2. If frontier intelligence is explicitly needed, route through safe-frontier protections.
        if envelope.needs_frontier_intelligence:
            try:
                return self._route_safe_frontier(
                    envelope, avail, sensitivity, origin_preset=Preset.AUTO, reserve=reserve
                )
            except EgressBlockedError as exc:
                blocked["safe_frontier"] = str(exc)
                if avail.local_available:
                    return RoutingDecision(
                        tier=Tier.TIER_1_LOCAL,
                        preset=Preset.AUTO,
                        reason="Safe frontier tier unavailable; falling back safely to zero-egress local Tier 1.",
                        leaves_machine_summary="Zero bytes leave local hardware (on-device fallback; fallback=none).",
                        fallback_policy=local_fallback,
                        estimated_max_cost_usd=0.0,
                        detected_sensitivity=sensitivity,
                        trust_guarantee=TrustGuarantee.LOCAL_ZERO_EGRESS,
                        selected_model=avail.local_model,
                        blocked_tiers=blocked,
                    )
                raise

        # 3. Prefer zero-egress Tier 1 local when available and meeting latency constraints.
        latency_ok = (
            envelope.max_latency_ms is None
            or avail.local_fast
            or envelope.max_latency_ms >= 25_000
        )
        if avail.local_available and latency_ok:
            return RoutingDecision(
                tier=Tier.TIER_1_LOCAL,
                preset=Preset.AUTO,
                reason="Auto router selected zero-egress Tier 1 local model meeting latency and quality needs.",
                leaves_machine_summary="Zero bytes leave local hardware (on-device inference only; fallback=none).",
                fallback_policy=local_fallback,
                estimated_max_cost_usd=0.0,
                detected_sensitivity=sensitivity,
                trust_guarantee=TrustGuarantee.LOCAL_ZERO_EGRESS,
                selected_model=avail.local_model,
                blocked_tiers=blocked,
            )
        if not avail.local_available:
            blocked[Tier.TIER_1_LOCAL.value] = "Local model unavailable."
        elif not latency_ok:
            blocked[Tier.TIER_1_LOCAL.value] = (
                f"Local model is not fast enough for max_latency_ms={envelope.max_latency_ms}."
            )

        # 4. Safe frontier via Tier 3A Local Airlock (subject to pricing & SpendGuard).
        last_spend_error: SpendError | None = None
        try:
            return self._route_safe_frontier(
                envelope, avail, sensitivity, origin_preset=Preset.AUTO, reserve=reserve
            )
        except SpendError as exc:
            last_spend_error = exc
            blocked["safe_frontier"] = str(exc)
        except EgressBlockedError as exc:
            blocked["safe_frontier"] = str(exc)

        # 5. If local is available (even if slower than requested), prefer local over failing or unsafe cloud.
        if avail.local_available:
            return RoutingDecision(
                tier=Tier.TIER_1_LOCAL,
                preset=Preset.AUTO,
                reason="Remote private tiers unavailable; auto router preserved privacy via Tier 1 local model.",
                leaves_machine_summary="Zero bytes leave local hardware (on-device inference; fallback=none).",
                fallback_policy=local_fallback,
                estimated_max_cost_usd=0.0,
                detected_sensitivity=sensitivity,
                trust_guarantee=TrustGuarantee.LOCAL_ZERO_EGRESS,
                selected_model=avail.local_model,
                blocked_tiers=blocked,
            )

        if last_spend_error is not None:
            raise last_spend_error
        raise EgressBlockedError(
            f"Auto router failed closed: no safe tier available for sensitivity={sensitivity.value}: {blocked}"
        )


# ---------------------------------------------------------------------------
# Frontmatter Parsing & Calibrated Note Sensitivity Helpers
# ---------------------------------------------------------------------------

_STRICT_FOLDER_TOKENS: frozenset[str] = frozenset({
    "health", "medical", "clinical", "therapy", "diary", "journal",
    "private", "hr", "payroll", "tax", "taxes", "secrets", "secret", "credentials",
    "finance", "finances", "financial", "accounting", "bookkeeping", "boekhouding",
    "belasting", "banking", "invoices", "facturen",
})
_PATH_SPLIT_RE = re.compile(r"[^0-9a-z]+")

_HARD_STRICT_KEY_OR_TOKEN_RE = re.compile(
    r"(?:"
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
    r"|(?<![A-Za-z0-9_-])(?:"
    r"gh[pousr]_[A-Za-z0-9_]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[bapser]-[A-Za-z0-9-]{10,}"
    r"|sk-(?:ant-|proj-|live-|test-|svcacct-)[A-Za-z0-9_-]{16,}"
    r"|AIza[0-9A-Za-z_-]{30,}"
    r"|A(?:KIA|SIA)[0-9A-Z]{16}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r")(?![A-Za-z0-9_-])"
    r")"
)
_HARD_STRICT_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_HARD_STRICT_BSN_RE = _BSN_LABELED_RE
_CARD_CANDIDATE_SIMPLE_RE = re.compile(
    r"(?<![A-Za-z0-9._/#-])((?:\d[ -]?){13,18}\d)(?![A-Za-z0-9_/-])"
)
_HARD_CLINICAL_BIOMARKER_OR_DOSAGE_RE = re.compile(
    r"(?:"
    r"\b(?:ferritin|hba1c|a1c|creatinine|egfr|anti-dsdna|"
    r"blood\s+panel|blood\s*work|bloedonderzoek|biopsy)\b"
    r"|\b\d+(?:[.,]\d+)?[ \t]*(?:mg/dl|mmol/l|mmol/mol|iu/ml|iu/l|"
    r"u/l|ng/ml|pg/ml|g/dl|ml/min|meq/l|mmhg|spo2)\b"
    r"|\bspo2[ \t:=]{1,4}\d{2,3}%?"
    r"|\binsuline?\b[^.\n]{0,20}\b\d+(?:[.,]\d+)?[ \t]*(?:u|units?|ie|eenheden)\b"
    r"|\b\d+(?:[.,]\d+)?[ \t]*(?:u|units?|ie|eenheden)\b[^.\n]{0,20}\binsuline?\b"
    r")",
    re.IGNORECASE,
)
_BARE_DOSAGE_AMOUNT_RE = re.compile(
    r"\b\d+(?:[.,]\d+)?[ \t]*(?:mg|mcg|µg|ug|iu|mmol)\b(?![ \t]*/)",
    re.IGNORECASE,
)
_PERSONAL_DOSING_CONTEXT_RE = re.compile(
    r"\b(?:my\s+(?:dose|dosage|prescription|medication|meds|blood\s*work|lab\s+results?)|"
    r"mijn\s+(?:dosering|dosis|recept|medicatie|bloedonderzoek|labuitslag(?:en)?|insuline))\b",
    re.IGNORECASE,
)
_LAB_RESULTS_CONTEXT_RE = re.compile(
    r"\b(?:lab\s+results?|labuitslag(?:en)?)\b",
    re.IGNORECASE,
)
_CLINICAL_DOMAIN_TERM_RE = re.compile(
    r"\b(?:lab\s+results?|pathology|oncology|psychiatric)\b",
    re.IGNORECASE,
)
_B2B_HEALTH_IT_STRONG_RE = re.compile(
    r"\b(?:fhir|hl7|opentelemetry|api|endpoint|adapter|protocol|specification|specificatie(?:s)?|"
    r"schema|gateway|connector|platform|governance|architecture|architectuur|workflow|"
    r"standard|standards|integration|interoperability|interoperabiliteit|infrastructure|deployment|"
    r"benchmark|dataset|pipeline|use\s+cases?|user\s+testing|system\s+boundary|"
    r"home\s+monitoring|interaction\s+patterns?|"
    r"afstemming|werkgroep(?:en)?|migratie|convergentie|"
    r"kader(?:s)?|pilots?|beproeving(?:en)?|beleid|"
    r"koppeling(?:en)?|informatiestandaard(?:en)?|gegevensuitwisseling|stelsel|"
    r"leverancier(?:s)?|beheer|implementatie(?:s)?|standaard(?:en)?|richtlijn(?:en)?|"
    r"snomed|loinc|ehds|ihe|zibs?|pzp|epd|pgo|bgz|wegiz|"
    r"nen[\s-]?\d{4}|npr[\s-]?\d{4}|iso[\s-]?\d{4,5})\b",
    re.IGNORECASE,
)
# Unambiguously personal/private Dutch body indicators (ALWAYS STRICT).
_STRICT_DUTCH_HARD_BODY_RE = re.compile(
    r"(?:"
    r"\b(?:bloedonderzoek|belastingaangifte|belastingdienst|salarisstrook|loonstrook|"
    r"dagboek|paspoort)\b"
    r"|\bmijn\s+(?:huisarts|ziekenhuis|diagnose|recept|bloedonderzoek|"
    r"gezondheidsdossier|medisch\s+dossier|behandeling|labuitslag(?:en)?|"
    r"uitslag(?:en)?|medicatie|therapie|belasting(?:en)?|salaris|boekhouding)\b"
    r")",
    re.IGNORECASE,
)
_STRICT_DUTCH_BLOOD_RE = re.compile(
    r"(?:\bbloedonderzoek\b|\bmijn\s+bloedonderzoek\b)",
    re.IGNORECASE,
)
_STRICT_DUTCH_CLINICAL_RE = re.compile(
    r"(?:"
    r"\bmijn\s+(?:gezondheidsdossier|medisch\s+dossier|behandeling|diagnose|"
    r"huisarts|ziekenhuis|recept|medicatie|therapie|labuitslag(?:en)?|uitslag(?:en)?|insuline)\b"
    r"|\bafspraak\s+(?:bij\s+de\s+huisarts|in\s+het\s+ziekenhuis)\b"
    r")",
    re.IGNORECASE,
)
_STRICT_DUTCH_TAX_RE = re.compile(
    r"(?:"
    r"\b(?:belastingaangifte|belastingdienst|btw[\s-]+aangifte|"
    r"omzetbelasting|inkomstenbelasting|vennootschapsbelasting|"
    r"loonheffing(?:en)?|loonstrook(?:je)?|salarisstrook(?:je)?|"
    r"jaarrekening(?:en)?|bankafschrift(?:en)?|declaratieoverzicht(?:en)?|"
    r"voorlopige\s+aanslag|definitieve\s+aanslag|aanslag\s+inkomstenbelasting|"
    r"vpb[\s-]+aangifte|ib[\s-]+aangifte|fiscaal\s+jaaroverzicht|"
    r"vermogensbelasting|dividendbelasting|jaaropga(?:ve|af))\b"
    r"|\bmijn\s+(?:belasting(?:en)?|salaris|boekhouding|facturen|inkomen)\b"
    r")",
    re.IGNORECASE,
)
_STRICT_ENGLISH_TAX_FINANCE_RE = re.compile(
    r"(?:"
    r"\b(?:tax\s+returns?|tax\s+filings?|vat\s+returns?|tax\s+assessments?|"
    r"pay\s*stubs?|pay\s*slips?|payroll\s+registers?|bank\s+statements?)\b"
    r"|\bform\s+(?:w-?2|1099(?:-[a-z]{1,4})?)\b"
    r"|\b(?:w-?2|1099(?:-[a-z]{1,4})?)\s+(?:tax\s+)?forms?\b"
    r"|\b(?:tax\s+forms?|irs\s+form)\s+(?:w-?2|1099(?:-[a-z]{1,4})?)\b"
    r"|\b(?:my|our)\s+(?:w-?2|1099(?:-[a-z]{1,4})?)\b"
    r")",
    re.IGNORECASE,
)
_FINANCE_OVERVIEW_PHRASE_RE = re.compile(
    r"\bfinancial\s+(?:overview|forecast)\b",
    re.IGNORECASE,
)
_FINANCE_STATEMENT_PHRASE_RE = re.compile(
    r"\b(?:income\s+statements?|balance\s+sheets?|profit\s+and\s+loss|net\s+worth)\b",
    re.IGNORECASE,
)
_FINANCE_PERSONAL_COMPANY_CTX_RE = re.compile(
    r"(?:"
    r"\b(?:holding|bv|llc|inc|personal|net\s+worth|tax|taxes|vat|btw|"
    r"revenue|expenses?|invoices?|facturen|dividend|payroll|salary|salaris|"
    r"bookkeeping|boekhouding|accountant|cash\s*flow|profit|margin|bank\s+account)\b"
    r"|\b(?:b\.v\.|inc\.)(?![A-Za-z0-9])"
    r")",
    re.IGNORECASE,
)
_FINANCE_STATEMENT_OWNER_CTX_RE = re.compile(
    r"(?:"
    r"\b(?:holding|bv|llc|inc|personal|tax|taxes|vat|btw|"
    r"revenue|expenses?|invoices?|facturen|dividend|payroll|salary|salaris|"
    r"bookkeeping|boekhouding|accountant|bank\s+account)\b"
    r"|\b(?:my|our|mijn|onze)\s+(?:income\s+statements?|balance\s+sheets?|profit\s+and\s+loss|net\s+worth)\b"
    r"|\b(?:b\.v\.|inc\.)(?![A-Za-z0-9])"
    r")",
    re.IGNORECASE,
)
_MACRO_PUBLIC_FINANCE_CTX_RE = re.compile(
    r"\b(?:federal\s+reserve|central\s+bank|ecb|monetary\s+policy|money\s+supply|"
    r"sovereign\s+(?:debt|bond)|public\s+finances?|fiscal\s+deficit|gdp|inflation|"
    r"treasury\s+yield|bond\s+spread|oat\s+spread|macroeconomic)\b",
    re.IGNORECASE,
)
_STRICT_DUTCH_LEGAL_RE = re.compile(r"\bpaspoort\b", re.IGNORECASE)
_STRICT_DUTCH_PERSONAL_RE = re.compile(r"\bdagboek\b", re.IGNORECASE)
_PERSONAL_CLINICAL_OUTCOME_RE = re.compile(
    r"(?:"
    r"\b(?:positive\s+for|negative\s+for|tested\s+(?:positive|negative)|"
    r"hepatitis|hiv|positief\s+getest|"
    r"i\s+(?:was\s+diagnosed|have\s+been\s+diagnosed|"
    r"tested\s+(?:positive|negative)|saw\s+(?:the|my)\s+lab\s+results?))\b"
    r"|\bmy\s+(?:doctor'?s|medical)\s+appointment\b"
    r"|\bmy\s+(?:pathology|oncology|psychiatric|biopsy|"
    r"blood\s+(?:test|panel|work)|doctor|gp|physician|"
    r"diagnosis|treatment|medication|prescription|symptoms?|insulin)\b"
    r")",
    re.IGNORECASE,
)
_SOFT_PERSONAL_CLINICAL_RE = re.compile(
    r"(?:"
    r"\b(?:checked|logged\s+into|visited|opened|saw\s+(?:in|on)|from)\s+(?:the\s+|my\s+)?patient\s+portal\b"
    r"|\b(?:my|mijn)\s+(?:patient\s+portal|lab\s+results?|arts)\b"
    r")",
    re.IGNORECASE,
)
_WORK_GOVERNANCE_STRONG_CUE_RE = re.compile(
    r"\b(?:governance|architecture|architectuur|roadmap|sprint|"
    r"poc|adapter|protocol|specification|specificatie(?:s)?|spec|platform|"
    r"integration|interoperability|interoperabiliteit|infrastructure|deployment|pipeline|benchmark|dataset|"
    r"api|endpoint|milestone|stakeholder|backlog|initiative|deliverable|"
    r"vendor|onboarding|compliance|audit|schema|workflow|gateway|connector|"
    r"standard|standards|standaard(?:en)?|richtlijn(?:en)?|fhir|hl7|opentelemetry|"
    r"snomed|loinc|ehds|ihe|zibs?|bgz|wegiz|"
    r"nen[\s-]?\d{4}|npr[\s-]?\d{4}|iso[\s-]?\d{4,5}|"
    r"werkgroep(?:en)?|migratie|convergentie|pilots?|beproeving(?:en)?|"
    r"koppeling(?:en)?|informatiestandaard(?:en)?|gegevensuitwisseling|stelsel|"
    r"leverancier(?:s)?|implementatie(?:s)?)\b",
    re.IGNORECASE,
)
_WORK_GOVERNANCE_CUE_RE = re.compile(
    r"\b(?:planning|governance|architecture|architectuur|roadmap|budget|sprint|meeting|"
    r"proposal|poc|adapter|protocol|specification|specificatie(?:s)?|spec|contract|platform|"
    r"portal|integration|interoperability|interoperabiliteit|infrastructure|deployment|pipeline|benchmark|dataset|"
    r"api|endpoint|milestone|stakeholder|backlog|"
    r"initiative|deliverable|vendor|onboarding|compliance|audit|schema|"
    r"workflow|gateway|connector|standard|standards|norm|standaard(?:en)?|"
    r"richtlijn(?:en)?|fhir|hl7|opentelemetry|snomed|loinc|ehds|ihe|zibs?|pzp|epd|pgo|bgz|wegiz|"
    r"nen[\s-]?\d{4}|npr[\s-]?\d{4}|iso[\s-]?\d{4,5}|"
    r"afstemming|werkgroep(?:en)?|overleg(?:gen)?|migratie|convergentie|"
    r"kader(?:s)?|pilots?|beproeving(?:en)?|beleid|voorstel(?:len)?|"
    r"koppeling(?:en)?|informatiestandaard(?:en)?|gegevensuitwisseling|stelsel|"
    r"leverancier(?:s)?|beheer|implementatie(?:s)?)\b",
    re.IGNORECASE,
)
_B2B_HEALTH_DOMAIN_RE = re.compile(
    r"\b(?:patient|patients|health|healthcare|clinical|medical)\b",
    re.IGNORECASE,
)


def _unquote_yaml_scalar(value: str) -> str:
    s = value.strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        return s[1:-1].strip()
    return s


def _parse_inline_yaml_list(value: str) -> list[str]:
    inner = value.strip()[1:-1].strip()
    if not inner:
        return []
    items: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    for ch in inner:
        if quote is not None:
            if ch == quote:
                quote = None
            else:
                buf.append(ch)
        elif ch in ('"', "'"):
            quote = ch
        elif ch == ",":
            item = "".join(buf).strip()
            if item:
                items.append(_unquote_yaml_scalar(item))
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(_unquote_yaml_scalar(tail))
    return items


def _empty_frontmatter() -> dict[str, Any]:
    return {
        "title": "",
        "tags": [],
        "initiative": "",
        "engine": "",
        "tldr": "",
        "related-notes": [],
        "aliases": [],
        "status": "",
        "sensitivity": "",
    }


def parse_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    """Lightweight stdlib YAML frontmatter parser returning `(metadata, body)`."""
    if not text:
        return _empty_frontmatter(), ""
    cleaned = text.lstrip("\ufeff")
    lines = cleaned.splitlines()
    if not lines or lines[0].strip() != "---":
        return _empty_frontmatter(), cleaned

    end_idx: int | None = None
    for i in range(1, len(lines)):
        if lines[i].strip() in ("---", "..."):
            end_idx = i
            break
    if end_idx is None:
        return _empty_frontmatter(), cleaned

    fm_lines = lines[1:end_idx]
    body = "\n".join(lines[end_idx + 1 :])

    raw_meta: dict[str, Any] = {}
    list_keys = {"tags", "related-notes", "aliases"}
    i = 0
    while i < len(fm_lines):
        line = fm_lines[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        if ":" not in line or line[0].isspace():
            i += 1
            continue
        raw_key, raw_val = line.split(":", 1)
        key = raw_key.strip().lower().replace("_", "-")
        val = raw_val.strip()

        if val in (">", "|", ">-", "|-"):
            block_lines: list[str] = []
            i += 1
            while i < len(fm_lines) and (fm_lines[i].startswith((" ", "\t")) or not fm_lines[i].strip()):
                block_lines.append(fm_lines[i].strip())
                i += 1
            joiner = " " if val.startswith(">") else "\n"
            raw_meta[key] = joiner.join(b for b in block_lines if b).strip()
            continue

        if not val:
            items: list[str] = []
            i += 1
            while i < len(fm_lines):
                sub = fm_lines[i]
                sub_s = sub.strip()
                if not sub_s:
                    i += 1
                    continue
                if sub_s.startswith("- "):
                    item_val = _unquote_yaml_scalar(sub_s[2:].strip())
                    if item_val:
                        items.append(item_val)
                    i += 1
                elif sub.startswith((" ", "\t")):
                    i += 1
                else:
                    break
            raw_meta[key] = items if items or key in list_keys else ""
            continue

        if val.startswith("[") and val.endswith("]") and not val.startswith("[["):
            raw_meta[key] = _parse_inline_yaml_list(val)
        elif key in list_keys:
            if "," in val:
                raw_meta[key] = [_unquote_yaml_scalar(p) for p in val.split(",") if p.strip()]
            else:
                scalar = _unquote_yaml_scalar(val)
                raw_meta[key] = [scalar] if scalar else []
        else:
            raw_meta[key] = _unquote_yaml_scalar(val)
        i += 1

    def _as_list(k: str) -> list[str]:
        v = raw_meta.get(k)
        if isinstance(v, list):
            return [str(x).strip() for x in v if str(x).strip()]
        if isinstance(v, str) and v.strip():
            return [v.strip()]
        return []

    def _as_str(k: str) -> str:
        v = raw_meta.get(k)
        if isinstance(v, list):
            return ", ".join(str(x).strip() for x in v if str(x).strip())
        return str(v).strip() if v is not None else ""

    meta = {
        "title": _as_str("title"),
        "tags": _as_list("tags"),
        "initiative": _as_str("initiative"),
        "engine": _as_str("engine"),
        "tldr": _as_str("tldr"),
        "related-notes": _as_list("related-notes"),
        "aliases": _as_list("aliases"),
        "status": _as_str("status"),
        "sensitivity": _as_str("sensitivity"),
    }
    return meta, body


def _has_luhn_card_number(text: str) -> bool:
    for m in _CARD_CANDIDATE_SIMPLE_RE.finditer(text):
        digits = re.sub(r"[ -]+", "", m.group(1))
        if not (13 <= len(digits) <= 19) or not digits.isdigit() or len(set(digits)) == 1:
            continue
        if digits[0] not in ("3", "4", "5", "6"):
            continue
        total = 0
        for idx, ch in enumerate(reversed(digits)):
            d = int(ch)
            if idx % 2 == 1:
                d *= 2
                if d > 9:
                    d -= 9
            total += d
        if total % 10 == 0:
            return True
    return False


def _has_strong_b2b_work_context(text: str) -> bool:
    """Return True only when text contains >= 2 distinct B2B work/governance cues
    including at least one unambiguous technical or B2B governance term.
    """
    if not text:
        return False
    if not _WORK_GOVERNANCE_STRONG_CUE_RE.search(text):
        return False
    cues = {m.group(0).lower() for m in _WORK_GOVERNANCE_CUE_RE.finditer(text)}
    return len(cues) >= 2


def _has_tax_finance_content(text: str) -> bool:
    """Return True if `text` contains calibrated EN/NL personal or company tax/finance indicators."""
    if _STRICT_DUTCH_TAX_RE.search(text) or _STRICT_ENGLISH_TAX_FINANCE_RE.search(text):
        return True
    if _FINANCE_OVERVIEW_PHRASE_RE.search(text) and _FINANCE_PERSONAL_COMPANY_CTX_RE.search(text):
        return True
    if _FINANCE_STATEMENT_PHRASE_RE.search(text):
        if _FINANCE_STATEMENT_OWNER_CTX_RE.search(text) or not _MACRO_PUBLIC_FINANCE_CTX_RE.search(text):
            return True
    return False


def _detect_hard_strict_reason(text: str, *, rel_path: str = "") -> str | None:
    """Return a canonical metadata-only reason code if `text` has hard strict content, else None.

    NEVER returns raw matched text, substrings, or PII.
    """
    if not text:
        return None
    if _HARD_STRICT_KEY_OR_TOKEN_RE.search(text) or has_sk_secret_token(text):
        return "hard_secret"
    if has_valid_iban(text):
        return "iban"
    if _HARD_STRICT_SSN_RE.search(text) or _HARD_STRICT_BSN_RE.search(text):
        return "national_id"
    if _has_luhn_card_number(text):
        return "payment_card"

    probe = f"{rel_path}\n{text}" if rel_path else text
    b2b_cues: set[str] | None = None

    def _b2b_cue_count() -> int:
        nonlocal b2b_cues
        if b2b_cues is None:
            b2b_cues = {m.group(0).lower() for m in _B2B_HEALTH_IT_STRONG_RE.finditer(probe)}
        return len(b2b_cues)

    if _STRICT_DUTCH_BLOOD_RE.search(text) or _HARD_CLINICAL_BIOMARKER_OR_DOSAGE_RE.search(text):
        return "blood_dosage"
    if _BARE_DOSAGE_AMOUNT_RE.search(text):
        if _PERSONAL_DOSING_CONTEXT_RE.search(text) or (
            _LAB_RESULTS_CONTEXT_RE.search(text) and _b2b_cue_count() < 3
        ):
            return "blood_dosage"

    tax_probe = text
    if rel_path:
        stem = Path(rel_path).stem.replace("_", " ")
        if stem:
            stem_spaced = stem.replace("-", " ")
            if stem_spaced != stem:
                tax_probe = f"{stem}\n{stem_spaced}\n{text}"
            else:
                tax_probe = f"{stem}\n{text}"
    if _has_tax_finance_content(tax_probe):
        return "tax_finance"

    if _STRICT_DUTCH_LEGAL_RE.search(text):
        return "legal_hr"
    if _STRICT_DUTCH_PERSONAL_RE.search(text):
        return "personal_note"
    if _STRICT_DUTCH_CLINICAL_RE.search(text) or _PERSONAL_CLINICAL_OUTCOME_RE.search(text):
        return "clinical_terms"
    if _STRICT_DUTCH_HARD_BODY_RE.search(text):
        return "sensitive_content"
    if _SOFT_PERSONAL_CLINICAL_RE.search(text) or _CLINICAL_DOMAIN_TERM_RE.search(text):
        if _b2b_cue_count() < 3:
            return "clinical_terms"
    return None


def _has_hard_strict_content(text: str, *, rel_path: str = "") -> bool:
    """Return True if text has hard secrets/PII, personal clinical/tax indicators, or clinical dosages."""
    return _detect_hard_strict_reason(text, rel_path=rel_path) is not None


def _is_strict_folder_path(rel_path: str) -> bool:
    if not rel_path:
        return False
    dir_parts = Path(rel_path).parts[:-1]
    for part in dir_parts:
        low = part.lower()
        if low in _STRICT_FOLDER_TOKENS:
            return True
        for tok in _PATH_SPLIT_RE.split(low):
            if tok and tok in _STRICT_FOLDER_TOKENS:
                return True
    return False


def classify_text_sensitivity(
    text: str,
    *,
    rel_path: str = "",
    is_strict_folder: bool = False,
    work_context: bool = False,
) -> SensitivityLevel:
    """Calibrated sensitivity classifier preserving strict protection for real PII/clinical/private notes."""
    cleaned = (text or "").strip()
    in_strict_folder = bool(is_strict_folder or _is_strict_folder_path(rel_path))
    if in_strict_folder:
        return SensitivityLevel.STRICT
    if not cleaned:
        return SensitivityLevel.LOW
    if _has_hard_strict_content(cleaned, rel_path=rel_path):
        return SensitivityLevel.STRICT

    envelope = RequestEnvelope(request_id="sensitivity-classify", prompt=cleaned)
    base = classify_sensitivity(envelope)

    probe = f"{rel_path}\n{cleaned}" if rel_path else cleaned
    has_work_cue = bool(work_context or _has_strong_b2b_work_context(probe))

    if base == SensitivityLevel.STRICT:
        if has_work_cue:
            return SensitivityLevel.HIGH
        return SensitivityLevel.STRICT

    if base == SensitivityLevel.LOW and has_work_cue and _B2B_HEALTH_DOMAIN_RE.search(cleaned):
        return SensitivityLevel.MEDIUM

    return base
