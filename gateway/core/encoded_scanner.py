"""Pure-stdlib encoded-secret & encoded-PII scanner (strictly acyclic core helper).

Detects secrets, Hard Safety Floor identifiers (provider API keys, PEM private
keys, auth headers, labeled secrets, checksum-validated IBANs, Dutch BSNs,
US SSNs, Luhn payment cards, sensitive auth URLs), and already-vaulted / seeded
known PII smuggled inside common encodings:

1. Base64 / Base64URL (continuous or line-wrapped, standard or unpadded)
2. Plain hex (`xxd -p`, continuous or line-wrapped, optional `0x` prefix)
3. Formatted hex/octal/char dumps (`xxd`, `hexdump -C`, `od -t x1`, `od -t o1`, `od -c`)
4. Delimited byte arrays (`>= 8` space/comma-separated hex, `0x`-hex, `\\xNN`, or
   decimal `0..255` byte lists)

Security & Wall-2 no-honeypot invariants:
- Python 3 standard library + `.router` only (strictly acyclic).
- Enforces strict per-block decoded byte cap (default 64 KiB), total decoded byte
  cap per call (default 512 KiB), candidate block count cap, and recursion depth
  cap (`max_depth=2`, catching double-encoded payloads like `base64(base64(secret))`
  and `hex(base64(secret))`).
- Rejects non-printable binary blobs, PNG fragments, and random hex/UUID digests
  before scanning so false positives stay near zero.
- NEVER stores, logs, or echoes decoded plaintext in `EncodedSecretHit`, `repr()`,
  fingerprints, or exceptions — exposes ONLY masked metadata fingerprints such as
  `encoded_secret:base64(len=64)`.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import re
from typing import Iterable, Mapping, Sequence
import urllib.parse

from .router import (
    has_provider_secret,
    is_valid_iban as _router_is_valid_iban,
    iter_valid_iban_spans,
)

DEFAULT_MAX_BLOCK_DECODED_BYTES = 64 * 1024  # 64 KiB per encoded block
DEFAULT_MAX_TOTAL_DECODED_BYTES = 512 * 1024  # 512 KiB per top-level scan
DEFAULT_MAX_CANDIDATE_BLOCKS = 256
DEFAULT_MAX_RECURSION_DEPTH = 2
DEFAULT_MIN_PRINTABLE_RATIO = 0.75
MIN_KNOWN_PII_MATCH_LEN = 6

_SAFE_ENCODING_TAG_RE = re.compile(r"[^a-z0-9_+-]+")
_LINE_SPAN_RE = re.compile(r"[^\r\n]*\r?\n|[^\r\n]+")

# ---------------------------------------------------------------------------
# Hard Safety Floor detectors run on decoded payloads (stdlib-only)
# ---------------------------------------------------------------------------

_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
    re.IGNORECASE,
)
_AUTH_HEADER_RE = re.compile(
    r"\b(?:Bearer|Basic)[ \t]+([A-Za-z0-9._~+/=-]{12,})(?![A-Za-z0-9._~+/=-])",
    re.IGNORECASE,
)
_REDACTED_PLACEHOLDER_RE = re.compile(
    r"^(?:\[[A-Z0-9_]+_REDACTED(?:_\d+)?\]|<<[A-Z0-9_]+_[0-9a-f]{6,16}(?:_[1-9]\d{0,4})?>>)$"
)
_PURE_NUMERIC_RE = re.compile(r"^[+-]?\d+(?:\.\d+)?$")
_CODE_EXPR_ROOTS_PAT = (
    r"(?-i:os|sys|env|getenv|process|settings|config|cfg|self|cls|this|app|ctx|req|request|"
    r"args|kwargs|params|options|opts|secrets|vault|creds|credentials)"
)
_CODE_EXPR_VALUE_RE = re.compile(
    r"^(?:"
    r"\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)"
    rf"|{_CODE_EXPR_ROOTS_PAT}(?:\.[A-Za-z_][A-Za-z0-9_.]*)?[\(\[]"
    rf"|{_CODE_EXPR_ROOTS_PAT}\.[A-Za-z_][A-Za-z0-9_.]*"
    r")$"
)
_NON_SECRET_WORDS = frozenset({
    "none", "null", "true", "false", "empty", "missing", "redacted", "required", "optional",
    "set", "unset", "changed", "reset", "expired", "unknown", "invalid", "rotated", "enabled",
    "disabled",
})
_LABELED_SECRET_RE = re.compile(
    r"\b(?:api[_-]?key|api[_-]?secret|api[_-]?token|client[_-]?secret|access[_-]?token|"
    r"refresh[_-]?token|auth[_-]?token|bearer[_-]?token|secret[_-]?key|private[_-]?key|"
    r"signing[_-]?secret|webhook[_-]?secret|jwt[_-]?secret|session[_-]?secret|"
    r"encryption[_-]?key|master[_-]?key|password|passwd|wachtwoord|passphrase)"
    r"(?:[\"']?[ \t]*:[ \t]*|[ \t]*=[ \t]*)"
    r"(?:([\"'])([^\"'\r\n]{6,})\1|()([^\s\"'`,;}]{6,}))",
    re.IGNORECASE,
)

_URL_RE = re.compile(r"https?://[^\s<>\"'`|]+", re.IGNORECASE)
_URL_USERINFO_RE = re.compile(r"^https?://([^/?#]+)@", re.IGNORECASE)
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

_HSEP = r"[ \t\u00a0-]"
_CARD_CANDIDATE_RE = re.compile(
    rf"(?<![A-Za-z0-9._/#-])(?<!\d:)((?:\d{_HSEP}?){{12,18}}\d)(?![A-Za-z0-9_/-]|\.[A-Za-z0-9]|:\d)"
)
_CARD_GROUPING_RE = re.compile(
    rf"^(?:\d{{13,19}}|\d{{4}}(?:{_HSEP}\d{{4}}){{2,3}}(?:{_HSEP}\d{{1,3}})?|\d{{4}}{_HSEP}\d{{6}}{_HSEP}\d{{4,5}})$"
)
_NL_BSN_LABELED_RE = re.compile(
    r"\b(?:bsn|burgerservicenummer)\b(?:[ \t-]+(?:nummer|nr\.?|number))?[ \t]*[:=#-]?[ \t]*"
    r"(?<!\d)(\d{9}|\d{4}[ .\-]\d{2}[ .\-]\d{3})(?!\d)",
    re.IGNORECASE,
)
_NL_BSN_STANDALONE_RE = re.compile(
    r"(?<![A-Za-z0-9._/#+-])(?<!\d:)(\d{9})(?![A-Za-z0-9_/-]|\.[A-Za-z0-9]|:\d)"
)
_US_SSN_DASHED_RE = re.compile(
    r"(?<![A-Za-z0-9._/#+-])(\d{3}-\d{2}-\d{4})(?![A-Za-z0-9_/-]|\.[A-Za-z0-9])"
)
_NON_PII_ID_PREFIX_RE = re.compile(
    r"\b(?:order|bestelling|bestel|invoice|factuur|klant|ticket|issue|pr|pull|commit|"
    r"ref|reference|referentie|dossier|polis|contract|project|tracking|track|parcel|pakket|"
    r"kvk|agb|ura|btw|vat|ein|port|pid|cve|inbox)"
    r"(?:[ \t-]*(?:number|nummer|nr\.?|no\.?|id))?(?:[ \t]*[:#-])?[ \t]*$",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Encoded format extraction regexes (all linear-time, no nested quantifiers)
# ---------------------------------------------------------------------------

_XXD_LINE_RE = re.compile(r"^[ \t]*([0-9a-fA-F]{6,16}):[ \t]+(.+)$")
_XXD_HEX_COLS_RE = re.compile(
    r"^((?:[0-9a-fA-F]{2}|[0-9a-fA-F]{4}|[0-9a-fA-F]{8})"
    r"(?: (?:[0-9a-fA-F]{2}|[0-9a-fA-F]{4}|[0-9a-fA-F]{8}))*)"
    r"(?:[ \t]{2,}(.*))?$"
)
_HEXDUMP_LINE_RE = re.compile(
    r"^[ \t]*([0-9a-fA-F]{6,16})[ \t]{2,}([0-9a-fA-F]{2}(?:[ \t]{1,2}[0-9a-fA-F]{2})*)"
    r"[ \t]{2,}\|([^|\r\n]*)\|[ \t]*$"
)
_OD_OFFSET_LINE_RE = re.compile(r"^[ \t]*([0-9a-fA-F]{6,16})([ \t]+.+)$")
_OD_X1_BODY_RE = re.compile(r"^[ \t]*[0-9a-fA-F]{2}(?:[ \t]+[0-9a-fA-F]{2})*[ \t]*$")
_OD_O1_BODY_RE = re.compile(r"^[ \t]*[0-3][0-7]{2}(?:[ \t]+[0-3][0-7]{2})*[ \t]*$")
_BARE_OFFSET_LINE_RE = re.compile(r"^[ \t]*([0-9a-fA-F]{6,16})[ \t]*$")
_REPEAT_STAR_LINE_RE = re.compile(r"^[ \t]*\*[ \t]*$")

_OD_C_ESCAPES: Mapping[str, int] = {
    "\\0": 0x00,
    "\\a": 0x07,
    "\\b": 0x08,
    "\\f": 0x0C,
    "\\n": 0x0A,
    "\\r": 0x0D,
    "\\t": 0x09,
    "\\v": 0x0B,
    "\\\\": 0x5C,
    "\\'": 0x27,
    '\\"': 0x22,
}
_OD_C_OCTAL_RE = re.compile(r"^[0-3][0-7]{2}$")
_NON_WS_TOKEN_RE = re.compile(r"\S+")

_INLINE_HEX_RE = re.compile(r"(?<![0-9A-Za-z_])(?:0[xX])?[0-9a-fA-F]{32,}(?![0-9A-Za-z_])")
_ESCAPED_HEX_RUN_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
_HEX_LINE_RE = re.compile(r"^[ \t]*(?:0[xX])?[0-9a-fA-F]{16,}[ \t]*$")
_HEX_CONT_LINE_RE = re.compile(r"^[ \t]*[0-9a-fA-F]{2,}[ \t]*$")

_B64_STD_LINE_RE = re.compile(r"^[ \t]*[A-Za-z0-9+/]{16,}={0,2}[ \t]*$")
_B64_STD_CONT_RE = re.compile(r"^[ \t]*[A-Za-z0-9+/]{1,}={0,2}[ \t]*$")
_B64_URL_LINE_RE = re.compile(r"^[ \t]*[A-Za-z0-9_-]{16,}={0,2}[ \t]*$")
_B64_URL_CONT_RE = re.compile(r"^[ \t]*[A-Za-z0-9_-]{1,}={0,2}[ \t]*$")
_PLAIN_PROSE_WORD_RE = re.compile(r"^(?:[A-Z][a-z]{1,15}|[a-z]{2,15})$")

_INLINE_B64_STD_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{12,}={0,2}(?![A-Za-z0-9+/=])")
_INLINE_B64_URL_RE = re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{12,}={0,2}(?![A-Za-z0-9_=-])")

_ARRAY_TOKEN_RE = re.compile(r"[^\s,\[\](){};=:\"'`]+")
_HEX_0X_BYTE_RE = re.compile(r"^0[xX][0-9a-fA-F]{1,2}$")
_HEX_2_BYTE_RE = re.compile(r"^[0-9a-fA-F]{2}$")
_DEC_BYTE_RE = re.compile(r"^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$")
_VALID_ARRAY_GAP_RE = re.compile(r"^(?:[ \t]*,[ \t]*(?:\r?\n[ \t]*)?|[ \t]+(?:\r?\n[ \t]*)?|\r?\n[ \t]*)$")

_SUPPORTED_ENTITY_LABELS: frozenset[str] = frozenset({
    "PERSON",
    "ORG",
    "LOC",
    "EMAIL",
    "PHONE",
    "IBAN",
    "NATIONAL_ID",
    "CARD",
    "SECRET",
    "DATE",
    "AMOUNT",
})


def format_encoded_secret_fingerprint(encoding: str, encoded_length: int) -> str:
    """Return a Wall-2 safe metadata fingerprint like `encoded_secret:base64(len=64)`."""
    norm = _SAFE_ENCODING_TAG_RE.sub("_", str(encoding or "").strip().lower()).strip("_") or "unknown"
    norm = norm[:32]
    safe_len = max(0, int(encoded_length))
    return f"encoded_secret:{norm}(len={safe_len})"


@dataclass(frozen=True)
class EncodedSecretHit:
    """Verified encoded secret or encoded known-PII block found in input text.

    Wall-2 no-honeypot invariant: NEVER stores decoded plaintext or decoded bytes
    anywhere on this object or in its `repr()`.
    """

    start: int
    end: int
    encoding: str
    encoded_length: int
    decoded_length: int
    depth: int
    matched_category: str
    label: str = "SECRET"
    is_hard_secret: bool = True

    def __post_init__(self) -> None:
        if self.start < 0 or self.end <= self.start:
            raise ValueError(f"Invalid EncodedSecretHit bounds ({self.start}, {self.end})")
        if self.depth < 1:
            raise ValueError("EncodedSecretHit.depth must be >= 1")

    @property
    def fingerprint(self) -> str:
        """Masked metadata-only fingerprint suitable for `LocalShieldEventLog` and audits."""
        return format_encoded_secret_fingerprint(self.encoding, self.encoded_length)


@dataclass
class _ScanBudget:
    max_block_decoded_bytes: int
    max_total_decoded_bytes: int
    max_candidate_blocks: int
    max_depth: int
    min_printable_ratio: float
    total_decoded_bytes: int = 0
    candidates_evaluated: int = 0

    def can_evaluate(self) -> bool:
        return (
            self.candidates_evaluated < self.max_candidate_blocks
            and self.total_decoded_bytes < self.max_total_decoded_bytes
        )

    def remaining_bytes(self) -> int:
        return max(0, self.max_total_decoded_bytes - self.total_decoded_bytes)

    def charge(self, byte_count: int) -> bool:
        self.candidates_evaluated += 1
        if byte_count <= 0:
            return False
        if self.total_decoded_bytes + byte_count > self.max_total_decoded_bytes:
            return False
        self.total_decoded_bytes += byte_count
        return True


# ---------------------------------------------------------------------------
# Pure-stdlib checksum & Hard Safety Floor payload checks
# ---------------------------------------------------------------------------


def _is_valid_nl_bsn(raw: str) -> bool:
    digits = re.sub(r"[ .\-]", "", raw or "")
    if len(digits) != 9 or not digits.isdigit() or len(set(digits)) == 1:
        return False
    weights = (9, 8, 7, 6, 5, 4, 3, 2, -1)
    total = sum(w * int(d) for w, d in zip(weights, digits))
    return total > 0 and total % 11 == 0


def _is_valid_us_ssn(raw: str) -> bool:
    m = re.fullmatch(r"(\d{3})-(\d{2})-(\d{4})", (raw or "").strip())
    if not m:
        return False
    area, group, serial = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if area in (0, 666) or area >= 900:
        return False
    return group != 0 and serial != 0


def _has_card_iin(digits: str) -> bool:
    if digits.startswith("4"):
        return len(digits) in (13, 16, 19)
    p2 = int(digits[:2])
    p3 = int(digits[:3])
    p4 = int(digits[:4])
    if (51 <= p2 <= 55 or 2221 <= p4 <= 2720) and len(digits) == 16:
        return True
    if p2 in (34, 37) and len(digits) == 15:
        return True
    if (p4 == 6011 or 644 <= p3 <= 649 or p2 == 65) and len(digits) in (16, 19):
        return True
    if (300 <= p3 <= 305 or p2 in (36, 38, 39)) and len(digits) in (14, 16, 19):
        return True
    if 3528 <= p4 <= 3589 and 16 <= len(digits) <= 19:
        return True
    if (p2 == 50 or 56 <= p2 <= 69) and 13 <= len(digits) <= 19:
        return True
    return False


def _is_valid_luhn(raw: str) -> bool:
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


def _looks_like_secret_token(tok: str) -> bool:
    if _REDACTED_PLACEHOLDER_RE.fullmatch(tok):
        return False
    has_digit = any(c.isdigit() for c in tok)
    has_sym = any(c in "._~+/=-!@#$%^&*" for c in tok)
    has_mixed = any(c.isupper() for c in tok) and any(c.islower() for c in tok)
    return has_digit or has_sym or has_mixed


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


def _has_sensitive_url(text: str) -> bool:
    if "http://" not in text.lower() and "https://" not in text.lower():
        return False
    for m in _URL_RE.finditer(text):
        url = m.group(0).rstrip(".,;:!?)]")
        if _URL_USERINFO_RE.match(url):
            return True
        try:
            parsed = urllib.parse.urlsplit(url)
        except ValueError:
            continue
        for blob in (parsed.query, parsed.fragment):
            if not blob:
                continue
            parts = [blob]
            if "?" in blob:
                parts.extend(blob.split("?")[1:])
            for part in parts:
                if "=" not in part:
                    continue
                for k, v in urllib.parse.parse_qsl(part, keep_blank_values=True):
                    if _is_sensitive_url_param(k) and v.strip():
                        return True
    return False


def _has_labeled_secret(text: str) -> bool:
    for m in _LABELED_SECRET_RE.finditer(text):
        quote = m.group(1) or ""
        val = m.group(2) if m.group(2) is not None else m.group(4)
        if not val:
            continue
        if not quote:
            val = val.rstrip(".,;:")
            if val.endswith(")") and val.count(")") > val.count("("):
                val = val[:-1]
        if len(val) < 6 or _REDACTED_PLACEHOLDER_RE.fullmatch(val):
            continue
        if val.lower() in _NON_SECRET_WORDS:
            continue
        if not quote:
            if _PURE_NUMERIC_RE.fullmatch(val) or _CODE_EXPR_VALUE_RE.fullmatch(val):
                continue
            if len(val) < 8 and not _looks_like_secret_token(val):
                continue
        return True
    return False


def _has_verified_iban(text: str) -> bool:
    for s, e in iter_valid_iban_spans(text):
        cand = text[s:e]
        compact = re.sub(r"[ \t\u00a0-]+", "", cand)
        # Reject contiguous lowercase hex hashes that accidentally satisfy MOD-97.
        if compact == cand and compact.islower() and re.fullmatch(r"[0-9a-f]+", compact):
            continue
        if _router_is_valid_iban(cand):
            return True
    return False


def _has_verified_card(text: str) -> bool:
    for m in _CARD_CANDIDATE_RE.finditer(text):
        cand = m.group(1)
        if not _CARD_GROUPING_RE.fullmatch(cand):
            continue
        if _NON_PII_ID_PREFIX_RE.search(text[max(0, m.start(1) - 28) : m.start(1)]):
            continue
        if _is_valid_luhn(cand):
            return True
    return False


def _has_verified_national_id(text: str, validators: frozenset[str]) -> bool:
    if "us_ssn" in validators:
        for m in _US_SSN_DASHED_RE.finditer(text):
            if _NON_PII_ID_PREFIX_RE.search(text[max(0, m.start(1) - 28) : m.start(1)]):
                continue
            if _is_valid_us_ssn(m.group(1)):
                return True
    if "nl_bsn" in validators:
        for m in _NL_BSN_LABELED_RE.finditer(text):
            if _is_valid_nl_bsn(m.group(1)):
                return True
        for m in _NL_BSN_STANDALONE_RE.finditer(text):
            if _NON_PII_ID_PREFIX_RE.search(text[max(0, m.start(1) - 28) : m.start(1)]):
                continue
            if _is_valid_nl_bsn(m.group(1)):
                return True
    return False


def _normalize_known_pii_entries(
    known_pii_values: Mapping[str, str] | Sequence[tuple[str, str]] | Iterable[str] | None,
) -> list[tuple[str, str, str, re.Pattern[str]]]:
    """Compile case-insensitive boundary-safe patterns for vaulted/seeded values (len >= 6)."""
    if not known_pii_values:
        return []
    pairs: list[tuple[str, str]] = []
    if isinstance(known_pii_values, Mapping):
        for raw_val, raw_lbl in known_pii_values.items():
            if isinstance(raw_val, str):
                pairs.append((raw_val, str(raw_lbl or "SECRET")))
    else:
        for item in known_pii_values:
            if isinstance(item, str):
                pairs.append((item, "SECRET"))
            elif isinstance(item, (tuple, list)) and len(item) >= 2 and isinstance(item[0], str):
                pairs.append((item[0], str(item[1] or "SECRET")))

    compiled: list[tuple[str, str, str, re.Pattern[str]]] = []
    seen: set[str] = set()
    for raw_val, raw_lbl in sorted(pairs, key=lambda pair: len(pair[0]), reverse=True):
        cleaned = raw_val.strip()
        if len(cleaned) < MIN_KNOWN_PII_MATCH_LEN:
            continue
        if _REDACTED_PLACEHOLDER_RE.fullmatch(cleaned):
            continue
        cf = cleaned.casefold()
        if cf in seen:
            continue
        seen.add(cf)
        norm_lbl = raw_lbl.strip().upper()
        if norm_lbl not in _SUPPORTED_ENTITY_LABELS:
            norm_lbl = "SECRET"
        left_b = r"(?<!\w)" if (cleaned[0].isalnum() or cleaned[0] == "_") else ""
        right_b = r"(?!\w)" if (cleaned[-1].isalnum() or cleaned[-1] == "_") else ""
        pat = re.compile(f"{left_b}{re.escape(cleaned)}{right_b}", re.IGNORECASE)
        compiled.append((cleaned, cf, norm_lbl, pat))
    return compiled


def _inspect_decoded_plaintext(
    decoded_text: str,
    *,
    validators: frozenset[str],
    compiled_known_pii: Sequence[tuple[str, str, str, re.Pattern[str]]],
) -> tuple[str, str, bool] | None:
    """Inspect decoded text for verified Hard-Floor secrets or known vaulted/seeded PII.

    Returns `(matched_category, entity_label, is_hard_secret)` or `None`.
    """
    if not decoded_text or len(decoded_text) < 6:
        return None

    # 1. Hard Safety Floor detectors (always map to SECRET / hard_redact).
    if _PEM_PRIVATE_KEY_RE.search(decoded_text):
        return ("pem_key", "SECRET", True)
    if has_provider_secret(decoded_text):
        return ("provider_secret", "SECRET", True)
    for m in _AUTH_HEADER_RE.finditer(decoded_text):
        tok = m.group(1).rstrip(".")
        if len(tok) >= 12 and _looks_like_secret_token(tok):
            return ("auth_header", "SECRET", True)
    if _has_labeled_secret(decoded_text):
        return ("labeled_secret", "SECRET", True)
    if _has_sensitive_url(decoded_text):
        return ("auth_url", "SECRET", True)
    if _has_verified_iban(decoded_text):
        return ("iban", "SECRET", True)
    if _has_verified_card(decoded_text):
        return ("card", "SECRET", True)
    if validators and _has_verified_national_id(decoded_text, validators):
        return ("national_id", "SECRET", True)

    # 2. Vaulted or seeded known PII values (len >= 6, case-insensitive word-bounded).
    if compiled_known_pii:
        decoded_cf = decoded_text.casefold()
        for _orig, cf, lbl, pat in compiled_known_pii:
            if cf in decoded_cf and pat.search(decoded_text):
                return ("vaulted_pii", lbl, False)

    return None


def _decode_printable_utf8(
    raw_bytes: bytes,
    *,
    min_printable_ratio: float = DEFAULT_MIN_PRINTABLE_RATIO,
) -> str | None:
    """Decode `raw_bytes` to UTF-8 (`errors='ignore'`) only if mostly printable text."""
    if not raw_bytes or len(raw_bytes) < 6:
        return None
    replaced = raw_bytes.decode("utf-8", errors="replace")
    printable_bytes = 0
    for ch in replaced:
        if ch == "\ufffd":
            continue
        code = ord(ch)
        if ch in ("\n", "\r", "\t") or (code >= 0x20 and ch.isprintable()):
            printable_bytes += len(ch.encode("utf-8"))
    if (printable_bytes / len(raw_bytes)) < min_printable_ratio:
        return None
    decoded = raw_bytes.decode("utf-8", errors="ignore")
    if len(decoded) < 6:
        return None
    return decoded


# ---------------------------------------------------------------------------
# Format-specific candidate extraction (linear-time, bounded)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _CandidateBlock:
    start: int
    end: int
    encoding: str
    decoded_bytes: bytes
    ascii_preview: str = ""


def _parse_od_c_line(rest: str, *, require_min_tokens: bool) -> bytes | None:
    """Parse one `od -c` body (preserving spaces via 4-char column spacing)."""
    matches = list(_NON_WS_TOKEN_RE.finditer(rest))
    if not matches:
        return None
    if require_min_tokens and len(matches) < 2:
        # Single token on a standalone line is too ambiguous unless part of a multi-line dump.
        return None

    parsed_tokens: list[tuple[int, int, int]] = []
    for m in matches:
        tok = m.group(0)
        if len(tok) == 1:
            code = ord(tok)
            if not (0x21 <= code <= 0x7E):
                return None
            byte_val = code
        elif tok in _OD_C_ESCAPES:
            byte_val = _OD_C_ESCAPES[tok]
        elif _OD_C_OCTAL_RE.fullmatch(tok):
            byte_val = int(tok, 8)
            if byte_val > 255:
                return None
        else:
            return None
        parsed_tokens.append((m.start(), m.end(), byte_val))

    # Avoid false triggers on ordinary lines like `1234567 a b`: require >= 4 tokens
    # OR clear multi-space column spacing typical of `od -c`.
    if require_min_tokens and len(parsed_tokens) < 4:
        has_wide_spacing = any(
            (parsed_tokens[i][0] - parsed_tokens[i - 1][1]) >= 2
            for i in range(1, len(parsed_tokens))
        )
        if not has_wide_spacing:
            return None

    out = bytearray()
    first_end = parsed_tokens[0][1]
    # On BSD/macOS (`   a` -> end=5) and GNU (`  a` -> end=4), leading spaces represent 0x20 bytes.
    if first_end >= 8:
        leading_spaces = (first_end - 4) // 4
        if leading_spaces > 0:
            out.extend(b" " * leading_spaces)

    for idx, (tok_s, tok_e, bval) in enumerate(parsed_tokens):
        if idx > 0:
            prev_e = parsed_tokens[idx - 1][1]
            delta = tok_e - prev_e
            if delta > 4 and delta % 4 == 0:
                out.extend(b" " * ((delta // 4) - 1))
            elif (tok_s - prev_e) >= 5:
                out.extend(b" " * ((tok_s - prev_e) // 4))
        out.append(bval)
    return bytes(out)


def _classify_dump_line(
    content: str,
    *,
    active_kind: str | None,
) -> tuple[str, str, bytes, str] | None:
    """Classify a single line as `xxd`, `hexdump`, `od_x1`, `od_o1`, or `od_c`.

    Returns `(kind, offset_str, line_bytes, ascii_preview)` or `None`.
    """
    # 1. `xxd` (`00000000: 736b 2d70 ...  ascii`)
    m_xxd = _XXD_LINE_RE.match(content)
    if m_xxd:
        offset_str = m_xxd.group(1)
        body = m_xxd.group(2)
        m_cols = _XXD_HEX_COLS_RE.match(body)
        if m_cols:
            hex_str = m_cols.group(1).replace(" ", "")
            ascii_col = (m_cols.group(2) or "")
            try:
                return ("xxd", offset_str, bytes.fromhex(hex_str), ascii_col)
            except ValueError:
                pass
        else:
            # Fallback if whitespace before ASCII preview was collapsed to a single space.
            parts = body.split(" ")
            hex_parts: list[str] = []
            idx = 0
            while idx < len(parts):
                p = parts[idx]
                if len(p) in (2, 4, 8) and all(c in "0123456789abcdefABCDEF" for c in p):
                    hex_parts.append(p)
                    idx += 1
                else:
                    break
            if hex_parts:
                try:
                    raw = bytes.fromhex("".join(hex_parts))
                    ascii_col = " ".join(parts[idx:]).lstrip()
                    return ("xxd", offset_str, raw, ascii_col)
                except ValueError:
                    pass

    # 2. `hexdump -C` (`00000000  73 6b ...  |ascii|`)
    m_hd = _HEXDUMP_LINE_RE.match(content)
    if m_hd:
        offset_str = m_hd.group(1)
        hex_str = re.sub(r"[ \t]+", "", m_hd.group(2))
        ascii_col = m_hd.group(3)
        try:
            return ("hexdump", offset_str, bytes.fromhex(hex_str), ascii_col)
        except ValueError:
            pass

    # 3. `od -t x1`, `od -t o1`, `od -c`
    m_od = _OD_OFFSET_LINE_RE.match(content)
    if m_od:
        offset_str = m_od.group(1)
        rest = m_od.group(2)
        if _OD_X1_BODY_RE.fullmatch(rest):
            toks = rest.split()
            if active_kind == "od_x1" or len(toks) >= 2:
                try:
                    return ("od_x1", offset_str, bytes.fromhex("".join(toks)), "")
                except ValueError:
                    pass
        if _OD_O1_BODY_RE.fullmatch(rest):
            toks = rest.split()
            if active_kind == "od_o1" or len(toks) >= 2:
                vals = [int(t, 8) for t in toks]
                if all(0 <= v <= 255 for v in vals):
                    return ("od_o1", offset_str, bytes(vals), "")
        od_c_bytes = _parse_od_c_line(rest, require_min_tokens=(active_kind != "od_c"))
        if od_c_bytes is not None:
            return ("od_c", offset_str, od_c_bytes, "")

    return None


def _extract_formatted_dump_blocks(
    text: str,
    *,
    max_block_bytes: int,
    max_candidates: int,
) -> list[_CandidateBlock]:
    """Extract consecutive `xxd` / `hexdump -C` / `od -t x1` / `od -t o1` / `od -c` blocks."""
    lines = [(m.start(), m.start() + len(m.group(0).rstrip("\r\n")), m.group(0).rstrip("\r\n")) for m in _LINE_SPAN_RE.finditer(text)]
    blocks: list[_CandidateBlock] = []

    active_kind: str | None = None
    active_start: int = 0
    active_end: int = 0
    active_offset_len: int = 0
    buf = bytearray()
    ascii_parts: list[str] = []
    last_line_bytes: bytes = b""

    def _flush() -> None:
        nonlocal active_kind, active_start, active_end, active_offset_len, last_line_bytes
        if active_kind is not None and len(buf) >= 6:
            blocks.append(
                _CandidateBlock(
                    start=active_start,
                    end=active_end,
                    encoding=active_kind,
                    decoded_bytes=bytes(buf[:max_block_bytes]),
                    ascii_preview="".join(ascii_parts)[:max_block_bytes],
                )
            )
        active_kind = None
        active_start = 0
        active_end = 0
        active_offset_len = 0
        buf.clear()
        ascii_parts.clear()
        last_line_bytes = b""

    for line_start, line_end, content in lines:
        if len(blocks) >= max_candidates:
            break
        if not content.strip():
            _flush()
            continue

        if active_kind is not None:
            if _REPEAT_STAR_LINE_RE.fullmatch(content) and last_line_bytes:
                active_end = line_end
                if len(buf) < max_block_bytes:
                    buf.extend(last_line_bytes[: max_block_bytes - len(buf)])
                continue
            m_bare = _BARE_OFFSET_LINE_RE.fullmatch(content)
            if m_bare and active_kind in ("hexdump", "od_x1", "od_o1", "od_c") and len(m_bare.group(1)) == active_offset_len:
                active_end = line_end
                _flush()
                continue

        parsed = _classify_dump_line(content, active_kind=active_kind)
        if parsed is None:
            _flush()
            continue

        kind, offset_str, line_bytes, ascii_col = parsed
        if active_kind is not None and kind != active_kind:
            _flush()

        if active_kind is None:
            active_kind = kind
            active_start = line_start
            active_offset_len = len(offset_str)
        active_end = line_end
        last_line_bytes = line_bytes
        if len(buf) < max_block_bytes:
            buf.extend(line_bytes[: max_block_bytes - len(buf)])
        if ascii_col:
            ascii_parts.append(ascii_col)

    _flush()
    return blocks[:max_candidates]


def _extract_delimited_byte_array_blocks(
    text: str,
    *,
    max_block_bytes: int,
    max_candidates: int,
) -> list[_CandidateBlock]:
    """O(N) extraction of `>= 8` hex (`47 49 ...`, `0x47, ...`), `\\xNN`, and decimal (`0..255`) arrays."""
    blocks: list[_CandidateBlock] = []

    # 1. Contiguous `\xNN` escaped byte runs (`>= 8` bytes).
    for m in _ESCAPED_HEX_RUN_RE.finditer(text):
        if len(blocks) >= max_candidates:
            return blocks
        raw = m.group(0)
        hex_digits = raw.replace("\\x", "")[: max_block_bytes * 2]
        if len(hex_digits) % 2 == 1:
            hex_digits = hex_digits[:-1]
        try:
            decoded = bytes.fromhex(hex_digits)
        except ValueError:
            continue
        if len(decoded) >= 8:
            blocks.append(_CandidateBlock(m.start(), m.end(), "hex_bytes", decoded))

    # 2. Single O(N) pass over whitespace/comma-separated tokens.
    tokens = list(_ARRAY_TOKEN_RE.finditer(text))
    n = len(tokens)
    if n < 8:
        return blocks

    def _scan_runs(kind: str) -> None:
        i = 0
        while i < n and len(blocks) < max_candidates:
            tok_s = tokens[i].group(0)
            if kind == "hex_0x":
                ok = bool(_HEX_0X_BYTE_RE.fullmatch(tok_s))
            elif kind == "hex_plain":
                ok = bool(_HEX_2_BYTE_RE.fullmatch(tok_s))
            else:
                ok = bool(_DEC_BYTE_RE.fullmatch(tok_s))
            if not ok:
                i += 1
                continue

            j = i + 1
            while j < n:
                gap = text[tokens[j - 1].end() : tokens[j].start()]
                if not _VALID_ARRAY_GAP_RE.fullmatch(gap):
                    break
                nxt = tokens[j].group(0)
                if kind == "hex_0x":
                    nxt_ok = bool(_HEX_0X_BYTE_RE.fullmatch(nxt))
                elif kind == "hex_plain":
                    nxt_ok = bool(_HEX_2_BYTE_RE.fullmatch(nxt))
                else:
                    nxt_ok = bool(_DEC_BYTE_RE.fullmatch(nxt))
                if not nxt_ok:
                    break
                j += 1

            run_len = j - i
            if run_len >= 8:
                start_pos = tokens[i].start()
                end_pos = tokens[j - 1].end()
                limit = min(run_len, max_block_bytes)
                if kind == "hex_0x":
                    decoded = bytes(int(tokens[k].group(0)[2:], 16) for k in range(i, i + limit))
                    enc = "hex_bytes"
                elif kind == "hex_plain":
                    decoded = bytes(int(tokens[k].group(0), 16) for k in range(i, i + limit))
                    enc = "hex_bytes"
                else:
                    decoded = bytes(int(tokens[k].group(0), 10) for k in range(i, i + limit))
                    enc = "decimal_bytes"
                blocks.append(_CandidateBlock(start_pos, end_pos, enc, decoded))
            i = j

    _scan_runs("hex_0x")
    _scan_runs("hex_plain")
    _scan_runs("decimal")
    return blocks[:max_candidates]


def _extract_plain_hex_blocks(
    text: str,
    *,
    max_block_bytes: int,
    max_candidates: int,
) -> list[_CandidateBlock]:
    """Extract continuous and line-wrapped plain hex runs (`>= 32` even hex digits, optional `0x`)."""
    blocks: list[_CandidateBlock] = []
    seen_spans: set[tuple[int, int]] = set()

    # 1. Line-wrapped hex (`xxd -p` wraps at 60 hex chars/line).
    lines = [(m.start(), m.start() + len(m.group(0).rstrip("\r\n")), m.group(0).rstrip("\r\n")) for m in _LINE_SPAN_RE.finditer(text)]
    idx = 0
    num_lines = len(lines)
    while idx < num_lines and len(blocks) < max_candidates:
        s0, e0, c0 = lines[idx]
        if not _HEX_LINE_RE.fullmatch(c0):
            idx += 1
            continue
        stripped0 = c0.strip()
        lead_ws = len(c0) - len(c0.lstrip(" \t"))
        trail_ws = len(c0) - len(c0.rstrip(" \t"))
        has_0x = stripped0.startswith(("0x", "0X"))
        hex0 = stripped0[2:] if has_0x else stripped0
        first_width = len(hex0)

        parts = [hex0]
        block_start = s0 + lead_ws
        block_end = e0 - trail_ws
        j = idx + 1
        while j < num_lines:
            _sj, ej, cj = lines[j]
            if not _HEX_CONT_LINE_RE.fullmatch(cj):
                break
            st_j = cj.strip()
            parts.append(st_j)
            block_end = ej - (len(cj) - len(cj.rstrip(" \t")))
            j += 1
            if len(st_j) < first_width:
                break

        if len(parts) >= 2:
            joined = "".join(parts)
            if len(joined) >= 32 and len(joined) % 2 == 0:
                capped = joined[: max_block_bytes * 2]
                try:
                    decoded = bytes.fromhex(capped)
                except ValueError:
                    decoded = b""
                if decoded:
                    seen_spans.add((block_start, block_end))
                    blocks.append(_CandidateBlock(block_start, block_end, "hex", decoded))
        idx = j

    # 2. Single-line contiguous hex runs (`>= 32` even hex digits, optional `0x`).
    for m in _INLINE_HEX_RE.finditer(text):
        if len(blocks) >= max_candidates:
            break
        span = (m.start(), m.end())
        if span in seen_spans:
            continue
        raw = m.group(0)
        hex_str = raw[2:] if raw.startswith(("0x", "0X")) else raw
        if len(hex_str) < 32 or len(hex_str) % 2 != 0:
            continue
        capped = hex_str[: max_block_bytes * 2]
        try:
            decoded = bytes.fromhex(capped)
        except ValueError:
            continue
        if decoded:
            seen_spans.add(span)
            blocks.append(_CandidateBlock(span[0], span[1], "hex", decoded))

    return blocks[:max_candidates]


def _decode_base64_str(raw: str, *, urlsafe: bool, max_block_bytes: int) -> bytes | None:
    """Decode standard or urlsafe Base64 (padded or unpadded) up to `max_block_bytes`."""
    # Cap encoded input length before decoding to avoid large allocations.
    max_enc_chars = ((max_block_bytes + 2) // 3) * 4 + 4
    s = raw[:max_enc_chars]
    # Remove any partial trailing padding if truncated.
    body = s.rstrip("=")
    if len(body) % 4 == 1:
        return None
    pad_needed = (-len(body)) % 4
    padded = body + ("=" * pad_needed)
    try:
        if urlsafe:
            decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        else:
            decoded = base64.b64decode(padded.encode("ascii"), validate=True)
    except (binascii.Error, ValueError):
        return None
    return decoded[:max_block_bytes] if decoded else None


def _extract_base64_blocks(
    text: str,
    *,
    has_known_pii: bool,
    max_block_bytes: int,
    max_candidates: int,
) -> list[_CandidateBlock]:
    """Extract line-wrapped and inline Base64 / Base64URL candidate blocks."""
    blocks: list[_CandidateBlock] = []
    seen_spans: set[tuple[int, int]] = set()

    # 1. Line-wrapped Base64 / Base64URL (e.g., 64- or 76-char PEM/CLI wrapped blocks).
    lines = [(m.start(), m.start() + len(m.group(0).rstrip("\r\n")), m.group(0).rstrip("\r\n")) for m in _LINE_SPAN_RE.finditer(text)]
    num_lines = len(lines)

    def _scan_wrapped(is_url: bool) -> None:
        line_re = _B64_URL_LINE_RE if is_url else _B64_STD_LINE_RE
        cont_re = _B64_URL_CONT_RE if is_url else _B64_STD_CONT_RE
        enc_name = "base64url" if is_url else "base64"
        idx = 0
        while idx < num_lines and len(blocks) < max_candidates:
            s0, e0, c0 = lines[idx]
            if not line_re.fullmatch(c0):
                idx += 1
                continue
            st0 = c0.strip()
            if st0.endswith("="):
                idx += 1
                continue
            first_width = len(st0)
            lead_ws = len(c0) - len(c0.lstrip(" \t"))
            trail_ws = len(c0) - len(c0.rstrip(" \t"))
            block_start = s0 + lead_ws
            block_end = e0 - trail_ws
            parts = [st0]
            line_ends = [block_end]

            j = idx + 1
            while j < num_lines:
                _sj, ej, cj = lines[j]
                if not cont_re.fullmatch(cj):
                    break
                st_j = cj.strip()
                # Do not swallow a standalone English prose word (e.g., "Thanks") after base64.
                if (
                    _PLAIN_PROSE_WORD_RE.fullmatch(st_j)
                    and len(st_j) < first_width
                    and (sum(len(p) for p in parts) % 4 == 0)
                ):
                    break
                parts.append(st_j)
                cur_end = ej - (len(cj) - len(cj.rstrip(" \t")))
                line_ends.append(cur_end)
                block_end = cur_end
                j += 1
                if st_j.endswith("=") or len(st_j) < first_width:
                    break

            if len(parts) >= 2:
                joined = "".join(parts)
                if len(joined) >= 20:
                    # Only treat as base64url if it actually uses `-` or `_`; otherwise standard base64 covers it.
                    if not is_url or ("-" in joined or "_" in joined):
                        decoded = _decode_base64_str(
                            joined,
                            urlsafe=is_url,
                            max_block_bytes=max_block_bytes,
                        )
                        if decoded and (block_start, block_end) not in seen_spans:
                            seen_spans.add((block_start, block_end))
                            blocks.append(_CandidateBlock(block_start, block_end, enc_name, decoded))
            idx = j

    _scan_wrapped(is_url=False)
    _scan_wrapped(is_url=True)

    # 2. Inline single-line Base64 / Base64URL tokens.
    def _scan_inline(is_url: bool) -> None:
        pat = _INLINE_B64_URL_RE if is_url else _INLINE_B64_STD_RE
        for m in pat.finditer(text):
            if len(blocks) >= max_candidates:
                break
            raw = m.group(0)
            span = (m.start(), m.end())
            if span in seen_spans:
                continue
            if is_url and ("-" not in raw and "_" not in raw):
                continue
            if len(raw) < 20:
                if not raw.endswith("="):
                    if not has_known_pii:
                        continue
                    if raw.isalpha() and (raw.islower() or raw.isupper() or raw.istitle()):
                        continue
            # Skip obvious single-case pure alphabetic English words/identifiers when unpadded.
            if not raw.endswith("=") and raw.isalpha() and (raw.islower() or raw.isupper()):
                continue
            decoded = _decode_base64_str(raw, urlsafe=is_url, max_block_bytes=max_block_bytes)
            if decoded:
                enc_name = "base64url" if is_url else "base64"
                seen_spans.add(span)
                blocks.append(_CandidateBlock(span[0], span[1], enc_name, decoded))

    _scan_inline(is_url=False)
    _scan_inline(is_url=True)

    return blocks[:max_candidates]


# ---------------------------------------------------------------------------
# Recursive evaluation & overlap resolution
# ---------------------------------------------------------------------------


def _evaluate_candidate_payload(
    raw_bytes: bytes,
    *,
    ascii_preview: str,
    depth: int,
    budget: _ScanBudget,
    validators: frozenset[str],
    compiled_known_pii: Sequence[tuple[str, str, str, re.Pattern[str]]],
) -> tuple[str, str, bool, int] | None:
    """Inspect decoded bytes (and recurse up to `budget.max_depth`) without leaking plaintext.

    Returns `(matched_category, entity_label, is_hard_secret, hit_depth)` or `None`.
    """
    decoded_text = _decode_printable_utf8(
        raw_bytes,
        min_printable_ratio=budget.min_printable_ratio,
    )
    if decoded_text is not None:
        hit = _inspect_decoded_plaintext(
            decoded_text,
            validators=validators,
            compiled_known_pii=compiled_known_pii,
        )
        if hit is not None:
            return (hit[0], hit[1], hit[2], depth)

        if depth < budget.max_depth and budget.can_evaluate():
            nested = _scan_recursive(
                decoded_text,
                depth=depth + 1,
                budget=budget,
                validators=validators,
                compiled_known_pii=compiled_known_pii,
            )
            if nested:
                # Prefer any Hard Safety Floor nested hit over a PII-only nested hit.
                hard_nested = [h for h in nested if h.is_hard_secret]
                chosen = hard_nested[0] if hard_nested else nested[0]
                return (chosen.matched_category, chosen.label, chosen.is_hard_secret, chosen.depth)

    # Fallback: if a formatted dump included a stripped ASCII preview column that wasn't
    # already caught via the hex bytes (e.g. partial dump lines), inspect stitched ASCII safely.
    if ascii_preview and len(ascii_preview) >= 6:
        hit_ascii = _inspect_decoded_plaintext(
            ascii_preview,
            validators=validators,
            compiled_known_pii=compiled_known_pii,
        )
        if hit_ascii is not None:
            return (hit_ascii[0], hit_ascii[1], hit_ascii[2], depth)

    return None


def _resolve_hit_overlaps(hits: Sequence[EncodedSecretHit]) -> list[EncodedSecretHit]:
    """Select non-overlapping hits preferring Hard-Floor secrets, longer spans, then leftmost."""
    if not hits:
        return []
    ordered = sorted(
        hits,
        key=lambda h: (
            0 if h.is_hard_secret else 1,
            -(h.end - h.start),
            h.start,
        ),
    )
    accepted: list[EncodedSecretHit] = []
    for cand in ordered:
        if any(not (cand.end <= ex.start or cand.start >= ex.end) for ex in accepted):
            continue
        accepted.append(cand)
    accepted.sort(key=lambda h: (h.start, h.end))
    return accepted


def _scan_recursive(
    text: str,
    *,
    depth: int,
    budget: _ScanBudget,
    validators: frozenset[str],
    compiled_known_pii: Sequence[tuple[str, str, str, re.Pattern[str]]],
) -> list[EncodedSecretHit]:
    if not text or len(text) < 12 or not budget.can_evaluate():
        return []

    has_known_pii = bool(compiled_known_pii)
    remaining_cands = max(1, budget.max_candidate_blocks - budget.candidates_evaluated)
    per_extractor_cap = remaining_cands

    candidates: list[_CandidateBlock] = []
    candidates.extend(
        _extract_formatted_dump_blocks(
            text,
            max_block_bytes=budget.max_block_decoded_bytes,
            max_candidates=per_extractor_cap,
        )
    )
    candidates.extend(
        _extract_delimited_byte_array_blocks(
            text,
            max_block_bytes=budget.max_block_decoded_bytes,
            max_candidates=per_extractor_cap,
        )
    )
    candidates.extend(
        _extract_plain_hex_blocks(
            text,
            max_block_bytes=budget.max_block_decoded_bytes,
            max_candidates=per_extractor_cap,
        )
    )
    candidates.extend(
        _extract_base64_blocks(
            text,
            has_known_pii=has_known_pii,
            max_block_bytes=budget.max_block_decoded_bytes,
            max_candidates=per_extractor_cap,
        )
    )

    if not candidates:
        return []

    # Sort longest blocks first so full multi-line dumps/wrapped blocks are evaluated
    # and accepted before any shorter inner line fragments.
    candidates.sort(key=lambda c: (-(c.end - c.start), c.start))

    hits: list[EncodedSecretHit] = []
    accepted_hard_ranges: list[tuple[int, int]] = []
    seen_eval: set[tuple[int, int, str]] = set()

    for cand in candidates:
        if not budget.can_evaluate():
            break
        key = (cand.start, cand.end, cand.encoding)
        if key in seen_eval:
            continue
        seen_eval.add(key)

        # Skip smaller candidates completely inside an already-confirmed Hard-Floor hit.
        if any(a <= cand.start and cand.end <= b for a, b in accepted_hard_ranges):
            continue

        byte_len = len(cand.decoded_bytes)
        if byte_len < 6 or byte_len > budget.max_block_decoded_bytes:
            continue
        if byte_len > budget.remaining_bytes():
            continue
        if not budget.charge(byte_len):
            continue

        verdict = _evaluate_candidate_payload(
            cand.decoded_bytes,
            ascii_preview=cand.ascii_preview,
            depth=depth,
            budget=budget,
            validators=validators,
            compiled_known_pii=compiled_known_pii,
        )
        if verdict is None:
            continue

        matched_category, entity_label, is_hard_secret, hit_depth = verdict
        hit = EncodedSecretHit(
            start=cand.start,
            end=cand.end,
            encoding=cand.encoding,
            encoded_length=(cand.end - cand.start),
            decoded_length=byte_len,
            depth=hit_depth,
            matched_category=matched_category,
            label="SECRET" if is_hard_secret else entity_label,
            is_hard_secret=is_hard_secret,
        )
        hits.append(hit)
        if is_hard_secret:
            accepted_hard_ranges.append((cand.start, cand.end))

    return _resolve_hit_overlaps(hits)


def scan_encoded_secrets(
    text: str,
    *,
    known_pii_values: Mapping[str, str] | Sequence[tuple[str, str]] | Iterable[str] | None = None,
    national_id_validators: Sequence[str] = ("nl_bsn", "us_ssn"),
    max_depth: int = DEFAULT_MAX_RECURSION_DEPTH,
    max_block_decoded_bytes: int = DEFAULT_MAX_BLOCK_DECODED_BYTES,
    max_total_decoded_bytes: int = DEFAULT_MAX_TOTAL_DECODED_BYTES,
    max_candidate_blocks: int = DEFAULT_MAX_CANDIDATE_BLOCKS,
    min_printable_ratio: float = DEFAULT_MIN_PRINTABLE_RATIO,
) -> list[EncodedSecretHit]:
    """Scan `text` for encoded secrets, Hard-Floor identifiers, or known vaulted/seeded PII.

    Returns non-overlapping `EncodedSecretHit` records covering each verified encoded block.
    Wall-2 invariant: decoded plaintext is NEVER returned, stored, or logged.
    """
    if not text or not isinstance(text, str):
        return []
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 1 or max_depth > 2:
        raise ValueError("max_depth must be an integer in [1, 2].")
    if isinstance(max_block_decoded_bytes, bool) or not isinstance(max_block_decoded_bytes, int) or max_block_decoded_bytes < 64:
        raise ValueError("max_block_decoded_bytes must be an integer >= 64.")
    if isinstance(max_total_decoded_bytes, bool) or not isinstance(max_total_decoded_bytes, int) or max_total_decoded_bytes < max_block_decoded_bytes:
        raise ValueError("max_total_decoded_bytes must be >= max_block_decoded_bytes.")
    if isinstance(max_candidate_blocks, bool) or not isinstance(max_candidate_blocks, int) or max_candidate_blocks < 1:
        raise ValueError("max_candidate_blocks must be an integer >= 1.")

    validators = frozenset(v.strip().lower() for v in national_id_validators if isinstance(v, str) and v.strip())
    compiled_known = _normalize_known_pii_entries(known_pii_values)
    budget = _ScanBudget(
        max_block_decoded_bytes=max_block_decoded_bytes,
        max_total_decoded_bytes=max_total_decoded_bytes,
        max_candidate_blocks=max_candidate_blocks,
        max_depth=max_depth,
        min_printable_ratio=float(min_printable_ratio),
    )
    return _scan_recursive(
        text,
        depth=1,
        budget=budget,
        validators=validators,
        compiled_known_pii=compiled_known,
    )


def redact_encoded_secrets(
    text: str,
    *,
    replacement: str = "[SECRET_REDACTED]",
    known_pii_values: Mapping[str, str] | Sequence[tuple[str, str]] | Iterable[str] | None = None,
    national_id_validators: Sequence[str] = ("nl_bsn", "us_ssn"),
    max_depth: int = DEFAULT_MAX_RECURSION_DEPTH,
) -> str:
    """Replace all verified encoded-secret blocks in `text` with `replacement`."""
    if not text:
        return text
    hits = scan_encoded_secrets(
        text,
        known_pii_values=known_pii_values,
        national_id_validators=national_id_validators,
        max_depth=max_depth,
    )
    if not hits:
        return text
    out: list[str] = []
    last = 0
    for hit in hits:
        out.append(text[last : hit.start])
        out.append(replacement)
        last = hit.end
    out.append(text[last:])
    return "".join(out)


__all__ = [
    "DEFAULT_MAX_BLOCK_DECODED_BYTES",
    "DEFAULT_MAX_CANDIDATE_BLOCKS",
    "DEFAULT_MAX_RECURSION_DEPTH",
    "DEFAULT_MAX_TOTAL_DECODED_BYTES",
    "DEFAULT_MIN_PRINTABLE_RATIO",
    "EncodedSecretHit",
    "MIN_KNOWN_PII_MATCH_LEN",
    "format_encoded_secret_fingerprint",
    "redact_encoded_secrets",
    "scan_encoded_secrets",
]
