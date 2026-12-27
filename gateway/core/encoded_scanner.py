"""Pure-stdlib encoded-secret & encoded-PII scanner (strictly acyclic core helper).

Detects secrets, Hard Safety Floor identifiers (provider API keys, PEM private
keys, auth headers, labeled secrets, checksum-validated IBANs, Dutch BSNs,
US SSNs, Luhn payment cards, sensitive auth URLs), and already-vaulted / seeded
known PII smuggled inside common encodings:

1. Base64 / Base64URL (continuous, line-wrapped, `data:<mime>;base64,`, URL-path/
   delimiter-adjacent, percent-encoded URL components, standard or unpadded)
2. Plain hex (`xxd -p`, continuous or line-wrapped, optional `0x` prefix)
3. Formatted hex/octal/char dumps (`xxd`, `hexdump -C`, `od -t x1`, `od -t o1`, `od -c`)
4. Delimited byte arrays (`>= 8` space/comma-separated hex, `0x`-hex, `\\xNN`, or
   decimal `0..255` byte lists)

Security & Wall-2 no-honeypot invariants:
- Python 3 standard library + `.router` only (strictly acyclic).
- Enforces strict per-block decoded byte cap (default 64 KiB), total decoded byte
  cap per call (default 512 KiB), candidate block count cap, cheap token inspection
  cap (preventing budget starvation from benign hashes or camelCase identifiers),
  and recursion depth cap (`max_depth=2`, catching double-encoded payloads like
  `base64(base64(secret))` and `hex(base64(secret))`).
- Rejects non-printable binary blobs, PNG fragments, and random hex/UUID digests
  before charging candidate budget while scanning embedded printable ASCII and
  UTF-16LE/UTF-16BE runs (`len >= 16`) against ultra-low-FP Hard-Floor patterns
  (PEM private keys and provider tokens).
- NEVER stores, logs, or echoes decoded plaintext in `EncodedSecretHit`, `repr()`,
  fingerprints, or exceptions — exposes ONLY masked metadata fingerprints such as
  `encoded_secret:base64(len=64)`.
"""

from __future__ import annotations

import base64
import binascii
from collections import OrderedDict
from dataclasses import dataclass
import math
import re
import threading
from typing import Iterable, Iterator, Mapping, Sequence
import urllib.parse

from .router import (
    has_provider_secret,
    has_valid_iban,
    is_non_secret_code_expr,
    is_sensitive_url_param as _is_sensitive_url_param,
    is_valid_luhn as _is_valid_luhn,
    is_valid_nl_bsn as _is_valid_nl_bsn,
    is_valid_us_ssn as _is_valid_us_ssn,
    iter_raw_query_param_spans as _iter_raw_query_param_spans,
    looks_like_secret_token as _looks_like_secret_token,
    unquote_deep as _unquote_deep,
)

DEFAULT_MAX_BLOCK_DECODED_BYTES = 64 * 1024  # 64 KiB per encoded block
DEFAULT_MAX_TOTAL_DECODED_BYTES = 512 * 1024  # 512 KiB per top-level scan
DEFAULT_MAX_CANDIDATE_BLOCKS = 256
DEFAULT_MAX_TOKEN_INSPECTIONS = 4096
DEFAULT_MAX_TOTAL_INSPECTED_BYTES = 4 * 1024 * 1024  # 4 MiB cheap pre-filter ceiling
DEFAULT_MAX_RECURSION_DEPTH = 2
DEFAULT_MIN_PRINTABLE_RATIO = 0.75
MIN_KNOWN_PII_MATCH_LEN = 6
DEFAULT_KNOWN_PII_PATTERN_CACHE_SIZE = 512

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
_URL_START_RE = re.compile(r"https?://", re.IGNORECASE)
_URL_STOP_CHARS = frozenset("<>\"'`|")
_URL_USERINFO_RE = re.compile(r"^https?://([^/?#]+)@", re.IGNORECASE)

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
    r"(?:[ \t_-]*(?:number|nummer|nr\.?|no\.?|id))?(?:[\"']?[ \t]*[:=#-])?[ \t]*[\"']?[ \t]*$",
    re.IGNORECASE,
)

# Binary-embedded Hard-Floor ASCII & UTF-16LE/BE secret run extractors (len >= 16 chars).
_PRINTABLE_ASCII_RUN_RE = re.compile(rb"[\t\n\r\x20-\x7e]{16,}")
_UTF16LE_ASCII_RUN_RE = re.compile(rb"(?:[\t\n\r\x20-\x7e]\x00){16,}")
_UTF16BE_ASCII_RUN_RE = re.compile(rb"(?:\x00[\t\n\r\x20-\x7e]){16,}")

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
    r"[ \t]{2,}\|([^\r\n]*)\|[ \t]*$"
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

_INLINE_HEX_RE = re.compile(r"(?<![0-9A-Za-z_])(?:0[xX])?[0-9a-fA-F]{12,}(?![0-9A-Za-z_])")
_ESCAPED_HEX_RUN_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
_HEX_LINE_RE = re.compile(r"^[ \t]*(?:0[xX])?[0-9a-fA-F]{12,}[ \t]*$")
_HEX_CONT_LINE_RE = re.compile(r"^[ \t]*[0-9a-fA-F]{2,}[ \t]*$")

_DATA_URI_B64_PREFIX_RE = re.compile(
    r"(?:^|[\s(\"'`=:;])data:(?:[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+)?(?:;[A-Za-z0-9._=-]+)*;base64,",
    re.IGNORECASE,
)
_B64_STD_LINE_RE = re.compile(r"^[ \t]*[A-Za-z0-9+/]{16,}={0,2}[ \t]*$")
_B64_STD_CONT_RE = re.compile(r"^[ \t]*[A-Za-z0-9+/]{1,}={0,2}[ \t]*$")
_B64_URL_LINE_RE = re.compile(r"^[ \t]*[A-Za-z0-9_-]{16,}={0,2}[ \t]*$")
_B64_URL_CONT_RE = re.compile(r"^[ \t]*[A-Za-z0-9_-]{1,}={0,2}[ \t]*$")
_PLAIN_PROSE_WORD_RE = re.compile(r"^(?:[A-Z][a-z]{1,15}|[a-z]{2,15})$")

# Allow trailing `/` or `+` (or `-`/`_`) immediately after explicit `={1,2}` padding
# so URL paths (`https://evil.example/{b64}/done`) and `+`/`-`/`_`-delimited tokens match.
_INLINE_B64_STD_RE = re.compile(
    r"(?<![A-Za-z0-9+/])(?:[A-Za-z0-9+/]{6,}={1,2}(?![A-Za-z0-9=])|[A-Za-z0-9+/]{8,}(?![A-Za-z0-9+/=]))"
)
_INLINE_B64_URL_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:[A-Za-z0-9_-]{6,}={1,2}(?![A-Za-z0-9=])|[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_=-]))"
)

# Exclude sentence-ending `.`, `!`, `?` from array tokens while keeping `_VALID_ARRAY_GAP_RE`
# unchanged so trailing punctuation never truncates the final byte of an IBAN/BSN byte list.
_ARRAY_TOKEN_RE = re.compile(r"[^\s,\[\](){};=:\"'`.!?]+")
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
    max_token_inspections: int = DEFAULT_MAX_TOKEN_INSPECTIONS
    max_total_inspected_bytes: int = DEFAULT_MAX_TOTAL_INSPECTED_BYTES
    total_decoded_bytes: int = 0
    candidates_evaluated: int = 0
    tokens_inspected: int = 0
    total_inspected_bytes: int = 0

    def can_evaluate(self) -> bool:
        return (
            self.candidates_evaluated < self.max_candidate_blocks
            and self.total_decoded_bytes < self.max_total_decoded_bytes
        )

    def can_inspect(self) -> bool:
        return (
            self.tokens_inspected < self.max_token_inspections
            and self.total_inspected_bytes < self.max_total_inspected_bytes
            and self.can_evaluate()
        )

    def record_inspection(self, byte_count: int = 0) -> bool:
        self.tokens_inspected += 1
        if byte_count > 0:
            self.total_inspected_bytes += byte_count
        return (
            self.tokens_inspected <= self.max_token_inspections
            and self.total_inspected_bytes <= self.max_total_inspected_bytes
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
# Pure-stdlib Hard Safety Floor payload checks
# ---------------------------------------------------------------------------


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
        start = m.start(2) if m.group(2) is not None else m.start(4)
        end = m.end(2) if m.group(2) is not None else m.end(4)
        if not val:
            continue
        if not quote:
            while val:
                if val[-1] in ".,;:":
                    val = val[:-1]
                    end -= 1
                elif val[-1] == ")" and val.count(")") > val.count("("):
                    val = val[:-1]
                    end -= 1
                else:
                    break
        if len(val) < 6 or _REDACTED_PLACEHOLDER_RE.fullmatch(val):
            continue
        if val.lower() in _NON_SECRET_WORDS:
            continue
        if not quote:
            if _PURE_NUMERIC_RE.fullmatch(val):
                continue
            key_name = text[m.start() : start].rstrip(" \t:=\"'")
            trailing_char = text[end] if end < len(text) else ""
            if is_non_secret_code_expr(
                key_name,
                val,
                trailing_char=trailing_char,
                preserve_code_syntax=False,
            ):
                continue
            if len(val) < 8 and not _looks_like_secret_token(val):
                continue
        return True
    return False


def _has_verified_iban(text: str) -> bool:
    return has_valid_iban(text)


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


def _is_valid_known_pii_raw(raw_val: object) -> bool:
    if not isinstance(raw_val, str):
        return False
    cleaned = raw_val.strip()
    if len(cleaned) < MIN_KNOWN_PII_MATCH_LEN:
        return False
    if _REDACTED_PLACEHOLDER_RE.fullmatch(cleaned):
        return False
    return True


def _extract_raw_pair(item: object) -> tuple[str, str] | None:
    if isinstance(item, str):
        return (item, "SECRET")
    if isinstance(item, (tuple, list)) and len(item) >= 2 and isinstance(item[0], str):
        return (item[0], str(item[1] or "SECRET"))
    return None


class KnownPiiIndex:
    """Lazy, thread-safe index of known vaulted/seeded PII values for encoded scanning.

    Normalizes and deduplicates `(cleaned, cf, norm_lbl, left_b, right_b)` lazily on
    the first decoded-plaintext inspection (zero normalization and zero `re.compile`
    calls when scanned text contains no decoded candidates), and compiles boundary
    regexes ONLY on demand when `cf in decoded_cf` holds (with a bounded LRU cache).

    Wall-2 no-honeypot invariant: `__repr__` never exposes raw PII values.
    """

    def __init__(
        self,
        known_pii_values: (
            KnownPiiIndex
            | Mapping[str, str]
            | Sequence[tuple[str, str]]
            | Iterable[str]
            | Iterable[tuple[str, str]]
            | None
        ) = None,
        *,
        base: KnownPiiIndex | None = None,
        max_pattern_cache: int = DEFAULT_KNOWN_PII_PATTERN_CACHE_SIZE,
    ) -> None:
        if isinstance(max_pattern_cache, bool) or not isinstance(max_pattern_cache, int) or max_pattern_cache < 0:
            raise ValueError("max_pattern_cache must be a non-negative integer.")
        self._lock = threading.Lock()
        self._max_pattern_cache: int = max_pattern_cache
        self._pattern_cache: OrderedDict[tuple[str, str, str], re.Pattern[str]] = OrderedDict()
        # Each normalized entry is `(raw_len, priority, cleaned, cf, norm_lbl, left_b, right_b)`.
        self._entries: tuple[tuple[int, int, str, str, str, str, str], ...] | None = None
        self._has_any_local: bool | None = None
        self._raw_source: object = None
        self._raw_ranked: tuple[tuple[str, str, int], ...] | None = None
        self._raw_iter: Iterator[object] | None = None
        self._raw_buf: list[object] | None = None
        self._base: KnownPiiIndex | None = base

        if isinstance(known_pii_values, KnownPiiIndex):
            if base is None:
                self._base = known_pii_values
                self._entries = ()
                self._has_any_local = False
            else:
                self._raw_source = known_pii_values
        elif known_pii_values is None or isinstance(known_pii_values, (str, bytes, bytearray)):
            self._entries = ()
            self._has_any_local = False
        elif isinstance(known_pii_values, (Mapping, list, tuple, set, frozenset)):
            if not known_pii_values:
                self._entries = ()
                self._has_any_local = False
            else:
                self._raw_source = known_pii_values
        else:
            self._raw_iter = iter(known_pii_values)
            self._raw_buf = []

    @classmethod
    def _from_ranked(
        cls,
        ranked_pairs: Sequence[tuple[str, str, int]],
        *,
        base: KnownPiiIndex | None = None,
        max_pattern_cache: int = DEFAULT_KNOWN_PII_PATTERN_CACHE_SIZE,
    ) -> KnownPiiIndex:
        inst = cls(None, base=base, max_pattern_cache=max_pattern_cache)
        if ranked_pairs:
            inst._entries = None
            inst._has_any_local = None
            inst._raw_ranked = tuple(ranked_pairs)
        return inst

    @property
    def is_materialized(self) -> bool:
        return self._entries is not None

    @property
    def pattern_cache_size(self) -> int:
        with self._lock:
            return len(self._pattern_cache)

    def __repr__(self) -> str:
        entries = self._entries
        count_str = str(len(entries)) if entries is not None else "lazy"
        with self._lock:
            cache_sz = len(self._pattern_cache)
        return (
            f"KnownPiiIndex(entries={count_str}, has_base={self._base is not None}, "
            f"cached_patterns={cache_sz})"
        )

    def has_any(self) -> bool:
        """Return True iff at least one valid known-PII entry exists without full materialization."""
        if self._base is not None and self._base.has_any():
            return True
        entries = self._entries
        if entries is not None:
            return bool(entries)
        cached = self._has_any_local
        if cached is not None:
            return cached
        with self._lock:
            if self._entries is not None:
                return bool(self._entries)
            if self._has_any_local is not None:
                return self._has_any_local
            if self._raw_ranked is not None:
                for raw_val, _lbl, _prio in self._raw_ranked:
                    if _is_valid_known_pii_raw(raw_val):
                        self._has_any_local = True
                        return True
                self._raw_ranked = None
                self._entries = ()
                self._has_any_local = False
                return False
            src = self._raw_source
            if isinstance(src, KnownPiiIndex):
                found = src.has_any()
                self._has_any_local = found
                if not found:
                    self._raw_source = None
                    self._entries = ()
                return found
            if isinstance(src, Mapping):
                for raw_val in src.keys():
                    if _is_valid_known_pii_raw(raw_val):
                        self._has_any_local = True
                        return True
                self._raw_source = None
                self._entries = ()
                self._has_any_local = False
                return False
            if isinstance(src, (list, tuple, set, frozenset)):
                for item in src:
                    pair = _extract_raw_pair(item)
                    if pair is not None and _is_valid_known_pii_raw(pair[0]):
                        self._has_any_local = True
                        return True
                self._raw_source = None
                self._entries = ()
                self._has_any_local = False
                return False
            if self._raw_iter is not None:
                assert self._raw_buf is not None
                for item in self._raw_iter:
                    self._raw_buf.append(item)
                    pair = _extract_raw_pair(item)
                    if pair is not None and _is_valid_known_pii_raw(pair[0]):
                        self._has_any_local = True
                        return True
                self._raw_iter = None
                self._raw_buf = None
                self._entries = ()
                self._has_any_local = False
                return False
            self._entries = ()
            self._has_any_local = False
            return False

    def __bool__(self) -> bool:
        return self.has_any()

    def _ensure_entries(self) -> tuple[tuple[int, int, str, str, str, str, str], ...]:
        entries = self._entries
        if entries is not None:
            return entries
        with self._lock:
            if self._entries is not None:
                return self._entries
            pairs: list[tuple[str, str, int]] = []
            if self._raw_ranked is not None:
                for raw_val, raw_lbl, prio in self._raw_ranked:
                    if isinstance(raw_val, str):
                        pairs.append((raw_val, str(raw_lbl or "SECRET"), int(prio)))
            elif isinstance(self._raw_source, KnownPiiIndex):
                cur: KnownPiiIndex | None = self._raw_source
                while cur is not None:
                    for _rlen, prio, cleaned, _cf, norm_lbl, _lb, _rb in cur._ensure_entries():
                        pairs.append((cleaned, norm_lbl, prio))
                    cur = cur._base
            elif isinstance(self._raw_source, Mapping):
                for raw_val, raw_lbl in self._raw_source.items():
                    if isinstance(raw_val, str):
                        pairs.append((raw_val, str(raw_lbl or "SECRET"), 0))
            elif isinstance(self._raw_source, (list, tuple, set, frozenset)):
                for item in self._raw_source:
                    pair = _extract_raw_pair(item)
                    if pair is not None:
                        pairs.append((pair[0], pair[1], 0))
            elif self._raw_iter is not None or self._raw_buf is not None:
                if self._raw_buf:
                    for item in self._raw_buf:
                        pair = _extract_raw_pair(item)
                        if pair is not None:
                            pairs.append((pair[0], pair[1], 0))
                if self._raw_iter is not None:
                    for item in self._raw_iter:
                        pair = _extract_raw_pair(item)
                        if pair is not None:
                            pairs.append((pair[0], pair[1], 0))

            pairs.sort(key=lambda item: (-len(item[0]), item[2]))
            normalized: list[tuple[int, int, str, str, str, str, str]] = []
            seen: set[str] = set()
            for raw_val, raw_lbl, prio in pairs:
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
                normalized.append((len(raw_val), prio, cleaned, cf, norm_lbl, left_b, right_b))

            result = tuple(normalized)
            self._has_any_local = bool(result)
            self._raw_source = None
            self._raw_ranked = None
            self._raw_iter = None
            self._raw_buf = None
            self._entries = result
            return result

    def __len__(self) -> int:
        if self._base is None:
            return len(self._ensure_entries())
        seen_cf: set[str] = set()
        cur: KnownPiiIndex | None = self
        while cur is not None:
            for entry in cur._ensure_entries():
                seen_cf.add(entry[3])
            cur = cur._base
        return len(seen_cf)

    def _get_pattern(self, cleaned: str, left_b: str, right_b: str) -> re.Pattern[str]:
        if self._max_pattern_cache <= 0:
            return re.compile(f"{left_b}{re.escape(cleaned)}{right_b}", re.IGNORECASE)
        key = (cleaned, left_b, right_b)
        with self._lock:
            pat = self._pattern_cache.get(key)
            if pat is not None:
                self._pattern_cache.move_to_end(key)
                return pat
        compiled = re.compile(f"{left_b}{re.escape(cleaned)}{right_b}", re.IGNORECASE)
        with self._lock:
            existing = self._pattern_cache.get(key)
            if existing is not None:
                self._pattern_cache.move_to_end(key)
                return existing
            self._pattern_cache[key] = compiled
            while len(self._pattern_cache) > self._max_pattern_cache:
                self._pattern_cache.popitem(last=False)
        return compiled

    def _best_match(
        self,
        decoded_text: str,
        decoded_cf: str,
    ) -> tuple[int, int, str] | None:
        best: tuple[int, int, str] | None = None
        if self._base is not None:
            best = self._base._best_match(decoded_text, decoded_cf)
        entries = self._ensure_entries()
        for raw_len, prio, cleaned, cf, norm_lbl, left_b, right_b in entries:
            if best is not None and (raw_len < best[0] or (raw_len == best[0] and prio >= best[1])):
                break
            if cf in decoded_cf:
                pat = self._get_pattern(cleaned, left_b, right_b)
                if pat.search(decoded_text):
                    best = (raw_len, prio, norm_lbl)
                    break
        return best

    def match(
        self,
        decoded_text: str,
        *,
        decoded_cf: str | None = None,
    ) -> tuple[str, str, bool] | None:
        """Return `('vaulted_pii', label, False)` if any indexed value matches `decoded_text`."""
        if not decoded_text or len(decoded_text) < MIN_KNOWN_PII_MATCH_LEN:
            return None
        cf_text = decoded_text.casefold() if decoded_cf is None else decoded_cf
        best = self._best_match(decoded_text, cf_text)
        if best is None:
            return None
        return ("vaulted_pii", best[2], False)


def compile_known_pii_index(
    known_pii_values: (
        KnownPiiIndex
        | Mapping[str, str]
        | Sequence[tuple[str, str]]
        | Iterable[str]
        | Iterable[tuple[str, str]]
        | None
    ),
    *,
    max_pattern_cache: int = DEFAULT_KNOWN_PII_PATTERN_CACHE_SIZE,
) -> KnownPiiIndex:
    """Return a reusable lazy `KnownPiiIndex` (pass-through if already a `KnownPiiIndex`)."""
    if isinstance(known_pii_values, KnownPiiIndex):
        return known_pii_values
    return KnownPiiIndex(known_pii_values, max_pattern_cache=max_pattern_cache)


def _normalize_known_pii_entries(
    known_pii_values: (
        KnownPiiIndex
        | Mapping[str, str]
        | Sequence[tuple[str, str]]
        | Iterable[str]
        | Iterable[tuple[str, str]]
        | None
    ),
) -> KnownPiiIndex:
    """Wrap or return a lazy `KnownPiiIndex` without eager per-entry `re.compile()`."""
    return compile_known_pii_index(known_pii_values)


def _inspect_decoded_plaintext(
    decoded_text: str,
    *,
    validators: frozenset[str],
    compiled_known_pii: KnownPiiIndex | Sequence[tuple[str, str, str, re.Pattern[str]]] | None,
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
        if isinstance(compiled_known_pii, KnownPiiIndex):
            matched = compiled_known_pii.match(decoded_text, decoded_cf=decoded_cf)
            if matched is not None:
                return matched
        else:
            for _orig, cf, lbl, pat in compiled_known_pii:
                if cf in decoded_cf and pat.search(decoded_text):
                    return ("vaulted_pii", lbl, False)

    return None


def _inspect_binary_embedded_hard_secrets(raw_bytes: bytes) -> tuple[str, str, bool] | None:
    """Scan binary blobs failing `min_printable_ratio` for ASCII / UTF-16LE / UTF-16BE hard secrets.

    Uses only ultra-low-FP Hard-Floor patterns (PEM private keys and provider tokens) on
    extracted `>= 16`-char runs so benign binary blobs (PNG/ZIP/random hashes) stay zero-FP.
    """
    if not raw_bytes or len(raw_bytes) < 16:
        return None
    for m in _PRINTABLE_ASCII_RUN_RE.finditer(raw_bytes):
        run_text = m.group(0).decode("ascii")
        if _PEM_PRIVATE_KEY_RE.search(run_text):
            return ("pem_key", "SECRET", True)
        if has_provider_secret(run_text):
            return ("provider_secret", "SECRET", True)
    if b"\x00" in raw_bytes and len(raw_bytes) >= 32:
        for pat, offset in ((_UTF16LE_ASCII_RUN_RE, 0), (_UTF16BE_ASCII_RUN_RE, 1)):
            for m in pat.finditer(raw_bytes):
                run_text = m.group(0)[offset::2].decode("ascii")
                if _PEM_PRIVATE_KEY_RE.search(run_text):
                    return ("pem_key", "SECRET", True)
                if has_provider_secret(run_text):
                    return ("provider_secret", "SECRET", True)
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


def _is_inspectable_payload(
    raw_bytes: bytes,
    *,
    min_printable_ratio: float,
    ascii_preview: str = "",
) -> bool:
    """Return True if `raw_bytes` is printable UTF-8, carries an embedded binary hard secret, or has ASCII preview."""
    if _decode_printable_utf8(raw_bytes, min_printable_ratio=min_printable_ratio) is not None:
        return True
    if _inspect_binary_embedded_hard_secrets(raw_bytes) is not None:
        return True
    if ascii_preview and len(ascii_preview) >= 6:
        return True
    return False


def _has_nonprintable_edge_bytes(raw_bytes: bytes, edge_chars: int = 6) -> bool:
    """Return True if decoded leading or trailing text edges contain invalid/non-printable chars."""
    if not raw_bytes:
        return False
    replaced = raw_bytes.decode("utf-8", errors="replace")
    head = replaced[:edge_chars]
    tail = replaced[-edge_chars:]
    for ch in head + tail:
        if ch == "\ufffd":
            return True
        if ch not in ("\n", "\r", "\t") and not (ord(ch) >= 0x20 and ch.isprintable()):
            return True
    return False


def _looks_like_text_or_utf16_prefix(raw_bytes: bytes) -> bool:
    """Quick O(1) prefix filter distinguishing text/UTF-16/NUL-padded lines from random hashes."""
    if not raw_bytes:
        return False
    n = len(raw_bytes)
    printable = sum(1 for b in raw_bytes if b in (9, 10, 13) or 0x20 <= b <= 0x7E)
    nul_count = raw_bytes.count(0)
    # Printable ASCII, UTF-16LE/BE (~50% ASCII + ~50% NUL), or NUL-padded binary prefix (P2-1).
    if (printable + nul_count) / n >= 0.85:
        return True
    # Valid multi-byte UTF-8 text (allow at most 3 trailing incomplete-sequence bytes at wrap).
    replaced = raw_bytes.decode("utf-8", errors="replace")
    valid_printable = sum(
        len(ch.encode("utf-8"))
        for ch in replaced
        if ch != "\ufffd" and (ch in ("\n", "\r", "\t") or (ord(ch) >= 0x20 and ch.isprintable()))
    )
    return (valid_printable / n) >= 0.80 and (n - valid_printable) <= 3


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


def _parse_od_c_line(rest: str, *, require_min_tokens: bool) -> tuple[bytes, int] | None:
    """Parse one `od -c` body, returning `(decoded_bytes, cells_covered)` or `None`.

    Handles BSD/macOS UTF-8 literal non-ASCII glyphs (emitting UTF-8 bytes), `**`
    continuation placeholders (0 extra bytes, 1 cell), octal escapes, C escapes, and
    4-column space preservation.
    """
    matches = list(_NON_WS_TOKEN_RE.finditer(rest))
    if not matches:
        return None
    if require_min_tokens and len(matches) < 2:
        # Single token on a standalone line is too ambiguous unless part of a multi-line dump.
        return None

    parsed_tokens: list[tuple[int, int, bytes]] = []
    for m in matches:
        tok = m.group(0)
        if tok == "**":
            # BSD/macOS UTF-8 multi-byte continuation cell (UTF-8 bytes already emitted by glyph).
            tok_bytes = b""
        elif len(tok) == 1:
            code = ord(tok)
            if 0x21 <= code <= 0x7E:
                tok_bytes = bytes((code,))
            elif code >= 0x80 and tok.isprintable():
                tok_bytes = tok.encode("utf-8")
            else:
                return None
        elif tok in _OD_C_ESCAPES:
            tok_bytes = bytes((_OD_C_ESCAPES[tok],))
        elif _OD_C_OCTAL_RE.fullmatch(tok):
            byte_val = int(tok, 8)
            if byte_val > 255:
                return None
            tok_bytes = bytes((byte_val,))
        else:
            return None
        parsed_tokens.append((m.start(), m.end(), tok_bytes))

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
    cells_covered = 0
    first_end = parsed_tokens[0][1]
    # On BSD/macOS (`   a` -> end=5) and GNU (`  a` -> end=4), leading spaces represent 0x20 bytes.
    if first_end >= 8:
        leading_spaces = (first_end - 4) // 4
        if leading_spaces > 0:
            out.extend(b" " * leading_spaces)
            cells_covered += leading_spaces

    for idx, (tok_s, tok_e, tok_bytes) in enumerate(parsed_tokens):
        if idx > 0:
            prev_e = parsed_tokens[idx - 1][1]
            delta = tok_e - prev_e
            gap_spaces = 0
            if delta > 4 and delta % 4 == 0:
                gap_spaces = (delta // 4) - 1
            elif (tok_s - prev_e) >= 5:
                gap_spaces = (tok_s - prev_e) // 4
            if gap_spaces > 0:
                out.extend(b" " * gap_spaces)
                cells_covered += gap_spaces
        if tok_bytes:
            out.extend(tok_bytes)
        cells_covered += 1

    return (bytes(out), cells_covered)


def _classify_dump_line(
    content: str,
    *,
    active_kind: str | None,
) -> tuple[str, str, bytes, str, int] | None:
    """Classify a single line as `xxd`, `hexdump`, `od_x1`, `od_o1`, or `od_c`.

    Returns `(kind, offset_str, line_bytes, ascii_preview, od_c_cells)` or `None`.
    """
    # 1. `xxd` (`00000000: 736b 2d70 ...  ascii`)
    m_xxd = _XXD_LINE_RE.match(content)
    if m_xxd:
        offset_str = m_xxd.group(1)
        body = m_xxd.group(2)
        m_cols = _XXD_HEX_COLS_RE.match(body)
        if m_cols:
            hex_str = m_cols.group(1).replace(" ", "")
            ascii_col = m_cols.group(2) or ""
            try:
                return ("xxd", offset_str, bytes.fromhex(hex_str), ascii_col, 0)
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
                    return ("xxd", offset_str, raw, ascii_col, 0)
                except ValueError:
                    pass

    # 2. `hexdump -C` (`00000000  73 6b ...  |ascii|`)
    m_hd = _HEXDUMP_LINE_RE.match(content)
    if m_hd:
        offset_str = m_hd.group(1)
        hex_str = re.sub(r"[ \t]+", "", m_hd.group(2))
        ascii_col = m_hd.group(3)
        try:
            return ("hexdump", offset_str, bytes.fromhex(hex_str), ascii_col, 0)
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
                    return ("od_x1", offset_str, bytes.fromhex("".join(toks)), "", 0)
                except ValueError:
                    pass
        if _OD_O1_BODY_RE.fullmatch(rest):
            toks = rest.split()
            if active_kind == "od_o1" or len(toks) >= 2:
                vals = [int(t, 8) for t in toks]
                if all(0 <= v <= 255 for v in vals):
                    return ("od_o1", offset_str, bytes(vals), "", 0)
        od_c_parsed = _parse_od_c_line(rest, require_min_tokens=(active_kind != "od_c"))
        if od_c_parsed is not None:
            od_c_bytes, od_c_cells = od_c_parsed
            return ("od_c", offset_str, od_c_bytes, "", od_c_cells)

    return None


def _extract_formatted_dump_blocks(
    lines: Sequence[tuple[int, int, str]],
    *,
    max_block_bytes: int,
    max_candidates: int,
    budget: _ScanBudget,
) -> list[_CandidateBlock]:
    """Extract consecutive `xxd` / `hexdump -C` / `od -t x1` / `od -t o1` / `od -c` blocks."""
    blocks: list[_CandidateBlock] = []

    active_kind: str | None = None
    active_start: int = 0
    active_end: int = 0
    active_offset_len: int = 0
    buf = bytearray()
    ascii_parts: list[str] = []
    last_line_bytes: bytes = b""
    pending_od_c_trailing_spaces: int = 0

    def _flush_pending_od_c_spaces() -> None:
        nonlocal pending_od_c_trailing_spaces, last_line_bytes
        if active_kind == "od_c" and pending_od_c_trailing_spaces > 0:
            pad = b" " * pending_od_c_trailing_spaces
            if len(buf) < max_block_bytes:
                buf.extend(pad[: max_block_bytes - len(buf)])
            last_line_bytes = last_line_bytes + pad
            pending_od_c_trailing_spaces = 0

    def _flush() -> None:
        nonlocal active_kind, active_start, active_end, active_offset_len
        nonlocal last_line_bytes, pending_od_c_trailing_spaces
        if active_kind is not None and len(buf) >= 6 and len(blocks) < max_candidates and budget.can_inspect():
            raw_bytes = bytes(buf[:max_block_bytes])
            ascii_joined = "".join(ascii_parts)[:max_block_bytes]
            budget.record_inspection(len(raw_bytes))
            if _is_inspectable_payload(
                raw_bytes,
                min_printable_ratio=budget.min_printable_ratio,
                ascii_preview=ascii_joined,
            ):
                blocks.append(
                    _CandidateBlock(
                        start=active_start,
                        end=active_end,
                        encoding=active_kind,
                        decoded_bytes=raw_bytes,
                        ascii_preview=ascii_joined,
                    )
                )
        active_kind = None
        active_start = 0
        active_end = 0
        active_offset_len = 0
        buf.clear()
        ascii_parts.clear()
        last_line_bytes = b""
        pending_od_c_trailing_spaces = 0

    num_lines = len(lines)
    for line_idx, (line_start, line_end, content) in enumerate(lines):
        if len(blocks) >= max_candidates or not budget.can_inspect():
            break
        if not content.strip():
            _flush()
            continue

        if active_kind is not None:
            if _REPEAT_STAR_LINE_RE.fullmatch(content) and last_line_bytes:
                _flush_pending_od_c_spaces()
                active_end = line_end
                if len(buf) < max_block_bytes:
                    buf.extend(last_line_bytes[: max_block_bytes - len(buf)])
                continue
            m_bare = _BARE_OFFSET_LINE_RE.fullmatch(content)
            if m_bare and active_kind in ("hexdump", "od_x1", "od_o1", "od_c") and len(m_bare.group(1)) == active_offset_len:
                # An intermediate 16-space `od -c` line has >= 16 trailing spaces and is followed by another `od -c` line.
                if (
                    active_kind == "od_c"
                    and (len(content) - len(content.rstrip(" "))) >= 16
                    and line_idx + 1 < num_lines
                ):
                    nxt_parsed = _classify_dump_line(lines[line_idx + 1][2], active_kind="od_c")
                    if nxt_parsed is not None and nxt_parsed[0] == "od_c" and set(nxt_parsed[1]) != {"0"}:
                        _flush_pending_od_c_spaces()
                        space_line = b" " * 16
                        active_end = line_end
                        last_line_bytes = space_line
                        if len(buf) < max_block_bytes:
                            buf.extend(space_line[: max_block_bytes - len(buf)])
                        continue
                active_end = line_end
                _flush()
                continue

        # Support starting an `od -c` block on an all-space line followed immediately by an `od -c` line.
        if active_kind is None:
            m_bare_start = _BARE_OFFSET_LINE_RE.fullmatch(content)
            if (
                m_bare_start
                and (len(content) - len(content.rstrip(" "))) >= 16
                and line_idx + 1 < num_lines
            ):
                nxt_parsed = _classify_dump_line(lines[line_idx + 1][2], active_kind="od_c")
                if nxt_parsed is not None and nxt_parsed[0] == "od_c" and set(nxt_parsed[1]) != {"0"}:
                    active_kind = "od_c"
                    active_start = line_start
                    active_end = line_end
                    active_offset_len = len(m_bare_start.group(1))
                    space_line = b" " * 16
                    last_line_bytes = space_line
                    buf.extend(space_line[:max_block_bytes])
                    pending_od_c_trailing_spaces = 0
                    continue

        parsed = _classify_dump_line(content, active_kind=active_kind)
        if parsed is None:
            _flush()
            continue

        kind, offset_str, line_bytes, ascii_col, od_c_cells = parsed
        if active_kind is not None and kind != active_kind:
            _flush()

        if active_kind == "od_c":
            # Previous `od -c` line is confirmed non-final; restore any trailing 0x20 cells up to 16.
            _flush_pending_od_c_spaces()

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
        if kind == "od_c":
            pending_od_c_trailing_spaces = max(0, 16 - od_c_cells) if 0 < od_c_cells < 16 else 0
        else:
            pending_od_c_trailing_spaces = 0

    _flush()
    return blocks[:max_candidates]


def _extract_delimited_byte_array_blocks(
    text: str,
    *,
    max_block_bytes: int,
    max_candidates: int,
    budget: _ScanBudget,
) -> list[_CandidateBlock]:
    """Single-pass streaming O(N) extraction of `>= 8` hex, `0x`-hex, `\\xNN`, and decimal byte arrays."""
    blocks: list[_CandidateBlock] = []

    # 1. Contiguous `\xNN` escaped byte runs (`>= 8` bytes).
    for m in _ESCAPED_HEX_RUN_RE.finditer(text):
        if len(blocks) >= max_candidates or not budget.can_inspect():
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
            budget.record_inspection(len(decoded))
            if _is_inspectable_payload(decoded, min_printable_ratio=budget.min_printable_ratio):
                blocks.append(_CandidateBlock(m.start(), m.end(), "hex_bytes", decoded))

    # 2. Single streaming pass tracking `hex_0x`, `hex_plain`, and `decimal` runs concurrently.
    #    Each entry stores `[start, end, count, bytearray]`.
    run_starts = [0, 0, 0]
    run_ends = [0, 0, 0]
    run_counts = [0, 0, 0]
    run_bufs = [bytearray(), bytearray(), bytearray()]
    run_encodings = ("hex_bytes", "hex_bytes", "decimal_bytes")

    def _flush_run(kind_idx: int) -> None:
        if run_counts[kind_idx] >= 8 and len(blocks) < max_candidates and budget.can_inspect():
            decoded = bytes(run_bufs[kind_idx])
            budget.record_inspection(len(decoded))
            if _is_inspectable_payload(decoded, min_printable_ratio=budget.min_printable_ratio):
                blocks.append(
                    _CandidateBlock(
                        run_starts[kind_idx],
                        run_ends[kind_idx],
                        run_encodings[kind_idx],
                        decoded,
                    )
                )
        run_counts[kind_idx] = 0
        run_bufs[kind_idx].clear()

    prev_end: int | None = None
    for m in _ARRAY_TOKEN_RE.finditer(text):
        if len(blocks) >= max_candidates or not budget.can_inspect():
            break
        tok_s = m.group(0)
        tok_start = m.start()
        tok_end = m.end()

        if prev_end is not None:
            gap = text[prev_end:tok_start]
            if not _VALID_ARRAY_GAP_RE.fullmatch(gap):
                _flush_run(0)
                _flush_run(1)
                _flush_run(2)

        # Classify token for all 3 byte-array representations in one pass.
        vals: tuple[int | None, int | None, int | None] = (
            int(tok_s[2:], 16) if _HEX_0X_BYTE_RE.fullmatch(tok_s) else None,
            int(tok_s, 16) if _HEX_2_BYTE_RE.fullmatch(tok_s) else None,
            int(tok_s, 10) if _DEC_BYTE_RE.fullmatch(tok_s) else None,
        )
        for kind_idx, byte_val in enumerate(vals):
            if byte_val is not None:
                if run_counts[kind_idx] == 0:
                    run_starts[kind_idx] = tok_start
                run_ends[kind_idx] = tok_end
                run_counts[kind_idx] += 1
                if len(run_bufs[kind_idx]) < max_block_bytes:
                    run_bufs[kind_idx].append(byte_val)
            elif run_counts[kind_idx] > 0:
                _flush_run(kind_idx)

        prev_end = tok_end

    _flush_run(0)
    _flush_run(1)
    _flush_run(2)
    return blocks[:max_candidates]


def _extract_plain_hex_blocks(
    text: str,
    *,
    lines: Sequence[tuple[int, int, str]],
    has_known_pii: bool,
    max_block_bytes: int,
    max_candidates: int,
    budget: _ScanBudget,
) -> tuple[list[_CandidateBlock], set[tuple[int, int]]]:
    """Extract continuous & line-wrapped plain hex runs (`>= 12` with known PII, `>= 18` always)."""
    blocks: list[_CandidateBlock] = []
    seen_spans: set[tuple[int, int]] = set()
    plain_hex_spans: set[tuple[int, int]] = set()
    min_hex_chars = 12 if has_known_pii else 18

    # 1. Line-wrapped hex (`xxd -p` wraps at 60 hex chars/line).
    idx = 0
    num_lines = len(lines)
    while idx < num_lines and len(blocks) < max_candidates and budget.can_inspect():
        s0, e0, c0 = lines[idx]
        if not _HEX_LINE_RE.fullmatch(c0):
            idx += 1
            continue
        stripped0 = c0.strip()
        lead_ws = len(c0) - len(c0.lstrip(" \t"))
        trail_ws = len(c0) - len(c0.rstrip(" \t"))
        has_0x = stripped0.startswith(("0x", "0X"))
        hex0 = stripped0[2:] if has_0x else stripped0
        line0_span = (s0 + lead_ws, e0 - trail_ws)
        if len(hex0) >= min_hex_chars and len(hex0) % 2 == 0:
            plain_hex_spans.add(line0_span)

        # Reject random binary digest lines (e.g. SHA-256) in O(1) before greedy multi-line merge.
        if len(hex0) >= 16 and len(hex0) % 2 == 0:
            try:
                raw0 = bytes.fromhex(hex0[: max_block_bytes * 2])
            except ValueError:
                idx += 1
                continue
            budget.record_inspection(len(raw0))
            if not _looks_like_text_or_utf16_prefix(raw0):
                if _inspect_binary_embedded_hard_secrets(raw0) is None:
                    seen_spans.add(line0_span)
                idx += 1
                continue

        first_width = len(hex0)
        parts = [hex0]
        total_hex_chars = len(hex0)
        block_start = line0_span[0]
        block_end = line0_span[1]
        j = idx + 1
        while j < num_lines and total_hex_chars < max_block_bytes * 2:
            _sj, ej, cj = lines[j]
            if not _HEX_CONT_LINE_RE.fullmatch(cj):
                break
            st_j = cj.strip()
            parts.append(st_j)
            total_hex_chars += len(st_j)
            block_end = ej - (len(cj) - len(cj.rstrip(" \t")))
            j += 1
            if len(st_j) < first_width:
                break

        accepted = False
        advance_one_anyway = False
        if len(parts) >= 2:
            joined = "".join(parts)
            if len(joined) >= min_hex_chars and len(joined) % 2 == 0:
                capped = joined[: max_block_bytes * 2]
                try:
                    decoded = bytes.fromhex(capped)
                except ValueError:
                    decoded = b""
                if decoded:
                    budget.record_inspection(len(decoded))
                    if _is_inspectable_payload(decoded, min_printable_ratio=budget.min_printable_ratio):
                        seen_spans.add((block_start, block_end))
                        plain_hex_spans.add((block_start, block_end))
                        blocks.append(_CandidateBlock(block_start, block_end, "hex", decoded))
                        accepted = True
                        if len(parts[0]) != len(parts[1]) and _has_nonprintable_edge_bytes(decoded):
                            advance_one_anyway = True
        idx = (idx + 1) if (not accepted or advance_one_anyway) else j

    # 2. Single-line contiguous hex runs (`>= 12` with known PII, `>= 18` always; optional `0x`).
    for m in _INLINE_HEX_RE.finditer(text):
        if len(blocks) >= max_candidates or not budget.can_inspect():
            break
        raw = m.group(0)
        hex_str = raw[2:] if raw.startswith(("0x", "0X")) else raw
        if len(hex_str) < min_hex_chars or len(hex_str) % 2 != 0:
            continue
        span = (m.start(), m.end())
        plain_hex_spans.add(span)
        if span in seen_spans:
            continue
        capped = hex_str[: max_block_bytes * 2]
        try:
            decoded = bytes.fromhex(capped)
        except ValueError:
            continue
        if decoded:
            budget.record_inspection(len(decoded))
            if _is_inspectable_payload(decoded, min_printable_ratio=budget.min_printable_ratio):
                seen_spans.add(span)
                blocks.append(_CandidateBlock(span[0], span[1], "hex", decoded))

    return blocks[:max_candidates], plain_hex_spans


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


def _is_plausible_b64_token(raw: str, *, is_url: bool, has_known_pii: bool) -> bool:
    """Fast length, alphabet, and single-case alpha-word guard before Base64 decoding."""
    min_len = 8 if has_known_pii else 12
    if len(raw) < min_len:
        return False
    if is_url and ("-" not in raw and "_" not in raw):
        return False
    # Reject pure single-case or Title-case English/Dutch words when unpadded.
    if not raw.endswith("=") and raw.isalpha() and (raw.islower() or raw.isupper() or raw.istitle()):
        return False
    if len(raw.rstrip("=")) % 4 == 1:
        return False
    return True


def _iter_delimited_b64_subspans(
    raw: str,
    base_start: int,
    *,
    is_url: bool,
    has_known_pii: bool,
) -> Iterator[tuple[int, int, str]]:
    """Yield delimiter-aligned `(abs_start, abs_end, sub_raw)` slices for URL/delimiter-prefixed Base64.

    Handles URL paths (`exfil/<b64>`, `<b64>/done`, `exfil/<b64_with_slash>/done`),
    `+`-prefixed/suffixed tokens (`hello+<b64>`), and Base64URL identifier prefixes
    (`id_<b64url>`, `x-<b64url>`), preserving exact 4-char Base64 alignment.
    """
    delims = ("-", "_") if is_url else ("/", "+")
    delim_positions = [i for i, ch in enumerate(raw) if ch in delims]
    if not delim_positions:
        return

    raw_len = len(raw)
    seen: set[tuple[int, int]] = {(0, raw_len)}

    def _emit(s: int, e: int) -> tuple[int, int, str] | None:
        if (s, e) in seen or e <= s:
            return None
        seen.add((s, e))
        sub = raw[s:e]
        if not _is_plausible_b64_token(sub, is_url=is_url, has_known_pii=has_known_pii):
            return None
        return (base_start + s, base_start + e, sub)

    # 1. Individual segments between consecutive delimiters (fast path for `/<b64>/done`, `hello+<b64>`).
    prev = 0
    for pos in delim_positions[:64]:
        item = _emit(prev, pos)
        if item is not None:
            yield item
        prev = pos + 1
    if len(delim_positions) <= 64:
        item = _emit(prev, raw_len)
        if item is not None:
            yield item

    # 2. Delimiter-bounded multi-segment slices (catches `<b64>` containing internal `/` or `+`
    #    or `<b64url>` containing internal `-` or `_`, e.g. `id_<b64url>`, `exfil/<b64_with_slash>`).
    if len(delim_positions) <= 16:
        starts = [0] + [p + 1 for p in delim_positions]
        ends = list(delim_positions) + [raw_len]
        for s in starts:
            for e in ends:
                if e > s:
                    item = _emit(s, e)
                    if item is not None:
                        yield item
    else:
        for p in delim_positions[:8]:
            item = _emit(p + 1, raw_len)
            if item is not None:
                yield item
        for p in delim_positions[-8:]:
            item = _emit(0, p)
            if item is not None:
                yield item


def _extract_base64_blocks(
    text: str,
    *,
    lines: Sequence[tuple[int, int, str]],
    has_known_pii: bool,
    max_block_bytes: int,
    max_candidates: int,
    budget: _ScanBudget,
    skip_spans: frozenset[tuple[int, int]] | set[tuple[int, int]] = frozenset(),
) -> list[_CandidateBlock]:
    """Extract line-wrapped and inline Base64 / Base64URL candidate blocks."""
    blocks: list[_CandidateBlock] = []
    seen_spans: set[tuple[int, int]] = set()
    max_enc_chars = ((max_block_bytes + 2) // 3) * 4 + 4
    min_wrapped_chars = 12 if has_known_pii else 16

    # 1. Line-wrapped Base64 / Base64URL (including optional `data:<mime>;base64,` on line 0).
    num_lines = len(lines)

    def _scan_wrapped(is_url: bool) -> None:
        line_re = _B64_URL_LINE_RE if is_url else _B64_STD_LINE_RE
        cont_re = _B64_URL_CONT_RE if is_url else _B64_STD_CONT_RE
        enc_name = "base64url" if is_url else "base64"
        idx = 0
        while idx < num_lines and len(blocks) < max_candidates and budget.can_inspect():
            s0, e0, c0 = lines[idx]
            has_data_prefix = False
            st0 = ""
            block_start = s0
            block_end = e0
            if not is_url:
                m_data = _DATA_URI_B64_PREFIX_RE.search(c0)
                if m_data:
                    rest0 = c0[m_data.end() :]
                    if rest0 and _B64_STD_CONT_RE.fullmatch(rest0):
                        st0 = rest0.strip()
                        if st0 and not st0.endswith("="):
                            has_data_prefix = True
                            lead_after = len(rest0) - len(rest0.lstrip(" \t"))
                            trail_ws = len(rest0) - len(rest0.rstrip(" \t"))
                            block_start = s0 + m_data.end() + lead_after
                            block_end = e0 - trail_ws
            if not has_data_prefix:
                if not line_re.fullmatch(c0):
                    idx += 1
                    continue
                st0 = c0.strip()
                if st0.endswith("="):
                    idx += 1
                    continue
                lead_ws = len(c0) - len(c0.lstrip(" \t"))
                trail_ws = len(c0) - len(c0.rstrip(" \t"))
                block_start = s0 + lead_ws
                block_end = e0 - trail_ws
                if (block_start, block_end) in skip_spans:
                    idx += 1
                    continue
                # Fast O(1) prefix rejection for 4-char-aligned random binary/header lines.
                if len(st0) % 4 == 0:
                    dec0 = _decode_base64_str(st0, urlsafe=is_url, max_block_bytes=max_block_bytes)
                    if dec0 is None:
                        idx += 1
                        continue
                    budget.record_inspection(len(dec0))
                    if not _looks_like_text_or_utf16_prefix(dec0):
                        idx += 1
                        continue

            first_width = len(st0)
            parts = [st0]
            total_chars = len(st0)

            j = idx + 1
            while j < num_lines and total_chars < max_enc_chars:
                _sj, ej, cj = lines[j]
                if not cont_re.fullmatch(cj):
                    break
                st_j = cj.strip()
                # Do not swallow a standalone English prose word (e.g., "Thanks") after base64.
                if (
                    _PLAIN_PROSE_WORD_RE.fullmatch(st_j)
                    and len(st_j) < first_width
                    and (total_chars % 4 == 0)
                ):
                    break
                if has_data_prefix and len(parts) == 1 and len(st_j) > first_width:
                    # `data:<mime>;base64,` wrapped at fixed column width leaves line 0 shorter than line 1.
                    first_width = len(st_j)
                parts.append(st_j)
                total_chars += len(st_j)
                block_end = ej - (len(cj) - len(cj.rstrip(" \t")))
                j += 1
                if st_j.endswith("=") or len(st_j) < first_width:
                    break

            accepted = False
            advance_one_anyway = False
            if len(parts) >= 2:
                joined = "".join(parts)
                if len(joined) >= min_wrapped_chars and (not is_url or ("-" in joined or "_" in joined)):
                    decoded = _decode_base64_str(
                        joined,
                        urlsafe=is_url,
                        max_block_bytes=max_block_bytes,
                    )
                    if decoded:
                        budget.record_inspection(len(decoded))
                        if _is_inspectable_payload(decoded, min_printable_ratio=budget.min_printable_ratio):
                            if (block_start, block_end) not in seen_spans:
                                seen_spans.add((block_start, block_end))
                                blocks.append(_CandidateBlock(block_start, block_end, enc_name, decoded))
                            accepted = True
                            if (
                                not has_data_prefix
                                and len(parts) >= 3
                                and len(parts[0]) != len(parts[1])
                                and _has_nonprintable_edge_bytes(decoded)
                            ):
                                advance_one_anyway = True
            idx = (idx + 1) if (not accepted or advance_one_anyway) else j

    _scan_wrapped(is_url=False)
    _scan_wrapped(is_url=True)

    # 2. Inline single-line Base64 / Base64URL tokens (with delimiter sub-segment retry).
    def _scan_inline(is_url: bool) -> None:
        pat = _INLINE_B64_URL_RE if is_url else _INLINE_B64_STD_RE
        enc_name = "base64url" if is_url else "base64"
        delims = ("-", "_") if is_url else ("/", "+")

        def _emit_delimited_subsegments(raw_tok: str, base_start: int) -> None:
            for sub_s, sub_e, sub_raw in _iter_delimited_b64_subspans(
                raw_tok,
                base_start,
                is_url=is_url,
                has_known_pii=has_known_pii,
            ):
                if len(blocks) >= max_candidates or not budget.can_inspect():
                    break
                sub_span = (sub_s, sub_e)
                if sub_span in seen_spans or sub_span in skip_spans:
                    continue
                sub_dec = _decode_base64_str(
                    sub_raw,
                    urlsafe=is_url,
                    max_block_bytes=max_block_bytes,
                )
                if not sub_dec:
                    continue
                budget.record_inspection(len(sub_dec))
                if _is_inspectable_payload(sub_dec, min_printable_ratio=budget.min_printable_ratio):
                    seen_spans.add(sub_span)
                    blocks.append(_CandidateBlock(sub_s, sub_e, enc_name, sub_dec))

        for m in pat.finditer(text):
            if len(blocks) >= max_candidates or not budget.can_inspect():
                break
            raw = m.group(0)
            span = (m.start(), m.end())
            if span in seen_spans or span in skip_spans:
                continue
            has_delims = any(d in raw for d in delims)
            if _is_plausible_b64_token(raw, is_url=is_url, has_known_pii=has_known_pii):
                decoded = _decode_base64_str(raw, urlsafe=is_url, max_block_bytes=max_block_bytes)
                if decoded:
                    budget.record_inspection(len(decoded))
                    if _is_inspectable_payload(decoded, min_printable_ratio=budget.min_printable_ratio):
                        seen_spans.add(span)
                        blocks.append(_CandidateBlock(span[0], span[1], enc_name, decoded))
                        if has_delims and _has_nonprintable_edge_bytes(decoded):
                            _emit_delimited_subsegments(raw, span[0])
                        continue
            if has_delims:
                _emit_delimited_subsegments(raw, span[0])

    _scan_inline(is_url=False)
    _scan_inline(is_url=True)

    return blocks[:max_candidates]


# ---------------------------------------------------------------------------
# Percent-encoded URL component scanning (balanced-paren aware, exact spans)
# ---------------------------------------------------------------------------


def _iter_balanced_url_spans(text: str) -> Iterator[tuple[int, int, str]]:
    """Yield `(start, end, url_str)` with balanced `()` / `[]` tracking for Markdown links."""
    pos = 0
    n = len(text)
    while pos < n:
        m = _URL_START_RE.search(text, pos)
        if not m:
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
        if end > m.end():
            yield start, end, text[start:end]
        pos = max(end, m.end())


def _scan_percent_encoded_urls(
    text: str,
    *,
    depth: int,
    budget: _ScanBudget,
    validators: frozenset[str],
    compiled_known_pii: KnownPiiIndex | Sequence[tuple[str, str, str, re.Pattern[str]]] | None,
) -> list[EncodedSecretHit]:
    """Inspect percent-decoded URL query, fragment, and path segments for encoded secrets."""
    hits: list[EncodedSecretHit] = []

    def _scan_component(
        raw_comp: str,
        abs_start: int,
        abs_end: int,
        *,
        allow_plus_as_space: bool,
    ) -> bool:
        if "%" not in raw_comp or not budget.can_evaluate():
            return False
        variants: list[str] = []
        dec_keep_plus = _unquote_deep(raw_comp)
        if dec_keep_plus != raw_comp:
            variants.append(dec_keep_plus)
        if allow_plus_as_space and "+" in raw_comp:
            dec_plus = _unquote_deep(urllib.parse.unquote_plus(raw_comp))
            if dec_plus != raw_comp and dec_plus not in variants:
                variants.append(dec_plus)
        for dec_val in variants:
            sub_hits = _scan_recursive(
                dec_val,
                depth=depth,
                budget=budget,
                validators=validators,
                compiled_known_pii=compiled_known_pii,
                allow_url_unquote=False,
            )
            if sub_hits:
                hard = [h for h in sub_hits if h.is_hard_secret]
                chosen = hard[0] if hard else sub_hits[0]
                hits.append(
                    EncodedSecretHit(
                        start=abs_start,
                        end=abs_end,
                        encoding=chosen.encoding,
                        encoded_length=(abs_end - abs_start),
                        decoded_length=chosen.decoded_length,
                        depth=chosen.depth,
                        matched_category=chosen.matched_category,
                        label="SECRET" if chosen.is_hard_secret else chosen.label,
                        is_hard_secret=chosen.is_hard_secret,
                    )
                )
                return True
        return False

    for url_start, _url_end, url_str in _iter_balanced_url_spans(text):
        if "%" not in url_str or not budget.can_evaluate():
            continue
        hash_idx = url_str.find("#")
        before_frag = url_str if hash_idx == -1 else url_str[:hash_idx]
        frag_str = "" if hash_idx == -1 else url_str[hash_idx + 1 :]
        q_idx = before_frag.find("?")
        base_str = before_frag if q_idx == -1 else before_frag[:q_idx]
        query_str = "" if q_idx == -1 else before_frag[q_idx + 1 :]

        # 1. Query parameter values (`?q=<percent-encoded-b64>`).
        if query_str and "%" in query_str:
            for _raw_k, raw_v, v_start, v_end in _iter_raw_query_param_spans(query_str, q_idx + 1):
                _scan_component(
                    raw_v,
                    url_start + v_start,
                    url_start + v_end,
                    allow_plus_as_space=True,
                )

        # 2. Fragment parameters and whole fragment (`#q=...`, `#/route?q=...`, `#<blob>`).
        if frag_str and "%" in frag_str:
            frag_offset = hash_idx + 1
            sub_blobs: list[tuple[str, int]] = [(frag_str, frag_offset)]
            sub_q = frag_str.find("?")
            if sub_q != -1:
                sub_blobs.append((frag_str[sub_q + 1 :], frag_offset + sub_q + 1))
            frag_param_hit = False
            for sub_blob, sub_off in sub_blobs:
                if "=" in sub_blob and "%" in sub_blob:
                    for _raw_k, raw_v, v_start, v_end in _iter_raw_query_param_spans(sub_blob, sub_off):
                        if _scan_component(
                            raw_v,
                            url_start + v_start,
                            url_start + v_end,
                            allow_plus_as_space=True,
                        ):
                            frag_param_hit = True
            if not frag_param_hit:
                _scan_component(
                    frag_str,
                    url_start + frag_offset,
                    url_start + len(url_str),
                    allow_plus_as_space=True,
                )

        # 3. Path segments (`/exfil/<percent-encoded-b64>/done`).
        scheme_end = base_str.find("://")
        path_start = base_str.find("/", scheme_end + 3) if scheme_end != -1 else -1
        if path_start != -1 and "%" in base_str[path_start:]:
            seg_pos = path_start + 1
            while seg_pos < len(base_str):
                next_slash = base_str.find("/", seg_pos)
                seg_end = len(base_str) if next_slash == -1 else next_slash
                raw_seg = base_str[seg_pos:seg_end]
                if raw_seg and "%" in raw_seg:
                    _scan_component(
                        raw_seg,
                        url_start + seg_pos,
                        url_start + seg_end,
                        allow_plus_as_space=False,
                    )
                seg_pos = seg_end + 1

    return hits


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
    compiled_known_pii: KnownPiiIndex | Sequence[tuple[str, str, str, re.Pattern[str]]] | None,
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
    else:
        # P2-1: Binary blob failed `min_printable_ratio` — scan printable ASCII & UTF-16LE/BE
        # runs (`len >= 16`) against ultra-low-FP Hard-Floor PEM/provider-token patterns only.
        bin_hit = _inspect_binary_embedded_hard_secrets(raw_bytes)
        if bin_hit is not None:
            return (bin_hit[0], bin_hit[1], bin_hit[2], depth)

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
    compiled_known_pii: KnownPiiIndex | Sequence[tuple[str, str, str, re.Pattern[str]]] | None,
    allow_url_unquote: bool = True,
) -> list[EncodedSecretHit]:
    has_known_pii = bool(compiled_known_pii)
    min_text_len = 8 if has_known_pii else 12
    if not text or len(text) < min_text_len or not budget.can_evaluate():
        return []

    remaining_cands = max(1, budget.max_candidate_blocks - budget.candidates_evaluated)
    per_extractor_cap = remaining_cands

    # S3: Precompute line spans once per `_scan_recursive` invocation.
    lines: list[tuple[int, int, str]] = [
        (m.start(), m.start() + len(raw_line), raw_line)
        for m in _LINE_SPAN_RE.finditer(text)
        for raw_line in (m.group(0).rstrip("\r\n"),)
    ]

    candidates: list[_CandidateBlock] = []
    candidates.extend(
        _extract_formatted_dump_blocks(
            lines,
            max_block_bytes=budget.max_block_decoded_bytes,
            max_candidates=per_extractor_cap,
            budget=budget,
        )
    )
    candidates.extend(
        _extract_delimited_byte_array_blocks(
            text,
            max_block_bytes=budget.max_block_decoded_bytes,
            max_candidates=per_extractor_cap,
            budget=budget,
        )
    )
    hex_blocks, plain_hex_spans = _extract_plain_hex_blocks(
        text,
        lines=lines,
        has_known_pii=has_known_pii,
        max_block_bytes=budget.max_block_decoded_bytes,
        max_candidates=per_extractor_cap,
        budget=budget,
    )
    candidates.extend(hex_blocks)
    candidates.extend(
        _extract_base64_blocks(
            text,
            lines=lines,
            has_known_pii=has_known_pii,
            max_block_bytes=budget.max_block_decoded_bytes,
            max_candidates=per_extractor_cap,
            budget=budget,
            skip_spans=plain_hex_spans,
        )
    )

    hits: list[EncodedSecretHit] = []

    if candidates:
        # Sort longest blocks first so full multi-line dumps/wrapped blocks are evaluated
        # and accepted before any shorter inner line fragments.
        candidates.sort(key=lambda c: (-(c.end - c.start), c.start))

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
                # P1-2: If a delimiter-containing Base64/Base64URL token passed printability
                # but missed a match (e.g. prefix broke word boundary), retry delimited sub-segments.
                if cand.encoding in ("base64", "base64url"):
                    is_url = cand.encoding == "base64url"
                    raw_tok = text[cand.start : cand.end]
                    for sub_s, sub_e, sub_raw in _iter_delimited_b64_subspans(
                        raw_tok,
                        cand.start,
                        is_url=is_url,
                        has_known_pii=has_known_pii,
                    ):
                        if not budget.can_evaluate():
                            break
                        sub_key = (sub_s, sub_e, cand.encoding)
                        if sub_key in seen_eval:
                            continue
                        seen_eval.add(sub_key)
                        sub_dec = _decode_base64_str(
                            sub_raw,
                            urlsafe=is_url,
                            max_block_bytes=budget.max_block_decoded_bytes,
                        )
                        if not sub_dec or len(sub_dec) < 6 or len(sub_dec) > budget.remaining_bytes():
                            continue
                        if not _is_inspectable_payload(sub_dec, min_printable_ratio=budget.min_printable_ratio):
                            continue
                        if not budget.charge(len(sub_dec)):
                            break
                        sub_verdict = _evaluate_candidate_payload(
                            sub_dec,
                            ascii_preview="",
                            depth=depth,
                            budget=budget,
                            validators=validators,
                            compiled_known_pii=compiled_known_pii,
                        )
                        if sub_verdict is not None:
                            matched_category, entity_label, is_hard_secret, hit_depth = sub_verdict
                            hits.append(
                                EncodedSecretHit(
                                    start=sub_s,
                                    end=sub_e,
                                    encoding=cand.encoding,
                                    encoded_length=(sub_e - sub_s),
                                    decoded_length=len(sub_dec),
                                    depth=hit_depth,
                                    matched_category=matched_category,
                                    label="SECRET" if is_hard_secret else entity_label,
                                    is_hard_secret=is_hard_secret,
                                )
                            )
                            if is_hard_secret:
                                accepted_hard_ranges.append((sub_s, sub_e))
                continue

            hit_start, hit_end, hit_byte_len = cand.start, cand.end, byte_len
            matched_category, entity_label, is_hard_secret, hit_depth = verdict

            # P1-2: If a URL-path/delimiter-joined Base64 hit (`example/{b64}`) has non-printable
            # edge bytes, tighten the hit span to the cleanest matching delimited sub-segment (`{b64}`).
            if cand.encoding in ("base64", "base64url") and _has_nonprintable_edge_bytes(cand.decoded_bytes):
                is_url = cand.encoding == "base64url"
                raw_tok = text[cand.start : cand.end]
                best_tight: tuple[int, int, int, tuple[str, str, bool, int]] | None = None
                for sub_s, sub_e, sub_raw in _iter_delimited_b64_subspans(
                    raw_tok,
                    cand.start,
                    is_url=is_url,
                    has_known_pii=has_known_pii,
                ):
                    sub_dec = _decode_base64_str(
                        sub_raw,
                        urlsafe=is_url,
                        max_block_bytes=budget.max_block_decoded_bytes,
                    )
                    if not sub_dec or len(sub_dec) < 6 or _has_nonprintable_edge_bytes(sub_dec):
                        continue
                    sub_verdict = _evaluate_candidate_payload(
                        sub_dec,
                        ascii_preview="",
                        depth=depth,
                        budget=budget,
                        validators=validators,
                        compiled_known_pii=compiled_known_pii,
                    )
                    if sub_verdict is None:
                        continue
                    if is_hard_secret and not sub_verdict[2]:
                        continue
                    if best_tight is None or (sub_e - sub_s) > (best_tight[1] - best_tight[0]):
                        best_tight = (sub_s, sub_e, len(sub_dec), sub_verdict)
                if best_tight is not None:
                    hit_start, hit_end, hit_byte_len, tight_verdict = best_tight
                    matched_category, entity_label, is_hard_secret, hit_depth = tight_verdict

            hit = EncodedSecretHit(
                start=hit_start,
                end=hit_end,
                encoding=cand.encoding,
                encoded_length=(hit_end - hit_start),
                decoded_length=hit_byte_len,
                depth=hit_depth,
                matched_category=matched_category,
                label="SECRET" if is_hard_secret else entity_label,
                is_hard_secret=is_hard_secret,
            )
            hits.append(hit)
            if is_hard_secret:
                accepted_hard_ranges.append((hit_start, hit_end))

    # P1-2: Inspect percent-decoded URL query/fragment/path values for encoded secrets.
    if allow_url_unquote and "%" in text and budget.can_evaluate():
        low = text.lower()
        if "http://" in low or "https://" in low:
            hits.extend(
                _scan_percent_encoded_urls(
                    text,
                    depth=depth,
                    budget=budget,
                    validators=validators,
                    compiled_known_pii=compiled_known_pii,
                )
            )

    return _resolve_hit_overlaps(hits)


def scan_encoded_secrets(
    text: str,
    *,
    known_pii_values: (
        KnownPiiIndex
        | Mapping[str, str]
        | Sequence[tuple[str, str]]
        | Iterable[str]
        | Iterable[tuple[str, str]]
        | None
    ) = None,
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
    if (
        isinstance(min_printable_ratio, bool)
        or not isinstance(min_printable_ratio, (int, float))
        or not math.isfinite(float(min_printable_ratio))
        or not (0.0 <= float(min_printable_ratio) <= 1.0)
    ):
        raise ValueError("min_printable_ratio must be a finite float in [0.0, 1.0].")

    validators = frozenset(v.strip().lower() for v in national_id_validators if isinstance(v, str) and v.strip())
    compiled_known: KnownPiiIndex | None
    if known_pii_values is None:
        compiled_known = None
    elif isinstance(known_pii_values, KnownPiiIndex):
        compiled_known = known_pii_values if known_pii_values.has_any() else None
    elif isinstance(known_pii_values, (dict, list, tuple, set, frozenset)) and not known_pii_values:
        compiled_known = None
    else:
        compiled_known = KnownPiiIndex(known_pii_values)
    budget = _ScanBudget(
        max_block_decoded_bytes=max_block_decoded_bytes,
        max_total_decoded_bytes=max_total_decoded_bytes,
        max_candidate_blocks=max_candidate_blocks,
        max_depth=max_depth,
        min_printable_ratio=float(min_printable_ratio),
        max_token_inspections=max(DEFAULT_MAX_TOKEN_INSPECTIONS, max_candidate_blocks * 16),
        max_total_inspected_bytes=max(DEFAULT_MAX_TOTAL_INSPECTED_BYTES, max_total_decoded_bytes * 8),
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
    known_pii_values: (
        KnownPiiIndex
        | Mapping[str, str]
        | Sequence[tuple[str, str]]
        | Iterable[str]
        | Iterable[tuple[str, str]]
        | None
    ) = None,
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
    "DEFAULT_KNOWN_PII_PATTERN_CACHE_SIZE",
    "DEFAULT_MAX_BLOCK_DECODED_BYTES",
    "DEFAULT_MAX_CANDIDATE_BLOCKS",
    "DEFAULT_MAX_RECURSION_DEPTH",
    "DEFAULT_MAX_TOKEN_INSPECTIONS",
    "DEFAULT_MAX_TOTAL_DECODED_BYTES",
    "DEFAULT_MIN_PRINTABLE_RATIO",
    "EncodedSecretHit",
    "KnownPiiIndex",
    "MIN_KNOWN_PII_MATCH_LEN",
    "compile_known_pii_index",
    "format_encoded_secret_fingerprint",
    "redact_encoded_secrets",
    "scan_encoded_secrets",
]
