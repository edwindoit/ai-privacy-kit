"""Bidirectional Local Airlock & Streaming Re-Hydrator (Python 3 stdlib core).

Implements reversible session-isolated pseudonymization in canonical
``mode="typed_token"`` form (``<<PERSON_<nonce>_<id>>>``, ``<<ORG_<nonce>_<id>>>``,
``<<LOC_<nonce>_<id>>>``, ``<<EMAIL_<nonce>_<id>>>``, ``<<PHONE_<nonce>_<id>>>``,
``<<IBAN_<nonce>_<id>>>``, ``<<NATIONAL_ID_<nonce>_<id>>>``,
``<<CARD_<nonce>_<id>>>``, ``<<SECRET_<nonce>_<id>>>``, ``<<DATE_<nonce>_<id>>>``,
``<<AMOUNT_<nonce>_<id>>>``, or per-session ephemeral HMAC tags ``<<LABEL_<hex>>>``).

Hardened P1 safety guarantees:
1. Strict Per-Session Isolation: every ``AirlockSession`` owns an isolated
   bijective ``SessionVault``; tokens from session A never resolve in session B.
2. Optional Lazy-Imported Plugins: ``EncryptedVaultStore`` (AES-256-GCM via
   optional ``cryptography``, fresh 96-bit nonce, ``0600`` atomic writes,
   symlink refusal), ``GlinerSpanDetector`` (via optional ``gliner``), and
   ``NewmeanPiiSpanDetector`` (via optional ``newmean_pii``) all fail closed
   with ``OptionalDependencyError`` when unavailable.
3. Safe Streaming Re-Hydrator (``StreamRehydrator``): buffers ambiguous prefix
   tails across arbitrary chunk boundaries (including 1-char splits), enforces a
   bounded holdback buffer, and supports safe ``finish()`` / ``abort()``.
"""

from __future__ import annotations

import base64
import bisect
import contextlib
import errno
import hashlib
import hmac
import importlib.util
import inspect
import json
import math
import os
import re
import secrets
import stat
import sys
import threading
import time
import urllib.parse
from collections import OrderedDict
from dataclasses import dataclass, field, replace as _dc_replace
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Literal, Mapping, Protocol, Sequence, runtime_checkable

from ..redactor import (
    IBAN_LENGTHS,
    is_valid_bsn,
    is_valid_iban,
    is_valid_luhn,
    is_valid_nl_bsn,
    is_valid_us_ssn,
    redact_pii_and_secrets,
)
from .encoded_scanner import (
    EncodedSecretHit,
    KnownPiiIndex,
    format_encoded_secret_fingerprint,
    redact_encoded_secrets,
    scan_encoded_secrets,
)
from .person_scorer import (
    AMBIGUOUS_GIVEN_NAMES as _AMB_GIVEN_NAMES,
    MultiLangPersonScorer,
    UNAMBIGUOUS_GIVEN_NAMES as _UNAMB_GIVEN_NAMES,
    UNAMBIGUOUS_SURNAMES as _UNAMB_SURNAMES,
    _COMMON_WORDS as _PERSON_COMMON_WORDS,
    _MONTHS_AND_DAYS as _PERSON_MONTHS_AND_DAYS,
    _TECH_PLACE_ORG_ANTI as _PERSON_TECH_PLACE_ORG_ANTI,
    _is_camel_case as _is_person_camel_case,
    compute_code_mask,
)
from .router import (
    PROVIDER_SECRET_RE as _PROVIDER_SECRET_RE,
    find_line_comment_start,
    has_provider_secret as _has_provider_secret,
    is_non_secret_code_expr,
    is_probable_unprefixed_sk_key,
    is_sensitive_url_param as _router_is_sensitive_url_param,
    iter_provider_secret_spans as _router_iter_provider_secret_spans,
    iter_raw_query_param_spans as _iter_raw_query_param_spans,
    iter_valid_iban_spans,
    looks_like_secret_token as _looks_like_secret_token,
    redact_provider_secrets,
    trim_balanced_url as _trim_balanced_url,
    unquote_deep as _unquote_deep,
)


AirlockMode = Literal["typed_token"]
TokenIdMode = Literal["session_hmac", "random_opaque"]
NewmeanModelSize = Literal["nano", "small", "medium", "large"]

NEWMEAN_MODEL_SIZES: tuple[str, ...] = ("nano", "small", "medium", "large")
SESSION_HMAC_HEX_LENGTHS: tuple[int, ...] = (8, 12, 16)
MIN_VAULT_MAX_ENTRIES = 10

ENTITY_TYPES: tuple[str, ...] = (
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
)

_ENTITY_PRIORITY: dict[str, int] = {
    "SECRET": 110,
    "IBAN": 100,
    "CARD": 95,
    "NATIONAL_ID": 90,
    "EMAIL": 85,
    "PHONE": 80,
    "PERSON": 70,
    "ORG": 60,
    "LOC": 50,
    "DATE": 40,
    "AMOUNT": 35,
}

TYPED_TOKEN_RE = re.compile(
    r"<<(?:PERSON|ORG|LOC|EMAIL|PHONE|IBAN|NATIONAL_ID|CARD|SECRET|DATE|AMOUNT)_(?:[0-9a-f]{6,16}_[1-9]\d{0,4}|[0-9a-f]{8,16})>>"
)
_TYPED_TOKEN_PARTS_RE = re.compile(
    r"^<<(PERSON|ORG|LOC|EMAIL|PHONE|IBAN|NATIONAL_ID|CARD|SECRET|DATE|AMOUNT)_([0-9a-f]{6,16})_([1-9]\d{0,4})>>$"
)

RANDOM_ENTITY_ID_MIN = 1000
RANDOM_ENTITY_ID_MAX = 99999
RANDOM_ENTITY_ID_SPAN = RANDOM_ENTITY_ID_MAX - RANDOM_ENTITY_ID_MIN + 1  # 99,000
_RANDOM_ENTITY_ID_SATURATION_THRESHOLD = 90000

VAULT_FILE_MAGIC = b"OAV1"
MIRROR_AEAD_MAGIC = b"APKM1"
VAULT_SCHEMA_VERSION = "airlock_vault.v1"
DEFAULT_MAX_HOLDBACK_CHARS = 128
MAX_MASK_LEN = 128
MAX_EXTRA_KNOWN_ENTITIES = 10_000

DEFAULT_AIRLOCK_SYSTEM_PROMPT = (
    "You are a careful, high-precision specialist assistant. "
    "Provide structured, actionable, domain-accurate guidance tailored to the user's request. "
    "Preserve any placeholder tokens or entity names from the prompt exactly as written."
)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class AirlockError(RuntimeError):
    """Base error for Local Airlock failures."""


class OptionalDependencyError(AirlockError):
    """Raised fail-closed when an optional third-party plugin dependency is missing."""


class AirlockSecurityError(AirlockError):
    """Raised on vault integrity, symlink refusal, or outbound leak violations."""


# ---------------------------------------------------------------------------
# Core Data Contracts
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EntitySpan:
    """One detected sensitive entity span within an input text."""

    start: int
    end: int
    label: str
    text: str
    source: str = "heuristic"
    confidence: float = 1.0

    def __post_init__(self) -> None:
        if self.label not in _ENTITY_PRIORITY:
            raise ValueError(f"Unsupported entity label {self.label!r}; valid: {ENTITY_TYPES}")
        if self.start < 0 or self.end <= self.start:
            raise ValueError(f"Invalid span bounds ({self.start}, {self.end})")


@dataclass(frozen=True)
class MaskResult:
    """Structured output of one Airlock masking pass."""

    masked_text: str
    session_id: str
    mode: AirlockMode
    entity_counts: dict[str, int]
    spans: tuple[EntitySpan, ...] = ()
    permanent_counts: dict[str, int] = field(default_factory=dict)


_HARD_LOCKED_MASK_LABELS: frozenset[str] = frozenset({
    "SECRET",
    "IBAN",
    "NATIONAL_ID",
    "CARD",
})

_EXTRA_WS_RE = re.compile(r"[ \t\u00a0]+")
_ORG_CODE_DECL_BEFORE_RE = re.compile(
    r"\b(?:class|def|import|from|struct|interface|enum|trait|package|namespace|const|let|var)[ \t]+$"
)


def _prefer_entity_case(existing: str, candidate: str) -> str:
    """Prefer more informative mixed/title casing over all-lowercase on case-insensitive dedup."""
    ex_score = sum(1 for ch in existing if ch.isupper())
    ca_score = sum(1 for ch in candidate if ch.isupper())
    if ca_score > ex_score:
        return candidate
    return existing


def _normalize_extra_known_entities(
    *buckets: Iterable[str] | None,
    field_name: str = "extra_known_entities",
    cap: int = MAX_EXTRA_KNOWN_ENTITIES,
    strict_types: bool = True,
) -> tuple[str, ...]:
    """Normalize and merge entity iterables via case-insensitive dedup into an immutable tuple."""
    canonical: dict[str, str] = {}
    order: list[str] = []
    for raw in buckets:
        if raw is None:
            continue
        if isinstance(raw, (str, bytes, bytearray)) or not isinstance(raw, Iterable):
            if strict_types:
                raise ValueError(f"{field_name} must be an iterable of strings.")
            continue
        for item in raw:
            if not isinstance(item, str):
                if strict_types:
                    raise ValueError(f"{field_name} entries must be strings.")
                continue
            cleaned = _EXTRA_WS_RE.sub(" ", item.strip())
            if not cleaned:
                continue
            key = cleaned.casefold()
            prev = canonical.get(key)
            if prev is None:
                if len(order) >= cap:
                    break
                canonical[key] = cleaned
                order.append(key)
            else:
                canonical[key] = _prefer_entity_case(prev, cleaned)
    return tuple(canonical[k] for k in order)


def _is_org_code_or_identifier_context(
    text: str,
    start: int,
    end: int,
    code_mask: bytearray,
    *,
    is_single_word: bool = False,
) -> bool:
    """Return True if `[start:end]` lies inside code/URLs or code/path identifier syntax."""
    n = len(text)
    if code_mask and any(code_mask[start:end]):
        return True
    if start > 0 and (text[start - 1].isalnum() or text[start - 1] == "_"):
        return True
    if end < n and (text[end].isalnum() or text[end] == "_"):
        return True
    prev_ch = text[start - 1] if start > 0 else ""
    next_ch = text[end] if end < n else ""
    if prev_ch in ("/", "\\", "$", "@", "~"):
        return True
    if prev_ch == "." and start >= 2 and (text[start - 2].isalnum() or text[start - 2] in "_)]"):
        return True
    if prev_ch == "-" and start >= 2 and (text[start - 2].isalnum() or text[start - 2] in "-_"):
        return True
    if next_ch in ("(", "/", "\\", "{", "[", "@", "&"):
        return True
    if next_ch == "-" and end + 1 < n and (text[end + 1].isalnum() or text[end + 1] in "_>"):
        return True
    if next_ch == ":" and end + 1 < n and text[end + 1] == ":":
        return True
    if next_ch == "." and end + 1 < n and (text[end + 1].isalnum() or text[end + 1] == "_"):
        return True
    if is_single_word:
        before = text[max(0, start - 20) : start]
        if _ORG_CODE_DECL_BEFORE_RE.search(before):
            return True
    return False


def _build_extra_org_index(
    extra_known_orgs: Sequence[str],
) -> tuple[dict[str, list[tuple[str, re.Pattern[str], bool]]], list[tuple[str, re.Pattern[str], bool]]]:
    """Build an O(1) first-token index of compiled patterns for `extra_known_orgs`."""
    buckets: dict[str, list[tuple[str, re.Pattern[str], bool]]] = {}
    fallback: list[tuple[str, re.Pattern[str], bool]] = []
    ordered = sorted(
        (o for o in extra_known_orgs if isinstance(o, str) and len(o.strip()) >= 2),
        key=len,
        reverse=True,
    )
    for org in ordered:
        cleaned = _EXTRA_WS_RE.sub(" ", org.strip())
        if len(cleaned) < 2:
            continue
        parts = cleaned.split()
        core = r"[ \t]+".join(re.escape(p) for p in parts)
        left = r"(?<!\w)" if (cleaned[0].isalnum() or cleaned[0] == "_") else ""
        right = r"(?!\w)" if (cleaned[-1].isalnum() or cleaned[-1] == "_") else ""
        pat = re.compile(f"{left}{core}{right}", re.IGNORECASE)
        is_single = len(parts) == 1
        entry = (cleaned, pat, is_single)
        m_anc = re.search(r"\w+", cleaned.casefold())
        if m_anc:
            buckets.setdefault(m_anc.group(0), []).append(entry)
        else:
            fallback.append(entry)
    return buckets, fallback


@dataclass(frozen=True)
class AirlockConfig:
    """Configuration controlling typed-token Airlock masking and leak checking."""

    mode: AirlockMode = "typed_token"
    max_holdback_chars: int = DEFAULT_MAX_HOLDBACK_CHARS
    strict_outbound_leak_check: bool = True
    hard_redact_secrets: bool = True
    enable_person_scorer: bool = True
    enable_encoded_scanner: bool = True
    newmean_pii_enabled: bool = True
    preserve_code_syntax: bool = False
    disabled_mask_labels: tuple[str, ...] = ()
    permanent_strip_labels: tuple[str, ...] = ()
    token_id_mode: TokenIdMode = "random_opaque"
    max_vault_entries: int | None = None
    extra_known_names: tuple[str, ...] = ()
    extra_known_orgs: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.mode != "typed_token":
            raise ValueError(
                f"Unsupported airlock mode {self.mode!r}; only 'typed_token' is supported."
            )
        if not isinstance(self.enable_encoded_scanner, bool):
            raise ValueError("enable_encoded_scanner must be a bool.")
        if not isinstance(self.newmean_pii_enabled, bool):
            raise ValueError("newmean_pii_enabled must be a bool.")
        if self.token_id_mode not in ("session_hmac", "random_opaque"):
            raise ValueError(
                f"Unsupported token_id_mode {self.token_id_mode!r}; expected 'session_hmac' or 'random_opaque'."
            )
        if self.max_vault_entries is not None:
            if (
                isinstance(self.max_vault_entries, bool)
                or not isinstance(self.max_vault_entries, int)
                or self.max_vault_entries < MIN_VAULT_MAX_ENTRIES
            ):
                raise ValueError(
                    f"max_vault_entries must be None or an integer >= {MIN_VAULT_MAX_ENTRIES}."
                )
        norm_disabled = tuple(
            sorted({str(x).strip().upper() for x in self.disabled_mask_labels if str(x).strip()})
        )
        forbidden = _HARD_LOCKED_MASK_LABELS.intersection(norm_disabled)
        if forbidden:
            raise AirlockSecurityError(
                f"Cannot disable mandatory protection for locked categories: {sorted(forbidden)}."
            )
        norm_perm = tuple(
            sorted({str(x).strip().upper() for x in self.permanent_strip_labels if str(x).strip()})
        )
        norm_names = _normalize_extra_known_entities(
            self.extra_known_names,
            field_name="extra_known_names",
        )
        norm_orgs = _normalize_extra_known_entities(
            self.extra_known_orgs,
            field_name="extra_known_orgs",
        )
        object.__setattr__(self, "disabled_mask_labels", norm_disabled)
        object.__setattr__(self, "permanent_strip_labels", norm_perm)
        object.__setattr__(self, "extra_known_names", norm_names)
        object.__setattr__(self, "extra_known_orgs", norm_orgs)


# ---------------------------------------------------------------------------
# Measurement-Adjacency BSN/SSN False-Positive Guard
# ---------------------------------------------------------------------------

_MEASUREMENT_UNIT_AFTER_RE = re.compile(
    r"^[ \t]*(?:mg/dL|mmol/L|mIU/L|IU/mL|IU/L|U/L|ng/mL|pg/mL|[uµ]g/mL|g/L|g/dL|"
    r"mL/min(?:/1\.73\s?m2)?|mg/mg|mEq/L|kU/L|pmol/L|nmol/L|[uµ]mol/L|"
    r"cells/[uµ]L|copies/mL|mmHg|bpm|SpO2|mg/kg(?:/day)?|"
    r"(?:mg|mcg|µg|ug|mL|IU|mEq|units?|cc(?!\s*:)|kg|cm|mm|dL)\b|"
    r"/(?:L|mL|dL|[uµ]L)\b)",
    re.IGNORECASE,
)

_SHORT_CLINICAL_UNIT_AFTER_RE = re.compile(
    r"^[ \t]*(?:%|L\b(?!\s*\())",
)

_CLINICAL_MARKER_BEFORE_RE = re.compile(
    r"\b(?:HbA1c|A1C|TSH|CRP|hs-CRP|ESR|eGFR|creatinine|ferritin|anti-dsDNA|dsDNA|"
    r"UPCR|albumin|bilirubin|hemoglobin|hematocrit|platelets|LDL|HDL|triglycerides|"
    r"cortisol|potassium|magnesium|INR|insulin|glucose|dose|dosage|dosing|WBC|RBC|CBC|"
    r"BP|HR|BMI|SpO2|ALT|AST|viral\s+load|copies|titer|count|serum|urine|lab|labs)"
    r"[ \t]*[:=]?[ \t]*$",
    re.IGNORECASE,
)


def _is_clinical_or_measurement_adjacent(text: str, start: int, end: int) -> bool:
    """Return True when `[start:end]` is a decimal or sits next to measurement markers or units."""
    span_text = text[start:end]
    before = text[max(0, start - 32) : start]
    after = text[end : min(len(text), end + 28)]
    # Reject decimal/fractional continuations (both dot and comma decimals).
    if re.search(r"\d[.,]$", before) or re.match(r"^[.,]\d", after):
        return True
    # Reject true short blood-pressure slashes (2..3 digits on both sides, e.g. 120/80),
    # never slash-separated 9-digit national IDs like `123456782 / 182736453`.
    if re.fullmatch(r"\d{2,3}", span_text) and (
        re.search(r"(?<!\d)\d{2,3}[ \t]*/[ \t]*$", before)
        or re.match(r"^[ \t]*/[ \t]*\d{2,3}(?!\d)", after)
    ):
        return True
    if re.fullmatch(r"\d{2,3}[ \t]*/[ \t]*\d{2,3}", span_text):
        return True
    if _MEASUREMENT_UNIT_AFTER_RE.match(after):
        return True
    if re.fullmatch(r"\d{1,3}(?:[.,]\d+)?", span_text) and _SHORT_CLINICAL_UNIT_AFTER_RE.match(after):
        return True
    if _CLINICAL_MARKER_BEFORE_RE.search(before):
        return True
    return False


# ---------------------------------------------------------------------------
# Deterministic / Heuristic Span Detection + Optional GLiNER Plugin
# ---------------------------------------------------------------------------

_HSEP = r"[ \t\u00a0-]"

_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_PEM_COMPLETE_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.IGNORECASE,
)
_PEM_TRUNCATED_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*",
    re.IGNORECASE,
)


def _iter_provider_secret_spans(text: str) -> Iterator[tuple[int, int, str]]:
    for start, end in _router_iter_provider_secret_spans(text):
        yield start, end, text[start:end]
_AUTH_HEADER_RE = re.compile(
    r"\b(?:Bearer|Basic)[ \t]+([A-Za-z0-9._~+/=-]{12,})(?![A-Za-z0-9._~+/=-])",
    re.IGNORECASE,
)
_NON_SECRET_KEY_PREFIXES = (
    "primary|foreign|sort|cache|public|pub|dict|map|translation|i18n|locale|"
    "icon|hot|shortcut|object|s3|partition|routing|idempotency|composite|unique|"
    "index|join|merge|group|lookup|search|filter|order|hash|range|shard|cluster|"
    "bucket|file|path|storage|blob|asset|media|image|memcache|memcached|label|"
    "message|msg|text|string|title|error|menu|nav|route|page|tab|column|col|row|"
    "field|prop|attr|meta|tag|node|item|entry|record|entity|model|class|type|"
    "kind|event|metric|stat|config|setting|option|flag|feature|query|param|"
    "header|cookie|env|var|json|yaml|xml|css|dom|react|component|widget|view|"
    "state|store|action|context|provider|plugin|module|package|project|workspace|"
    "repo|branch|issue|ticket|task|job|queue|topic|channel|stream|cursor|escape|"
    "enter|shift|ctrl|alt|arrow|function|modifier|verifying|verify|redis|thread"
)
_NON_SECRET_TOKEN_PREFIXES = (
    "page|next|prev|previous|continuation|cancel|cancellation|cursor|resume|sync|"
    "design|color|theme|spacing|font|style|lex|ast|parse|end|start|bos|eos|pad|"
    "unk|cls|sep|mask|special|stop|expected|extracted|good"
)
_REDACTED_OR_MASK_PLACEHOLDER_PAT = (
    r"(?-i:\[[A-Z0-9_]+_REDACTED(?:_\d+)?\]|"
    r"<<(?:PERSON|ORG|LOC|EMAIL|PHONE|IBAN|NATIONAL_ID|CARD|SECRET|DATE|AMOUNT)_(?:[0-9a-f]{6,16}_[1-9]\d{0,4}|[0-9a-f]{8,16})>>)"
)
_REDACTED_OR_MASK_PLACEHOLDER_RE = re.compile(rf"^{_REDACTED_OR_MASK_PLACEHOLDER_PAT}$")
_PURE_NUMERIC_VALUE_PAT = r"[+-]?\d+(?:\.\d+)?"
_PURE_NUMERIC_VALUE_RE = re.compile(rf"^{_PURE_NUMERIC_VALUE_PAT}$")
_UNQUOTED_TRAIL_BOUNDARY_PAT = r"(?=[.:)]*(?:$|[\s\"'`,;)}]))"
# Preserves capture groups 1..4 (quote, quoted_val, empty, unquoted_val) for cross-module callers.
_LABELED_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_-])_{0,2}"
    r"(?:"
    r"(?:[A-Za-z0-9]{1,32}[_-]){0,6}"
    r"(?:password|passwd|wachtwoord|passphrase|"
    r"api[_-]?key|api[_-]?secret|api[_-]?token|"
    r"client[_-]?secret|webhook[_-]?secret|jwt[_-]?secret|session[_-]?secret|"
    r"signing[_-]?secret|app[_-]?secret|shared[_-]?secret|cookie[_-]?secret|"
    r"access[_-]?token|refresh[_-]?token|auth[_-]?token|bearer[_-]?token|"
    r"session[_-]?token|oauth[_-]?token|id[_-]?token|csrf[_-]?token|bot[_-]?token|"
    r"service[_-]?token|pat[_-]?token|"
    r"secret[_-]?key|private[_-]?key|signing[_-]?key|encryption[_-]?key|"
    r"decryption[_-]?key|master[_-]?key|access[_-]?key|hmac[_-]?key|jwt[_-]?key|"
    r"aes[_-]?key|kms[_-]?key|license[_-]?key|auth[_-]?key|client[_-]?key|"
    r"app[_-]?key|service[_-]?key|bearer[_-]?key|token[_-]?key|webhook[_-]?key)"
    r"|(?:[A-Za-z0-9]{1,32}[_-]){1,6}secret"
    rf"|(?:[A-Za-z0-9]{{1,32}}[_-]){{0,5}}(?!(?:{_NON_SECRET_TOKEN_PREFIXES})[_-]token(?![A-Za-z0-9_-]))[A-Za-z0-9]{{1,32}}[_-]token"
    rf"|(?:[A-Za-z0-9]{{1,32}}[_-]){{0,5}}(?!(?:{_NON_SECRET_KEY_PREFIXES})[_-]key(?![A-Za-z0-9_-]))[A-Za-z0-9]{{1,32}}[_-]key"
    r")"
    r"(?![A-Za-z0-9_-])"
    r"(?:[\"']?[ \t]*:[ \t]*|[ \t]*=[ \t]*)"
    r"(?:"
    rf"([\"'])(?!{_REDACTED_OR_MASK_PLACEHOLDER_PAT}\1)([^\"'\r\n]{{6,}})\1"
    r"|()"
    rf"(?!{_REDACTED_OR_MASK_PLACEHOLDER_PAT}{_UNQUOTED_TRAIL_BOUNDARY_PAT}"
    rf"|{_PURE_NUMERIC_VALUE_PAT}{_UNQUOTED_TRAIL_BOUNDARY_PAT})"
    r"([^\s\"'`,;}]{6,})"
    r")",
    re.IGNORECASE,
)
_OTP_FORWARD_RE = re.compile(
    r"\b(?:otp|one[- ]?time(?: pass(?:word|code)| code)?|verification code|verificatiecode|"
    r"inlogcode|bevestigingscode|security code|beveiligingscode|2fa(?: code)?|mfa(?: code)?|"
    r"auth(?:entication)? code|login code|pin(?:code)?|sms[- ]?code|passcode)\b"
    r"(?:[ \t]+(?:for|voor)[ \t]+\S+)?"
    r"(?:[ \t]*(?:is|[:=#-])[ \t]*|[ \t]+)"
    r"(?:\*\*|[`\"'*])?"
    r"(?<!\d)(\d{4}[ \t\u00a0-]\d{4}|\d{3}[ \t\u00a0-]\d{3}|\d{4,8})(?!\d)",
    re.IGNORECASE,
)
_OTP_REVERSE_RE = re.compile(
    r"(?<!\d)(\d{4}[ \t\u00a0-]\d{4}|\d{3}[ \t\u00a0-]\d{3}|\d{6,8})(?!\d)"
    r"(?:\*\*|[`\"'*])?[ \t]+(?:is[ \t]+(?:your|je|uw)[ \t]+(?:[\w-]+[ \t]+)?(?:otp|verification|verificatie|"
    r"inlog|bevestigings|security|beveiligings|2fa|mfa|login|auth(?:entication)?)[ \t]*code\b)",
    re.IGNORECASE,
)
_NON_SECRET_WORDS = frozenset({
    "none", "null", "true", "false", "empty", "missing", "redacted", "required", "optional",
    "set", "unset", "changed", "reset", "expired", "unknown", "invalid", "rotated", "enabled",
    "disabled",
})
_URL_RE = re.compile(r"https?://[^\s<>\"'`|]+", re.IGNORECASE)
_URL_USERINFO_RE = re.compile(r"^https?://([^/?#]+)@", re.IGNORECASE)
_NESTED_URL_USERINFO_RE = re.compile(r"https?://([^/?#\s]+)@", re.IGNORECASE)
# Strictly linear O(N) non-backtracking match for tokens containing `%XX` (avoids quadratic ReDoS on minified files).
_PCT_TOKEN_RE = re.compile(
    r"(?<![^\s<>\"'`|)\]()])(?:[^\s<>\"'`|)\]()%]|%(?![0-9A-Fa-f]{2}))*%[0-9A-Fa-f]{2}[^\s<>\"'`|)\]()]*",
)


def _iter_url_spans(text: str) -> Iterator[tuple[int, int, str]]:
    """Yield `(start, end, url_str)` with balanced-parenthesis/bracket URL scanning."""
    for m in _URL_RE.finditer(text):
        url_str = _trim_balanced_url(m.group(0))
        if url_str:
            yield m.start(), m.start() + len(url_str), url_str


# Canonical local filesystem path patterns (built via alternation, zero hardcoded host paths).
_POSIX_ROOT_NAMES = r"(?:Users|home|Volumes|private|var|tmp|etc|opt|Library|Applications|System)"
_PATH_STOP_WORDS = (
    r"and|or|with|for|from|to|in|at|on|is|are|was|were|by|of|as|via|into|onto|then|not|but|than"
)
_PATH_POSIX_SEG = r"(?:\\ |[^\s\"'`<>()\[\]{},;/])+"
_PATH_POSIX_SPACED_DIR_TAIL = (
    rf"(?:[ ]+(?!({_PATH_STOP_WORDS})\b)(?:\\ |[^\s\"'`<>()\[\]{{}},;/])+){{1,4}}"
    r"(?=/(?:[^\s\"'`<>()\[\]{},;]|$))"
)
_PATH_WIN_SEG = r"[^\s\"'`<>()\[\]{},;/\\]+"
_PATH_WIN_SPACED_DIR_TAIL = (
    rf"(?:[ ]+(?!({_PATH_STOP_WORDS})\b)[^\s\"'`<>()\[\]{{}},;/\\]+){{1,4}}"
    r"(?=[/\\](?:[^\s\"'`<>()\[\]{},;]|$))"
)
_PATH_SPACED_FILE_TAIL_RE = re.compile(
    rf"(?:[ ](?!({_PATH_STOP_WORDS})\b)[A-Za-z0-9_-]+){{1,4}}\.[A-Za-z0-9]{{1,8}}(?![A-Za-z0-9/\\])",
    re.IGNORECASE,
)
_FILE_URI_QUOTED_RE = re.compile(
    r"(?P<q>[\"'`])(file://(?:(?!(?P=q))[^\r\n<>|])+)(?P=q)",
    re.IGNORECASE,
)
_FILE_URI_RE = re.compile(
    rf"\b(file://(?:"
    rf"(?:{_PATH_POSIX_SEG})?(?:/{_PATH_POSIX_SEG}(?:{_PATH_POSIX_SPACED_DIR_TAIL})?)+/?"
    rf"|[A-Za-z]:[/\\](?:{_PATH_WIN_SEG}(?:{_PATH_WIN_SPACED_DIR_TAIL})?(?:[/\\]{_PATH_WIN_SEG}(?:{_PATH_WIN_SPACED_DIR_TAIL})?)*)?[/\\]?"
    rf"|[^\s\"'`<>|)\],;]+"
    rf"))",
    re.IGNORECASE,
)
_POSIX_QUOTED_PATH_RE = re.compile(
    rf"(?P<q>[\"'`])(/{_POSIX_ROOT_NAMES}/(?:(?!(?P=q))[^\r\n<>|])+)(?P=q)",
    re.IGNORECASE,
)
_POSIX_PATH_RE = re.compile(
    rf"(?<![A-Za-z0-9_.:/-])"
    rf"(/{_POSIX_ROOT_NAMES}/(?:{_PATH_POSIX_SEG}(?:{_PATH_POSIX_SPACED_DIR_TAIL})?(?:/{_PATH_POSIX_SEG}(?:{_PATH_POSIX_SPACED_DIR_TAIL})?)*)?/?)",
    re.IGNORECASE,
)
_TILDE_QUOTED_PATH_RE = re.compile(
    r"(?P<q>[\"'`])(~/(?:(?!(?P=q))[^\r\n<>|])+)(?P=q)",
    re.IGNORECASE,
)
_TILDE_PATH_RE = re.compile(
    rf"(?<![A-Za-z0-9_.:/-])"
    rf"(~/(?:{_PATH_POSIX_SEG}(?:{_PATH_POSIX_SPACED_DIR_TAIL})?(?:/{_PATH_POSIX_SEG}(?:{_PATH_POSIX_SPACED_DIR_TAIL})?)*)?/?)",
    re.IGNORECASE,
)
_WINDOWS_QUOTED_PATH_RE = re.compile(
    r"(?P<q>[\"'`])([A-Za-z]:[/\\](?:(?!(?P=q))[^\r\n<>|]+)|\\\\[A-Za-z0-9][A-Za-z0-9_.-]+\\(?:(?!(?P=q))[^\r\n<>|]+))(?P=q)",
    re.IGNORECASE,
)
_WINDOWS_PATH_RE = re.compile(
    rf"(?<![A-Za-z0-9_.:/\\])"
    rf"((?:[A-Za-z]:[/\\]|\\\\[A-Za-z0-9][A-Za-z0-9_.-]+\\)(?:{_PATH_WIN_SEG}(?:{_PATH_WIN_SPACED_DIR_TAIL})?(?:[/\\]{_PATH_WIN_SEG}(?:{_PATH_WIN_SPACED_DIR_TAIL})?)*)?[/\\]?)",
    re.IGNORECASE,
)

_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?![A-Za-z0-9_%+-]|\.[A-Za-z0-9])"
)
_NON_EMAIL_TLDS = frozenset({
    "py", "js", "ts", "tsx", "jsx", "json", "md", "yaml", "yml", "toml", "txt", "sh", "css",
    "html", "xml", "svg", "png", "jpg", "jpeg", "pdf", "zip", "log", "sql", "db", "csv",
})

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
_BSN_LABELED_RE = re.compile(
    r"\b(?:bsn|burgerservicenummer)\b(?:[ \t-]+(?:nummer|nr\.?|number))?[ \t]*[:=#-]?[ \t]*"
    r"(?<!\d)(\d{9}|\d{4}[ .\-]\d{2}[ .\-]\d{3})(?!\d)",
    re.IGNORECASE,
)
_BSN_STANDALONE_RE = re.compile(
    r"(?<![A-Za-z0-9._/#+-])(?<!\d:)(\d{9})(?![A-Za-z0-9_/-]|\.[A-Za-z0-9]|:\d)"
)
_SSN_RE = re.compile(r"(?<!\d)(\d{3}-\d{2}-\d{4})(?!\d)")
_NON_PII_ID_PREFIX_RE = re.compile(
    r"\b(?:order|bestelling|bestel|invoice|factuur|klant|ticket|issue|pr|pull|commit|"
    r"ref|reference|referentie|dossier|polis|contract|project|tracking|track|parcel|pakket|"
    r"kvk|agb|ura|btw|vat|port|pid|cve|inbox)"
    r"(?:[ \t-]*(?:number|nummer|nr\.?|no\.?|id))?(?:[ \t]*[:#-])?[ \t]*$",
    re.IGNORECASE,
)
_DATE_LIKE_RE = re.compile(r"^(?:\d{4}[-./]\d{2}[-./]\d{2}|\d{2}[-./]\d{2}[-./]\d{4})$")
_IPV4_RE = re.compile(r"^\d{1,4}(?:\.\d{1,4}){3}$")

# Generic European/English person-name patterns (zero hardcoded personal names).
_NAME_PARTICLES = (
    r"(?:"
    r"van(?:[ \t]+(?:de(?:r|n)?|het|'t|\u2019t))?"
    r"|von(?:[ \t]+d(?:er|em|en))?"
    r"|de(?:[ \t]+(?:la|los|las))?"
    r"|op[ \t]+de|in[ \t]+(?:'t|\u2019t|de)"
    r"|de|den|der|ter|ten|te|zu|zum|zur|du|des|la|le|del|di|da|dei|degli|della|dos|das"
    r")"
)
_INITIALS_MULTI = r"(?:[A-Z]\.){2,4}"
_PERSON_CORE = rf"(?:(?:Dr\.|Prof\.|Mr\.|Mrs\.|Ms\.|Dhr\.|Mevr\.)[ \t]+)?[A-Z][a-z]+(?:[ \t]+{_NAME_PARTICLES})?[ \t]+[A-Z][a-z]+"
_PERSON_OR_INITIALS_CORE = (
    rf"(?:(?:Dr\.|Prof\.|Mr\.|Mrs\.|Ms\.|Dhr\.|Mevr\.)[ \t]+)?"
    rf"(?:(?:[A-Z]\.){{1,4}}|[A-Z][a-z]+)(?:[ \t]+{_NAME_PARTICLES})?[ \t]+[A-Z][a-z]+"
)

_LABELED_PERSON_RE = re.compile(
    r"\b(?:Patient|Employee|Client|Founder|Taxpayer|Subject(?:[ \t]+executive)?|"
    r"Lead[ \t]+(?:deal|HR)[ \t]+contact|Bid[ \t]+owner|Follow-up[ \t]+for|"
    r"Prepared[ \t]+for(?:[ \t]+(?:CFO|CEO|CTO|COO|VP[ \t]+\w+))?|"
    r"Contact|Author|Sender|Recipient|Manager|Executive)"
    rf"[ \t]*(?::[ \t]*|[ \t]+)({_PERSON_OR_INITIALS_CORE})\b"
)
_HONORIFIC_PERSON_RE = re.compile(
    rf"\b((?:Dr\.|Prof\.|Mr\.|Mrs\.|Ms\.|Dhr\.|Mevr\.)[ \t]+(?:(?:[A-Z]\.){{1,4}}|[A-Z][a-z]+)(?:[ \t]+{_NAME_PARTICLES})?[ \t]+[A-Z][a-z]+)\b"
)
_SALUTATION_PERSON_RE = re.compile(
    rf"\b(?:Beste|Geachte|Lieve|Hoi|Hallo|Dear|Hello|Hi)[ \t]+({_PERSON_OR_INITIALS_CORE})(?=[ \t]*[,!:\r\n]|$)"
)
_INITIALS_PERSON_RE = re.compile(
    rf"\b((?:(?:Dr\.|Prof\.|Mr\.|Mrs\.|Ms\.|Dhr\.|Mevr\.)[ \t]+)?{_INITIALS_MULTI}(?:[ \t]+{_NAME_PARTICLES})?[ \t]+[A-Z][a-z]{{2,24}}"
    rf"|(?:(?:Dr\.|Prof\.|Mr\.|Mrs\.|Ms\.|Dhr\.|Mevr\.)[ \t]+)?[A-Z]\.[ \t]+{_NAME_PARTICLES}[ \t]+[A-Z][a-z]{{2,24}})\b"
)
_INITIALS_NON_PERSON_PREFIXES = frozenset({
    "B.V.", "N.V.", "U.S.", "U.K.", "E.U.", "P.O.", "S.A.", "A.G.", "C.V.", "V.O.F.",
})
_PERSON_BEFORE_EMAIL_RE = re.compile(
    rf"\b({_PERSON_CORE})(?=[ \t]*\([^)\r\n]*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{{2,}})"
)
_PERSON_BEFORE_TITLE_RE = re.compile(
    rf"\b({_PERSON_CORE})(?=[ \t]*,[ \t]*(?:VP|SVP|EVP|CEO|CFO|CTO|COO|CIO|Director|Head|Partner|Founder)\b)"
)

_PERSON_FALSE_POSITIVES = frozenset({
    "Private Context", "Follow Up", "Series A", "Series B", "Box 3", "Box 2",
    "Dutch Law", "Material Adverse", "Principal Architect", "Senior Risk",
    "Risk Auditor", "Engineering Platform", "Board Room", "Dataroom Api",
    "University Clinic", "Medical Center", "Project Cobalt",
})

# Generic organization patterns (period-optional legal suffixes + descriptive org suffixes).
_ORG_SUFFIX_RE = re.compile(
    r"\b([A-Z][A-Za-z0-9&-]+(?:[ \t]+[A-Z][A-Za-z0-9&-]+){0,3}[ \t]+"
    r"(?:B\.V\.|BV|N\.V\.|NV|Inc\.?|Ltd\.?|L\.L\.C\.|LLC|GmbH|AG|P\.L\.C\.|PLC|Plc\.?|Corp\.?|"
    r"S\.A\.S\.|SAS|S\.R\.L\.|SRL|S\.A\.R\.L\.|SARL|"
    r"Systems|Analytics|Robotics|BioCompute|Holdings|Partners|Ventures|Group|"
    r"Technologies|Labs|Solutions|Energy|Industries|Dynamics|Advisory|Logistics))(?![A-Za-z0-9])"
)
_ORG_LEAD_SKIP_WORDS = frozenset({
    # English determiners, pronouns, prepositions, conjunctions, and common prose openers
    "The", "A", "An", "This", "That", "These", "Those",
    "My", "Our", "Your", "His", "Her", "Its", "Their",
    "Each", "Every", "Any", "Some", "No", "All", "Both", "Such",
    "In", "On", "At", "To", "For", "From", "With", "By", "Of", "Via", "Per",
    "Between", "Among", "Against", "Under", "Over", "Into", "Onto", "Through",
    "About", "Regarding", "Concerning", "Including", "Excluding",
    "And", "Or", "But", "Nor", "Yet", "So", "If", "When", "While", "Where",
    "As", "Than", "Like", "Unlike",
    "Using", "Use", "Learn", "Run", "Install", "Configure", "Generate", "Open", "Check",
    # Dutch determiners, pronouns, prepositions, conjunctions
    "De", "Het", "Een", "Deze", "Dit", "Die", "Dat",
    "Mijn", "Ons", "Onze", "Uw", "Jouw", "Zijn", "Haar", "Hun",
    "Elke", "Iedere", "Enige", "Geen", "Alle", "Beide",
    "Van", "Voor", "Met", "Door", "Bij", "Uit", "Naar", "Onder", "Tussen",
    "Tegen", "Zonder", "Sinds", "Tot", "Op", "Aan", "Om", "Te", "En", "Maar",
})
_ORG_LEAD_SKIP_RE = re.compile(
    r"^(?:(?:"
    + "|".join(re.escape(w) for w in sorted(_ORG_LEAD_SKIP_WORDS, key=len, reverse=True))
    + r")[ \t]+)+"
)
_ORG_LEGAL_AND_DESC_SUFFIX_WORDS = frozenset({
    "B.V.", "BV", "N.V.", "NV", "Inc.", "Inc", "Ltd.", "Ltd", "L.L.C.", "LLC",
    "GmbH", "AG", "P.L.C.", "PLC", "Plc.", "Plc", "Corp.", "Corp",
    "S.A.S.", "SAS", "S.R.L.", "SRL", "S.A.R.L.", "SARL",
    "Systems", "Analytics", "Robotics", "BioCompute", "Holdings", "Partners",
    "Ventures", "Group", "Technologies", "Labs", "Solutions", "Energy",
    "Industries", "Dynamics", "Advisory", "Logistics", "Clinic",
})
_ORG_CLINIC_RE = re.compile(
    r"\b((?:University[ \t]+(?:Clinic|Hospital|Medical[ \t]+Center)|"
    r"[A-Z][a-z]+[ \t]+(?:Medical[ \t]+Center|Hospital|Clinic))"
    r"(?:[ \t]+[A-Z][a-z]+)?)\b"
)
_ORG_LABELED_RE = re.compile(
    r"\b(?:Company|Employer|Organization|Vendor)[ \t]*:[ \t]*"
    r"([A-Z][A-Za-z0-9&-]+(?:[ \t]+[A-Z][A-Za-z0-9&-]+){0,3})(?=[ \t]*(?:\(|,|\.|\n|$))"
)
_ORG_PROJECT_RE = re.compile(r"\b(Project[ \t]+[A-Z][A-Za-z0-9-]+)\b")

_ORG_STOP_WORDS = frozenset({
    "Private", "Context", "Subject", "Patient", "Employee", "Client", "Founder",
    "Taxpayer", "Confidential", "Prepared", "Internal", "External", "Current",
    "Senior", "Junior", "Principal", "General", "Dutch", "Swiss", "French", "German",
})

# Generic location patterns (postal codes, street+number, + preposition-anchored proper place names).
_POSTAL_CODE_NL_RE = re.compile(
    r"(?:(?:postal[ \t]+code|postcode)[ \t]*[:#]?[ \t]*)(\d{4}[ \t]?[A-Z]{2})\b",
    re.IGNORECASE,
)
_POSTAL_CITY_NL_RE = re.compile(
    r"\b([1-9]\d{3}[ \t]?[A-Z]{2}[ \t]+[A-Z][a-z]{2,}(?:[ \t]+[A-Z][a-z]{2,})?)\b"
)
_STREET_ADDRESS_RE = re.compile(
    r"\b([A-Z][a-z]{2,}(?:straat|laan|weg|gracht|plein|kade|singel|dreef|steeg|hof|pad|dijk|oord|veld|park)"
    r"[ \t]+\d{1,4}[A-Za-z]?(?:-\d{1,4})?"
    r"|[A-Z][a-z]{2,}(?:[ \t]+[A-Z][a-z]{2,}){0,2}[ \t]+"
    r"(?:Street|Road|Avenue|Boulevard|Lane|Drive)[ \t]+\d{1,4}[A-Za-z]?(?:-\d{1,4})?)\b"
)
_POSTAL_CITY_NON_CITIES = frozenset({
    "The", "And", "For", "With", "From", "Was", "Were", "Are", "Has", "Had", "Can", "Will",
    "This", "That", "These", "Those", "Before", "After", "During", "Until", "Since",
})
_LOC_PREPOSITION_RE = re.compile(
    r"\b(?:in|from|offsite[ \t]+in|relocated[ \t]+(?:from|to)|moving[ \t]+to|moved[ \t]+to|"
    r"travel(?:l)?ing[ \t]+to|flight[ \t]+to|office[ \t]+in|based[ \t]+in|located[ \t]+in)[ \t]+"
    r"([A-Z][a-z]{2,}(?:-[A-Z][a-z]+)?(?:[ \t]+[A-Z][a-z]{2,}){0,2})(?=[ \t]*(?:\(\d{4,5}\)|[,.;:)\s]|$))"
)
_LOC_STOP_WORDS = frozenset({
    "January", "February", "March", "April", "May", "June", "July", "August",
    "September", "October", "November", "December", "Monday", "Tuesday", "Wednesday",
    "Thursday", "Friday", "Saturday", "Sunday", "Box", "Phase", "Round", "Turn",
    "Series", "Board", "Dutch", "Swiss", "French", "German", "English", "European",
    "Enterprise", "Private", "Public", "Internal", "External", "Senior", "Junior",
    "Principal", "Confidential", "Project", "University", "Engineering", "Material",
    "Option", "Clinical", "Medical", "Legal", "Treaty", "Annual", "Monthly", "Weekly",
    # Common public software, browsers, frameworks, platforms, and formats (avoid false `in React` / `in Chrome` / `in Docker` LOC masks).
    "Google", "Maps", "Search", "Drive", "Docs", "Sheets", "Calendar", "Gmail",
    "Chrome", "Safari", "Firefox", "Edge", "Brave", "Arc", "Slack", "Teams", "Zoom",
    "Notion", "Obsidian", "GitHub", "GitLab", "Jira", "Linear", "Figma", "Miro",
    "Excel", "Word", "PowerPoint", "Outlook", "Python", "JavaScript", "TypeScript",
    "Docker", "Kubernetes", "Linux", "Windows", "macOS", "Android", "Apple", "OpenAI",
    "Anthropic", "Claude", "Gemini", "ChatGPT", "WhatsApp", "Telegram", "Signal",
    "Markdown", "Airlock", "React", "FastAPI", "PostgreSQL", "Postgres", "SQLite",
    "Redis", "Nginx", "Rust", "Golang", "Swift", "Kotlin", "Bun", "Deno", "Node",
    "NextJS", "Next", "Vite", "Svelte", "Vue", "Angular", "Django", "Flask",
    "PyTorch", "ONNX", "GLiNER", "Antigravity", "OpenCode",
    # Common English/Dutch non-place heading, prose, and software-engineering words.
    "Agent", "Build", "Daily", "Done", "File", "Files", "Final", "Find", "Last",
    "More", "Less", "Part", "Start", "Stop", "Sync", "Task", "Tasks", "Time",
    "True", "False", "None", "Null", "Vault", "Work", "Home", "Note", "Notes",
    "Code", "Data", "Plan", "Team", "Chat", "Mail", "Call", "Inbox", "Draft",
    "Local", "Cloud", "Backup", "Archive", "Summary", "Overview", "Review", "Update",
    "Status", "Action", "Items", "Queue", "Mirror", "Proxy", "Server", "Client",
    "Admin", "Owner", "Strict", "Balanced", "Lockdown", "Progress", "Production",
    "Staging", "Default", "Custom", "System", "Config", "Settings", "Dashboard",
    "Control", "Center", "Gateway", "Router", "Browser", "Vision", "Tailscale",
    "Homebrew", "Codex", "Second", "Brain", "Today", "Tomorrow", "Yesterday",
    "Week", "Year", "Month", "Quarter", "Morning", "Evening", "Night", "Next",
    "Prev", "Back", "View", "Edit", "Save", "Send", "List", "Show", "Hide",
    "Copy", "Move", "Sort", "Type", "Mode", "Auto", "Full", "Half", "Zero",
    "Fast", "Slow", "High", "Low", "Step", "Item", "Line", "Page", "Text",
    "Name", "Date", "User", "Host", "Port", "Path", "Link", "Links", "Rule",
    "Rules", "Diff", "Push", "Pull", "Logs", "Form", "Card", "Icon", "Menu",
    "Tabs", "Body", "Head", "Foot", "Left", "Right", "Tools", "Model", "Models",
    "Test", "Tests", "Check", "Error", "Help", "Info", "Open", "Close", "Short",
    "Long", "Best", "Good", "Main", "Core", "Base", "Here", "This", "That",
    "Section", "Chapter", "Table", "Graph", "Chart", "Report", "Audit", "Track",
    "Wave", "Stage", "Tier", "Layer", "Mode", "Prompt", "Response", "Output",
    "Input", "Memory", "Cache", "Index", "Query", "Thread", "Threads", "Session",
    "Sandbox", "Seatbelt", "Workspace", "Folder", "Repo", "Branch", "Commit",
})
_LOC_STOP_WORDS_LOWER = frozenset(w.lower() for w in _LOC_STOP_WORDS)

# Non-clinical ISO date and currency amount patterns.
_ISO_DATE_RE = re.compile(
    r"(?<![0-9-])((?:19|20)\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01]))(?![0-9-])"
)
_CURRENCY_AMOUNT_RE = re.compile(
    r"(?<![A-Za-z0-9])("
    r"(?:EUR|USD|CHF|GBP)[ \t]*\d{1,3}(?:,\d{3})*(?:\.\d+)?(?:[ \t]?[kKmMbB])?"
    r"|(?:EUR|USD|CHF|GBP)[ \t]*\d+(?:\.\d+)?(?:[ \t]?[kKmMbB])?"
    r"|[€$£][ \t]*\d{1,3}(?:,\d{3})*(?:\.\d+)?(?:[ \t]?[kKmMbB])?"
    r"|[€$£][ \t]*\d+(?:\.\d+)?(?:[ \t]?[kKmMbB])?"
    r")(?![A-Za-z0-9%]|[.,]\d)"
)


def _is_sensitive_query_param(name: str) -> bool:
    return _router_is_sensitive_url_param(name, include_session_magic_parts=True)


def _has_unescaped_userinfo(text: str) -> bool:
    return any(
        m.group(1) != "[AUTH_REDACTED]"
        for m in _NESTED_URL_USERINFO_RE.finditer(text)
    )


def matches_secret_when_unquoted(raw_segment: str, *, check_userinfo: bool = True) -> bool:
    """Return True if percent-decoding `raw_segment` reveals a provider secret, PEM key, or userinfo."""
    if not raw_segment:
        return False
    decoded = _unquote_deep(raw_segment, passes=2)
    return bool(
        _has_provider_secret(decoded)
        or _PEM_COMPLETE_RE.search(decoded)
        or _PEM_TRUNCATED_RE.search(decoded)
        or (check_userinfo and _has_unescaped_userinfo(decoded))
    )


def _strip_trailing_path_punct(raw: str, *, extra_closers: bool = False) -> tuple[str, str]:
    core = raw
    tail = ""
    punct = ".,;:!?)]}>\"'`" if extra_closers else ".,;:!?)"
    while core and core[-1] in punct:
        if core[-1] == ")" and core.count("(") >= core.count(")"):
            break
        tail = core[-1] + tail
        core = core[:-1]
    return core, tail


def redact_unquoted_local_paths(
    text: str,
    pattern: re.Pattern[str],
    counts: dict[str, int],
    *,
    extra_closers: bool = False,
) -> str:
    """Replace unquoted local filesystem paths matching `pattern` with `[LOCAL_PATH_REDACTED]`."""
    out: list[str] = []
    pos = 0
    n = len(text)
    for m in pattern.finditer(text):
        start, end = m.start(1), m.end(1)
        if start < pos:
            continue
        matched = m.group(1)
        last_sep = max(matched.rfind("/"), matched.rfind("\\"))
        last_seg = matched[last_sep + 1 :] if last_sep != -1 else matched
        if last_seg and "." not in last_seg and end < n:
            ext_m = _PATH_SPACED_FILE_TAIL_RE.match(text, end)
            if ext_m:
                end = ext_m.end()
                matched = text[start:end]
        core, tail = _strip_trailing_path_punct(matched, extra_closers=extra_closers)
        if not core:
            continue
        out.append(text[pos:start])
        out.append("[LOCAL_PATH_REDACTED]")
        if tail:
            out.append(tail)
        counts["LOCAL_PATH"] = counts.get("LOCAL_PATH", 0) + 1
        pos = end
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


def redact_local_paths(
    text: str,
    counts: dict[str, int],
    *,
    extra_closers: bool = False,
) -> str:
    """Redact quoted and unquoted file://, POSIX, tilde, and Windows local filesystem paths."""
    if not text:
        return text

    def _repl_quoted_path(m: re.Match[str]) -> str:
        counts["LOCAL_PATH"] = counts.get("LOCAL_PATH", 0) + 1
        q = m.group("q")
        return f"{q}[LOCAL_PATH_REDACTED]{q}"

    out = _FILE_URI_QUOTED_RE.sub(_repl_quoted_path, text)
    out = _POSIX_QUOTED_PATH_RE.sub(_repl_quoted_path, out)
    out = _TILDE_QUOTED_PATH_RE.sub(_repl_quoted_path, out)
    out = _WINDOWS_QUOTED_PATH_RE.sub(_repl_quoted_path, out)

    out = redact_unquoted_local_paths(out, _FILE_URI_RE, counts, extra_closers=extra_closers)
    out = redact_unquoted_local_paths(out, _POSIX_PATH_RE, counts, extra_closers=extra_closers)
    out = redact_unquoted_local_paths(out, _TILDE_PATH_RE, counts, extra_closers=extra_closers)
    out = redact_unquoted_local_paths(out, _WINDOWS_PATH_RE, counts, extra_closers=extra_closers)
    return out


def has_local_path(text: str) -> bool:
    """Return True if `text` contains any quoted or unquoted local filesystem path."""
    for pat in (
        _FILE_URI_QUOTED_RE,
        _POSIX_QUOTED_PATH_RE,
        _TILDE_QUOTED_PATH_RE,
        _WINDOWS_QUOTED_PATH_RE,
        _FILE_URI_RE,
        _POSIX_PATH_RE,
        _TILDE_PATH_RE,
        _WINDOWS_PATH_RE,
    ):
        if pat.search(text):
            return True
    return False


def redact_hard_floor_financial_and_ids(text: str, counts: dict[str, int]) -> str:
    """Irreversibly redact ISO 13616 IBANs, Luhn payment cards, Dutch BSNs, and US SSNs."""
    if not text:
        return text
    out = text

    def _bump(cat: str, n: int = 1) -> None:
        if n > 0:
            counts[cat] = counts.get(cat, 0) + n

    # 1. ISO 13616 MOD-97 validated IBANs.
    iban_spans = iter_valid_iban_spans(out)
    if iban_spans:
        iban_parts: list[str] = []
        pos = 0
        for start, end in iban_spans:
            iban_parts.append(out[pos:start])
            iban_parts.append("[IBAN_REDACTED]")
            _bump("IBAN")
            pos = end
        iban_parts.append(out[pos:])
        out = "".join(iban_parts)

    # 2. Luhn-validated payment cards.
    def _repl_card(m: re.Match[str]) -> str:
        cand = m.group(1)
        if not _CARD_GROUPING_RE.fullmatch(cand):
            return m.group(0)
        if _NON_PII_ID_PREFIX_RE.search(out[max(0, m.start(1) - 28) : m.start(1)]):
            return m.group(0)
        if is_valid_luhn(cand):
            _bump("CARD")
            return "[CARD_REDACTED]"
        return m.group(0)

    out = _CARD_CANDIDATE_RE.sub(_repl_card, out)

    # 3. Dutch BSN (11-proef) labeled & standalone, and US SSN.
    def _repl_bsn_labeled(m: re.Match[str]) -> str:
        if is_valid_bsn(m.group(1)):
            _bump("NATIONAL_ID")
            prefix = m.group(0)[: m.start(1) - m.start()]
            return f"{prefix}[NATIONAL_ID_REDACTED]"
        return m.group(0)

    out = _BSN_LABELED_RE.sub(_repl_bsn_labeled, out)

    def _repl_bsn_standalone(m: re.Match[str]) -> str:
        s, e = m.start(1), m.end(1)
        if _NON_PII_ID_PREFIX_RE.search(out[max(0, s - 28) : s]):
            return m.group(0)
        if _is_clinical_or_measurement_adjacent(out, s, e):
            return m.group(0)
        if is_valid_bsn(m.group(1)):
            _bump("NATIONAL_ID")
            return "[NATIONAL_ID_REDACTED]"
        return m.group(0)

    out = _BSN_STANDALONE_RE.sub(_repl_bsn_standalone, out)

    def _repl_ssn(m: re.Match[str]) -> str:
        s, e = m.start(1), m.end(1)
        if _NON_PII_ID_PREFIX_RE.search(out[max(0, s - 28) : s]):
            return m.group(0)
        if _is_clinical_or_measurement_adjacent(out, s, e):
            return m.group(0)
        _bump("NATIONAL_ID")
        return "[NATIONAL_ID_REDACTED]"

    out = _SSN_RE.sub(_repl_ssn, out)
    return out


def _has_nested_sensitive_url_secret(decoded: str) -> bool:
    """Return True if a decoded query value carries secrets, nested auth/userinfo URLs, or PII."""
    if not decoded:
        return False
    if (
        _has_provider_secret(decoded)
        or _PEM_RE.search(decoded)
        or _has_unescaped_userinfo(decoded)
        or _EMAIL_RE.search(decoded)
    ):
        return True
    if "?" in decoded or "#" in decoded:
        parts: list[str] = []
        if "?" in decoded:
            parts.extend(decoded.split("?")[1:])
        if "#" in decoded:
            parts.append(decoded.split("#", 1)[1])
        for part in parts:
            if "=" not in part:
                continue
            for k, v in urllib.parse.parse_qsl(part, keep_blank_values=False):
                v_dec = _unquote_deep(v)
                if _is_sensitive_query_param(k) and v_dec.strip().lower() not in _NON_SECRET_WORDS:
                    return True
                if (
                    _has_provider_secret(v_dec)
                    or _has_unescaped_userinfo(v_dec)
                    or _EMAIL_RE.search(v_dec)
                ):
                    return True
    return False


def _detect_url_secret_spans(
    text: str,
    *,
    enable_encoded_scanner: bool = False,
    known_pii_values: (
        KnownPiiIndex
        | Mapping[str, str]
        | Sequence[tuple[str, str]]
        | Iterable[str]
        | None
    ) = None,
) -> list[EntitySpan]:
    """Detect userinfo, query/fragment auth params, and percent-encoded secrets inside URLs."""
    spans: list[EntitySpan] = []

    def _scan_percent_encoded_component(raw_comp: str, *, allow_plus_as_space: bool) -> EncodedSecretHit | None:
        if not enable_encoded_scanner or "%" not in raw_comp:
            return None
        dec_keep_plus = _unquote_deep(raw_comp)
        if dec_keep_plus != raw_comp:
            hits = scan_encoded_secrets(dec_keep_plus, known_pii_values=known_pii_values)
            if hits:
                hard = [h for h in hits if h.is_hard_secret]
                return hard[0] if hard else hits[0]
        if allow_plus_as_space and "+" in raw_comp:
            dec_plus = _unquote_deep(urllib.parse.unquote_plus(raw_comp))
            if dec_plus != raw_comp and dec_plus != dec_keep_plus:
                hits = scan_encoded_secrets(dec_plus, known_pii_values=known_pii_values)
                if hits:
                    hard = [h for h in hits if h.is_hard_secret]
                    return hard[0] if hard else hits[0]
        return None

    for url_start, _url_end, url_str in _iter_url_spans(text):

        # 1. URL userinfo credentials (`https://user:pass@host/...`).
        ui_m = _URL_USERINFO_RE.match(url_str)
        if ui_m and ui_m.group(1) != "[AUTH_REDACTED]":
            s = url_start + ui_m.start(1)
            e = url_start + ui_m.end(1)
            spans.append(EntitySpan(s, e, "SECRET", text[s:e], source="redactor"))

        # Locate query and fragment slices directly in raw `url_str` to preserve exact offsets.
        hash_idx = url_str.find("#")
        before_frag = url_str if hash_idx == -1 else url_str[:hash_idx]
        frag_str = "" if hash_idx == -1 else url_str[hash_idx + 1 :]
        q_idx = before_frag.find("?")
        base_str = before_frag if q_idx == -1 else before_frag[:q_idx]
        query_str = "" if q_idx == -1 else before_frag[q_idx + 1 :]

        # 2. Raw query parameters (including percent-encoded values & nested auth URLs).
        if query_str:
            for raw_k, raw_v, v_start, v_end in _iter_raw_query_param_spans(query_str, q_idx + 1):
                k_dec = _unquote_deep(urllib.parse.unquote_plus(raw_k))
                v_dec = _unquote_deep(urllib.parse.unquote_plus(raw_v))
                if v_dec.strip().lower() in _NON_SECRET_WORDS:
                    continue
                if _is_sensitive_query_param(k_dec) or _has_nested_sensitive_url_secret(v_dec):
                    s = url_start + v_start
                    e = url_start + v_end
                    spans.append(EntitySpan(s, e, "SECRET", text[s:e], source="redactor"))
                else:
                    enc_hit = _scan_percent_encoded_component(raw_v, allow_plus_as_space=True)
                    if enc_hit is not None:
                        s = url_start + v_start
                        e = url_start + v_end
                        lbl = "SECRET" if enc_hit.is_hard_secret else enc_hit.label
                        spans.append(
                            EntitySpan(s, e, lbl, text[s:e], source=f"encoded_scanner:{enc_hit.encoding}")
                        )

        # 3. Raw fragment parameters (direct `#token=...` and SPA `#/reset?token=...`).
        if frag_str:
            frag_offset = hash_idx + 1
            sub_blobs: list[tuple[str, int]] = [(frag_str, frag_offset)]
            sub_q = frag_str.find("?")
            if sub_q != -1:
                sub_blobs.append((frag_str[sub_q + 1 :], frag_offset + sub_q + 1))
            frag_param_hit = False
            for sub_blob, sub_off in sub_blobs:
                if "=" in sub_blob:
                    for raw_k, raw_v, v_start, v_end in _iter_raw_query_param_spans(sub_blob, sub_off):
                        k_dec = _unquote_deep(urllib.parse.unquote_plus(raw_k))
                        v_dec = _unquote_deep(urllib.parse.unquote_plus(raw_v))
                        if v_dec.strip().lower() in _NON_SECRET_WORDS:
                            continue
                        if _is_sensitive_query_param(k_dec) or _has_nested_sensitive_url_secret(v_dec):
                            s = url_start + v_start
                            e = url_start + v_end
                            spans.append(EntitySpan(s, e, "SECRET", text[s:e], source="redactor"))
                            frag_param_hit = True
                        else:
                            enc_hit = _scan_percent_encoded_component(raw_v, allow_plus_as_space=True)
                            if enc_hit is not None:
                                s = url_start + v_start
                                e = url_start + v_end
                                lbl = "SECRET" if enc_hit.is_hard_secret else enc_hit.label
                                spans.append(
                                    EntitySpan(s, e, lbl, text[s:e], source=f"encoded_scanner:{enc_hit.encoding}")
                                )
                                frag_param_hit = True
            # Also check whole fragment if percent-decoded reveals a provider or encoded secret.
            if _has_provider_secret(_unquote_deep(frag_str)):
                s = url_start + frag_offset
                e = url_start + len(url_str)
                spans.append(EntitySpan(s, e, "SECRET", text[s:e], source="redactor"))
            elif not frag_param_hit:
                enc_hit = _scan_percent_encoded_component(frag_str, allow_plus_as_space=True)
                if enc_hit is not None:
                    s = url_start + frag_offset
                    e = url_start + len(url_str)
                    lbl = "SECRET" if enc_hit.is_hard_secret else enc_hit.label
                    spans.append(
                        EntitySpan(s, e, lbl, text[s:e], source=f"encoded_scanner:{enc_hit.encoding}")
                    )

        # 4. Path segments containing percent-encoded provider or encoded secrets (e.g., `/api/sk%2Dproj%2D...`).
        scheme_end = base_str.find("://")
        path_start = base_str.find("/", scheme_end + 3) if scheme_end != -1 else -1
        if path_start != -1:
            seg_pos = path_start + 1
            while seg_pos < len(base_str):
                next_slash = base_str.find("/", seg_pos)
                seg_end = len(base_str) if next_slash == -1 else next_slash
                raw_seg = base_str[seg_pos:seg_end]
                if raw_seg and "%" in raw_seg:
                    dec_seg = _unquote_deep(raw_seg)
                    if _has_provider_secret(dec_seg):
                        s = url_start + seg_pos
                        e = url_start + seg_end
                        spans.append(EntitySpan(s, e, "SECRET", text[s:e], source="redactor"))
                    else:
                        enc_hit = _scan_percent_encoded_component(raw_seg, allow_plus_as_space=False)
                        if enc_hit is not None:
                            s = url_start + seg_pos
                            e = url_start + seg_end
                            lbl = "SECRET" if enc_hit.is_hard_secret else enc_hit.label
                            spans.append(
                                EntitySpan(s, e, lbl, text[s:e], source=f"encoded_scanner:{enc_hit.encoding}")
                            )
                seg_pos = seg_end + 1
    return spans


def _detect_labeled_secret_spans(
    text: str,
    *,
    preserve_code_syntax: bool = False,
) -> list[EntitySpan]:
    """Detect labeled secret assignments with tight false-positive guards (shared by mask + leak guard)."""
    spans: list[EntitySpan] = []
    url_bounds: list[tuple[int, int]] | None = None
    cached_line_start = -1
    cached_comment_pos = -1
    for m in _LABELED_SECRET_RE.finditer(text):
        quote = m.group(1)
        val = m.group(2) if quote else m.group(4)
        start = m.start(2) if quote else m.start(4)
        end = m.end(2) if quote else m.end(4)
        if not quote:
            # Stop unquoted URL/query/fragment parameter values cleanly at `&` or `#`
            # without truncating non-URL passwords containing `&` or `#` (e.g. `Tr0ub4dor&3!`).
            prev_ch = text[m.start() - 1] if m.start() > 0 else ""
            in_url = prev_ch in {"?", "&", "#"}
            if not in_url and ("&" in val or "#" in val):
                tok_start = m.start()
                while tok_start > 0 and text[tok_start - 1] not in " \t\r\n\"'`<>()[]{}|":
                    tok_start -= 1
                tok_prefix = text[tok_start : m.start()]
                if "://" in tok_prefix or "?" in tok_prefix:
                    in_url = True
                elif "http://" in text or "https://" in text or "HTTP://" in text or "HTTPS://" in text:
                    if url_bounds is None:
                        url_bounds = [(us, ue) for us, ue, _ in _iter_url_spans(text)]
                    in_url = any(us <= start < ue for us, ue in url_bounds)
            if in_url:
                cut_positions = [idx for ch in ("&", "#") if (idx := val.find(ch)) != -1]
                if cut_positions:
                    cut = min(cut_positions)
                    val = val[:cut]
                    end = start + cut
            while val:
                if val[-1] in ".,;:":
                    val = val[:-1]
                    end -= 1
                elif val[-1] == ")" and val.count(")") > val.count("("):
                    val = val[:-1]
                    end -= 1
                else:
                    break
        if not val or len(val) < 6:
            continue
        if _REDACTED_OR_MASK_PLACEHOLDER_RE.fullmatch(val):
            continue
        if val.lower() in _NON_SECRET_WORDS:
            continue
        if not quote:
            if _PURE_NUMERIC_VALUE_RE.fullmatch(val):
                continue
            eff_preserve = preserve_code_syntax
            if eff_preserve:
                line_start = text.rfind("\n", 0, m.start()) + 1
                if line_start != cached_line_start:
                    line_end = text.find("\n", line_start)
                    if line_end == -1:
                        line_end = len(text)
                    cached_line_start = line_start
                    cached_comment_pos = find_line_comment_start(text, line_start, line_end)
                if cached_comment_pos != -1 and cached_comment_pos < m.start():
                    eff_preserve = False
            key_name = text[m.start() : start].rstrip(" \t:=\"'")
            trailing_char = text[end] if end < len(text) else ""
            if is_non_secret_code_expr(
                key_name,
                val,
                trailing_char=trailing_char,
                preserve_code_syntax=eff_preserve,
            ):
                continue
            if len(val) < 8 and not _looks_like_secret_token(val):
                continue
        spans.append(EntitySpan(start, end, "SECRET", val, source="redactor"))
    return spans


_ML_NER_SOURCES: frozenset[str] = frozenset({"gliner", "newmean_pii"})


def format_encoded_span_fingerprint(span: EntitySpan) -> str | None:
    """Return a Wall-2 masked metadata fingerprint for `encoded_scanner:*` spans, else `None`."""
    if not isinstance(span, EntitySpan):
        return None
    if not span.source.startswith("encoded_scanner:"):
        return None
    encoding = span.source.split(":", 1)[1] or "unknown"
    return format_encoded_secret_fingerprint(encoding, len(span.text))


def _span_source_tier(span: EntitySpan) -> int:
    """Precedence tier for overlap resolution (lower = higher precedence).

    - Tier 0: Hard Safety Floor deterministic spans (`redactor`, `redactor_labeled`,
      `encoded_scanner:*` carrying Hard-Floor labels).
    - Tier 1: Deterministic structured, encoded-PII, and explicit known/seeded/vault spans
      (`redactor`, `redactor_labeled`, `encoded_scanner:*`, `known_entity`,
      `session_vault`, `seeded_org`).
    - Tier 2: Stdlib heuristic, 7-lang person scorer, and same-turn propagation spans.
    - Tier 3: Optional ML NER spans (`newmean_pii`, `gliner`).
    """
    src = span.source
    is_det = src in ("redactor", "redactor_labeled") or src.startswith("encoded_scanner:")
    if is_det and span.label in _HARD_LOCKED_MASK_LABELS:
        return 0
    if is_det or src in ("known_entity", "session_vault", "seeded_org"):
        return 1
    if src in _ML_NER_SOURCES:
        return 3
    return 2


def _resolve_overlapping_spans(spans: Sequence[EntitySpan]) -> list[EntitySpan]:
    """Select non-overlapping spans with Hard-Floor & deterministic/seeded > ML NER precedence."""
    if not spans:
        return []
    ordered = sorted(
        spans,
        key=lambda s: (
            _span_source_tier(s),
            -_ENTITY_PRIORITY.get(s.label, 0),
            -(s.end - s.start),
            s.start,
            0 if s.source in ("known_entity", "redactor_labeled", "seeded_org", "session_vault") else 1,
            -s.confidence,
        ),
    )
    accepted: list[EntitySpan] = []
    accepted_starts: list[int] = []
    accepted_ends: list[int] = []
    for cand in ordered:
        idx = bisect.bisect_left(accepted_starts, cand.start)
        if idx > 0 and accepted_ends[idx - 1] > cand.start:
            continue
        if idx < len(accepted_starts) and accepted_starts[idx] < cand.end:
            continue
        accepted_starts.insert(idx, cand.start)
        accepted_ends.insert(idx, cand.end)
        accepted.insert(idx, cand)
    return accepted


@runtime_checkable
class EntityDetector(Protocol):
    """Protocol implemented by deterministic, heuristic, and optional ML span detectors."""

    def detect(
        self,
        text: str,
        *,
        known_entities: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
        enable_date_detection: bool = True,
        enable_amount_detection: bool = True,
    ) -> list[EntitySpan]:
        ...


class HeuristicEntityDetector:
    """Zero-dependency span detector wrapping redactor.py validators + heuristic NER."""

    def __init__(
        self,
        *,
        enable_person_scorer: bool = True,
        enable_encoded_scanner: bool = True,
        person_scorer: MultiLangPersonScorer | None = None,
        extra_known_names: Iterable[str] = (),
        extra_known_orgs: Iterable[str] = (),
    ) -> None:
        self.enable_person_scorer = bool(enable_person_scorer)
        self.enable_encoded_scanner = bool(enable_encoded_scanner)
        norm_names = _normalize_extra_known_entities(
            extra_known_names,
            field_name="extra_known_names",
        )
        norm_orgs = _normalize_extra_known_entities(
            extra_known_orgs,
            field_name="extra_known_orgs",
        )
        self._extra_known_names: tuple[str, ...] = norm_names
        self._extra_known_orgs: tuple[str, ...] = norm_orgs
        if person_scorer is not None:
            self._person_scorer = person_scorer
            self._baked_extra_names: tuple[str, ...] = ()
        else:
            self._person_scorer = MultiLangPersonScorer(extra_known_names=norm_names)
            self._baked_extra_names = norm_names
        self._base_org_buckets, self._base_org_fallback = _build_extra_org_index(norm_orgs)
        base_enc_pairs: list[tuple[str, str, int]] = []
        for nm in norm_names:
            if len(nm) >= 6:
                base_enc_pairs.append((nm, "PERSON", 1))
        for og in norm_orgs:
            if len(og) >= 6:
                base_enc_pairs.append((og, "ORG", 2))
        self._base_encoded_known_pii: KnownPiiIndex | None = (
            KnownPiiIndex._from_ranked(tuple(base_enc_pairs)) if base_enc_pairs else None
        )

    def _detect_extra_known_org_spans(
        self,
        text: str,
        *,
        extra_known_orgs: Iterable[str] = (),
    ) -> list[EntitySpan]:
        """Match seeded/extra organization names with word bounds & code/identifier exclusion."""
        if not extra_known_orgs:
            buckets, fallback = self._base_org_buckets, self._base_org_fallback
        elif isinstance(extra_known_orgs, tuple) and (
            extra_known_orgs is self._extra_known_orgs
            or extra_known_orgs == self._extra_known_orgs
        ):
            buckets, fallback = self._base_org_buckets, self._base_org_fallback
        else:
            merged_orgs = _normalize_extra_known_entities(
                self._extra_known_orgs,
                extra_known_orgs,
                strict_types=False,
            )
            if merged_orgs == self._extra_known_orgs:
                buckets, fallback = self._base_org_buckets, self._base_org_fallback
            else:
                buckets, fallback = _build_extra_org_index(merged_orgs)

        if not buckets and not fallback:
            return []

        candidates: list[tuple[str, re.Pattern[str], bool]] = []
        if buckets:
            text_words = set(re.findall(r"\w+", text.casefold()))
            for w in text_words:
                b = buckets.get(w)
                if b:
                    candidates.extend(b)
        if fallback:
            candidates.extend(fallback)
        if not candidates:
            return []

        # Deduplicate preserving longest-first order.
        seen_orgs: set[str] = set()
        ordered_cands: list[tuple[str, re.Pattern[str], bool]] = []
        for entry in sorted(candidates, key=lambda e: len(e[0]), reverse=True):
            key = entry[0].casefold()
            if key not in seen_orgs:
                seen_orgs.add(key)
                ordered_cands.append(entry)

        code_mask = compute_code_mask(text)
        nul_ranges, nul_starts = _build_nul_sentinel_ranges(text)
        found: list[EntitySpan] = []
        for _org_name, pat, is_single in ordered_cands:
            for m in pat.finditer(text):
                s, e = m.start(), m.end()
                if nul_ranges and _overlaps_any_range(s, e, nul_ranges, nul_starts):
                    continue
                if _is_org_code_or_identifier_context(
                    text, s, e, code_mask, is_single_word=is_single
                ):
                    continue
                found.append(
                    EntitySpan(
                        start=s,
                        end=e,
                        label="ORG",
                        text=m.group(0),
                        source="seeded_org",
                        confidence=0.95,
                    )
                )
        return found

    def detect(
        self,
        text: str,
        *,
        known_entities: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
        enable_date_detection: bool = True,
        enable_amount_detection: bool = True,
        preserve_code_syntax: bool = False,
        enable_person_detection: bool = True,
        extra_known_names: Iterable[str] = (),
        extra_known_orgs: Iterable[str] = (),
        enable_encoded_scanner: bool | None = None,
    ) -> list[EntitySpan]:
        if not text:
            return []

        spans: list[EntitySpan] = []

        # 0. Explicit caller-provided known_entities hints (word-bounded, case-insensitive).
        nul_ranges, nul_starts = _build_nul_sentinel_ranges(text)
        if known_entities:
            items = (
                list(known_entities.items())
                if isinstance(known_entities, Mapping)
                else list(known_entities)
            )
            items.sort(key=lambda pair: len(pair[0]), reverse=True)
            text_cf = text.casefold()
            for raw_val, raw_label in items:
                val = (raw_val or "").strip()
                label = (raw_label or "").strip().upper()
                if not val or label not in _ENTITY_PRIORITY:
                    continue
                if val.casefold() not in text_cf:
                    continue
                pattern = re.compile(
                    rf"(?<!\w){re.escape(val)}(?!\w)" if val[0].isalnum() and val[-1].isalnum() else re.escape(val),
                    re.IGNORECASE,
                )
                for m in pattern.finditer(text):
                    if nul_ranges and _overlaps_any_range(m.start(), m.end(), nul_ranges, nul_starts):
                        continue
                    spans.append(
                        EntitySpan(
                            start=m.start(),
                            end=m.end(),
                            label=label,
                            text=m.group(0),
                            source="known_entity",
                            confidence=1.0,
                        )
                    )

        # 1. Secrets: PEM keys, provider tokens, auth headers, labeled secrets, sensitive URL params.
        for m in _PEM_RE.finditer(text):
            spans.append(EntitySpan(m.start(), m.end(), "SECRET", m.group(0), source="redactor"))
        for s_start, s_end, s_val in _iter_provider_secret_spans(text):
            spans.append(EntitySpan(s_start, s_end, "SECRET", s_val, source="redactor"))
        for m in _AUTH_HEADER_RE.finditer(text):
            tok = m.group(1)
            end = m.end(1)
            while tok and tok[-1] == ".":
                tok = tok[:-1]
                end -= 1
            if len(tok) >= 12 and _looks_like_secret_token(tok):
                spans.append(EntitySpan(m.start(1), end, "SECRET", tok, source="redactor"))
        spans.extend(_detect_labeled_secret_spans(text, preserve_code_syntax=preserve_code_syntax))

        for m in _OTP_FORWARD_RE.finditer(text):
            spans.append(EntitySpan(m.start(1), m.end(1), "SECRET", m.group(1), source="redactor"))
        for m in _OTP_REVERSE_RE.finditer(text):
            spans.append(EntitySpan(m.start(1), m.end(1), "SECRET", m.group(1), source="redactor"))

        # Sensitive URL credentials, query/fragment auth params, and percent-encoded secrets.
        spans.extend(_detect_url_secret_spans(text))

        # Standalone percent-encoded provider secrets outside URLs (e.g., `sk%2Dproj%2D...`).
        for m in _PCT_TOKEN_RE.finditer(text):
            raw_tok = m.group(0).rstrip(".,;:!?")
            if not raw_tok or raw_tok.lower().startswith(("http://", "https://")):
                continue
            dec_tok = _unquote_deep(raw_tok)
            if _has_provider_secret(dec_tok):
                s = m.start()
                e = s + len(raw_tok)
                spans.append(EntitySpan(s, e, "SECRET", text[s:e], source="redactor"))

        # 2. ISO 13616 MOD-97 validated IBANs.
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
            ok = True
            while i < n and alnum < target_len:
                ch = text[i]
                if ch.isalnum() and ch.isascii():
                    alnum += 1
                    i += 1
                elif ch in " \t\u00a0-" and i + 1 < n and text[i + 1].isalnum() and text[i + 1].isascii():
                    i += 1
                else:
                    ok = False
                    break
            if not ok or alnum != target_len or (i < n and text[i].isalnum()):
                continue
            cand = text[start:i]
            if is_valid_iban(cand):
                spans.append(EntitySpan(start, i, "IBAN", cand, source="redactor"))
                pos = i

        # 3. IIN + Luhn validated payment cards.
        for m in _CARD_CANDIDATE_RE.finditer(text):
            cand = m.group(1)
            if not _CARD_GROUPING_RE.fullmatch(cand):
                continue
            if _NON_PII_ID_PREFIX_RE.search(text[max(0, m.start(1) - 28) : m.start(1)]):
                continue
            if is_valid_luhn(cand):
                spans.append(EntitySpan(m.start(1), m.end(1), "CARD", cand, source="redactor"))

        # 4. Dutch BSN (11-proef) and US SSN national IDs (strictly rejecting clinical/lab numbers).
        for m in _BSN_LABELED_RE.finditer(text):
            cand = m.group(1)
            if is_valid_bsn(cand):
                spans.append(EntitySpan(m.start(1), m.end(1), "NATIONAL_ID", cand, source="redactor_labeled"))
        for m in _BSN_STANDALONE_RE.finditer(text):
            cand = m.group(1)
            s, e = m.start(1), m.end(1)
            if _NON_PII_ID_PREFIX_RE.search(text[max(0, s - 28) : s]):
                continue
            if _is_clinical_or_measurement_adjacent(text, s, e):
                continue
            if is_valid_bsn(cand):
                spans.append(EntitySpan(s, e, "NATIONAL_ID", cand, source="redactor"))
        for m in _SSN_RE.finditer(text):
            s, e = m.start(1), m.end(1)
            if _NON_PII_ID_PREFIX_RE.search(text[max(0, s - 28) : s]):
                continue
            if _is_clinical_or_measurement_adjacent(text, s, e):
                continue
            spans.append(EntitySpan(s, e, "NATIONAL_ID", m.group(1), source="redactor"))

        # 5. Emails (full address, zero personal allowlist).
        for m in _EMAIL_RE.finditer(text):
            addr = m.group(1)
            tld = addr.rsplit(".", 1)[-1].lower()
            if tld in _NON_EMAIL_TLDS or len(tld) < 2 or len(tld) > 24 or not tld.isalpha():
                continue
            spans.append(EntitySpan(m.start(1), m.end(1), "EMAIL", addr, source="redactor"))

        # 6. Phones (international + 10-digit domestic).
        for m in _PHONE_INTL_RE.finditer(text):
            cand = m.group(1)
            if _DATE_LIKE_RE.fullmatch(cand) or _IPV4_RE.fullmatch(cand):
                continue
            if _NON_PII_ID_PREFIX_RE.search(text[max(0, m.start(1) - 28) : m.start(1)]):
                continue
            digits = re.sub(r"\D", "", cand)
            min_d = 11 if cand.startswith("00") else 9
            if min_d <= len(digits) <= 15:
                spans.append(EntitySpan(m.start(1), m.end(1), "PHONE", cand, source="redactor"))
        for m in _PHONE_DOMESTIC_RE.finditer(text):
            cand = m.group(1)
            if _DATE_LIKE_RE.fullmatch(cand) or _IPV4_RE.fullmatch(cand):
                continue
            if _NON_PII_ID_PREFIX_RE.search(text[max(0, m.start(1) - 28) : m.start(1)]):
                continue
            digits = re.sub(r"\D", "", cand)
            if len(digits) == 10:
                spans.append(EntitySpan(m.start(1), m.end(1), "PHONE", cand, source="redactor"))

        # 7. Heuristic PERSON spans (labeled, honorific, salutation, initials+surname, email/title-anchored).
        if enable_person_detection:
            for pattern in (
                _LABELED_PERSON_RE,
                _HONORIFIC_PERSON_RE,
                _SALUTATION_PERSON_RE,
                _INITIALS_PERSON_RE,
                _PERSON_BEFORE_EMAIL_RE,
                _PERSON_BEFORE_TITLE_RE,
            ):
                for m in pattern.finditer(text):
                    cand = m.group(1).strip()
                    if cand in _PERSON_FALSE_POSITIVES:
                        continue
                    words = cand.split()
                    if not words:
                        continue
                    first_word = words[0]
                    if first_word in _ORG_STOP_WORDS or first_word in _INITIALS_NON_PERSON_PREFIXES:
                        continue
                    if words[-1] in _ORG_STOP_WORDS or words[-1].lower() in _LOC_STOP_WORDS_LOWER:
                        continue
                    spans.append(EntitySpan(m.start(1), m.end(1), "PERSON", cand, source="heuristic", confidence=0.9))

        # 8. Heuristic ORG spans (also protect caller-supplied known_entities & seeded ORG spans).
        org_spans: list[EntitySpan] = [sp for sp in spans if sp.label == "ORG"]
        seeded_org_spans = self._detect_extra_known_org_spans(
            text,
            extra_known_orgs=extra_known_orgs,
        )
        if seeded_org_spans:
            org_spans.extend(seeded_org_spans)
            spans.extend(seeded_org_spans)
        for pattern in (_ORG_SUFFIX_RE, _ORG_CLINIC_RE, _ORG_LABELED_RE, _ORG_PROJECT_RE):
            for m in pattern.finditer(text):
                cand_start = m.start(1)
                cand_end = m.end(1)
                cand = text[cand_start:cand_end].strip()
                if pattern is _ORG_SUFFIX_RE:
                    # Strip leading English/Dutch determiners, prepositions, or prose openers
                    # so "The Acme Parcel BV" -> "Acme Parcel BV" and "The BV" / "De BV" is skipped.
                    lead_m = _ORG_LEAD_SKIP_RE.match(cand)
                    if lead_m:
                        cand_start += lead_m.end()
                        cand = cand[lead_m.end() :]
                    words = cand.split()
                    if len(words) < 2 or words[0] in _ORG_STOP_WORDS:
                        continue
                else:
                    words = cand.split()
                    if not words or words[0] in _ORG_STOP_WORDS:
                        continue
                cand_end = cand_start + len(cand)
                org_sp = EntitySpan(cand_start, cand_end, "ORG", cand, source="heuristic", confidence=0.85)
                org_spans.append(org_sp)
                spans.append(org_sp)

        # 8b. Multi-language 2-layer stdlib PERSON context scorer (EN/NL/DE/FR/ES/IT/PT).
        # Structured entities (SECRET/IBAN/CARD/NATIONAL_ID/EMAIL/PHONE) outrank PERSON in
        # `_resolve_overlapping_spans`, and detected ORG spans are protected from partial overlap.
        if enable_person_detection and self.enable_person_scorer:
            org_starts: list[int] = []
            org_ends: list[int] = []
            if org_spans:
                for o in sorted(org_spans, key=lambda x: x.start):
                    if org_starts and o.start <= org_ends[-1]:
                        if o.end > org_ends[-1]:
                            org_ends[-1] = o.end
                    else:
                        org_starts.append(o.start)
                        org_ends.append(o.end)
            # Merge detector + per-call extra_known_names without overwriting externally provided
            # scorer names (e.g., runtime learned names). Skip index rebuild when already baked in.
            call_extra_names: tuple[str, ...]
            if not extra_known_names:
                call_extra_names = () if self._baked_extra_names == self._extra_known_names else self._extra_known_names
            elif isinstance(extra_known_names, tuple) and extra_known_names == self._baked_extra_names:
                call_extra_names = ()
            else:
                merged_names = _normalize_extra_known_entities(
                    self._extra_known_names,
                    extra_known_names,
                    strict_types=False,
                )
                call_extra_names = () if merged_names == self._baked_extra_names else merged_names
            for s, e, p_text, conf in self._person_scorer.score_person_spans(
                text,
                preserve_code_syntax=preserve_code_syntax,
                extra_known_names=call_extra_names,
            ):
                if org_starts:
                    oi = bisect.bisect_left(org_starts, s)
                    if (oi > 0 and org_ends[oi - 1] > s) or (oi < len(org_starts) and org_starts[oi] < e):
                        continue
                spans.append(
                    EntitySpan(
                        start=s,
                        end=e,
                        label="PERSON",
                        text=p_text,
                        source="person_scorer",
                        confidence=conf,
                    )
                )

        # 9. Heuristic LOC spans (postal codes, street+number, + preposition-anchored proper places).
        for m in _POSTAL_CODE_NL_RE.finditer(text):
            spans.append(EntitySpan(m.start(1), m.end(1), "LOC", m.group(1), source="heuristic", confidence=0.9))
        for m in _POSTAL_CITY_NL_RE.finditer(text):
            cand = m.group(1).strip()
            parts = cand.split()
            city_words = parts[2:] if len(parts) >= 3 else parts[1:]
            if not city_words or city_words[0].lower() in _LOC_STOP_WORDS_LOWER or city_words[0] in _POSTAL_CITY_NON_CITIES:
                continue
            spans.append(EntitySpan(m.start(1), m.end(1), "LOC", cand, source="heuristic", confidence=0.9))
        for m in _STREET_ADDRESS_RE.finditer(text):
            cand = m.group(1).strip()
            words = cand.split()
            if not words or words[0].lower() in _LOC_STOP_WORDS_LOWER:
                continue
            spans.append(EntitySpan(m.start(1), m.end(1), "LOC", cand, source="heuristic", confidence=0.88))
        for m in _LOC_PREPOSITION_RE.finditer(text):
            cand = m.group(1).strip()
            words = cand.split()
            if not words or any(w.lower() in _LOC_STOP_WORDS_LOWER for w in words):
                continue
            # Skip if it looks like a legal/org suffix already handled as ORG.
            if words[-1] in _ORG_LEGAL_AND_DESC_SUFFIX_WORDS:
                continue
            spans.append(EntitySpan(m.start(1), m.end(1), "LOC", cand, source="heuristic", confidence=0.8))

        # 10. ISO DATE spans (typed tokens only; no shifting).
        if enable_date_detection:
            for m in _ISO_DATE_RE.finditer(text):
                spans.append(EntitySpan(m.start(1), m.end(1), "DATE", m.group(1), source="heuristic", confidence=0.95))

        # 11. Currency AMOUNT spans (typed tokens only; no scaling).
        if enable_amount_detection:
            for m in _CURRENCY_AMOUNT_RE.finditer(text):
                s, e = m.start(1), m.end(1)
                spans.append(EntitySpan(s, e, "AMOUNT", m.group(1), source="heuristic", confidence=0.9))

        # 12. Pure-stdlib encoded-secret & encoded known-PII scanner (Base64/Hex/dumps/byte arrays).
        run_encoded = (
            self.enable_encoded_scanner
            if enable_encoded_scanner is None
            else bool(enable_encoded_scanner)
        )
        if run_encoded:
            overlay_enc: list[tuple[str, str, int]] = []
            if known_entities:
                k_items = (
                    list(known_entities.items())
                    if isinstance(known_entities, Mapping)
                    else list(known_entities)
                )
                for raw_val, raw_lbl in k_items:
                    if isinstance(raw_val, str) and len(raw_val.strip()) >= 6:
                        overlay_enc.append((raw_val.strip(), str(raw_lbl or "SECRET"), 0))
            if extra_known_names and not (
                isinstance(extra_known_names, tuple)
                and (extra_known_names is self._extra_known_names or extra_known_names == self._extra_known_names)
            ):
                for nm in extra_known_names:
                    if isinstance(nm, str) and len(nm.strip()) >= 6:
                        overlay_enc.append((nm.strip(), "PERSON", 1))
            if extra_known_orgs and not (
                isinstance(extra_known_orgs, tuple)
                and (extra_known_orgs is self._extra_known_orgs or extra_known_orgs == self._extra_known_orgs)
            ):
                for og in extra_known_orgs:
                    if isinstance(og, str) and len(og.strip()) >= 6:
                        overlay_enc.append((og.strip(), "ORG", 2))
            enc_known_index: KnownPiiIndex | None
            if overlay_enc:
                enc_known_index = KnownPiiIndex._from_ranked(
                    tuple(overlay_enc),
                    base=self._base_encoded_known_pii,
                )
            else:
                enc_known_index = self._base_encoded_known_pii
            for hit in scan_encoded_secrets(text, known_pii_values=enc_known_index):
                spans.append(
                    EntitySpan(
                        start=hit.start,
                        end=hit.end,
                        label=hit.label,
                        text=text[hit.start : hit.end],
                        source=f"encoded_scanner:{hit.encoding}",
                        confidence=1.0,
                    )
                )

        if nul_ranges:
            spans = [
                sp
                for sp in spans
                if (
                    sp.label in _HARD_LOCKED_MASK_LABELS
                    and sp.source in ("redactor", "redactor_labeled")
                )
                or not _overlaps_any_range(sp.start, sp.end, nul_ranges, nul_starts)
            ]

        return _resolve_overlapping_spans(spans)


class GlinerSpanDetector:
    """Optional lazy-imported GLiNER span detector implementing ``EntityDetector``.

    Fails closed with ``OptionalDependencyError`` if ``gliner`` is not installed
    (unless a pre-constructed ``model`` or ``model_factory`` is supplied).
    """

    DEFAULT_LABEL_MAP: Mapping[str, str] = {
        "person": "PERSON",
        "organization": "ORG",
        "company": "ORG",
        "location": "LOC",
        "address": "LOC",
        "email": "EMAIL",
        "phone number": "PHONE",
        "iban": "IBAN",
        "national id": "NATIONAL_ID",
        "credit card": "CARD",
        "secret": "SECRET",
        "date": "DATE",
        "monetary amount": "AMOUNT",
    }

    def __init__(
        self,
        *,
        model_name: str = "urchade/gliner_medium-v2.1",
        threshold: float = 0.45,
        label_map: Mapping[str, str] | None = None,
        model: Any | None = None,
        model_factory: Callable[[], Any] | None = None,
    ) -> None:
        self.model_name = model_name
        self.threshold = float(threshold)
        self.label_map = dict(label_map or self.DEFAULT_LABEL_MAP)
        self._model = model
        self._model_factory = model_factory

    def _ensure_model(self) -> Any:
        if self._model is not None:
            return self._model
        if self._model_factory is not None:
            self._model = self._model_factory()
            return self._model
        try:
            from gliner import GLiNER  # type: ignore[import-not-found]
        except ImportError as exc:
            raise OptionalDependencyError(
                "Optional dependency 'gliner' is required for GlinerSpanDetector. "
                "Install it explicitly (e.g., `pip install gliner`) or use HeuristicEntityDetector."
            ) from exc
        self._model = GLiNER.from_pretrained(self.model_name)
        return self._model

    def detect(
        self,
        text: str,
        *,
        known_entities: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
        enable_date_detection: bool = True,
        enable_amount_detection: bool = True,
        preserve_code_syntax: bool = False,
    ) -> list[EntitySpan]:
        del known_entities
        if not text:
            return []
        model = self._ensure_model()
        query_labels = list(self.label_map.keys())
        raw_preds = model.predict_entities(text, query_labels, threshold=self.threshold)
        candidates: list[tuple[int, int, str, float]] = []
        for pred in raw_preds or ():
            if not isinstance(pred, Mapping):
                continue
            raw_label = str(pred.get("label", "")).strip().lower()
            mapped = self.label_map.get(raw_label) or self.label_map.get(raw_label.replace("_", " "))
            if not mapped or (mapped not in _ENTITY_PRIORITY and mapped != "FINANCIAL"):
                continue
            start = pred.get("start")
            end = pred.get("end")
            if (
                isinstance(start, bool)
                or isinstance(end, bool)
                or not isinstance(start, int)
                or not isinstance(end, int)
            ):
                continue
            try:
                raw_score = pred.get("score", 1.0)
                score = float(raw_score) if not isinstance(raw_score, bool) else 1.0
            except (TypeError, ValueError):
                score = 1.0
            if not math.isfinite(score):
                score = 1.0
            candidates.append((start, end, mapped, score))
        return _collect_validated_ml_spans(
            text,
            candidates,
            source="gliner",
            enable_date_detection=enable_date_detection,
            enable_amount_detection=enable_amount_detection,
            preserve_code_syntax=preserve_code_syntax,
        )


_GATEWAY_REDACTED_MARKER_LABELS: tuple[str, ...] = (
    "SECRET",
    "AUTH",
    "KEY",
    "IBAN",
    "NATIONAL_ID",
    "SSN",
    "BSN",
    "ID",
    "CARD",
    "EMAIL",
    "PHONE",
    "PERSON",
    "ORG",
    "LOC",
    "DATE",
    "AMOUNT",
    "LOCAL_PATH",
    "LOCAL_HOST",
    "PRIVATE_HOST",
    "HOST",
    "USER",
    "TAILSCALE_IP",
    "PRIVATE_IP",
    "CUSTOM",
    "LABEL",
)

_AIRLOCK_PLACEHOLDER_OR_REDACTED_RE = re.compile(
    rf"(?:{TYPED_TOKEN_RE.pattern})|\[(?:{'|'.join(_GATEWAY_REDACTED_MARKER_LABELS)})_REDACTED(?:_\d+)?\]"
)
_NUL_SENTINEL_RE = re.compile(r"\x00[^\x00]{1,64}\x00")
_PHONE_ALLOWED_NO_TAB_RE = re.compile(r"[\d +().\-\u2013\u2014/\u00a0]+")
_PHONE_ALLOWED_WITH_TAB_RE = re.compile(r"[\d \t+().\-\u2013\u2014/\u00a0]+")
_NL_POSTAL_EXACT_RE = re.compile(r"\d{4}[ \t]?[A-Z]{2}")
_ML_ISO_DATE_LIKE_RE = re.compile(
    r"(?:19|20)\d{2}[-/.](?:0?[1-9]|1[0-2])[-/.](?:0?[1-9]|[12]\d|3[01])"
    r"|(?:0?[1-9]|[12]\d|3[01])[-/.](?:0?[1-9]|1[0-2])[-/.](?:19|20)\d{2}"
)
_ML_LOC_BARE_NUMERIC_RE = re.compile(
    r"[-+]?\d+(?:[.,:/-]\d+)*(?:[a-zA-Z]{0,2})"
    r"|[-+]?\d+(?:st|nd|rd|th)"
    r"|[-+]?\d+[mhd]\d+[smh]?",
    re.IGNORECASE,
)
_ML_FILENAME_EXT_RE = re.compile(
    r"\.(?:md|markdown|txt|py|js|ts|tsx|jsx|json|ya?ml|toml|html?|css|scss|xml|svg|"
    r"png|jpe?g|gif|webp|ico|pdf|csv|sql|sh|bash|zsh|ini|cfg|conf|env|lock|log|zip|tar|gz|docx?|xlsx?|pptx?)"
    r"(?![A-Za-z0-9])",
    re.IGNORECASE,
)
_ML_PATH_SEP_INLINE_RE = re.compile(r"[A-Za-z0-9_-][/\\][A-Za-z0-9_.-]")
_ML_PROSE_FORBIDDEN_CHARS = frozenset("<>[]{}|`*=")
_ML_SECRET_PURE_NUM_DATE_RE = re.compile(r"[\d.,:/-]+")
_HEX_VAULT_TOKEN_RE = re.compile(r"(?:0x)?[0-9a-fA-F]{12,}")
_B64_VAULT_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_DETERMINISTIC_NEVER_DROP_SOURCES: frozenset[str] = frozenset({
    "redactor",
    "redactor_labeled",
    "known_entity",
    "seeded_org",
    "heuristic",
    "person_scorer",
    "session_vault",
    "same_turn_propagation",
})


def _is_valid_email_literal(val: str) -> bool:
    """Return True iff `val` is a syntactically valid email address."""
    if "@" not in val or _EMAIL_RE.fullmatch(val) is None:
        return False
    tld = val.rsplit(".", 1)[-1].lower()
    if tld in _NON_EMAIL_TLDS or len(tld) < 2 or len(tld) > 24 or not tld.isalpha():
        return False
    return True


def _is_valid_phone_literal(val: str, *, allow_tab: bool = False) -> bool:
    """Return True iff `val` is a syntactically plausible phone number literal (not a date/word/junk)."""
    if not val:
        return False
    if any(ch.isalpha() for ch in val):
        return False
    allowed_re = _PHONE_ALLOWED_WITH_TAB_RE if allow_tab else _PHONE_ALLOWED_NO_TAB_RE
    if allowed_re.fullmatch(val) is None:
        return False
    if _ML_ISO_DATE_LIKE_RE.fullmatch(val) is not None:
        return False
    digits = sum(1 for ch in val if ch.isdigit())
    return 7 <= digits <= 15


def _is_valid_person_literal(
    val: str,
    *,
    allow_unamb_lowercase_single: bool = False,
) -> bool:
    """Return True iff `val` is structurally plausible as a PERSON entity literal."""
    if len(val) < 2 or not any(ch.isalpha() for ch in val):
        return False
    if any(ch.isdigit() for ch in val):
        return False
    if "_" in val or val[0] in ("-", "+", "•", "#") or any(ch in _ML_PROSE_FORBIDDEN_CHARS for ch in val):
        return False
    is_single = not any(ch.isspace() for ch in val)
    if is_single:
        if val.count("-") >= 3:
            return False
        if val.islower():
            if allow_unamb_lowercase_single:
                low = val.casefold()
                if low in _UNAMB_GIVEN_NAMES or low in _UNAMB_SURNAMES:
                    return True
            return False
    return True


def _is_valid_org_or_loc_literal(
    val: str,
    *,
    label: str,
    min_len: int = 2,
) -> bool:
    """Return True iff `val` is structurally plausible as an ORG or LOC entity literal."""
    if len(val) < min_len or not any(ch.isalpha() for ch in val):
        return False
    if val[0] in ("-", "+", "•", "#") or any(ch in _ML_PROSE_FORBIDDEN_CHARS for ch in val):
        return False
    if label == "LOC" and _NL_POSTAL_EXACT_RE.fullmatch(val) is not None:
        return True
    if _ML_LOC_BARE_NUMERIC_RE.fullmatch(val) is not None:
        return False
    if not any(ch.isspace() for ch in val) and val.islower():
        return False
    return True


def _is_valid_encoded_vault_token(val: str) -> bool:
    """Return True for valid Base64/Base64URL/Hex encoded payloads (e.g. `encoded_scanner` hits)."""
    if not val or any(ch.isspace() for ch in val):
        return False
    cand = urllib.parse.unquote(val) if "%" in val else val
    if cand.startswith("data:") and ";base64," in cand and len(cand) >= 24:
        cand = cand.split(";base64,", 1)[1]
    if _HEX_VAULT_TOKEN_RE.fullmatch(cand):
        hex_body = cand[2:] if cand.lower().startswith("0x") else cand
        if len(hex_body) % 2 == 0 and len(hex_body) >= 12:
            try:
                dec = bytes.fromhex(hex_body).decode("utf-8")
                if dec and all(ch.isprintable() or ch in "\r\n\t" for ch in dec):
                    return True
            except (ValueError, UnicodeDecodeError):
                pass
    if _B64_VAULT_TOKEN_RE.fullmatch(cand):
        b64_body = cand.replace("+", "-").replace("/", "_")
        pad = "" if b64_body.endswith("=") else "=" * ((4 - len(b64_body) % 4) % 4)
        try:
            dec_bytes = base64.urlsafe_b64decode((b64_body + pad).encode("ascii"))
            dec_text = dec_bytes.decode("utf-8")
            if dec_text and all(ch.isprintable() or ch in "\r\n\t" for ch in dec_text):
                return True
        except (ValueError, UnicodeDecodeError):
            pass
    return False


def is_valid_vault_entry(raw_value: str, label: str) -> bool:
    """Defense-in-depth hygiene gate for entries stored in or propagated from a `SessionVault`."""
    if not isinstance(raw_value, str) or not isinstance(label, str):
        return False
    norm_label = label.strip().upper()
    if not norm_label or not raw_value:
        return False
    if "\x00" in raw_value:
        return False
    if norm_label == "SECRET":
        # Allow multi-line PEM blocks when hard_redact_secrets=False, forbidding other control chars.
        if any((ord(ch) < 32 and ch not in ("\n", "\r", "\t")) or ord(ch) == 127 for ch in raw_value):
            return False
    else:
        # Allow single-line horizontal tab (\t) for deterministic tab-separated PII spans;
        # reject NUL, LF, CR, and all other control characters.
        if any((ord(ch) < 32 and ch != "\t") or ord(ch) == 127 for ch in raw_value):
            return False
    stripped = raw_value.strip()
    if not stripped:
        return False
    if not any(ch.isalnum() for ch in stripped):
        return False
    if norm_label in {"PERSON", "ORG", "LOC", "EMAIL", "PHONE"} and len(stripped) < 2:
        return False
    if norm_label == "EMAIL":
        return _is_valid_email_literal(stripped) or _is_valid_encoded_vault_token(stripped)
    if norm_label == "PHONE":
        return _is_valid_phone_literal(stripped, allow_tab=True) or _is_valid_encoded_vault_token(stripped)
    if norm_label == "PERSON":
        return (
            _is_valid_person_literal(stripped, allow_unamb_lowercase_single=True)
            or _is_valid_encoded_vault_token(stripped)
        )
    if norm_label in {"ORG", "LOC"}:
        return (
            _is_valid_org_or_loc_literal(stripped, label=norm_label, min_len=2)
            or _is_valid_encoded_vault_token(stripped)
        )
    if norm_label in {"DATE", "AMOUNT"}:
        return len(stripped) >= 2
    return True


def _build_protected_ranges(text: str) -> tuple[list[tuple[int, int]], list[int]]:
    ranges = [(m.start(), m.end()) for m in _AIRLOCK_PLACEHOLDER_OR_REDACTED_RE.finditer(text)]
    return ranges, [r[0] for r in ranges]


def _build_nul_sentinel_ranges(text: str) -> tuple[list[tuple[int, int]], list[int]]:
    if "\x00" not in text:
        return [], []
    ranges = [(m.start(), m.end()) for m in _NUL_SENTINEL_RE.finditer(text)]
    return ranges, [r[0] for r in ranges]


def _build_url_ranges(text: str) -> tuple[list[tuple[int, int]], list[int]]:
    if "http" not in text.lower():
        return [], []
    ranges = [(s, e) for s, e, _ in _iter_url_spans(text)]
    return ranges, [r[0] for r in ranges]


def _is_contained_in_ranges(
    start: int,
    end: int,
    ranges: Sequence[tuple[int, int]],
    starts: Sequence[int],
) -> bool:
    if not ranges:
        return False
    idx = bisect.bisect_right(starts, start) - 1
    return idx >= 0 and ranges[idx][1] >= end


def _overlaps_any_range(
    start: int,
    end: int,
    ranges: Sequence[tuple[int, int]],
    starts: Sequence[int],
) -> bool:
    if not ranges:
        return False
    idx = bisect.bisect_left(starts, end)
    # Check any range starting before `end`; ranges are non-overlapping & sorted.
    if idx > 0 and ranges[idx - 1][1] > start:
        return True
    return False


def _is_blocked_by_protected_ranges(
    start: int,
    end: int,
    label: str,
    ranges: Sequence[tuple[int, int]],
    starts: Sequence[int],
) -> bool:
    """Reject ML spans overlapping placeholders/markers, preserving strict containment for SECRET anti-smuggling."""
    if label == "SECRET":
        return _is_contained_in_ranges(start, end, ranges, starts)
    return _overlaps_any_range(start, end, ranges, starts)


def _collect_validated_ml_spans(
    text: str,
    candidates: Iterable[tuple[int, int, str, float]],
    *,
    source: str,
    enable_date_detection: bool = True,
    enable_amount_detection: bool = True,
    preserve_code_syntax: bool = False,
) -> list[EntitySpan]:
    """Validate, filter, and resolve candidate ML NER spans `(start, end, mapped_label, score)`."""
    if not text:
        return []
    text_len = len(text)
    protected_ranges, protected_starts = _build_protected_ranges(text)
    nul_ranges, nul_starts = _build_nul_sentinel_ranges(text)
    url_ranges, url_starts = _build_url_ranges(text)
    code_mask = compute_code_mask(text) if preserve_code_syntax else None
    spans: list[EntitySpan] = []
    for start, end, mapped, score in candidates:
        if mapped == "DATE" and not enable_date_detection:
            continue
        if mapped == "AMOUNT" and not enable_amount_detection:
            continue
        if start < 0 or end <= start or end > text_len:
            continue
        if _is_blocked_by_protected_ranges(start, end, mapped, protected_ranges, protected_starts):
            continue
        if _overlaps_any_range(start, end, nul_ranges, nul_starts):
            continue
        validated = _validate_and_normalize_ml_span(
            text,
            start,
            end,
            mapped,
            text[start:end],
            url_ranges=url_ranges,
            url_starts=url_starts,
            code_mask=code_mask,
        )
        if validated is None:
            continue
        v_start, v_end, v_label, v_text = validated
        if _is_blocked_by_protected_ranges(v_start, v_end, v_label, protected_ranges, protected_starts):
            continue
        if _overlaps_any_range(v_start, v_end, nul_ranges, nul_starts):
            continue
        if v_label not in _ENTITY_PRIORITY:
            continue
        spans.append(
            EntitySpan(
                start=v_start,
                end=v_end,
                label=v_label,
                text=v_text,
                source=source,
                confidence=score,
            )
        )
    return _resolve_overlapping_spans(spans)


def _is_ml_filename_or_path_context(text: str, start: int, end: int, span_text: str) -> bool:
    """Return True when an ML PERSON/ORG/LOC span looks like or sits inside a filename/path."""
    if _ML_FILENAME_EXT_RE.search(span_text):
        return True
    if span_text.startswith(("/", "\\", "./", "../", "~/")) or _ML_PATH_SEP_INLINE_RE.search(span_text):
        return True
    if start > 0 and text[start - 1] in ("/", "\\"):
        return True
    if end < len(text) and text[end] == ".":
        tail = text[end : min(len(text), end + 16)]
        if _ML_FILENAME_EXT_RE.match(tail):
            return True
    return False


def _validate_and_normalize_ml_span(
    text: str,
    start: int,
    end: int,
    label: str,
    span_text: str,
    *,
    url_ranges: Sequence[tuple[int, int]] = (),
    url_starts: Sequence[int] = (),
    code_mask: bytearray | None = None,
) -> tuple[int, int, str, str] | None:
    """Validate and normalize a statistical ML NER span (shared by Newmean & GLiNER).

    Returns ``(start, end, normalized_label, exact_span_text)`` with ``text[start:end] == exact_span_text``,
    or ``None`` when the span is junk, control-char corrupted, mid-token split, or structurally invalid.
    """
    # 1. Universal hard rejection: control characters (including \x00, \n, \r, \t, \x7f).
    if not span_text or any(ord(ch) < 32 or ord(ch) == 127 for ch in span_text):
        return None

    # 2. Trim leading/trailing horizontal whitespace while keeping exact (start, end) slice parity.
    left_trim = 0
    right_trim = len(span_text)
    while left_trim < right_trim and span_text[left_trim].isspace():
        left_trim += 1
    while right_trim > left_trim and span_text[right_trim - 1].isspace():
        right_trim -= 1
    if left_trim > 0 or right_trim < len(span_text):
        start += left_trim
        end = start + (right_trim - left_trim)
        span_text = text[start:end]

    if len(span_text) < 2 or not any(ch.isalnum() for ch in span_text):
        return None

    # 3. Reject mid-word / mid-identifier token splits for structured & prose labels.
    if label in {"EMAIL", "PERSON", "ORG", "LOC", "PHONE"}:
        if span_text[0].isalnum() and start > 0 and text[start - 1].isalnum():
            return None
        if span_text[-1].isalnum() and end < len(text) and text[end].isalnum():
            return None

    # 4. Code/URL/filename awareness for ML PERSON/ORG/LOC.
    if label in {"PERSON", "ORG", "LOC"}:
        if code_mask is not None and any(code_mask[start:end]):
            return None
        if _overlaps_any_range(start, end, url_ranges, url_starts):
            return None
        if _is_ml_filename_or_path_context(text, start, end, span_text):
            return None
        if span_text[0] in ("-", "+", "•", "#") or any(ch in _ML_PROSE_FORBIDDEN_CHARS for ch in span_text):
            return None

    # 5. Per-label structural validators.
    if label == "EMAIL":
        if not _is_valid_email_literal(span_text):
            return None
        return (start, end, label, span_text)

    if label == "PHONE":
        if not _is_valid_phone_literal(span_text, allow_tab=False):
            return None
        return (start, end, label, span_text)

    if label == "NATIONAL_ID":
        if _is_clinical_or_measurement_adjacent(text, start, end):
            return None
        if not (is_valid_nl_bsn(span_text) or is_valid_us_ssn(span_text)):
            return None
        return (start, end, label, span_text)

    if label == "FINANCIAL":
        if is_valid_iban(span_text):
            return (start, end, "IBAN", span_text)
        if is_valid_luhn(span_text):
            return (start, end, "CARD", span_text)
        return None

    if label == "IBAN":
        if not is_valid_iban(span_text):
            return None
        return (start, end, label, span_text)

    if label == "CARD":
        if not is_valid_luhn(span_text):
            return None
        return (start, end, label, span_text)

    if label == "SECRET":
        if len(span_text) < 8 or any(ch.isspace() for ch in span_text):
            return None
        if _ML_SECRET_PURE_NUM_DATE_RE.fullmatch(span_text) is not None:
            return None
        low_sec = span_text.lower()
        if low_sec.startswith(("http://", "https://")) and "@" not in span_text:
            return None
        has_digit = any(ch.isdigit() for ch in span_text)
        has_non_hyphen_sym = any((not ch.isalnum()) and ch != "-" for ch in span_text)
        has_mixed_case_long = (
            len(span_text) >= 16
            and any(ch.isupper() for ch in span_text)
            and any(ch.islower() for ch in span_text)
        )
        if not (has_digit or has_non_hyphen_sym or has_mixed_case_long):
            return None
        return (start, end, label, span_text)

    if label == "LOC":
        if not _is_valid_org_or_loc_literal(span_text, label="LOC", min_len=3):
            return None
        return (start, end, label, span_text)

    if label == "ORG":
        if not _is_valid_org_or_loc_literal(span_text, label="ORG", min_len=2):
            return None
        return (start, end, label, span_text)

    if label == "PERSON":
        if not _is_valid_person_literal(span_text, allow_unamb_lowercase_single=False):
            return None
        if _is_newmean_single_word_person_fp(text, start, end, span_text):
            return None
        return (start, end, label, span_text)

    return (start, end, label, span_text)

_NEWMEAN_NON_PERSON_IMPERATIVES_AND_TOOLS: frozenset[str] = frozenset({
    "read", "write", "edit", "bash", "grep", "glob", "search", "fetch",
    "list", "create", "update", "delete", "run", "check", "open", "close",
    "send", "post", "get", "set", "show", "find", "help", "start", "stop",
    "build", "test", "save", "load", "copy", "paste", "move", "plan", "ask",
    "allow", "block", "mask", "note", "file", "folder", "code", "tool",
    "agent", "local", "cloud", "config", "setup", "doctor", "status",
    "webfetch", "websearch", "multiedit", "notebookedit", "todowrite",
    "todoread", "apply", "patch", "diff", "shell", "exec", "eval", "query",
    "browse", "click", "type", "scroll", "screenshot", "inspect", "view",
    "sync", "resync", "audit", "route", "serve", "restore", "reset",
    "clear", "remove", "add", "append", "insert", "replace", "select",
    "submit", "cancel", "retry", "wait", "sleep", "kill", "spawn",
    "delegate", "review", "approve", "reject", "commit", "push", "pull",
    "merge", "branch", "checkout", "clone", "init", "install", "uninstall",
    "upgrade", "download", "upload", "export", "import", "parse", "format",
    "render", "print", "log", "debug", "trace", "profile", "verify",
    "validate", "scan", "clean", "scrub", "redact", "strip", "encrypt",
    "decrypt", "sign", "hash", "encode", "decode", "analyze", "analyse",
    "summarize", "summarise", "explain", "describe", "compare", "translate",
    "refactor", "fix", "generate", "extract", "classify", "detect", "filter",
    "sort", "count", "compute", "calculate", "convert", "transform",
    "prepare", "process", "handle", "manage", "configure", "enable",
    "disable", "toggle", "launch", "connect", "disconnect", "monitor",
    "watch", "track", "report", "display", "output", "return", "resolve",
    "match", "split", "join", "lint", "compile", "deploy", "publish",
    "release", "archive", "backup", "migrate", "refresh", "reload",
    "restart", "pause", "resume", "abort", "terminate", "exit", "quit",
})

_NEWMEAN_NON_PERSON_SINGLE_WORDS: frozenset[str] = (
    _PERSON_COMMON_WORDS
    | _PERSON_TECH_PLACE_ORG_ANTI
    | (_PERSON_MONTHS_AND_DAYS - _AMB_GIVEN_NAMES)
    | _NEWMEAN_NON_PERSON_IMPERATIVES_AND_TOOLS
)

_NEWMEAN_JSON_TOOL_NAME_BEFORE_RE = re.compile(r'"name"\s*:\s*"$')
_NEWMEAN_JSON_TOOL_SCHEMA_AFTER_RE = re.compile(
    r'^"\s*,\s*(?:[^{}]{0,240},\s*)?(?:"(?:input_schema|parameters)"\s*:|"type"\s*:\s*"(?:function|tool)")'
)

_PREFIXED_CAMEL_SURNAME_PREFIXES: tuple[str, ...] = (
    "VanDer", "VanDen", "VanDe", "VanHet", "DeLa", "DeLos", "DeLas", "DeLe",
    "Del", "Des", "Dos", "Das", "Den", "Der", "Van", "Von", "Mac", "Mc",
    "De", "Di", "Da", "Du", "La", "Le", "Lo",
)


def _is_prefixed_camel_surname(word: str) -> bool:
    """Return True for joined prefixed surnames like ``DeVries``, ``VanDerBerg``, ``DiCaprio``, ``LaRoche``, ``LeBlanc``."""
    for pref in _PREFIXED_CAMEL_SURNAME_PREFIXES:
        if word.startswith(pref) and len(word) >= len(pref) + 2:
            rest = word[len(pref):]
            if (
                rest[0].isupper()
                and rest[1:].islower()
                and rest.casefold() not in _NEWMEAN_NON_PERSON_SINGLE_WORDS
            ):
                return True
    return False


def _is_newmean_single_word_person_fp(
    text: str,
    start: int,
    end: int,
    span_text: str,
) -> bool:
    """Return True when a single-word ``PERSON`` span from ``newmean_pii`` is a non-person FP."""
    stripped = span_text.strip()
    if not stripped or any(ch.isspace() for ch in stripped):
        return False
    low = stripped.casefold()
    if low in _NEWMEAN_NON_PERSON_SINGLE_WORDS:
        return True
    if any(ch in "_/:.\\" or ch.isdigit() for ch in stripped):
        return True
    if low in _UNAMB_GIVEN_NAMES or low in _UNAMB_SURNAMES:
        return False
    if stripped.isupper() and len(stripped) >= 2:
        return True
    if _is_person_camel_case(stripped) and not _is_prefixed_camel_surname(stripped):
        return True
    before = text[max(0, start - 24) : start]
    after = text[end : min(len(text), end + 280)]
    if _NEWMEAN_JSON_TOOL_NAME_BEFORE_RE.search(before) and _NEWMEAN_JSON_TOOL_SCHEMA_AFTER_RE.match(after):
        return True
    return False


class NewmeanPiiSpanDetector:
    """Optional lazy-imported ``newmean_pii`` span detector implementing ``EntityDetector``.

    Fails closed with ``OptionalDependencyError`` if ``newmean_pii`` is not installed
    (unless a pre-constructed ``redactor`` or ``redactor_factory`` is supplied).
    """

    DEFAULT_LABEL_MAP: Mapping[str, str] = {
        "PERSON": "PERSON",
        "PERSON_L2": "PERSON",
        "ORG": "ORG",
        "ADDRESS": "LOC",
        "EMAIL": "EMAIL",
        "PHONE": "PHONE",
        "ID_NUMBER": "NATIONAL_ID",
        "FINANCIAL": "FINANCIAL",
        "SECRET": "SECRET",
    }

    def __init__(
        self,
        *,
        size: NewmeanModelSize = "medium",
        sensitivity: float = 0.0,
        include_level2: bool = False,
        label_map: Mapping[str, str] | None = None,
        redactor: Any | None = None,
        redactor_factory: Callable[[], Any] | None = None,
    ) -> None:
        if not isinstance(size, str) or size not in NEWMEAN_MODEL_SIZES:
            raise ValueError(
                f"Unsupported newmean_pii size {size!r}; expected one of {NEWMEAN_MODEL_SIZES}."
            )
        if (
            isinstance(sensitivity, bool)
            or not isinstance(sensitivity, (int, float))
            or not math.isfinite(float(sensitivity))
            or not (-1.0 <= float(sensitivity) <= 1.0)
        ):
            raise ValueError("sensitivity must be a finite float in [-1.0, 1.0].")
        if not isinstance(include_level2, bool):
            raise ValueError("include_level2 must be a bool.")
        if redactor is not None and redactor_factory is not None:
            raise ValueError("Provide at most one of 'redactor' or 'redactor_factory'.")
        if redactor_factory is not None and not callable(redactor_factory):
            raise ValueError("redactor_factory must be callable.")

        self.size: NewmeanModelSize = size  # type: ignore[assignment]
        self.sensitivity: float = float(sensitivity)
        self.include_level2: bool = include_level2
        raw_map = dict(label_map or self.DEFAULT_LABEL_MAP)
        self.label_map: dict[str, str] = {
            str(k).strip().upper(): str(v).strip().upper() for k, v in raw_map.items()
        }
        self._redactor = redactor
        self._redactor_factory = redactor_factory
        self._init_lock = threading.Lock()

    def _ensure_redactor(self) -> Any:
        if self._redactor is not None:
            return self._redactor
        with self._init_lock:
            if self._redactor is not None:
                return self._redactor
            if self._redactor_factory is not None:
                self._redactor = self._redactor_factory()
                return self._redactor
            try:
                import newmean_pii  # type: ignore[import-not-found]
            except ImportError as exc:
                raise OptionalDependencyError(
                    "Optional dependency 'newmean_pii' is required for NewmeanPiiSpanDetector. "
                    "Install it explicitly (e.g., `pip install newmean-pii`) or use HeuristicEntityDetector."
                ) from exc

            create_fn = getattr(newmean_pii, "create_redactor", None)
            if not callable(create_fn):
                raise OptionalDependencyError(
                    "Installed 'newmean_pii' package does not expose callable 'create_redactor'."
                )
            kwargs: dict[str, Any] = {
                "size": self.size,
                "sensitivity": self.sensitivity,
            }
            try:
                sig = inspect.signature(create_fn)
                params = sig.parameters
            except (TypeError, ValueError):
                params = {}
            if "include_level2" in params:
                kwargs["include_level2"] = self.include_level2
            elif not self.include_level2:
                level1_labels = getattr(newmean_pii, "LEVEL1_LABELS", None)
                if level1_labels is not None and "labels" in params:
                    kwargs["labels"] = level1_labels
            self._redactor = create_fn(**kwargs)
            return self._redactor

    @staticmethod
    def _extract_span_fields(raw_item: Any) -> tuple[int, int, str, float] | None:
        if isinstance(raw_item, Mapping):
            start = raw_item.get("start")
            end = raw_item.get("end")
            label = raw_item.get("label")
            score = raw_item.get("score", raw_item.get("confidence", 1.0))
        else:
            start = getattr(raw_item, "start", None)
            end = getattr(raw_item, "end", None)
            label = getattr(raw_item, "label", None)
            score = getattr(raw_item, "score", getattr(raw_item, "confidence", 1.0))
        if (
            isinstance(start, bool)
            or isinstance(end, bool)
            or not isinstance(start, int)
            or not isinstance(end, int)
        ):
            return None
        if not isinstance(label, str) or not label.strip():
            return None
        try:
            conf = float(score) if not isinstance(score, bool) else 1.0
        except (TypeError, ValueError):
            conf = 1.0
        if not math.isfinite(conf):
            conf = 1.0
        return (start, end, label.strip().upper(), conf)

    def detect(
        self,
        text: str,
        *,
        known_entities: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
        enable_date_detection: bool = True,
        enable_amount_detection: bool = True,
        preserve_code_syntax: bool = False,
    ) -> list[EntitySpan]:
        del known_entities
        if not text:
            return []
        redactor = self._ensure_redactor()
        raw_out = redactor.detect(text)
        if raw_out is None:
            raw_items: Iterable[Any] = ()
        elif isinstance(raw_out, (list, tuple)):
            raw_items = raw_out
        elif hasattr(raw_out, "spans"):
            raw_items = getattr(raw_out, "spans") or ()
        elif hasattr(raw_out, "entities"):
            raw_items = getattr(raw_out, "entities") or ()
        else:
            raw_items = raw_out

        candidates: list[tuple[int, int, str, float]] = []
        for raw_item in raw_items or ():
            fields = self._extract_span_fields(raw_item)
            if fields is None:
                continue
            start, end, raw_label, conf = fields
            if not self.include_level2 and raw_label.endswith("_L2"):
                continue
            mapped = self.label_map.get(raw_label)
            if not mapped:
                continue
            candidates.append((start, end, mapped, conf))
        return _collect_validated_ml_spans(
            text,
            candidates,
            source="newmean_pii",
            enable_date_detection=enable_date_detection,
            enable_amount_detection=enable_amount_detection,
            preserve_code_syntax=preserve_code_syntax,
        )


def _validate_precomputed_ner_spans(
    text: str,
    precomputed_ner_spans: Sequence[EntitySpan],
) -> list[EntitySpan]:
    """Fail-closed validation that precomputed NER spans match the exact input text."""
    if not isinstance(precomputed_ner_spans, Sequence) or isinstance(
        precomputed_ner_spans, (str, bytes, bytearray)
    ):
        raise ValueError("precomputed_ner_spans must be a sequence of EntitySpan instances.")
    text_len = len(text)
    validated: list[EntitySpan] = []
    for sp in precomputed_ner_spans:
        if not isinstance(sp, EntitySpan):
            raise ValueError("precomputed_ner_spans entries must be EntitySpan instances.")
        if (
            isinstance(sp.start, bool)
            or isinstance(sp.end, bool)
            or not isinstance(sp.start, int)
            or not isinstance(sp.end, int)
        ):
            raise ValueError("precomputed_ner_spans start/end bounds must be integers.")
        if sp.start < 0 or sp.end <= sp.start or sp.end > text_len:
            raise ValueError(
                f"precomputed_ner_spans bounds ({sp.start}, {sp.end}) out of range for text of length {text_len}."
            )
        if not isinstance(sp.text, str) or text[sp.start : sp.end] != sp.text:
            raise ValueError("precomputed_ner_spans text does not match the exact input text.")
        validated.append(sp)
    return validated


def _filter_precomputed_ner_spans(
    spans: Sequence[EntitySpan],
    *,
    enable_date_detection: bool,
    enable_amount_detection: bool,
    enable_person_detection: bool,
) -> list[EntitySpan]:
    filtered: list[EntitySpan] = []
    for sp in spans:
        if sp.label == "DATE" and not enable_date_detection:
            continue
        if sp.label == "AMOUNT" and not enable_amount_detection:
            continue
        if sp.label == "PERSON" and not enable_person_detection:
            continue
        filtered.append(sp)
    return filtered


def _find_newmean_detector(detector: EntityDetector) -> NewmeanPiiSpanDetector | None:
    if isinstance(detector, NewmeanPiiSpanDetector):
        return detector
    if isinstance(detector, CompositeEntityDetector):
        for child in detector.detectors:
            found = _find_newmean_detector(child)
            if found is not None:
                return found
    return None


class CompositeEntityDetector:
    """Combines multiple ``EntityDetector`` implementations deterministically.

    Overlap resolution enforces strict precedence:
    Hard Safety Floor deterministic spans > deterministic/seeded/heuristic spans > ML NER spans.
    """

    def __init__(self, detectors: Sequence[EntityDetector]) -> None:
        if not detectors:
            raise ValueError("CompositeEntityDetector requires at least one detector.")
        self.detectors = tuple(detectors)

    def detect(
        self,
        text: str,
        *,
        known_entities: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
        enable_date_detection: bool = True,
        enable_amount_detection: bool = True,
        preserve_code_syntax: bool = False,
        enable_person_detection: bool = True,
        extra_known_names: Iterable[str] = (),
        extra_known_orgs: Iterable[str] = (),
        enable_encoded_scanner: bool = True,
        enable_newmean_pii: bool = True,
        precomputed_ner_spans: Sequence[EntitySpan] | None = None,
    ) -> list[EntitySpan]:
        validated_precomputed = (
            _validate_precomputed_ner_spans(text, precomputed_ner_spans)
            if precomputed_ner_spans is not None
            else None
        )
        all_spans: list[EntitySpan] = []
        used_precomputed = False
        for det in self.detectors:
            if isinstance(det, NewmeanPiiSpanDetector):
                if not enable_newmean_pii:
                    continue
                if validated_precomputed is not None:
                    if not used_precomputed:
                        all_spans.extend(
                            _filter_precomputed_ner_spans(
                                validated_precomputed,
                                enable_date_detection=enable_date_detection,
                                enable_amount_detection=enable_amount_detection,
                                enable_person_detection=enable_person_detection,
                            )
                        )
                        used_precomputed = True
                    continue
            if isinstance(det, CompositeEntityDetector):
                pass_pre = validated_precomputed if (validated_precomputed is not None and not used_precomputed) else None
                if pass_pre is not None and _find_newmean_detector(det) is not None:
                    used_precomputed = True
                all_spans.extend(
                    det.detect(
                        text,
                        known_entities=known_entities,
                        enable_date_detection=enable_date_detection,
                        enable_amount_detection=enable_amount_detection,
                        preserve_code_syntax=preserve_code_syntax,
                        enable_person_detection=enable_person_detection,
                        extra_known_names=extra_known_names,
                        extra_known_orgs=extra_known_orgs,
                        enable_encoded_scanner=enable_encoded_scanner,
                        enable_newmean_pii=enable_newmean_pii,
                        precomputed_ner_spans=pass_pre,
                    )
                )
            elif isinstance(det, HeuristicEntityDetector):
                all_spans.extend(
                    det.detect(
                        text,
                        known_entities=known_entities,
                        enable_date_detection=enable_date_detection,
                        enable_amount_detection=enable_amount_detection,
                        preserve_code_syntax=preserve_code_syntax,
                        enable_person_detection=enable_person_detection,
                        extra_known_names=extra_known_names,
                        extra_known_orgs=extra_known_orgs,
                        enable_encoded_scanner=enable_encoded_scanner,
                    )
                )
            elif isinstance(det, (NewmeanPiiSpanDetector, GlinerSpanDetector)):
                sub_spans = det.detect(
                    text,
                    known_entities=known_entities,
                    enable_date_detection=enable_date_detection,
                    enable_amount_detection=enable_amount_detection,
                    preserve_code_syntax=preserve_code_syntax,
                )
                if not enable_person_detection:
                    sub_spans = [sp for sp in sub_spans if sp.label != "PERSON"]
                all_spans.extend(sub_spans)
            else:
                sub_spans = det.detect(
                    text,
                    known_entities=known_entities,
                    enable_date_detection=enable_date_detection,
                    enable_amount_detection=enable_amount_detection,
                )
                if not enable_person_detection:
                    sub_spans = [sp for sp in sub_spans if sp.label != "PERSON"]
                all_spans.extend(sub_spans)
        if validated_precomputed is not None and enable_newmean_pii and not used_precomputed:
            all_spans.extend(
                _filter_precomputed_ner_spans(
                    validated_precomputed,
                    enable_date_detection=enable_date_detection,
                    enable_amount_detection=enable_amount_detection,
                    enable_person_detection=enable_person_detection,
                )
            )
        return _resolve_overlapping_spans(all_spans)


def _is_newmean_pii_available() -> bool:
    """Return True when optional `newmean_pii` is importable or pre-loaded in `sys.modules`."""
    if sys.modules.get("newmean_pii") is not None:
        return True
    try:
        return importlib.util.find_spec("newmean_pii") is not None
    except (ImportError, ValueError, AttributeError):
        return False


# ---------------------------------------------------------------------------
# Per-Session Isolated Bijective Vault
# ---------------------------------------------------------------------------


class SessionVault:
    """Strictly per-session isolated bijective mapping between real values and typed tokens."""

    def __init__(
        self,
        session_id: str,
        *,
        mode: AirlockMode = "typed_token",
        session_nonce: str | None = None,
        token_id_mode: TokenIdMode = "random_opaque",
        max_entries: int | None = None,
    ) -> None:
        if not session_id or not isinstance(session_id, str):
            raise ValueError("session_id must be a non-empty string.")
        if mode != "typed_token":
            raise ValueError(f"Unsupported airlock mode {mode!r}; only 'typed_token' is supported.")
        if token_id_mode not in ("session_hmac", "random_opaque"):
            raise ValueError(
                f"Unsupported token_id_mode {token_id_mode!r}; expected 'session_hmac' or 'random_opaque'."
            )
        if max_entries is not None:
            if (
                isinstance(max_entries, bool)
                or not isinstance(max_entries, int)
                or max_entries < MIN_VAULT_MAX_ENTRIES
            ):
                raise ValueError(
                    f"max_entries must be None or an integer >= {MIN_VAULT_MAX_ENTRIES}."
                )
        if session_nonce is None:
            resolved_nonce = secrets.token_hex(3)
        else:
            resolved_nonce = str(session_nonce).strip().lower()
            if not re.fullmatch(r"[0-9a-f]{6,16}", resolved_nonce):
                raise ValueError("session_nonce must be 6..16 lowercase hex characters.")
        self.session_id = session_id
        self.session_nonce: str = resolved_nonce
        self.mode: AirlockMode = mode
        self.token_id_mode: TokenIdMode = token_id_mode
        self.max_entries: int | None = max_entries

        # Per-session ephemeral 32-byte RAM key (NEVER persisted, NEVER exposed in __repr__/logs).
        self._session_hmac_key: bytes | None = (
            secrets.token_bytes(32) if token_id_mode == "session_hmac" else None
        )

        # Canonical bijective tables (strictly scoped to this SessionVault instance).
        # OrderedDict tracks insertion/access recency for optional bounded LRU eviction.
        self._lock = threading.RLock()
        self._real_to_mask: OrderedDict[str, str] = OrderedDict()
        self._mask_to_real: dict[str, str] = {}
        self._real_to_label: dict[str, str] = {}
        self._counters: dict[str, int] = {}
        # Tracks CSPRNG random numeric IDs (1000..99999) drawn without replacement per label.
        self._used_ids: dict[str, set[int]] = {}
        # Monotonic counters bumped whenever entries are mutated or evicted (keeps AirlockSession indices synced).
        self._eviction_epoch: int = 0
        self._mutation_epoch: int = 0
        # Active-turn LRU pinning: reference-counted per real_val + thread-local active pin stack.
        self._pinned_refcounts: dict[str, int] = {}
        self._thread_pins = threading.local()

    def __repr__(self) -> str:
        return (
            f"SessionVault(session_id={self.session_id!r}, mode={self.mode!r}, "
            f"token_id_mode={self.token_id_mode!r}, size={self.size}, "
            f"max_entries={self.max_entries!r})"
        )

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._real_to_mask)

    @property
    def mask_to_real(self) -> Mapping[str, str]:
        with self._lock:
            return dict(self._mask_to_real)

    @property
    def real_to_mask(self) -> Mapping[str, str]:
        with self._lock:
            return dict(self._real_to_mask)

    @property
    def real_to_label(self) -> Mapping[str, str]:
        with self._lock:
            return dict(self._real_to_label)

    def _derive_session_hmac_hex(self, label: str, canonical_val: str) -> str:
        """Derive per-session deterministic HMAC-SHA256 hex digest for `(label, canonical_val)`."""
        if self._session_hmac_key is None:
            raise AirlockSecurityError("SessionVault has no ephemeral HMAC key for session_hmac mode.")
        return hmac.new(
            self._session_hmac_key,
            f"{label}\x00{canonical_val}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def _derive_session_hmac_hex_attempt(
        self, label: str, canonical_val: str, attempt: int
    ) -> str:
        """Domain-separated HMAC-SHA256 re-derivation when a hex tag contains `canonical_val`."""
        if self._session_hmac_key is None:
            raise AirlockSecurityError("SessionVault has no ephemeral HMAC key for session_hmac mode.")
        return hmac.new(
            self._session_hmac_key,
            f"retry\x00{attempt}\x00{label}\x00{canonical_val}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def _current_pin_stack(self) -> list[set[str]]:
        stack: list[set[str]] | None = getattr(self._thread_pins, "stack", None)
        if stack is None:
            stack = []
            self._thread_pins.stack = stack
        return stack

    def _pin_key_locked(self, real_val: str) -> None:
        if self.max_entries is None:
            return
        stack: list[set[str]] | None = getattr(self._thread_pins, "stack", None)
        if not stack:
            return
        for pin_set in stack:
            if real_val not in pin_set:
                pin_set.add(real_val)
                self._pinned_refcounts[real_val] = self._pinned_refcounts.get(real_val, 0) + 1

    def _evict_key_locked(self, real_val: str) -> bool:
        """Remove one `real_val` entry while preserving bijective and random-ID invariants."""
        old_mask = self._real_to_mask.pop(real_val, None)
        if old_mask is None:
            return False
        self._mask_to_real.pop(old_mask, None)
        self._real_to_label.pop(real_val, None)
        m = _TYPED_TOKEN_PARTS_RE.fullmatch(old_mask)
        if m is not None and m.group(2) == self.session_nonce:
            num = int(m.group(3))
            used_set = self._used_ids.get(m.group(1))
            if used_set is not None:
                used_set.discard(num)
        return True

    def _evict_lru_batch_locked(self) -> int:
        """Evict oldest 10% (`max(1, max_entries // 10)`) unpinned entries when at capacity."""
        if self.max_entries is None or len(self._real_to_mask) < self.max_entries:
            return 0
        evict_count = max(1, self.max_entries // 10)
        to_evict: list[str] = []
        for real_val in self._real_to_mask:
            if self._pinned_refcounts.get(real_val, 0) == 0:
                to_evict.append(real_val)
                if len(to_evict) >= evict_count:
                    break
        removed = 0
        for real_val in to_evict:
            if self._evict_key_locked(real_val):
                removed += 1
        if removed:
            self._eviction_epoch += 1
            self._mutation_epoch += 1
        return removed

    def _trim_to_max_entries_locked(self) -> int:
        """Trim oldest unpinned entries until size <= max_entries (or none remain unpinned)."""
        if self.max_entries is None or len(self._real_to_mask) <= self.max_entries:
            return 0
        excess = len(self._real_to_mask) - self.max_entries
        to_evict: list[str] = []
        for real_val in self._real_to_mask:
            if self._pinned_refcounts.get(real_val, 0) == 0:
                to_evict.append(real_val)
                if len(to_evict) >= excess:
                    break
        removed = 0
        for real_val in to_evict:
            if self._evict_key_locked(real_val):
                removed += 1
        if removed:
            self._eviction_epoch += 1
            self._mutation_epoch += 1
        return removed

    @contextlib.contextmanager
    def pin_active_turn(self) -> Iterator[None]:
        """Defer LRU eviction of entries touched/minted during the active turn.

        Safe for nested and concurrent turns on the same `SessionVault`: each active
        turn owns an independent pin set backed by per-entry reference counts, and
        exiting trims any excess unpinned entries cleanly back down to `max_entries`.
        """
        if self.max_entries is None:
            yield
            return
        pin_set: set[str] = set()
        stack = self._current_pin_stack()
        stack.append(pin_set)
        try:
            yield
        finally:
            for idx in range(len(stack) - 1, -1, -1):
                if stack[idx] is pin_set:
                    del stack[idx]
                    break
            with self._lock:
                for real_val in pin_set:
                    rc = self._pinned_refcounts.get(real_val, 0)
                    if rc <= 1:
                        self._pinned_refcounts.pop(real_val, None)
                    else:
                        self._pinned_refcounts[real_val] = rc - 1
                self._trim_to_max_entries_locked()

    def _allocate_random_id_locked(self, label: str) -> int:
        """Draw a CSPRNG non-sequential numeric ID in 1000..99999 without replacement."""
        used = self._used_ids.setdefault(label, set())
        if len(used) >= RANDOM_ENTITY_ID_SPAN:
            raise AirlockSecurityError(
                f"SessionVault random ID space exhausted for label {label!r}; start a new session."
            )
        if len(used) >= _RANDOM_ENTITY_ID_SATURATION_THRESHOLD:
            remaining = [
                n for n in range(RANDOM_ENTITY_ID_MIN, RANDOM_ENTITY_ID_MAX + 1) if n not in used
            ]
            if not remaining:
                raise AirlockSecurityError(
                    f"SessionVault random ID space exhausted for label {label!r}; start a new session."
                )
            cand = remaining[secrets.randbelow(len(remaining))]
            used.add(cand)
            return cand

        for _ in range(128):
            cand = secrets.randbelow(RANDOM_ENTITY_ID_SPAN) + RANDOM_ENTITY_ID_MIN
            if cand not in used:
                used.add(cand)
                return cand

        remaining = [
            n for n in range(RANDOM_ENTITY_ID_MIN, RANDOM_ENTITY_ID_MAX + 1) if n not in used
        ]
        if not remaining:
            raise AirlockSecurityError(
                f"SessionVault random ID space exhausted for label {label!r}; start a new session."
            )
        cand = remaining[secrets.randbelow(len(remaining))]
        used.add(cand)
        return cand

    def _is_valid_new_mask_locked(
        self, val: str, mask: str, *, suffix_tag: str | None = None
    ) -> bool:
        if mask == val:
            return False
        if mask in self._mask_to_real or mask in self._real_to_mask:
            return False
        if len(val) >= 4 and suffix_tag is not None and val.casefold() in suffix_tag.casefold():
            return False
        return True

    def get_or_create(self, raw_value: str, label: str) -> str:
        """Bind `raw_value` to a bijective session-scoped typed token (or return existing token)."""
        if label not in _ENTITY_PRIORITY:
            raise ValueError(f"Unsupported entity label {label!r}.")
        val = raw_value.strip()
        if not val:
            raise ValueError("Cannot mask empty entity value.")

        with self._lock:
            if val in self._real_to_mask:
                if self.max_entries is not None:
                    self._real_to_mask.move_to_end(val)
                    self._pin_key_locked(val)
                return self._real_to_mask[val]

            if self.token_id_mode == "session_hmac":
                val_cf = val.casefold()
                check_hex_sub = len(val) >= 4
                mask: str | None = None
                for attempt in range(16):
                    digest = (
                        self._derive_session_hmac_hex(label, val)
                        if attempt == 0
                        else self._derive_session_hmac_hex_attempt(label, val, attempt)
                    )
                    saw_hex_substring = False
                    for hex_len in SESSION_HMAC_HEX_LENGTHS:
                        hex_tag = digest[:hex_len]
                        if check_hex_sub and val_cf in hex_tag.casefold():
                            saw_hex_substring = True
                            break
                        cand = f"<<{label}_{hex_tag}>>"
                        if len(cand) > MAX_MASK_LEN:
                            cand = f"<<{label[:4]}_{hex_tag}>>"[:MAX_MASK_LEN]
                        if self._is_valid_new_mask_locked(val, cand, suffix_tag=hex_tag):
                            mask = cand
                            break
                    if mask is not None or not saw_hex_substring:
                        break
                if mask is None:
                    raise AirlockSecurityError(
                        f"SessionVault HMAC token collision after {SESSION_HMAC_HEX_LENGTHS[-1]} "
                        f"hex chars for label {label!r}; start a new session."
                    )
                self._counters[label] = self._counters.get(label, 0) + 1
            else:
                while True:
                    idx = self._allocate_random_id_locked(label)
                    self._counters[label] = self._counters.get(label, 0) + 1
                    suffix_tag = str(idx)
                    mask = f"<<{label}_{self.session_nonce}_{idx}>>"
                    if len(mask) > MAX_MASK_LEN:
                        mask = f"<<{label[:4]}_{self.session_nonce}_{idx}>>"[:MAX_MASK_LEN]
                    if self._is_valid_new_mask_locked(val, mask, suffix_tag=suffix_tag):
                        break

            # Enforce bounded LRU capacity (batch-evict oldest 10% unpinned) only after candidate succeeds.
            if self.max_entries is not None and len(self._real_to_mask) >= self.max_entries:
                self._evict_lru_batch_locked()

            self._real_to_mask[val] = mask
            self._mask_to_real[mask] = val
            self._real_to_label[val] = label
            self._mutation_epoch += 1
            if self.max_entries is not None:
                self._pin_key_locked(val)
            return mask

    def remove_masks(self, masks: Iterable[str]) -> int:
        """Remove a set of orphaned masks while preserving strict bijective invariants."""
        removed = 0
        with self._lock:
            for mask in masks:
                real_val = self._mask_to_real.pop(mask, None)
                if real_val is None:
                    continue
                self._real_to_mask.pop(real_val, None)
                self._real_to_label.pop(real_val, None)
                m = _TYPED_TOKEN_PARTS_RE.fullmatch(mask)
                if m is not None and m.group(2) == self.session_nonce:
                    num = int(m.group(3))
                    used_set = self._used_ids.get(m.group(1))
                    if used_set is not None:
                        used_set.discard(num)
                removed += 1
            if removed:
                self._eviction_epoch += 1
                self._mutation_epoch += 1
        return removed

    def lookup_real(self, mask: str) -> str | None:
        with self._lock:
            real_val = self._mask_to_real.get(mask)
            if real_val is not None and self.max_entries is not None and real_val in self._real_to_mask:
                self._real_to_mask.move_to_end(real_val)
                self._pin_key_locked(real_val)
            return real_val

    def lookup_mask(self, real_value: str) -> str | None:
        with self._lock:
            mask_val = self._real_to_mask.get(real_value)
            if mask_val is not None and self.max_entries is not None:
                self._real_to_mask.move_to_end(real_value)
                self._pin_key_locked(real_value)
            return mask_val

    def to_payload_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                "schema_version": VAULT_SCHEMA_VERSION,
                "session_id": self.session_id,
                "session_nonce": self.session_nonce,
                "mode": self.mode,
                "real_to_mask": dict(self._real_to_mask),
                "mask_to_real": dict(self._mask_to_real),
                "real_to_label": dict(self._real_to_label),
                "counters": dict(self._counters),
            }

    @classmethod
    def from_payload_dict(cls, data: Mapping[str, Any]) -> SessionVault:
        if data.get("schema_version") != VAULT_SCHEMA_VERSION:
            raise AirlockSecurityError(
                f"Unsupported vault schema_version: {data.get('schema_version')!r}"
            )
        vault = cls(
            session_id=str(data["session_id"]),
            mode=data.get("mode", "typed_token"),
            session_nonce=str(data["session_nonce"]) if data.get("session_nonce") else None,
            token_id_mode="random_opaque",
            max_entries=None,
        )
        r2m = dict(data.get("real_to_mask", {}))
        m2r = dict(data.get("mask_to_real", {}))
        # Verify bijective integrity on load.
        if len(r2m) != len(m2r):
            raise AirlockSecurityError("Corrupted vault: real_to_mask and mask_to_real cardinality mismatch.")
        for real_val, mask_val in r2m.items():
            if m2r.get(mask_val) != real_val:
                raise AirlockSecurityError("Corrupted vault: bijective mapping invariant violated.")
        vault._real_to_mask = OrderedDict(r2m)
        vault._mask_to_real = m2r
        vault._real_to_label = dict(data.get("real_to_label", {}))
        vault._mutation_epoch = len(vault._real_to_label)
        vault._counters = {str(k): int(v) for k, v in dict(data.get("counters", {})).items()}
        vault._used_ids = {}
        for mask_val in m2r:
            m = _TYPED_TOKEN_PARTS_RE.fullmatch(mask_val)
            if m is not None and m.group(2) == vault.session_nonce:
                num = int(m.group(3))
                if RANDOM_ENTITY_ID_MIN <= num <= RANDOM_ENTITY_ID_MAX:
                    vault._used_ids.setdefault(m.group(1), set()).add(num)
        return vault


# ---------------------------------------------------------------------------
# Optional Lazy-Imported Encrypted On-Disk Vault Store (AES-256-GCM)
# ---------------------------------------------------------------------------


def _is_macos_system_root_symlink(path: Path) -> bool:
    """Allow only macOS root-owned OS compatibility symlinks (`/var`, `/tmp`, `/etc`)."""
    if sys.platform != "darwin":
        return False
    raw = str(path)
    if raw not in {"/var", "/tmp", "/etc"}:
        return False
    try:
        st = os.lstat(raw)
        if not stat.S_ISLNK(st.st_mode) or st.st_uid != 0:
            return False
        return os.readlink(raw) == f"private{raw}"
    except OSError:
        return False


def _reject_symlinks(path: Path) -> None:
    """Fail closed if `path` or ANY ancestor component up to root is a symlink."""
    # Check raw segments without collapsing symlinks via resolve().
    if not path.is_absolute():
        cur = Path.cwd()
        # Check every ancestor of cwd up to root.
        for anc in reversed((cur, *cur.parents)):
            if anc.is_symlink() and not _is_macos_system_root_symlink(anc):
                raise AirlockSecurityError(f"Refusing symlink ancestor in vault path: {anc}")
        parts = path.parts
    else:
        cur = Path(path.anchor)
        parts = path.parts[1:]

    for part in parts:
        if part in ("", "."):
            continue
        if part == "..":
            raise AirlockSecurityError(f"Refusing parent-traversal '..' in vault path: {path}")
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            # Remaining non-existent leaf/subdirs cannot be symlinks yet.
            continue
        except OSError as exc:
            raise AirlockSecurityError(f"Unable to inspect vault path component {cur}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode) and not _is_macos_system_root_symlink(cur):
            raise AirlockSecurityError(f"Refusing symlink in vault path: {cur}")


def _open_parent_dir_nofollow(target: Path, *, create_missing: bool) -> tuple[int, str]:
    """Open `target.parent` segment-by-segment using `O_DIRECTORY | O_NOFOLLOW`."""
    _reject_symlinks(target)
    if not target.name or target.name in (".", ".."):
        raise AirlockSecurityError(f"Invalid vault file path: {target}")

    abs_target = target if target.is_absolute() else (Path.cwd() / target)
    parent_parts = list(abs_target.parent.parts)
    if not parent_parts:
        raise AirlockSecurityError(f"Invalid vault directory: {target.parent}")

    # Canonicalize ONLY macOS root-owned compatibility symlinks (`/var` -> `/private/var`, etc.).
    anchor = parent_parts[0]
    segs = parent_parts[1:]
    if (
        sys.platform == "darwin"
        and anchor == "/"
        and segs
        and _is_macos_system_root_symlink(Path("/") / segs[0])
    ):
        segs = ["private", *segs]

    dir_flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        dir_flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        dir_flags |= os.O_NOFOLLOW

    cur_fd = os.open(anchor, dir_flags)
    try:
        for seg in segs:
            if seg in ("", "."):
                continue
            if seg == "..":
                raise AirlockSecurityError(f"Refusing parent-traversal '..' in vault path: {target}")
            try:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create_missing:
                    raise
                try:
                    os.mkdir(seg, 0o700, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                try:
                    next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    raise AirlockSecurityError(
                        f"Refusing non-directory or symlink component {seg!r} in vault path {target}: {exc}"
                    ) from exc
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise AirlockSecurityError(
                        f"Refusing symlink or non-directory component {seg!r} in vault path {target}: {exc}"
                    ) from exc
                raise AirlockSecurityError(
                    f"Unable to safely traverse vault directory {target.parent}: {exc}"
                ) from exc
            os.close(cur_fd)
            cur_fd = next_fd
    except Exception:
        os.close(cur_fd)
        raise

    return cur_fd, abs_target.name


def _resolve_aesgcm(key: bytes, *, aead_cls: Any | None = None) -> Any:
    """Instantiate an AES-256-GCM AEAD cipher, lazily importing optional `cryptography` fail-closed."""
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte (256-bit) key.")
    raw_key = bytes(key)
    if aead_cls is not None:
        return aead_cls(raw_key)
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore[import-not-found]
    except ImportError as exc:
        raise OptionalDependencyError(
            "Optional dependency 'cryptography' is required for AES-256-GCM encryption. "
            "Install it explicitly (e.g., `pip install cryptography`)."
        ) from exc
    return AESGCM(raw_key)


def encrypt_aead_payload(
    plaintext: bytes,
    *,
    key: bytes,
    aad: bytes,
    aead_cls: Any | None = None,
) -> bytes:
    """Encrypt `plaintext` with AES-256-GCM, a fresh 96-bit nonce, and versioned `APKM1` header."""
    if not isinstance(plaintext, (bytes, bytearray)):
        raise ValueError("plaintext must be bytes.")
    if not isinstance(aad, (bytes, bytearray)):
        raise ValueError("aad must be bytes.")
    aead = _resolve_aesgcm(key, aead_cls=aead_cls)
    nonce = os.urandom(12)
    ciphertext = bytes(aead.encrypt(nonce, bytes(plaintext), bytes(aad)))
    return MIRROR_AEAD_MAGIC + nonce + ciphertext


def decrypt_aead_payload(
    blob: bytes,
    *,
    key: bytes,
    aad: bytes,
    aead_cls: Any | None = None,
) -> bytes:
    """Decrypt and authenticate an `APKM1` AES-256-GCM blob fail-closed."""
    if not isinstance(blob, (bytes, bytearray)):
        raise AirlockSecurityError("Encrypted payload must be bytes.")
    raw = bytes(blob)
    # Minimum valid length: 5-byte magic (`APKM1`) + 12-byte nonce + 16-byte GCM tag.
    if len(raw) < len(MIRROR_AEAD_MAGIC) + 12 + 16 or not raw.startswith(MIRROR_AEAD_MAGIC):
        raise AirlockSecurityError("Invalid or truncated encrypted payload header.")
    if not isinstance(aad, (bytes, bytearray)):
        raise AirlockSecurityError("AAD must be bytes.")
    aead = _resolve_aesgcm(key, aead_cls=aead_cls)
    nonce = raw[len(MIRROR_AEAD_MAGIC) : len(MIRROR_AEAD_MAGIC) + 12]
    ciphertext = raw[len(MIRROR_AEAD_MAGIC) + 12 :]
    try:
        return bytes(aead.decrypt(nonce, ciphertext, bytes(aad)))
    except Exception as exc:
        raise AirlockSecurityError(
            "Encrypted payload decryption/authentication failed (wrong key or tampered data/AAD)."
        ) from exc


class EncryptedVaultStore:
    """Optional AES-256-GCM persistent vault store using lazy-imported ``cryptography``.

    Security invariants:
    - Lazy-imports ``cryptography.hazmat.primitives.ciphers.aead.AESGCM`` on use;
      fails closed with ``OptionalDependencyError`` if not installed (never
      falls back to plaintext).
    - Fresh 96-bit CSPRNG nonce per write (``os.urandom(12)``).
    - Associated Authenticated Data (AAD) binds file magic, header version,
      ``session_id``, and exact header metadata bytes.
    - Rejects target and ancestor symlinks via full component validation and
      ``O_DIRECTORY | O_NOFOLLOW`` traversal on both read and write.
    - Writes atomically via ``O_CREAT | O_EXCL | O_NOFOLLOW`` with ``0600`` mode
      enforced via ``os.fchmod(fd, 0o600)`` + ``os.fsync(fd)`` + atomic replace.
    """

    def __init__(
        self,
        key: bytes,
        *,
        aead_cls: type[Any] | None = None,
    ) -> None:
        if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
            raise ValueError("EncryptedVaultStore requires a 32-byte (256-bit) AES-GCM key.")
        self._key = bytes(key)
        self._aead_cls = aead_cls

    def _get_aead(self) -> Any:
        return _resolve_aesgcm(self._key, aead_cls=self._aead_cls)

    @staticmethod
    def _build_aad(header_version: str, session_id: str, header_meta: bytes = b"") -> bytes:
        base = f"{VAULT_FILE_MAGIC.decode('ascii')}|{header_version}|{session_id}".encode("utf-8")
        return base + b"|" + header_meta

    def save(self, vault: SessionVault, path: Path | str) -> Path:
        target = Path(path)
        _reject_symlinks(target)

        aead = self._get_aead()
        parent_fd, target_name = _open_parent_dir_nofollow(target, create_missing=True)
        try:
            header_version = VAULT_SCHEMA_VERSION
            header_meta = json.dumps(
                {"v": header_version, "sid": vault.session_id},
                separators=(",", ":"),
            ).encode("utf-8")
            plaintext = json.dumps(
                vault.to_payload_dict(),
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
            nonce = os.urandom(12)
            aad = self._build_aad(header_version, vault.session_id, header_meta)
            ciphertext = bytes(aead.encrypt(nonce, plaintext, aad))

            blob = (
                VAULT_FILE_MAGIC
                + len(header_meta).to_bytes(2, "big")
                + header_meta
                + nonce
                + ciphertext
            )

            # Atomic write with strict 0600 mode enforced on the open file descriptor (never path chmod).
            tmp_name = f".{target_name}.{os.getpid()}.{os.urandom(6).hex()}.tmp"
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(tmp_name, flags, 0o600, dir_fd=parent_fd)
            try:
                os.fchmod(fd, 0o600)
                view = memoryview(blob)
                written = 0
                while written < len(blob):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise AirlockError("Short write while saving encrypted vault.")
                    written += n
                os.fsync(fd)
            except Exception:
                os.close(fd)
                try:
                    os.unlink(tmp_name, dir_fd=parent_fd)
                except OSError:
                    pass
                raise
            else:
                os.close(fd)

            # Refuse if target inside parent_fd is a symlink right before atomic replace.
            try:
                dst_st = os.lstat(target_name, dir_fd=parent_fd)
            except FileNotFoundError:
                dst_st = None
            if dst_st is not None and stat.S_ISLNK(dst_st.st_mode):
                try:
                    os.unlink(tmp_name, dir_fd=parent_fd)
                except OSError:
                    pass
                raise AirlockSecurityError(f"Refusing symlink vault target: {target}")

            try:
                if os.replace in os.supports_dir_fd:
                    os.replace(tmp_name, target_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                elif os.rename in os.supports_dir_fd and os.name == "posix":
                    os.rename(tmp_name, target_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                else:
                    _reject_symlinks(target)
                    os.replace(target.parent / tmp_name, target)
            except Exception:
                try:
                    os.unlink(tmp_name, dir_fd=parent_fd)
                except OSError:
                    pass
                raise
            return target
        finally:
            os.close(parent_fd)

    def load(
        self,
        path: Path | str,
        *,
        expected_session_id: str | None = None,
    ) -> SessionVault:
        target = Path(path)
        _reject_symlinks(target)
        parent_fd, target_name = _open_parent_dir_nofollow(target, create_missing=False)
        try:
            aead = self._get_aead()
            flags = os.O_RDONLY
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                fd = os.open(target_name, flags, dir_fd=parent_fd)
            except FileNotFoundError:
                raise FileNotFoundError(f"Vault file does not exist: {target}")
            except OSError as exc:
                raise AirlockSecurityError(f"Refusing to open vault file {target}: {exc}") from exc
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise AirlockSecurityError(f"Vault path is not a regular file: {target}")
                chunks: list[bytes] = []
                while True:
                    buf = os.read(fd, 65536)
                    if not buf:
                        break
                    chunks.append(buf)
                raw = b"".join(chunks)
            finally:
                os.close(fd)
        finally:
            os.close(parent_fd)

        if len(raw) < len(VAULT_FILE_MAGIC) + 2 + 12 + 16 or not raw.startswith(VAULT_FILE_MAGIC):
            raise AirlockSecurityError("Invalid encrypted vault file header.")
        meta_len = int.from_bytes(raw[4:6], "big")
        meta_end = 6 + meta_len
        if meta_end + 12 > len(raw):
            raise AirlockSecurityError("Truncated encrypted vault metadata.")
        header_meta_bytes = raw[6:meta_end]
        try:
            meta = json.loads(header_meta_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise AirlockSecurityError(f"Corrupted vault metadata: {exc}") from exc
        if not isinstance(meta, dict):
            raise AirlockSecurityError("Vault metadata must be a JSON object.")
        file_ver = meta.get("v")
        file_sid = meta.get("sid")
        if not isinstance(file_ver, str) or not file_ver:
            raise AirlockSecurityError("Vault metadata missing header version.")
        if not isinstance(file_sid, str) or not file_sid:
            raise AirlockSecurityError("Vault metadata missing session_id.")
        if expected_session_id is not None and file_sid != expected_session_id:
            raise AirlockSecurityError(
                f"Vault session_id mismatch: expected {expected_session_id!r}, found {file_sid!r}."
            )

        nonce = raw[meta_end : meta_end + 12]
        ciphertext = raw[meta_end + 12 :]
        # Authenticate the exact header version, session_id, and header bytes from disk in AAD.
        aad = self._build_aad(file_ver, file_sid, header_meta_bytes)
        try:
            plaintext = bytes(aead.decrypt(nonce, ciphertext, aad))
        except Exception as exc:
            raise AirlockSecurityError(f"Vault decryption/authentication failed: {exc}") from exc

        if file_ver != VAULT_SCHEMA_VERSION:
            raise AirlockSecurityError(f"Unsupported vault header version: {file_ver!r}")

        try:
            payload = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise AirlockSecurityError(f"Corrupted decrypted vault JSON: {exc}") from exc
        if payload.get("session_id") != file_sid:
            raise AirlockSecurityError("Decrypted vault session_id does not match authenticated header.")
        if payload.get("schema_version") != file_ver:
            raise AirlockSecurityError("Decrypted vault schema_version does not match authenticated header.")
        return SessionVault.from_payload_dict(payload)


# ---------------------------------------------------------------------------
# Safe Streaming Re-Hydrator
# ---------------------------------------------------------------------------


def _is_word_char(ch: str) -> bool:
    return bool(ch) and (ch.isalnum() or ch == "_")


def _needs_word_boundary(key: str) -> bool:
    """Typed tokens (`<<...>>`) are self-delimited; custom alphanumeric keys need word bounds."""
    if not key:
        return False
    if key.startswith("<<") and key.endswith(">>"):
        return False
    return _is_word_char(key[0]) or _is_word_char(key[-1])


class _MaskTrieNode:
    """Compact linear-memory Trie node (`O(sum(len(mask)))` total storage)."""

    __slots__ = ("children", "key", "has_boundary_desc", "has_non_boundary_desc")

    def __init__(self) -> None:
        self.children: dict[str, _MaskTrieNode] = {}
        self.key: str | None = None
        self.has_boundary_desc: bool = False
        self.has_non_boundary_desc: bool = False


_MAX_REHYDRATION_WARNINGS = 200
_HTML_ORACLE_ATTRS: frozenset[str] = frozenset({
    "href",
    "src",
    "action",
    "formaction",
    "poster",
    "srcset",
    "data",
    "ping",
    "background",
    "cite",
    "xlink:href",
})
_AUTHORITY_SCHEME_TAIL_RE = re.compile(
    r"(?:^|[^A-Za-z0-9_+.-])([A-Za-z][A-Za-z0-9+.-]{0,31}://)$"
)
_WHATWG_SPECIAL_SCHEME_TAIL_RE = re.compile(
    r"(?:^|[^A-Za-z0-9_+.-])((?:https?|ftp|wss?|file):[/\\])$",
    re.IGNORECASE,
)
_NON_AUTHORITY_SCHEME_TAIL_RE = re.compile(
    r"(?:^|[^A-Za-z0-9_])((?:mailto|data|javascript|tel|sms|vbscript|blob):)$",
    re.IGNORECASE,
)
_HTML_WS_CHARS: frozenset[str] = frozenset(" \t\r\n\f")
_URL_WHITESPACE_CHARS: frozenset[str] = frozenset(" \t\r\n\v\f")
_DOUBLE_SLASH_PRE_CHARS: frozenset[str] = frozenset(" \t\r\n([<'\"`=,;")
_DOUBLE_SLASH_ABORT_CHARS: frozenset[str] = frozenset(" \t\r\n\v\f/*\"'`)]}>|")
_SINK_TAIL_LEN = 40
_MD_REF_LABEL_MAX_LEN = 999


class _RehydrationSinkTracker:
    r"""Bounded O(1)-memory state machine blocking Rehydration Oracle sinks across chunk splits.

    Tracks dangerous sink contexts across arbitrary streaming chunk boundaries without
    holding extra non-token characters:
      1. URIs with any authority scheme (`[a-z][a-z0-9+.-]*://`, e.g. `https://`, `wss://`,
         `file://`, `obsidian://`), protocol-relative `//host/...`, and non-authority schemes
         (`mailto:`, `data:`, `javascript:`, `tel:`, `sms:`, `vbscript:`).
      2. Markdown inline link/image targets (`[label](target)`, `![alt](target)`, backslash
         escapes `\)`/`\\)`, angle-bracket `(<target>)`) and reference link definitions
         (`[id]: target`, `[<<TOKEN>>]: target`, multiline/escaped labels, blockquote `>` and
         CommonMark list-item `- `/` * `/`+ `/`1. `/`1) ` prefixes).
      3. HTML fetch attributes (`href`, `src`, `action`, `formaction`, `poster`, `srcset`,
         `data`, `ping`, `background`, `cite`, `xlink:href`; single-quoted, double-quoted,
         or unquoted; case-insensitive; HTML5 whitespace including `\x0c` around `=`) strictly
         inside open HTML start tags `<tagname ...>` so generic code/prose assignments like
         `data = "..."` or `action = "..."` outside HTML tags still rehydrate cleanly.
    """

    __slots__ = (
        "sink",
        "url_paren_depth",
        "url_bracket_depth",
        "url_angle_depth",
        "url_open_delim",
        "url_escaped",
        "md_paren_depth",
        "md_angle_open",
        "md_angle_just_opened",
        "md_is_image",
        "md_seen_non_ws",
        "md_newline_run",
        "md_escaped",
        "md_bracket_depth",
        "md_bracket_img_mask",
        "md_last_closed_is_image",
        "md_bracket_escaped",
        "md_blank_nl_run",
        "md_ref_newlines",
        "tail",
        "at_line_start",
        "lead_spaces",
        "line_prefix_state",
        "ol_digit_count",
        "md_ref_state",
        "md_ref_label_len",
        "md_ref_label_has_non_ws",
        "md_ref_label_nl_run",
        "md_ref_escaped",
        "html_tag_state",
        "html_tag_ends_colon",
        "html_oracle_attr",
        "word_buf",
        "word_boundary_ok",
        "pending_html_attr",
        "prev_ch",
    )

    def __init__(self) -> None:
        self.sink: str = "none"
        self.url_paren_depth: int = 0
        self.url_bracket_depth: int = 0
        self.url_angle_depth: int = 0
        self.url_open_delim: str = ""
        self.url_escaped: bool = False
        self.md_paren_depth: int = 0
        self.md_angle_open: bool = False
        self.md_angle_just_opened: bool = False
        self.md_is_image: bool = False
        self.md_seen_non_ws: bool = False
        self.md_newline_run: int = 0
        self.md_escaped: bool = False
        self.md_bracket_depth: int = 0
        self.md_bracket_img_mask: int = 0
        self.md_last_closed_is_image: bool = True
        self.md_bracket_escaped: bool = False
        self.md_blank_nl_run: int = 0
        self.md_ref_newlines: int = 0
        self.tail: str = ""
        self.at_line_start: bool = True
        self.lead_spaces: int = 0
        self.line_prefix_state: str = "indent"
        self.ol_digit_count: int = 0
        self.md_ref_state: str = "idle"
        self.md_ref_label_len: int = 0
        self.md_ref_label_has_non_ws: bool = False
        self.md_ref_label_nl_run: int = 0
        self.md_ref_escaped: bool = False
        self.html_tag_state: str = "none"
        self.html_tag_ends_colon: bool = False
        self.html_oracle_attr: str = ""
        self.word_buf: str = ""
        self.word_boundary_ok: bool = True
        self.pending_html_attr: str = ""
        self.prev_ch: str = ""

    def _reset_line_start(self) -> None:
        self.at_line_start = True
        self.lead_spaces = 0
        self.line_prefix_state = "indent"
        self.ol_digit_count = 0

    def _reset_md_ref(self) -> None:
        self.md_ref_state = "idle"
        self.md_ref_label_len = 0
        self.md_ref_label_has_non_ws = False
        self.md_ref_label_nl_run = 0
        self.md_ref_escaped = False

    def _reset_html_attr_buf(self) -> None:
        self.word_buf = ""
        self.word_boundary_ok = True
        self.pending_html_attr = ""

    def _is_oracle_html_attr(self) -> bool:
        if not self.word_boundary_ok or not self.word_buf:
            return False
        return self.word_buf in _HTML_ORACLE_ATTRS or (
            ":" in self.word_buf and self.word_buf.split(":", 1)[1] == "href"
        )

    def _in_html_oracle_attr(self) -> bool:
        return bool(self.html_oracle_attr) and self.html_tag_state in (
            "before_attr_val",
            "attr_val_dq",
            "attr_val_sq",
            "attr_val_unquoted",
        )

    def _advance_line_prefix(self, ch: str) -> bool:
        """Advance CommonMark line-start container prefixes; return True if `ch == '['` starts a ref label."""
        if not self.at_line_start:
            return False
        if ch == "\n":
            self._reset_line_start()
            return False
        if ch == "\r":
            return False
        if self.line_prefix_state == "indent":
            if ch == " " and self.lead_spaces < 3:
                self.lead_spaces += 1
                return False
            if ch == "\t" and self.lead_spaces < 0:
                self.lead_spaces = 3
                return False
            if ch == ">":
                # CommonMark blockquote marker consumes 1 optional space + up to 3 indent spaces.
                self.lead_spaces = -1
                return False
            if ch in "-*+":
                self.line_prefix_state = "list_need_ws"
                return False
            if ch.isascii() and ch.isdigit():
                self.line_prefix_state = "ol_digits"
                self.ol_digit_count = 1
                return False
            if ch == "[":
                self.at_line_start = False
                self.line_prefix_state = "indent"
                self.ol_digit_count = 0
                return True
            self.at_line_start = False
            return False
        if self.line_prefix_state == "ol_digits":
            if ch.isascii() and ch.isdigit() and self.ol_digit_count < 9:
                self.ol_digit_count += 1
                return False
            if ch in ".)":
                self.line_prefix_state = "list_need_ws"
                self.ol_digit_count = 0
                return False
            self.at_line_start = False
            self.line_prefix_state = "indent"
            self.ol_digit_count = 0
            return False
        if self.line_prefix_state == "list_need_ws":
            if ch in " \t":
                self.line_prefix_state = "indent"
                self.lead_spaces = 0
                return False
            self.at_line_start = False
            self.line_prefix_state = "indent"
            return False
        self.at_line_start = False
        return False

    def _advance_html_tag(self, ch: str) -> None:
        """Advance orthogonal HTML start-tag & oracle-attribute recognizer by one non-token char."""
        if self.html_tag_state == "none":
            if ch == "<":
                self.html_tag_state = "tag_open"
                self.html_tag_ends_colon = False
            return

        if self.html_tag_state == "tag_open":
            if ch.isascii() and ch.isalpha():
                self.html_tag_state = "tag_name"
                self.html_tag_ends_colon = False
            elif ch == "<":
                self.html_tag_state = "tag_open"
                self.html_tag_ends_colon = False
            else:
                self.html_tag_state = "none"
                self.html_tag_ends_colon = False
            return

        if self.html_tag_state == "tag_name":
            if ch in _HTML_WS_CHARS or ch == "/":
                if self.html_tag_ends_colon:
                    self.html_tag_state = "none"
                    self.html_tag_ends_colon = False
                else:
                    self.html_tag_state = "before_attr"
                    self._reset_html_attr_buf()
            elif ch == ">":
                self.html_tag_state = "none"
                self.html_tag_ends_colon = False
            elif (ch.isascii() and ch.isalnum()) or ch in "-:":
                self.html_tag_ends_colon = ch == ":"
            elif ch == "<":
                self.html_tag_state = "tag_open"
                self.html_tag_ends_colon = False
            else:
                self.html_tag_state = "none"
                self.html_tag_ends_colon = False
            return

        if self.html_tag_state == "before_attr":
            if ch in _HTML_WS_CHARS or ch == "/":
                pass
            elif ch == ">":
                self.html_tag_state = "none"
                self.html_tag_ends_colon = False
                self._reset_html_attr_buf()
            else:
                self.html_tag_state = "attr_name"
                self.word_buf = ch.lower()
                self.word_boundary_ok = True
                self.pending_html_attr = ""
            return

        if self.html_tag_state == "attr_name":
            if ch == "=":
                self.html_oracle_attr = self.word_buf if self._is_oracle_html_attr() else ""
                self.html_tag_state = "before_attr_val"
                self._reset_html_attr_buf()
            elif ch in _HTML_WS_CHARS:
                self.pending_html_attr = self.word_buf if self._is_oracle_html_attr() else ""
                self.word_buf = ""
                self.word_boundary_ok = True
                self.html_tag_state = "after_attr_name"
            elif ch == "/":
                self.html_tag_state = "before_attr"
                self._reset_html_attr_buf()
            elif ch == ">":
                self.html_tag_state = "none"
                self.html_tag_ends_colon = False
                self._reset_html_attr_buf()
            else:
                if len(self.word_buf) < 64:
                    self.word_buf += ch.lower()
                else:
                    self.word_boundary_ok = False
            return

        if self.html_tag_state == "after_attr_name":
            if ch in _HTML_WS_CHARS:
                pass
            elif ch == "=":
                self.html_oracle_attr = self.pending_html_attr
                self.html_tag_state = "before_attr_val"
                self._reset_html_attr_buf()
            elif ch == "/":
                self.html_tag_state = "before_attr"
                self._reset_html_attr_buf()
            elif ch == ">":
                self.html_tag_state = "none"
                self.html_tag_ends_colon = False
                self._reset_html_attr_buf()
            else:
                self.html_tag_state = "attr_name"
                self.word_buf = ch.lower()
                self.word_boundary_ok = True
                self.pending_html_attr = ""
            return

        if self.html_tag_state == "before_attr_val":
            if ch in _HTML_WS_CHARS:
                pass
            elif ch == '"':
                self.html_tag_state = "attr_val_dq"
            elif ch == "'":
                self.html_tag_state = "attr_val_sq"
            elif ch == ">":
                self.html_tag_state = "none"
                self.html_tag_ends_colon = False
                self.html_oracle_attr = ""
            else:
                self.html_tag_state = "attr_val_unquoted"
            return

        if self.html_tag_state == "attr_val_dq":
            if ch == '"':
                self.html_tag_state = "before_attr"
                self.html_oracle_attr = ""
            return

        if self.html_tag_state == "attr_val_sq":
            if ch == "'":
                self.html_tag_state = "before_attr"
                self.html_oracle_attr = ""
            return

        if self.html_tag_state == "attr_val_unquoted":
            if ch in _HTML_WS_CHARS:
                self.html_tag_state = "before_attr"
                self.html_oracle_attr = ""
            elif ch == ">":
                self.html_tag_state = "none"
                self.html_tag_ends_colon = False
                self.html_oracle_attr = ""
            return

    def _advance_md_ref(self, ch: str) -> bool:
        """Advance orthogonal Markdown reference-label state; return True when `]:` completes."""
        if self.md_ref_state == "after_bracket":
            if ch == ":":
                self._reset_md_ref()
                self.at_line_start = False
                return True
            self._reset_md_ref()

        if self.md_ref_state == "in_label":
            restarted_label = False
            if self.at_line_start and not self.md_ref_escaped:
                restarted_label = self._advance_line_prefix(ch)
            if restarted_label:
                self.md_ref_state = "in_label"
                self.md_ref_label_len = 0
                self.md_ref_label_has_non_ws = False
                self.md_ref_label_nl_run = 0
                self.md_ref_escaped = False
            elif self.md_ref_escaped:
                self.md_ref_escaped = False
                if ch == "\n":
                    self.md_ref_label_nl_run += 1
                    self.md_ref_label_len += 1
                    if self.md_ref_label_nl_run >= 2 or self.md_ref_label_len > _MD_REF_LABEL_MAX_LEN:
                        self._reset_md_ref()
                    self._reset_line_start()
                elif ch == "\r":
                    pass
                else:
                    self.md_ref_label_len += 1
                    if ch not in " \t":
                        self.md_ref_label_has_non_ws = True
                        self.md_ref_label_nl_run = 0
                    if self.md_ref_label_len > _MD_REF_LABEL_MAX_LEN:
                        self._reset_md_ref()
            elif ch == "\\":
                self.md_ref_escaped = True
                self.md_ref_label_len += 1
                self.md_ref_label_has_non_ws = True
                self.md_ref_label_nl_run = 0
                if self.md_ref_label_len > _MD_REF_LABEL_MAX_LEN:
                    self._reset_md_ref()
            elif ch == "]":
                if self.md_ref_label_len > 0 and self.md_ref_label_has_non_ws:
                    self.md_ref_state = "after_bracket"
                    self.md_ref_label_nl_run = 0
                    self.md_ref_escaped = False
                else:
                    self._reset_md_ref()
            elif ch == "[":
                self._reset_md_ref()
            elif ch == "\n":
                self.md_ref_label_nl_run += 1
                self.md_ref_label_len += 1
                if self.md_ref_label_nl_run >= 2 or self.md_ref_label_len > _MD_REF_LABEL_MAX_LEN:
                    self._reset_md_ref()
                self._reset_line_start()
            elif ch == "\r":
                pass
            else:
                self.md_ref_label_len += 1
                if ch not in " \t" and not (
                    ch == ">" and self.md_ref_label_nl_run == 1 and self.at_line_start
                ):
                    self.md_ref_label_has_non_ws = True
                    self.md_ref_label_nl_run = 0
                if self.md_ref_label_len > _MD_REF_LABEL_MAX_LEN:
                    self._reset_md_ref()
            return False

        if self.at_line_start:
            if self._advance_line_prefix(ch):
                self.md_ref_state = "in_label"
                self.md_ref_label_len = 0
                self.md_ref_label_has_non_ws = False
                self.md_ref_label_nl_run = 0
                self.md_ref_escaped = False
            return False

        if ch == "\n":
            self._reset_line_start()
        return False

    def _enter_url_sink(self, open_delim: str) -> None:
        self.sink = "url"
        self.url_paren_depth = 0
        self.url_bracket_depth = 0
        self.url_open_delim = open_delim if open_delim in ('"', "'", "`", "<", "(", "[") else ""
        self.url_angle_depth = 1 if self.url_open_delim == "<" else 0
        self.url_escaped = False

    def peek_active_sink(self) -> str | None:
        """Pure read-only check of whether the current position is inside any active oracle sink."""
        if self._in_html_oracle_attr():
            return f"html_{self.html_oracle_attr or 'attr'}"
        if self.sink == "none":
            return None
        if self.sink in ("url", "url_proto_rel_pending"):
            return "url"
        if self.sink == "md_target":
            return "markdown_link"
        if self.sink in ("md_ref_pre_target", "md_ref_target", "md_ref_angle_target"):
            return "markdown_ref_link"
        return None

    def allows_local_file_uri_rewrite(self) -> bool:
        """Return True ONLY when rewriting a local `file:///` or `file://localhost/` URI is safe.

        Permitted strictly:
        1. Outside all sinks (`peek_active_sink() is None`), OR
        2. At the exact start of a non-image Markdown inline link target (`md_target` with
           `not md_is_image` and either `not md_seen_non_ws` or directly after opening `<`), OR
        3. At the exact start of a Markdown reference definition target (`md_ref_pre_target`, or
           `md_ref_angle_target` directly after opening `<`).
        NEVER permitted inside HTML fetch attributes, URLs, protocol-relative URLs, or images.
        """
        if self._in_html_oracle_attr():
            return False
        if self.sink == "none":
            return True
        if self.sink == "md_target":
            return (not self.md_is_image) and (
                (not self.md_seen_non_ws) or self.md_angle_just_opened
            )
        if self.sink == "md_ref_pre_target":
            return True
        if self.sink == "md_ref_angle_target":
            return self.md_angle_just_opened
        return False

    def active_sink_for_token(self) -> str | None:
        """Return canonical sink label if a mask token at the current position must stay literal."""
        if self._in_html_oracle_attr():
            if self.html_tag_state == "before_attr_val":
                self.html_tag_state = "attr_val_unquoted"
            return f"html_{self.html_oracle_attr or 'attr'}"
        if self.sink == "none":
            return None
        if self.sink == "url_proto_rel_pending":
            self._enter_url_sink(self.url_open_delim)
            return "url"
        if self.sink == "url":
            return "url"
        if self.sink == "md_target":
            self.md_seen_non_ws = True
            self.md_angle_just_opened = False
            self.md_newline_run = 0
            return "markdown_link"
        if self.sink == "md_ref_pre_target":
            self.sink = "md_ref_target"
            return "markdown_ref_link"
        if self.sink in ("md_ref_target", "md_ref_angle_target"):
            self.md_angle_just_opened = False
            return "markdown_ref_link"
        return None

    def consume_token(self, emitted_text: str) -> None:
        """Advance auxiliary state past a matched mask token without letting `<`/`>` alter sinks."""
        self.at_line_start = False
        self.lead_spaces = 0
        self.line_prefix_state = "indent"
        self.ol_digit_count = 0
        self.md_escaped = False
        self.md_bracket_escaped = False
        self.md_blank_nl_run = 0
        self.url_escaped = False
        if self.sink == "md_target":
            self.md_seen_non_ws = True
            self.md_angle_just_opened = False
            self.md_newline_run = 0
        elif self.sink == "md_ref_pre_target":
            self.sink = "md_ref_target"
            self.md_angle_just_opened = False
        elif self.sink == "md_ref_angle_target":
            self.md_angle_just_opened = False
        if self.md_ref_state == "in_label":
            self.md_ref_label_len = min(
                _MD_REF_LABEL_MAX_LEN,
                self.md_ref_label_len + max(1, len(emitted_text)),
            )
            self.md_ref_label_has_non_ws = True
            self.md_ref_label_nl_run = 0
            self.md_ref_escaped = False
        else:
            self._reset_md_ref()
        if self.html_tag_state == "tag_open":
            self.html_tag_state = "none"
            self.html_tag_ends_colon = False
        elif self.html_tag_state == "before_attr":
            self.html_tag_state = "attr_name"
            self.word_buf = ""
            self.word_boundary_ok = False
            self.pending_html_attr = ""
        elif self.html_tag_state in ("attr_name", "after_attr_name"):
            self._reset_html_attr_buf()
            self.word_boundary_ok = False
        elif self.html_tag_state == "before_attr_val":
            self.html_tag_state = "attr_val_unquoted"
        self.tail = (self.tail + "\x00")[-_SINK_TAIL_LEN:]
        if emitted_text:
            self.prev_ch = emitted_text[-1]

    def _exit_sink(self) -> None:
        self.sink = "none"
        self.url_paren_depth = 0
        self.url_bracket_depth = 0
        self.url_angle_depth = 0
        self.url_open_delim = ""
        self.url_escaped = False
        self.md_paren_depth = 0
        self.md_angle_open = False
        self.md_angle_just_opened = False
        self.md_is_image = False
        self.md_seen_non_ws = False
        self.md_newline_run = 0
        self.md_escaped = False
        self.md_ref_newlines = 0

    def _advance_md_brackets(self, ch: str, prev: str) -> None:
        """Track open `[` vs `![` brackets in O(1) memory to distinguish links from images."""
        if prev == "]" and ch != "(":
            self.md_last_closed_is_image = True
        if ch == "\n":
            self.md_blank_nl_run += 1
            self.md_bracket_escaped = False
            if self.md_blank_nl_run >= 2:
                self.md_bracket_depth = 0
                self.md_bracket_img_mask = 0
                self.md_last_closed_is_image = True
            return
        if ch not in " \t\r":
            self.md_blank_nl_run = 0
        if self.md_bracket_escaped:
            self.md_bracket_escaped = False
            return
        if ch == "\\":
            self.md_bracket_escaped = True
            return
        if ch == "[":
            is_img = prev == "!"
            if self.md_bracket_depth < 60:
                bit = 1 << self.md_bracket_depth
                if is_img:
                    self.md_bracket_img_mask |= bit
                else:
                    self.md_bracket_img_mask &= ~bit
            self.md_bracket_depth += 1
        elif ch == "]":
            if self.md_bracket_depth > 0:
                self.md_bracket_depth -= 1
                if self.md_bracket_depth < 60:
                    self.md_last_closed_is_image = bool(
                        self.md_bracket_img_mask & (1 << self.md_bracket_depth)
                    )
                else:
                    self.md_last_closed_is_image = True
            else:
                self.md_last_closed_is_image = True

    def feed_char(self, ch: str) -> None:
        """Advance sink-context state machine for one non-token character."""
        prev = self.prev_ch
        new_tail = (self.tail + ch)[-_SINK_TAIL_LEN:]

        # 1. Orthogonal HTML start-tag & oracle fetch-attribute state machine.
        self._advance_html_tag(ch)
        in_html_oracle = self._in_html_oracle_attr()

        # 2. Orthogonal CommonMark line-prefix & reference-label state machine.
        md_ref_colon = self._advance_md_ref(ch)

        # 3. Non-HTML sinks (URLs, Markdown inline targets, Markdown reference link targets).
        if self.sink == "url_proto_rel_pending":
            if ch not in _DOUBLE_SLASH_ABORT_CHARS:
                self._enter_url_sink(self.url_open_delim)
                # Fall through directly into `self.sink == "url"` to process `ch`.
            else:
                self._exit_sink()
                # Fall through directly into `self.sink == "none"` to process `ch`.

        if md_ref_colon and not in_html_oracle:
            self._exit_sink()
            self.sink = "md_ref_pre_target"
            self.md_ref_newlines = 0
            self.tail = new_tail
            self.prev_ch = ch
            return

        if self.sink == "md_target":
            if ch == "\n":
                self.md_angle_open = False
                self.md_angle_just_opened = False
                self.md_escaped = False
                self.md_newline_run += 1
                if self.md_newline_run >= 2:
                    self._exit_sink()
            elif ch == "\r":
                self.md_escaped = False
                self.md_angle_just_opened = False
            else:
                if ch not in " \t":
                    self.md_newline_run = 0
                if self.md_escaped:
                    self.md_escaped = False
                    self.md_angle_just_opened = False
                    if ch not in " \t":
                        self.md_seen_non_ws = True
                elif ch == "\\":
                    self.md_escaped = True
                    self.md_seen_non_ws = True
                    self.md_angle_just_opened = False
                elif self.md_angle_open:
                    self.md_angle_just_opened = False
                    if ch == ">":
                        self.md_angle_open = False
                elif not self.md_seen_non_ws:
                    if ch in " \t":
                        pass
                    elif ch == "<":
                        self.md_angle_open = True
                        self.md_seen_non_ws = True
                        self.md_angle_just_opened = True
                    elif ch == ")":
                        self.md_paren_depth -= 1
                        if self.md_paren_depth <= 0:
                            self._exit_sink()
                    elif ch == "(":
                        self.md_seen_non_ws = True
                        self.md_paren_depth += 1
                    else:
                        self.md_seen_non_ws = True
                else:
                    self.md_angle_just_opened = False
                    if ch == "(":
                        self.md_paren_depth += 1
                    elif ch == ")":
                        self.md_paren_depth -= 1
                        if self.md_paren_depth <= 0:
                            self._exit_sink()
            self.tail = new_tail
            self.prev_ch = ch
            return

        if self.sink == "md_ref_pre_target":
            if ch in " \t\r" or (self.md_ref_newlines == 1 and ch == ">"):
                pass
            elif ch == "\n":
                self.md_ref_newlines += 1
                if self.md_ref_newlines > 1:
                    self._exit_sink()
            elif ch == "<":
                self.sink = "md_ref_angle_target"
                self.md_escaped = False
                self.md_angle_just_opened = True
            else:
                self.sink = "md_ref_target"
            self.tail = new_tail
            self.prev_ch = ch
            return

        if self.sink == "md_ref_angle_target":
            self.md_angle_just_opened = False
            if ch == "\n":
                self._exit_sink()
            elif self.md_escaped:
                self.md_escaped = False
            elif ch == "\\":
                self.md_escaped = True
            elif ch == ">":
                self._exit_sink()
            self.tail = new_tail
            self.prev_ch = ch
            return

        if self.sink == "md_ref_target":
            if ch in " \t\r\n":
                self._exit_sink()
            self.tail = new_tail
            self.prev_ch = ch
            return

        if self.sink == "url":
            if ch in _URL_WHITESPACE_CHARS:
                self._exit_sink()
            elif self.url_open_delim in ('"', "'", "`"):
                if self.url_escaped:
                    self.url_escaped = False
                elif ch == "\\" and self.url_open_delim in ('"', "'"):
                    self.url_escaped = True
                elif ch == self.url_open_delim:
                    self._exit_sink()
            elif self.url_open_delim == "<":
                if ch == "<":
                    self.url_angle_depth += 1
                elif ch == ">":
                    self.url_angle_depth -= 1
                    if self.url_angle_depth <= 0:
                        self._exit_sink()
            elif self.url_open_delim == "(":
                if ch == "(":
                    self.url_paren_depth += 1
                elif ch == ")":
                    if self.url_paren_depth > 0:
                        self.url_paren_depth -= 1
                    else:
                        self._exit_sink()
            elif self.url_open_delim == "[":
                if ch == "[":
                    self.url_bracket_depth += 1
                elif ch == "]":
                    if self.url_bracket_depth > 0:
                        self.url_bracket_depth -= 1
                    else:
                        self._exit_sink()
            self.tail = new_tail
            self.prev_ch = ch
            return

        # --- self.sink == "none" ---
        if not in_html_oracle:
            # 1. Markdown inline link/image target `](...)` (including `[label](<target>)`).
            if prev == "]" and ch == "(":
                self.sink = "md_target"
                self.md_paren_depth = 1
                self.md_angle_open = False
                self.md_angle_just_opened = False
                self.md_is_image = self.md_last_closed_is_image
                self.md_last_closed_is_image = True
                self.md_seen_non_ws = False
                self.md_newline_run = 0
                self.md_escaped = False
                self.md_bracket_escaped = False
                self.tail = new_tail
                self.prev_ch = ch
                return

            self._advance_md_brackets(ch, prev)

            # 2. Generalized URI schemes (`[a-z][a-z0-9+.-]*://`), WHATWG single-slash/backslash
            #    special schemes (`https?:[/\\]`, `ftp:[/\\]`, `wss?:[/\\]`, `file:[/\\]`),
            #    non-authority schemes, and protocol-relative `//`.
            m_scheme = _AUTHORITY_SCHEME_TAIL_RE.search(new_tail)
            if m_scheme is None:
                m_scheme = _WHATWG_SPECIAL_SCHEME_TAIL_RE.search(new_tail)
            if m_scheme is None:
                m_scheme = _NON_AUTHORITY_SCHEME_TAIL_RE.search(new_tail)
            if m_scheme is not None:
                b_idx = m_scheme.start(1) - 1
                b_ch = new_tail[b_idx] if b_idx >= 0 else ""
                self._enter_url_sink(b_ch)
            elif ch == "/" and prev == "/":
                before_slash = self.tail[-2] if len(self.tail) >= 2 else ""
                if not before_slash or before_slash in _DOUBLE_SLASH_PRE_CHARS:
                    self.sink = "url_proto_rel_pending"
                    self.url_open_delim = (
                        before_slash if before_slash in ('"', "'", "`", "<", "(", "[") else ""
                    )

        self.tail = new_tail
        self.prev_ch = ch


class StreamRehydrator:
    """Incremental exact-match streaming re-hydrator with Trie-based bounded holdback.

    Buffers ambiguous prefix tails across chunk boundaries so tokens split as
    ``"<<PER"`` + ``"SON_a7f2c1_1>>"`` at any character boundary are always
    re-hydrated cleanly without mid-stream partial flushes or quadratic prefix memory.

    Enforces Rehydration Oracle defense across arbitrary chunk splits: placeholders
    inside URLs, Markdown link/image targets (including reference link definitions),
    and HTML `href=`/`src=`/`action=`/`formaction=` attributes are left un-restored
    with structured warnings recorded.
    """

    def __init__(
        self,
        vault: SessionVault,
        *,
        max_holdback_chars: int = DEFAULT_MAX_HOLDBACK_CHARS,
        exclude_masks: Iterable[str] = (),
        on_oracle_block: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        if max_holdback_chars < 1:
            raise ValueError("max_holdback_chars must be >= 1.")
        self._session_id = vault.session_id
        with vault._lock:
            excluded = set(exclude_masks)
            self._mask_to_real: dict[str, str] = {
                k: v for k, v in vault._mask_to_real.items() if k and k not in excluded
            }
        self._max_key_len = max((len(k) for k in self._mask_to_real), default=0)
        # Dynamically size holdback to guarantee ANY registered mask fits cleanly.
        self.max_holdback_chars = max(max_holdback_chars, self._max_key_len)

        # Build compact O(sum(len(mask))) Trie over all active masks.
        root = _MaskTrieNode()
        for key in self._mask_to_real:
            needs_left_bound = _needs_word_boundary(key) and _is_word_char(key[0])
            node = root
            for ch in key:
                if needs_left_bound:
                    node.has_boundary_desc = True
                else:
                    node.has_non_boundary_desc = True
                nxt = node.children.get(ch)
                if nxt is None:
                    nxt = _MaskTrieNode()
                    node.children[ch] = nxt
                node = nxt
            node.key = key
        self._trie_root = root

        self._buf: str = ""
        self._prev_char: str = ""
        self._finished: bool = False
        self._aborted: bool = False
        self._sink_tracker = _RehydrationSinkTracker()
        self._rehydration_oracle_blocked_count: int = 0
        self._rehydration_warnings: list[dict[str, Any]] = []
        self._on_oracle_block = on_oracle_block

    @property
    def session_id(self) -> str:
        return self._session_id

    @property
    def finished(self) -> bool:
        return self._finished

    @property
    def aborted(self) -> bool:
        return self._aborted

    @property
    def pending_buffer_len(self) -> int:
        return len(self._buf)

    @property
    def rehydration_oracle_blocked_count(self) -> int:
        return self._rehydration_oracle_blocked_count

    @property
    def rehydration_warnings(self) -> tuple[dict[str, Any], ...]:
        return tuple(dict(w) for w in self._rehydration_warnings)

    def _record_oracle_block(self, sink: str, token: str) -> None:
        self._rehydration_oracle_blocked_count += 1
        warning: dict[str, Any] = {
            "code": "rehydration_oracle_blocked",
            "sink": sink,
            "token": token,
            "message": f"Blocked rehydration of placeholder {token} inside dangerous {sink} sink.",
        }
        if len(self._rehydration_warnings) < _MAX_REHYDRATION_WARNINGS:
            self._rehydration_warnings.append(warning)
        if self._on_oracle_block is not None:
            self._on_oracle_block(dict(warning))

    def _left_boundary_ok(self, key: str, prev_ch: str) -> bool:
        if not _needs_word_boundary(key):
            return True
        if _is_word_char(key[0]) and _is_word_char(prev_ch):
            return False
        return True

    def _right_boundary_ok(self, key: str, next_ch: str) -> bool:
        if not _needs_word_boundary(key):
            return True
        if _is_word_char(key[-1]) and _is_word_char(next_ch):
            return False
        return True

    @staticmethod
    def _has_left_valid_extension(node: _MaskTrieNode, first_ch: str, prev_ch: str) -> bool:
        if not node.children:
            return False
        if _is_word_char(first_ch) and _is_word_char(prev_ch):
            return node.has_non_boundary_desc
        return node.has_boundary_desc or node.has_non_boundary_desc

    def _scan(self, *, eof: bool) -> str:
        buf = self._buf
        n = len(buf)
        if not buf or not self._mask_to_real:
            if buf:
                self._prev_char = buf[-1]
            self._buf = ""
            return buf

        root = self._trie_root
        tracker = self._sink_tracker
        out: list[str] = []
        i = 0
        prev_ch = self._prev_char

        while i < n:
            ch = buf[i]
            node = root.children.get(ch)
            if node is None:
                out.append(ch)
                tracker.feed_char(ch)
                prev_ch = ch
                i += 1
                continue

            # Single-pass Trie walk from `i`: finds longest valid match and checks whether
            # more incoming characters could still extend a valid mask candidate.
            j = i + 1
            longest_match: str | None = None
            hold_for_right_boundary = False

            while True:
                if node.key is not None and self._left_boundary_ok(node.key, prev_ch):
                    if j == n:
                        if not eof and _needs_word_boundary(node.key) and _is_word_char(node.key[-1]):
                            hold_for_right_boundary = True
                        else:
                            longest_match = node.key
                    elif self._right_boundary_ok(node.key, buf[j]):
                        longest_match = node.key

                if j == n:
                    break
                nxt = node.children.get(buf[j])
                if nxt is None:
                    break
                node = nxt
                j += 1

            # Never flush a partial mask candidate mid-stream while more chunks could complete it.
            if not eof and j == n:
                if hold_for_right_boundary or self._has_left_valid_extension(node, ch, prev_ch):
                    break

            if longest_match is not None:
                active_sink = tracker.active_sink_for_token()
                if active_sink is not None:
                    self._record_oracle_block(active_sink, longest_match)
                    out.append(longest_match)
                    tracker.consume_token(longest_match)
                    prev_ch = longest_match[-1]
                else:
                    replacement = self._mask_to_real[longest_match]
                    out.append(replacement)
                    tracker.consume_token(replacement)
                    if replacement:
                        prev_ch = replacement[-1]
                i += len(longest_match)
                continue

            out.append(ch)
            tracker.feed_char(ch)
            prev_ch = ch
            i += 1

        self._buf = buf[i:]
        self._prev_char = prev_ch
        return "".join(out)

    def feed(self, chunk: str) -> str:
        """Consume the next stream chunk and return all safely re-hydrated output."""
        if self._aborted:
            raise AirlockError("Cannot feed an aborted StreamRehydrator.")
        if self._finished:
            raise AirlockError("Cannot feed a finished StreamRehydrator.")
        if not chunk:
            return ""
        self._buf += chunk
        return self._scan(eof=False)

    def finish(self) -> str:
        """Complete stream re-hydration cleanly at EOF without dropping or corrupting text."""
        if self._aborted:
            return ""
        if self._finished:
            return ""
        emitted = self._scan(eof=True)
        self._buf = ""
        self._finished = True
        return emitted

    def flush(self) -> str:
        """Alias for ``finish()`` for streaming callers."""
        return self.finish()

    def finish_ok(self) -> str:
        """Alias for ``finish()`` matching the v2 architecture spec."""
        return self.finish()

    def abort(self) -> None:
        """Discard and zeroize any unverified buffered tail on stream error or disconnect."""
        self._buf = ""
        self._aborted = True
        self._finished = True


# ---------------------------------------------------------------------------
# Bidirectional Airlock Session
# ---------------------------------------------------------------------------


class AirlockSession:
    """Per-session isolated bidirectional Airlock encoder and streaming re-hydrator."""

    def __init__(
        self,
        session_id: str,
        *,
        mode: AirlockMode = "typed_token",
        config: AirlockConfig | None = None,
        detector: EntityDetector | None = None,
        vault: SessionVault | None = None,
        token_id_mode: TokenIdMode | None = None,
        max_vault_entries: int | None = None,
    ) -> None:
        if config is None:
            config = AirlockConfig(
                mode=mode,
                token_id_mode=token_id_mode or "random_opaque",
                max_vault_entries=max_vault_entries,
            )
        else:
            mode = config.mode
            if token_id_mode is not None or max_vault_entries is not None:
                config = _dc_replace(
                    config,
                    token_id_mode=token_id_mode if token_id_mode is not None else config.token_id_mode,
                    max_vault_entries=(
                        max_vault_entries if max_vault_entries is not None else config.max_vault_entries
                    ),
                )
        self.config = config
        self.session_id = session_id
        self.mode: AirlockMode = config.mode
        self.vault = vault or SessionVault(
            session_id,
            mode=self.mode,
            token_id_mode=config.token_id_mode,
            max_entries=config.max_vault_entries,
        )
        if self.vault.session_id != session_id:
            raise AirlockSecurityError("Vault session_id must match AirlockSession session_id.")
        self._custom_detector: bool = detector is not None
        self._heuristic_detector = HeuristicEntityDetector(
            enable_person_scorer=config.enable_person_scorer,
            enable_encoded_scanner=config.enable_encoded_scanner,
            extra_known_names=config.extra_known_names,
            extra_known_orgs=config.extra_known_orgs,
        )
        if detector is not None:
            self.detector: EntityDetector = detector
        elif config.newmean_pii_enabled and _is_newmean_pii_available():
            self.detector = CompositeEntityDetector(
                [self._heuristic_detector, NewmeanPiiSpanDetector()]
            )
        else:
            self.detector = self._heuristic_detector
        self._lock = threading.RLock()
        # Incremental exact-token index over `self.vault.real_to_mask` so multi-thousand-entry
        # persistent project vaults stay O(|text|) instead of O(|vault| * |text|).
        self._vault_indexed_keys: set[str] = set()
        self._vault_eviction_epoch: int = -1
        self._vault_word_index: dict[str, list[str]] = {}
        self._vault_fallback_entries: list[str] = []
        self._vault_pat_cache: dict[str, re.Pattern[str]] = {}
        # Cached lazy `KnownPiiIndex` over `self.vault` + config seeded entities (zero staleness).
        self._enc_base_index: KnownPiiIndex | None = None
        self._enc_base_vault_ref: SessionVault | None = None
        self._enc_base_eviction_epoch: int = -1
        self._enc_base_mutation_epoch: int = -1
        self._enc_base_vault_len: int = -1
        self._enc_base_config_key: tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]] | None = None
        self._enc_base_vault_labels: dict[str, str] = {}
        self._rehydration_oracle_blocked_count: int = 0
        self._rehydration_warnings: list[dict[str, Any]] = []

    @property
    def rehydration_oracle_blocked_count(self) -> int:
        with self._lock:
            return self._rehydration_oracle_blocked_count

    @property
    def rehydration_warnings(self) -> tuple[dict[str, Any], ...]:
        with self._lock:
            return tuple(dict(w) for w in self._rehydration_warnings)

    def _on_rehydration_oracle_block(self, warning: dict[str, Any]) -> None:
        with self._lock:
            self._rehydration_oracle_blocked_count += 1
            if len(self._rehydration_warnings) < _MAX_REHYDRATION_WARNINGS:
                self._rehydration_warnings.append(dict(warning))

    def _is_allowed_vault_entry(self, real_val: str, label: str) -> bool:
        if is_valid_vault_entry(real_val, label):
            return True
        if real_val.islower() and label in {"PERSON", "ORG"}:
            allowed_pool = (
                self.config.extra_known_names
                if label == "PERSON"
                else self.config.extra_known_orgs
            )
            if allowed_pool and real_val.casefold() in {x.casefold() for x in allowed_pool}:
                return is_valid_vault_entry(real_val.title(), label)
        return False

    def _can_vault_span(self, sp: EntitySpan) -> bool:
        if self._is_allowed_vault_entry(sp.text, sp.label):
            return True
        if (
            sp.source in ("seeded_org", "known_entity")
            and sp.label in {"PERSON", "ORG", "LOC"}
            and sp.text.islower()
            and is_valid_vault_entry(sp.text.title(), sp.label)
        ):
            return True
        return False

    def _sync_vault_token_index(self) -> None:
        with self._lock:
            with self.vault._lock:
                eviction_epoch = self.vault._eviction_epoch
                r2m_keys = tuple(self.vault._real_to_mask.keys())
                r2l_snapshot = dict(self.vault._real_to_label)
            if (
                self._vault_eviction_epoch == eviction_epoch
                and len(self._vault_indexed_keys) == len(r2m_keys)
            ):
                return
            if (
                self._vault_eviction_epoch != eviction_epoch
                or len(r2m_keys) < len(self._vault_indexed_keys)
            ):
                self._vault_indexed_keys.clear()
                self._vault_word_index.clear()
                self._vault_fallback_entries.clear()
                self._vault_pat_cache.clear()
                self._vault_eviction_epoch = eviction_epoch
            for real_val in r2m_keys:
                if real_val in self._vault_indexed_keys:
                    continue
                self._vault_indexed_keys.add(real_val)
                label = r2l_snapshot.get(real_val)
                if label is None or not self._is_allowed_vault_entry(real_val, label):
                    continue
                words = re.findall(r"\w{2,}", real_val)
                if words:
                    # Index by longest word token (most selective anchor); exact match still checked.
                    anchor = max(words, key=len)
                    self._vault_word_index.setdefault(anchor, []).append(real_val)
                else:
                    self._vault_fallback_entries.append(real_val)

    def _find_known_vault_spans(self, text: str) -> list[EntitySpan]:
        """Match any real entity values already bound in THIS session's vault."""
        if not text or not self.vault.size:
            return []
        nul_ranges, nul_starts = _build_nul_sentinel_ranges(text)
        text_words = set(re.findall(r"\w{2,}", text))
        compiled_candidates: list[tuple[str, re.Pattern[str]]] = []
        with self._lock:
            self._sync_vault_token_index()
            candidates: list[str] = []
            if self._vault_word_index:
                for w in text_words:
                    bucket = self._vault_word_index.get(w)
                    if bucket:
                        for rv in bucket:
                            if rv in text:
                                candidates.append(rv)
            for rv in self._vault_fallback_entries:
                if rv in text:
                    candidates.append(rv)
            if not candidates:
                return []
            with self.vault._lock:
                r2l = dict(self.vault._real_to_label)
            for real_val in sorted(set(candidates), key=len, reverse=True):
                label = r2l.get(real_val)
                if label is None or not self._is_allowed_vault_entry(real_val, label):
                    continue
                pat = self._vault_pat_cache.get(real_val)
                if pat is None:
                    if real_val[0].isalnum() and real_val[-1].isalnum():
                        pat = re.compile(rf"(?<!\w){re.escape(real_val)}(?!\w)")
                    else:
                        pat = re.compile(re.escape(real_val))
                    self._vault_pat_cache[real_val] = pat
                compiled_candidates.append((label, pat))
        spans: list[EntitySpan] = []
        for label, pat in compiled_candidates:
            for m in pat.finditer(text):
                if nul_ranges and _overlaps_any_range(m.start(), m.end(), nul_ranges, nul_starts):
                    continue
                spans.append(
                    EntitySpan(
                        start=m.start(),
                        end=m.end(),
                        label=label,
                        text=m.group(0),
                        source="session_vault",
                        confidence=1.0,
                    )
                )
        return spans

    def _collect_encoded_known_pii(
        self,
        *,
        extra_spans: Sequence[EntitySpan] = (),
        known_entities: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
    ) -> list[tuple[str, str]]:
        """Collect vaulted, seeded, and turn-detected real values (len >= 6) for encoded scanning."""
        disabled_labels = set(self.config.disabled_mask_labels)
        pairs: list[tuple[str, str]] = []
        with self.vault._lock:
            for real_val, lbl in self.vault._real_to_label.items():
                if len(real_val) >= 6 and lbl not in {"DATE", "AMOUNT"} and is_valid_vault_entry(real_val, lbl):
                    pairs.append((real_val, lbl))
        for sp in extra_spans:
            if (
                len(sp.text) >= 6
                and sp.label not in {"DATE", "AMOUNT"}
                and not sp.source.startswith("encoded_scanner:")
                and (sp.label not in disabled_labels or sp.label in _HARD_LOCKED_MASK_LABELS)
            ):
                pairs.append((sp.text, sp.label))
        if "PERSON" not in disabled_labels:
            for name in self.config.extra_known_names:
                if len(name) >= 6:
                    pairs.append((name, "PERSON"))
        if "ORG" not in disabled_labels:
            for org in self.config.extra_known_orgs:
                if len(org) >= 6:
                    pairs.append((org, "ORG"))
        if known_entities:
            items = (
                list(known_entities.items())
                if isinstance(known_entities, Mapping)
                else list(known_entities)
            )
            for raw_val, raw_lbl in items:
                if isinstance(raw_val, str) and len(raw_val.strip()) >= 6:
                    lbl = str(raw_lbl or "SECRET").strip().upper()
                    if lbl not in {"DATE", "AMOUNT"} and (
                        lbl not in disabled_labels or lbl in _HARD_LOCKED_MASK_LABELS
                    ):
                        pairs.append((raw_val.strip(), lbl))
        return pairs

    def _get_base_encoded_known_pii_index(self) -> tuple[KnownPiiIndex | None, dict[str, str]]:
        """Return cached `(base_index, vault_real_to_label_snapshot)` synced with `self.vault` + `self.config`."""
        cfg = self.config
        config_key = (
            cfg.disabled_mask_labels,
            cfg.extra_known_names,
            cfg.extra_known_orgs,
        )
        with self._lock:
            vault = self.vault
            with vault._lock:
                eviction_epoch = vault._eviction_epoch
                mutation_epoch = vault._mutation_epoch
                vault_len = len(vault._real_to_label)
                if (
                    self._enc_base_vault_ref is vault
                    and self._enc_base_eviction_epoch == eviction_epoch
                    and self._enc_base_mutation_epoch == mutation_epoch
                    and self._enc_base_vault_len == vault_len
                    and self._enc_base_config_key == config_key
                ):
                    return self._enc_base_index, self._enc_base_vault_labels
                r2l_snapshot = dict(vault._real_to_label)

            disabled_labels = set(cfg.disabled_mask_labels)
            ranked: list[tuple[str, str, int]] = []
            for real_val, lbl in r2l_snapshot.items():
                if len(real_val) >= 6 and lbl not in {"DATE", "AMOUNT"} and is_valid_vault_entry(real_val, lbl):
                    ranked.append((real_val, lbl, 0))
            if "PERSON" not in disabled_labels:
                for name in cfg.extra_known_names:
                    if len(name) >= 6:
                        ranked.append((name, "PERSON", 2))
            if "ORG" not in disabled_labels:
                for org in cfg.extra_known_orgs:
                    if len(org) >= 6:
                        ranked.append((org, "ORG", 2))

            base_index = KnownPiiIndex._from_ranked(tuple(ranked)) if ranked else None
            self._enc_base_index = base_index
            self._enc_base_vault_ref = vault
            self._enc_base_eviction_epoch = eviction_epoch
            self._enc_base_mutation_epoch = mutation_epoch
            self._enc_base_vault_len = vault_len
            self._enc_base_config_key = config_key
            self._enc_base_vault_labels = r2l_snapshot
            return base_index, r2l_snapshot

    def _get_encoded_known_pii_index(
        self,
        *,
        extra_spans: Sequence[EntitySpan] = (),
        known_entities: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
    ) -> KnownPiiIndex | None:
        """Return a reusable `KnownPiiIndex` combining cached vault/seeded base + per-call extras."""
        base_index, vault_labels = self._get_base_encoded_known_pii_index()
        if not extra_spans and not known_entities:
            return base_index
        disabled_labels = set(self.config.disabled_mask_labels)
        overlay: list[tuple[str, str, int]] = []
        for sp in extra_spans:
            if (
                len(sp.text) >= 6
                and sp.label not in {"DATE", "AMOUNT"}
                and not sp.source.startswith("encoded_scanner:")
                and (sp.label not in disabled_labels or sp.label in _HARD_LOCKED_MASK_LABELS)
            ):
                existing_lbl = vault_labels.get(sp.text)
                if existing_lbl is not None and existing_lbl not in {"DATE", "AMOUNT"}:
                    continue
                overlay.append((sp.text, sp.label, 1))
        if known_entities:
            items = (
                list(known_entities.items())
                if isinstance(known_entities, Mapping)
                else list(known_entities)
            )
            for raw_val, raw_lbl in items:
                if isinstance(raw_val, str) and len(raw_val.strip()) >= 6:
                    cleaned_val = raw_val.strip()
                    lbl = str(raw_lbl or "SECRET").strip().upper()
                    if lbl not in {"DATE", "AMOUNT"} and (
                        lbl not in disabled_labels or lbl in _HARD_LOCKED_MASK_LABELS
                    ):
                        existing_lbl = vault_labels.get(cleaned_val)
                        if existing_lbl is not None and existing_lbl not in {"DATE", "AMOUNT"}:
                            continue
                        overlay.append((cleaned_val, lbl, 3))
        if not overlay:
            return base_index
        return KnownPiiIndex._from_ranked(tuple(overlay), base=base_index)

    def get_newmean_detector(self) -> NewmeanPiiSpanDetector | None:
        """Return the active `NewmeanPiiSpanDetector` for this session when enabled and available."""
        if not self.config.newmean_pii_enabled:
            return None
        if (
            not self._custom_detector
            and isinstance(self.detector, HeuristicEntityDetector)
            and _is_newmean_pii_available()
        ):
            self.detector = CompositeEntityDetector(
                [self._heuristic_detector, NewmeanPiiSpanDetector()]
            )
        return _find_newmean_detector(self.detector)

    def mask(
        self,
        text: str,
        *,
        known_entities: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
        domain: str | None = None,
        preserve_code_syntax: bool | None = None,
        precomputed_ner_spans: Sequence[EntitySpan] | None = None,
    ) -> MaskResult:
        """Mask outbound text into session-scoped typed tokens."""
        del domain
        eff_code = self.config.preserve_code_syntax if preserve_code_syntax is None else bool(preserve_code_syntax)
        disabled_labels = set(self.config.disabled_mask_labels)
        allow_dates = "DATE" not in disabled_labels
        allow_amounts = "AMOUNT" not in disabled_labels
        allow_persons = "PERSON" not in disabled_labels
        validated_precomputed = (
            _validate_precomputed_ner_spans(text, precomputed_ner_spans)
            if precomputed_ner_spans is not None
            else None
        )

        if (
            not self._custom_detector
            and self.config.newmean_pii_enabled
            and isinstance(self.detector, HeuristicEntityDetector)
            and _is_newmean_pii_available()
        ):
            self.detector = CompositeEntityDetector(
                [self._heuristic_detector, NewmeanPiiSpanDetector()]
            )

        if isinstance(self.detector, CompositeEntityDetector):
            detected = self.detector.detect(
                text,
                known_entities=known_entities,
                enable_date_detection=allow_dates,
                enable_amount_detection=allow_amounts,
                preserve_code_syntax=eff_code,
                enable_person_detection=allow_persons,
                extra_known_names=self.config.extra_known_names,
                extra_known_orgs=self.config.extra_known_orgs,
                enable_encoded_scanner=False,
                enable_newmean_pii=self.config.newmean_pii_enabled,
                precomputed_ner_spans=(
                    validated_precomputed if self.config.newmean_pii_enabled else None
                ),
            )
        elif isinstance(self.detector, HeuristicEntityDetector):
            detected = self.detector.detect(
                text,
                known_entities=known_entities,
                enable_date_detection=allow_dates,
                enable_amount_detection=allow_amounts,
                preserve_code_syntax=eff_code,
                enable_person_detection=allow_persons,
                extra_known_names=self.config.extra_known_names,
                extra_known_orgs=self.config.extra_known_orgs,
                enable_encoded_scanner=False,
            )
            if validated_precomputed is not None and self.config.newmean_pii_enabled:
                detected = _resolve_overlapping_spans(
                    [
                        *detected,
                        *_filter_precomputed_ner_spans(
                            validated_precomputed,
                            enable_date_detection=allow_dates,
                            enable_amount_detection=allow_amounts,
                            enable_person_detection=allow_persons,
                        ),
                    ]
                )
        elif isinstance(self.detector, NewmeanPiiSpanDetector) and not self.config.newmean_pii_enabled:
            detected = self._heuristic_detector.detect(
                text,
                known_entities=known_entities,
                enable_date_detection=allow_dates,
                enable_amount_detection=allow_amounts,
                preserve_code_syntax=eff_code,
                enable_person_detection=allow_persons,
                extra_known_names=self.config.extra_known_names,
                extra_known_orgs=self.config.extra_known_orgs,
                enable_encoded_scanner=False,
            )
        elif isinstance(self.detector, NewmeanPiiSpanDetector) and validated_precomputed is not None:
            detected = _resolve_overlapping_spans(
                _filter_precomputed_ner_spans(
                    validated_precomputed,
                    enable_date_detection=allow_dates,
                    enable_amount_detection=allow_amounts,
                    enable_person_detection=allow_persons,
                )
            )
        else:
            if isinstance(self.detector, (NewmeanPiiSpanDetector, GlinerSpanDetector)):
                detected = self.detector.detect(
                    text,
                    known_entities=known_entities,
                    enable_date_detection=allow_dates,
                    enable_amount_detection=allow_amounts,
                    preserve_code_syntax=eff_code,
                )
            else:
                detected = self.detector.detect(
                    text,
                    known_entities=known_entities,
                    enable_date_detection=allow_dates,
                    enable_amount_detection=allow_amounts,
                )
            if validated_precomputed is not None and self.config.newmean_pii_enabled:
                detected = _resolve_overlapping_spans(
                    [
                        *detected,
                        *_filter_precomputed_ner_spans(
                            validated_precomputed,
                            enable_date_detection=allow_dates,
                            enable_amount_detection=allow_amounts,
                            enable_person_detection=allow_persons,
                        ),
                    ]
                )
        vault_spans = self._find_known_vault_spans(text)
        merged = _resolve_overlapping_spans([*detected, *vault_spans])

        # Propagate newly detected entities across all occurrences within the same text
        # so an entity detected once via context (e.g. "from Utrecht") is also masked
        # in later unanchored mentions (e.g. "Utrecht apartment").
        code_mask = compute_code_mask(text) if eff_code else None
        nul_ranges, nul_starts = _build_nul_sentinel_ranges(text)
        seeded_org_code_mask: bytearray | None = None
        propagated: list[EntitySpan] = []
        seen_prop: set[tuple[str, str]] = set()
        merged_exact_bounds: set[tuple[int, int]] = {(sp.start, sp.end) for sp in merged}
        text_len = len(text)
        for sp in merged:
            if sp.label in {"DATE", "AMOUNT"} or len(sp.text) < 4:
                continue
            if sp.label not in _HARD_LOCKED_MASK_LABELS and not self._can_vault_span(sp):
                continue
            key = (sp.text, sp.label)
            if key in seen_prop:
                continue
            seen_prop.add(key)
            needle = sp.text
            n_len = len(needle)
            need_left_bound = needle[0].isalnum() or needle[0] == "_"
            need_right_bound = needle[-1].isalnum() or needle[-1] == "_"
            pos = 0
            while True:
                idx = text.find(needle, pos)
                if idx == -1:
                    break
                end = idx + n_len
                pos = end
                if (idx, end) in merged_exact_bounds:
                    continue
                if nul_ranges and _overlaps_any_range(idx, end, nul_ranges, nul_starts):
                    pos = idx + 1
                    continue
                if (need_left_bound and idx > 0 and _is_word_char(text[idx - 1])) or (
                    need_right_bound and end < text_len and _is_word_char(text[end])
                ):
                    pos = idx + 1
                    continue
                if (
                    code_mask is not None
                    and sp.label in {"PERSON", "ORG", "LOC"}
                    and any(code_mask[idx:end])
                ):
                    continue
                if sp.source == "seeded_org":
                    if seeded_org_code_mask is None:
                        seeded_org_code_mask = code_mask if code_mask is not None else compute_code_mask(text)
                    if _is_org_code_or_identifier_context(
                        text,
                        idx,
                        end,
                        seeded_org_code_mask,
                        is_single_word=(" " not in needle),
                    ):
                        continue
                propagated.append(
                    EntitySpan(
                        start=idx,
                        end=end,
                        label=sp.label,
                        text=needle,
                        source="same_turn_propagation",
                        confidence=sp.confidence,
                    )
                )
        if propagated:
            merged = _resolve_overlapping_spans([*merged, *propagated])

        # Pure-stdlib encoded-secret & encoded vaulted/seeded PII scanner (Base64/Hex/dumps/arrays).
        if self.config.enable_encoded_scanner and text:
            enc_known = self._get_encoded_known_pii_index(
                extra_spans=merged,
                known_entities=known_entities,
            )
            encoded_hits = scan_encoded_secrets(text, known_pii_values=enc_known)
            if encoded_hits:
                encoded_spans: list[EntitySpan] = []
                for hit in encoded_hits:
                    eff_label = "SECRET" if hit.is_hard_secret else hit.label
                    if eff_label not in _ENTITY_PRIORITY or (
                        eff_label in disabled_labels and eff_label not in _HARD_LOCKED_MASK_LABELS
                    ):
                        eff_label = "SECRET"
                    encoded_spans.append(
                        EntitySpan(
                            start=hit.start,
                            end=hit.end,
                            label=eff_label,
                            text=text[hit.start : hit.end],
                            source=f"encoded_scanner:{hit.encoding}",
                            confidence=1.0,
                        )
                    )
                merged = _resolve_overlapping_spans([*merged, *encoded_spans])

        # Enforce explicit user entity policies, vault hygiene, and BSN/SSN measurement-adjacency guard.
        # Deterministic / hard-locked / non-ML spans MUST NEVER drop to plaintext: if they cannot
        # enter the vault, they fail closed via permanent redaction below.
        perm_labels = set(self.config.permanent_strip_labels)
        filtered: list[EntitySpan] = []
        for sp in merged:
            if sp.label in disabled_labels and sp.label not in _HARD_LOCKED_MASK_LABELS:
                continue
            if (
                sp.label == "NATIONAL_ID"
                and sp.source not in ("known_entity", "redactor_labeled")
                and _is_clinical_or_measurement_adjacent(text, sp.start, sp.end)
            ):
                continue
            is_never_drop = (
                sp.label in _HARD_LOCKED_MASK_LABELS
                or sp.label in perm_labels
                or sp.source in _DETERMINISTIC_NEVER_DROP_SOURCES
                or sp.source.startswith("encoded_scanner:")
            )
            if not is_never_drop and not self._can_vault_span(sp):
                continue
            filtered.append(sp)

        parts: list[str] = []
        counts: dict[str, int] = {}
        perm_counts: dict[str, int] = {}
        last = 0
        with self.vault.pin_active_turn():
            for sp in filtered:
                parts.append(text[last : sp.start])
                if sp.label == "SECRET" and self.config.hard_redact_secrets:
                    replacement = "[SECRET_REDACTED]"
                    perm_counts["SECRET"] = perm_counts.get("SECRET", 0) + 1
                elif sp.label in perm_labels:
                    replacement = f"[{sp.label}_REDACTED]"
                    perm_counts[sp.label] = perm_counts.get(sp.label, 0) + 1
                elif not self._can_vault_span(sp):
                    replacement = "[SECRET_REDACTED]" if sp.label == "SECRET" else f"[{sp.label}_REDACTED]"
                    perm_counts[sp.label] = perm_counts.get(sp.label, 0) + 1
                else:
                    replacement = self.vault.get_or_create(sp.text, sp.label)
                parts.append(replacement)
                counts[sp.label] = counts.get(sp.label, 0) + 1
                last = sp.end
            parts.append(text[last:])
            masked_text = "".join(parts)

            # Defense-in-depth: independent redactor + percent-decoded URL secret leak guard.
            if self.config.strict_outbound_leak_check:
                if eff_code == self.config.preserve_code_syntax:
                    self.verify_no_outbound_leaks(masked_text, filtered)
                else:
                    self.verify_no_outbound_leaks(masked_text, filtered, preserve_code_syntax=eff_code)

        return MaskResult(
            masked_text=masked_text,
            session_id=self.session_id,
            mode=self.mode,
            entity_counts=counts,
            spans=tuple(filtered),
            permanent_counts=perm_counts,
        )

    def mask_existing(self, text: str) -> str:
        """Replace only already-bound vault entities in `text` (used for mock simulation)."""
        if not text or not self.vault.size:
            return text
        spans = _resolve_overlapping_spans(self._find_known_vault_spans(text))
        if not spans:
            return text
        r2m = self.vault.real_to_mask
        out: list[str] = []
        last = 0
        for sp in spans:
            out.append(text[last : sp.start])
            out.append(r2m.get(sp.text, sp.text))
            last = sp.end
        out.append(text[last:])
        return "".join(out)

    def _neutralize_minted_masks_for_audit(self, masked_text: str) -> str:
        """Replace ONLY this session's minted masks with inert placeholders for independent audit."""
        audit = masked_text
        with self.vault._lock:
            r2l = dict(self.vault._real_to_label)
            m2r = dict(self.vault._mask_to_real)
        if m2r:
            # Neutralize ALL 11 entity mask labels to short (<12-char) URL-safe placeholders so
            # angle brackets/spaces never truncate URL scans AND `<word> <placeholder>` (e.g.
            # `Basic Books:` -> `Basic SYN_LOC:`) never false-triggers `_AUTH_HEADER_RE`.
            label_replacements = {
                "SECRET": "[SECRET_REDACTED]",
                "EMAIL": "SYN_MAIL",
                "PHONE": "SYN_PHONE",
                "IBAN": "SYN_IBAN",
                "CARD": "SYN_CARD",
                "NATIONAL_ID": "SYN_ID",
                "PERSON": "SYN_PER",
                "ORG": "SYN_ORG",
                "LOC": "SYN_LOC",
                "DATE": "SYN_DATE",
                "AMOUNT": "SYN_AMT",
            }
            def _sub_typed_mask(m: re.Match[str]) -> str:
                tok = m.group(0)
                real_val = m2r.get(tok)
                if real_val is None:
                    return tok
                lbl = r2l.get(real_val, "")
                return label_replacements.get(lbl, tok)

            audit = TYPED_TOKEN_RE.sub(_sub_typed_mask, audit)

        # In URLs, neutralize ONLY userinfo/query/fragment params whose ENTIRE value was already
        # replaced by `[SECRET_REDACTED]` (leaving any unmasked sensitive param intact for detection).
        def _clean_sanitized_url(m: re.Match[str]) -> str:
            raw_url = m.group(0)
            url_body = _trim_balanced_url(raw_url)
            trailing = raw_url[len(url_body) :]
            cleaned = re.sub(
                r"^(https?://)\[SECRET_REDACTED\]@",
                r"\1[AUTH_REDACTED]@",
                url_body,
                flags=re.IGNORECASE,
            )
            cleaned = re.sub(
                r"([?&#;])([^=&#;\s]+)=\[SECRET_REDACTED\](?=[&#;]|$)",
                r"\1sanitized=ok",
                cleaned,
            )
            return cleaned + trailing

        audit = _URL_RE.sub(_clean_sanitized_url, audit)

        # Avoid false-positives from measurement-adjacent 9-digit numbers
        # (never bypassing labeled BSNs or standalone non-measurement numbers).
        if _BSN_STANDALONE_RE.search(audit):
            labeled_bsn_spans = [(m.start(), m.end()) for m in _BSN_LABELED_RE.finditer(audit)]

            def _neutralize_measurement_num(m: re.Match[str]) -> str:
                s, e = m.start(1), m.end(1)
                if any(ls < e and s < le for ls, le in labeled_bsn_spans):
                    return m.group(0)
                if _is_clinical_or_measurement_adjacent(audit, s, e):
                    return "MEASUREMENT_NUM"
                return m.group(0)

            audit = _BSN_STANDALONE_RE.sub(_neutralize_measurement_num, audit)

        return audit

    def verify_no_outbound_leaks(
        self,
        masked_text: str,
        masked_spans: Sequence[EntitySpan] = (),
        *,
        preserve_code_syntax: bool | None = None,
    ) -> None:
        """Fail closed if ANY raw secret, auth URL, percent-encoded token, or structured PII survived."""
        eff_code = self.config.preserve_code_syntax if preserve_code_syntax is None else bool(preserve_code_syntax)
        disabled_labels = set(self.config.disabled_mask_labels)
        # 1. Confirm no already-detected non-DATE/non-AMOUNT entity literal survived verbatim.
        #    Hard-floor secrets/IDs/emails use strict raw substring checks; natural-language
        #    word-bounded entities (PERSON/ORG/LOC and bare digit-only PHONE) use word boundaries
        #    matching `mask()` propagation so `"Part"` inside `"Partner"` or `"0123456789"` inside
        #    `"0123456789abcdef"` does not false-trigger while any standalone survival blocks fail-closed.
        code_mask = compute_code_mask(masked_text) if eff_code else None
        seeded_org_code_mask: bytearray | None = None
        checked_literals: set[tuple[str, str]] = set()
        for sp in masked_spans:
            if len(sp.text) < 4:
                continue
            if sp.label in {"DATE", "AMOUNT"}:
                continue
            if sp.label in disabled_labels and sp.label not in _HARD_LOCKED_MASK_LABELS:
                continue
            lit_key = (sp.text, sp.label)
            if lit_key in checked_literals:
                continue
            checked_literals.add(lit_key)
            if sp.text not in masked_text:
                continue
            if sp.label == "EMAIL":
                if "@" not in sp.text and sp.text[0].isalnum() and sp.text[-1].isalnum():
                    # Match the exact word-boundary semantics used by `mask()` propagation and
                    # encoded-token scanning so legacy non-@ tokens (e.g. `"calendar"` inside
                    # `"calendars"`) never false-trigger; real `@`-containing EMAIL spans ALWAYS
                    # use strict raw substring matching so suffixes like `.md`, `.py`, `-note`,
                    # `-2026` fail closed.
                    left_b = r"(?<!\w)" if (sp.text[0].isalnum() or sp.text[0] == "_") else ""
                    right_b = r"(?!\w)" if (sp.text[-1].isalnum() or sp.text[-1] == "_") else ""
                    if not re.search(f"{left_b}{re.escape(sp.text)}{right_b}", masked_text):
                        continue
            elif sp.label in {"PERSON", "ORG", "LOC", "PHONE"} and (
                (sp.text[0].isalnum() and sp.text[-1].isalnum())
                or sp.source == "seeded_org"
            ):
                left_b = r"(?<!\w)" if (sp.text[0].isalnum() or sp.text[0] == "_") else ""
                right_b = r"(?!\w)" if (sp.text[-1].isalnum() or sp.text[-1] == "_") else ""
                matches = list(re.finditer(f"{left_b}{re.escape(sp.text)}{right_b}", masked_text))
                if not matches:
                    continue
                if (
                    code_mask is not None
                    and sp.label in {"PERSON", "ORG", "LOC"}
                    and all(any(code_mask[m.start() : m.end()]) for m in matches)
                ):
                    continue
                if sp.source == "seeded_org":
                    if seeded_org_code_mask is None:
                        seeded_org_code_mask = code_mask if code_mask is not None else compute_code_mask(masked_text)
                    if all(
                        _is_org_code_or_identifier_context(
                            masked_text,
                            m.start(),
                            m.end(),
                            seeded_org_code_mask,
                            is_single_word=(" " not in sp.text),
                        )
                        for m in matches
                    ):
                        continue
            elif (
                code_mask is not None
                and sp.label in {"PERSON", "ORG", "LOC"}
                and all(
                    any(code_mask[m.start() : m.end()])
                    for m in re.finditer(re.escape(sp.text), masked_text)
                )
            ):
                continue
            if sp.label == "SECRET" and sp.text.isdigit() and len(sp.text) <= 8:
                if not re.search(rf"(?<!\d){re.escape(sp.text)}(?!\d)", masked_text):
                    continue
            raise AirlockSecurityError(
                f"Outbound leak check failed: an entity of type {sp.label} survived masking."
            )

        # 2. Independent structured PII/secret scan via redactor.py + prefixed labeled-secret parity.
        #    Locked categories (SECRET, IBAN, NATIONAL_ID, CARD, auth URLs) are ALWAYS enforced.
        audit_text = self._neutralize_minted_masks_for_audit(masked_text)
        audit_for_redactor = audit_text
        if "EMAIL" in disabled_labels:
            audit_for_redactor = _EMAIL_RE.sub("SAFE_ALLOWED_MAIL", audit_for_redactor)
        if "PHONE" in disabled_labels:
            audit_for_redactor = _PHONE_INTL_RE.sub("SAFE_ALLOWED_PHONE", audit_for_redactor)
            audit_for_redactor = _PHONE_DOMESTIC_RE.sub("SAFE_ALLOWED_PHONE", audit_for_redactor)
        redacted = redact_pii_and_secrets(
            audit_for_redactor,
            preserve_emails=frozenset(),
            enable_encoded_scanner=self.config.enable_encoded_scanner,
            preserve_code_syntax=eff_code,
        )
        if redacted != audit_for_redactor:
            raise AirlockSecurityError(
                "Outbound leak check failed: independent redactor detected surviving structured PII, "
                "auth URL, or secret in outbound payload."
            )
        if _detect_labeled_secret_spans(audit_text, preserve_code_syntax=eff_code):
            raise AirlockSecurityError(
                "Outbound leak check failed: surviving labeled secret assignment detected in outbound payload."
            )
        enc_known_audit = (
            self._get_encoded_known_pii_index(extra_spans=masked_spans)
            if self.config.enable_encoded_scanner
            else None
        )
        if self.config.enable_encoded_scanner:
            if scan_encoded_secrets(audit_text, known_pii_values=enc_known_audit):
                raise AirlockSecurityError(
                    "Outbound leak check failed: encoded secret or protected entity survived masking."
                )

        # 3. Independent percent-decoded URL and encoded-token secret scan (balanced-paren aware).
        for _u_start, _u_end, url_str in _iter_url_spans(audit_text):
            if _detect_url_secret_spans(
                url_str,
                enable_encoded_scanner=self.config.enable_encoded_scanner,
                known_pii_values=enc_known_audit,
            ):
                raise AirlockSecurityError(
                    "Outbound leak check failed: surviving sensitive URL credential or query token detected."
                )
            decoded_url = _unquote_deep(urllib.parse.unquote_plus(url_str))
            decoded_url_keep_plus = _unquote_deep(url_str)
            if (
                _has_provider_secret(decoded_url)
                or _PEM_RE.search(decoded_url)
                or _has_unescaped_userinfo(decoded_url)
            ):
                raise AirlockSecurityError(
                    "Outbound leak check failed: percent-encoded provider secret or nested credential survived inside URL."
                )
            if (
                redact_pii_and_secrets(
                    decoded_url,
                    preserve_emails=frozenset(),
                    enable_encoded_scanner=self.config.enable_encoded_scanner,
                )
                != decoded_url
            ):
                raise AirlockSecurityError(
                    "Outbound leak check failed: percent-decoded URL contains surviving secret or PII."
                )
            if self.config.enable_encoded_scanner and (
                scan_encoded_secrets(decoded_url, known_pii_values=enc_known_audit)
                or (
                    decoded_url_keep_plus != decoded_url
                    and scan_encoded_secrets(
                        decoded_url_keep_plus,
                        known_pii_values=enc_known_audit,
                    )
                )
            ):
                raise AirlockSecurityError(
                    "Outbound leak check failed: percent-decoded URL contains surviving encoded secret or protected entity."
                )

        for m in _PCT_TOKEN_RE.finditer(audit_text):
            raw_tok = m.group(0).rstrip(".,;:!?")
            if not raw_tok or raw_tok.lower().startswith(("http://", "https://")):
                continue
            dec_tok = _unquote_deep(raw_tok)
            if _has_provider_secret(dec_tok) or _PEM_RE.search(dec_tok):
                raise AirlockSecurityError(
                    "Outbound leak check failed: percent-encoded secret token survived masking."
                )

    def new_stream_rehydrator(self) -> StreamRehydrator:
        """Create a fresh ``StreamRehydrator`` bound strictly to this session's vault."""
        return StreamRehydrator(
            self.vault,
            max_holdback_chars=self.config.max_holdback_chars,
            on_oracle_block=self._on_rehydration_oracle_block,
        )

    def rehydrate(self, text: str) -> str:
        """Re-hydrate a complete masked response using ONLY this session's isolated vault."""
        if not text or not self.vault.size:
            return text
        rehydrator = self.new_stream_rehydrator()
        return rehydrator.feed(text) + rehydrator.finish()

    def rehydrate_stream(self, chunks: Iterable[str]) -> Iterator[str]:
        """Yield incrementally re-hydrated chunks for an iterable stream."""
        rehydrator = self.new_stream_rehydrator()
        for chunk in chunks:
            emitted = rehydrator.feed(chunk)
            if emitted:
                yield emitted
        tail = rehydrator.finish()
        if tail:
            yield tail


# ---------------------------------------------------------------------------
# Irreversible Hard-Floor Redaction & Custom Strip Terms
# ---------------------------------------------------------------------------

_PROTECTED_SEGMENT_RE = re.compile(
    r"<<[A-Z_]+_[0-9a-f]+_\d+>>|\[[A-Z0-9_]*REDACTED[A-Z0-9_]*\]"
)
_REDACTED_PLACEHOLDER_RE = re.compile(r"^\[[A-Z0-9_]+_REDACTED(?:_\d+)?\]$")
_URL_USERINFO_SCHEME_RE = re.compile(r"^(https?://)([^/?#@]+)@", re.IGNORECASE)


def _sanitize_query_or_fragment_kv(blob: str) -> tuple[str, bool]:
    """Sanitize raw query/fragment key=value pairs without altering non-secret params."""
    if not blob:
        return blob, False
    changed = False
    tokens = re.split(r"([&;])", blob)
    rebuilt: list[str] = []
    for idx, part in enumerate(tokens):
        if idx % 2 == 1:
            rebuilt.append(part)
            continue
        if "=" in part:
            raw_k, raw_v = part.split("=", 1)
            k_dec = _unquote_deep(urllib.parse.unquote_plus(raw_k), passes=2)
            v_dec = _unquote_deep(urllib.parse.unquote_plus(raw_v), passes=2)
            if (
                raw_v
                and not _REDACTED_PLACEHOLDER_RE.fullmatch(raw_v)
                and v_dec.strip().lower() not in _NON_SECRET_WORDS
            ):
                if _is_sensitive_query_param(k_dec):
                    rebuilt.append("[AUTH_REDACTED]")
                    changed = True
                    continue
                if _has_nested_sensitive_url_secret(v_dec) or matches_secret_when_unquoted(raw_v):
                    rebuilt.append(f"{raw_k}=[SECRET_REDACTED]")
                    changed = True
                    continue
        elif part and not _REDACTED_PLACEHOLDER_RE.fullmatch(part) and matches_secret_when_unquoted(part):
            rebuilt.append("[SECRET_REDACTED]")
            changed = True
            continue
        rebuilt.append(part)
    return "".join(rebuilt), changed


def _sanitize_url_secrets(text: str, counts: dict[str, int]) -> str:
    def _repl_url(m: re.Match[str]) -> str:
        raw_full = m.group(0)
        url_body = _trim_balanced_url(raw_full)
        trailing = raw_full[len(url_body) :]
        changed = False

        ui = _URL_USERINFO_SCHEME_RE.match(url_body)
        had_userinfo = bool(ui and ui.group(2) != "[AUTH_REDACTED]")
        parse_target = f"{ui.group(1)}{url_body[ui.end():]}" if had_userinfo and ui else url_body

        try:
            parsed = urllib.parse.urlsplit(parse_target)
        except ValueError:
            updated = url_body
            if had_userinfo and ui:
                updated = f"{ui.group(1)}[AUTH_REDACTED]@{url_body[ui.end():]}"
                changed = True
            pieces = re.split(r"([/?&#;=])", updated)
            out_pieces: list[str] = []
            for idx, piece in enumerate(pieces):
                if idx % 2 == 0 and piece and matches_secret_when_unquoted(piece):
                    out_pieces.append("[SECRET_REDACTED]")
                    changed = True
                else:
                    out_pieces.append(piece)
            updated = "".join(out_pieces)
            if _has_provider_secret(_unquote_deep(updated, passes=2)):
                updated = "[SECRET_REDACTED]"
                changed = True
            if changed:
                counts["SECRET"] = counts.get("SECRET", 0) + 1
            return updated + trailing

        netloc = f"[AUTH_REDACTED]@{parsed.netloc}" if had_userinfo else parsed.netloc
        if had_userinfo:
            changed = True

        raw_path = parsed.path
        if raw_path:
            path_segs = raw_path.split("/")
            new_segs: list[str] = []
            for seg in path_segs:
                if seg and not _REDACTED_PLACEHOLDER_RE.fullmatch(seg) and matches_secret_when_unquoted(seg):
                    new_segs.append("[SECRET_REDACTED]")
                    changed = True
                else:
                    new_segs.append(seg)
            new_path = "/".join(new_segs)
        else:
            new_path = raw_path

        base_url = f"{parsed.scheme}://{netloc}{new_path}"
        if _has_provider_secret(_unquote_deep(base_url, passes=2)):
            base_url = "[SECRET_REDACTED]"
            changed = True

        new_query = parsed.query
        if new_query:
            new_query, q_changed = _sanitize_query_or_fragment_kv(new_query)
            if q_changed:
                changed = True

        new_frag = parsed.fragment
        if new_frag:
            if "?" in new_frag:
                frag_head, frag_q = new_frag.split("?", 1)
                head_segs = frag_head.split("/")
                new_head_segs: list[str] = []
                for seg in head_segs:
                    if seg and not _REDACTED_PLACEHOLDER_RE.fullmatch(seg) and matches_secret_when_unquoted(seg):
                        new_head_segs.append("[SECRET_REDACTED]")
                        changed = True
                    else:
                        new_head_segs.append(seg)
                clean_frag_q, fq_changed = _sanitize_query_or_fragment_kv(frag_q)
                if fq_changed:
                    changed = True
                new_frag = f"{'/'.join(new_head_segs)}?{clean_frag_q}"
            else:
                new_frag, f_changed = _sanitize_query_or_fragment_kv(new_frag)
                if f_changed:
                    changed = True
            if matches_secret_when_unquoted(new_frag):
                new_frag = "[SECRET_REDACTED]"
                changed = True

        q_part = f"?{new_query}" if new_query else ""
        f_part = f"#{new_frag}" if new_frag else ""
        updated = f"{base_url}{q_part}{f_part}"

        if changed:
            counts["SECRET"] = counts.get("SECRET", 0) + 1
        return updated + trailing

    return _URL_RE.sub(_repl_url, text)


def hard_redact_irreversible(text: str) -> tuple[str, dict[str, int]]:
    """Permanently remove raw secrets, IBANs, BSNs/SSNs, cards, and local file paths.

    Runs BEFORE `AirlockSession.mask()` so these items never leave the machine and
    never enter the reversible session restore vault.
    """
    if not text:
        return text, {}

    counts: dict[str, int] = {}

    def _bump(cat: str, n: int = 1) -> None:
        if n > 0:
            counts[cat] = counts.get(cat, 0) + n

    out = text

    # 1. PEM private keys (complete blocks first, then truncated chunk tails).
    out, n = _PEM_COMPLETE_RE.subn("[SECRET_REDACTED]", out)
    _bump("SECRET", n)
    out, n = _PEM_TRUNCATED_RE.subn("[SECRET_REDACTED]", out)
    _bump("SECRET", n)

    # 2. Sensitive URL userinfo, path segments, query/fragment tokens (including percent-encoded).
    out = _sanitize_url_secrets(out, counts)

    # 3. Standalone percent-encoded provider secrets outside URLs.
    def _repl_pct_secret(m: re.Match[str]) -> str:
        raw_full = m.group(0)
        raw_tok = raw_full.rstrip(".,;:!?")
        trailing = raw_full[len(raw_tok) :]
        if not raw_tok or raw_tok.lower().startswith(("http://", "https://")):
            return raw_full
        if matches_secret_when_unquoted(raw_tok):
            _bump("SECRET")
            return f"[SECRET_REDACTED]{trailing}"
        return raw_full

    out = _PCT_TOKEN_RE.sub(_repl_pct_secret, out)

    # 4. Provider secret tokens (API keys, PATs, Slack/GitHub/OpenAI/AWS/JWT, and unprefixed sk-).
    secret_spans = _router_iter_provider_secret_spans(out)
    if secret_spans:
        sec_parts: list[str] = []
        sec_pos = 0
        for s_start, s_end in secret_spans:
            sec_parts.append(out[sec_pos:s_start])
            sec_parts.append("[SECRET_REDACTED]")
            _bump("SECRET")
            sec_pos = s_end
        sec_parts.append(out[sec_pos:])
        out = "".join(sec_parts)

    # 5. Auth headers (`Bearer ...` / `Basic ...`) — remove whole header so Airlock never re-triggers.
    def _repl_auth(m: re.Match[str]) -> str:
        tok = m.group(1).rstrip(".")
        if len(tok) < 12 or _REDACTED_PLACEHOLDER_RE.fullmatch(tok):
            return m.group(0)
        if not (
            any(c.isdigit() for c in tok)
            or any(c in "._~+/=-" for c in tok)
            or (any(c.isupper() for c in tok) and any(c.islower() for c in tok))
        ):
            return m.group(0)
        _bump("SECRET")
        return "[AUTH_REDACTED]"

    out = _AUTH_HEADER_RE.sub(_repl_auth, out)

    # 6. Labeled secrets (`api_key: ...`, `password=...`).
    def _repl_labeled(m: re.Match[str]) -> str:
        quote = m.group(1) or ""
        val = m.group(2) if quote else m.group(4)
        start = m.start(2) if quote else m.start(4)
        end = m.end(2) if quote else m.end(4)
        if not quote and val:
            while val:
                if val[-1] in ".,;:":
                    val = val[:-1]
                    end -= 1
                elif val[-1] == ")" and val.count(")") > val.count("("):
                    val = val[:-1]
                    end -= 1
                else:
                    break
        if not val or len(val) < 6 or _REDACTED_PLACEHOLDER_RE.fullmatch(val) or val.lower() in _NON_SECRET_WORDS:
            return m.group(0)
        if not quote:
            key_name = out[m.start() : start].rstrip(" \t:=\"'")
            trailing_char = out[end] if end < len(out) else ""
            if is_non_secret_code_expr(
                key_name,
                val,
                trailing_char=trailing_char,
                preserve_code_syntax=False,
            ):
                return m.group(0)
            if len(val) < 8 and not _looks_like_secret_token(val):
                return m.group(0)
        _bump("SECRET")
        return "[SECRET_REDACTED]"

    out = _LABELED_SECRET_RE.sub(_repl_labeled, out)

    # 7-9. ISO 13616 IBANs, Luhn payment cards, Dutch BSNs (11-proef), and US SSNs.
    out = redact_hard_floor_financial_and_ids(out, counts)

    # 10. Local POSIX, tilde, file://, and Windows (both `\` and `/`) paths.
    out = redact_local_paths(out, counts, extra_closers=False)

    return out, counts


def _compile_custom_term_pattern(term: str) -> re.Pattern[str]:
    parts = term.split()
    core = r"\s+".join(re.escape(p) for p in parts) if len(parts) > 1 else re.escape(term)
    if len(term) < 3:
        left = r"(?<![A-Za-z0-9])" if term[0].isalnum() else ""
        right = r"(?![A-Za-z0-9])" if term[-1].isalnum() else ""
        return re.compile(f"{left}{core}{right}", re.IGNORECASE)
    return re.compile(core, re.IGNORECASE)


def _split_protected_segments(
    text: str,
    protected_tokens: Sequence[str] = (),
) -> list[tuple[bool, str]]:
    """Split `text` into `(is_protected, segment)` tuples protecting Airlock & redaction markers."""
    if not text:
        return []
    extra = [tok for tok in sorted(set(protected_tokens), key=len, reverse=True) if tok]
    if extra:
        pattern = re.compile(
            f"(?:{_PROTECTED_SEGMENT_RE.pattern}|{'|'.join(re.escape(t) for t in extra)})"
        )
    else:
        pattern = _PROTECTED_SEGMENT_RE
    segments: list[tuple[bool, str]] = []
    pos = 0
    for m in pattern.finditer(text):
        if m.start() > pos:
            segments.append((False, text[pos : m.start()]))
        segments.append((True, m.group(0)))
        pos = m.end()
    if pos < len(text):
        segments.append((False, text[pos:]))
    return segments


def normalize_custom_strip_terms(terms: Sequence[str]) -> tuple[str, ...]:
    """Normalize and case-insensitively deduplicate user-supplied strip terms."""
    seen: set[str] = set()
    cleaned: list[str] = []
    for raw in terms:
        if not isinstance(raw, str):
            continue
        item = raw.strip().strip("\"'`").strip()
        if not item:
            continue
        key = item.lower()
        if key not in seen:
            seen.add(key)
            cleaned.append(item)
    return tuple(cleaned)


def apply_custom_strip_terms(
    text: str,
    terms: Sequence[str],
    *,
    protected_tokens: Sequence[str] = (),
) -> tuple[str, tuple[str, ...], int]:
    """Case-insensitively redact user strip terms -> `[CUSTOM_REDACTED_N]` outside placeholders."""
    normalized = normalize_custom_strip_terms(terms)
    if not normalized or not text:
        return text, normalized, 0

    term_to_idx = {term: idx for idx, term in enumerate(normalized, start=1)}
    ordered = sorted(normalized, key=lambda t: (-len(t), term_to_idx[t]))
    out = text
    total_hits = 0
    for term in ordered:
        pat = _compile_custom_term_pattern(term)
        placeholder = f"[CUSTOM_REDACTED_{term_to_idx[term]}]"
        rebuilt: list[str] = []
        for is_protected, seg in _split_protected_segments(out, protected_tokens):
            if is_protected:
                rebuilt.append(seg)
            else:
                new_seg, n = pat.subn(placeholder, seg)
                total_hits += n
                rebuilt.append(new_seg)
        out = "".join(rebuilt)
    return out, normalized, total_hits


def _classify_airlock_security_reason(exc: Exception, outbound_text: str = "") -> str:
    """Map an `AirlockSecurityError` to a sanitized zero-PII reason code (`secret` or `entity_leak`)."""
    msg = str(exc or "").lower()
    if (
        "of type secret" in msg
        or "percent-encoded" in msg
        or "sensitive url" in msg
        or "credential" in msg
        or "query token" in msg
    ):
        return "secret"
    if outbound_text and (
        _has_provider_secret(outbound_text)
        or _PEM_COMPLETE_RE.search(outbound_text)
        or _PEM_TRUNCATED_RE.search(outbound_text)
        or _AUTH_HEADER_RE.search(outbound_text)
        or bool(_detect_labeled_secret_spans(outbound_text, preserve_code_syntax=False))
    ):
        return "secret"
    return "entity_leak"


__all__ = [
    "AirlockConfig",
    "AirlockError",
    "AirlockMode",
    "AirlockSecurityError",
    "AirlockSession",
    "CompositeEntityDetector",
    "DEFAULT_AIRLOCK_SYSTEM_PROMPT",
    "DEFAULT_MAX_HOLDBACK_CHARS",
    "ENTITY_TYPES",
    "EncodedSecretHit",
    "EncryptedVaultStore",
    "EntityDetector",
    "EntitySpan",
    "GlinerSpanDetector",
    "HeuristicEntityDetector",
    "MIN_VAULT_MAX_ENTRIES",
    "MIRROR_AEAD_MAGIC",
    "MaskResult",
    "NEWMEAN_MODEL_SIZES",
    "NewmeanModelSize",
    "NewmeanPiiSpanDetector",
    "OptionalDependencyError",
    "SESSION_HMAC_HEX_LENGTHS",
    "SessionVault",
    "StreamRehydrator",
    "TYPED_TOKEN_RE",
    "TokenIdMode",
    "VAULT_SCHEMA_VERSION",
    "apply_custom_strip_terms",
    "decrypt_aead_payload",
    "encrypt_aead_payload",
    "format_encoded_secret_fingerprint",
    "format_encoded_span_fingerprint",
    "hard_redact_irreversible",
    "has_local_path",
    "is_valid_vault_entry",
    "matches_secret_when_unquoted",
    "normalize_custom_strip_terms",
    "redact_encoded_secrets",
    "redact_hard_floor_financial_and_ids",
    "redact_local_paths",
    "redact_pii_and_secrets",
    "redact_unquoted_local_paths",
    "scan_encoded_secrets",
]
