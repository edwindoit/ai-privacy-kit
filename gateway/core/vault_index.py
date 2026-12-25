"""Tiered local vault indexer and hybrid retriever (Tiers 0 -> 1 -> 2, Python 3 stdlib only).

Implements a zero-dependency, fail-closed local retrieval stack:
- Safe incremental SQLite + FTS5 indexer (`VaultIndexer`) with strict `0700`/`0600`
  permissions, symlink/path-escape refusal, Obsidian frontmatter & `[[wikilink]]`
  parsing, heading-aware Markdown chunking, pluggable PDF extraction, and index-time
  sensitivity tagging (`SensitivityLevel`).
- Fail-closed local HTTP clients (`LocalEmbeddingClient`, `LocalRerankerClient`) bound
  strictly to loopback (or opt-in Tailscale CGNAT/ULA) via `validate_egress_url` and
  `build_safe_opener()` (no proxies, no redirects, bounded response reads, strict JSON).
- Tiered hybrid retriever (`TieredVaultRetriever`):
  - Tier 0: safe FTS5 BM25 + structural title/stem/initiative boost + 1-hop bidirectional
    Obsidian link graph expansion.
  - Tier 1: pure-Python `array('f')` cosine scan with `index_version`-invalidated memory
    cache + Reciprocal Rank Fusion (RRF), gracefully degrading when embeddings are absent
    or the local embedding endpoint is unreachable.
  - Tier 2: cross-encoder reranker (`bge-reranker-v2-m3` raw logit ordering + sigmoid
    calibration), gracefully degrading when disabled or unreachable.
"""

from __future__ import annotations

import array
import difflib
import hashlib
import heapq
import ipaddress
import json
import math
import operator
import os
import re
import socket
import sqlite3
import stat
import time
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol, Sequence, runtime_checkable

from .contracts import (
    ContractValidationError,
    CoreGatewayError,
    EgressBlockedError,
    RequestEnvelope,
    SensitivityLevel,
    normalize_sensitivity,
)
from .egress import build_safe_opener, validate_egress_url
from .router import (
    classify_sensitivity,
    has_sk_secret_token,
    has_valid_iban,
    is_valid_iban,
    iter_sk_secret_token_spans,
    iter_valid_iban_spans,
)
from .telemetry import open_parent_dir_nofollow, reject_symlinks


# ---------------------------------------------------------------------------
# Constants & Defaults
# ---------------------------------------------------------------------------

VAULT_INDEX_SCHEMA_VERSION = "vault_index.v1"
DEFAULT_EMBED_DIM = 256
MIN_EMBED_DIM = 32
DEFAULT_MAX_FILE_BYTES = 10 * 1024 * 1024
DEFAULT_MAX_PDF_CHARS = 250_000
DEFAULT_TARGET_CHUNK_CHARS = 1100
DEFAULT_MAX_CHUNK_CHARS = 1300
DEFAULT_CHUNK_OVERLAP_CHARS = 150
DEFAULT_MAX_RESPONSE_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_RERANK_DOC_CHARS = 1500
DEFAULT_HTTP_TIMEOUT_S = 30.0
MAX_KEY_FILE_BYTES = 4096
RRF_K = 60

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset({".md", ".txt", ".csv", ".json", ".pdf"})
_SKIP_DIR_NAMES: frozenset[str] = frozenset({".git", ".obsidian", "node_modules", "__pycache__"})
_MEDIA_EXTENSIONS: frozenset[str] = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp",
    ".mp3", ".mp4", ".wav", ".m4a", ".mov", ".avi", ".mkv", ".ogg",
    ".zip", ".tar", ".gz", ".7z", ".rar", ".dmg", ".bin", ".exe",
})

_STRICT_FOLDER_TOKENS: frozenset[str] = frozenset({
    "health", "medical", "clinical", "therapy", "diary", "journal",
    "private", "hr", "payroll", "tax", "taxes", "secrets", "secret", "credentials",
})
_STRICT_FILENAME_HARD_TOKENS: frozenset[str] = frozenset({
    "diary", "journal", "private", "payroll", "tax", "taxes",
    "secrets", "secret",
})
_STRICT_SECRET_BASENAMES: frozenset[str] = frozenset({
    ".env", ".envrc", ".npmrc", ".pypirc", ".netrc", ".htpasswd",
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
    "credentials.json", "secrets.json", "secrets.yaml", "secrets.yml", "secrets.toml",
})
_HIGH_FOLDER_TOKENS: frozenset[str] = frozenset({
    "finance", "financial", "salary", "salaries",
    "legal", "confidential", "banking", "accounting",
})
_MEDIUM_FOLDER_TOKENS: frozenset[str] = frozenset({
    "clients", "client", "customers", "customer", "meetings", "meeting",
    "people", "contacts", "projects", "work", "internal", "invoices",
    "planning", "governance", "initiatives", "energy", "reports",
})
_CURATED_FOLDER_SEGMENTS: frozenset[str] = frozenset({
    "initiatives", "energy", "knowledge", "goals", "reports",
})
_RAW_FOLDER_SEGMENTS: frozenset[str] = frozenset({"raw"})
_INACTIVE_DOC_STATUSES: frozenset[str] = frozenset({
    "done", "completed", "archive", "archived", "closed", "cancelled",
})
_ACTIONABLE_DOC_STATUSES: frozenset[str] = frozenset({
    "doing", "in progress", "to do", "todo", "active", "waiting", "blocked", "next", "open", "backlog",
})
_GENERIC_FUZZY_IGNORE: frozenset[str] = frozenset({
    "overview", "planning", "roadmap", "meeting", "meetings", "summary",
    "report", "reports", "tasks", "project", "projects", "notes", "update",
    "draft", "status", "review", "budget", "today", "weekly", "daily",
    "monthly", "index", "readme", "inbox", "archive", "general",
    "change", "create", "check", "email", "emails", "organize", "agenda",
    "staffing", "timeline", "action", "actions", "items",
})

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
_HARD_STRICT_SECRET_RE = re.compile(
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
    r"|\b\d{3}-\d{2}-\d{4}\b"
    r")"
)
_HARD_STRICT_BSN_RE = re.compile(
    r"\b(?:bsn|burgerservicenummer)\b[^0-9]{0,12}\d{9}\b",
    re.IGNORECASE,
)
_CARD_CANDIDATE_SIMPLE_RE = re.compile(
    r"(?<![A-Za-z0-9._/#-])((?:\d[ -]?){13,18}\d)(?![A-Za-z0-9_/-])"
)
_HARD_CLINICAL_BIOMARKER_OR_DOSAGE_RE = re.compile(
    r"(?:"
    r"\b(?:ferritin|hba1c|a1c|creatinine|egfr|anti-dsdna|insulin|"
    r"blood\s+panel|biopsy)\b"
    r"|\b\d+(?:[.,]\d+)?[ \t]*(?:mg/dl|mmol/l|mmol|mg|mcg|µg|ug|iu/ml|iu/l|"
    r"iu|u/l|ng/ml|pg/ml|g/dl|ml/min|meq/l|mmhg|spo2)\b"
    r")",
    re.IGNORECASE,
)
_CLINICAL_DOMAIN_TERM_RE = re.compile(
    r"\b(?:lab\s+results?|pathology|oncology|psychiatric)\b",
    re.IGNORECASE,
)
_B2B_HEALTH_IT_STRONG_RE = re.compile(
    r"\b(?:fhir|hl7|opentelemetry|api|endpoint|adapter|protocol|specification|specificatie|"
    r"schema|gateway|connector|platform|governance|architecture|architectuur|workflow|"
    r"standard|standards|integration|interoperability|infrastructure|deployment|"
    r"benchmark|dataset|pipeline|use\s+cases?|user\s+testing|system\s+boundary|"
    r"home\s+monitoring|interaction\s+patterns?|"
    r"afstemming|werkgroep(?:en)?|migratie|convergentie|"
    r"kader(?:s)?|pilots?|beproeving(?:en)?|beleid|"
    r"koppeling(?:en)?|informatiestandaard(?:en)?|gegevensuitwisseling|stelsel|"
    r"leverancier(?:s)?|beheer|implementatie(?:s)?|standaard|richtlijn|"
    r"nen[\s-]?\d{4}|npr[\s-]?\d{4}|iso[\s-]?\d{4,5})\b",
    re.IGNORECASE,
)
# Unambiguously personal/private Dutch body indicators (ALWAYS STRICT).
_STRICT_DUTCH_HARD_BODY_RE = re.compile(
    r"(?:"
    r"\b(?:bloedonderzoek|belastingaangifte|salarisstrook|loonstrook|"
    r"dagboek|paspoort|burgerservicenummer)\b"
    r"|\bmijn\s+(?:huisarts|ziekenhuis|diagnose|recept|bloedonderzoek|"
    r"uitslag(?:en)?|medicatie|therapie|belasting|salaris)\b"
    r")",
    re.IGNORECASE,
)
_STRICT_DUTCH_BLOOD_RE = re.compile(
    r"(?:\bbloedonderzoek\b|\bmijn\s+bloedonderzoek\b)",
    re.IGNORECASE,
)
_STRICT_DUTCH_CLINICAL_RE = re.compile(
    r"\bmijn\s+(?:huisarts|ziekenhuis|diagnose|recept|uitslag(?:en)?|medicatie|therapie)\b",
    re.IGNORECASE,
)
_STRICT_DUTCH_TAX_RE = re.compile(
    r"(?:\b(?:belastingaangifte|salarisstrook|loonstrook)\b|\bmijn\s+(?:belasting|salaris)\b)",
    re.IGNORECASE,
)
_STRICT_DUTCH_NATIONAL_ID_RE = re.compile(r"\bburgerservicenummer\b", re.IGNORECASE)
_STRICT_DUTCH_LEGAL_RE = re.compile(r"\bpaspoort\b", re.IGNORECASE)
_STRICT_DUTCH_PERSONAL_RE = re.compile(r"\bdagboek\b", re.IGNORECASE)
_PERSONAL_CLINICAL_OUTCOME_RE = re.compile(
    r"(?:"
    r"\b(?:positive\s+for|negative\s+for|tested\s+(?:positive|negative)|"
    r"hepatitis|hiv|mijn\s+zorg|positief\s+getest|"
    r"i\s+(?:was\s+diagnosed|have\s+been\s+diagnosed|tested|saw\s+(?:the|my)\s+lab\s+results?))\b"
    r"|\b(?:checked|logged\s+into|visited|opened|saw\s+(?:in|on)|from)\s+(?:the\s+|my\s+)?patient\s+portal\b"
    r"|\b(?:my|mijn)\s+(?:patient\s+portal|lab\s+results?|labuitslag(?:en)?|pathology|oncology|"
    r"psychiatric|biopsy|blood\s+(?:test|panel|work)|doctor|gp|physician|"
    r"huisarts|arts|diagnosis|diagnose|treatment|behandeling|medication|medicatie|"
    r"prescription|recept|appointment|afspraak|uitslag(?:en)?|symptoms?)\b"
    r")",
    re.IGNORECASE,
)
# Unambiguous technical or B2B governance cues (at least one required alongside >= 2 total
# distinct `_WORK_GOVERNANCE_CUE_RE` matches before downgrading soft medical/Dutch terms).
_WORK_GOVERNANCE_STRONG_CUE_RE = re.compile(
    r"\b(?:governance|architecture|architectuur|roadmap|sprint|"
    r"poc|adapter|protocol|specification|specificatie|spec|platform|"
    r"integration|interoperability|infrastructure|deployment|pipeline|benchmark|dataset|"
    r"api|endpoint|milestone|stakeholder|backlog|initiative|deliverable|"
    r"vendor|onboarding|compliance|audit|schema|workflow|gateway|connector|"
    r"standard|standards|standaard|richtlijn|fhir|hl7|opentelemetry|"
    r"nen[\s-]?\d{4}|npr[\s-]?\d{4}|iso[\s-]?\d{4,5}|"
    r"werkgroep(?:en)?|migratie|convergentie|pilots?|beproeving(?:en)?|"
    r"koppeling(?:en)?|informatiestandaard(?:en)?|gegevensuitwisseling|stelsel|"
    r"leverancier(?:s)?|implementatie(?:s)?)\b",
    re.IGNORECASE,
)
_WORK_GOVERNANCE_CUE_RE = re.compile(
    r"\b(?:planning|governance|architecture|architectuur|roadmap|budget|sprint|meeting|"
    r"proposal|poc|adapter|protocol|specification|specificatie|spec|contract|platform|"
    r"portal|integration|interoperability|infrastructure|deployment|pipeline|benchmark|dataset|"
    r"api|endpoint|milestone|stakeholder|backlog|"
    r"initiative|deliverable|vendor|onboarding|compliance|audit|schema|"
    r"workflow|gateway|connector|standard|standards|norm|standaard|"
    r"richtlijn|fhir|hl7|opentelemetry|nen[\s-]?\d{4}|npr[\s-]?\d{4}|iso[\s-]?\d{4,5}|"
    r"afstemming|werkgroep(?:en)?|overleg(?:gen)?|migratie|convergentie|"
    r"kader(?:s)?|pilots?|beproeving(?:en)?|beleid|voorstel(?:len)?|"
    r"koppeling(?:en)?|informatiestandaard(?:en)?|gegevensuitwisseling|stelsel|"
    r"leverancier(?:s)?|beheer|implementatie(?:s)?)\b",
    re.IGNORECASE,
)
_RECENT_CALL_CUE_RE = re.compile(
    r"\b(?:just\s+(?:got\s+done|finished|had)\s+(?:with\s+)?(?:the\s+|a\s+)?(?:call|meeting|sync)|"
    r"call\s+with|meeting\s+with|notes?\s+from\s+(?:the\s+|my\s+)?(?:call|meeting)|"
    r"had\s+a\s+call|net\s+gebeld|gesprek\s+met|overleg\s+met|call\s+notes?)\b",
    re.IGNORECASE,
)
_DATED_MEETING_FILE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[- ]\d{4}(?:\b|-)")
_B2B_HEALTH_DOMAIN_RE = re.compile(
    r"\b(?:patient|patients|health|healthcare|clinical|medical)\b",
    re.IGNORECASE,
)

_ISO_DATE_IN_PATH_RE = re.compile(
    r"(?<!\d)((?:19|20)\d{2})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])(?!\d)"
)
_DMY_DATE_IN_PATH_RE = re.compile(
    r"(?<!\d)(0[1-9]|[12]\d|3[01])-(0[1-9]|1[0-2])-((?:19|20)\d{2})(?!\d)"
)
_RAW_MEETING_TRANSCRIPT_RE = re.compile(
    r"^((?:19|20)\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01]))[- _](\d{4})-meeting\.[^.]+$",
    re.IGNORECASE,
)
_MEETING_TIMESTAMP_PREFIX_RE = re.compile(
    r"^((?:19|20)\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01]))[- _](\d{4})(?:[^0-9]|$)",
    re.IGNORECASE,
)

_STOPWORDS: frozenset[str] = frozenset({
    # English
    "a", "an", "and", "are", "as", "at", "be", "been", "being", "but", "by",
    "can", "could", "did", "do", "does", "for", "from", "had", "has", "have",
    "how", "in", "into", "is", "it", "its", "may", "might", "more", "most",
    "my", "no", "not", "of", "on", "or", "our", "out", "over", "should",
    "so", "some", "such", "than", "that", "the", "their", "them", "then",
    "there", "these", "they", "this", "those", "to", "too", "under", "up",
    "was", "we", "were", "what", "when", "where", "which", "while", "who",
    "why", "will", "with", "would", "you", "your",
    # Dutch
    "aan", "al", "alle", "als", "bij", "dan", "dat", "de", "deze", "die",
    "dit", "door", "een", "en", "er", "geen", "heb", "hebben", "heeft",
    "het", "hier", "hoe", "hun", "ik", "in", "is", "je", "jij", "jouw",
    "kan", "maar", "me", "meer", "met", "mijn", "naar", "niet", "nog",
    "nu", "of", "om", "onder", "ons", "onze", "ook", "op", "over", "te",
    "tegen", "tot", "uit", "uw", "van", "veel", "voor", "want", "waren",
    "was", "wat", "we", "wel", "werd", "wie", "wij", "wil", "worden",
    "wordt", "ze", "zei", "zelf", "zich", "zijn", "zo", "zou",
})

_HEADING_RE = re.compile(r"^(#{1,6})[ \t]+(.+?)[ \t]*#*$")
_FENCE_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})")
_WIKILINK_RE = re.compile(r"(!?)\[\[([^\]\r\n]+)\]\]")
_TOKEN_RE = re.compile(r"[0-9A-Za-zÀ-ÿ]+")
_PATH_SPLIT_RE = re.compile(r"[^0-9a-z]+")
_SYSTEM_TMP_DIRS: frozenset[str] = frozenset({
    "/", "/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp",
})


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class VaultIndexError(CoreGatewayError):
    """Base error for tiered local vault indexing and retrieval."""


class VaultSecurityError(VaultIndexError):
    """Raised on symlink DB paths, path traversal, or insecure file permissions."""


class VaultClientError(VaultIndexError):
    """Raised on local embedding or reranker transport, protocol, or JSON errors."""


# ---------------------------------------------------------------------------
# Strict JSON, Local Endpoint & Secret Key Helpers (Reused by vault_gate)
# ---------------------------------------------------------------------------


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key {key!r} is not permitted.")
        obj[key] = value
    return obj


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant {token!r} is not permitted.")


def parse_strict_json(raw: bytes | str) -> Any:
    """Strictly parse UTF-8 JSON, rejecting duplicate object keys and NaN/Infinity."""
    if isinstance(raw, (bytes, bytearray)):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("Payload is not valid UTF-8.") from exc
    elif isinstance(raw, str):
        text = raw
    else:
        raise ValueError("JSON payload must be bytes or str.")
    if not text.strip():
        raise ValueError("JSON payload must not be empty.")
    return json.loads(
        text,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_json_constant,
    )


def validate_local_endpoint_url(url: str, *, allow_tailscale: bool = False) -> str:
    """Validate that an endpoint URL targets loopback (or opt-in Tailscale only).

    Delegates primary scheme/credential/host validation to `validate_egress_url(url,
    allowed_hosts=())` so public and LAN hosts are unconditionally refused, then
    blocks Tailscale hosts unless `allow_tailscale=True`.
    """
    if not isinstance(allow_tailscale, bool):
        raise ContractValidationError("allow_tailscale must be a bool.")
    cleaned = validate_egress_url(url, allowed_hosts=())
    parsed = urllib.parse.urlsplit(cleaned)
    host = (parsed.hostname or "").lower().rstrip(".")
    if host == "localhost":
        return cleaned
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise EgressBlockedError(f"Non-local endpoint host {host!r} is blocked.") from exc
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_loopback:
        return cleaned
    if allow_tailscale:
        return cleaned
    raise EgressBlockedError(
        f"Tailscale endpoint host {host!r} requires allow_tailscale=True; default policy is loopback-only."
    )


def load_secret_key(
    *,
    api_key: str | None = None,
    api_key_file: Path | str | None = None,
) -> str | None:
    """Load an optional local API key from a strict `0600` non-symlink file or string."""
    if api_key_file is not None:
        target = Path(api_key_file)
        try:
            parent_fd, leaf_name = open_parent_dir_nofollow(
                target,
                create_missing=False,
                error_cls=VaultSecurityError,
                label="api key file",
            )
        except FileNotFoundError as exc:
            raise VaultSecurityError(f"API key file directory does not exist: {target}") from exc
        try:
            flags = os.O_RDONLY
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                fd = os.open(leaf_name, flags, dir_fd=parent_fd)
            except FileNotFoundError as exc:
                raise VaultSecurityError(f"API key file does not exist: {target}") from exc
            except OSError as exc:
                raise VaultSecurityError(f"Refusing to open API key file {target}: {exc}") from exc
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise VaultSecurityError(f"API key path is not a regular file: {target}")
                mode = stat.S_IMODE(st.st_mode)
                if (mode & 0o077) != 0:
                    raise VaultSecurityError(
                        f"Refusing insecure API key file permissions ({oct(mode)}); "
                        f"must be 0600 with zero group/world access."
                    )
                if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
                    raise VaultSecurityError("Refusing API key file not owned by current user.")
                raw = os.read(fd, MAX_KEY_FILE_BYTES + 1)
                if len(raw) > MAX_KEY_FILE_BYTES:
                    raise VaultSecurityError("API key file exceeds maximum allowed size.")
            finally:
                os.close(fd)
        finally:
            os.close(parent_fd)
        try:
            key_val = raw.decode("utf-8").strip()
        except UnicodeDecodeError as exc:
            raise VaultSecurityError("API key file must be valid UTF-8.") from exc
        if not key_val or any(ch.isspace() or ord(ch) < 33 or ord(ch) > 126 for ch in key_val):
            raise VaultSecurityError("API key file must contain a non-empty printable ASCII key.")
        return key_val

    if api_key is not None:
        if not isinstance(api_key, str):
            raise ContractValidationError("api_key must be a string or None.")
        cleaned = api_key.strip()
        if not cleaned or any(ch.isspace() or ord(ch) < 33 or ord(ch) > 126 for ch in cleaned):
            raise ContractValidationError("api_key must be a non-empty printable ASCII string.")
        return cleaned

    return None


def _validate_positive_timeout(timeout_s: float) -> float:
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)):
        raise ContractValidationError("timeout_s must be a finite positive number.")
    val = float(timeout_s)
    if not math.isfinite(val) or val <= 0.0:
        raise ContractValidationError(f"timeout_s must be finite and > 0, got {timeout_s!r}.")
    return val


def _validate_positive_int(value: Any, name: str, *, minimum: int = 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ContractValidationError(f"{name} must be an integer >= {minimum}, got {value!r}.")
    return value


def post_local_json(
    url: str,
    payload: Mapping[str, Any],
    *,
    timeout_s: float,
    max_response_bytes: int,
    api_key: str | None = None,
    connect_timeout_s: float | None = 2.0,
) -> Any:
    """POST strict JSON to a validated local URL using `build_safe_opener()`.

    Performs a fast bounded TCP reachability pre-check (`connect_timeout_s=2.0`) when
    `timeout_s > connect_timeout_s`, so a sleeping/offline Tailscale peer fails over in
    <= 2 s instead of blocking for the full read timeout.
    """
    try:
        body = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise VaultClientError(f"Failed to serialize JSON request payload: {exc}") from exc

    if (
        connect_timeout_s is not None
        and math.isfinite(float(connect_timeout_s))
        and float(connect_timeout_s) > 0.0
        and float(timeout_s) > float(connect_timeout_s)
    ):
        parsed_u = urllib.parse.urlsplit(url)
        host = parsed_u.hostname
        port = parsed_u.port or (443 if parsed_u.scheme == "https" else 80)
        if host:
            try:
                with socket.create_connection((host, port), timeout=float(connect_timeout_s)):
                    pass
            except (TimeoutError, OSError) as exc:
                raise VaultClientError(
                    f"Local endpoint unreachable (connect probe {type(exc).__name__}): {exc}"
                ) from exc

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    req = urllib.request.Request(url=url, data=body, headers=headers, method="POST")
    opener = build_safe_opener()
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            status = getattr(resp, "status", None)
            if status is None:
                status = resp.getcode()
            raw = resp.read(max_response_bytes + 1)
    except EgressBlockedError:
        raise
    except urllib.error.HTTPError as exc:
        raise VaultClientError(f"Local endpoint HTTP error {exc.code} for {url}.") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise VaultClientError(f"Local endpoint unreachable ({type(exc).__name__}): {exc}") from exc

    if status is not None and not (200 <= int(status) < 300):
        raise VaultClientError(f"Local endpoint returned unexpected HTTP status {status}.")
    if len(raw) > max_response_bytes:
        raise VaultClientError(
            f"Local endpoint response exceeded max_response_bytes ({max_response_bytes})."
        )
    try:
        return parse_strict_json(raw)
    except ValueError as exc:
        raise VaultClientError(f"Invalid strict JSON from local endpoint: {exc}") from exc


_post_local_json = post_local_json


def _resolve_endpoint(base_url: str, suffix: str) -> str:
    if not isinstance(base_url, str) or not base_url.strip():
        raise EgressBlockedError("base_url must be a non-empty string.")
    trimmed = base_url.strip().rstrip("/")
    full_suffix = f"/v1/{suffix.lstrip('/')}"
    if trimmed.endswith(full_suffix):
        return trimmed
    if trimmed.endswith("/v1"):
        return f"{trimmed}/{suffix.lstrip('/')}"
    return f"{trimmed}{full_suffix}"


# ---------------------------------------------------------------------------
# Vector Math Helpers (MRL Truncation + L2 Normalization)
# ---------------------------------------------------------------------------


def truncate_and_normalize_vector(vec: Sequence[float], embed_dim: int) -> list[float]:
    """Matryoshka/MRL truncate `vec` to `embed_dim` and L2 re-normalize."""
    if len(vec) < embed_dim:
        raise VaultClientError(
            f"Embedding vector length {len(vec)} is smaller than configured embed_dim={embed_dim}."
        )
    sliced: list[float] = []
    sq_sum = 0.0
    for val in vec[:embed_dim]:
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise VaultClientError("Embedding vector contains non-numeric element.")
        fval = float(val)
        if not math.isfinite(fval):
            raise VaultClientError("Embedding vector contains non-finite value.")
        sliced.append(fval)
        sq_sum += fval * fval
    if sq_sum <= 0.0 or not math.isfinite(sq_sum):
        return [0.0] * embed_dim
    inv_norm = 1.0 / math.sqrt(sq_sum)
    return [x * inv_norm for x in sliced]


def pack_vector_f32(vec: Sequence[float]) -> bytes:
    """Pack a float vector into compact IEEE-754 float32 bytes."""
    return array.array("f", vec).tobytes()


def unpack_vector_f32(blob: bytes) -> array.array:
    """Unpack compact IEEE-754 float32 bytes into an `array('f')`."""
    arr = array.array("f")
    arr.frombytes(blob)
    return arr


# ---------------------------------------------------------------------------
# Data Contracts & Backend Protocols
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RerankScore:
    """Single document rerank result keeping both raw logit and calibrated score."""

    index: int
    raw_score: float
    calibrated_score: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "raw_score": self.raw_score,
            "calibrated_score": round(self.calibrated_score, 6),
        }


@dataclass(frozen=True)
class SyncStats:
    """Summary returned by `VaultIndexer.sync()`."""

    scanned: int
    added: int
    updated: int
    unchanged: int
    removed: int
    skipped: int
    chunks_total: int
    chunks_embedded: int
    elapsed_ms: float
    embed_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanned": self.scanned,
            "added": self.added,
            "updated": self.updated,
            "unchanged": self.unchanged,
            "removed": self.removed,
            "skipped": self.skipped,
            "chunks_total": self.chunks_total,
            "chunks_embedded": self.chunks_embedded,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "embed_error": self.embed_error,
        }


@dataclass(frozen=True)
class RetrievedChunk:
    """One ranked chunk returned by `TieredVaultRetriever.search()`."""

    chunk_id: int
    doc_id: int
    rel_path: str
    display_name: str
    title: str
    heading_path: str
    chunk_index: int
    text: str
    sensitivity: SensitivityLevel
    tags: tuple[str, ...] = ()
    initiative: str = ""
    tldr: str = ""
    score: float = 0.0
    raw_rerank_score: float | None = None
    calibrated_score: float | None = None
    bm25_rank: int | None = None
    vector_rank: int | None = None
    rrf_score: float | None = None
    graph_hop: int = 0
    matched_via: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "chunk_id": self.chunk_id,
            "doc_id": self.doc_id,
            "rel_path": self.rel_path,
            "display_name": self.display_name,
            "title": self.title,
            "heading_path": self.heading_path,
            "chunk_index": self.chunk_index,
            "text": self.text,
            "sensitivity": self.sensitivity.value,
            "tags": list(self.tags),
            "initiative": self.initiative,
            "tldr": self.tldr,
            "score": round(self.score, 6),
            "raw_rerank_score": self.raw_rerank_score,
            "calibrated_score": (
                round(self.calibrated_score, 6) if self.calibrated_score is not None else None
            ),
            "bm25_rank": self.bm25_rank,
            "vector_rank": self.vector_rank,
            "rrf_score": round(self.rrf_score, 6) if self.rrf_score is not None else None,
            "graph_hop": self.graph_hop,
            "matched_via": list(self.matched_via),
        }


@dataclass(frozen=True)
class VaultTraversalTrace:
    """Detailed per-tier telemetry for one vault retrieval pass."""

    query_tokens: tuple[str, ...]
    docs_indexed: int
    chunks_indexed: int
    chunks_embedded: int
    tier0_candidates: int
    tier0_graph_added: int
    tier1_candidates: int
    tier2_candidates: int
    final_count: int
    tiers_used: tuple[str, ...]
    fallbacks: tuple[str, ...]
    timings_ms: dict[str, float]
    highest_sensitivity: SensitivityLevel
    filtered_by_sensitivity: int = 0
    index_version: int = 0
    initiative_matched: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "query_tokens": list(self.query_tokens),
            "docs_indexed": self.docs_indexed,
            "chunks_indexed": self.chunks_indexed,
            "chunks_embedded": self.chunks_embedded,
            "tier0_candidates": self.tier0_candidates,
            "tier0_graph_added": self.tier0_graph_added,
            "tier1_candidates": self.tier1_candidates,
            "tier2_candidates": self.tier2_candidates,
            "final_count": self.final_count,
            "tiers_used": list(self.tiers_used),
            "fallbacks": list(self.fallbacks),
            "timings_ms": {k: round(v, 3) for k, v in self.timings_ms.items()},
            "highest_sensitivity": self.highest_sensitivity.value,
            "filtered_by_sensitivity": self.filtered_by_sensitivity,
            "index_version": self.index_version,
            "initiative_matched": self.initiative_matched,
        }


@dataclass(frozen=True)
class VaultRetrievalResult:
    """Output returned by `TieredVaultRetriever.search()`."""

    query: str
    final_chunks: tuple[RetrievedChunk, ...]
    trace: VaultTraversalTrace

    @property
    def chunks(self) -> tuple[RetrievedChunk, ...]:
        """Alias for `final_chunks`."""
        return self.final_chunks

    def to_dict(self) -> dict[str, Any]:
        return {
            "query": self.query,
            "final_chunks": [c.to_dict() for c in self.final_chunks],
            "trace": self.trace.to_dict(),
        }


@runtime_checkable
class EmbeddingBackend(Protocol):
    """Protocol for pluggable local embedding providers."""

    model_name: str
    embed_dim: int

    def embed_texts(
        self,
        texts: Sequence[str],
        *,
        batch_size: int = 32,
    ) -> list[list[float]]:
        ...


@runtime_checkable
class RerankerBackend(Protocol):
    """Protocol for pluggable local cross-encoder rerankers."""

    model_name: str

    def rerank(
        self,
        query: str,
        documents: Sequence[str],
        *,
        top_n: int | None = None,
    ) -> list[RerankScore]:
        ...


# ---------------------------------------------------------------------------
# Pluggable Local HTTP Clients (Fail-Closed Loopback / Opt-in Tailscale)
# ---------------------------------------------------------------------------


class LocalEmbeddingClient:
    """OpenAI-compatible local `/v1/embeddings` client with MRL truncation & L2 norm."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8081",
        *,
        model: str = "local-embedding",
        embed_dim: int = DEFAULT_EMBED_DIM,
        allow_tailscale: bool = False,
        timeout_s: float = DEFAULT_HTTP_TIMEOUT_S,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        api_key: str | None = None,
        api_key_file: Path | str | None = None,
        batch_size: int = 32,
    ) -> None:
        if not isinstance(model, str) or not model.strip():
            raise ContractValidationError("model must be a non-empty string.")
        self.embed_dim = _validate_positive_int(embed_dim, "embed_dim", minimum=MIN_EMBED_DIM)
        self.timeout_s = _validate_positive_timeout(timeout_s)
        self.max_response_bytes = _validate_positive_int(
            max_response_bytes, "max_response_bytes", minimum=1024
        )
        self.batch_size = _validate_positive_int(batch_size, "batch_size", minimum=1)
        self.allow_tailscale = allow_tailscale
        self.model = model.strip()
        self.model_name = self.model
        self.endpoint_url = validate_local_endpoint_url(
            _resolve_endpoint(base_url, "embeddings"),
            allow_tailscale=allow_tailscale,
        )
        self._api_key = load_secret_key(api_key=api_key, api_key_file=api_key_file)

    def embed_texts(
        self,
        texts: Sequence[str],
        *,
        batch_size: int | None = None,
    ) -> list[list[float]]:
        """Embed a sequence of strings in bounded batches, returning MRL+L2 vectors."""
        if not texts:
            return []
        eff_batch = (
            self.batch_size
            if batch_size is None
            else _validate_positive_int(batch_size, "batch_size", minimum=1)
        )
        out: list[list[float]] = []
        for start in range(0, len(texts), eff_batch):
            chunk = [str(t) for t in texts[start : start + eff_batch]]
            payload = {
                "model": self.model,
                "input": chunk,
            }
            parsed = post_local_json(
                self.endpoint_url,
                payload,
                timeout_s=self.timeout_s,
                max_response_bytes=self.max_response_bytes,
                api_key=self._api_key,
            )
            if not isinstance(parsed, dict):
                raise VaultClientError("Embedding response must be a JSON object.")
            data = parsed.get("data")
            if not isinstance(data, list) or len(data) != len(chunk):
                raise VaultClientError(
                    f"Embedding response 'data' must contain {len(chunk)} entries."
                )
            indexed_vecs: dict[int, list[float]] = {}
            for pos, item in enumerate(data):
                if not isinstance(item, dict):
                    raise VaultClientError("Embedding item must be a JSON object.")
                idx = item.get("index", pos)
                if isinstance(idx, bool) or not isinstance(idx, int) or not (0 <= idx < len(chunk)):
                    raise VaultClientError(f"Invalid embedding item index: {idx!r}.")
                if idx in indexed_vecs:
                    raise VaultClientError(f"Duplicate embedding item index: {idx}.")
                raw_vec = item.get("embedding")
                if not isinstance(raw_vec, list):
                    raise VaultClientError(f"Missing embedding list at index {idx}.")
                indexed_vecs[idx] = truncate_and_normalize_vector(raw_vec, self.embed_dim)
            for idx in range(len(chunk)):
                if idx not in indexed_vecs:
                    raise VaultClientError(f"Missing embedding vector for batch index {idx}.")
                out.append(indexed_vecs[idx])
        return out

    def embed_query(self, text: str) -> list[float]:
        """Embed one query string and return its MRL-truncated L2-normalized vector."""
        return self.embed_texts([text], batch_size=1)[0]


def sigmoid_calibrate(raw_score: float) -> float:
    """Map raw cross-encoder logit (including negative logits) to `(0, 1)` safely."""
    clamped = max(-30.0, min(30.0, float(raw_score)))
    return 1.0 / (1.0 + math.exp(-clamped))


class LocalRerankerClient:
    """Local `/v1/rerank` client supporting both `results` and `data` response shapes."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8082",
        *,
        model: str = "bge-reranker-v2-m3",
        allow_tailscale: bool = False,
        timeout_s: float = DEFAULT_HTTP_TIMEOUT_S,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        max_doc_chars: int = DEFAULT_MAX_RERANK_DOC_CHARS,
        api_key: str | None = None,
        api_key_file: Path | str | None = None,
    ) -> None:
        if not isinstance(model, str) or not model.strip():
            raise ContractValidationError("model must be a non-empty string.")
        self.timeout_s = _validate_positive_timeout(timeout_s)
        self.max_response_bytes = _validate_positive_int(
            max_response_bytes, "max_response_bytes", minimum=1024
        )
        self.max_doc_chars = _validate_positive_int(max_doc_chars, "max_doc_chars", minimum=64)
        self.allow_tailscale = allow_tailscale
        self.model = model.strip()
        self.model_name = self.model
        self.endpoint_url = validate_local_endpoint_url(
            _resolve_endpoint(base_url, "rerank"),
            allow_tailscale=allow_tailscale,
        )
        self._api_key = load_secret_key(api_key=api_key, api_key_file=api_key_file)

    def rerank(
        self,
        query: str,
        documents: Sequence[str],
        *,
        top_n: int | None = None,
    ) -> list[RerankScore]:
        """Score candidate documents via `/v1/rerank` and return sorted `RerankScore`s."""
        if not documents:
            return []
        if top_n is not None:
            _validate_positive_int(top_n, "top_n", minimum=1)

        clipped_query = str(query)[:512]
        clipped_docs = [str(doc)[: self.max_doc_chars] for doc in documents]
        payload: dict[str, Any] = {
            "model": self.model,
            "query": clipped_query,
            "documents": clipped_docs,
        }
        if top_n is not None:
            payload["top_n"] = top_n

        parsed = post_local_json(
            self.endpoint_url,
            payload,
            timeout_s=self.timeout_s,
            max_response_bytes=self.max_response_bytes,
            api_key=self._api_key,
        )
        if not isinstance(parsed, dict):
            raise VaultClientError("Rerank response must be a JSON object.")

        raw_items = parsed.get("results")
        if raw_items is None:
            raw_items = parsed.get("data")
        if not isinstance(raw_items, list):
            raise VaultClientError("Rerank response must include a 'results' or 'data' list.")

        seen_indices: set[int] = set()
        scores: list[RerankScore] = []
        doc_count = len(clipped_docs)
        for item in raw_items:
            if not isinstance(item, dict):
                raise VaultClientError("Rerank entry must be a JSON object.")
            idx = item.get("index")
            if isinstance(idx, bool) or not isinstance(idx, int) or not (0 <= idx < doc_count):
                raise VaultClientError(f"Invalid rerank document index: {idx!r}.")
            if idx in seen_indices:
                raise VaultClientError(f"Duplicate rerank document index: {idx}.")
            raw_val = item.get("relevance_score")
            if raw_val is None:
                raw_val = item.get("score")
            if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
                raise VaultClientError(f"Invalid rerank score at index {idx}: {raw_val!r}.")
            fval = float(raw_val)
            if not math.isfinite(fval):
                raise VaultClientError(f"Non-finite rerank score at index {idx}.")
            seen_indices.add(idx)
            scores.append(
                RerankScore(
                    index=idx,
                    raw_score=fval,
                    calibrated_score=sigmoid_calibrate(fval),
                )
            )

        scores.sort(key=lambda s: (-s.raw_score, s.index))
        if top_n is not None:
            return scores[:top_n]
        return scores


# ---------------------------------------------------------------------------
# Frontmatter, Wikilink, Sensitivity & Chunking Parsers
# ---------------------------------------------------------------------------


def normalize_link_target(raw: str) -> str:
    """Normalize a wikilink or note title/stem into a canonical lookup key."""
    s = (raw or "").strip()
    if not s:
        return ""
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        s = s[1:-1].strip()
    if s.startswith("![[") and s.endswith("]]"):
        s = s[3:-2].strip()
    elif s.startswith("[[") and s.endswith("]]"):
        s = s[2:-2].strip()
    if "|" in s:
        s = s.split("|", 1)[0].strip()
    if "#" in s:
        s = s.split("#", 1)[0].strip()
    s = s.strip("/")
    if "/" in s:
        s = s.rsplit("/", 1)[-1].strip()
    if s.lower().endswith(".md"):
        s = s[:-3].strip()
    return re.sub(r"\s+", " ", s.lower()).strip()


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

    # Normalize expected fields cleanly.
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


def extract_links(body: str, related_notes: Sequence[str] = ()) -> list[tuple[str, str]]:
    """Extract deduplicated `(dst_norm, link_kind)` pairs from body wikilinks & frontmatter."""
    seen: set[tuple[str, str]] = set()
    results: list[tuple[str, str]] = []

    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in body.splitlines():
        fm = _FENCE_RE.match(line)
        if fm:
            marker = fm.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                in_fence = False
            continue
        if in_fence:
            continue

        for match in _WIKILINK_RE.finditer(line):
            is_embed = bool(match.group(1))
            raw_target = match.group(2).strip()
            base_part = raw_target.split("|", 1)[0].split("#", 1)[0].strip()
            ext = Path(base_part).suffix.lower()
            if is_embed and ext in _MEDIA_EXTENSIONS:
                continue
            dst_norm = normalize_link_target(raw_target)
            if not dst_norm:
                continue
            pair = (dst_norm, "wikilink")
            if pair not in seen:
                seen.add(pair)
                results.append(pair)

    for rel_item in related_notes:
        dst_norm = normalize_link_target(rel_item)
        if not dst_norm:
            continue
        pair = (dst_norm, "related_note")
        if pair not in seen:
            seen.add(pair)
            results.append(pair)

    return results


def _has_luhn_card_number(text: str) -> bool:
    for m in _CARD_CANDIDATE_SIMPLE_RE.finditer(text):
        digits = re.sub(r"[ -]+", "", m.group(1))
        if not (13 <= len(digits) <= 19) or not digits.isdigit() or len(set(digits)) == 1:
            continue
        first = digits[0]
        if first not in ("3", "4", "5", "6"):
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
    if _STRICT_DUTCH_NATIONAL_ID_RE.search(text):
        return "national_id"
    if _STRICT_DUTCH_BLOOD_RE.search(text) or _HARD_CLINICAL_BIOMARKER_OR_DOSAGE_RE.search(text):
        return "blood_dosage"
    if _STRICT_DUTCH_TAX_RE.search(text):
        return "tax_finance"
    if _STRICT_DUTCH_LEGAL_RE.search(text):
        return "legal_hr"
    if _STRICT_DUTCH_PERSONAL_RE.search(text):
        return "personal_note"
    if _STRICT_DUTCH_CLINICAL_RE.search(text) or _PERSONAL_CLINICAL_OUTCOME_RE.search(text):
        return "clinical_terms"
    if _STRICT_DUTCH_HARD_BODY_RE.search(text):
        return "sensitive_content"
    if _CLINICAL_DOMAIN_TERM_RE.search(text):
        # Allow non-personal B2B healthcare-IT / technical / standards / research notes
        # mentioning "lab results", "pathology", "oncology", or "psychiatric" conceptually
        # ONLY when >= 3 distinct B2B/technical cues are present AND zero personal clinical
        # outcome/visit phrases appear. Ambiguous or personal clinical notes ALWAYS fail closed as STRICT.
        probe = f"{rel_path}\n{text}" if rel_path else text
        b2b_cues = {m.group(0).lower() for m in _B2B_HEALTH_IT_STRONG_RE.finditer(probe)}
        if len(b2b_cues) < 3:
            return "clinical_terms"
    return None


def _has_hard_strict_content(text: str, *, rel_path: str = "") -> bool:
    """Return True if text has hard secrets/PII (IBAN, 9-digit BSN, SSN, card, key),
    personal Dutch/English clinical or tax indicators, or clinical labs/dosages.
    """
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


def _classify_folder_and_tag_sensitivity(
    rel_path: str,
    *,
    tags: Sequence[str] = (),
    frontmatter_sensitivity: str = "",
) -> SensitivityLevel:
    best = SensitivityLevel.LOW
    if frontmatter_sensitivity:
        try:
            best = normalize_sensitivity(frontmatter_sensitivity)
        except ContractValidationError:
            pass

    path_obj = Path(rel_path) if rel_path else Path("")
    dir_tokens: set[str] = set()
    for part in path_obj.parts[:-1]:
        low = part.lower()
        dir_tokens.add(low)
        for tok in _PATH_SPLIT_RE.split(low):
            if tok:
                dir_tokens.add(tok)

    stem_tokens: set[str] = set()
    if path_obj.stem:
        low_stem = path_obj.stem.lower()
        stem_tokens.add(low_stem)
        for tok in _PATH_SPLIT_RE.split(low_stem):
            if tok:
                stem_tokens.add(tok)

    tag_tokens: set[str] = set()
    for tag in tags:
        low = tag.strip().lower().lstrip("#")
        if low:
            tag_tokens.add(low)
            for tok in _PATH_SPLIT_RE.split(low):
                if tok:
                    tag_tokens.add(tok)

    all_tokens = dir_tokens | stem_tokens | tag_tokens
    has_work_cue = _has_strong_b2b_work_context(f"{rel_path} {' '.join(tags)}")
    base_low = path_obj.name.lower() if path_obj.name else ""
    ext_low = path_obj.suffix.lower() if path_obj.suffix else ""
    stem_parts = [t for t in _PATH_SPLIT_RE.split(path_obj.stem.lower()) if t] if path_obj.stem else []
    is_secret_basename = bool(
        base_low and (base_low in _STRICT_SECRET_BASENAMES or base_low.startswith(".env."))
    )
    is_non_markdown_credential = bool(
        (stem_tokens & {"credential", "credentials"})
        and (ext_low not in (".md", ".markdown") or len(stem_parts) < 2)
    )

    if (dir_tokens & _STRICT_FOLDER_TOKENS) or is_secret_basename or is_non_markdown_credential:
        cand = SensitivityLevel.STRICT
    elif (stem_tokens | tag_tokens) & _STRICT_FILENAME_HARD_TOKENS:
        cand = SensitivityLevel.STRICT
    elif ((stem_tokens | tag_tokens) & _STRICT_FOLDER_TOKENS) and not has_work_cue:
        cand = SensitivityLevel.STRICT
    elif all_tokens & _HIGH_FOLDER_TOKENS:
        cand = SensitivityLevel.HIGH
    elif all_tokens & _MEDIUM_FOLDER_TOKENS or (
        ((stem_tokens | tag_tokens) & _STRICT_FOLDER_TOKENS) and has_work_cue
    ):
        cand = SensitivityLevel.MEDIUM
    else:
        cand = SensitivityLevel.LOW

    return cand if cand.rank > best.rank else best


def classify_text_sensitivity(
    text: str,
    *,
    rel_path: str = "",
    is_strict_folder: bool = False,
    work_context: bool = False,
) -> SensitivityLevel:
    """Calibrated sensitivity classifier preserving strict protection for real PII/clinical/private notes.

    - Personal health/diary/private/hr/payroll/tax/secrets folders and hard PII/secrets
      (IBAN, 9-digit BSN, SSN, payment cards, API keys/PEM, clinical dosages/lab biomarkers,
      personal Dutch/English clinical & tax notes) always stay `STRICT`.
    - Generic B2B work/planning/architecture/governance docs outside personal/strict folders
      with zero hard PII/secrets/clinical dosages and >= 2 distinct B2B cues (including at
      least one unambiguous technical/governance term) are calibrated to `HIGH`/`MEDIUM`
      instead of false-positive `STRICT`.
    """
    cleaned = (text or "").strip()
    in_strict_folder = bool(is_strict_folder or _is_strict_folder_path(rel_path))
    if in_strict_folder:
        return SensitivityLevel.STRICT
    if not cleaned:
        return SensitivityLevel.LOW
    if _has_hard_strict_content(cleaned, rel_path=rel_path):
        return SensitivityLevel.STRICT

    envelope = RequestEnvelope(request_id="vault-index-classify", prompt=cleaned)
    base = classify_sensitivity(envelope)

    probe = f"{rel_path}\n{cleaned}" if rel_path else cleaned
    has_work_cue = bool(work_context or _has_strong_b2b_work_context(probe))

    if base == SensitivityLevel.STRICT:
        # No hard secrets/IDs/cards/clinical dosages/personal clinical phrases were present;
        # require >= 2 distinct B2B cues (including >= 1 strong technical/governance term)
        # before calibrating soft-keyword STRICT -> HIGH.
        if has_work_cue:
            return SensitivityLevel.HIGH
        return SensitivityLevel.STRICT

    if base == SensitivityLevel.LOW and has_work_cue and _B2B_HEALTH_DOMAIN_RE.search(cleaned):
        return SensitivityLevel.MEDIUM

    return base


def _split_long_block(
    text: str,
    *,
    target_chars: int = DEFAULT_TARGET_CHUNK_CHARS,
    max_chars: int = DEFAULT_MAX_CHUNK_CHARS,
    overlap_chars: int = DEFAULT_CHUNK_OVERLAP_CHARS,
) -> list[str]:
    """Split a long section cleanly into ~900-1300 char chunks with ~150 char overlap."""
    cleaned = text.strip()
    if not cleaned:
        return []
    if len(cleaned) <= max_chars:
        return [cleaned]

    paragraphs = [p.strip() for p in re.split(r"\n{2,}", cleaned) if p.strip()]
    chunks: list[str] = []
    current = ""

    def _overlap_tail(prev: str) -> str:
        if overlap_chars <= 0 or len(prev) <= overlap_chars:
            return prev
        tail = prev[-overlap_chars:]
        # Snap forward to nearest whitespace boundary so words aren't sliced in half.
        ws = tail.find(" ")
        if 0 < ws < len(tail) // 2:
            tail = tail[ws + 1 :]
        return tail.strip()

    def _split_oversized_paragraph(para: str) -> list[str]:
        pieces: list[str] = []
        start = 0
        n = len(para)
        while start < n:
            end = min(n, start + target_chars)
            if end < n:
                # Prefer sentence or newline or word boundary up to max_chars.
                search_hi = min(n, start + max_chars)
                split_at = -1
                for sep in ("\n", ". ", "! ", "? ", "; ", " "):
                    pos = para.rfind(sep, start + max(200, target_chars // 2), search_hi)
                    if pos != -1:
                        split_at = pos + len(sep)
                        break
                if split_at == -1:
                    split_at = min(n, start + max_chars)
                end = split_at
            piece = para[start:end].strip()
            if piece:
                pieces.append(piece)
            if end >= n:
                break
            next_start = max(start + 1, end - overlap_chars)
            # Snap forward to word start.
            if next_start < end:
                ws = para.find(" ", next_start, end)
                if ws != -1 and ws < end - 1:
                    next_start = ws + 1
            start = next_start
        return pieces

    for para in paragraphs:
        if len(para) > max_chars:
            if current:
                chunks.append(current)
                current = ""
            sub_chunks = _split_oversized_paragraph(para)
            chunks.extend(sub_chunks)
            continue

        if not current:
            current = para
        elif len(current) + 2 + len(para) <= max_chars:
            current = f"{current}\n\n{para}"
        else:
            chunks.append(current)
            tail = _overlap_tail(current)
            if tail and len(tail) + 2 + len(para) <= max_chars:
                current = f"{tail}\n\n{para}"
            else:
                current = para

        if len(current) >= target_chars:
            chunks.append(current)
            current = ""

    if current:
        chunks.append(current)

    return chunks


def chunk_markdown(
    body: str,
    *,
    fallback_title: str = "",
    target_chars: int = DEFAULT_TARGET_CHUNK_CHARS,
    max_chars: int = DEFAULT_MAX_CHUNK_CHARS,
    overlap_chars: int = DEFAULT_CHUNK_OVERLAP_CHARS,
) -> list[tuple[str, str]]:
    """Heading-aware Markdown chunker preserving `H1 > H2 > H3` heading breadcrumbs."""
    lines = body.splitlines()
    heading_stack: list[tuple[int, str]] = []
    sections: list[tuple[str, list[str]]] = []
    current_lines: list[str] = []
    current_heading = fallback_title.strip()

    in_fence = False
    fence_char = ""
    fence_len = 0

    for line in lines:
        fm = _FENCE_RE.match(line)
        if fm:
            marker = fm.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                in_fence = False
            current_lines.append(line)
            continue

        if not in_fence:
            hm = _HEADING_RE.match(line)
            if hm:
                if any(l.strip() for l in current_lines):
                    sections.append((current_heading, current_lines))
                    current_lines = []
                level = len(hm.group(1))
                heading_text = hm.group(2).strip()
                while heading_stack and heading_stack[-1][0] >= level:
                    heading_stack.pop()
                heading_stack.append((level, heading_text))
                current_heading = " > ".join(h for _, h in heading_stack)
                continue

        current_lines.append(line)

    if any(l.strip() for l in current_lines):
        sections.append((current_heading, current_lines))

    chunks: list[tuple[str, str]] = []
    for heading_path, sec_lines in sections:
        sec_text = "\n".join(sec_lines).strip()
        if not sec_text:
            continue
        for piece in _split_long_block(
            sec_text,
            target_chars=target_chars,
            max_chars=max_chars,
            overlap_chars=overlap_chars,
        ):
            chunks.append((heading_path, piece))

    if not chunks and fallback_title.strip():
        chunks.append((fallback_title.strip(), fallback_title.strip()))
    return chunks


def _extract_first_h1(body: str) -> str:
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in body.splitlines():
        fm = _FENCE_RE.match(line)
        if fm:
            marker = fm.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                in_fence = False
            continue
        if not in_fence:
            hm = _HEADING_RE.match(line)
            if hm and len(hm.group(1)) == 1:
                return hm.group(2).strip()
    return ""


# ---------------------------------------------------------------------------
# Safe FTS5 Query Builder
# ---------------------------------------------------------------------------


def build_safe_fts5_query(query: str) -> tuple[str, tuple[str, ...]]:
    """Build a punctuation-safe SQLite FTS5 MATCH expression and query token tuple.

    Strips all FTS5 operator syntax (`"`, `*`, `:`, `^`, `+`, `-`, `(`, `)`) so inputs
    like `C++`, `B.V.`, quotes, or colons can never trigger `sqlite3.OperationalError`.
    """
    if not isinstance(query, str) or not query.strip():
        return "", ()
    raw_tokens = _TOKEN_RE.findall(query.lower())
    filtered: list[str] = []
    seen: set[str] = set()
    for tok in raw_tokens:
        if len(tok) < 2 or tok in _STOPWORDS:
            continue
        if tok not in seen:
            seen.add(tok)
            filtered.append(tok)

    if not filtered:
        # Fallback if every token was a stopword or 1-char (e.g. "C++" -> "c").
        for tok in raw_tokens:
            if tok and tok not in seen:
                seen.add(tok)
                filtered.append(tok)

    if not filtered:
        return "", ()

    # Limit token fan-out to avoid overly wide FTS queries.
    tokens = tuple(filtered[:24])
    fts_expr = " OR ".join(f'"{t}"' for t in tokens)
    return fts_expr, tokens


# ---------------------------------------------------------------------------
# SQLite Storage Security Helpers
# ---------------------------------------------------------------------------


def ensure_safe_db_path(
    db_path: Path | str,
    *,
    must_exist: bool = False,
    create_parent: bool = False,
) -> Path:
    """Verify DB path & sidecars (`-wal`, `-shm`, `-journal`) are non-symlink regular files."""
    if not isinstance(db_path, (Path, str)) or not str(db_path).strip():
        raise ContractValidationError("db_path must be a non-empty Path or string.")
    target = Path(db_path)
    reject_symlinks(target, error_cls=VaultSecurityError, label="vault index db")

    try:
        st = os.lstat(target)
    except FileNotFoundError as exc:
        if must_exist:
            raise VaultIndexError(f"Vault index DB does not exist: {target}") from exc
    except OSError as exc:
        raise VaultSecurityError(f"Unable to inspect vault index DB {target}: {exc}") from exc
    else:
        if stat.S_ISLNK(st.st_mode):
            raise VaultSecurityError(f"Refusing symlink vault index DB: {target}")
        if not stat.S_ISREG(st.st_mode):
            raise VaultSecurityError(f"Vault index DB is not a regular file: {target}")

    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(f"{target}{suffix}")
        try:
            st_sc = os.lstat(sidecar)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise VaultSecurityError(f"Unable to inspect DB sidecar {sidecar}: {exc}") from exc
        if stat.S_ISLNK(st_sc.st_mode):
            raise VaultSecurityError(f"Refusing symlink SQLite sidecar: {sidecar}")
        if not stat.S_ISREG(st_sc.st_mode):
            raise VaultSecurityError(f"Refusing non-regular SQLite sidecar: {sidecar}")

    if create_parent:
        parent_fd, _ = open_parent_dir_nofollow(
            target,
            create_missing=True,
            error_cls=VaultSecurityError,
            label="vault index db",
        )
        try:
            st_dir = os.fstat(parent_fd)
            resolved_parent = os.path.realpath(str(target.parent))
            if (
                resolved_parent not in _SYSTEM_TMP_DIRS
                and (not hasattr(os, "geteuid") or st_dir.st_uid == os.geteuid())
            ):
                os.fchmod(parent_fd, 0o700)
        finally:
            os.close(parent_fd)

    return target


def _ensure_safe_db_path(db_path: Path, *, create_parent: bool) -> None:
    """Internal compatibility wrapper over `ensure_safe_db_path`."""
    ensure_safe_db_path(db_path, must_exist=False, create_parent=create_parent)


def _enforce_db_file_permissions(db_path: Path) -> None:
    """Enforce `0600` on the SQLite DB file and any `-wal` / `-shm` sidecars via fd."""
    parent_fd, leaf_name = open_parent_dir_nofollow(
        db_path,
        create_missing=False,
        error_cls=VaultSecurityError,
        label="vault index db",
    )
    try:
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        for name in (leaf_name, f"{leaf_name}-wal", f"{leaf_name}-shm"):
            try:
                fd = os.open(name, flags, dir_fd=parent_fd)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise VaultSecurityError(
                    f"Refusing insecure or symlink SQLite file {name}: {exc}"
                ) from exc
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise VaultSecurityError(f"SQLite path is not a regular file: {name}")
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
    finally:
        os.close(parent_fd)


def _init_schema(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS documents (
            doc_id INTEGER PRIMARY KEY AUTOINCREMENT,
            root_index INTEGER NOT NULL DEFAULT 0,
            rel_path TEXT NOT NULL UNIQUE,
            display_name TEXT NOT NULL,
            ext TEXT NOT NULL,
            mtime_ns INTEGER NOT NULL,
            size_bytes INTEGER NOT NULL,
            sha256 TEXT NOT NULL,
            title TEXT NOT NULL,
            title_norm TEXT NOT NULL,
            stem_norm TEXT NOT NULL,
            aliases_json TEXT NOT NULL DEFAULT '[]',
            tags_json TEXT NOT NULL DEFAULT '[]',
            initiative TEXT NOT NULL DEFAULT '',
            engine TEXT NOT NULL DEFAULT '',
            tldr TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT '',
            sensitivity TEXT NOT NULL DEFAULT 'low',
            indexed_at REAL NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_documents_stem_norm ON documents(stem_norm);
        CREATE INDEX IF NOT EXISTS idx_documents_title_norm ON documents(title_norm);
        CREATE INDEX IF NOT EXISTS idx_documents_sensitivity ON documents(sensitivity);

        CREATE TABLE IF NOT EXISTS chunks (
            chunk_id INTEGER PRIMARY KEY AUTOINCREMENT,
            doc_id INTEGER NOT NULL REFERENCES documents(doc_id) ON DELETE CASCADE,
            chunk_index INTEGER NOT NULL,
            heading_path TEXT NOT NULL DEFAULT '',
            text TEXT NOT NULL,
            char_count INTEGER NOT NULL,
            sensitivity TEXT NOT NULL DEFAULT 'low',
            embed_model TEXT NOT NULL DEFAULT '',
            embed_dim INTEGER NOT NULL DEFAULT 0,
            embedding_blob BLOB
        );

        CREATE INDEX IF NOT EXISTS idx_chunks_doc_id ON chunks(doc_id);
        CREATE INDEX IF NOT EXISTS idx_chunks_doc_order ON chunks(doc_id, chunk_index);

        CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
            title,
            heading_path,
            tags,
            tldr,
            text,
            tokenize='porter unicode61'
        );

        CREATE TABLE IF NOT EXISTS links (
            link_id INTEGER PRIMARY KEY AUTOINCREMENT,
            src_doc_id INTEGER NOT NULL REFERENCES documents(doc_id) ON DELETE CASCADE,
            dst_norm TEXT NOT NULL,
            link_kind TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_links_src ON links(src_doc_id);
        CREATE INDEX IF NOT EXISTS idx_links_dst ON links(dst_norm);
        """
    )
    conn.execute(
        "INSERT OR IGNORE INTO meta(key, value) VALUES('schema_version', ?)",
        (VAULT_INDEX_SCHEMA_VERSION,),
    )
    conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES('index_version', '0')")


def _bump_index_version(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT value FROM meta WHERE key='index_version'").fetchone()
    cur = int(row[0]) if row and str(row[0]).isdigit() else 0
    nxt = cur + 1
    conn.execute(
        "INSERT INTO meta(key, value) VALUES('index_version', ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (str(nxt),),
    )
    return nxt


# ---------------------------------------------------------------------------
# VaultIndexer (Safe Incremental Sync)
# ---------------------------------------------------------------------------


class VaultIndexer:
    """Safe, incremental SQLite + FTS5 + vector vault indexer."""

    def __init__(
        self,
        db_path: Path | str,
        roots: Sequence[Path | str],
        *,
        embedder: EmbeddingBackend | None = None,
        pdf_extractor: Callable[[Path], str] | None = None,
        embed_dim: int = DEFAULT_EMBED_DIM,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        max_pdf_chars: int = DEFAULT_MAX_PDF_CHARS,
        target_chunk_chars: int = DEFAULT_TARGET_CHUNK_CHARS,
        max_chunk_chars: int = DEFAULT_MAX_CHUNK_CHARS,
        chunk_overlap_chars: int = DEFAULT_CHUNK_OVERLAP_CHARS,
    ) -> None:
        if not isinstance(db_path, (Path, str)) or not str(db_path).strip():
            raise ContractValidationError("db_path must be a non-empty Path or string.")
        if not roots:
            raise ContractValidationError("roots must contain at least one root directory.")
        self.db_path = Path(db_path)
        self.roots = tuple(Path(r) for r in roots)
        self.embedder = embedder
        self.pdf_extractor = pdf_extractor
        self.embed_dim = _validate_positive_int(embed_dim, "embed_dim", minimum=MIN_EMBED_DIM)
        self.max_file_bytes = _validate_positive_int(max_file_bytes, "max_file_bytes", minimum=1)
        self.max_pdf_chars = _validate_positive_int(max_pdf_chars, "max_pdf_chars", minimum=256)
        self.target_chunk_chars = _validate_positive_int(
            target_chunk_chars, "target_chunk_chars", minimum=200
        )
        self.max_chunk_chars = _validate_positive_int(
            max_chunk_chars, "max_chunk_chars", minimum=self.target_chunk_chars
        )
        self.chunk_overlap_chars = _validate_positive_int(
            chunk_overlap_chars, "chunk_overlap_chars", minimum=0
        )

        ensure_safe_db_path(self.db_path, must_exist=False, create_parent=True)

    def _connect(self) -> sqlite3.Connection:
        ensure_safe_db_path(self.db_path, must_exist=False, create_parent=True)
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        _init_schema(conn)
        _enforce_db_file_permissions(self.db_path)
        return conn

    def _root_labels(self) -> list[str]:
        if len(self.roots) <= 1:
            return [""]
        labels: list[str] = []
        used: set[str] = set()
        for idx, root in enumerate(self.roots):
            base = root.name or f"root_{idx}"
            cand = base
            if cand in used:
                cand = f"{base}_{idx}"
            used.add(cand)
            labels.append(cand)
        return labels

    def _walk_root_files(self) -> tuple[list[tuple[int, str, Path, os.stat_result]], int]:
        """Safely walk all configured roots without following symlinks or root escapes."""
        discovered: list[tuple[int, str, Path, os.stat_result]] = []
        skipped = 0
        labels = self._root_labels()

        for root_idx, root_path in enumerate(self.roots):
            if not root_path.exists() or not root_path.is_dir():
                skipped += 1
                continue
            real_root = os.path.realpath(str(root_path))
            prefix = labels[root_idx]

            for dirpath, dirnames, filenames in os.walk(real_root, followlinks=False):
                # Prune dot-directories, excluded directories, symlinks, and escapes in place.
                safe_dirs: list[str] = []
                for dname in sorted(dirnames):
                    if dname.startswith(".") or dname in _SKIP_DIR_NAMES:
                        continue
                    sub_path = os.path.join(dirpath, dname)
                    if os.path.islink(sub_path):
                        skipped += 1
                        continue
                    sub_real = os.path.realpath(sub_path)
                    try:
                        if os.path.commonpath([real_root, sub_real]) != real_root:
                            skipped += 1
                            continue
                    except ValueError:
                        skipped += 1
                        continue
                    safe_dirs.append(dname)
                dirnames[:] = safe_dirs

                for fname in sorted(filenames):
                    if fname.startswith("."):
                        continue
                    full_path = os.path.join(dirpath, fname)
                    ext = Path(fname).suffix.lower()

                    if os.path.islink(full_path):
                        if ext in SUPPORTED_EXTENSIONS:
                            skipped += 1
                        continue

                    if ext not in SUPPORTED_EXTENSIONS:
                        continue

                    real_file = os.path.realpath(full_path)
                    try:
                        if os.path.commonpath([real_root, real_file]) != real_root:
                            skipped += 1
                            continue
                    except ValueError:
                        skipped += 1
                        continue

                    try:
                        st = os.lstat(full_path)
                    except OSError:
                        skipped += 1
                        continue

                    if not stat.S_ISREG(st.st_mode):
                        skipped += 1
                        continue

                    if st.st_size > self.max_file_bytes:
                        skipped += 1
                        continue

                    rel_posix = Path(real_file).relative_to(real_root).as_posix()
                    rel_key = f"{prefix}/{rel_posix}" if prefix else rel_posix
                    discovered.append((root_idx, rel_key, Path(real_file), st))

        return discovered, skipped

    def _read_bounded_bytes(self, file_path: Path) -> bytes | None:
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(str(file_path), flags)
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > self.max_file_bytes:
                return None
            chunks: list[bytes] = []
            total = 0
            while True:
                buf = os.read(fd, 65_536)
                if not buf:
                    break
                total += len(buf)
                if total > self.max_file_bytes:
                    return None
                chunks.append(buf)
            return b"".join(chunks)
        finally:
            os.close(fd)

    def _extract_document_text(self, file_path: Path, ext: str, raw_bytes: bytes) -> str | None:
        if ext == ".pdf":
            if self.pdf_extractor is None:
                return None
            try:
                extracted = self.pdf_extractor(file_path)
            except Exception:
                return None
            if not isinstance(extracted, str):
                return None
            return extracted.replace("\x00", "")[: self.max_pdf_chars]

        text = raw_bytes.decode("utf-8", errors="replace").replace("\x00", "")
        if ext == ".json":
            try:
                parsed = json.loads(text)
                return json.dumps(parsed, indent=2, ensure_ascii=False).replace("\x00", "")
            except ValueError:
                return text
        return text

    def _delete_document(self, conn: sqlite3.Connection, doc_id: int) -> None:
        conn.execute(
            "DELETE FROM chunks_fts WHERE rowid IN (SELECT chunk_id FROM chunks WHERE doc_id = ?)",
            (doc_id,),
        )
        conn.execute("DELETE FROM documents WHERE doc_id = ?", (doc_id,))

    def _index_document(
        self,
        conn: sqlite3.Connection,
        *,
        existing_doc_id: int | None,
        root_index: int,
        rel_path: str,
        ext: str,
        mtime_ns: int,
        size_bytes: int,
        sha256: str,
        raw_text: str,
    ) -> None:
        display_name = Path(rel_path).name
        stem = Path(rel_path).stem
        stem_norm = normalize_link_target(stem)

        if ext == ".md":
            meta, body = parse_frontmatter(raw_text)
            title = meta["title"] or _extract_first_h1(body) or stem
            tags = meta["tags"]
            initiative = meta["initiative"]
            engine = meta["engine"]
            tldr = meta["tldr"]
            aliases = meta["aliases"]
            status = meta["status"]
            fm_sens = meta["sensitivity"]
            links = extract_links(body, meta["related-notes"])
            raw_chunks = chunk_markdown(
                body,
                fallback_title=title,
                target_chars=self.target_chunk_chars,
                max_chars=self.max_chunk_chars,
                overlap_chars=self.chunk_overlap_chars,
            )
        else:
            title = stem
            tags = []
            initiative = ""
            engine = ""
            tldr = ""
            aliases = []
            status = ""
            fm_sens = ""
            links = []
            raw_chunks = [
                (display_name, piece)
                for piece in _split_long_block(
                    raw_text,
                    target_chars=self.target_chunk_chars,
                    max_chars=self.max_chunk_chars,
                    overlap_chars=self.chunk_overlap_chars,
                )
            ]
            if not raw_chunks and raw_text.strip():
                raw_chunks = [(display_name, raw_text.strip())]

        is_strict_folder = _is_strict_folder_path(rel_path)
        doc_has_work_context = _has_strong_b2b_work_context(
            f"{rel_path}\n{title}\n{tldr}\n{' '.join(tags)}"
        )
        base_sens = _classify_folder_and_tag_sensitivity(
            rel_path,
            tags=tags,
            frontmatter_sensitivity=fm_sens,
        )
        chunk_records: list[tuple[int, str, str, SensitivityLevel]] = []
        doc_sens = max(
            base_sens,
            classify_text_sensitivity(
                f"{title}\n{tldr}",
                rel_path=rel_path,
                is_strict_folder=is_strict_folder,
                work_context=doc_has_work_context,
            ),
            key=lambda s: s.rank,
        )
        for idx, (heading_path, chunk_text) in enumerate(raw_chunks):
            c_sens = max(
                base_sens,
                classify_text_sensitivity(
                    chunk_text,
                    rel_path=rel_path,
                    is_strict_folder=is_strict_folder,
                    work_context=doc_has_work_context,
                ),
                key=lambda s: s.rank,
            )
            if c_sens.rank > doc_sens.rank:
                doc_sens = c_sens
            chunk_records.append((idx, heading_path, chunk_text, c_sens))

        now_ts = time.time()
        title_norm = normalize_link_target(title)
        aliases_json = json.dumps(aliases, ensure_ascii=False)
        tags_json = json.dumps(tags, ensure_ascii=False)
        tags_fts = " ".join(tags)

        if existing_doc_id is not None:
            self._delete_document(conn, existing_doc_id)

        cur = conn.execute(
            """
            INSERT INTO documents (
                root_index, rel_path, display_name, ext, mtime_ns, size_bytes, sha256,
                title, title_norm, stem_norm, aliases_json, tags_json,
                initiative, engine, tldr, status, sensitivity, indexed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                root_index,
                rel_path,
                display_name,
                ext,
                mtime_ns,
                size_bytes,
                sha256,
                title,
                title_norm,
                stem_norm,
                aliases_json,
                tags_json,
                initiative,
                engine,
                tldr,
                status,
                doc_sens.value,
                now_ts,
            ),
        )
        doc_id = int(cur.lastrowid)

        for chunk_idx, heading_path, chunk_text, c_sens in chunk_records:
            c_cur = conn.execute(
                """
                INSERT INTO chunks (
                    doc_id, chunk_index, heading_path, text, char_count, sensitivity
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (doc_id, chunk_idx, heading_path, chunk_text, len(chunk_text), c_sens.value),
            )
            chunk_id = int(c_cur.lastrowid)
            conn.execute(
                """
                INSERT INTO chunks_fts (rowid, title, heading_path, tags, tldr, text)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (chunk_id, title, heading_path, tags_fts, tldr, chunk_text),
            )

        for dst_norm, link_kind in links:
            conn.execute(
                "INSERT INTO links (src_doc_id, dst_norm, link_kind) VALUES (?, ?, ?)",
                (doc_id, dst_norm, link_kind),
            )

    def sync(
        self,
        *,
        batch_size: int = 32,
        ignore_embed_errors: bool = False,
        trust_stat_cache: bool = False,
    ) -> SyncStats:
        """Incrementally sync vault files into SQLite + FTS5 + optional embeddings."""
        started = time.monotonic()
        _validate_positive_int(batch_size, "batch_size", minimum=1)

        discovered, skipped = self._walk_root_files()
        scanned = len(discovered)
        added = 0
        updated = 0
        unchanged = 0
        removed = 0
        mutated = False
        embed_error: str | None = None

        conn = self._connect()
        try:
            existing_rows = {
                row["rel_path"]: row
                for row in conn.execute(
                    "SELECT doc_id, rel_path, mtime_ns, size_bytes, sha256 FROM documents"
                ).fetchall()
            }
            seen_rel_paths: set[str] = set()

            for root_idx, rel_path, real_file, st in discovered:
                existing = existing_rows.get(rel_path)
                if (
                    trust_stat_cache
                    and existing is not None
                    and int(existing["mtime_ns"]) == st.st_mtime_ns
                    and int(existing["size_bytes"]) == st.st_size
                ):
                    seen_rel_paths.add(rel_path)
                    unchanged += 1
                    continue

                raw_bytes = self._read_bounded_bytes(real_file)
                if raw_bytes is None:
                    skipped += 1
                    continue

                sha256 = hashlib.sha256(raw_bytes).hexdigest()

                if existing is not None and existing["sha256"] == sha256:
                    seen_rel_paths.add(rel_path)
                    if (
                        int(existing["mtime_ns"]) != st.st_mtime_ns
                        or int(existing["size_bytes"]) != st.st_size
                    ):
                        conn.execute(
                            "UPDATE documents SET mtime_ns=?, size_bytes=? WHERE doc_id=?",
                            (st.st_mtime_ns, st.st_size, int(existing["doc_id"])),
                        )
                    unchanged += 1
                    continue

                ext = real_file.suffix.lower()
                extracted_text = self._extract_document_text(real_file, ext, raw_bytes)
                if extracted_text is None:
                    skipped += 1
                    if existing is not None:
                        seen_rel_paths.add(rel_path)
                    continue

                seen_rel_paths.add(rel_path)
                self._index_document(
                    conn,
                    existing_doc_id=int(existing["doc_id"]) if existing is not None else None,
                    root_index=root_idx,
                    rel_path=rel_path,
                    ext=ext,
                    mtime_ns=st.st_mtime_ns,
                    size_bytes=st.st_size,
                    sha256=sha256,
                    raw_text=extracted_text,
                )
                if existing is None:
                    added += 1
                else:
                    updated += 1
                mutated = True

            for rel_path, row in existing_rows.items():
                if rel_path not in seen_rel_paths:
                    self._delete_document(conn, int(row["doc_id"]))
                    removed += 1
                    mutated = True

            if mutated:
                _bump_index_version(conn)
            conn.commit()

            # Embed any chunks missing embeddings for the active (embed_model, embed_dim).
            if self.embedder is not None:
                active_model = str(getattr(self.embedder, "model_name", "local-embedding"))
                pending_rows = conn.execute(
                    """
                    SELECT c.chunk_id, d.title, c.heading_path, c.text
                    FROM chunks c
                    JOIN documents d ON d.doc_id = c.doc_id
                    WHERE c.embedding_blob IS NULL
                       OR c.embed_model != ?
                       OR c.embed_dim != ?
                    ORDER BY c.chunk_id ASC
                    """,
                    (active_model, self.embed_dim),
                ).fetchall()

                if pending_rows:
                    embedded_any = False
                    try:
                        for start in range(0, len(pending_rows), batch_size):
                            batch = pending_rows[start : start + batch_size]
                            texts = [
                                (
                                    f"{row['title']}\n{row['heading_path']}\n{row['text']}"
                                    if row["heading_path"]
                                    else f"{row['title']}\n{row['text']}"
                                )
                                for row in batch
                            ]
                            vectors = self.embedder.embed_texts(texts, batch_size=batch_size)
                            if len(vectors) != len(batch):
                                raise VaultClientError(
                                    f"Embedder returned {len(vectors)} vectors for batch of {len(batch)}."
                                )
                            for row, vec in zip(batch, vectors):
                                norm_vec = truncate_and_normalize_vector(vec, self.embed_dim)
                                blob = pack_vector_f32(norm_vec)
                                conn.execute(
                                    """
                                    UPDATE chunks
                                    SET embed_model=?, embed_dim=?, embedding_blob=?
                                    WHERE chunk_id=?
                                    """,
                                    (active_model, self.embed_dim, blob, int(row["chunk_id"])),
                                )
                            embedded_any = True
                            conn.commit()
                    except Exception as exc:
                        if not ignore_embed_errors:
                            raise
                        embed_error = f"{type(exc).__name__}: {exc}"
                    if embedded_any:
                        _bump_index_version(conn)
                        conn.commit()

            chunks_total = int(conn.execute("SELECT COUNT(*) FROM chunks").fetchone()[0])
            chunks_embedded = int(
                conn.execute(
                    "SELECT COUNT(*) FROM chunks WHERE embedding_blob IS NOT NULL AND embed_dim = ?",
                    (self.embed_dim,),
                ).fetchone()[0]
            )
        finally:
            conn.close()
            _enforce_db_file_permissions(self.db_path)

        elapsed_ms = (time.monotonic() - started) * 1000.0
        return SyncStats(
            scanned=scanned,
            added=added,
            updated=updated,
            unchanged=unchanged,
            removed=removed,
            skipped=skipped,
            chunks_total=chunks_total,
            chunks_embedded=chunks_embedded,
            elapsed_ms=elapsed_ms,
            embed_error=embed_error,
        )


# ---------------------------------------------------------------------------
# TieredVaultRetriever (Tier 0 -> Tier 1 -> Tier 2)
# ---------------------------------------------------------------------------


def _escape_like(prefix: str) -> str:
    return prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _extract_doc_timestamp(display_name: str, rel_path: str, mtime_ns: int) -> float:
    """Extract document timestamp from filename/path date (`YYYY-MM-DD` or `DD-MM-YYYY`), else `mtime_ns`."""
    for candidate in (display_name or "", rel_path or ""):
        if not candidate:
            continue
        m_iso = _ISO_DATE_IN_PATH_RE.search(candidate)
        if m_iso:
            try:
                y, mo, dy = int(m_iso.group(1)), int(m_iso.group(2)), int(m_iso.group(3))
                d_obj = date(y, mo, dy)
                return datetime(d_obj.year, d_obj.month, d_obj.day, 12, 0, tzinfo=timezone.utc).timestamp()
            except ValueError:
                pass
        m_dmy = _DMY_DATE_IN_PATH_RE.search(candidate)
        if m_dmy:
            try:
                dy, mo, y = int(m_dmy.group(1)), int(m_dmy.group(2)), int(m_dmy.group(3))
                d_obj = date(y, mo, dy)
                return datetime(d_obj.year, d_obj.month, d_obj.day, 12, 0, tzinfo=timezone.utc).timestamp()
            except ValueError:
                pass
    if isinstance(mtime_ns, int) and mtime_ns > 0:
        return mtime_ns / 1_000_000_000.0
    return 0.0


def _compute_recency_boost(doc_ts: float, now_ts: float) -> float:
    """Smooth bounded recency multiplier bonus (`<=14d:+0.25`, `<=30d:+0.15`, `<=90d:+0.05`, older:0.0)."""
    if doc_ts <= 0.0 or now_ts <= 0.0:
        return 0.0
    age_days = (now_ts - doc_ts) / 86_400.0
    if age_days < -30.0:
        return 0.0
    if age_days <= 14.0:
        return 0.25
    if age_days <= 30.0:
        return 0.15
    if age_days <= 90.0:
        return 0.05
    return 0.0


def _folder_curation_adjustment(rel_path: str) -> float:
    """Modest structural boost for curated folders (`initiatives/`, `energy/`, etc.) over `raw/`."""
    if not rel_path:
        return 0.0
    dir_parts = {p.lower() for p in Path(rel_path).parts[:-1]}
    if dir_parts & _RAW_FOLDER_SEGMENTS:
        return -0.10
    if dir_parts & _CURATED_FOLDER_SEGMENTS:
        return 0.10
    return 0.0


def _rel_path_matches_folder(rel_path: str, folder_filter: str | None) -> bool:
    if not folder_filter or not folder_filter.strip():
        return True
    norm = folder_filter.strip().strip("/")
    if not norm:
        return True
    return rel_path == norm or rel_path.startswith(f"{norm}/")


def _compact_alnum(text: str) -> str:
    return re.sub(r"[^0-9a-z]+", "", (text or "").lower())


def _fuzzy_ratio_at_least(a: str, b: str, threshold: float = 0.72) -> bool:
    if not a or not b:
        return False
    la, lb = len(a), len(b)
    if (2.0 * min(la, lb)) / (la + lb) < threshold:
        return False
    return difflib.SequenceMatcher(None, a, b).ratio() >= threshold


def _deduplicate_raw_meeting_transcripts(
    rows: Sequence[sqlite3.Row],
    *,
    ceiling: SensitivityLevel | None = None,
) -> list[sqlite3.Row]:
    """Drop raw `YYYY-MM-DD-HHMM-meeting.*` transcripts when a curated summary with the same timestamp is present."""
    if not rows:
        return []
    curated_stamps: set[tuple[str, str]] = set()
    for row in rows:
        if ceiling is not None:
            c_sens = normalize_sensitivity(str(row["chunk_sensitivity"]))
            d_sens = normalize_sensitivity(str(row["doc_sensitivity"]))
            eff = c_sens if c_sens.rank >= d_sens.rank else d_sens
            if eff.rank > ceiling.rank:
                continue
        disp = str(row["display_name"] or "")
        if _RAW_MEETING_TRANSCRIPT_RE.match(disp):
            continue
        m_cur = _MEETING_TIMESTAMP_PREFIX_RE.match(disp)
        if m_cur:
            curated_stamps.add((m_cur.group(1), m_cur.group(2)))

    if not curated_stamps:
        return list(rows)

    deduped: list[sqlite3.Row] = []
    for row in rows:
        disp = str(row["display_name"] or "")
        m_raw = _RAW_MEETING_TRANSCRIPT_RE.match(disp)
        if m_raw and (m_raw.group(1), m_raw.group(2)) in curated_stamps:
            continue
        deduped.append(row)
    return deduped


@dataclass(frozen=True)
class _InitiativeDocEntry:
    """Cached metadata for one document participating in initiative/hub matching."""

    doc_id: int
    lead_chunk_id: int
    rel_path: str
    display_name: str
    title_norm: str
    stem_norm: str
    aliases_norm: tuple[str, ...]
    init_norm: str
    status_norm: str
    mtime_ns: int
    doc_ts: float
    is_hub: bool
    associated_initiatives: tuple[str, ...]
    exact_keys: frozenset[str]
    fuzzy_targets: tuple[str, ...]


@dataclass(frozen=True)
class _InitiativeHubCache:
    """Index-version-cached snapshot of indexed initiatives and hub documents."""

    distinct_initiatives: tuple[str, ...]
    docs_by_init: dict[str, tuple[_InitiativeDocEntry, ...]]
    hubs_by_init: dict[str, tuple[_InitiativeDocEntry, ...]]
    all_hubs: tuple[_InitiativeDocEntry, ...]


def _build_hub_match_keys(
    title_norm: str,
    stem_norm: str,
    aliases_norm: Sequence[str],
    init_norm: str,
) -> tuple[frozenset[str], tuple[str, ...]]:
    exact_keys: set[str] = set()
    fuzzy_set: set[str] = set()

    raw_labels = [title_norm, stem_norm, init_norm, *aliases_norm]
    for label in raw_labels:
        clean = (label or "").strip().lower()
        if not clean:
            continue
        exact_keys.add(clean)
        compact = _compact_alnum(clean)
        if len(compact) >= 2:
            exact_keys.add(compact)
        if len(clean) >= 5 and clean not in _GENERIC_FUZZY_IGNORE:
            fuzzy_set.add(clean)
        if len(compact) >= 5 and compact not in _GENERIC_FUZZY_IGNORE:
            fuzzy_set.add(compact)

        words = [w for w in _TOKEN_RE.findall(clean) if w]
        for w in words:
            if len(w) >= 6 and w not in _STOPWORDS and w not in _GENERIC_FUZZY_IGNORE:
                fuzzy_set.add(w)
        for i in range(len(words) - 1):
            w1, w2 = words[i], words[i + 1]
            if len(w1) >= 2 and len(w2) >= 2 and (len(w1) + len(w2) >= 5):
                phrase = f"{w1} {w2}"
                joined = f"{w1}{w2}"
                if phrase not in _GENERIC_FUZZY_IGNORE:
                    fuzzy_set.add(phrase)
                if joined not in _GENERIC_FUZZY_IGNORE:
                    fuzzy_set.add(joined)

    return frozenset(exact_keys), tuple(sorted(fuzzy_set))


def _extract_query_initiative_probes(
    query: str,
) -> tuple[frozenset[str], frozenset[str], tuple[str, ...]]:
    """Extract exact single-token probes, multi-word phrase probes, and fuzzy candidates (`len >= 5`)."""
    raw_tokens = _TOKEN_RE.findall(query or "")
    exact_tokens: set[str] = set()
    lower_tokens: list[str] = []
    for raw_tok in raw_tokens:
        low = raw_tok.lower()
        lower_tokens.append(low)
        if len(low) < 2:
            continue
        if low in _STOPWORDS:
            if raw_tok.isupper() and 2 <= len(raw_tok) <= 6:
                exact_tokens.add(low)
        else:
            exact_tokens.add(low)

    phrases: set[str] = set()
    norm_q = normalize_link_target(query)
    if norm_q:
        phrases.add(norm_q)
        compact_q = _compact_alnum(norm_q)
        if len(compact_q) >= 2:
            phrases.add(compact_q)

    for span in (2, 3):
        for i in range(len(lower_tokens) - span + 1):
            slice_toks = lower_tokens[i : i + span]
            if all(t in _STOPWORDS for t in slice_toks):
                continue
            phrase = " ".join(slice_toks)
            joined = "".join(slice_toks)
            phrases.add(phrase)
            if len(joined) >= 2:
                phrases.add(joined)

    fuzzy_candidates: list[str] = []
    seen_fuzzy: set[str] = set()
    for tok in lower_tokens:
        if len(tok) >= 5 and tok not in _STOPWORDS and tok not in _GENERIC_FUZZY_IGNORE:
            if tok not in seen_fuzzy:
                seen_fuzzy.add(tok)
                fuzzy_candidates.append(tok)

    for i in range(len(lower_tokens) - 1):
        t1, t2 = lower_tokens[i], lower_tokens[i + 1]
        if len(t1) < 2 or len(t2) < 2:
            continue
        if t1 in _STOPWORDS and t2 in _STOPWORDS:
            continue
        if len(t1) + len(t2) < 5:
            continue
        for cand in (f"{t1} {t2}", f"{t1}{t2}"):
            if cand not in seen_fuzzy and cand not in _GENERIC_FUZZY_IGNORE:
                seen_fuzzy.add(cand)
                fuzzy_candidates.append(cand)

    return frozenset(exact_tokens), frozenset(phrases), tuple(fuzzy_candidates[:32])


class TieredVaultRetriever:
    """Hybrid Tier 0 (FTS5 + Initiative/Hub + 1-hop graph) -> Tier 1 (vector + RRF) -> Tier 2 (reranker)."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        embedder: EmbeddingBackend | None = None,
        reranker: RerankerBackend | None = None,
        embed_dim: int = DEFAULT_EMBED_DIM,
    ) -> None:
        if not isinstance(db_path, (Path, str)) or not str(db_path).strip():
            raise ContractValidationError("db_path must be a non-empty Path or string.")
        self.db_path = Path(db_path)
        self.embedder = embedder
        self.reranker = reranker
        self.embed_dim = _validate_positive_int(embed_dim, "embed_dim", minimum=MIN_EMBED_DIM)
        ensure_safe_db_path(self.db_path, must_exist=False)

        self._cache_lock = threading.Lock()
        self._cached_version: int | None = None
        self._cached_model: str | None = None
        self._cached_dim: int | None = None
        self._cached_vectors: list[tuple[int, int, array.array]] = []  # (chunk_id, doc_id, vec)
        self._cache_reloads: int = 0
        self._hub_cached_version: int | None = None
        self._hub_cache: _InitiativeHubCache | None = None

    @property
    def vector_cache_reloads(self) -> int:
        """Number of times the in-memory vector cache was loaded from SQLite."""
        with self._cache_lock:
            return self._cache_reloads

    def _connect_readonly(self) -> sqlite3.Connection:
        ensure_safe_db_path(self.db_path, must_exist=True)
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _load_initiative_hub_cache(
        self,
        conn: sqlite3.Connection,
        *,
        index_version: int,
    ) -> _InitiativeHubCache:
        with self._cache_lock:
            if self._hub_cached_version == index_version and self._hub_cache is not None:
                return self._hub_cache

            init_rows = conn.execute(
                "SELECT DISTINCT LOWER(TRIM(initiative)) AS init_val "
                "FROM documents WHERE TRIM(initiative) != ''"
            ).fetchall()
            distinct_inits_set = {
                str(r["init_val"]).strip().lower()
                for r in init_rows
                if str(r["init_val"]).strip()
            }

            where_clauses = [
                "TRIM(d.initiative) != ''",
                "LOWER(d.rel_path) LIKE 'initiatives/%'",
                "LOWER(d.rel_path) LIKE '%/initiatives/%'",
            ]
            sql_params: list[str] = []
            if distinct_inits_set:
                sorted_inits = sorted(distinct_inits_set)
                ph = ",".join("?" for _ in sorted_inits)
                where_clauses.append(f"d.title_norm IN ({ph})")
                sql_params.extend(sorted_inits)
                where_clauses.append(f"d.stem_norm IN ({ph})")
                sql_params.extend(sorted_inits)

            rows = conn.execute(
                f"""
                SELECT d.doc_id, d.rel_path, d.display_name, d.title_norm, d.stem_norm,
                       d.aliases_json, d.initiative, d.status, d.mtime_ns,
                       c.chunk_id AS lead_chunk_id
                FROM documents d
                JOIN chunks c ON c.doc_id = d.doc_id
                  AND c.chunk_index = (
                      SELECT MIN(c2.chunk_index) FROM chunks c2 WHERE c2.doc_id = d.doc_id
                  )
                WHERE {' OR '.join(where_clauses)}
                """,
                tuple(sql_params),
            ).fetchall()

            docs_by_init_mut: dict[str, list[_InitiativeDocEntry]] = {}
            hubs_by_init_mut: dict[str, list[_InitiativeDocEntry]] = {}
            all_hubs_mut: list[_InitiativeDocEntry] = []

            for row in rows:
                rel_path = str(row["rel_path"] or "")
                display_name = str(row["display_name"] or "")
                title_norm = str(row["title_norm"] or "").strip().lower()
                stem_norm = str(row["stem_norm"] or "").strip().lower()
                init_norm = str(row["initiative"] or "").strip().lower()
                status_norm = str(row["status"] or "").strip().lower()
                mtime_ns = int(row["mtime_ns"] or 0)
                doc_ts = _extract_doc_timestamp(display_name, rel_path, mtime_ns)
                try:
                    aliases_norm = tuple(
                        normalize_link_target(str(a))
                        for a in json.loads(row["aliases_json"] or "[]")
                        if normalize_link_target(str(a))
                    )
                except ValueError:
                    aliases_norm = ()

                dir_parts = {p.lower() for p in Path(rel_path).parts[:-1]}
                in_initiatives_dir = "initiatives" in dir_parts
                is_hub = (
                    in_initiatives_dir
                    or (bool(init_norm) and (title_norm == init_norm or stem_norm == init_norm))
                    or (title_norm in distinct_inits_set)
                    or (stem_norm in distinct_inits_set)
                )

                assoc: set[str] = set()
                if init_norm:
                    assoc.add(init_norm)
                if is_hub:
                    if stem_norm in distinct_inits_set:
                        assoc.add(stem_norm)
                    if title_norm in distinct_inits_set:
                        assoc.add(title_norm)
                    for an in aliases_norm:
                        if an in distinct_inits_set:
                            assoc.add(an)

                exact_keys, fuzzy_targets = _build_hub_match_keys(
                    title_norm, stem_norm, aliases_norm, init_norm
                )
                entry = _InitiativeDocEntry(
                    doc_id=int(row["doc_id"]),
                    lead_chunk_id=int(row["lead_chunk_id"]),
                    rel_path=rel_path,
                    display_name=display_name,
                    title_norm=title_norm,
                    stem_norm=stem_norm,
                    aliases_norm=aliases_norm,
                    init_norm=init_norm,
                    status_norm=status_norm,
                    mtime_ns=mtime_ns,
                    doc_ts=doc_ts,
                    is_hub=is_hub,
                    associated_initiatives=tuple(sorted(assoc)),
                    exact_keys=exact_keys,
                    fuzzy_targets=fuzzy_targets,
                )

                if init_norm:
                    docs_by_init_mut.setdefault(init_norm, []).append(entry)
                if is_hub:
                    all_hubs_mut.append(entry)
                    for ik in entry.associated_initiatives:
                        hubs_by_init_mut.setdefault(ik, []).append(entry)

            sort_key = lambda e: (-e.doc_ts, -e.mtime_ns, -e.doc_id)
            docs_by_init = {
                k: tuple(sorted(v, key=sort_key)) for k, v in docs_by_init_mut.items()
            }
            hubs_by_init = {
                k: tuple(sorted(v, key=sort_key)) for k, v in hubs_by_init_mut.items()
            }
            cache = _InitiativeHubCache(
                distinct_initiatives=tuple(sorted(distinct_inits_set)),
                docs_by_init=docs_by_init,
                hubs_by_init=hubs_by_init,
                all_hubs=tuple(sorted(all_hubs_mut, key=sort_key)),
            )
            self._hub_cached_version = index_version
            self._hub_cache = cache
            return cache

    def _match_initiatives_and_hubs(
        self,
        query: str,
        cache: _InitiativeHubCache,
        *,
        folder_filter: str | None = None,
    ) -> tuple[list[_InitiativeDocEntry], list[_InitiativeDocEntry]]:
        """Match query against indexed initiatives & hubs via exact tokens + fuzzy SequenceMatcher."""
        if not query or not query.strip():
            return [], []
        if not cache.distinct_initiatives and not cache.all_hubs:
            return [], []

        exact_tokens, phrases, fuzzy_candidates = _extract_query_initiative_probes(query)
        exact_probe = exact_tokens | phrases

        matched_inits: set[str] = set()
        matched_hubs_by_id: dict[int, _InitiativeDocEntry] = {}

        # 1. Match distinct indexed initiative tags (exact token/phrase + fuzzy for len >= 5).
        for init_key in cache.distinct_initiatives:
            init_compact = _compact_alnum(init_key)
            if init_key in exact_probe or (len(init_compact) >= 2 and init_compact in exact_probe):
                matched_inits.add(init_key)
                continue
            if len(init_compact) >= 5 and init_compact not in _GENERIC_FUZZY_IGNORE:
                if any(
                    _fuzzy_ratio_at_least(qc, tgt, 0.72)
                    for qc in fuzzy_candidates
                    for tgt in (init_key, init_compact)
                ):
                    matched_inits.add(init_key)

        # 2. Match hub notes (`initiatives/` docs and initiative-named hubs) via exact + fuzzy titles/stems/aliases.
        for hub in cache.all_hubs:
            if not _rel_path_matches_folder(hub.rel_path, folder_filter):
                continue
            is_match = bool(hub.exact_keys & exact_probe)
            if not is_match and fuzzy_candidates and hub.fuzzy_targets:
                for qc in fuzzy_candidates:
                    if any(_fuzzy_ratio_at_least(qc, tgt, 0.72) for tgt in hub.fuzzy_targets):
                        is_match = True
                        break
            if is_match:
                matched_hubs_by_id[hub.doc_id] = hub
                for ik in hub.associated_initiatives:
                    matched_inits.add(ik)

        # 3. Collect all hub docs for matched initiatives.
        for ik in sorted(matched_inits):
            for hub in cache.hubs_by_init.get(ik, ()):
                if _rel_path_matches_folder(hub.rel_path, folder_filter):
                    matched_hubs_by_id.setdefault(hub.doc_id, hub)

        # 4. Collect up to 12 newest active non-hub docs per matched initiative.
        hub_doc_ids = set(matched_hubs_by_id.keys())
        matched_active_docs: list[_InitiativeDocEntry] = []
        seen_active_doc_ids: set[int] = set(hub_doc_ids)

        for ik in sorted(matched_inits):
            added_for_init = 0
            # Prioritize explicit actionable task statuses (e.g. Doing / To Do / Waiting / Active / Backlog)
            # ahead of undated or N/A reference notes so task/board queries surface live tasks first.
            prioritized_docs = sorted(
                cache.docs_by_init.get(ik, ()),
                key=lambda e: (
                    0 if e.status_norm in _ACTIONABLE_DOC_STATUSES else 1,
                    -e.doc_ts,
                    -e.mtime_ns,
                    e.doc_id,
                ),
            )
            for doc in prioritized_docs:
                if added_for_init >= 12:
                    break
                if doc.doc_id in seen_active_doc_ids:
                    continue
                if doc.status_norm in _INACTIVE_DOC_STATUSES:
                    continue
                if not _rel_path_matches_folder(doc.rel_path, folder_filter):
                    continue
                seen_active_doc_ids.add(doc.doc_id)
                matched_active_docs.append(doc)
                added_for_init += 1

        matched_hubs = sorted(
            matched_hubs_by_id.values(),
            key=lambda e: (-e.doc_ts, -e.mtime_ns, e.doc_id),
        )
        matched_active_docs.sort(
            key=lambda e: (
                0 if e.status_norm in _ACTIONABLE_DOC_STATUSES else 1,
                -e.doc_ts,
                -e.mtime_ns,
                e.doc_id,
            )
        )
        return matched_hubs, matched_active_docs

    def _load_vectors_cached(
        self,
        conn: sqlite3.Connection,
        *,
        index_version: int,
        active_model: str,
    ) -> list[tuple[int, int, array.array]]:
        with self._cache_lock:
            if (
                self._cached_version == index_version
                and self._cached_model == active_model
                and self._cached_dim == self.embed_dim
            ):
                return self._cached_vectors

            rows = conn.execute(
                """
                SELECT chunk_id, doc_id, embedding_blob
                FROM chunks
                WHERE embedding_blob IS NOT NULL
                  AND embed_model = ?
                  AND embed_dim = ?
                """,
                (active_model, self.embed_dim),
            ).fetchall()

            loaded: list[tuple[int, int, array.array]] = []
            expected_bytes = self.embed_dim * 4
            for row in rows:
                blob = row["embedding_blob"]
                if isinstance(blob, (bytes, bytearray, memoryview)) and len(blob) == expected_bytes:
                    loaded.append((int(row["chunk_id"]), int(row["doc_id"]), unpack_vector_f32(bytes(blob))))

            self._cached_version = index_version
            self._cached_model = active_model
            self._cached_dim = self.embed_dim
            self._cached_vectors = loaded
            self._cache_reloads += 1
            return loaded

    def _folder_sql_clause(self, folder_filter: str | None) -> tuple[str, tuple[str, ...]]:
        if not folder_filter or not folder_filter.strip():
            return "", ()
        norm = folder_filter.strip().strip("/")
        if not norm:
            return "", ()
        escaped = _escape_like(norm)
        return " AND (d.rel_path = ? OR d.rel_path LIKE ? ESCAPE '\\')", (norm, f"{escaped}/%")

    def search(
        self,
        query: str,
        *,
        top_k: int = 10,
        tier0_k: int = 60,
        tier1_k: int = 30,
        max_chunks_per_doc: int = 2,
        max_total_chars: int = 16000,
        folder_filter: str | None = None,
        sensitivity_ceiling: SensitivityLevel | str | None = None,
        strict_prune_threshold: float = 0.08,
        noise_floor: float = 0.005,
    ) -> VaultRetrievalResult:
        """Execute Tier 0 -> Tier 1 -> Tier 2 hybrid local retrieval."""
        if not isinstance(query, str):
            raise ContractValidationError("query must be a string.")
        _validate_positive_int(top_k, "top_k", minimum=1)
        _validate_positive_int(tier0_k, "tier0_k", minimum=1)
        _validate_positive_int(tier1_k, "tier1_k", minimum=1)
        _validate_positive_int(max_chunks_per_doc, "max_chunks_per_doc", minimum=1)
        _validate_positive_int(max_total_chars, "max_total_chars", minimum=64)

        ceiling = (
            normalize_sensitivity(sensitivity_ceiling)
            if sensitivity_ceiling is not None
            else None
        )

        total_started = time.monotonic()
        now_ts = time.time()
        timings_ms: dict[str, float] = {}
        tiers_used: list[str] = []
        fallbacks: list[str] = []

        fts_expr, query_tokens = build_safe_fts5_query(query)
        folder_sql, folder_params = self._folder_sql_clause(folder_filter)

        conn = self._connect_readonly()
        try:
            docs_indexed = int(conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0])
            chunks_indexed = int(conn.execute("SELECT COUNT(*) FROM chunks").fetchone()[0])
            chunks_embedded = int(
                conn.execute(
                    "SELECT COUNT(*) FROM chunks WHERE embedding_blob IS NOT NULL AND embed_dim = ?",
                    (self.embed_dim,),
                ).fetchone()[0]
            )
            ver_row = conn.execute("SELECT value FROM meta WHERE key='index_version'").fetchone()
            index_version = int(ver_row[0]) if ver_row and str(ver_row[0]).isdigit() else 0

            # ---------------------------------------------------------------
            # Tier 0: Initiative/Hub + Structural + FTS5 BM25 + 1-Hop Graph
            # ---------------------------------------------------------------
            t0_started = time.monotonic()
            tier0_scores: dict[int, float] = {}
            tier0_doc_by_chunk: dict[int, int] = {}
            matched_via_map: dict[int, set[str]] = {}
            graph_hop_map: dict[int, int] = {}
            chunk_meta_by_cid: dict[int, tuple[float, float]] = {}  # cid -> (recency_boost, curation_adj)
            chunk_ts_by_cid: dict[int, float] = {}
            recent_call_cids: set[int] = set()

            if fts_expr:
                fts_rows = conn.execute(
                    f"""
                    SELECT c.chunk_id, c.doc_id, d.title_norm, d.stem_norm,
                           d.initiative, d.aliases_json,
                           d.display_name, d.rel_path, d.mtime_ns,
                           bm25(chunks_fts, 5.0, 2.5, 3.5, 4.0, 1.0) AS bm25_raw
                    FROM chunks_fts
                    JOIN chunks c ON c.chunk_id = chunks_fts.rowid
                    JOIN documents d ON d.doc_id = c.doc_id
                    WHERE chunks_fts MATCH ?{folder_sql}
                    ORDER BY bm25_raw ASC
                    LIMIT ?
                    """,
                    (fts_expr, *folder_params, tier0_k * 2),
                ).fetchall()

                norm_q = normalize_link_target(query)
                for row in fts_rows:
                    cid = int(row["chunk_id"])
                    did = int(row["doc_id"])
                    bm25_pos = max(0.0, -float(row["bm25_raw"]))
                    bonus = 0.0
                    title_norm = str(row["title_norm"])
                    stem_norm = str(row["stem_norm"])
                    init_norm = str(row["initiative"]).strip().lower()
                    if norm_q and norm_q in (title_norm, stem_norm, init_norm):
                        bonus += 3.0
                    else:
                        for tok in query_tokens:
                            if tok in title_norm or tok in stem_norm:
                                bonus += 1.0
                            elif init_norm and tok == init_norm:
                                bonus += 1.25
                    tier0_scores[cid] = bm25_pos + bonus
                    tier0_doc_by_chunk[cid] = did
                    matched_via_map.setdefault(cid, set()).add("fts5")
                    graph_hop_map[cid] = 0
                    dts = _extract_doc_timestamp(
                        str(row["display_name"]), str(row["rel_path"]), int(row["mtime_ns"] or 0)
                    )
                    chunk_ts_by_cid[cid] = dts
                    chunk_meta_by_cid[cid] = (
                        _compute_recency_boost(dts, now_ts),
                        _folder_curation_adjustment(str(row["rel_path"])),
                    )

                # Structural filename/title/initiative direct match bonus for notes whose title/initiative
                # matches even if FTS5 missed a punctuation variant.
                struct_rows = conn.execute(
                    f"""
                    SELECT d.doc_id, d.title_norm, d.stem_norm, d.initiative, d.aliases_json,
                           d.display_name, d.rel_path, d.mtime_ns, c.chunk_id
                    FROM documents d
                    JOIN chunks c ON c.doc_id = d.doc_id AND c.chunk_index = 0
                    WHERE 1=1{folder_sql}
                    """,
                    folder_params,
                ).fetchall()

                # Fuzzy query-token rescue for fast dictation / transposition typos (e.g. `adatper` -> `adapter`,
                # `spreadshet` -> `spreadsheet`) against indexed document titles/stems/initiatives.
                vocab: set[str] = set()
                matched_tokens_in_titles: set[str] = set()
                for row in struct_rows:
                    t_norm = str(row["title_norm"])
                    s_norm = str(row["stem_norm"])
                    i_norm = str(row["initiative"]).strip().lower()
                    for w in re.findall(r"[a-z0-9]{4,}", f"{t_norm} {s_norm} {i_norm}"):
                        vocab.add(w)
                    for tok in query_tokens:
                        if tok == i_norm or tok in t_norm or tok in s_norm:
                            matched_tokens_in_titles.add(tok)

                rescued_tokens: list[str] = []
                if vocab:
                    vocab_list = sorted(vocab)
                    existing_tok_set = set(query_tokens)
                    for tok in query_tokens:
                        if len(tok) < 5 or tok in matched_tokens_in_titles:
                            continue
                        for cand in difflib.get_close_matches(tok, vocab_list, n=2, cutoff=0.80):
                            if cand not in existing_tok_set and cand not in rescued_tokens:
                                rescued_tokens.append(cand)
                                if len(rescued_tokens) >= 6:
                                    break
                        if len(rescued_tokens) >= 6:
                            break

                effective_query_tokens = tuple(list(query_tokens) + rescued_tokens)
                if rescued_tokens:
                    rescue_fts = " OR ".join(f'"{t}"' for t in rescued_tokens)
                    rescue_rows = conn.execute(
                        f"""
                        SELECT c.chunk_id, c.doc_id, d.title_norm, d.stem_norm,
                               d.initiative, d.display_name, d.rel_path, d.mtime_ns,
                               bm25(chunks_fts, 5.0, 2.5, 3.5, 4.0, 1.0) AS bm25_raw
                        FROM chunks_fts
                        JOIN chunks c ON c.chunk_id = chunks_fts.rowid
                        JOIN documents d ON d.doc_id = c.doc_id
                        WHERE chunks_fts MATCH ?{folder_sql}
                        ORDER BY bm25_raw ASC
                        LIMIT ?
                        """,
                        (rescue_fts, *folder_params, tier0_k),
                    ).fetchall()
                    for rrow in rescue_rows:
                        cid = int(rrow["chunk_id"])
                        did = int(rrow["doc_id"])
                        bm25_pos = max(0.0, -float(rrow["bm25_raw"])) * 0.85
                        tier0_scores[cid] = max(tier0_scores.get(cid, 0.0), bm25_pos + 1.0)
                        tier0_doc_by_chunk[cid] = did
                        matched_via_map.setdefault(cid, set()).add("fts5_fuzzy")
                        graph_hop_map.setdefault(cid, 0)
                        if cid not in chunk_meta_by_cid:
                            dts = _extract_doc_timestamp(
                                str(rrow["display_name"]),
                                str(rrow["rel_path"]),
                                int(rrow["mtime_ns"] or 0),
                            )
                            chunk_ts_by_cid[cid] = dts
                            chunk_meta_by_cid[cid] = (
                                _compute_recency_boost(dts, now_ts),
                                _folder_curation_adjustment(str(rrow["rel_path"])),
                            )

                wants_recent_call = bool(_RECENT_CALL_CUE_RE.search(query))

                for row in struct_rows:
                    title_norm = str(row["title_norm"])
                    stem_norm = str(row["stem_norm"])
                    init_norm = str(row["initiative"]).strip().lower()
                    try:
                        aliases_norm = [
                            normalize_link_target(str(a))
                            for a in json.loads(row["aliases_json"] or "[]")
                        ]
                    except ValueError:
                        aliases_norm = []
                    struct_bonus = 0.0
                    if norm_q and norm_q in (title_norm, stem_norm, init_norm, *aliases_norm):
                        struct_bonus += 4.0
                    elif effective_query_tokens:
                        hits = sum(
                            1
                            for tok in effective_query_tokens
                            if tok == init_norm
                            or re.search(rf"\b{re.escape(tok)}\b", title_norm)
                            or re.search(rf"\b{re.escape(tok)}\b", stem_norm)
                        )
                        if hits:
                            struct_bonus += 1.5 * hits
                    # Recent-call boost: when the user explicitly references a call/meeting
                    # that just ended, elevate dated meeting notes from the last 48 hours.
                    is_recent_call_match = False
                    if wants_recent_call and _DATED_MEETING_FILE_RE.match(str(row["display_name"])):
                        dts_call = _extract_doc_timestamp(
                            str(row["display_name"]),
                            str(row["rel_path"]),
                            int(row["mtime_ns"] or 0),
                        )
                        if dts_call > 0.0 and max(0.0, (now_ts - dts_call) / 86_400.0) <= 2.0:
                            struct_bonus += 5.5
                            is_recent_call_match = True
                    if struct_bonus > 0.0:
                        cid = int(row["chunk_id"])
                        did = int(row["doc_id"])
                        tier0_scores[cid] = tier0_scores.get(cid, 0.0) + struct_bonus
                        tier0_doc_by_chunk[cid] = did
                        matched_via_map.setdefault(cid, set()).add("structural")
                        if is_recent_call_match:
                            recent_call_cids.add(cid)
                            matched_via_map[cid].add("recent_call")
                        graph_hop_map.setdefault(cid, 0)
                        if cid not in chunk_meta_by_cid:
                            dts = _extract_doc_timestamp(
                                str(row["display_name"]),
                                str(row["rel_path"]),
                                int(row["mtime_ns"] or 0),
                            )
                            chunk_ts_by_cid[cid] = dts
                            chunk_meta_by_cid[cid] = (
                                _compute_recency_boost(dts, now_ts),
                                _folder_curation_adjustment(str(row["rel_path"])),
                            )

            # Data-driven Initiative & Hub Note Expansion (exact codes + fuzzy SequenceMatcher >= 0.72).
            hub_cache = self._load_initiative_hub_cache(conn, index_version=index_version)
            matched_hubs, matched_active_docs = self._match_initiatives_and_hubs(
                query, hub_cache, folder_filter=folder_filter
            )
            initiative_hub_cids: set[int] = set()
            initiative_doc_cids: set[int] = set()

            for hub in matched_hubs:
                cid = hub.lead_chunk_id
                tier0_scores[cid] = tier0_scores.get(cid, 0.0) + 12.0
                tier0_doc_by_chunk[cid] = hub.doc_id
                matched_via_map.setdefault(cid, set()).add("initiative_hub")
                graph_hop_map.setdefault(cid, 0)
                initiative_hub_cids.add(cid)
                chunk_ts_by_cid[cid] = hub.doc_ts
                chunk_meta_by_cid[cid] = (
                    _compute_recency_boost(hub.doc_ts, now_ts),
                    _folder_curation_adjustment(hub.rel_path),
                )

            for rank_idx, doc in enumerate(matched_active_docs):
                cid = doc.lead_chunk_id
                tier0_scores[cid] = tier0_scores.get(cid, 0.0) + max(6.0, 9.0 - rank_idx * 0.2)
                tier0_doc_by_chunk[cid] = doc.doc_id
                matched_via_map.setdefault(cid, set()).add("initiative")
                graph_hop_map.setdefault(cid, 0)
                initiative_doc_cids.add(cid)
                chunk_ts_by_cid[cid] = doc.doc_ts
                chunk_meta_by_cid[cid] = (
                    _compute_recency_boost(doc.doc_ts, now_ts),
                    _folder_curation_adjustment(doc.rel_path),
                )

            initiative_matched_count = len(initiative_hub_cids | initiative_doc_cids)

            # Apply date-aware recency + curated-over-raw structural multiplier to Tier 0 scores.
            for cid in list(tier0_scores.keys()):
                rec_b, cur_adj = chunk_meta_by_cid.get(cid, (0.0, 0.0))
                tier0_scores[cid] = tier0_scores[cid] * max(0.5, 1.0 + rec_b + cur_adj)

            tier0_ranked_ids = [
                cid
                for cid, _ in sorted(
                    tier0_scores.items(),
                    key=lambda kv: (-kv[1], -chunk_ts_by_cid.get(kv[0], 0.0), kv[0]),
                )[:tier0_k]
            ]
            bm25_rank_map: dict[int, int] = {
                cid: rank for rank, cid in enumerate(tier0_ranked_ids, start=1)
            }
            if tier0_ranked_ids:
                tiers_used.append("tier0_fts5")
            if initiative_matched_count > 0:
                tiers_used.append("tier0_initiative")

            # 1-hop bidirectional link expansion from top 5 Tier-0 seed documents.
            seed_doc_ids: list[int] = []
            for cid in tier0_ranked_ids:
                did = tier0_doc_by_chunk[cid]
                if did not in seed_doc_ids:
                    seed_doc_ids.append(did)
                if len(seed_doc_ids) >= 5:
                    break

            graph_added_ids: list[int] = []
            if seed_doc_ids:
                placeholders = ",".join("?" for _ in seed_doc_ids)
                seed_meta_rows = conn.execute(
                    f"""
                    SELECT doc_id, stem_norm, title_norm, aliases_json
                    FROM documents
                    WHERE doc_id IN ({placeholders})
                    """,
                    tuple(seed_doc_ids),
                ).fetchall()

                # Outgoing link targets from seed docs.
                out_targets = {
                    str(r["dst_norm"])
                    for r in conn.execute(
                        f"SELECT DISTINCT dst_norm FROM links WHERE src_doc_id IN ({placeholders})",
                        tuple(seed_doc_ids),
                    ).fetchall()
                    if r["dst_norm"]
                }

                # Normalized identifiers of seed docs for incoming backlink matching.
                seed_names: set[str] = set()
                for srow in seed_meta_rows:
                    if srow["stem_norm"]:
                        seed_names.add(str(srow["stem_norm"]))
                    if srow["title_norm"]:
                        seed_names.add(str(srow["title_norm"]))
                    try:
                        for alias in json.loads(srow["aliases_json"] or "[]"):
                            an = normalize_link_target(str(alias))
                            if an:
                                seed_names.add(an)
                    except ValueError:
                        pass

                neighbor_doc_ids: list[int] = []
                neighbor_seen: set[int] = set(seed_doc_ids)

                # Match outgoing targets against documents (stem_norm, title_norm, aliases).
                if out_targets:
                    all_docs = conn.execute(
                        f"""
                        SELECT d.doc_id, d.stem_norm, d.title_norm, d.aliases_json
                        FROM documents d
                        WHERE 1=1{folder_sql}
                        """,
                        folder_params,
                    ).fetchall()
                    for drow in all_docs:
                        did = int(drow["doc_id"])
                        if did in neighbor_seen:
                            continue
                        cand_keys = {str(drow["stem_norm"]), str(drow["title_norm"])}
                        try:
                            for alias in json.loads(drow["aliases_json"] or "[]"):
                                an = normalize_link_target(str(alias))
                                if an:
                                    cand_keys.add(an)
                        except ValueError:
                            pass
                        if cand_keys & out_targets:
                            neighbor_seen.add(did)
                            neighbor_doc_ids.append(did)

                # Match incoming backlinks: docs linking TO any seed doc identifier.
                if seed_names:
                    sn_list = sorted(seed_names)
                    sn_ph = ",".join("?" for _ in sn_list)
                    in_rows = conn.execute(
                        f"""
                        SELECT DISTINCT l.src_doc_id
                        FROM links l
                        JOIN documents d ON d.doc_id = l.src_doc_id
                        WHERE l.dst_norm IN ({sn_ph}){folder_sql}
                        """,
                        (*sn_list, *folder_params),
                    ).fetchall()
                    for irow in in_rows:
                        did = int(irow["src_doc_id"])
                        if did not in neighbor_seen:
                            neighbor_seen.add(did)
                            neighbor_doc_ids.append(did)

                if neighbor_doc_ids:
                    capped_neighbors = neighbor_doc_ids[:15]
                    n_ph = ",".join("?" for _ in capped_neighbors)
                    lead_rows = conn.execute(
                        f"""
                        SELECT c.chunk_id, c.doc_id
                        FROM chunks c
                        WHERE c.doc_id IN ({n_ph})
                          AND c.chunk_index = (
                              SELECT MIN(c2.chunk_index) FROM chunks c2 WHERE c2.doc_id = c.doc_id
                          )
                        """,
                        tuple(capped_neighbors),
                    ).fetchall()
                    lead_by_doc = {int(r["doc_id"]): int(r["chunk_id"]) for r in lead_rows}
                    for did in capped_neighbors:
                        cid = lead_by_doc.get(did)
                        if cid is None or cid in bm25_rank_map:
                            continue
                        graph_added_ids.append(cid)
                        graph_hop_map[cid] = 1
                        matched_via_map.setdefault(cid, set()).add("link_graph")

            if graph_added_ids:
                tiers_used.append("tier0_graph")

            timings_ms["tier0"] = (time.monotonic() - t0_started) * 1000.0

            # ---------------------------------------------------------------
            # Tier 1: Dense Semantic Vector Recall + RRF Fusion
            # ---------------------------------------------------------------
            t1_started = time.monotonic()
            vector_rank_map: dict[int, int] = {}
            rrf_scores: dict[int, float] = {}
            tier1_candidates = 0

            if self.embedder is None:
                fallbacks.append("tier1_disabled")
            elif chunks_embedded == 0:
                fallbacks.append("tier1_no_embeddings")
            else:
                active_model = str(getattr(self.embedder, "model_name", "local-embedding"))
                cached_vecs = self._load_vectors_cached(
                    conn, index_version=index_version, active_model=active_model
                )
                if not cached_vecs:
                    fallbacks.append("tier1_no_matching_embeddings")
                else:
                    allowed_doc_ids: set[int] | None = None
                    if folder_sql:
                        allowed_doc_ids = {
                            int(r["doc_id"])
                            for r in conn.execute(
                                f"SELECT d.doc_id FROM documents d WHERE 1=1{folder_sql}",
                                folder_params,
                            ).fetchall()
                        }

                    try:
                        if hasattr(self.embedder, "embed_query"):
                            raw_q_vec = self.embedder.embed_query(query)  # type: ignore[attr-defined]
                        else:
                            raw_q_vec = self.embedder.embed_texts([query], batch_size=1)[0]
                        q_norm = truncate_and_normalize_vector(raw_q_vec, self.embed_dim)
                        q_arr = array.array("f", q_norm)
                    except Exception as exc:
                        fallbacks.append(f"tier1_embed_error:{type(exc).__name__}")
                        q_arr = None

                    if q_arr is not None:
                        mul = operator.mul
                        scored_vecs: list[tuple[float, int]] = []
                        for cid, did, c_arr in cached_vecs:
                            if allowed_doc_ids is not None and did not in allowed_doc_ids:
                                continue
                            sim = float(sum(map(mul, q_arr, c_arr)))
                            scored_vecs.append((sim, cid))
                        top_vecs = heapq.nlargest(tier0_k, scored_vecs, key=lambda x: (x[0], -x[1]))
                        for rank, (_sim, cid) in enumerate(top_vecs, start=1):
                            vector_rank_map[cid] = rank
                            matched_via_map.setdefault(cid, set()).add("vector")
                            graph_hop_map.setdefault(cid, 0)
                        tier1_candidates = len(vector_rank_map)
                        if tier1_candidates > 0:
                            tiers_used.append("tier1_vector")

            # Combine candidates via RRF with date-aware recency, curation, and initiative boosts.
            all_cand_ids: list[int] = []
            seen_cands: set[int] = set()
            for cid in (*tier0_ranked_ids, *graph_added_ids, *vector_rank_map.keys()):
                if cid not in seen_cands:
                    seen_cands.add(cid)
                    all_cand_ids.append(cid)

            missing_meta_cids = [cid for cid in all_cand_ids if cid not in chunk_meta_by_cid]
            if missing_meta_cids:
                m_ph = ",".join("?" for _ in missing_meta_cids)
                meta_rows = conn.execute(
                    f"""
                    SELECT c.chunk_id, d.display_name, d.rel_path, d.mtime_ns
                    FROM chunks c
                    JOIN documents d ON d.doc_id = c.doc_id
                    WHERE c.chunk_id IN ({m_ph})
                    """,
                    tuple(missing_meta_cids),
                ).fetchall()
                for mr in meta_rows:
                    mcid = int(mr["chunk_id"])
                    dts = _extract_doc_timestamp(
                        str(mr["display_name"]), str(mr["rel_path"]), int(mr["mtime_ns"] or 0)
                    )
                    chunk_ts_by_cid[mcid] = dts
                    chunk_meta_by_cid[mcid] = (
                        _compute_recency_boost(dts, now_ts),
                        _folder_curation_adjustment(str(mr["rel_path"])),
                    )

            graph_rank_map = {cid: idx for idx, cid in enumerate(graph_added_ids, start=1)}

            for cid in all_cand_ids:
                score = 0.0
                if cid in bm25_rank_map:
                    score += 1.0 / (RRF_K + bm25_rank_map[cid])
                elif cid in graph_rank_map:
                    score += 1.0 / (RRF_K + min(tier0_k, 8 + graph_rank_map[cid]))
                if cid in vector_rank_map:
                    score += 1.0 / (RRF_K + vector_rank_map[cid])
                if cid in initiative_hub_cids:
                    score += 0.012
                elif cid in initiative_doc_cids:
                    score += 0.008
                rec_b, cur_adj = chunk_meta_by_cid.get(cid, (0.0, 0.0))
                score *= max(0.5, 1.0 + rec_b + cur_adj)
                rrf_scores[cid] = score

            candidate_ids = sorted(
                all_cand_ids,
                key=lambda cid: (
                    -rrf_scores[cid],
                    -chunk_ts_by_cid.get(cid, 0.0),
                    bm25_rank_map.get(cid, 10**6),
                    cid,
                ),
            )[:tier1_k]

            # Ensure matched initiative hub chunks and explicit recent-call notes always survive into Tier 2.
            preserved_t0 = sorted(initiative_hub_cids | recent_call_cids)
            if preserved_t0:
                missing_preserved = [
                    cid for cid in preserved_t0 if cid not in candidate_ids
                ]
                if missing_preserved:
                    candidate_ids = (missing_preserved + candidate_ids)[:tier1_k]

            timings_ms["tier1"] = (time.monotonic() - t1_started) * 1000.0

            # Hydrate candidate chunk records from SQLite.
            hydrated: dict[int, sqlite3.Row] = {}
            if candidate_ids:
                c_ph = ",".join("?" for _ in candidate_ids)
                rows = conn.execute(
                    f"""
                    SELECT c.chunk_id, c.doc_id, c.chunk_index, c.heading_path,
                           c.text, c.sensitivity AS chunk_sensitivity,
                           d.rel_path, d.display_name, d.title, d.tags_json,
                           d.initiative, d.tldr, d.mtime_ns, d.sensitivity AS doc_sensitivity
                    FROM chunks c
                    JOIN documents d ON d.doc_id = c.doc_id
                    WHERE c.chunk_id IN ({c_ph})
                    """,
                    tuple(candidate_ids),
                ).fetchall()
                hydrated = {int(r["chunk_id"]): r for r in rows}

            ordered_rows = [hydrated[cid] for cid in candidate_ids if cid in hydrated]

            # Deduplicate raw meeting transcripts when a curated summary with same YYYY-MM-DD HHMM exists.
            ordered_rows = _deduplicate_raw_meeting_transcripts(ordered_rows, ceiling=ceiling)

            # ---------------------------------------------------------------
            # Tier 2: Cross-Encoder Reranker Classifier
            # ---------------------------------------------------------------
            t2_started = time.monotonic()
            rerank_by_cid: dict[int, RerankScore] = {}
            rerank_eff_score: dict[int, float] = {}
            tier2_candidates = 0

            if self.reranker is None:
                fallbacks.append("tier2_disabled")
            elif ordered_rows:
                rerank_docs: list[str] = []
                for r in ordered_rows:
                    header = (
                        f"{r['title']} — {r['heading_path']}"
                        if r["heading_path"]
                        else f"{r['title']}"
                    )
                    init_label = str(r["initiative"] or "").strip()
                    if init_label:
                        header = f"[Initiative: {init_label}] {header}"
                    rerank_docs.append(f"{header}\n{r['text']}")
                try:
                    rr_scores = self.reranker.rerank(query, rerank_docs)
                    for rs in rr_scores:
                        if 0 <= rs.index < len(ordered_rows):
                            cid = int(ordered_rows[rs.index]["chunk_id"])
                            rerank_by_cid[cid] = rs
                            matched_via_map.setdefault(cid, set()).add("rerank")
                            rec_b, cur_adj = chunk_meta_by_cid.get(cid, (0.0, 0.0))
                            init_b = (
                                0.30
                                if cid in initiative_hub_cids
                                else (0.18 if cid in initiative_doc_cids else 0.0)
                            )
                            # Additive structural floor ensures concise matched initiative hub
                            # and active task cards are not drowned out by long verbose transcripts
                            # whose raw cross-encoder logits skew higher solely from length.
                            init_add = (
                                0.35
                                if cid in initiative_hub_cids
                                else (
                                    0.25
                                    if cid in recent_call_cids
                                    else (0.18 if cid in initiative_doc_cids else 0.0)
                                )
                            )
                            rerank_eff_score[cid] = (
                                rs.calibrated_score * max(0.5, 1.0 + rec_b + cur_adj + init_b)
                                + init_add
                            )
                    tier2_candidates = len(rerank_by_cid)
                    if tier2_candidates > 0:
                        tiers_used.append("tier2_rerank")
                        ordered_rows.sort(
                            key=lambda r: (
                                -rerank_eff_score.get(int(r["chunk_id"]), -1e9),
                                -rrf_scores.get(int(r["chunk_id"]), 0.0),
                                -chunk_ts_by_cid.get(int(r["chunk_id"]), 0.0),
                                int(r["chunk_id"]),
                            )
                        )
                        # Guarantee at least one matched initiative hub chunk stays at the front
                        # when an explicit initiative matched in Tier 0.
                        if initiative_hub_cids:
                            hub_rows = [r for r in ordered_rows if int(r["chunk_id"]) in initiative_hub_cids]
                            if hub_rows:
                                lead_hub = hub_rows[0]
                                ordered_rows = [lead_hub] + [
                                    r for r in ordered_rows if int(r["chunk_id"]) != int(lead_hub["chunk_id"])
                                ]
                except Exception as exc:
                    fallbacks.append(f"tier2_rerank_error:{type(exc).__name__}")

            timings_ms["tier2"] = (time.monotonic() - t2_started) * 1000.0

            # ---------------------------------------------------------------
            # Tier-2 Relevance Floor, Strict Threshold & Dominant-Doc Expansion
            # ---------------------------------------------------------------
            dominant_doc_id: int | None = None
            dominant_doc_cap = max_chunks_per_doc
            filtered_by_sensitivity = 0
            max_calibrated = (
                max((rs.calibrated_score for rs in rerank_by_cid.values()), default=0.0)
                if rerank_by_cid
                else None
            )

            if max_calibrated is not None:
                # 1. Whole-query noise floor: when cross-encoder ran, zero initiative hub matched,
                #    and EVERY chunk scores near zero (< 0.015), drop unrelated vault noise cleanly.
                if not initiative_hub_cids and max_calibrated < 0.015:
                    ordered_rows = []
                    fallbacks.append("tier2_below_relevance_floor")
                else:
                    # 2. Unconditional strict-file relevance guard & tail-noise pruning whenever
                    #    cross-encoder ran: prevents low-relevance 0.000/0.001 personal/strict files
                    #    from sneaking into unrelated queries even when max_calibrated is modest (< 0.15).
                    pruned_rows: list[sqlite3.Row] = []
                    for row in ordered_rows:
                        cid = int(row["chunk_id"])
                        if cid in initiative_hub_cids:
                            pruned_rows.append(row)
                            continue
                        rs = rerank_by_cid.get(cid)
                        cal = rs.calibrated_score if rs is not None else 0.0
                        c_sens = normalize_sensitivity(str(row["chunk_sensitivity"]))
                        d_sens = normalize_sensitivity(str(row["doc_sensitivity"]))
                        row_sens = c_sens if c_sens.rank >= d_sens.rank else d_sens
                        if row_sens == SensitivityLevel.STRICT and cal < float(strict_prune_threshold):
                            filtered_by_sensitivity += 1
                            continue
                        if cal < float(noise_floor) and cid not in initiative_doc_cids and cid not in recent_call_cids:
                            continue
                        pruned_rows.append(row)
                    ordered_rows = pruned_rows

                    # 3. Dominant-document expansion: when #1 reranked non-strict curated doc is a
                    #    strong match (>= 0.45) and caller allows multi-chunk docs (max_chunks_per_doc >= 2),
                    #    pull up to 4 sibling sections in natural chunk_index order so plans/drafts aren't
                    #    chopped to 2 fragments — while skipping raw/dated meeting transcripts so they
                    #    never starve other distinct documents.
                    if ordered_rows and max_chunks_per_doc >= 2:
                        top_row = ordered_rows[0]
                        top_cid = int(top_row["chunk_id"])
                        top_rs = rerank_by_cid.get(top_cid)
                        top_cal = top_rs.calibrated_score if top_rs is not None else 0.0
                        top_c_sens = normalize_sensitivity(str(top_row["chunk_sensitivity"]))
                        top_d_sens = normalize_sensitivity(str(top_row["doc_sensitivity"]))
                        top_eff_sens = top_c_sens if top_c_sens.rank >= top_d_sens.rank else top_d_sens
                        top_heading_low = str(top_row["heading_path"] or "").lower()
                        top_name = str(top_row["display_name"] or "")
                        is_transcript_doc = (
                            "transcript" in top_heading_low
                            or bool(_DATED_MEETING_FILE_RE.match(top_name))
                        )
                        if top_cal >= 0.45 and top_eff_sens != SensitivityLevel.STRICT and not is_transcript_doc:
                            dominant_doc_id = int(top_row["doc_id"])
                            dominant_doc_cap = min(top_k, max(max_chunks_per_doc, 4))
                            sib_rows = conn.execute(
                                """
                                SELECT c.chunk_id, c.doc_id, c.chunk_index, c.heading_path,
                                       c.text, c.sensitivity AS chunk_sensitivity,
                                       d.rel_path, d.display_name, d.title, d.tags_json,
                                       d.initiative, d.tldr, d.mtime_ns, d.sensitivity AS doc_sensitivity
                                FROM chunks c
                                JOIN documents d ON d.doc_id = c.doc_id
                                WHERE c.doc_id = ?
                                ORDER BY c.chunk_index ASC
                                LIMIT ?
                                """,
                                (dominant_doc_id, dominant_doc_cap),
                            ).fetchall()
                            if len(sib_rows) > 1:
                                sib_cids = {int(sr["chunk_id"]) for sr in sib_rows}
                                for sr in sib_rows:
                                    scid = int(sr["chunk_id"])
                                    matched_via_map.setdefault(scid, set()).add("dominant_doc")
                                    if scid not in rerank_eff_score:
                                        rerank_eff_score[scid] = round(
                                            max(0.10, rerank_eff_score.get(top_cid, top_cal) * 0.65),
                                            6,
                                        )
                                ordered_rows = list(sib_rows) + [
                                    r for r in ordered_rows if int(r["chunk_id"]) not in sib_cids
                                ]

            # ---------------------------------------------------------------
            # Sensitivity Ceiling, Per-Doc Diversity Cap & Char Budget
            # ---------------------------------------------------------------
            final_chunks: list[RetrievedChunk] = []
            per_doc_counts: dict[int, int] = {}
            total_chars = 0

            for row in ordered_rows:
                if len(final_chunks) >= top_k:
                    break
                cid = int(row["chunk_id"])
                did = int(row["doc_id"])
                chunk_sens = normalize_sensitivity(str(row["chunk_sensitivity"]))
                doc_sens = normalize_sensitivity(str(row["doc_sensitivity"]))
                eff_sens = chunk_sens if chunk_sens.rank >= doc_sens.rank else doc_sens

                if ceiling is not None and eff_sens.rank > ceiling.rank:
                    filtered_by_sensitivity += 1
                    continue

                doc_cap = dominant_doc_cap if (dominant_doc_id is not None and did == dominant_doc_id) else max_chunks_per_doc
                if per_doc_counts.get(did, 0) >= doc_cap:
                    continue

                chunk_text = str(row["text"])
                if total_chars + len(chunk_text) > max_total_chars:
                    remaining = max_total_chars - total_chars
                    if not final_chunks and remaining >= 64:
                        chunk_text = chunk_text[:remaining].rstrip()
                    else:
                        continue

                try:
                    tags_tuple = tuple(
                        str(t) for t in json.loads(row["tags_json"] or "[]") if str(t).strip()
                    )
                except ValueError:
                    tags_tuple = ()

                rs = rerank_by_cid.get(cid)
                rrf_val = rrf_scores.get(cid, 0.0)
                final_score = rerank_eff_score[cid] if cid in rerank_eff_score else rrf_val

                final_chunks.append(
                    RetrievedChunk(
                        chunk_id=cid,
                        doc_id=did,
                        rel_path=str(row["rel_path"]),
                        display_name=str(row["display_name"]),
                        title=str(row["title"]),
                        heading_path=str(row["heading_path"]),
                        chunk_index=int(row["chunk_index"]),
                        text=chunk_text,
                        sensitivity=eff_sens,
                        tags=tags_tuple,
                        initiative=str(row["initiative"]),
                        tldr=str(row["tldr"]),
                        score=final_score,
                        raw_rerank_score=rs.raw_score if rs is not None else None,
                        calibrated_score=rs.calibrated_score if rs is not None else None,
                        bm25_rank=bm25_rank_map.get(cid),
                        vector_rank=vector_rank_map.get(cid),
                        rrf_score=rrf_val,
                        graph_hop=graph_hop_map.get(cid, 0),
                        matched_via=tuple(sorted(matched_via_map.get(cid, ()))),
                    )
                )
                per_doc_counts[did] = per_doc_counts.get(did, 0) + 1
                total_chars += len(chunk_text)

            highest_sens = max(
                (c.sensitivity for c in final_chunks),
                key=lambda s: s.rank,
                default=SensitivityLevel.LOW,
            )
            timings_ms["total"] = (time.monotonic() - total_started) * 1000.0

            trace = VaultTraversalTrace(
                query_tokens=query_tokens,
                docs_indexed=docs_indexed,
                chunks_indexed=chunks_indexed,
                chunks_embedded=chunks_embedded,
                tier0_candidates=len(tier0_ranked_ids),
                tier0_graph_added=len(graph_added_ids),
                tier1_candidates=tier1_candidates,
                tier2_candidates=tier2_candidates,
                final_count=len(final_chunks),
                tiers_used=tuple(tiers_used),
                fallbacks=tuple(fallbacks),
                timings_ms=timings_ms,
                highest_sensitivity=highest_sens,
                filtered_by_sensitivity=filtered_by_sensitivity,
                index_version=index_version,
                initiative_matched=initiative_matched_count,
            )
            return VaultRetrievalResult(
                query=query,
                final_chunks=tuple(final_chunks),
                trace=trace,
            )
        finally:
            conn.close()


__all__ = [
    "DEFAULT_CHUNK_OVERLAP_CHARS",
    "DEFAULT_EMBED_DIM",
    "DEFAULT_HTTP_TIMEOUT_S",
    "DEFAULT_MAX_CHUNK_CHARS",
    "DEFAULT_MAX_FILE_BYTES",
    "DEFAULT_MAX_PDF_CHARS",
    "DEFAULT_MAX_RERANK_DOC_CHARS",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "DEFAULT_TARGET_CHUNK_CHARS",
    "EmbeddingBackend",
    "LocalEmbeddingClient",
    "LocalRerankerClient",
    "MIN_EMBED_DIM",
    "RRF_K",
    "RerankScore",
    "RerankerBackend",
    "RetrievedChunk",
    "SUPPORTED_EXTENSIONS",
    "SyncStats",
    "TieredVaultRetriever",
    "VAULT_INDEX_SCHEMA_VERSION",
    "VaultClientError",
    "VaultIndexError",
    "VaultIndexer",
    "VaultRetrievalResult",
    "VaultSecurityError",
    "VaultTraversalTrace",
    "build_safe_fts5_query",
    "chunk_markdown",
    "classify_text_sensitivity",
    "ensure_safe_db_path",
    "extract_links",
    "load_secret_key",
    "normalize_link_target",
    "pack_vector_f32",
    "parse_frontmatter",
    "parse_strict_json",
    "post_local_json",
    "sigmoid_calibrate",
    "truncate_and_normalize_vector",
    "unpack_vector_f32",
    "validate_local_endpoint_url",
]
