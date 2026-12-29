"""Portable Masked Mirror Workspace & macOS Seatbelt Sandbox Core (Python 3 stdlib only).

Implements a zero-dependency, fail-closed bidirectional masked mirror for vaults
and codebases so cloud-connected coding/writing agents operate ONLY inside an
OS-sandboxed masked git mirror (`mirror-base`) and never touch raw private files:

1. **Contracts & Profiles**: `ProjectMirrorConfig`, `MirrorSyncResult`,
   `MirrorFileDiff`, `MirrorDiffReport`, `MirrorApplyResult`, `SandboxRunResult`,
   `MirrorSecurityError`, `MirrorConflictError`.
2. **Persistent Rotatable Per-Project Pseudonym Store (`ProjectPseudonymStore`)**:
   Persists bijective entity/path/stem mappings and file manifest in
   `state_dir / "pseudonym_map.json"` with strict `0700` dir and `0600` atomic
   `O_NOFOLLOW` writes (zero symlinks, zero `os.chmod` calls).
3. **Incremental `Real -> Mirror` Sync (`sync_project_mirror`)**:
   Stat-fast incremental sync with local git repo initialization (`mirror-base`),
   `vault` profile (sensitivity classification, STRICT exclusion/stubs, filename
   and `[[wikilink]]` stem masking) and `code` profile (preserves runnable syntax
   and identifiers while permanently stripping Hard Safety Floor secrets/IDs/paths
   and masking personal emails/phones), optional read-only `_live/` snapshots,
   and fail-closed `verify_no_outbound_leaks` before any write.
4. **`Mirror -> Real` Diff, Deterministic Un-Mask, Reconciliation & Apply**:
   `inspect_mirror_diff` and `apply_mirror_diff` with `_live/` isolation,
   unresolved-placeholder detection, SHA-256 3-way conflict detection,
   STRICT-excluded edit blocking, unified diffs, and atomic `O_NOFOLLOW` writes.
5. **macOS OS-Level Seatbelt Sandbox (`build_seatbelt_sandbox_profile`,
   `run_in_masked_sandbox`)**:
   Generates macOS Seatbelt `(version 1)` profiles with correct last-rule-wins
   precedence (denying sensitive home dirs, `source_root`, `state_dir`, and
   `deny_paths` BEFORE allowing `mirror_root`) and executes commands with a
   scrubbed environment and `shell=False`.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import contextlib
import difflib
import errno
import fnmatch
import hashlib
import json
import math
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Literal, Mapping, Sequence

from .airlock import (
    AirlockConfig,
    AirlockMode,
    AirlockSecurityError,
    AirlockSession,
    ENTITY_TYPES,
    EntitySpan,
    MIRROR_AEAD_MAGIC,
    OptionalDependencyError,
    SessionVault,
    TYPED_TOKEN_RE,
    _FILE_URI_QUOTED_RE,
    _FILE_URI_RE,
    _NON_PII_ID_PREFIX_RE,
    _OTP_FORWARD_RE,
    _OTP_REVERSE_RE,
    _PEM_COMPLETE_RE,
    _PEM_TRUNCATED_RE,
    _POSIX_PATH_RE,
    _POSIX_QUOTED_PATH_RE,
    _PROVIDER_SECRET_RE,
    _TILDE_PATH_RE,
    _TILDE_QUOTED_PATH_RE,
    _WINDOWS_PATH_RE,
    _WINDOWS_QUOTED_PATH_RE,
    _detect_labeled_secret_spans,
    _has_provider_secret,
    _has_unescaped_userinfo,
    _is_sensitive_query_param,
    _iter_provider_secret_spans,
    _trim_balanced_url,
    _unquote_deep,
    decrypt_aead_payload,
    encrypt_aead_payload,
    has_local_path as _has_surviving_local_path,
    is_valid_vault_entry,
    matches_secret_when_unquoted as _matches_secret_when_unquoted,
    redact_hard_floor_financial_and_ids,
    redact_local_paths,
)
from .contracts import (
    ContractValidationError,
    CoreGatewayError,
    DEFAULT_MAX_TURNS,
    DEFAULT_MAX_WALL_SECONDS,
    LocalStrictFallbackFn,
    SANDBOX_AGENT_SYSTEM_PREFIX,
    SANDBOX_DEAD_END_ERROR_CODES,
    SandboxAgentError,
    SandboxStatus,
    SensitivityLevel,
    StrictFilePolicy,
    normalize_sensitivity,
)
from .diff_risk import (
    DiffRiskEntry,
    DiffRiskReport,
    scan_diff_risks,
)
from .entity_seeder import (
    EntitySeedManager,
    EntitySeederError,
    EntitySeederSecurityError,
    SEED_STATE_ENC_FILENAME,
    SEED_STATE_JSON_FILENAME,
    SeedSourceSpec,
    merge_known_entities,
)
from .keystore import (
    KeyFileKeyStore,
    KeyStoreError,
    MirrorKeyStore,
    atomic_write_nofollow as _keystore_atomic_write_nofollow,
    open_dir_nofollow as _keystore_open_dir_nofollow,
    read_regular_file_nofollow as _keystore_read_regular_file_nofollow,
    read_regular_file_stat_nofollow as _keystore_read_regular_file_stat_nofollow,
    resolve_default_keystore,
)
from .telemetry import (
    open_parent_dir_nofollow,
    reject_symlinks,
    sanitize_audit_text,
    utc_now_iso,
)
from .router import (
    _STRICT_FOLDER_TOKENS as _ROUTER_STRICT_FOLDER_TOKENS,
    _WORK_GOVERNANCE_CUE_RE,
    _detect_hard_strict_reason,
    _has_hard_strict_content,
    _has_strong_b2b_work_context,
    classify_text_sensitivity,
    has_sk_secret_token,
    has_valid_iban,
    is_valid_iban,
    iter_sk_secret_token_spans,
    iter_valid_iban_spans,
    parse_frontmatter,
)


# ---------------------------------------------------------------------------
# Constants & Types
# ---------------------------------------------------------------------------

MirrorProfile = Literal["vault", "code"]
MirrorMode = Literal["persistent", "ephemeral"]

MIRROR_STORE_SCHEMA_VERSION = "masked_mirror_store.v1"
MIRROR_MANIFEST_SCHEMA_VERSION = "masked_mirror_manifest.v1"
MIRROR_REGISTRY_SCHEMA_VERSION = "masked_mirror_registry.v1"
MIRROR_SYNC_PROGRESS_SCHEMA_VERSION = "mirror_sync_progress.v1"
MIRROR_SYNC_PROGRESS_FILENAME = "sync_progress.json"
MIRROR_SYNC_LOCK_FILENAME = "sync.lock"
MIRROR_SYNC_PROGRESS_MAX_BYTES = 16 * 1024  # 16 KiB
MIRROR_SYNC_PROGRESS_STALE_SECONDS = 30 * 60.0  # 30 minutes
MIRROR_SYNC_PROGRESS_LOCK_GRACE_SECONDS = 15.0
MIRROR_SYNC_PROGRESS_THROTTLE_SECONDS = 0.3
MIRROR_PARALLEL_BATCH_SIZE = 40
MIRROR_PARALLEL_MAX_WORKERS = 6
_SYNC_PROGRESS_VALID_STATES: frozenset[str] = frozenset({"idle", "syncing", "error"})
_SYNC_PROGRESS_VALID_PHASES: frozenset[str] = frozenset(
    {"idle", "scanning", "masking", "committing", "done", "error"}
)
_SYNC_PROGRESS_ERROR_CODE_RE = re.compile(r"^[a-z0-9_]{0,64}$")
_SYNC_PROGRESS_ISO_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$"
)
STAGED_PROPOSAL_SCHEMA_VERSION = "staged_proposal.v1"
MIRROR_POLICY_FINGERPRINT_VERSION = 3
MIRROR_CODE_SYNTAX_POLICY_VERSION = 2
MIRROR_BRANCH_NAME = "mirror-base"
MIRROR_GIT_USER_NAME = "Airlock Mirror"
MIRROR_GIT_USER_EMAIL = "airlock-mirror@localhost.invalid"
LIVE_DIR_PREFIX = "_live"
DEFAULT_STRICT_STUB_TEXT = "[STRICT_EXCLUDED — not synced to cloud mirror]\n"
DEFAULT_MAX_FILE_BYTES = 2_000_000
DEFAULT_PROPOSAL_MAX_BYTES = 20_000_000
DEFAULT_PROPOSAL_MAX_AGE_SECONDS = 7 * 86400.0
_PROPOSAL_ID_RE = re.compile(r"^prop_[a-f0-9]{8}$")
_PROPOSAL_ID_INLINE_RE = re.compile(r"\b(prop_[a-f0-9]{8})\b")
_PROPOSAL_ID_LABELED_RE = re.compile(r"(?i:Proposal\s+ID)\s*:\s*`?(prop_[a-f0-9]{8})\b`?")

HARD_SAFETY_FLOOR_LABELS: tuple[str, ...] = (
    "SECRET",
    "IBAN",
    "NATIONAL_ID",
    "CARD",
    "LOCAL_PATH",
)
_HARD_FLOOR_SET: frozenset[str] = frozenset(HARD_SAFETY_FLOOR_LABELS)
_AIRLOCK_HARD_FLOOR_LABELS: frozenset[str] = frozenset({"SECRET", "IBAN", "NATIONAL_ID", "CARD"})
_CODE_DISABLED_LABELS: frozenset[str] = frozenset({"PERSON", "ORG", "LOC", "DATE", "AMOUNT"})

_ALWAYS_SKIP_DIRS: frozenset[str] = frozenset({
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".obsidian",
    ".trash",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".next",
    ".turbo",
    ".tox",
    ".nox",
    "htmlcov",
    ".netlify",
    ".vercel",
    ".contentlayer",
    ".svelte-kit",
    ".nuxt",
    ".astro",
    ".vite",
    ".parcel-cache",
    ".claude",
    ".codex",
    ".t3",
})
_ALWAYS_SKIP_BASENAMES: frozenset[str] = frozenset({
    ".DS_Store",
    ".env",
})
_ALWAYS_SKIP_EXTENSIONS: frozenset[str] = frozenset({
    ".pem",
    ".key",
    ".p12",
    ".p8",
    ".pyc",
    ".pyo",
    ".so",
    ".dylib",
    ".dll",
    ".exe",
    ".bin",
    ".gguf",
    ".onnx",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".bz2",
    ".xz",
    ".7z",
    ".mp3",
    ".mp4",
    ".wav",
    ".m4a",
    ".mov",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".xlsx",
    ".xls",
    ".docx",
    ".pptx",
    ".parquet",
})
_ALWAYS_SKIP_GLOBS: tuple[str, ...] = (
    ".env.*",
    "*.sqlite",
    "*.sqlite3",
    "*.sqlite-*",
)

_PERSON_FOLDER_NAMES: frozenset[str] = frozenset({
    "people",
    "person",
    "contacts",
    "contact",
    "employees",
    "employee",
    "patients",
    "patient",
    "team",
})
_ORG_FOLDER_NAMES: frozenset[str] = frozenset({
    "clients",
    "client",
    "customers",
    "customer",
    "companies",
    "company",
    "orgs",
    "org",
    "organizations",
    "vendors",
    "vendor",
    "partners",
})
_GENERIC_ENTITY_STEMS: frozenset[str] = frozenset({
    "index",
    "_index",
    "readme",
    "overview",
    "template",
    "templates",
    "notes",
    "meetings",
    "meeting",
    "summary",
    "archive",
    "inbox",
    "general",
    "home",
    "todo",
    "tasks",
})

_STRICT_FOLDER_TOKENS: frozenset[str] = _ROUTER_STRICT_FOLDER_TOKENS | frozenset({
    # Dutch + bilingual medical/financial/personal folder terms
    "persoonlijk",
    "bloed",
    "bloedonderzoek",
    "medisch",
    "gezondheid",
    "huisarts",
    "ziekenhuis",
    "fiscaal",
    "paspoort",
    "bsn",
    "salaris",
    "diagnose",
    "recept",
    "patient",
})
_STRICT_FILENAME_HARD_TOKENS: frozenset[str] = frozenset({
    "diary",
    "dagboek",
    "journal",
    "private",
    "persoonlijk",
    "payroll",
    "payslip",
    "paystub",
    "salaris",
    "salarisstrook",
    "loonstrook",
    "loonheffing",
    "tax",
    "taxes",
    "belasting",
    "belastingaangifte",
    "belastingdienst",
    "omzetbelasting",
    "inkomstenbelasting",
    "vennootschapsbelasting",
    "jaarrekening",
    "boekhouding",
    "bankafschrift",
    "declaratieoverzicht",
    "paspoort",
    "bsn",
    "bloed",
    "bloedonderzoek",
    "secret",
    "secrets",
})
_STRICT_FILENAME_SOFT_TOKENS: frozenset[str] = frozenset({
    "huisarts",
    "ziekenhuis",
    "patient",
    "medisch",
    "gezondheid",
    "diagnose",
    "recept",
    "fiscaal",
    "credentials",
})
_STRICT_FILENAME_TOKENS: frozenset[str] = (
    _STRICT_FILENAME_HARD_TOKENS | _STRICT_FILENAME_SOFT_TOKENS
)

# Canonical metadata-only trigger reason codes for STRICT / sensitive files.
# NEVER include raw file text, matched substrings, or PII in reason values.
SENSITIVE_REASON_LABELS: dict[str, str] = {
    "hard_secret": "API key / private key / secret file",
    "hard_floor_secret_blocked": "Hard-Floor secret, IBAN, national ID, or payment card (locked)",
    "iban": "Bank account / IBAN",
    "national_id": "National ID / BSN / SSN",
    "payment_card": "Payment card",
    "blood_dosage": "Blood panel / clinical dosage",
    "clinical_terms": "Health / medical terms",
    "tax_finance": "Tax & finance terms",
    "legal_hr": "Legal & HR terms",
    "personal_note": "Personal / diary terms",
    "strict_folder": "Sensitive folder",
    "explicit_strict_tag": "Marked STRICT in frontmatter",
    "manual_sensitive": "Manually marked Sensitive",
    "sensitive_content": "Sensitive content",
}
VALID_SENSITIVE_REASONS: frozenset[str] = frozenset(SENSITIVE_REASON_LABELS.keys())

_STRICT_TOKEN_REASON_MAP: Mapping[str, str] = {
    "secret": "hard_secret",
    "secrets": "hard_secret",
    "credentials": "hard_secret",
    "bsn": "national_id",
    "paspoort": "legal_hr",
    "bloed": "blood_dosage",
    "bloedonderzoek": "blood_dosage",
    "huisarts": "clinical_terms",
    "ziekenhuis": "clinical_terms",
    "patient": "clinical_terms",
    "medisch": "clinical_terms",
    "gezondheid": "clinical_terms",
    "diagnose": "clinical_terms",
    "recept": "clinical_terms",
    "payroll": "tax_finance",
    "payslip": "tax_finance",
    "paystub": "tax_finance",
    "salaris": "tax_finance",
    "salarisstrook": "tax_finance",
    "loonstrook": "tax_finance",
    "loonheffing": "tax_finance",
    "tax": "tax_finance",
    "taxes": "tax_finance",
    "belasting": "tax_finance",
    "belastingaangifte": "tax_finance",
    "belastingdienst": "tax_finance",
    "omzetbelasting": "tax_finance",
    "inkomstenbelasting": "tax_finance",
    "vennootschapsbelasting": "tax_finance",
    "jaarrekening": "tax_finance",
    "boekhouding": "tax_finance",
    "bankafschrift": "tax_finance",
    "declaratieoverzicht": "tax_finance",
    "fiscaal": "tax_finance",
    "diary": "personal_note",
    "dagboek": "personal_note",
    "journal": "personal_note",
    "private": "personal_note",
    "persoonlijk": "personal_note",
}
_STRICT_BODY_BLOOD_DOSAGE_RE = re.compile(
    r"\b(?:ferritin|hba1c|creatinine|egfr|anti-dsdna|blood\s+panel|bloedonderzoek|dosage)\b",
    re.IGNORECASE,
)
_STRICT_BODY_NATIONAL_ID_RE = re.compile(
    r"\b(?:social\s+security|bsn|burgerservicenummer)\b",
    re.IGNORECASE,
)
_STRICT_BODY_TAX_FINANCE_RE = re.compile(
    r"\b(?:tax\s+returns?|tax\s+filings?|vat\s+returns?|bank\s+statements?|pay\s*slips?|pay\s*stubs?|"
    r"belastingaangifte|belastingdienst|btw[\s-]+aangifte|omzetbelasting|inkomstenbelasting|"
    r"vennootschapsbelasting|loonheffing|loonstrook|salarisstrook|jaarrekening|bankafschrift|"
    r"declaratieoverzicht|fiscaal|fiscale)\b",
    re.IGNORECASE,
)
_STRICT_BODY_CLINICAL_TERMS_RE = re.compile(
    r"\b(?:diagnosis|prescription|medication|lab\s+results?|medical\s+record|biopsy|pathology|"
    r"oncology|psychiatric|huisarts|ziekenhuis|diagnose|medisch|gezondheid|recept|"
    r"pati[eë]nt|zorgverzekering)\b",
    re.IGNORECASE,
)
# Hard-locked secret/credential file indicators that MUST NEVER be un-stricted via `strict_allowlist`.
_HARD_LOCKED_SECRET_PATH_TOKENS: frozenset[str] = frozenset({
    "secret",
    "secrets",
    "credential",
    "credentials",
    "password",
    "passwords",
    "passphrase",
    "passphrases",
    "passkey",
    "passkeys",
    "keystore",
    "keychain",
    "htpasswd",
    "netrc",
    "npmrc",
    "pypirc",
    "kubeconfig",
    "dotenv",
})
_HARD_LOCKED_SECRET_BASENAMES: frozenset[str] = frozenset({
    ".env",
    ".envrc",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".htpasswd",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "credentials.json",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
    "secrets.toml",
})
_HARD_LOCKED_SECRET_EXTENSIONS: frozenset[str] = frozenset({
    ".pem",
    ".key",
    ".p12",
    ".p8",
    ".pfx",
    ".jks",
    ".keystore",
    ".kdbx",
    ".age",
    ".gpg",
    ".asc",
})
_HARD_LOCKED_SECRET_COMPOUND_RE = re.compile(
    r"(?:^|[^a-z0-9])("
    r"api[_-]?keys?"
    r"|private[_-]?keys?"
    r"|ssh[_-]?keys?"
    r"|auth[_-]?tokens?"
    r"|access[_-]?tokens?"
    r"|seed[_-]?phrases?"
    r"|recovery[_-]?codes?"
    r"|id_(?:rsa|ed25519|ecdsa|dsa)"
    r")(?:[^a-z0-9]|$)",
    re.IGNORECASE,
)
MAX_STRICT_ALLOWLIST_ENTRIES = 1000
_PATH_TOKEN_SPLIT_RE = re.compile(r"[^0-9a-z]+")
_SAFE_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

# Sensitive user home subdirectories denied inside the macOS Seatbelt sandbox.
STANDARD_SENSITIVE_HOME_RELDIRS: tuple[str, ...] = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".config",
    ".local/state",
    ".local/share",
    ".t3",
    ".claude",
    ".codex",
    ".airlock-agent",
    ".private-agent",
)

_CREDENTIAL_STEM_TOKENS: frozenset[str] = frozenset({
    "credential",
    "credentials",
})
_HARD_LOCKED_NON_CREDENTIAL_TOKENS: frozenset[str] = (
    _HARD_LOCKED_SECRET_PATH_TOKENS - _CREDENTIAL_STEM_TOKENS
)
_CREDENTIAL_ASSIGNMENT_RE = re.compile(
    r"\b(?:client[_-]?secret|api[_-]?key|api[_-]?secret|access[_-]?token|"
    r"refresh[_-]?token|auth[_-]?token|secret[_-]?key|private[_-]?key|"
    r"password|passwd|pwd|wachtwoord|passphrase|bearer[_-]?token|"
    r"signing[_-]?key|master[_-]?key|encryption[_-]?key)"
    r"[ \t]*[:=][ \t]*\S",
    re.IGNORECASE,
)
_MARKDOWN_DOC_EXTENSIONS: frozenset[str] = frozenset({".md", ".markdown"})
# Domain-ambiguous Dutch body indicators: STRICT when no strong B2B work/governance cues
# exist; calibrated to HIGH (not STRICT) in B2B work/governance notes unless hard PII/secrets exist.
_STRICT_DUTCH_SOFT_BODY_RE = re.compile(
    r"\b(?:"
    r"pati[eë]nt(?:en)?|huisarts(?:en)?|ziekenhuis|ziekenhuizen|"
    r"gezondheid|medisch(?:e)?|recept(?:en)?|fiscaal|fiscale|zorgverzekering"
    r")\b",
    re.IGNORECASE,
)

# Minimal safe inherited environment allowlist for sandboxed commands.
# Never inherit real host HOME or TMPDIR (synthetic non-identifying values are set instead).
# PATH is always filtered through `_SANDBOX_ALLOWED_PATH_DIRS` (never inherited verbatim).
_SANDBOX_SAFE_ENV_KEYS: tuple[str, ...] = (
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
)
_SANDBOX_ALLOWED_PATH_DIRS: frozenset[str] = frozenset({
    "/usr/local/bin",
    "/opt/homebrew/bin",
    "/opt/homebrew/sbin",
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
})
_SANDBOX_DEFAULT_PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

# Shared sandbox_exec command deny list & argv validation constants (used by MCP + Portable Loop).
MAX_SANDBOX_EXEC_ARGS = 32
MAX_SANDBOX_EXEC_TOTAL_CHARS = 2048
SANDBOX_EXEC_DENIED_COMMANDS: frozenset[str] = frozenset({
    "osascript",
    "open",
    "pbpaste",
    "pbcopy",
    "security",
    "launchctl",
    "defaults",
    "plutil",
    "curl",
    "wget",
    "nc",
    "ssh",
    "scp",
    "mdfind",
    "mdls",
    "ps",
    "lsof",
    "sysctl",
    "sqlite3",
    "dscacheutil",
    "scutil",
    "networksetup",
    "system_profiler",
})
_SANDBOX_EXEC_PROTECTED_REF_RE = re.compile(
    r"(?:^|[\s/\\:=,'\"`(\[{])(?:\.git|_live|\.agents)(?:$|[\s/\\,'\"`)\]}:;*?])",
    re.IGNORECASE,
)
_SANDBOX_EXEC_PARENT_TRAVERSAL_RE = re.compile(
    r"(?:^|[\s/\\:=,'\"`(\[{])\.\.(?:$|[\s/\\,'\"`)\]}:;*?])"
)
_SANDBOX_EXEC_FLAG_OUTSIDE_PATH_RE = re.compile(
    r"(?:^|[\s,'\"`(\[{])(?:--?[A-Za-z0-9_-]+=(?:/|\\|~|[A-Za-z]:[/\\]|file://)|-[A-Za-z](?:/|\\|~))",
    re.IGNORECASE,
)
_SANDBOX_EXEC_TILDE_REF_RE = re.compile(r"(?:^|[\s:=,'\"`(\[{])~(?:[A-Za-z0-9._-]+)?(?:/|\\|$)")
_SANDBOX_EXEC_WIN_DRIVE_RE = re.compile(r"(?:^|[\s:=,'\"`(\[{])[A-Za-z]:[/\\]")

# Wikilink and markdown fence patterns.
_FENCE_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})")
_WIKILINK_RE = re.compile(r"(!?)\[\[([^\]\r\n]+)\]\]")
_GENERIC_UNRESOLVED_PLACEHOLDER_RE = re.compile(
    r"<<(?:PERSON|ORG|LOC|EMAIL|PHONE|IBAN|NATIONAL_ID|CARD|SECRET|DATE|AMOUNT)_[A-Za-z0-9_-]+>>"
)
_PROTECTED_MARKER_RE = re.compile(
    r"<<[A-Z_]+_[0-9a-f]+_\d+>>|\[[A-Z0-9_]*REDACTED[A-Z0-9_]*\]"
)

# Hard Safety Floor patterns (portable, public-safe, zero hardcoded paths).
_AUTH_HEADER_RE = re.compile(
    r"\b(Bearer|Basic)[ \t]+([A-Za-z0-9._~+/=-]{12,})(?![A-Za-z0-9._~+/=-])",
    re.IGNORECASE,
)
_NON_SECRET_WORDS: frozenset[str] = frozenset({
    "none",
    "null",
    "true",
    "false",
    "empty",
    "missing",
    "redacted",
    "required",
    "optional",
    "set",
    "unset",
    "changed",
    "reset",
    "expired",
    "unknown",
    "invalid",
    "rotated",
    "enabled",
    "disabled",
})
_SOURCE_CODE_SYNTAX_EXTENSIONS: frozenset[str] = frozenset({
    ".py",
    ".pyi",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".go",
    ".rs",
    ".java",
    ".kt",
    ".swift",
    ".c",
    ".cc",
    ".cpp",
    ".h",
    ".hpp",
    ".rb",
    ".php",
    ".cs",
})


def is_source_code_syntax_path(relpath: str | None) -> bool:
    """Return True only for actual source-code file extensions (never `.env`, `.ini`, `.yaml`, `.md`, etc.)."""
    if not relpath:
        return False
    return Path(relpath).suffix.lower() in _SOURCE_CODE_SYNTAX_EXTENSIONS


_is_source_code_syntax_path = is_source_code_syntax_path
_REDACTED_PLACEHOLDER_RE = re.compile(r"^\[[A-Z0-9_]+_REDACTED(?:_\d+)?\]$")
_URL_RE = re.compile(r"https?://[^\s<>\"'`|]+", re.IGNORECASE)
_URL_USERINFO_RE = re.compile(r"^(https?://)([^/?#@]+)@", re.IGNORECASE)
# Strictly linear O(N) non-backtracking match for tokens containing `%XX` (avoids quadratic ReDoS on minified files).
_PCT_TOKEN_RE = re.compile(
    r"(?<![^\s<>\"'`|)\]()])(?:[^\s<>\"'`|)\]()%]|%(?![0-9A-Fa-f]{2}))*%[0-9A-Fa-f]{2}[^\s<>\"'`|)\]()]*",
)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class MirrorSecurityError(CoreGatewayError):
    """Raised fail-closed on symlink traversal, path escape, or safety-floor violations."""


class MirrorConflictError(CoreGatewayError):
    """Raised when mirror state is missing, corrupted, or has an unresolvable conflict."""


# ---------------------------------------------------------------------------
# Contracts & Result Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProjectMirrorConfig:
    """Configuration for one project's masked mirror workspace."""

    project_id: str
    source_root: Path
    mirror_root: Path
    state_dir: Path
    profile: MirrorProfile = "vault"
    mode: MirrorMode = "persistent"
    airlock_mode: AirlockMode = "typed_token"
    exclude_strict: bool = True
    strict_allowlist: tuple[str, ...] = ()
    strict_additions: tuple[str, ...] = ()
    strict_stub_text: str = DEFAULT_STRICT_STUB_TEXT
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    custom_strip_terms: tuple[str, ...] = ()
    extra_exclude_globs: tuple[str, ...] = ()
    disabled_mask_labels: tuple[str, ...] = ()
    permanent_strip_labels: tuple[str, ...] = ()
    inherit_workspace_rules: bool = True
    seed_entities: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.project_id, str) or not _SAFE_PROJECT_ID_RE.fullmatch(
            self.project_id.strip()
        ):
            raise ContractValidationError(
                "project_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$."
            )
        pid = self.project_id.strip()
        object.__setattr__(self, "project_id", pid)

        for field_name in ("source_root", "mirror_root", "state_dir"):
            raw = getattr(self, field_name)
            if not isinstance(raw, (Path, str)) or not str(raw).strip():
                raise ContractValidationError(f"{field_name} must be a non-empty Path or str.")
            object.__setattr__(self, field_name, Path(raw))

        if self.profile not in ("vault", "code"):
            raise ContractValidationError(f"Invalid profile {self.profile!r}; expected 'vault' or 'code'.")
        if self.mode not in ("persistent", "ephemeral"):
            raise ContractValidationError(f"Invalid mode {self.mode!r}; expected 'persistent' or 'ephemeral'.")
        if self.airlock_mode != "typed_token":
            raise ContractValidationError(
                f"Invalid airlock_mode {self.airlock_mode!r}; only 'typed_token' is supported."
            )
        if not isinstance(self.exclude_strict, bool):
            raise ContractValidationError("exclude_strict must be a bool.")
        if not isinstance(self.inherit_workspace_rules, bool):
            raise ContractValidationError("inherit_workspace_rules must be a bool.")
        if not isinstance(self.seed_entities, bool):
            raise ContractValidationError("seed_entities must be a bool.")
        if not isinstance(self.strict_stub_text, str):
            raise ContractValidationError("strict_stub_text must be a string.")
        if isinstance(self.max_file_bytes, bool) or not isinstance(self.max_file_bytes, int) or self.max_file_bytes < 1:
            raise ContractValidationError("max_file_bytes must be a positive integer.")

        norm_terms = tuple(
            dict.fromkeys(str(t).strip() for t in self.custom_strip_terms if str(t).strip())
        )
        norm_globs = tuple(
            dict.fromkeys(str(g).strip() for g in self.extra_exclude_globs if str(g).strip())
        )
        norm_strict_allow = _normalize_strict_allowlist(
            self.strict_allowlist, field_name="strict_allowlist"
        )
        norm_strict_additions = _normalize_strict_allowlist(
            self.strict_additions, field_name="strict_additions"
        )
        norm_disabled = tuple(
            sorted({str(x).strip().upper() for x in self.disabled_mask_labels if str(x).strip()})
        )
        norm_perm = tuple(
            sorted({str(x).strip().upper() for x in self.permanent_strip_labels if str(x).strip()})
        )

        forbidden_disabled = _HARD_FLOOR_SET.intersection(norm_disabled)
        if forbidden_disabled:
            raise MirrorSecurityError(
                f"Cannot disable Hard Safety Floor categories: {sorted(forbidden_disabled)}."
            )

        object.__setattr__(self, "custom_strip_terms", norm_terms)
        object.__setattr__(self, "extra_exclude_globs", norm_globs)
        object.__setattr__(self, "strict_allowlist", norm_strict_allow)
        object.__setattr__(self, "strict_additions", norm_strict_additions)
        object.__setattr__(self, "disabled_mask_labels", norm_disabled)
        object.__setattr__(self, "permanent_strip_labels", norm_perm)

    def to_dict(self) -> dict[str, Any]:
        """Metadata-only config summary (never exposes raw local paths or custom strip literals)."""
        return {
            "project_id": self.project_id,
            "profile": self.profile,
            "mode": self.mode,
            "airlock_mode": self.airlock_mode,
            "exclude_strict": self.exclude_strict,
            "strict_allowlist_count": len(self.strict_allowlist),
            "strict_additions_count": len(self.strict_additions),
            "max_file_bytes": self.max_file_bytes,
            "custom_strip_terms_count": len(self.custom_strip_terms),
            "extra_exclude_globs": list(self.extra_exclude_globs),
            "disabled_mask_labels": list(self.disabled_mask_labels),
            "permanent_strip_labels": list(self.permanent_strip_labels),
            "inherit_workspace_rules": self.inherit_workspace_rules,
            "seed_entities": self.seed_entities,
        }


@dataclass(frozen=True)
class MirrorSyncResult:
    """Metadata-only summary of one `Real -> Mirror` sync pass."""

    project_id: str
    profile: MirrorProfile
    mode: MirrorMode
    generation: int
    scanned_files: int
    synced_files: int
    unchanged_files: int
    deleted_files: int
    skipped_files: int
    strict_excluded_count: int
    live_files_synced: int = 0
    blocked_files: tuple[str, ...] = ()
    commit_sha: str | None = None
    committed: bool = False
    elapsed_ms: float = 0.0
    entities_masked_counts: dict[str, int] = field(default_factory=dict)
    permanent_strip_counts: dict[str, int] = field(default_factory=dict)
    warnings: tuple[str, ...] = ()
    seeded_names_count: int = 0
    seeded_orgs_count: int = 0
    seeding_skipped_unchanged: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Metadata-only dictionary safe for audit/status logs (never leaks raw PII)."""
        return {
            "project_id": self.project_id,
            "profile": self.profile,
            "mode": self.mode,
            "generation": self.generation,
            "scanned_files": self.scanned_files,
            "synced_files": self.synced_files,
            "unchanged_files": self.unchanged_files,
            "deleted_files": self.deleted_files,
            "skipped_files": self.skipped_files,
            "strict_excluded_count": self.strict_excluded_count,
            "live_files_synced": self.live_files_synced,
            "blocked_files_count": len(self.blocked_files),
            "commit_sha": self.commit_sha,
            "committed": self.committed,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "entities_masked_counts": dict(self.entities_masked_counts),
            "permanent_strip_counts": dict(self.permanent_strip_counts),
            "warnings": [sanitize_audit_text(w) for w in self.warnings],
            "seeded_names_count": self.seeded_names_count,
            "seeded_orgs_count": self.seeded_orgs_count,
            "seeding_skipped_unchanged": self.seeding_skipped_unchanged,
        }


@dataclass(frozen=True)
class MirrorFileDiff:
    """Reconciled diff for one file changed inside the masked mirror."""

    status: Literal["modified", "added", "deleted"]
    mirror_relpath: str
    real_relpath: str
    unified_diff: str = ""
    restored_content: str | None = None
    conflict: bool = False
    conflict_reason: str | None = None
    blocked_strict_edit: bool = False
    has_unresolved_placeholders: bool = False
    unresolved_placeholders: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    applicable: bool = True
    file_mode: int = 0o644

    def to_dict(self) -> dict[str, Any]:
        """Metadata-only dictionary (omits raw restored content, diffs, and real paths)."""
        return {
            "status": self.status,
            "mirror_relpath": sanitize_audit_text(self.mirror_relpath, max_length=200),
            "conflict": self.conflict,
            "conflict_reason": self.conflict_reason,
            "blocked_strict_edit": self.blocked_strict_edit,
            "has_unresolved_placeholders": self.has_unresolved_placeholders,
            "unresolved_placeholders_count": len(self.unresolved_placeholders),
            "warnings": [sanitize_audit_text(w) for w in self.warnings],
            "applicable": self.applicable,
            "file_mode": self.file_mode,
            "diff_lines": len(self.unified_diff.splitlines()) if self.unified_diff else 0,
            "restored_bytes": len(self.restored_content.encode("utf-8")) if self.restored_content is not None else 0,
        }


@dataclass(frozen=True)
class MirrorDiffReport:
    """Full `Mirror -> Real` inspection report across all changed mirror files."""

    project_id: str
    base_commit_sha: str | None
    head_commit_sha: str | None
    files: tuple[MirrorFileDiff, ...] = ()
    ignored_live_files: tuple[str, ...] = ()
    conflict_count: int = 0
    strict_blocked_count: int = 0
    unresolved_placeholder_count: int = 0
    warnings: tuple[str, ...] = ()
    diff_risk: DiffRiskReport | None = None

    def to_dict(self) -> dict[str, Any]:
        """Metadata-only summary safe for audit/status logs (zero raw PII)."""
        path_map = {f.real_relpath: f.mirror_relpath for f in self.files}
        return {
            "project_id": self.project_id,
            "base_commit_sha": self.base_commit_sha,
            "head_commit_sha": self.head_commit_sha,
            "files_count": len(self.files),
            "files": [f.to_dict() for f in self.files],
            "ignored_live_files_count": len(self.ignored_live_files),
            "conflict_count": self.conflict_count,
            "strict_blocked_count": self.strict_blocked_count,
            "unresolved_placeholder_count": self.unresolved_placeholder_count,
            "warnings": [sanitize_audit_text(w) for w in self.warnings],
            "diff_risk": (
                self.diff_risk.to_audit_dict(path_map=path_map)
                if self.diff_risk is not None
                else None
            ),
        }


@dataclass(frozen=True)
class MirrorApplyResult:
    """Result of applying approved `Mirror -> Real` changes back to `source_root`."""

    project_id: str
    dry_run: bool
    applied_files: tuple[str, ...] = ()
    deleted_files: tuple[str, ...] = ()
    skipped_files: tuple[str, ...] = ()
    conflict_files: tuple[str, ...] = ()
    strict_blocked_files: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    resync_result: MirrorSyncResult | None = None
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        """Metadata-only summary safe for audit/status logs (zero raw paths or PII)."""
        return {
            "project_id": self.project_id,
            "dry_run": self.dry_run,
            "applied_count": len(self.applied_files),
            "deleted_count": len(self.deleted_files),
            "skipped_count": len(self.skipped_files),
            "conflict_count": len(self.conflict_files),
            "strict_blocked_count": len(self.strict_blocked_files),
            "warnings": [sanitize_audit_text(w) for w in self.warnings],
            "resync_result": self.resync_result.to_dict() if self.resync_result is not None else None,
            "elapsed_ms": round(self.elapsed_ms, 3),
        }


@dataclass(frozen=True)
class SandboxRunResult:
    """Result of executing a command inside a macOS Seatbelt masked mirror sandbox."""

    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    elapsed_ms: float = 0.0
    sandbox_profile: str = ""
    command: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Metadata-only summary safe for audit/status logs (never leaks stdout/stderr/paths)."""
        return {
            "returncode": self.returncode,
            "timed_out": self.timed_out,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "stdout_bytes": len(self.stdout.encode("utf-8", errors="replace")),
            "stderr_bytes": len(self.stderr.encode("utf-8", errors="replace")),
            "command_argc": len(self.command),
            "profile_bytes": len(self.sandbox_profile.encode("utf-8", errors="replace")),
        }


# ---------------------------------------------------------------------------
# Safe Filesystem & Path Validation Helpers (Zero `os.chmod`, Strict `O_NOFOLLOW`)
# ---------------------------------------------------------------------------


def _normalize_strict_allowlist(
    raw: Any,
    *,
    field_name: str = "strict_allowlist",
) -> tuple[str, ...]:
    """Validate and normalize relative paths / fnmatch patterns for STRICT mirror lists."""
    if raw is None:
        return ()
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        raise ContractValidationError(f"{field_name} must be a tuple or list of relative path patterns.")
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str):
            raise ContractValidationError(f"{field_name} entries must be strings.")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in item):
            raise MirrorSecurityError(f"Control characters in {field_name} are not permitted.")
        cleaned = item.strip()
        if not cleaned:
            continue
        if len(cleaned) > 260:
            raise ContractValidationError(f"{field_name} entry exceeds 260 characters.")
        if cleaned.startswith(("/", "\\", "~")) or re.match(r"^[A-Za-z]:", cleaned):
            raise MirrorSecurityError(f"Absolute path is not permitted in {field_name}: {cleaned!r}")
        norm = cleaned.replace("\\", "/")
        parts: list[str] = []
        for part in norm.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                raise MirrorSecurityError(f"Parent traversal '..' in {field_name} is not permitted: {cleaned!r}")
            parts.append(part)
        if not parts:
            raise ContractValidationError(f"Invalid {field_name} entry: {cleaned!r}")
        if parts[0].lower() == ".git":
            raise MirrorSecurityError(f"Refusing .git path in {field_name}: {cleaned!r}")
        pat = "/".join(parts)
        if pat not in seen:
            seen.add(pat)
            out.append(pat)
    if len(out) > MAX_STRICT_ALLOWLIST_ENTRIES:
        raise ContractValidationError(
            f"{field_name} exceeds maximum of {MAX_STRICT_ALLOWLIST_ENTRIES} entries."
        )
    return tuple(out)


def _is_hard_locked_secret_file(
    relpath: str,
    raw_text: str = "",
    *,
    src_path: Path | None = None,
    source_root: Path | None = None,
) -> bool:
    """Return True if a file is a hard-locked secret/credential, symlink, or out-of-root file.

    Hard-locked secret/credential files MUST NEVER be un-stricted via `strict_allowlist`.
    """
    try:
        norm_rel = _validate_safe_relpath(relpath, label="strict_allowlist candidate")
    except MirrorSecurityError:
        return True

    if src_path is not None:
        try:
            st = os.lstat(src_path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                return True
        except OSError:
            return True
        if source_root is not None:
            try:
                src_real = Path(os.path.realpath(str(src_path)))
                root_real = Path(os.path.realpath(str(source_root)))
                if not _is_subpath(src_real, root_real):
                    return True
            except OSError:
                return True

    path_obj = Path(norm_rel)
    base_low = path_obj.name.lower()
    ext_low = path_obj.suffix.lower()

    if base_low in _HARD_LOCKED_SECRET_BASENAMES or base_low == ".env" or base_low.startswith(".env."):
        return True
    if ext_low in _HARD_LOCKED_SECRET_EXTENSIONS:
        return True
    if _HARD_LOCKED_SECRET_COMPOUND_RE.search(norm_rel.lower()):
        return True

    # Check every directory segment against hard-locked secret tokens (ALWAYS hard-locked).
    dir_tokens: set[str] = set()
    for seg in path_obj.parts[:-1]:
        low = seg.lower()
        dir_tokens.add(low)
        for tok in _PATH_TOKEN_SPLIT_RE.split(low):
            if tok:
                dir_tokens.add(tok)
    if dir_tokens & _HARD_LOCKED_SECRET_PATH_TOKENS:
        return True

    # Check filename stem tokens against hard-locked secret tokens.
    # Non-Markdown files (`.json`, `.yaml`, `.yml`, `.toml`, `.ini`, `.conf`, `.cfg`, `.env`, `.txt`,
    # etc.) with `credential`/`credentials` in filename/stem stay unconditionally hard-locked.
    # Multi-word Markdown B2B technical/architecture notes (`.md`/`.markdown`) mentioning
    # `credential`/`credentials` are exempt ONLY when outside secret/credential folders,
    # with non-empty content, zero credential assignments (`client_secret=`/`password=`/`api_key=`),
    # zero hard secrets, and >= 2 distinct B2B cues (including >= 1 strong technical/governance term).
    stem_tokens: set[str] = set()
    stem_parts: list[str] = []
    if path_obj.stem:
        low_stem = path_obj.stem.lower()
        stem_tokens.add(low_stem)
        for tok in _PATH_TOKEN_SPLIT_RE.split(low_stem):
            if tok:
                stem_tokens.add(tok)
                stem_parts.append(tok)
    if stem_tokens & _HARD_LOCKED_NON_CREDENTIAL_TOKENS:
        return True

    has_cred_stem = bool(stem_tokens & _CREDENTIAL_STEM_TOKENS)

    # Check frontmatter tags and embedded PEM private keys in file content.
    tags_str = ""
    if raw_text:
        if _PEM_COMPLETE_RE.search(raw_text) or _PEM_TRUNCATED_RE.search(raw_text):
            return True
        fm, _ = parse_frontmatter(raw_text)
        fm_tags = fm.get("tags") or ()
        tags_str = " ".join(str(t) for t in fm_tags)
        for tag in fm_tags:
            low_t = str(tag).strip().lower().lstrip("#")
            if low_t in _HARD_LOCKED_SECRET_PATH_TOKENS:
                return True
            for tok in _PATH_TOKEN_SPLIT_RE.split(low_t):
                if tok in _HARD_LOCKED_SECRET_PATH_TOKENS:
                    return True

    if has_cred_stem:
        if ext_low not in _MARKDOWN_DOC_EXTENSIONS or len(stem_parts) < 2:
            return True
        if not raw_text or not raw_text.strip():
            return True
        if (
            _CREDENTIAL_ASSIGNMENT_RE.search(raw_text)
            or bool(_detect_labeled_secret_spans(raw_text, preserve_code_syntax=False))
            or _has_provider_secret(raw_text)
            or _has_hard_strict_content(raw_text, rel_path=norm_rel)
        ):
            return True
        if not _has_strong_b2b_work_context(f"{norm_rel}\n{tags_str}\n{raw_text}"):
            return True
    return False


_STRICT_GLOB_META_CHARS: frozenset[str] = frozenset("*?[]")
_STRICT_BRACKET_EXPR_RE = re.compile(r"\[[^\]]*\]")


def _strict_pattern_match_specificity(
    norm_rel: str,
    pattern: str,
    *,
    case_insensitive: bool = False,
) -> tuple[int, int, int, int] | None:
    """Return a comparable specificity score if `pattern` matches `norm_rel`, else None.

    Score tuple: ``(is_exact_path, literal_prefix_depth, literal_char_count, non_recursive_flag)``.
    Higher tuple values indicate a more specific match:
    exact literal relative path > deeper literal directory prefix > more literal non-wildcard chars
    > non-recursive glob over ``dir/**``.
    """
    if not isinstance(pattern, str):
        return None
    raw_pat = pattern.strip()
    if not raw_pat or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_pat):
        return None
    if raw_pat.startswith(("/", "\\", "~")) or re.match(r"^[A-Za-z]:", raw_pat):
        return None
    norm_pat_parts: list[str] = []
    for part in raw_pat.replace("\\", "/").split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            return None
        norm_pat_parts.append(part)
    if not norm_pat_parts:
        return None
    norm_pat = "/".join(norm_pat_parts)

    rel_cmp = norm_rel.lower() if case_insensitive else norm_rel
    pat_cmp = norm_pat.lower() if case_insensitive else norm_pat
    basename_cmp = Path(rel_cmp).name

    matched = False
    is_exact = False
    if rel_cmp == pat_cmp:
        matched = True
        is_exact = True
    elif "/" not in pat_cmp and (
        basename_cmp == pat_cmp or fnmatch.fnmatchcase(basename_cmp, pat_cmp)
    ):
        matched = True
    elif fnmatch.fnmatchcase(rel_cmp, pat_cmp):
        matched = True
    elif pat_cmp.endswith("/**"):
        prefix = pat_cmp[:-3].rstrip("/")
        if prefix and (rel_cmp == prefix or rel_cmp.startswith(prefix + "/")):
            matched = True

    if not matched:
        return None

    if is_exact:
        return (1, len(norm_pat_parts), len(norm_pat.replace("/", "")), 1)

    literal_prefix_depth = 0
    if "/" in norm_pat:
        for seg in norm_pat_parts:
            if any(ch in _STRICT_GLOB_META_CHARS for ch in seg):
                break
            literal_prefix_depth += 1

    is_recursive_glob = norm_pat == "**" or norm_pat.endswith("/**")
    non_recursive_flag = 0 if is_recursive_glob else 1

    stripped_pat = norm_pat[:-3] if norm_pat.endswith("/**") else norm_pat
    stripped_pat = _STRICT_BRACKET_EXPR_RE.sub("", stripped_pat)
    literal_char_count = sum(
        1 for ch in stripped_pat if ch != "/" and ch not in _STRICT_GLOB_META_CHARS
    )
    return (0, literal_prefix_depth, literal_char_count, non_recursive_flag)


def resolve_strict_override(
    rel_path: str,
    *,
    strict_allowlist: Sequence[str] = (),
    strict_additions: Sequence[str] = (),
    case_insensitive: bool = False,
) -> Literal["sensitive", "normal", "none"]:
    """Resolve manual STRICT overrides using specificity-first, fail-closed precedence.

    Higher specificity wins between ``strict_additions`` (manual Sensitive) and
    ``strict_allowlist`` (manual Normal). On equal specificity (e.g. the same path or
    ``dir/**`` pattern present in both lists), fails closed and returns ``"sensitive"``.
    Hard-locked secret files remain unconditionally STRICT regardless of manual overrides.
    """
    if not strict_allowlist and not strict_additions:
        return "none"
    try:
        norm_rel = _validate_safe_relpath(rel_path, label="relpath")
    except MirrorSecurityError:
        return "none"

    best_sensitive: tuple[int, int, int, int] | None = None
    for pat in strict_additions:
        score = _strict_pattern_match_specificity(
            norm_rel, pat, case_insensitive=case_insensitive
        )
        if score is not None and (best_sensitive is None or score > best_sensitive):
            best_sensitive = score

    best_normal: tuple[int, int, int, int] | None = None
    for pat in strict_allowlist:
        score = _strict_pattern_match_specificity(
            norm_rel, pat, case_insensitive=case_insensitive
        )
        if score is not None and (best_normal is None or score > best_normal):
            best_normal = score

    if best_sensitive is None and best_normal is None:
        return "none"
    if best_sensitive is not None and (best_normal is None or best_sensitive >= best_normal):
        return "sensitive"
    return "normal"


def _matches_strict_allowlist(relpath: str, allowlist: Sequence[str]) -> bool:
    """Return True if a safe normalized `relpath` matches an entry in `strict_allowlist`."""
    return resolve_strict_override(relpath, strict_allowlist=allowlist) == "normal"


def _validate_safe_relpath(relpath: str, *, label: str = "relative path") -> str:
    """Validate and normalize a POSIX relative path; reject traversal, absolute, and control chars."""
    if not isinstance(relpath, str) or not relpath.strip():
        raise MirrorSecurityError(f"Empty {label} is not permitted.")
    if "\x00" in relpath:
        raise MirrorSecurityError(f"NUL byte in {label} is not permitted.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in relpath):
        raise MirrorSecurityError(f"Control characters in {label} are not permitted.")
    norm = relpath.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        raise MirrorSecurityError(f"Absolute {label} is not permitted: {relpath!r}")
    parts: list[str] = []
    for part in norm.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise MirrorSecurityError(f"Parent traversal '..' in {label} is not permitted: {relpath!r}")
        parts.append(part)
    if not parts:
        raise MirrorSecurityError(f"Invalid {label}: {relpath!r}")
    if parts[0] == ".git":
        raise MirrorSecurityError(f"Refusing path targeting .git internals in {label}: {relpath!r}")
    return "/".join(parts)


def _is_subpath(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _validate_config_roots(config: ProjectMirrorConfig, *, require_source_exists: bool = True) -> None:
    """Verify symlink hygiene and disjoint containment invariants across roots."""
    reject_symlinks(config.source_root, error_cls=MirrorSecurityError, label="source_root")
    reject_symlinks(config.mirror_root, error_cls=MirrorSecurityError, label="mirror_root")
    reject_symlinks(config.state_dir, error_cls=MirrorSecurityError, label="state_dir")

    if require_source_exists:
        if not config.source_root.exists() or not config.source_root.is_dir():
            raise MirrorSecurityError(f"source_root does not exist or is not a directory: {config.source_root}")

    src_real = Path(os.path.realpath(str(config.source_root)))
    mir_real = Path(os.path.realpath(str(config.mirror_root)))
    st_real = Path(os.path.realpath(str(config.state_dir)))

    if src_real == mir_real or _is_subpath(mir_real, src_real) or _is_subpath(src_real, mir_real):
        raise MirrorSecurityError(
            "source_root and mirror_root must be strictly disjoint (neither may contain the other)."
        )
    if st_real == mir_real or _is_subpath(st_real, mir_real):
        raise MirrorSecurityError(
            "state_dir must not equal or reside inside mirror_root (pseudonym store cannot live in sandbox)."
        )


def _ensure_dir_nofollow(path: Path, *, mode: int | None = None, label: str = "directory") -> None:
    """Create `path` and parents safely via `O_DIRECTORY | O_NOFOLLOW` without calling `os.chmod`."""
    reject_symlinks(path, error_cls=MirrorSecurityError, label=label)
    sentinel = path / ".dir_anchor"
    parent_fd, _ = open_parent_dir_nofollow(
        sentinel,
        create_missing=True,
        error_cls=MirrorSecurityError,
        label=label,
    )
    try:
        if mode is not None:
            os.fchmod(parent_fd, mode)
    finally:
        os.close(parent_fd)


def _sanitize_file_mode(mode: int, *, default: int = 0o644) -> int:
    """Strip setuid/setgid/sticky and group/other write bits; never widen beyond 0o755."""
    if isinstance(mode, bool) or not isinstance(mode, int):
        return default
    clean = (mode & 0o0777) & 0o0755
    return clean if clean else default


def _open_dir_nofollow(path: Path, *, label: str = "directory") -> int:
    """Open an existing non-symlink directory via `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`."""
    return _keystore_open_dir_nofollow(
        path,
        error_cls=MirrorSecurityError,
        label=label,
        preserve_file_not_found=False,
    )


def _lstat_regular_file_mode_nofollow(path: Path, *, label: str = "file") -> int | None:
    """Safely return POSIX mode bits of an existing regular file via `O_NOFOLLOW`, or `None` if absent."""
    try:
        parent_fd, leaf_name = open_parent_dir_nofollow(
            path,
            create_missing=False,
            error_cls=MirrorSecurityError,
            label=label,
        )
    except FileNotFoundError:
        return None
    try:
        try:
            st = os.lstat(leaf_name, dir_fd=parent_fd)
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(st.st_mode):
            raise MirrorSecurityError(f"Refusing symlink {label}: {path}")
        if not stat.S_ISREG(st.st_mode):
            raise MirrorSecurityError(f"Refusing non-regular {label}: {path}")
        return stat.S_IMODE(st.st_mode)
    finally:
        os.close(parent_fd)


def _mirror_file_mode_from_source(source_mode: int) -> int:
    """Derive strict owner-only mirror mode (`0o700` if source is owner-executable, else `0o600`)."""
    return 0o700 if (source_mode & 0o100) else 0o600


def _fchmod_regular_file_nofollow(path: Path, mode: int, *, label: str = "file") -> None:
    """Update POSIX mode of an existing regular file safely via `O_NOFOLLOW` + `os.fchmod` (capped `<= 0o700`)."""
    parent_fd, leaf_name = open_parent_dir_nofollow(
        path,
        create_missing=False,
        error_cls=MirrorSecurityError,
        label=label,
    )
    try:
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_NONBLOCK"):
            flags |= os.O_NONBLOCK
        try:
            fd = os.open(leaf_name, flags, dir_fd=parent_fd)
        except OSError as exc:
            raise MirrorSecurityError(f"Refusing to open {label} {path}: {exc}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise MirrorSecurityError(f"{label} is not a regular file: {path}")
            safe_mode = (_sanitize_file_mode(mode, default=0o600) & 0o700) or 0o600
            os.fchmod(fd, safe_mode)
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)


def _read_regular_file_and_mode_nofollow(
    path: Path,
    *,
    max_bytes: int | None = None,
    label: str = "file",
) -> tuple[bytes, int]:
    """Read a regular file and its POSIX mode safely via `O_NOFOLLOW`, refusing symlinks."""
    data, st = _keystore_read_regular_file_stat_nofollow(
        path,
        max_bytes=max_bytes,
        error_cls=MirrorSecurityError,
        label=label,
    )
    return data, stat.S_IMODE(st.st_mode)


def _read_regular_file_nofollow(
    path: Path,
    *,
    max_bytes: int | None = None,
    label: str = "file",
) -> bytes:
    """Read a regular file safely via `O_NOFOLLOW`, refusing symlinks and non-regular files."""
    return _keystore_read_regular_file_nofollow(
        path,
        max_bytes=max_bytes,
        error_cls=MirrorSecurityError,
        label=label,
    )


def _read_regular_fd_bounded(fd: int, *, max_bytes: int, label: str) -> bytes:
    """Read an already-opened regular file descriptor bounded by ``max_bytes``."""
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise MirrorSecurityError(f"{label} is not a regular file.")
    if st.st_size > max_bytes:
        raise MirrorSecurityError(f"{label} exceeds max_bytes ({max_bytes}).")
    chunks: list[bytes] = []
    total = 0
    while True:
        buf = os.read(fd, 65_536)
        if not buf:
            break
        total += len(buf)
        if total > max_bytes:
            raise MirrorSecurityError(f"{label} exceeded max_bytes ({max_bytes}) during read.")
        chunks.append(buf)
    return b"".join(chunks)


def _collect_live_mirror_texts_nofollow(
    mirror_root: Path,
    *,
    max_file_bytes: int,
) -> list[str]:
    """Read all regular non-symlink files under ``mirror_root/_live`` using ``O_NOFOLLOW`` traversal."""
    mroot_fd = _open_dir_nofollow(mirror_root, label="mirror_root")
    try:
        try:
            live_st = os.lstat(LIVE_DIR_PREFIX, dir_fd=mroot_fd)
        except FileNotFoundError:
            return []
        if stat.S_ISLNK(live_st.st_mode):
            raise MirrorSecurityError(
                f"Refusing symlink {LIVE_DIR_PREFIX} directory inside mirror_root."
            )
        if not stat.S_ISDIR(live_st.st_mode):
            raise MirrorSecurityError(
                f"{LIVE_DIR_PREFIX} inside mirror_root is not a directory."
            )

        dir_flags = os.O_RDONLY
        if hasattr(os, "O_DIRECTORY"):
            dir_flags |= os.O_DIRECTORY
        if hasattr(os, "O_NOFOLLOW"):
            dir_flags |= os.O_NOFOLLOW
        file_flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            file_flags |= os.O_NOFOLLOW
        if hasattr(os, "O_NONBLOCK"):
            file_flags |= os.O_NONBLOCK

        texts: list[str] = []

        def _walk_dir(dir_fd: int, rel_prefix: str) -> None:
            for name in sorted(os.listdir(dir_fd)):
                if name in (".", ".."):
                    continue
                st = os.lstat(name, dir_fd=dir_fd)
                if stat.S_ISLNK(st.st_mode):
                    # Never follow symlinks inside _live/.
                    continue
                rel_item = f"{rel_prefix}/{name}"
                if stat.S_ISDIR(st.st_mode):
                    sub_fd = os.open(name, dir_flags, dir_fd=dir_fd)
                    try:
                        sub_st = os.fstat(sub_fd)
                        if not stat.S_ISDIR(sub_st.st_mode):
                            raise MirrorSecurityError(f"_live entry is not a directory: {rel_item}")
                        _walk_dir(sub_fd, rel_item)
                    finally:
                        os.close(sub_fd)
                elif stat.S_ISREG(st.st_mode):
                    ffd = os.open(name, file_flags, dir_fd=dir_fd)
                    try:
                        raw_bytes = _read_regular_fd_bounded(
                            ffd,
                            max_bytes=max_file_bytes,
                            label=f"prune scan {rel_item}",
                        )
                    finally:
                        os.close(ffd)
                    texts.append(rel_item)
                    texts.append(raw_bytes.decode("utf-8"))

        live_fd = os.open(LIVE_DIR_PREFIX, dir_flags, dir_fd=mroot_fd)
        try:
            live_fst = os.fstat(live_fd)
            if not stat.S_ISDIR(live_fst.st_mode):
                raise MirrorSecurityError(
                    f"{LIVE_DIR_PREFIX} inside mirror_root is not a directory."
                )
            _walk_dir(live_fd, LIVE_DIR_PREFIX)
        finally:
            os.close(live_fd)
        return texts
    finally:
        os.close(mroot_fd)


def _atomic_write_nofollow(
    target: Path,
    data: bytes,
    *,
    file_mode: int = 0o600,
    dir_mode: int | None = None,
    preserve_mtime_ns: int | None = None,
    label: str = "file",
) -> None:
    """Atomically write `data` to `target` using `O_CREAT | O_EXCL | O_NOFOLLOW` + `fchmod` + `fsync`."""
    _keystore_atomic_write_nofollow(
        target,
        data,
        file_mode=file_mode,
        dir_mode=dir_mode,
        preserve_mtime_ns=preserve_mtime_ns,
        error_cls=MirrorSecurityError,
        label=label,
    )


def _unlink_regular_file_nofollow(target: Path, *, stop_prune_at: Path | None = None, label: str = "file") -> bool:
    """Unlink a regular file safely via `O_NOFOLLOW`, refusing symlinks, and prune empty dirs."""
    try:
        parent_fd, leaf_name = open_parent_dir_nofollow(
            target,
            create_missing=False,
            error_cls=MirrorSecurityError,
            label=label,
        )
    except FileNotFoundError:
        return False

    removed = False
    try:
        try:
            st = os.lstat(leaf_name, dir_fd=parent_fd)
        except FileNotFoundError:
            return False
        if stat.S_ISLNK(st.st_mode):
            raise MirrorSecurityError(f"Refusing to unlink symlink {label}: {target}")
        if not stat.S_ISREG(st.st_mode):
            raise MirrorSecurityError(f"Refusing to unlink non-regular {label}: {target}")
        os.unlink(leaf_name, dir_fd=parent_fd)
        removed = True
    finally:
        os.close(parent_fd)

    if removed and stop_prune_at is not None:
        stop_real = Path(os.path.realpath(str(stop_prune_at)))
        cur = target.parent
        while True:
            cur_real = Path(os.path.realpath(str(cur)))
            if cur_real == stop_real or not _is_subpath(cur_real, stop_real):
                break
            try:
                os.rmdir(cur)
            except OSError:
                break
            cur = cur.parent
    return removed


# ---------------------------------------------------------------------------
# Hard Safety Floor Validators & Irreversible Redaction Helpers
# ---------------------------------------------------------------------------


_is_valid_iban = is_valid_iban


def _sanitize_query_or_fragment_kv(blob: str) -> tuple[str, bool]:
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
            if raw_v and not _REDACTED_PLACEHOLDER_RE.fullmatch(raw_v):
                if _is_sensitive_query_param(k_dec):
                    rebuilt.append("[AUTH_REDACTED]")
                    changed = True
                    continue
                if v_dec.strip().lower() not in _NON_SECRET_WORDS and _matches_secret_when_unquoted(raw_v):
                    rebuilt.append(f"{raw_k}=[SECRET_REDACTED]")
                    changed = True
                    continue
        elif part and not _REDACTED_PLACEHOLDER_RE.fullmatch(part) and _matches_secret_when_unquoted(part):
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

        ui = _URL_USERINFO_RE.match(url_body)
        had_userinfo = bool(ui and ui.group(2) != "[AUTH_REDACTED]")
        parse_target = f"{ui.group(1)}{url_body[ui.end():]}" if had_userinfo and ui else url_body

        try:
            parsed = urllib.parse.urlsplit(parse_target)
        except ValueError:
            updated = url_body
            if had_userinfo and ui:
                updated = f"{ui.group(1)}[AUTH_REDACTED]@{url_body[ui.end():]}"
                changed = True
            if _has_provider_secret(_unquote_deep(updated, passes=2)):
                updated = "[SECRET_REDACTED]"
                changed = True
            if changed:
                counts["SECRET"] = counts.get("SECRET", 0) + 1
            return updated + trailing

        netloc = f"[AUTH_REDACTED]@{parsed.netloc}" if had_userinfo else parsed.netloc
        if had_userinfo:
            changed = True

        new_path = parsed.path
        if new_path:
            segs = []
            for seg in new_path.split("/"):
                if seg and not _REDACTED_PLACEHOLDER_RE.fullmatch(seg) and _matches_secret_when_unquoted(seg):
                    segs.append("[SECRET_REDACTED]")
                    changed = True
                else:
                    segs.append(seg)
            new_path = "/".join(segs)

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
            new_frag, f_changed = _sanitize_query_or_fragment_kv(new_frag)
            if f_changed:
                changed = True
            if _matches_secret_when_unquoted(new_frag):
                new_frag = "[SECRET_REDACTED]"
                changed = True

        q_part = f"?{new_query}" if new_query else ""
        f_part = f"#{new_frag}" if new_frag else ""
        updated = f"{base_url}{q_part}{f_part}"
        if changed:
            counts["SECRET"] = counts.get("SECRET", 0) + 1
        return updated + trailing

    return _URL_RE.sub(_repl_url, text)


def _compile_custom_term_pattern(term: str) -> re.Pattern[str]:
    parts = term.split()
    core = r"\s+".join(re.escape(p) for p in parts) if len(parts) > 1 else re.escape(term)
    if len(term) < 3:
        left = r"(?<![A-Za-z0-9])" if term[0].isalnum() else ""
        right = r"(?![A-Za-z0-9])" if term[-1].isalnum() else ""
        return re.compile(f"{left}{core}{right}", re.IGNORECASE)
    return re.compile(core, re.IGNORECASE)


def _apply_custom_strip_terms(text: str, terms: Sequence[str]) -> tuple[str, int]:
    """Strip user-specified custom terms outside protected placeholders."""
    if not text or not terms:
        return text, 0
    ordered = sorted(
        {t.strip() for t in terms if isinstance(t, str) and t.strip()},
        key=len,
        reverse=True,
    )
    if not ordered:
        return text, 0
    patterns = [_compile_custom_term_pattern(t) for t in ordered]
    total_hits = 0

    # Split into protected placeholder segments and unprotected prose segments.
    chunks: list[tuple[bool, str]] = []
    pos = 0
    for m in _PROTECTED_MARKER_RE.finditer(text):
        if m.start() > pos:
            chunks.append((False, text[pos : m.start()]))
        chunks.append((True, m.group(0)))
        pos = m.end()
    if pos < len(text):
        chunks.append((False, text[pos:]))

    out_parts: list[str] = []
    for is_protected, seg in chunks:
        if is_protected:
            out_parts.append(seg)
            continue
        updated = seg
        for pat in patterns:
            updated, n = pat.subn("[CUSTOM_REDACTED]", updated)
            total_hits += n
        out_parts.append(updated)
    return "".join(out_parts), total_hits


def _has_surviving_custom_term(text: str, terms: Sequence[str]) -> bool:
    if not text or not terms:
        return False
    # Inspect only non-protected segments.
    scrubbed = _PROTECTED_MARKER_RE.sub(" ", text)
    for term in terms:
        cleaned = term.strip()
        if not cleaned:
            continue
        if _compile_custom_term_pattern(cleaned).search(scrubbed):
            return True
    return False


def hard_redact_mirror_text(
    text: str,
    *,
    preserve_code_syntax: bool = False,
) -> tuple[str, dict[str, int]]:
    """Enforce Hard Safety Floor irreversible stripping for secrets, IBANs, BSN/SSN, cards, and local paths.

    Preserves assignment syntax (`key = "[SECRET_REDACTED]"`) when quoting is present
    so Python/JS/JSON/TOML code files remain syntactically valid and runnable.
    """
    if not text:
        return text, {}

    counts: dict[str, int] = {}

    def _bump(cat: str, n: int = 1) -> None:
        if n > 0:
            counts[cat] = counts.get(cat, 0) + n

    out = text

    # 1. PEM private keys (complete blocks then truncated tails).
    out, n = _PEM_COMPLETE_RE.subn("[SECRET_REDACTED]", out)
    _bump("SECRET", n)
    out, n = _PEM_TRUNCATED_RE.subn("[SECRET_REDACTED]", out)
    _bump("SECRET", n)

    # 2. Sensitive URL userinfo/query/fragment/path secrets.
    out = _sanitize_url_secrets(out, counts)

    # 3. Standalone percent-encoded secrets outside URLs.
    def _repl_pct(m: re.Match[str]) -> str:
        raw_full = m.group(0)
        raw_tok = raw_full.rstrip(".,;:!?")
        trailing = raw_full[len(raw_tok) :]
        if not raw_tok or raw_tok.lower().startswith(("http://", "https://")):
            return raw_full
        if _matches_secret_when_unquoted(raw_tok):
            _bump("SECRET")
            return f"[SECRET_REDACTED]{trailing}"
        return raw_full

    out = _PCT_TOKEN_RE.sub(_repl_pct, out)

    # 4. Canonical provider secret tokens (API keys, PATs, Slack webhooks, GitHub/AWS/JWT, sk-).
    provider_spans = list(_iter_provider_secret_spans(out))
    if provider_spans:
        prov_parts: list[str] = []
        prov_pos = 0
        for s_start, s_end, _s_val in provider_spans:
            if s_start < prov_pos:
                continue
            prov_parts.append(out[prov_pos:s_start])
            prov_parts.append("[SECRET_REDACTED]")
            _bump("SECRET")
            prov_pos = s_end
        prov_parts.append(out[prov_pos:])
        out = "".join(prov_parts)

    # 5. Bearer / Basic auth headers.
    def _repl_auth(m: re.Match[str]) -> str:
        scheme, tok = m.group(1), m.group(2).rstrip(".")
        if len(tok) < 12 or _REDACTED_PLACEHOLDER_RE.fullmatch(tok):
            return m.group(0)
        if not (
            any(c.isdigit() for c in tok)
            or any(c in "._~+/=-" for c in tok)
            or (any(c.isupper() for c in tok) and any(c.islower() for c in tok))
        ):
            return m.group(0)
        _bump("SECRET")
        return f"{scheme} [AUTH_REDACTED]"

    out = _AUTH_HEADER_RE.sub(_repl_auth, out)

    # 6. Labeled secrets via canonical Airlock detector (env vars, JSON keys, passwd:, etc.).
    labeled_spans = _detect_labeled_secret_spans(out, preserve_code_syntax=preserve_code_syntax)
    if labeled_spans:
        lbl_parts: list[str] = []
        lbl_pos = 0
        for sp in sorted(labeled_spans, key=lambda item: item.start):
            if sp.start < lbl_pos:
                continue
            lbl_parts.append(out[lbl_pos : sp.start])
            lbl_parts.append("[SECRET_REDACTED]")
            _bump("SECRET")
            lbl_pos = sp.end
        lbl_parts.append(out[lbl_pos:])
        out = "".join(lbl_parts)

    # 6b. One-time verification / 2FA / MFA passcodes (canonical Airlock OTP detectors).
    for otp_re in (_OTP_FORWARD_RE, _OTP_REVERSE_RE):
        otp_matches = list(otp_re.finditer(out))
        if otp_matches:
            otp_parts: list[str] = []
            otp_pos = 0
            for m in otp_matches:
                s, e = m.start(1), m.end(1)
                if s < otp_pos:
                    continue
                otp_parts.append(out[otp_pos:s])
                otp_parts.append("[SECRET_REDACTED]")
                _bump("SECRET")
                otp_pos = e
            otp_parts.append(out[otp_pos:])
            out = "".join(otp_parts)

    # 7-9. ISO 13616 IBANs, Luhn payment cards, Dutch BSN (11-proef), and US SSN.
    out = redact_hard_floor_financial_and_ids(out, counts)

    # 10. Local POSIX, tilde, file://, and Windows paths.
    out = redact_local_paths(out, counts)

    return out, counts


def _has_hard_floor_secret_or_id(raw_text: str) -> bool:
    """Return True if `raw_text` contains any Hard-Floor secret, IBAN, BSN/SSN, or payment card.

    Reuses canonical Airlock Hard-Floor secret detectors (`_detect_labeled_secret_spans`,
    `_OTP_FORWARD_RE`, `_OTP_REVERSE_RE`, provider tokens, Slack webhooks) alongside
    `hard_redact_mirror_text()` so `_`-prefixed env vars, JSON-quoted keys, `passwd:`,
    OTP codes, IBANs, BSN/SSNs, payment cards, and private keys are permanently blocked
    from regular Frontier vault mirrors even with `exclude_strict=False` or `strict_allowlist`.
    """
    if not raw_text:
        return False
    if (
        _has_provider_secret(raw_text)
        or bool(_detect_labeled_secret_spans(raw_text))
        or bool(_OTP_FORWARD_RE.search(raw_text))
        or bool(_OTP_REVERSE_RE.search(raw_text))
    ):
        return True
    _, counts = hard_redact_mirror_text(raw_text, preserve_code_syntax=False)
    return any(counts.get(lbl, 0) > 0 for lbl in _AIRLOCK_HARD_FLOOR_LABELS)


# ---------------------------------------------------------------------------
# Vault Note Sensitivity Classification (Reusing `core.router`)
# ---------------------------------------------------------------------------


def _reason_for_strict_tokens(matched_tokens: set[str]) -> str:
    """Map matched strict filename/tag tokens to a canonical metadata-only reason code."""
    priority = (
        "hard_secret",
        "national_id",
        "blood_dosage",
        "clinical_terms",
        "tax_finance",
        "legal_hr",
        "personal_note",
    )
    mapped = {_STRICT_TOKEN_REASON_MAP[t] for t in matched_tokens if t in _STRICT_TOKEN_REASON_MAP}
    for code in priority:
        if code in mapped:
            return code
    return "sensitive_content"


def _reason_for_strict_body(text: str) -> str:
    """Map soft STRICT body text to a canonical metadata-only reason code (zero raw text)."""
    if _STRICT_BODY_BLOOD_DOSAGE_RE.search(text):
        return "blood_dosage"
    if _STRICT_BODY_NATIONAL_ID_RE.search(text):
        return "national_id"
    if _STRICT_BODY_TAX_FINANCE_RE.search(text):
        return "tax_finance"
    if _STRICT_BODY_CLINICAL_TERMS_RE.search(text):
        return "clinical_terms"
    return "sensitive_content"


def classify_note_sensitivity_with_reason(rel_path: str, text: str) -> tuple[SensitivityLevel, str]:
    """Classify a vault note's sensitivity and return `(SensitivityLevel, reason_code)`.

    `reason_code` is strictly metadata-only (one of `VALID_SENSITIVE_REASONS` when
    `SensitivityLevel.STRICT`, or `""` otherwise) and NEVER contains raw file text,
    matched substrings, or PII.
    """
    if rel_path and _is_hard_locked_secret_file(rel_path, text):
        return SensitivityLevel.STRICT, "hard_secret"

    fm, body = parse_frontmatter(text)
    best = SensitivityLevel.LOW

    fm_sens = str(fm.get("sensitivity") or "").strip()
    if fm_sens:
        try:
            best = normalize_sensitivity(fm_sens)
        except ContractValidationError:
            pass
    if best == SensitivityLevel.STRICT:
        return SensitivityLevel.STRICT, "explicit_strict_tag"

    path_obj = Path(rel_path) if rel_path else Path("")
    dir_tokens: set[str] = set()
    for part in path_obj.parts[:-1]:
        low = part.lower()
        dir_tokens.add(low)
        for tok in _PATH_TOKEN_SPLIT_RE.split(low):
            if tok:
                dir_tokens.add(tok)

    stem_tokens: set[str] = set()
    if path_obj.stem:
        low_stem = path_obj.stem.lower()
        stem_tokens.add(low_stem)
        for tok in _PATH_TOKEN_SPLIT_RE.split(low_stem):
            if tok:
                stem_tokens.add(tok)

    tag_tokens: set[str] = set()
    for tag in fm.get("tags") or ():
        low = str(tag).strip().lower().lstrip("#")
        if low:
            tag_tokens.add(low)
            for tok in _PATH_TOKEN_SPLIT_RE.split(low):
                if tok:
                    tag_tokens.add(tok)

    base_low = path_obj.name.lower() if path_obj.name else ""
    ext_low = path_obj.suffix.lower() if path_obj.suffix else ""
    is_hard_secret_filename = bool(
        base_low
        and (
            base_low in _HARD_LOCKED_SECRET_BASENAMES
            or base_low == ".env"
            or base_low.startswith(".env.")
            or ext_low in _HARD_LOCKED_SECRET_EXTENSIONS
        )
    )
    if is_hard_secret_filename:
        return SensitivityLevel.STRICT, "hard_secret"

    is_strict_folder = bool(dir_tokens & _STRICT_FOLDER_TOKENS)
    if is_strict_folder:
        return SensitivityLevel.STRICT, "strict_folder"

    hard_name_hits = (stem_tokens | tag_tokens) & _STRICT_FILENAME_HARD_TOKENS
    if hard_name_hits:
        return SensitivityLevel.STRICT, _reason_for_strict_tokens(hard_name_hits)

    title_str = str(fm.get("title") or "").strip()
    probe_body = body or text
    probe_for_hard = (
        f"{title_str}\n{probe_body}"
        if title_str and title_str not in probe_body
        else (probe_body or title_str)
    )
    if probe_for_hard:
        hard_reason = _detect_hard_strict_reason(probe_for_hard, rel_path=rel_path)
        if hard_reason is not None:
            return (
                SensitivityLevel.STRICT,
                hard_reason if hard_reason in VALID_SENSITIVE_REASONS else "sensitive_content",
            )

    tags_str = " ".join(str(t) for t in (fm.get("tags") or ()))
    work_probe = f"{rel_path}\n{tags_str}\n{probe_body}"
    has_work_cue = _has_strong_b2b_work_context(work_probe)

    soft_name_hits = (stem_tokens | tag_tokens) & _STRICT_FILENAME_SOFT_TOKENS
    if soft_name_hits:
        if not has_work_cue:
            return SensitivityLevel.STRICT, _reason_for_strict_tokens(soft_name_hits)
        if SensitivityLevel.HIGH.rank > best.rank:
            best = SensitivityLevel.HIGH

    if probe_body and _STRICT_DUTCH_SOFT_BODY_RE.search(probe_body):
        if not has_work_cue:
            return SensitivityLevel.STRICT, _reason_for_strict_body(probe_body)
        if SensitivityLevel.HIGH.rank > best.rank:
            best = SensitivityLevel.HIGH

    text_sens = classify_text_sensitivity(
        probe_body,
        rel_path=rel_path,
        is_strict_folder=is_strict_folder,
        work_context=has_work_cue,
    )
    if text_sens == SensitivityLevel.STRICT:
        return SensitivityLevel.STRICT, _reason_for_strict_body(probe_body)

    resolved = text_sens if text_sens.rank > best.rank else best
    return resolved, ""


def classify_note_sensitivity(rel_path: str, text: str) -> SensitivityLevel:
    """Classify a vault note's sensitivity combining frontmatter, folder/tags, and text content."""
    level, _ = classify_note_sensitivity_with_reason(rel_path, text)
    return level


# ---------------------------------------------------------------------------
# Persistent Rotatable Per-Project Pseudonym Store
# ---------------------------------------------------------------------------


_STORE_LOCK_FILENAME = ".pseudonym_store.lock"
_STORE_LOCK_LOCAL = threading.local()


class _StoreLockBusyError(MirrorConflictError):
    """Internal sentinel raised when non-blocking store lock acquisition sees an active holder."""


@contextlib.contextmanager
def _pseudonym_store_lock(state_dir: Path | str, *, blocking: bool = True) -> Iterator[None]:
    """Acquire a re-entrant per-state_dir exclusive advisory `fcntl.flock` (`0600`, `O_NOFOLLOW`)."""
    sdir = Path(state_dir)
    reject_symlinks(sdir, error_cls=MirrorSecurityError, label="state_dir")
    lock_key = os.path.realpath(str(sdir))
    held: dict[str, int] = getattr(_STORE_LOCK_LOCAL, "held", None)  # type: ignore[assignment]
    if held is None:
        held = {}
        _STORE_LOCK_LOCAL.held = held
    if held.get(lock_key, 0) > 0:
        held[lock_key] += 1
        try:
            yield
        finally:
            held[lock_key] -= 1
            if held[lock_key] <= 0:
                held.pop(lock_key, None)
        return

    lock_target = sdir / _STORE_LOCK_FILENAME
    parent_fd, leaf_name = open_parent_dir_nofollow(
        lock_target,
        create_missing=True,
        error_cls=MirrorSecurityError,
        label=_STORE_LOCK_FILENAME,
    )
    fd: int | None = None
    try:
        os.fchmod(parent_fd, 0o700)
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_NONBLOCK"):
            flags |= os.O_NONBLOCK
        try:
            fd = os.open(leaf_name, flags, 0o600, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise MirrorSecurityError(f"Refusing symlink {_STORE_LOCK_FILENAME}.") from exc
            raise MirrorSecurityError(f"Unable to open {_STORE_LOCK_FILENAME}: {exc}") from exc
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise MirrorSecurityError(f"Refusing non-regular {_STORE_LOCK_FILENAME}.")
        os.fchmod(fd, 0o600)
        if fcntl is not None:
            lock_op = fcntl.LOCK_EX if blocking else (fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                fcntl.flock(fd, lock_op)
            except BlockingIOError as exc:
                raise _StoreLockBusyError("Pseudonym store lock is currently held by another turn.") from exc
            except OSError as exc:
                if not blocking and exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES):
                    raise _StoreLockBusyError(
                        "Pseudonym store lock is currently held by another turn."
                    ) from exc
                raise
        held[lock_key] = 1
        try:
            yield
        finally:
            held[lock_key] = held.get(lock_key, 1) - 1
            if held[lock_key] <= 0:
                held.pop(lock_key, None)
            if fcntl is not None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.close(parent_fd)
        except OSError:
            pass


def _lstat_store_file_exists(path: Path, *, label: str) -> bool:
    """Return True if regular file `path` exists; fail closed on symlinks or non-regular files."""
    reject_symlinks(path, error_cls=MirrorSecurityError, label=label)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise MirrorSecurityError(f"Unable to inspect {label}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise MirrorSecurityError(f"Refusing symlink {label}: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise MirrorSecurityError(f"Refusing non-regular {label}: {path}")
    return True


def _normalize_manifest_dict(
    data: Mapping[str, Any],
    *,
    expected_project_id: str | None = None,
    default_encrypted: bool = False,
) -> dict[str, Any]:
    """Validate and normalize path-free, PII-free summary metadata from `mirror_manifest.json` or legacy `pseudonym_map.json`."""
    schema_v = data.get("schema_version")
    if schema_v not in (MIRROR_MANIFEST_SCHEMA_VERSION, MIRROR_STORE_SCHEMA_VERSION):
        raise MirrorConflictError(f"Unsupported mirror manifest schema_version: {schema_v!r}")
    file_pid = str(data.get("project_id") or "").strip()
    if not file_pid or not _SAFE_PROJECT_ID_RE.fullmatch(file_pid):
        raise MirrorConflictError(f"Invalid project_id in mirror manifest: {file_pid!r}")
    if expected_project_id is not None and file_pid != expected_project_id.strip():
        raise MirrorConflictError(
            f"Mirror manifest project_id mismatch: expected {expected_project_id!r}, found {file_pid!r}."
        )
    gen_raw = data.get("generation", 1)
    if isinstance(gen_raw, bool) or not isinstance(gen_raw, int) or gen_raw < 1:
        raise MirrorConflictError(f"Invalid generation in mirror manifest: {gen_raw!r}")
    raw_encrypted = data.get("encrypted", default_encrypted)
    if not isinstance(raw_encrypted, bool):
        raise MirrorConflictError(f"Invalid encrypted flag in mirror manifest: {raw_encrypted!r}")

    raw_fm = data.get("file_manifest")
    if "tracked_files_count" in data:
        tracked_raw = data["tracked_files_count"]
        if isinstance(tracked_raw, bool) or not isinstance(tracked_raw, int) or tracked_raw < 0:
            raise MirrorConflictError(f"Invalid tracked_files_count in mirror manifest: {tracked_raw!r}")
        tracked_count = tracked_raw
    elif isinstance(raw_fm, Mapping):
        tracked_count = len(raw_fm)
    else:
        tracked_count = 0

    if "strict_excluded_count" in data:
        strict_raw = data["strict_excluded_count"]
        if isinstance(strict_raw, bool) or not isinstance(strict_raw, int) or strict_raw < 0:
            raise MirrorConflictError(f"Invalid strict_excluded_count in mirror manifest: {strict_raw!r}")
        strict_count = strict_raw
    elif isinstance(raw_fm, Mapping):
        strict_count = sum(
            1 for v in raw_fm.values() if isinstance(v, Mapping) and bool(v.get("excluded_strict", False))
        )
    else:
        strict_count = 0

    created = str(data.get("created_at") or utc_now_iso())
    updated = str(data.get("updated_at") or created)
    return {
        "schema_version": MIRROR_MANIFEST_SCHEMA_VERSION,
        "project_id": file_pid,
        "generation": gen_raw,
        "encrypted": raw_encrypted,
        "tracked_files_count": tracked_count,
        "strict_excluded_count": strict_count,
        "created_at": created,
        "updated_at": updated,
    }


class ProjectPseudonymStore:
    """Persistent bijective pseudonym and path-mapping store per project.

    Separates non-sensitive sync/status metadata into `state_dir / "mirror_manifest.json"`
    and persists secret lookup mappings in either `state_dir / "pseudonym_map.json"`
    (plaintext default, backward compatible) or `state_dir / "pseudonym_map.enc"`
    (AES-256-GCM encrypted with a separated 256-bit `MirrorKeyStore` key).
    Enforces strict `0700` directory and `0600` atomic `O_NOFOLLOW` writes (zero symlinks).
    """

    FILENAME = "pseudonym_map.json"
    ENCRYPTED_FILENAME = "pseudonym_map.enc"
    MANIFEST_FILENAME = "mirror_manifest.json"

    def __init__(
        self,
        state_dir: Path | str,
        project_id: str,
        *,
        airlock_mode: AirlockMode = "typed_token",
        encrypt_at_rest: bool = False,
        keystore: MirrorKeyStore | None = None,
        aead_cls: Any | None = None,
    ) -> None:
        if not isinstance(project_id, str) or not _SAFE_PROJECT_ID_RE.fullmatch(project_id.strip()):
            raise ContractValidationError(
                "project_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$."
            )
        if airlock_mode != "typed_token":
            raise ContractValidationError(
                f"Unsupported airlock_mode: {airlock_mode!r}; only 'typed_token' is supported."
            )

        self.state_dir = Path(state_dir)
        self.project_id = project_id.strip()
        self.airlock_mode: AirlockMode = airlock_mode
        self.encrypt_at_rest: bool = bool(encrypt_at_rest)
        self._keystore: MirrorKeyStore | None = keystore
        self._aead_cls: Any | None = aead_cls
        reject_symlinks(self.state_dir, error_cls=MirrorSecurityError, label="state_dir")

        now = utc_now_iso()
        self.generation: int = 1
        self.session_nonce: str = secrets.token_hex(6)
        self.created_at: str = now
        self.updated_at: str = now
        self.needs_full_rebuild: bool = False
        self.base_commit_sha: str | None = None
        self.policy_fingerprint: str | None = None

        self._vault: SessionVault = self._new_empty_vault()
        self.real_relpath_to_mirror_relpath: dict[str, str] = {}
        self.mirror_relpath_to_real_relpath: dict[str, str] = {}
        self.real_stem_to_mirror_stem: dict[str, str] = {}
        self.mirror_stem_to_real_stem: dict[str, str] = {}
        self.file_manifest: dict[str, dict[str, Any]] = {}

    @property
    def plaintext_path(self) -> Path:
        return self.state_dir / self.FILENAME

    @property
    def encrypted_path(self) -> Path:
        return self.state_dir / self.ENCRYPTED_FILENAME

    @property
    def manifest_path(self) -> Path:
        return self.state_dir / self.MANIFEST_FILENAME

    @property
    def store_path(self) -> Path:
        return self.encrypted_path if self.encrypt_at_rest else self.plaintext_path

    @staticmethod
    def _build_aad(project_id: str, schema_version: str = MIRROR_STORE_SCHEMA_VERSION) -> bytes:
        return f"{MIRROR_AEAD_MAGIC.decode('ascii')}|{project_id}|{schema_version}".encode("utf-8")

    @property
    def session_id(self) -> str:
        return f"mirror:{self.project_id}:g{self.generation}"

    @property
    def real_to_mask(self) -> dict[str, str]:
        return dict(self._vault.real_to_mask)

    @property
    def mask_to_real(self) -> dict[str, str]:
        return dict(self._vault.mask_to_real)

    def strict_excluded_files(self) -> tuple[str, ...]:
        """Return sorted safe relative paths currently marked `excluded_strict` in this mirror."""
        return tuple(
            sorted(
                rel
                for rel, meta in self.file_manifest.items()
                if isinstance(meta, Mapping) and bool(meta.get("excluded_strict", False))
            )
        )

    def strict_excluded_reasons(self) -> dict[str, str]:
        """Return `{relpath: reason_code}` for all `excluded_strict` files in this mirror.

        Every returned reason code is validated against `VALID_SENSITIVE_REASONS`; legacy
        manifest entries without a valid reason fall back to `"sensitive_content"`.
        """
        out: dict[str, str] = {}
        for rel in sorted(self.file_manifest.keys()):
            meta = self.file_manifest.get(rel)
            if not isinstance(meta, Mapping) or not bool(meta.get("excluded_strict", False)):
                continue
            raw_reason = meta.get("strict_reason")
            if isinstance(raw_reason, str) and raw_reason in VALID_SENSITIVE_REASONS:
                out[rel] = raw_reason
            else:
                out[rel] = "sensitive_content"
        return out

    def _new_empty_vault(self) -> SessionVault:
        return SessionVault(
            self.session_id,
            mode=self.airlock_mode,
            session_nonce=self.session_nonce,
        )

    def sync_from_vault(self, vault: SessionVault) -> None:
        """Update internal vault state from an active `AirlockSession.vault`."""
        if vault.session_id != self.session_id:
            raise MirrorSecurityError(
                f"Vault session_id mismatch: expected {self.session_id!r}, got {vault.session_id!r}."
            )
        self._vault = SessionVault.from_payload_dict(vault.to_payload_dict())
        self.updated_at = utc_now_iso()

    def purge_invalid_vault_entries(
        self,
        *,
        allowed_known_names: Iterable[str] = (),
        allowed_known_orgs: Iterable[str] = (),
    ) -> int:
        """Remove legacy poisoned vault entries failing `is_valid_vault_entry` (preserving nonce & valid entries)."""
        invalid_masks: list[str] = []
        allowed_names_cf = {n.casefold() for n in allowed_known_names if isinstance(n, str) and n}
        allowed_orgs_cf = {o.casefold() for o in allowed_known_orgs if isinstance(o, str) and o}
        r2m = self._vault.real_to_mask
        r2l = self._vault.real_to_label
        for real_val, mask_val in r2m.items():
            label = r2l.get(real_val, "")
            if is_valid_vault_entry(real_val, label):
                continue
            if (
                real_val.islower()
                and (
                    (label == "PERSON" and real_val.casefold() in allowed_names_cf)
                    or (label == "ORG" and real_val.casefold() in allowed_orgs_cf)
                )
                and is_valid_vault_entry(real_val.title(), label)
            ):
                continue
            invalid_masks.append(mask_val)
        if not invalid_masks:
            return 0
        removed = self._vault.remove_masks(invalid_masks)
        if removed:
            self.updated_at = utc_now_iso()
        return removed

    def build_airlock_session(
        self,
        config: ProjectMirrorConfig | None = None,
        *,
        extra_known_names: Iterable[str] = (),
        extra_known_orgs: Iterable[str] = (),
        newmean_pii_enabled: bool = True,
    ) -> AirlockSession:
        """Return an `AirlockSession` pre-seeded with this project's persistent `SessionVault`."""
        eff_mode: AirlockMode = config.airlock_mode if config is not None else self.airlock_mode
        if eff_mode != self.airlock_mode:
            raise MirrorConflictError(
                f"ProjectPseudonymStore airlock_mode ({self.airlock_mode!r}) does not match "
                f"config.airlock_mode ({eff_mode!r})."
            )
        if not isinstance(newmean_pii_enabled, bool):
            raise ContractValidationError("newmean_pii_enabled must be a bool.")

        disabled: set[str] = set(config.disabled_mask_labels) if config is not None else set()
        perm: set[str] = set(config.permanent_strip_labels) if config is not None else set()
        perm |= _AIRLOCK_HARD_FLOOR_LABELS

        is_code = config is not None and config.profile == "code"
        if is_code:
            disabled |= _CODE_DISABLED_LABELS

        # Never allow disabled to override locked Hard Safety Floor labels.
        disabled -= _HARD_FLOOR_SET
        # AirlockConfig only accepts Airlock ENTITY_TYPES (LOCAL_PATH is stripped before Airlock).
        valid_airlock_labels = set(ENTITY_TYPES)
        airlock_disabled = tuple(sorted(disabled & valid_airlock_labels))
        airlock_perm = tuple(sorted(perm & valid_airlock_labels))

        # `code` profile disables PERSON/ORG/LOC/DATE/AMOUNT and relies on deterministic
        # Hard Safety Floor + heuristic detectors (SECRET, IBAN, CARD, NATIONAL_ID, EMAIL,
        # PHONE, LOCAL_PATH), so skip neural NER (`newmean_pii`) and the person scorer.
        eff_newmean_pii = False if is_code else newmean_pii_enabled
        eff_person_scorer = not is_code

        airlock_cfg = AirlockConfig(
            mode=eff_mode,
            strict_outbound_leak_check=True,
            hard_redact_secrets=True,
            enable_person_scorer=eff_person_scorer,
            newmean_pii_enabled=eff_newmean_pii,
            disabled_mask_labels=airlock_disabled,
            permanent_strip_labels=airlock_perm,
            extra_known_names=tuple(extra_known_names),
            extra_known_orgs=tuple(extra_known_orgs),
        )
        # Seed a live SessionVault copy bound to this store's persisted bijective tables.
        seeded_vault = SessionVault.from_payload_dict(self._vault.to_payload_dict())
        return AirlockSession(
            self.session_id,
            mode=eff_mode,
            config=airlock_cfg,
            vault=seeded_vault,
        )

    def prune_orphaned_entities(
        self,
        *,
        mirror_root: Path | str | None = None,
        active_tokens: Iterable[str] | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> int:
        """Drop mappings for entities, paths, and stems no longer present in any tracked or `_live/` file.

        Fails safe (aborts vault pruning and returns ``0``) if any tracked non-strict mirror file
        or ``_live/`` regular file cannot be read or decoded cleanly.
        """
        if isinstance(max_file_bytes, bool) or not isinstance(max_file_bytes, int) or max_file_bytes <= 0:
            raise ContractValidationError("max_file_bytes must be a positive integer.")

        tracked_real = set(self.file_manifest.keys())

        # 1. Prune orphaned relpath mappings not in tracked file_manifest.
        for orphan_real in [
            r for r in list(self.real_relpath_to_mirror_relpath.keys()) if r not in tracked_real
        ]:
            old_mir = self.real_relpath_to_mirror_relpath.pop(orphan_real, None)
            if old_mir is not None:
                self.mirror_relpath_to_real_relpath.pop(old_mir, None)
        for orphan_mir, mapped_real in list(self.mirror_relpath_to_real_relpath.items()):
            if mapped_real not in tracked_real:
                self.mirror_relpath_to_real_relpath.pop(orphan_mir, None)

        # 2. Prune orphaned stem mappings whose real stem does not belong to any tracked file.
        tracked_stems = {Path(rel).stem for rel in tracked_real if Path(rel).stem}
        for orphan_stem in [
            s for s in list(self.real_stem_to_mirror_stem.keys()) if s not in tracked_stems
        ]:
            old_mstem = self.real_stem_to_mirror_stem.pop(orphan_stem, None)
            if old_mstem is not None:
                self.mirror_stem_to_real_stem.pop(old_mstem, None)
        for orphan_mstem, mapped_rstem in list(self.mirror_stem_to_real_stem.items()):
            if mapped_rstem not in tracked_stems:
                self.mirror_stem_to_real_stem.pop(orphan_mstem, None)

        # 3. Determine active entity masks and prune unused mappings from `_vault`.
        all_masks = list(self._vault.mask_to_real.keys())
        if not all_masks:
            return 0

        if active_tokens is not None:
            active_set = set(active_tokens)
            orphans = [m for m in all_masks if m not in active_set]
            removed = self._vault.remove_masks(orphans)
            if removed:
                self.updated_at = utc_now_iso()
            return removed

        if mirror_root is None:
            if not tracked_real:
                removed = self._vault.remove_masks(all_masks)
                if removed:
                    self.updated_at = utc_now_iso()
                return removed
            return 0

        mroot = Path(mirror_root)
        try:
            reject_symlinks(mroot, error_cls=MirrorSecurityError, label="mirror_root")
        except (OSError, MirrorSecurityError):
            return 0

        corpus_parts: list[str] = []
        corpus_parts.extend(self.real_relpath_to_mirror_relpath.values())
        corpus_parts.extend(self.real_stem_to_mirror_stem.values())

        for rel, meta in self.file_manifest.items():
            if not isinstance(meta, Mapping) or bool(meta.get("excluded_strict", False)):
                continue
            mir_rel = meta.get("mirror_relpath") or self.real_relpath_to_mirror_relpath.get(rel)
            if not isinstance(mir_rel, str) or not mir_rel:
                return 0
            mir_path = mroot / mir_rel
            try:
                raw_bytes = _read_regular_file_nofollow(
                    mir_path,
                    max_bytes=max_file_bytes,
                    label=f"prune scan {mir_rel}",
                )
                corpus_parts.append(raw_bytes.decode("utf-8"))
            except (OSError, MirrorSecurityError, UnicodeDecodeError):
                # Fail safe: abort vault pruning rather than dropping potentially live
                # entity mappings on an incomplete scan.
                return 0

        try:
            corpus_parts.extend(
                _collect_live_mirror_texts_nofollow(mroot, max_file_bytes=max_file_bytes)
            )
        except (OSError, MirrorSecurityError, UnicodeDecodeError):
            return 0

        combined = "\n".join(corpus_parts)
        orphans = []
        for mask in all_masks:
            if mask in combined:
                continue
            if mask.startswith("<<") and mask.endswith(">>") and mask[2:-2] in combined:
                continue
            orphans.append(mask)

        removed = self._vault.remove_masks(orphans)
        if removed:
            self.updated_at = utc_now_iso()
        return removed

    def _reset_ephemeral_mappings(self) -> None:
        """Reset ephemeral mirror mappings in-place with a fresh session nonce."""
        old_nonce = self.session_nonce
        new_nonce = secrets.token_hex(6)
        while new_nonce == old_nonce:
            new_nonce = secrets.token_hex(6)
        self.generation += 1
        self.session_nonce = new_nonce
        self.updated_at = utc_now_iso()
        self.needs_full_rebuild = True
        self.base_commit_sha = None
        self.policy_fingerprint = None
        self.file_manifest.clear()
        self._vault = self._new_empty_vault()
        self.real_relpath_to_mirror_relpath.clear()
        self.mirror_relpath_to_real_relpath.clear()
        self.real_stem_to_mirror_stem.clear()
        self.mirror_stem_to_real_stem.clear()

    def to_manifest_dict(self) -> dict[str, Any]:
        """Return strictly path-free, PII-free summary metadata persisted to `mirror_manifest.json`."""
        strict_count = sum(
            1
            for meta in self.file_manifest.values()
            if isinstance(meta, Mapping) and bool(meta.get("excluded_strict", False))
        )
        return {
            "schema_version": MIRROR_MANIFEST_SCHEMA_VERSION,
            "project_id": self.project_id,
            "generation": self.generation,
            "encrypted": bool(self.encrypt_at_rest),
            "tracked_files_count": len(self.file_manifest),
            "strict_excluded_count": strict_count,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    def to_secret_payload_dict(self) -> dict[str, Any]:
        """Return full AEAD-authenticated secret payload persisted inside `pseudonym_map.enc`."""
        vault_payload = self._vault.to_payload_dict()
        return {
            "schema_version": MIRROR_STORE_SCHEMA_VERSION,
            "project_id": self.project_id,
            "airlock_mode": self.airlock_mode,
            "session_nonce": self.session_nonce,
            "generation": self.generation,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "needs_full_rebuild": self.needs_full_rebuild,
            "base_commit_sha": self.base_commit_sha,
            "policy_fingerprint": self.policy_fingerprint,
            "real_to_mask": dict(vault_payload["real_to_mask"]),
            "mask_to_real": dict(vault_payload["mask_to_real"]),
            "real_relpath_to_mirror_relpath": dict(self.real_relpath_to_mirror_relpath),
            "mirror_relpath_to_real_relpath": dict(self.mirror_relpath_to_real_relpath),
            "real_stem_to_mirror_stem": dict(self.real_stem_to_mirror_stem),
            "mirror_stem_to_real_stem": dict(self.mirror_stem_to_real_stem),
            "file_manifest": {k: dict(v) for k, v in self.file_manifest.items()},
            "vault": vault_payload,
        }

    def to_payload_dict(self) -> dict[str, Any]:
        """Return backward-compatible full payload persisted to plaintext `pseudonym_map.json`."""
        return self.to_secret_payload_dict()

    def _write_manifest(self) -> Path:
        manifest_bytes = (
            json.dumps(self.to_manifest_dict(), ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        ).encode("utf-8")
        _atomic_write_nofollow(
            self.manifest_path,
            manifest_bytes,
            file_mode=0o600,
            dir_mode=0o700,
            label=self.MANIFEST_FILENAME,
        )
        return self.manifest_path

    def save(self) -> Path:
        """Persist pseudonym store and `mirror_manifest.json` atomically (`0700` dir, `0600` `O_NOFOLLOW`)."""
        reject_symlinks(self.state_dir, error_cls=MirrorSecurityError, label="state_dir")
        with _pseudonym_store_lock(self.state_dir):
            self.updated_at = utc_now_iso()

            if self.encrypt_at_rest:
                if self._keystore is None:
                    raise MirrorSecurityError(
                        "Encrypted ProjectPseudonymStore requires a MirrorKeyStore before save()."
                    )
                if isinstance(self._keystore, KeyFileKeyStore):
                    self._keystore.validate_separated_from(self.state_dir)
                if _lstat_store_file_exists(self.plaintext_path, label=self.FILENAME):
                    raise MirrorSecurityError(
                        "Refusing encrypted save while plaintext pseudonym_map.json exists; "
                        "use migrate_pseudonym_store_encryption(enable=True) to migrate atomically."
                    )
                key = self._keystore.get_or_create_key(self.project_id)
                secret_bytes = json.dumps(
                    self.to_secret_payload_dict(),
                    ensure_ascii=False,
                    separators=(",", ":"),
                    sort_keys=True,
                ).encode("utf-8")
                aad = self._build_aad(self.project_id, MIRROR_STORE_SCHEMA_VERSION)
                encrypted_blob = encrypt_aead_payload(
                    secret_bytes,
                    key=key,
                    aad=aad,
                    aead_cls=self._aead_cls,
                )
                _atomic_write_nofollow(
                    self.encrypted_path,
                    encrypted_blob,
                    file_mode=0o600,
                    dir_mode=0o700,
                    label=self.ENCRYPTED_FILENAME,
                )
                self._write_manifest()
                return self.encrypted_path

            if _lstat_store_file_exists(self.encrypted_path, label=self.ENCRYPTED_FILENAME):
                raise MirrorSecurityError(
                    "Refusing plaintext save while encrypted pseudonym_map.enc exists; "
                    "use migrate_pseudonym_store_encryption(enable=False) to disable encryption."
                )
            payload_bytes = (
                json.dumps(self.to_payload_dict(), ensure_ascii=False, indent=2, sort_keys=True) + "\n"
            ).encode("utf-8")
            _atomic_write_nofollow(
                self.plaintext_path,
                payload_bytes,
                file_mode=0o600,
                dir_mode=0o700,
                label=self.FILENAME,
            )
            self._write_manifest()
            return self.plaintext_path

    @classmethod
    def load_manifest(
        cls,
        state_dir: Path | str,
        project_id: str | None = None,
    ) -> dict[str, Any]:
        """Read non-sensitive manifest metadata without touching or decrypting the secret map.

        Transparently falls back to reading manifest fields from legacy `pseudonym_map.json`
        when `mirror_manifest.json` does not exist yet.
        """
        sdir = Path(state_dir)
        reject_symlinks(sdir, error_cls=MirrorSecurityError, label="state_dir")
        manifest_path = sdir / cls.MANIFEST_FILENAME
        if _lstat_store_file_exists(manifest_path, label=cls.MANIFEST_FILENAME):
            raw = _read_regular_file_nofollow(manifest_path, label=cls.MANIFEST_FILENAME)
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise MirrorConflictError(f"Corrupted {cls.MANIFEST_FILENAME}: {exc}") from exc
            if not isinstance(data, dict):
                raise MirrorConflictError(f"{cls.MANIFEST_FILENAME} must contain a JSON object.")
            return _normalize_manifest_dict(data, expected_project_id=project_id, default_encrypted=False)

        legacy_path = sdir / cls.FILENAME
        if _lstat_store_file_exists(legacy_path, label=cls.FILENAME):
            raw_leg = _read_regular_file_nofollow(legacy_path, label=cls.FILENAME)
            try:
                data_leg = json.loads(raw_leg.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise MirrorConflictError(f"Corrupted {cls.FILENAME}: {exc}") from exc
            if not isinstance(data_leg, dict):
                raise MirrorConflictError(f"{cls.FILENAME} must contain a JSON object.")
            return _normalize_manifest_dict(data_leg, expected_project_id=project_id, default_encrypted=False)

        enc_path = sdir / cls.ENCRYPTED_FILENAME
        if _lstat_store_file_exists(enc_path, label=cls.ENCRYPTED_FILENAME):
            raise MirrorConflictError(
                f"Missing {cls.MANIFEST_FILENAME} alongside encrypted {cls.ENCRYPTED_FILENAME}."
            )
        raise FileNotFoundError(f"No {cls.MANIFEST_FILENAME} or {cls.FILENAME} found in {sdir}.")

    @classmethod
    def is_store_encrypted(
        cls,
        state_dir: Path | str,
        project_id: str | None = None,
    ) -> bool:
        """Return True when the mirror's pseudonym store is encrypted (zero Keychain calls)."""
        sdir = Path(state_dir)
        try:
            manifest = cls.load_manifest(sdir, project_id)
            return bool(manifest.get("encrypted", False))
        except Exception:
            enc_path = sdir / cls.ENCRYPTED_FILENAME
            try:
                st = os.lstat(enc_path)
                return (not stat.S_ISLNK(st.st_mode)) and stat.S_ISREG(st.st_mode)
            except OSError:
                return False

    @classmethod
    def _populate_from_secret_dict(
        cls,
        state_dir: Path,
        data: Mapping[str, Any],
        *,
        expected_project_id: str | None = None,
        manifest: Mapping[str, Any] | None = None,
        encrypt_at_rest: bool = False,
        keystore: MirrorKeyStore | None = None,
        aead_cls: Any | None = None,
        source_label: str = "pseudonym_map.json",
    ) -> ProjectPseudonymStore:
        if data.get("schema_version") != MIRROR_STORE_SCHEMA_VERSION:
            raise MirrorConflictError(
                f"Unsupported pseudonym store schema_version: {data.get('schema_version')!r}"
            )
        file_pid = str(data.get("project_id") or "").strip()
        if expected_project_id is not None and file_pid != expected_project_id.strip():
            raise MirrorConflictError(
                f"Pseudonym store project_id mismatch: expected {expected_project_id!r}, found {file_pid!r}."
            )
        mode_raw = data.get("airlock_mode")
        if mode_raw != "typed_token":
            raise MirrorConflictError(f"Invalid airlock_mode in pseudonym store: {mode_raw!r}")

        store = cls(
            state_dir,
            file_pid,
            airlock_mode=mode_raw,
            encrypt_at_rest=encrypt_at_rest,
            keystore=keystore,
            aead_cls=aead_cls,
        )
        store.generation = int(data.get("generation", 1))
        if store.generation < 1:
            raise MirrorConflictError("Invalid generation in pseudonym store.")
        if manifest is not None:
            if manifest.get("project_id") != store.project_id:
                raise MirrorSecurityError(
                    "Manifest project_id does not match pseudonym store project_id."
                )
            if int(manifest.get("generation", store.generation)) != store.generation:
                raise MirrorSecurityError(
                    "Manifest generation mismatch against pseudonym store (possible rollback or stale manifest)."
                )

        nonce = str(data.get("session_nonce") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{6,16}", nonce):
            raise MirrorConflictError("Invalid session_nonce in pseudonym store.")
        store.session_nonce = nonce

        store.created_at = str(data.get("created_at") or utc_now_iso())
        store.updated_at = str(data.get("updated_at") or store.created_at)
        store.needs_full_rebuild = bool(data.get("needs_full_rebuild", False))
        base_sha = data.get("base_commit_sha")
        store.base_commit_sha = str(base_sha).strip() if isinstance(base_sha, str) and base_sha.strip() else None
        pol_fp = data.get("policy_fingerprint")
        store.policy_fingerprint = str(pol_fp).strip() if isinstance(pol_fp, str) and pol_fp.strip() else None

        vault_dict = data.get("vault")
        if not isinstance(vault_dict, Mapping):
            raise MirrorConflictError(f"Missing vault section in {source_label}.")
        try:
            store._vault = SessionVault.from_payload_dict(vault_dict)
        except AirlockSecurityError as exc:
            raise MirrorConflictError(f"Corrupted pseudonym vault: {exc}") from exc

        r2m_path = dict(data.get("real_relpath_to_mirror_relpath") or {})
        m2r_path = dict(data.get("mirror_relpath_to_real_relpath") or {})
        if len(r2m_path) != len(m2r_path):
            raise MirrorConflictError(f"Corrupted path bijection in {source_label}.")
        for real_p, mir_p in r2m_path.items():
            if m2r_path.get(mir_p) != real_p:
                raise MirrorConflictError(f"Bijective path invariant violated in {source_label}.")
        store.real_relpath_to_mirror_relpath = {str(k): str(v) for k, v in r2m_path.items()}
        store.mirror_relpath_to_real_relpath = {str(k): str(v) for k, v in m2r_path.items()}

        store.real_stem_to_mirror_stem = {
            str(k): str(v) for k, v in dict(data.get("real_stem_to_mirror_stem") or {}).items()
        }
        store.mirror_stem_to_real_stem = {
            str(k): str(v) for k, v in dict(data.get("mirror_stem_to_real_stem") or {}).items()
        }
        # SECURITY CRITICAL: load file_manifest authoritatively from the store payload
        # (AEAD-authenticated on encrypted stores); NEVER allow mirror_manifest.json to override or clear it.
        raw_manifest = data.get("file_manifest")
        if raw_manifest is None:
            raw_manifest = {}
        if not isinstance(raw_manifest, Mapping):
            raise MirrorConflictError(f"Invalid file_manifest in {source_label}.")
        store.file_manifest = {
            str(k): dict(v) for k, v in raw_manifest.items() if isinstance(v, Mapping)
        }
        return store

    @classmethod
    def load(
        cls,
        state_dir: Path | str,
        project_id: str | None = None,
        *,
        keystore: MirrorKeyStore | None = None,
        aead_cls: Any | None = None,
    ) -> ProjectPseudonymStore:
        """Load an existing pseudonym store from `state_dir` (fail-closed on encrypted or dual files)."""
        sdir = Path(state_dir)
        reject_symlinks(sdir, error_cls=MirrorSecurityError, label="state_dir")
        enc_path = sdir / cls.ENCRYPTED_FILENAME
        json_path = sdir / cls.FILENAME
        manifest_path = sdir / cls.MANIFEST_FILENAME

        enc_exists = _lstat_store_file_exists(enc_path, label=cls.ENCRYPTED_FILENAME)
        json_exists = _lstat_store_file_exists(json_path, label=cls.FILENAME)
        manifest_exists = _lstat_store_file_exists(manifest_path, label=cls.MANIFEST_FILENAME)

        if enc_exists and json_exists:
            raise MirrorSecurityError(
                "Ambiguous pseudonym store state: both pseudonym_map.enc and pseudonym_map.json exist; "
                "failing closed to prevent stale plaintext exposure."
            )

        manifest: dict[str, Any] | None = None
        if manifest_exists:
            manifest = cls.load_manifest(sdir, project_id=project_id)

        if enc_exists:
            if manifest is not None and not manifest["encrypted"]:
                raise MirrorSecurityError(
                    "Manifest integrity mismatch: mirror_manifest.json claims encrypted=False "
                    "while pseudonym_map.enc exists."
                )
            eff_pid: str | None = project_id.strip() if isinstance(project_id, str) and project_id.strip() else None
            if eff_pid is None and manifest is not None:
                eff_pid = manifest["project_id"]
            if not eff_pid:
                raise MirrorSecurityError(
                    "Cannot decrypt pseudonym_map.enc without project_id or mirror_manifest.json."
                )
            if keystore is None:
                raise MirrorSecurityError(
                    "Encrypted pseudonym_map.enc requires a MirrorKeyStore to decrypt."
                )
            if isinstance(keystore, KeyFileKeyStore):
                keystore.validate_separated_from(sdir)
            key = keystore.get_key(eff_pid)
            if key is None:
                raise MirrorSecurityError(
                    f"Missing decryption key in keystore ({keystore.backend_name}) for project {eff_pid!r}."
                )
            raw_enc = _read_regular_file_nofollow(enc_path, label=cls.ENCRYPTED_FILENAME)
            aad = cls._build_aad(eff_pid, MIRROR_STORE_SCHEMA_VERSION)
            try:
                raw_plain = decrypt_aead_payload(raw_enc, key=key, aad=aad, aead_cls=aead_cls)
            except AirlockSecurityError as exc:
                raise MirrorSecurityError(f"Failed to decrypt {cls.ENCRYPTED_FILENAME}: {exc}") from exc
            try:
                data = json.loads(raw_plain.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise MirrorConflictError(f"Corrupted decrypted {cls.ENCRYPTED_FILENAME}: {exc}") from exc
            if not isinstance(data, dict):
                raise MirrorConflictError(f"Decrypted {cls.ENCRYPTED_FILENAME} must contain a JSON object.")
            return cls._populate_from_secret_dict(
                sdir,
                data,
                expected_project_id=eff_pid,
                manifest=manifest,
                encrypt_at_rest=True,
                keystore=keystore,
                aead_cls=aead_cls,
                source_label=cls.ENCRYPTED_FILENAME,
            )

        if json_exists:
            if manifest is not None and manifest["encrypted"]:
                raise MirrorSecurityError(
                    "Manifest integrity mismatch: mirror_manifest.json claims encrypted=True "
                    "while pseudonym_map.enc is missing and pseudonym_map.json exists."
                )
            raw = _read_regular_file_nofollow(json_path, label=cls.FILENAME)
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise MirrorConflictError(f"Corrupted {cls.FILENAME}: {exc}") from exc
            if not isinstance(data, dict):
                raise MirrorConflictError(f"{cls.FILENAME} must contain a JSON object.")
            return cls._populate_from_secret_dict(
                sdir,
                data,
                expected_project_id=project_id,
                manifest=manifest,
                encrypt_at_rest=False,
                keystore=keystore,
                aead_cls=aead_cls,
                source_label=cls.FILENAME,
            )

        if manifest is not None and manifest["encrypted"]:
            raise MirrorSecurityError(
                "Encrypted pseudonym_map.enc is missing while mirror_manifest.json claims encrypted=True."
            )
        raise FileNotFoundError(f"Pseudonym store does not exist in {sdir}.")

    @classmethod
    def load_or_create(
        cls,
        state_dir: Path | str,
        project_id: str,
        *,
        airlock_mode: AirlockMode = "typed_token",
        encrypt_at_rest: bool = False,
        keystore: MirrorKeyStore | None = None,
        aead_cls: Any | None = None,
    ) -> ProjectPseudonymStore:
        """Load existing pseudonym store if present (fail-closed on `.enc`), else initialize a new one."""
        sdir = Path(state_dir)
        reject_symlinks(sdir, error_cls=MirrorSecurityError, label="state_dir")
        enc_exists = _lstat_store_file_exists(sdir / cls.ENCRYPTED_FILENAME, label=cls.ENCRYPTED_FILENAME)
        json_exists = _lstat_store_file_exists(sdir / cls.FILENAME, label=cls.FILENAME)
        manifest_exists = _lstat_store_file_exists(sdir / cls.MANIFEST_FILENAME, label=cls.MANIFEST_FILENAME)

        if enc_exists and json_exists:
            raise MirrorSecurityError(
                "Ambiguous pseudonym store state: both pseudonym_map.enc and pseudonym_map.json exist; "
                "failing closed to prevent stale plaintext exposure."
            )
        if encrypt_at_rest and json_exists:
            raise MirrorSecurityError(
                "Refusing to downgrade encrypt_at_rest=True to existing plaintext pseudonym_map.json; "
                "use migrate_pseudonym_store_encryption(enable=True) to migrate atomically first."
            )
        if enc_exists or json_exists:
            return cls.load(sdir, project_id=project_id, keystore=keystore, aead_cls=aead_cls)
        if manifest_exists:
            manifest = cls.load_manifest(sdir, project_id=project_id)
            if manifest["encrypted"]:
                raise MirrorSecurityError(
                    "Encrypted pseudonym_map.enc is missing while mirror_manifest.json claims encrypted=True."
                )
        return cls(
            sdir,
            project_id,
            airlock_mode=airlock_mode,
            encrypt_at_rest=encrypt_at_rest,
            keystore=keystore,
            aead_cls=aead_cls,
        )


def _migrate_seed_state_encryption(
    state_dir: Path,
    *,
    project_id: str,
    enable: bool,
    keystore: MirrorKeyStore | None = None,
    aead_cls: Any | None = None,
) -> bool:
    """Align optional `seeded_entities.{json,enc}` with the target encryption mode.

    - Handles corrupt/unreadable seed cache files safely (`except EntitySeederError:`),
      removing stale or ambiguous opposite-mode files via `O_NOFOLLOW` regular-file
      unlink (zero pathname `os.chmod`). Symlink/non-regular attacks still fail closed.
    - Never leaves plaintext `seeded_entities.json` behind when `enable=True`.
    - Never leaves `seeded_entities.enc` behind when `enable=False` (must run BEFORE
      deleting the key when `delete_key_on_disable=True`).
    - Returns True if any seed state file was migrated or cleaned up.
    """
    seed_json = state_dir / SEED_STATE_JSON_FILENAME
    seed_enc = state_dir / SEED_STATE_ENC_FILENAME
    json_exists = _lstat_store_file_exists(seed_json, label=SEED_STATE_JSON_FILENAME)
    enc_exists = _lstat_store_file_exists(seed_enc, label=SEED_STATE_ENC_FILENAME)
    if not json_exists and not enc_exists:
        return False

    if enable:
        if enc_exists and not json_exists:
            return False
        if enc_exists and json_exists:
            # Ambiguous both-files state: remove stray plaintext first, then verify `.enc`.
            _unlink_regular_file_nofollow(seed_json, label=SEED_STATE_JSON_FILENAME)
            if keystore is not None:
                try:
                    EntitySeedManager(
                        state_dir=state_dir,
                        encrypt_at_rest=True,
                        keystore=keystore,
                        project_id=project_id,
                        aead_cls=aead_cls,
                    ).load_state()
                except EntitySeederError:
                    _unlink_regular_file_nofollow(seed_enc, label=SEED_STATE_ENC_FILENAME)
            return True

        # json_exists and not enc_exists: load plaintext, unlink it, and persist encrypted.
        seed_mgr = EntitySeedManager(
            state_dir=state_dir,
            encrypt_at_rest=False,
            project_id=project_id,
            aead_cls=aead_cls,
        )
        loaded = None
        try:
            loaded = seed_mgr.load_state()
        except EntitySeederError:
            loaded = None
        _unlink_regular_file_nofollow(seed_json, label=SEED_STATE_JSON_FILENAME)
        if loaded is not None and keystore is not None:
            try:
                seed_mgr.save_state(
                    state_dir,
                    encrypt_at_rest=True,
                    keystore=keystore,
                    project_id=project_id,
                    aead_cls=aead_cls,
                )
            except (EntitySeederError, KeyStoreError):
                # Re-seed will recreate encrypted state on next sync; never leave plaintext behind.
                pass
        return True

    # enable=False: target plaintext JSON (and remove any `.enc` before key deletion).
    if json_exists and not enc_exists:
        return False
    if enc_exists and json_exists:
        # Ambiguous both-files state: remove `.enc` first, then verify `.json`.
        _unlink_regular_file_nofollow(seed_enc, label=SEED_STATE_ENC_FILENAME)
        try:
            EntitySeedManager(
                state_dir=state_dir,
                encrypt_at_rest=False,
                project_id=project_id,
                aead_cls=aead_cls,
            ).load_state()
        except EntitySeederError:
            _unlink_regular_file_nofollow(seed_json, label=SEED_STATE_JSON_FILENAME)
        return True

    # enc_exists and not json_exists: decrypt if keystore available, then unlink `.enc` and save `.json`.
    loaded_enc = None
    seed_mgr_dec: EntitySeedManager | None = None
    if keystore is not None:
        seed_mgr_dec = EntitySeedManager(
            state_dir=state_dir,
            encrypt_at_rest=True,
            keystore=keystore,
            project_id=project_id,
            aead_cls=aead_cls,
        )
        try:
            loaded_enc = seed_mgr_dec.load_state()
        except (EntitySeederError, KeyStoreError):
            loaded_enc = None
    _unlink_regular_file_nofollow(seed_enc, label=SEED_STATE_ENC_FILENAME)
    if loaded_enc is not None and seed_mgr_dec is not None:
        try:
            seed_mgr_dec.save_state(
                state_dir,
                encrypt_at_rest=False,
                project_id=project_id,
            )
        except EntitySeederError:
            pass
    return True


def migrate_pseudonym_store_encryption(
    state_dir: Path | str,
    *,
    project_id: str,
    enable: bool,
    keystore: MirrorKeyStore | None = None,
    delete_key_on_disable: bool = False,
    aead_cls: Any | None = None,
) -> dict[str, Any]:
    """Atomically migrate a project's pseudonym store between plaintext JSON and AES-256-GCM `.enc`.

    - `enable=True`: loads plaintext `pseudonym_map.json`, obtains/creates a 256-bit key in
      `keystore`, writes `pseudonym_map.enc` + `mirror_manifest.json` atomically, verifies
      100% round-trip decryption, then unlinks `pseudonym_map.json`. Idempotent if already encrypted.
    - `enable=False`: decrypts `pseudonym_map.enc`, writes `pseudonym_map.json` +
      `mirror_manifest.json` (`encrypted=False`) atomically (`0600`), verifies round-trip load,
      unlinks `pseudonym_map.enc`, and deletes the key when `delete_key_on_disable=True`.
    """
    if not isinstance(project_id, str) or not _SAFE_PROJECT_ID_RE.fullmatch(project_id.strip()):
        raise ContractValidationError("project_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$.")
    pid = project_id.strip()
    sdir = Path(state_dir)
    reject_symlinks(sdir, error_cls=MirrorSecurityError, label="state_dir")

    enc_path = sdir / ProjectPseudonymStore.ENCRYPTED_FILENAME
    json_path = sdir / ProjectPseudonymStore.FILENAME
    manifest_path = sdir / ProjectPseudonymStore.MANIFEST_FILENAME

    if not sdir.exists():
        raise FileNotFoundError(f"No pseudonym store found in {sdir} for project {pid!r}.")

    with _pseudonym_store_lock(sdir):
        enc_exists = _lstat_store_file_exists(enc_path, label=ProjectPseudonymStore.ENCRYPTED_FILENAME)
        json_exists = _lstat_store_file_exists(json_path, label=ProjectPseudonymStore.FILENAME)

        if enc_exists and json_exists:
            raise MirrorSecurityError(
                "Ambiguous pseudonym store state: both pseudonym_map.enc and pseudonym_map.json exist."
            )
        if not enc_exists and not json_exists:
            raise FileNotFoundError(f"No pseudonym store found in {sdir} for project {pid!r}.")

        if enable:
            eff_ks = keystore if keystore is not None else resolve_default_keystore(state_dir=sdir)
            if isinstance(eff_ks, KeyFileKeyStore):
                eff_ks.validate_separated_from(sdir)

            if enc_exists:
                # Idempotent: verify we can still decrypt cleanly and ensure manifest exists.
                existing = ProjectPseudonymStore.load(sdir, project_id=pid, keystore=eff_ks, aead_cls=aead_cls)
                if not _lstat_store_file_exists(manifest_path, label=ProjectPseudonymStore.MANIFEST_FILENAME):
                    existing._write_manifest()
                seed_changed = _migrate_seed_state_encryption(
                    sdir,
                    project_id=pid,
                    enable=True,
                    keystore=eff_ks,
                    aead_cls=aead_cls,
                )
                return {
                    "project_id": pid,
                    "encrypted": True,
                    "changed": bool(seed_changed),
                    "backend": eff_ks.backend_name,
                    "generation": existing.generation,
                    "key_deleted": False,
                }

            plain_store = ProjectPseudonymStore.load(sdir, project_id=pid)
            key = eff_ks.get_or_create_key(pid)
            plain_store.updated_at = utc_now_iso()
            plain_store.encrypt_at_rest = True
            plain_store._keystore = eff_ks
            plain_store._aead_cls = aead_cls

            expected_secret_dict = plain_store.to_secret_payload_dict()
            secret_bytes = json.dumps(
                expected_secret_dict,
                ensure_ascii=False,
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
            aad = ProjectPseudonymStore._build_aad(pid, MIRROR_STORE_SCHEMA_VERSION)
            enc_blob = encrypt_aead_payload(secret_bytes, key=key, aad=aad, aead_cls=aead_cls)

            _atomic_write_nofollow(
                enc_path,
                enc_blob,
                file_mode=0o600,
                dir_mode=0o700,
                label=ProjectPseudonymStore.ENCRYPTED_FILENAME,
            )
            try:
                # Verify 100% round-trip decryption before updating manifest or unlinking plaintext.
                written_enc = _read_regular_file_nofollow(enc_path, label=ProjectPseudonymStore.ENCRYPTED_FILENAME)
                decrypted_bytes = decrypt_aead_payload(written_enc, key=key, aad=aad, aead_cls=aead_cls)
                decrypted_dict = json.loads(decrypted_bytes.decode("utf-8"))
                if decrypted_dict != expected_secret_dict:
                    raise MirrorSecurityError(
                        "Round-trip verification of pseudonym_map.enc failed; aborting migration without deleting plaintext."
                    )
                plain_store._write_manifest()
                _unlink_regular_file_nofollow(json_path, label=ProjectPseudonymStore.FILENAME)
            except BaseException:
                # Clean up partial encrypted artifact so plaintext store stays intact if unlinking didn't happen.
                if _lstat_store_file_exists(json_path, label=ProjectPseudonymStore.FILENAME):
                    try:
                        _unlink_regular_file_nofollow(enc_path, label=ProjectPseudonymStore.ENCRYPTED_FILENAME)
                    except OSError:
                        pass
                    try:
                        plain_store.encrypt_at_rest = False
                        plain_store._write_manifest()
                    except Exception:
                        pass
                raise

            # Final verification via canonical loader.
            verified = ProjectPseudonymStore.load(sdir, project_id=pid, keystore=eff_ks, aead_cls=aead_cls)
            if verified.to_secret_payload_dict() != expected_secret_dict:
                raise MirrorSecurityError("Post-migration encrypted store load mismatch.")
            _migrate_seed_state_encryption(
                sdir,
                project_id=pid,
                enable=True,
                keystore=eff_ks,
                aead_cls=aead_cls,
            )
            return {
                "project_id": pid,
                "encrypted": True,
                "changed": True,
                "backend": eff_ks.backend_name,
                "generation": verified.generation,
                "key_deleted": False,
            }

        # enable=False (migrate back to plaintext JSON)
        if json_exists:
            existing_plain = ProjectPseudonymStore.load(sdir, project_id=pid)
            if not _lstat_store_file_exists(manifest_path, label=ProjectPseudonymStore.MANIFEST_FILENAME):
                existing_plain._write_manifest()
            key_deleted = False
            eff_ks_idle: MirrorKeyStore | None = keystore
            if eff_ks_idle is not None and isinstance(eff_ks_idle, KeyFileKeyStore):
                eff_ks_idle.validate_separated_from(sdir)
            if delete_key_on_disable and eff_ks_idle is None:
                eff_ks_idle = resolve_default_keystore(state_dir=sdir)
                if isinstance(eff_ks_idle, KeyFileKeyStore):
                    eff_ks_idle.validate_separated_from(sdir)
            seed_changed = _migrate_seed_state_encryption(
                sdir,
                project_id=pid,
                enable=False,
                keystore=eff_ks_idle,
                aead_cls=aead_cls,
            )
            backend_name = eff_ks_idle.backend_name if eff_ks_idle is not None else ""
            if delete_key_on_disable and eff_ks_idle is not None:
                key_deleted = bool(eff_ks_idle.delete_key(pid))
            return {
                "project_id": pid,
                "encrypted": False,
                "changed": bool(seed_changed),
                "backend": backend_name,
                "generation": existing_plain.generation,
                "key_deleted": key_deleted,
            }

        eff_ks = keystore if keystore is not None else resolve_default_keystore(state_dir=sdir)
        if isinstance(eff_ks, KeyFileKeyStore):
            eff_ks.validate_separated_from(sdir)
        enc_store = ProjectPseudonymStore.load(sdir, project_id=pid, keystore=eff_ks, aead_cls=aead_cls)
        enc_store.updated_at = utc_now_iso()
        enc_store.encrypt_at_rest = False
        expected_plain_dict = enc_store.to_payload_dict()
        plain_bytes = (
            json.dumps(expected_plain_dict, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        ).encode("utf-8")

        _atomic_write_nofollow(
            json_path,
            plain_bytes,
            file_mode=0o600,
            dir_mode=0o700,
            label=ProjectPseudonymStore.FILENAME,
        )
        try:
            written_plain = _read_regular_file_nofollow(json_path, label=ProjectPseudonymStore.FILENAME)
            parsed_plain = json.loads(written_plain.decode("utf-8"))
            if parsed_plain != expected_plain_dict:
                raise MirrorSecurityError("Round-trip verification of pseudonym_map.json failed; keeping .enc intact.")
            enc_store._write_manifest()
            _unlink_regular_file_nofollow(enc_path, label=ProjectPseudonymStore.ENCRYPTED_FILENAME)
        except BaseException:
            if _lstat_store_file_exists(enc_path, label=ProjectPseudonymStore.ENCRYPTED_FILENAME):
                try:
                    _unlink_regular_file_nofollow(json_path, label=ProjectPseudonymStore.FILENAME)
                except OSError:
                    pass
                try:
                    enc_store.encrypt_at_rest = True
                    enc_store._write_manifest()
                except Exception:
                    pass
            raise

        verified_plain = ProjectPseudonymStore.load(sdir, project_id=pid)
        # Migrate optional seeded_entities.enc -> seeded_entities.json before deleting key.
        _migrate_seed_state_encryption(
            sdir,
            project_id=pid,
            enable=False,
            keystore=eff_ks,
            aead_cls=aead_cls,
        )
        key_deleted = bool(eff_ks.delete_key(pid)) if delete_key_on_disable else False
        return {
            "project_id": pid,
            "encrypted": False,
            "changed": True,
            "backend": eff_ks.backend_name,
            "generation": verified_plain.generation,
            "key_deleted": key_deleted,
        }


# ---------------------------------------------------------------------------
# Local Mirror Git Repo Helpers (`shell=False`, Isolated Env)
# ---------------------------------------------------------------------------


def _git_env() -> dict[str, str]:
    env: dict[str, str] = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin:/usr/local/bin"),
        "LC_ALL": "C",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
    }
    if "HOME" in os.environ:
        env["HOME"] = os.environ["HOME"]
    return env


def _run_git(
    mirror_root: Path,
    args: Sequence[str],
    *,
    check: bool = True,
    text: bool = True,
) -> subprocess.CompletedProcess[Any]:
    proc = subprocess.run(
        [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            *args,
        ],
        cwd=str(mirror_root),
        env=_git_env(),
        shell=False,
        capture_output=True,
        text=text,
        check=False,
    )
    if check and proc.returncode != 0:
        err_msg = proc.stderr if isinstance(proc.stderr, str) else proc.stderr.decode("utf-8", errors="replace")
        raise MirrorConflictError(f"git {' '.join(args)} failed (rc={proc.returncode}): {err_msg.strip()}")
    return proc


def _ensure_mirror_git_repo(mirror_root: Path) -> None:
    """Initialize `mirror_root` as a local git repo on branch `mirror-base` if not already initialized."""
    _ensure_dir_nofollow(mirror_root, mode=0o700, label="mirror_root")
    git_dir = mirror_root / ".git"
    try:
        st = os.lstat(git_dir)
        if stat.S_ISLNK(st.st_mode):
            raise MirrorSecurityError(f"Refusing symlink .git inside mirror_root: {git_dir}")
        is_repo = stat.S_ISDIR(st.st_mode)
    except FileNotFoundError:
        is_repo = False

    if not is_repo:
        init_res = _run_git(mirror_root, ["init", "-b", MIRROR_BRANCH_NAME], check=False)
        if init_res.returncode != 0:
            _run_git(mirror_root, ["init"])
            _run_git(mirror_root, ["symbolic-ref", "HEAD", f"refs/heads/{MIRROR_BRANCH_NAME}"])
        _run_git(mirror_root, ["config", "user.name", MIRROR_GIT_USER_NAME])
        _run_git(mirror_root, ["config", "user.email", MIRROR_GIT_USER_EMAIL])
        _run_git(mirror_root, ["config", "commit.gpgsign", "false"])
        _run_git(mirror_root, ["config", "core.quotepath", "false"])
        _run_git(mirror_root, ["config", "core.hooksPath", "/dev/null"])
        _run_git(mirror_root, ["config", "core.fsmonitor", "false"])
    else:
        # Ensure local identity and branch configuration are intact.
        _run_git(mirror_root, ["config", "user.name", MIRROR_GIT_USER_NAME])
        _run_git(mirror_root, ["config", "user.email", MIRROR_GIT_USER_EMAIL])
        _run_git(mirror_root, ["config", "commit.gpgsign", "false"])
        _run_git(mirror_root, ["config", "core.quotepath", "false"])
        _run_git(mirror_root, ["config", "core.hooksPath", "/dev/null"])
        _run_git(mirror_root, ["config", "core.fsmonitor", "false"])


def _compute_policy_fingerprint(
    config: ProjectMirrorConfig,
    *,
    seed_entities: bool | None = None,
    extra_known_names: Sequence[str] = (),
    extra_known_orgs: Sequence[str] = (),
    newmean_pii_enabled: bool = True,
) -> str:
    """Compute a deterministic SHA-256 fingerprint of all masking and exclusion policy settings."""
    if not isinstance(newmean_pii_enabled, bool):
        raise ContractValidationError("newmean_pii_enabled must be a bool.")
    eff_seed = config.seed_entities if seed_entities is None else bool(seed_entities)
    payload: dict[str, Any] = {
        "policy_version": MIRROR_POLICY_FINGERPRINT_VERSION,
        "profile": config.profile,
        "airlock_mode": config.airlock_mode,
        "exclude_strict": bool(config.exclude_strict),
        "strict_allowlist": sorted(config.strict_allowlist),
        "strict_stub_text": config.strict_stub_text,
        "custom_strip_terms": sorted(config.custom_strip_terms),
        "disabled_mask_labels": sorted(config.disabled_mask_labels),
        "permanent_strip_labels": sorted(config.permanent_strip_labels),
        "extra_exclude_globs": sorted(config.extra_exclude_globs),
    }
    if config.profile == "code":
        payload["code_syntax_version"] = MIRROR_CODE_SYNTAX_POLICY_VERSION
    if config.strict_additions:
        payload["strict_additions"] = sorted(config.strict_additions)
    if not eff_seed:
        payload["seed_entities"] = False
    if config.profile != "code" and not newmean_pii_enabled:
        payload["newmean_pii_enabled"] = False
    canon_names = sorted(
        {" ".join(n.split()).casefold() for n in extra_known_names if isinstance(n, str) and n.strip()}
    )
    canon_orgs = sorted(
        {" ".join(o.split()).casefold() for o in extra_known_orgs if isinstance(o, str) and o.strip()}
    )
    if canon_names or canon_orgs:
        entities_raw = json.dumps(
            {"names": canon_names, "orgs": canon_orgs},
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        payload["seeded_entities_sha256"] = hashlib.sha256(entities_raw).hexdigest()
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _reset_mirror_git_history(mirror_root: Path) -> None:
    """Purge prior `.git` history cleanly so older commits cannot expose retired STRICT/unstripped data."""
    git_dir = mirror_root / ".git"
    try:
        st = os.lstat(git_dir)
    except FileNotFoundError:
        st = None
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise MirrorSecurityError(f"Refusing symlink .git inside mirror_root: {git_dir}")
        if stat.S_ISDIR(st.st_mode):
            shutil.rmtree(git_dir)
        else:
            os.unlink(git_dir)
    _ensure_mirror_git_repo(mirror_root)


def _git_show_file(mirror_root: Path, ref: str, relpath: str) -> str | None:
    """Return UTF-8 text of `relpath` at git commit `ref`, or None if absent."""
    res = _run_git(mirror_root, ["show", f"{ref}:{relpath}"], check=False, text=False)
    if res.returncode != 0:
        return None
    raw = res.stdout if isinstance(res.stdout, bytes) else b""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _git_head_sha(mirror_root: Path) -> str | None:
    res = _run_git(mirror_root, ["rev-parse", "--verify", "HEAD"], check=False)
    if res.returncode != 0:
        return None
    sha = str(res.stdout).strip()
    return sha or None


def _git_ref_exists(mirror_root: Path, ref: str) -> bool:
    res = _run_git(mirror_root, ["rev-parse", "--verify", f"{ref}^{{commit}}"], check=False)
    return res.returncode == 0


def _git_dirty_mirror_paths(mirror_root: Path, base_ref: str | None) -> set[str]:
    """Return mirror relative paths that differ from `base_ref` or are untracked.

    Returns an empty set when `HEAD` is unborn (no baseline commit exists to diff
    user edits against).
    """
    if _git_head_sha(mirror_root) is None:
        return set()
    dirty: set[str] = set()
    if base_ref and _git_ref_exists(mirror_root, base_ref):
        diff_res = _run_git(
            mirror_root,
            ["diff", "--name-only", "-z", "--no-renames", base_ref],
            check=False,
            text=False,
        )
        if diff_res.returncode == 0 and diff_res.stdout:
            for item in diff_res.stdout.split(b"\x00"):
                if item:
                    dirty.add(item.decode("utf-8", errors="replace").replace("\\", "/"))
    untracked_res = _run_git(
        mirror_root,
        ["ls-files", "--others", "--exclude-standard", "-z"],
        check=False,
        text=False,
    )
    if untracked_res.returncode == 0 and untracked_res.stdout:
        for item in untracked_res.stdout.split(b"\x00"):
            if item:
                dirty.add(item.decode("utf-8", errors="replace").replace("\\", "/"))
    return dirty


# ---------------------------------------------------------------------------
# File Discovery, Filename Masking & Wikilink Rewriting
# ---------------------------------------------------------------------------


def _matches_exclude_glob(relpath: str, name: str, globs: Sequence[str]) -> bool:
    for pattern in globs:
        if fnmatch.fnmatch(relpath, pattern) or fnmatch.fnmatch(name, pattern):
            return True
        # Match directory prefix globs like "secret_dir/**" or "secret_dir/*"
        if pattern.endswith("/**"):
            prefix = pattern[:-3].rstrip("/")
            if relpath == prefix or relpath.startswith(prefix + "/"):
                return True
    return False


def _should_skip_file(
    relpath: str,
    name: str,
    extra_globs: Sequence[str],
) -> bool:
    if name in _ALWAYS_SKIP_BASENAMES:
        return True
    ext = Path(name).suffix.lower()
    if ext in _ALWAYS_SKIP_EXTENSIONS:
        return True
    if _matches_exclude_glob(relpath, name, _ALWAYS_SKIP_GLOBS):
        return True
    if extra_globs and _matches_exclude_glob(relpath, name, extra_globs):
        return True
    return False


_GITIGNORE_MAX_BYTES = 65_536
_GITIGNORE_MAX_RULES_PER_FILE = 512
_GITIGNORE_MAX_LINE_CHARS = 512


@dataclass(frozen=True)
class _GitignoreSegment:
    """Single compiled path-segment matcher for a `.gitignore` rule (stdlib-only, zero ReDoS)."""

    is_globstar: bool = False
    literal: str | None = None
    tokens: tuple[tuple[str, Any], ...] = ()


@dataclass(frozen=True)
class _GitignoreRule:
    """One parsed `.gitignore` / `.git/info/exclude` rule scoped to `base_parts`."""

    base_parts: tuple[str, ...]
    segments: tuple[_GitignoreSegment, ...]
    negated: bool
    dir_only: bool
    anchored: bool


_GITIGNORE_GLOBSTAR_SEG = _GitignoreSegment(is_globstar=True)
_GITIGNORE_ANY_SINGLE_SEG = _GitignoreSegment(tokens=(("STAR", None),))


def _strip_unescaped_trailing_spaces(line: str) -> str:
    """Strip trailing spaces unless escaped by an odd number of preceding backslashes."""
    end = len(line)
    while end > 0 and line[end - 1] == " ":
        bs = 0
        idx = end - 2
        while idx >= 0 and line[idx] == "\\":
            bs += 1
            idx -= 1
        if bs % 2 == 1:
            break
        end -= 1
    return line[:end]


def _compile_gitignore_segment(seg_pat: str) -> _GitignoreSegment:
    """Compile a single `.gitignore` path segment into linear-time literal or glob tokens."""
    i = 0
    n = len(seg_pat)
    tokens: list[tuple[str, Any]] = []
    all_literal = True

    while i < n:
        ch = seg_pat[i]
        if ch == "\\":
            if i + 1 < n:
                tokens.append(("LIT", seg_pat[i + 1]))
                i += 2
            else:
                tokens.append(("LIT", "\\"))
                i += 1
        elif ch == "*":
            all_literal = False
            while i + 1 < n and seg_pat[i + 1] == "*":
                i += 1
            tokens.append(("STAR", None))
            i += 1
        elif ch == "?":
            all_literal = False
            tokens.append(("ANY", None))
            i += 1
        elif ch == "[":
            j = i + 1
            neg = False
            if j < n and seg_pat[j] in ("!", "^"):
                neg = True
                j += 1
            chars: set[str] = set()
            ranges: list[tuple[str, str]] = []
            first = True
            closed = False
            while j < n:
                c = seg_pat[j]
                if c == "]" and not first:
                    closed = True
                    j += 1
                    break
                first = False
                if c == "\\" and j + 1 < n:
                    c = seg_pat[j + 1]
                    j += 2
                else:
                    j += 1
                if j + 1 < n and seg_pat[j] == "-" and seg_pat[j + 1] != "]":
                    end_j = j + 1
                    end_c = seg_pat[end_j]
                    if end_c == "\\" and end_j + 1 < n:
                        end_c = seg_pat[end_j + 1]
                        end_j += 2
                    else:
                        end_j += 1
                    if ord(c) <= ord(end_c):
                        ranges.append((c, end_c))
                    j = end_j
                else:
                    chars.add(c)
            if closed:
                all_literal = False
                tokens.append(("CLASS", (neg, frozenset(chars), tuple(ranges))))
                i = j
            else:
                tokens.append(("LIT", "["))
                i += 1
        else:
            tokens.append(("LIT", ch))
            i += 1

    if all_literal:
        return _GitignoreSegment(literal="".join(val for _, val in tokens))
    return _GitignoreSegment(tokens=tuple(tokens))


def _match_gitignore_segment(name: str, seg: _GitignoreSegment) -> bool:
    """Match a single path segment name against a compiled `_GitignoreSegment` in O(|name| * |tokens|)."""
    if seg.is_globstar:
        return True
    if seg.literal is not None:
        return name == seg.literal
    tokens = seg.tokens
    ti = 0
    ni = 0
    star_ti = -1
    star_ni = -1
    n_tok = len(tokens)
    n_name = len(name)
    while ni < n_name:
        if ti < n_tok:
            kind, val = tokens[ti]
            if kind == "STAR":
                star_ti = ti
                star_ni = ni
                ti += 1
                continue
            ch = name[ni]
            if kind == "LIT":
                matched = ch == val
            elif kind == "ANY":
                matched = True
            else:
                neg, chars, ranges = val
                in_set = ch in chars or any(lo <= ch <= hi for lo, hi in ranges)
                matched = (not in_set) if neg else in_set
            if matched:
                ti += 1
                ni += 1
                continue
        if star_ti != -1:
            ti = star_ti + 1
            star_ni += 1
            ni = star_ni
        else:
            return False
    while ti < n_tok and tokens[ti][0] == "STAR":
        ti += 1
    return ti == n_tok


def _match_gitignore_segments(
    path_segs: Sequence[str],
    pat_segs: Sequence[_GitignoreSegment],
) -> bool:
    """Linear-time O(M * K) multi-segment matcher supporting `**` wildcards (zero ReDoS)."""
    pi = 0
    si = 0
    star_pi = -1
    star_si = -1
    n_pat = len(pat_segs)
    n_path = len(path_segs)
    while si < n_path:
        if pi < n_pat and pat_segs[pi].is_globstar:
            star_pi = pi
            star_si = si
            pi += 1
        elif pi < n_pat and _match_gitignore_segment(path_segs[si], pat_segs[pi]):
            pi += 1
            si += 1
        elif star_pi != -1:
            pi = star_pi + 1
            star_si += 1
            si = star_si
        else:
            return False
    while pi < n_pat and pat_segs[pi].is_globstar:
        pi += 1
    return pi == n_pat


def _parse_gitignore_rules(
    text: str,
    *,
    base_parts: tuple[str, ...] = (),
    max_rules: int = _GITIGNORE_MAX_RULES_PER_FILE,
    max_line_chars: int = _GITIGNORE_MAX_LINE_CHARS,
) -> tuple[_GitignoreRule, ...]:
    """Parse standard `.gitignore` content into compiled linear-time rules."""
    if not text:
        return ()
    if text.startswith("\ufeff"):
        text = text[1:]

    rules: list[_GitignoreRule] = []
    for raw_line in text.splitlines():
        if len(rules) >= max_rules:
            break
        if len(raw_line) > max_line_chars:
            continue
        line = _strip_unescaped_trailing_spaces(raw_line)
        if not line or line.startswith("#"):
            continue

        negated = False
        if line.startswith("!"):
            negated = True
            line = line[1:]
            if not line:
                continue

        dir_only = False
        if line.endswith("/"):
            dir_only = True
            line = line[:-1]
            if not line:
                continue

        anchored = "/" in line
        if line.startswith("/"):
            line = line[1:]
            if not line:
                continue

        raw_segs = line.split("/")
        collapsed_segs: list[str] = []
        for seg in raw_segs:
            if seg == "**" and collapsed_segs and collapsed_segs[-1] == "**":
                continue
            collapsed_segs.append(seg)

        compiled: list[_GitignoreSegment] = []
        if anchored and len(collapsed_segs) >= 2 and collapsed_segs[-1] == "**":
            # Trailing `/**` (e.g. `foo/**`, `**/generated/**`) matches everything *inside*
            # the directory, not the directory itself: require >= 1 segment after the prefix.
            for seg in collapsed_segs[:-1]:
                compiled.append(_GITIGNORE_GLOBSTAR_SEG if seg == "**" else _compile_gitignore_segment(seg))
            compiled.append(_GITIGNORE_ANY_SINGLE_SEG)
            compiled.append(_GITIGNORE_GLOBSTAR_SEG)
        else:
            for seg in collapsed_segs:
                compiled.append(_GITIGNORE_GLOBSTAR_SEG if seg == "**" else _compile_gitignore_segment(seg))

        rules.append(
            _GitignoreRule(
                base_parts=base_parts,
                segments=tuple(compiled),
                negated=negated,
                dir_only=dir_only,
                anchored=anchored,
            )
        )
    return tuple(rules)


def _gitignore_rule_matches(rule: _GitignoreRule, rel_parts: tuple[str, ...]) -> bool:
    """Return True if `rule` matches `rel_parts` (ignoring `dir_only`, checked by caller)."""
    base_len = len(rule.base_parts)
    if len(rel_parts) <= base_len:
        return False
    if base_len and rel_parts[:base_len] != rule.base_parts:
        return False
    if not rule.anchored:
        return _match_gitignore_segment(rel_parts[-1], rule.segments[0])
    return _match_gitignore_segments(rel_parts[base_len:], rule.segments)


def _is_gitignored(
    rel_parts: tuple[str, ...],
    *,
    is_dir: bool,
    rules: Sequence[_GitignoreRule],
) -> bool:
    """Evaluate active `.gitignore` rules in git order (last matching rule wins)."""
    ignored = False
    for rule in rules:
        if rule.dir_only and not is_dir:
            continue
        if rule.negated:
            if not ignored:
                continue
        elif ignored:
            continue
        if _gitignore_rule_matches(rule, rel_parts):
            ignored = not rule.negated
    return ignored


def _read_gitignore_file_safe(
    path: Path,
    *,
    max_bytes: int = _GITIGNORE_MAX_BYTES,
) -> str | None:
    """Safely read a regular non-symlink `.gitignore` or `.git/info/exclude` file, fail-safe on errors."""
    try:
        parent_fd, leaf_name = open_parent_dir_nofollow(
            path,
            create_missing=False,
            error_cls=MirrorSecurityError,
            label="gitignore file",
        )
    except (MirrorSecurityError, OSError):
        return None
    fd: int | None = None
    try:
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_NONBLOCK"):
            flags |= os.O_NONBLOCK
        try:
            fd = os.open(leaf_name, flags, dir_fd=parent_fd)
        except OSError:
            return None
        try:
            st = os.fstat(fd)
        except OSError:
            return None
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        chunks: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            chunk = os.read(fd, min(8192, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            return None
        raw = b"".join(chunks)
        if b"\x00" in raw:
            return None
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return None
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.close(parent_fd)
        except OSError:
            pass


def _discover_source_files(
    source_root: Path,
    *,
    extra_exclude_globs: Sequence[str] = (),
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    respect_gitignore: bool | None = None,
) -> tuple[list[tuple[str, Path, os.stat_result]], int]:
    """Safely discover eligible text files under `source_root` without following symlinks."""
    discovered: list[tuple[str, Path, os.stat_result]] = []
    skipped = 0
    use_gitignore = bool(respect_gitignore)

    initial_rules: tuple[_GitignoreRule, ...] = ()
    if use_gitignore:
        git_dir = source_root / ".git"
        try:
            st_git = os.lstat(git_dir)
        except OSError:
            st_git = None
        if st_git is not None and stat.S_ISDIR(st_git.st_mode) and not stat.S_ISLNK(st_git.st_mode):
            exclude_text = _read_gitignore_file_safe(git_dir / "info" / "exclude")
            if exclude_text:
                initial_rules = _parse_gitignore_rules(exclude_text, base_parts=())

    def _walk(
        cur_dir: Path,
        rel_prefix: str,
        rel_parts_prefix: tuple[str, ...],
        active_rules: tuple[_GitignoreRule, ...],
    ) -> None:
        nonlocal skipped
        try:
            with os.scandir(cur_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            raise MirrorSecurityError(f"Failed to scan directory {cur_dir}: {exc}") from exc

        cur_rules = active_rules
        if use_gitignore:
            for entry in entries:
                if entry.name == ".gitignore":
                    gi_text = _read_gitignore_file_safe(cur_dir / ".gitignore")
                    if gi_text:
                        local_rules = _parse_gitignore_rules(gi_text, base_parts=rel_parts_prefix)
                        if local_rules:
                            cur_rules = (*active_rules, *local_rules)
                    break
                if entry.name > ".gitignore":
                    break

        for entry in entries:
            name = entry.name
            if name in (".", ".."):
                continue
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                skipped += 1
                continue

            if stat.S_ISLNK(st.st_mode):
                # Never traverse or read symlinks inside source_root.
                skipped += 1
                continue

            relpath = f"{rel_prefix}/{name}" if rel_prefix else name
            rel_parts = (*rel_parts_prefix, name)

            if stat.S_ISDIR(st.st_mode):
                if name in _ALWAYS_SKIP_DIRS:
                    continue
                if extra_exclude_globs and _matches_exclude_glob(relpath, name, extra_exclude_globs):
                    continue
                if use_gitignore and cur_rules and _is_gitignored(rel_parts, is_dir=True, rules=cur_rules):
                    continue
                _walk(cur_dir / name, relpath, rel_parts, cur_rules)
                continue

            if not stat.S_ISREG(st.st_mode):
                skipped += 1
                continue

            if _should_skip_file(relpath, name, extra_exclude_globs):
                skipped += 1
                continue

            if use_gitignore and cur_rules and _is_gitignored(rel_parts, is_dir=False, rules=cur_rules):
                skipped += 1
                continue

            if st.st_size > max_file_bytes:
                skipped += 1
                continue

            discovered.append((relpath, cur_dir / name, st))

    _walk(source_root, "", (), initial_rules)
    return discovered, skipped


def _extract_folder_entity_hints(relpaths: Sequence[str]) -> list[tuple[str, str]]:
    """Derive known PERSON / ORG entity hints from entity-named vault directories."""
    hints: dict[tuple[str, str], None] = {}
    for rel in relpaths:
        parts = rel.split("/")
        if len(parts) < 2:
            continue
        for idx, part in enumerate(parts[:-1]):
            low = part.strip().lower()
            next_seg = parts[idx + 1]
            is_leaf = idx + 1 == len(parts) - 1
            candidate = Path(next_seg).stem if is_leaf else next_seg
            cleaned = candidate.strip()
            if len(cleaned) < 2 or cleaned.lower() in _GENERIC_ENTITY_STEMS:
                continue
            if low in _PERSON_FOLDER_NAMES:
                hints[(cleaned, "PERSON")] = None
            elif low in _ORG_FOLDER_NAMES:
                hints[(cleaned, "ORG")] = None
    return list(hints.keys())


def _mask_to_filename_safe(text: str) -> str:
    """Convert masked tokens/text into a filesystem-safe, shell-safe path segment."""
    # Convert `<<LABEL_nonce_idx>>` into `LABEL_nonce_idx` for clean filenames and wikilinks.
    safe = re.sub(
        r"<<((?:PERSON|ORG|LOC|EMAIL|PHONE|IBAN|NATIONAL_ID|CARD|SECRET|DATE|AMOUNT)_[0-9a-f]{6,16}_[1-9]\d{0,4})>>",
        r"\1",
        text,
    )
    safe = re.sub(r'[<>:"/\\|?*\x00-\x1f]+', "_", safe)
    safe = re.sub(r"\s{2,}", " ", safe).strip(" .")
    return safe or "masked_item"


def _clamp_filename_bytes(stem: str, suffix: str, *, seed: str, max_bytes: int = 235) -> str:
    """Keep masked path segments safely under POSIX 255-byte `NAME_MAX` even after token expansion."""
    candidate = f"{stem}{suffix}"
    if len(candidate.encode("utf-8")) <= max_bytes:
        return candidate
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8]
    tail = f"-{digest}{suffix}"
    tail_bytes = len(tail.encode("utf-8"))
    budget = max(16, max_bytes - tail_bytes)
    trimmed = stem.encode("utf-8")[:budget].decode("utf-8", errors="ignore").rstrip(" ._-")
    if not trimmed:
        trimmed = "masked"
    return f"{trimmed}{tail}"


def _prepare_vault_relpath_seg_text(
    stem: str,
    *,
    custom_strip_terms: Sequence[str],
) -> str:
    seg_text, _ = hard_redact_mirror_text(stem, preserve_code_syntax=False)
    seg_text, _ = _apply_custom_strip_terms(seg_text, custom_strip_terms)
    return seg_text


def _build_vault_relpath_seg_session(session: AirlockSession) -> AirlockSession:
    seg_disabled = tuple(sorted(set(session.config.disabled_mask_labels) | {"DATE", "AMOUNT"}))
    seg_cfg = AirlockConfig(
        mode=session.mode,
        strict_outbound_leak_check=False,
        hard_redact_secrets=True,
        disabled_mask_labels=seg_disabled,
        permanent_strip_labels=session.config.permanent_strip_labels,
        extra_known_names=session.config.extra_known_names,
        extra_known_orgs=session.config.extra_known_orgs,
        newmean_pii_enabled=session.config.newmean_pii_enabled,
    )
    return AirlockSession(
        session.session_id,
        mode=session.mode,
        config=seg_cfg,
        detector=session.detector,
        vault=session.vault,
    )


def _mask_vault_relpath(
    real_relpath: str,
    session: AirlockSession,
    *,
    known_entities: Sequence[tuple[str, str]],
    custom_strip_terms: Sequence[str],
    used_mirror_relpaths: set[str],
    seg_session: AirlockSession | None = None,
    precomputed_seg_spans: Mapping[str, Sequence[EntitySpan]] | None = None,
) -> str:
    """Compute a consistent, collision-free, filesystem-safe masked mirror relpath for `vault` profile."""
    parts = real_relpath.split("/")
    masked_parts: list[str] = []
    eff_seg_session = seg_session if seg_session is not None else _build_vault_relpath_seg_session(session)

    for idx, part in enumerate(parts):
        is_leaf = idx == len(parts) - 1
        if is_leaf:
            p = Path(part)
            stem = p.stem
            suffix = p.suffix
        else:
            stem = part
            suffix = ""

        # Apply Hard Safety Floor + custom strip terms + Airlock entity masking on segment stem.
        seg_text = _prepare_vault_relpath_seg_text(stem, custom_strip_terms=custom_strip_terms)

        # Mask entities in segment without masking date prefixes or amounts in filenames.
        pre_spans = (
            precomputed_seg_spans.get(seg_text)
            if precomputed_seg_spans is not None and seg_text in precomputed_seg_spans
            else None
        )
        res = eff_seg_session.mask(
            seg_text,
            known_entities=known_entities,
            precomputed_ner_spans=pre_spans,
        )
        masked_stem = res.masked_text

        # If masking changed the stem, make it filename-safe. Otherwise keep exact original segment.
        if masked_stem != stem:
            safe_stem = _mask_to_filename_safe(masked_stem)
            masked_parts.append(_clamp_filename_bytes(safe_stem, suffix, seed=real_relpath))
        else:
            masked_parts.append(_clamp_filename_bytes(stem, suffix, seed=real_relpath))

    candidate = "/".join(masked_parts)
    if candidate not in used_mirror_relpaths:
        used_mirror_relpaths.add(candidate)
        return candidate

    # Deterministic collision disambiguation if two distinct real paths mapped to the same mirror path.
    cand_path = Path(candidate)
    parent_str = cand_path.parent.as_posix()
    counter = 2
    while True:
        alt_name = f"{cand_path.stem}_{counter}{cand_path.suffix}"
        alt = f"{parent_str}/{alt_name}" if parent_str not in ("", ".") else alt_name
        if alt not in used_mirror_relpaths:
            used_mirror_relpaths.add(alt)
            return alt
        counter += 1


def _extract_wikilink_sentinels(text: str) -> tuple[str, list[tuple[str, str, str]]]:
    """Purely extract `[[wikilinks]]` outside code fences into deterministic `\\x00WL_<idx>\\x00` sentinels."""
    raw_matches: list[tuple[str, str, str]] = []
    out_lines: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0

    for line in text.splitlines(keepends=True):
        fm = _FENCE_RE.match(line)
        if fm:
            marker = fm.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                in_fence = False
            out_lines.append(line)
            continue

        if in_fence:
            out_lines.append(line)
            continue

        def _repl(m: re.Match[str]) -> str:
            sentinel = f"\x00WL_{len(raw_matches)}\x00"
            raw_matches.append((sentinel, m.group(1), m.group(2)))
            return sentinel

        out_lines.append(_WIKILINK_RE.sub(_repl, line))

    return "".join(out_lines), raw_matches


def _resolve_extracted_wikilinks(
    raw_matches: Sequence[tuple[str, str, str]],
    *,
    session: AirlockSession,
    real_relpath_to_mirror_relpath: Mapping[str, str],
    real_stem_to_mirror_stem: Mapping[str, str],
    known_entities: Sequence[tuple[str, str]],
    custom_strip_terms: Sequence[str],
) -> list[tuple[str, str]]:
    """Sequentially mask extracted wikilink targets/aliases using `session` and mirror path maps."""
    if not raw_matches:
        return []
    rel_ci: dict[str, str] = {k.lower(): v for k, v in real_relpath_to_mirror_relpath.items()}
    rel_noext_ci: dict[str, str] = {}
    for rk, mv in real_relpath_to_mirror_relpath.items():
        r_noext = rk[:-3] if rk.lower().endswith(".md") else rk
        m_noext = mv[:-3] if mv.lower().endswith(".md") else mv
        rel_noext_ci[r_noext.lower()] = m_noext
    stem_ci: dict[str, str] = {k.lower(): v for k, v in real_stem_to_mirror_stem.items()}

    def _mask_inline_fragment(frag: str) -> str:
        if not frag:
            return frag
        cleaned, _ = hard_redact_mirror_text(frag, preserve_code_syntax=False)
        cleaned, _ = _apply_custom_strip_terms(cleaned, custom_strip_terms)
        res = session.mask(cleaned, known_entities=known_entities)
        return res.masked_text

    def _mask_link_target(target_part: str) -> str:
        t = target_part.strip()
        if not t:
            return target_part
        if "#" in t:
            path_part, heading_part = t.split("#", 1)
            heading_masked = _mask_inline_fragment(heading_part)
            heading_suffix = f"#{heading_masked}"
        else:
            path_part = t
            heading_suffix = ""

        p_norm = path_part.replace("\\", "/").strip()
        p_low = p_norm.lower()
        mapped_path: str | None = None

        if p_norm in real_relpath_to_mirror_relpath:
            mapped_path = real_relpath_to_mirror_relpath[p_norm]
        elif p_low in rel_ci:
            mapped_path = rel_ci[p_low]
        elif p_low in rel_noext_ci:
            mapped_path = rel_noext_ci[p_low]
        elif p_norm in real_stem_to_mirror_stem:
            mapped_path = real_stem_to_mirror_stem[p_norm]
        elif p_low in stem_ci:
            mapped_path = stem_ci[p_low]
        else:
            masked_raw = _mask_inline_fragment(p_norm)
            mapped_path = _mask_to_filename_safe(masked_raw) if masked_raw != p_norm else p_norm

        return f"{mapped_path}{heading_suffix}"

    replacements: list[tuple[str, str]] = []
    for sentinel, bang, inner in raw_matches:
        if "|" in inner:
            target_raw, alias_raw = inner.split("|", 1)
            masked_target = _mask_link_target(target_raw)
            masked_alias = _mask_inline_fragment(alias_raw)
            rebuilt = f"{bang}[[{masked_target}|{masked_alias}]]"
        else:
            masked_target = _mask_link_target(inner)
            rebuilt = f"{bang}[[{masked_target}]]"
        replacements.append((sentinel, rebuilt))
    return replacements


def _rewrite_wikilinks_for_mirror(
    text: str,
    *,
    session: AirlockSession,
    real_relpath_to_mirror_relpath: Mapping[str, str],
    real_stem_to_mirror_stem: Mapping[str, str],
    known_entities: Sequence[tuple[str, str]],
    custom_strip_terms: Sequence[str],
) -> tuple[str, list[tuple[str, str]]]:
    """Extract `[[wikilinks]]` outside code fences into inert sentinels and compute masked replacements."""
    stage3, raw_matches = _extract_wikilink_sentinels(text)
    replacements = _resolve_extracted_wikilinks(
        raw_matches,
        session=session,
        real_relpath_to_mirror_relpath=real_relpath_to_mirror_relpath,
        real_stem_to_mirror_stem=real_stem_to_mirror_stem,
        known_entities=known_entities,
        custom_strip_terms=custom_strip_terms,
    )
    return stage3, replacements


def _restore_wikilinks_from_mirror(
    text: str,
    *,
    session: AirlockSession,
    store: ProjectPseudonymStore,
) -> str:
    """Restore masked `[[wikilinks]]` back to real stems/relpaths and rehydrate aliases."""
    m2r_rel = store.mirror_relpath_to_real_relpath
    m2r_rel_ci = {k.lower(): v for k, v in m2r_rel.items()}
    m2r_noext_ci: dict[str, str] = {}
    for mk, rv in m2r_rel.items():
        m_noext = mk[:-3] if mk.lower().endswith(".md") else mk
        r_noext = rv[:-3] if rv.lower().endswith(".md") else rv
        m2r_noext_ci[m_noext.lower()] = r_noext
    m2r_stem = store.mirror_stem_to_real_stem
    m2r_stem_ci = {k.lower(): v for k, v in m2r_stem.items()}

    def _restore_target(target_part: str) -> str:
        t = target_part.strip()
        if not t:
            return target_part
        if "#" in t:
            path_part, heading_part = t.split("#", 1)
            heading_restored = session.rehydrate(heading_part)
            heading_suffix = f"#{heading_restored}"
        else:
            path_part = t
            heading_suffix = ""

        p_norm = path_part.replace("\\", "/").strip()
        p_low = p_norm.lower()
        restored: str | None = None
        if p_norm in m2r_rel:
            restored = m2r_rel[p_norm]
        elif p_low in m2r_rel_ci:
            restored = m2r_rel_ci[p_low]
        elif p_low in m2r_noext_ci:
            restored = m2r_noext_ci[p_low]
        elif p_norm in m2r_stem:
            restored = m2r_stem[p_norm]
        elif p_low in m2r_stem_ci:
            restored = m2r_stem_ci[p_low]
        else:
            # Also handle newly authored wikilinks using raw typed tokens or filename-safe tokens.
            restored = _unmask_filename_segment(p_norm, session, store)
        return f"{restored}{heading_suffix}"

    out_lines: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in text.splitlines(keepends=True):
        fm = _FENCE_RE.match(line)
        if fm:
            marker = fm.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                in_fence = False
            out_lines.append(line)
            continue
        if in_fence:
            out_lines.append(line)
            continue

        def _repl(m: re.Match[str]) -> str:
            bang = m.group(1)
            inner = m.group(2)
            if "|" in inner:
                target_raw, alias_raw = inner.split("|", 1)
                return f"{bang}[[{_restore_target(target_raw)}|{session.rehydrate(alias_raw)}]]"
            return f"{bang}[[{_restore_target(inner)}]]"

        out_lines.append(_WIKILINK_RE.sub(_repl, line))

    return "".join(out_lines)


def _unmask_filename_segment(
    segment: str,
    session: AirlockSession,
    store: ProjectPseudonymStore,
) -> str:
    """Deterministically un-mask a newly created filename or path segment."""
    if not segment:
        return segment
    out = segment
    # 1. Replace filesystem-safe `LABEL_<nonce>_<idx>` tokens belonging to this project's vault.
    safe_token_re = re.compile(
        rf"(?:PERSON|ORG|LOC|EMAIL|PHONE|IBAN|NATIONAL_ID|CARD|SECRET|DATE|AMOUNT)_{re.escape(store.session_nonce)}_[1-9]\d{{0,4}}"
    )

    def _repl_safe_tok(m: re.Match[str]) -> str:
        canonical = f"<<{m.group(0)}>>"
        real = session.vault.lookup_real(canonical)
        return real if real is not None else m.group(0)

    out = safe_token_re.sub(_repl_safe_tok, out)
    # 2. Replace exact masked stems (longest first).
    if store.mirror_stem_to_real_stem:
        for m_stem in sorted(store.mirror_stem_to_real_stem.keys(), key=len, reverse=True):
            if m_stem in out:
                out = out.replace(m_stem, store.mirror_stem_to_real_stem[m_stem])
    # 3. Run full Airlock rehydration (handles `<<...>>` typed tokens).
    out = session.rehydrate(out)
    return out


def _unmask_mirror_relpath(
    mirror_relpath: str,
    session: AirlockSession,
    store: ProjectPseudonymStore,
) -> str:
    """Map `mirror_relpath -> real_relpath` safely, rejecting traversal, absolute paths, and control chars."""
    clean_mir = _validate_safe_relpath(mirror_relpath, label="mirror_relpath")
    mapped = store.mirror_relpath_to_real_relpath.get(clean_mir)
    if mapped is not None:
        return _validate_safe_relpath(mapped, label="real_relpath")

    parts = clean_mir.split("/")
    restored_parts: list[str] = []
    for idx, part in enumerate(parts):
        is_leaf = idx == len(parts) - 1
        if is_leaf:
            p = Path(part)
            restored_stem = _unmask_filename_segment(p.stem, session, store)
            restored_seg = f"{restored_stem}{p.suffix}"
        else:
            restored_seg = _unmask_filename_segment(part, session, store)
        if "/" in restored_seg or "\\" in restored_seg or restored_seg in ("", ".", ".."):
            raise MirrorSecurityError(
                f"Un-masked filename segment is unsafe or escapes directory: {restored_seg!r}"
            )
        restored_parts.append(restored_seg)
    return _validate_safe_relpath("/".join(restored_parts), label="restored real_relpath")


# ---------------------------------------------------------------------------
# Content Masking Helper (Shared by Real Files & `_live/` Files)
# ---------------------------------------------------------------------------


_HARD_REDACT_MARKER_RE = re.compile(
    r"\[(?:SECRET|IBAN|NATIONAL_ID|CARD|LOCAL_PATH|AUTH|CUSTOM)_REDACTED\]"
)
_B62_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _encode_b62_3(index: int) -> str:
    """Encode an integer in [0, 238327] as a fixed 3-char base62 string."""
    base = 62
    c2 = _B62_ALPHABET[index % base]
    index //= base
    c1 = _B62_ALPHABET[index % base]
    index //= base
    c0 = _B62_ALPHABET[index % base]
    return f"{c0}{c1}{c2}"


def _isolate_redaction_markers(text: str) -> tuple[str, list[tuple[str, str]]]:
    """Temporarily replace `[..._REDACTED]` markers with 5-char NUL-framed sentinels.

    Prevents `AirlockSession.mask()`'s labeled-secret heuristic from re-detecting our
    own `[SECRET_REDACTED]` placeholder inside quoted code assignments (`API_KEY = "..."`),
    while leaving final `verify_no_outbound_leaks` auditing the full restored text.
    """
    repls: list[tuple[str, str]] = []

    def _repl(m: re.Match[str]) -> str:
        sentinel = f"\x00{_encode_b62_3(len(repls))}\x00"
        repls.append((sentinel, m.group(0)))
        return sentinel

    return _HARD_REDACT_MARKER_RE.sub(_repl, text), repls


@dataclass(frozen=True)
class _PreparedMirrorMaskInput:
    """Pure, thread-safe pre-Airlock prepared content for one mirror file."""

    stage3_safe: str
    perm_counts: dict[str, int]
    raw_wikilinks: tuple[tuple[str, str, str], ...]
    marker_repls: tuple[tuple[str, str], ...]
    is_code: bool
    is_source_code: bool


def _prepare_mirror_mask_input(
    raw_text: str,
    *,
    config: ProjectMirrorConfig,
    relpath: str | None = None,
) -> _PreparedMirrorMaskInput:
    """Run pure stages 1..3b so `stage3_safe` can be pre-scanned by `newmean_pii` across threads."""
    is_code = config.profile == "code"
    is_source_code = is_code and _is_source_code_syntax_path(relpath)

    # 1. Hard Safety Floor irreversible redaction (secrets, IBAN, BSN/SSN, cards, local paths).
    stage1, perm_counts = hard_redact_mirror_text(raw_text, preserve_code_syntax=is_source_code)

    # 2. Custom user strip terms.
    stage2, custom_hits = _apply_custom_strip_terms(stage1, config.custom_strip_terms)
    if custom_hits:
        perm_counts["CUSTOM_STRIP"] = perm_counts.get("CUSTOM_STRIP", 0) + custom_hits

    # 3. Extract wikilinks (`vault` profile only) into inert sentinels purely (no session mutation).
    raw_wikilinks: list[tuple[str, str, str]] = []
    if not is_code:
        stage3, raw_wikilinks = _extract_wikilink_sentinels(stage2)
    else:
        stage3 = stage2

    # 3b. Isolate already-minted `[..._REDACTED]` markers so Airlock never re-triggers on them.
    stage3_safe, marker_repls = _isolate_redaction_markers(stage3)
    return _PreparedMirrorMaskInput(
        stage3_safe=stage3_safe,
        perm_counts=perm_counts,
        raw_wikilinks=tuple(raw_wikilinks),
        marker_repls=tuple(marker_repls),
        is_code=is_code,
        is_source_code=is_source_code,
    )


def _mask_content_for_mirror(
    raw_text: str,
    *,
    config: ProjectMirrorConfig,
    session: AirlockSession,
    store: ProjectPseudonymStore,
    known_entities: Sequence[tuple[str, str]],
    relpath: str | None = None,
    prepared: _PreparedMirrorMaskInput | None = None,
    precomputed_ner_spans: Sequence[EntitySpan] | None = None,
) -> tuple[str, dict[str, int], dict[str, int]]:
    """Mask one file's text and enforce fail-closed outbound leak verification before write."""
    prep = (
        prepared
        if prepared is not None
        else _prepare_mirror_mask_input(raw_text, config=config, relpath=relpath)
    )
    is_code = prep.is_code
    is_source_code = prep.is_source_code
    perm_counts = dict(prep.perm_counts)

    # 3. Sequentially resolve extracted wikilinks (`vault` profile only) in deterministic order.
    wikilink_repls: list[tuple[str, str]] = []
    if not is_code and prep.raw_wikilinks:
        wikilink_repls = _resolve_extracted_wikilinks(
            prep.raw_wikilinks,
            session=session,
            real_relpath_to_mirror_relpath=store.real_relpath_to_mirror_relpath,
            real_stem_to_mirror_stem=store.real_stem_to_mirror_stem,
            known_entities=known_entities,
            custom_strip_terms=config.custom_strip_terms,
        )

    # 4. Mask through persistent AirlockSession (raises AirlockSecurityError on leak).
    mask_res = session.mask(
        prep.stage3_safe,
        known_entities=known_entities if not is_code else None,
        preserve_code_syntax=is_source_code,
        precomputed_ner_spans=precomputed_ner_spans,
    )
    masked_text = mask_res.masked_text

    for lbl, cnt in mask_res.permanent_counts.items():
        perm_counts[lbl] = perm_counts.get(lbl, 0) + cnt

    # 5. Re-inject isolated redaction markers and masked wikilinks.
    #    Pass wikilink aliases/headings through `session.mask_known_only` so any entity
    #    newly discovered in the current file cannot leak back inside a wikilink alias.
    if prep.marker_repls:
        for sentinel, marker in prep.marker_repls:
            masked_text = masked_text.replace(sentinel, marker, 1)
    if wikilink_repls:
        for sentinel, rebuilt in wikilink_repls:
            safe_rebuilt = rebuilt
            if rebuilt.endswith("]]"):
                prefix = "![[" if rebuilt.startswith("![[") else "[["
                inner = rebuilt[len(prefix) : -2]
                alias_part: str | None = None
                if "|" in inner:
                    tgt, alias_raw = inner.split("|", 1)
                    alias_part = session.mask_existing(alias_raw)
                else:
                    tgt = inner
                if "#" in tgt:
                    t_base, t_head = tgt.split("#", 1)
                    if t_base:
                        t_base = session.mask_existing(t_base)
                    tgt = f"{t_base}#{session.mask_existing(t_head)}"
                else:
                    if tgt:
                        tgt = session.mask_existing(tgt)
                if alias_part is not None:
                    safe_rebuilt = f"{prefix}{tgt}|{alias_part}]]"
                else:
                    safe_rebuilt = f"{prefix}{tgt}]]"
            masked_text = masked_text.replace(sentinel, safe_rebuilt, 1)

    # 6. Final fail-closed outbound leak verification on the EXACT bytes about to hit mirror_root.
    if is_source_code == session.config.preserve_code_syntax:
        session.verify_no_outbound_leaks(masked_text, mask_res.spans)
    else:
        session.verify_no_outbound_leaks(
            masked_text,
            mask_res.spans,
            preserve_code_syntax=is_source_code,
        )

    if _has_surviving_local_path(masked_text):
        raise AirlockSecurityError("Outbound leak check failed: surviving local filesystem path detected.")
    if _has_surviving_custom_term(masked_text, config.custom_strip_terms):
        raise AirlockSecurityError("Outbound leak check failed: surviving custom strip term detected.")

    return masked_text, dict(mask_res.entity_counts), perm_counts


# ---------------------------------------------------------------------------
# Metadata-Only `0600` Mirror Sync Progress (`sync_progress.json`) & Lock Helpers
# ---------------------------------------------------------------------------


def _parse_progress_iso_dt(raw: Any) -> datetime | None:
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned or len(cleaned) > 40 or not _SYNC_PROGRESS_ISO_RE.fullmatch(cleaned):
        return None
    iso_for_parse = re.sub(r"(\.\d{6})\d+", r"\1", cleaned)
    try:
        dt = datetime.fromisoformat(iso_for_parse)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _sanitize_progress_iso(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    cleaned = raw.strip()
    if _parse_progress_iso_dt(cleaned) is None:
        return ""
    return cleaned


def _sanitize_progress_error_code(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    cleaned = raw.strip().lower()
    if not cleaned:
        return ""
    if _SYNC_PROGRESS_ERROR_CODE_RE.fullmatch(cleaned):
        return cleaned
    return "sync_failed"


def _classify_sync_error_code(exc: BaseException) -> str:
    if isinstance(exc, KeyboardInterrupt):
        return "sync_interrupted"
    if isinstance(exc, MirrorSecurityError):
        return "mirror_security_error"
    if isinstance(exc, AirlockSecurityError):
        return "outbound_leak_blocked"
    if isinstance(exc, MirrorConflictError):
        return "mirror_conflict"
    if isinstance(exc, ContractValidationError):
        return "invalid_config"
    if isinstance(exc, OptionalDependencyError):
        return "missing_dependency"
    if isinstance(exc, KeyStoreError):
        return "keystore_unavailable"
    if isinstance(exc, OSError):
        return "io_error"
    return "sync_failed"


def build_mirror_sync_progress(
    *,
    state: str,
    phase: str,
    processed_files: int = 0,
    total_files: int = 0,
    percent: int | None = None,
    started_at: str = "",
    updated_at: str = "",
    elapsed_s: float = 0.0,
    error_code: str = "",
) -> dict[str, Any]:
    """Build a strictly metadata-only `mirror_sync_progress.v1` payload (zero filenames/paths/PII)."""
    norm_state = str(state or "").strip().lower()
    if norm_state not in _SYNC_PROGRESS_VALID_STATES:
        norm_state = "error"
    norm_phase = str(phase or "").strip().lower()
    if norm_phase not in _SYNC_PROGRESS_VALID_PHASES:
        norm_phase = "error" if norm_state == "error" else ("done" if norm_state == "idle" else "scanning")

    proc_i = processed_files if (isinstance(processed_files, int) and not isinstance(processed_files, bool) and processed_files >= 0) else 0
    tot_i = total_files if (isinstance(total_files, int) and not isinstance(total_files, bool) and total_files >= 0) else 0
    if tot_i > 0 and proc_i > tot_i:
        proc_i = tot_i

    if percent is not None and isinstance(percent, int) and not isinstance(percent, bool):
        pct_i = max(0, min(100, percent))
    elif norm_state == "idle" and norm_phase == "done":
        pct_i = 100
    elif tot_i > 0:
        pct_i = min(99, max(0, int((proc_i * 100) // tot_i)))
    else:
        pct_i = 0

    now_iso = utc_now_iso()
    norm_started = _sanitize_progress_iso(started_at) or now_iso
    norm_updated = _sanitize_progress_iso(updated_at) or now_iso

    try:
        el_f = float(elapsed_s) if not isinstance(elapsed_s, bool) else 0.0
    except (TypeError, ValueError):
        el_f = 0.0
    if not math.isfinite(el_f) or el_f < 0.0:
        el_f = 0.0

    return {
        "schema_version": MIRROR_SYNC_PROGRESS_SCHEMA_VERSION,
        "state": norm_state,
        "phase": norm_phase,
        "processed_files": proc_i,
        "total_files": tot_i,
        "percent": pct_i,
        "started_at": norm_started,
        "updated_at": norm_updated,
        "elapsed_s": round(el_f, 1),
        "error_code": _sanitize_progress_error_code(error_code),
    }


def write_mirror_sync_progress(
    state_dir: Path | str,
    progress: Mapping[str, Any],
) -> dict[str, Any]:
    """Atomically persist `0600` metadata-only `sync_progress.json` via `O_NOFOLLOW` + `fchmod`."""
    sdir = Path(state_dir).expanduser()
    normalized = build_mirror_sync_progress(
        state=str(progress.get("state") or "syncing"),
        phase=str(progress.get("phase") or "scanning"),
        processed_files=progress.get("processed_files", 0),  # type: ignore[arg-type]
        total_files=progress.get("total_files", 0),  # type: ignore[arg-type]
        percent=progress.get("percent"),  # type: ignore[arg-type]
        started_at=str(progress.get("started_at") or ""),
        updated_at=str(progress.get("updated_at") or ""),
        elapsed_s=progress.get("elapsed_s", 0.0),  # type: ignore[arg-type]
        error_code=str(progress.get("error_code") or ""),
    )
    raw = (json.dumps(normalized, ensure_ascii=False, indent=2, sort_keys=False) + "\n").encode("utf-8")
    _atomic_write_nofollow(
        sdir / MIRROR_SYNC_PROGRESS_FILENAME,
        raw,
        file_mode=0o600,
        dir_mode=0o700,
        label="sync_progress.json",
    )
    return normalized


def _acquire_mirror_sync_lock(state_dir: Path) -> int | None:
    """Acquire an advisory `flock` on `state_dir/sync.lock` (`O_NOFOLLOW`, `0600` descriptor `fchmod`)."""
    if fcntl is None:
        return None
    lock_path = state_dir / MIRROR_SYNC_LOCK_FILENAME
    parent_fd, leaf_name = open_parent_dir_nofollow(
        lock_path,
        create_missing=True,
        error_cls=MirrorSecurityError,
        label="sync.lock",
    )
    fd: int | None = None
    try:
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(leaf_name, flags, 0o600, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EMLINK):
                raise MirrorSecurityError(f"Refusing symlink sync.lock: {lock_path}") from exc
            if exc.errno in (errno.ENXIO, errno.EAGAIN, errno.EWOULDBLOCK):
                raise MirrorSecurityError(f"Refusing non-regular sync.lock: {lock_path}") from exc
            raise
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise MirrorSecurityError(f"Refusing non-regular sync.lock: {lock_path}")
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        acquired = fd
        fd = None
        return acquired
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        os.close(parent_fd)


def _release_mirror_sync_lock(lock_fd: int | None) -> None:
    if lock_fd is None:
        return
    try:
        if fcntl is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        try:
            os.close(lock_fd)
        except OSError:
            pass


@contextlib.contextmanager
def _mirror_sync_lock(state_dir: Path) -> Iterator[None]:
    """Context manager holding the exclusive `state_dir/sync.lock` advisory `flock`."""
    lock_fd = _acquire_mirror_sync_lock(state_dir)
    try:
        yield
    finally:
        _release_mirror_sync_lock(lock_fd)


def _probe_mirror_sync_lock_held(state_dir: Path) -> bool | None:
    """Return True if `sync.lock` is held, False if present and unlocked, None if absent/unsupported."""
    if fcntl is None:
        return None
    lock_path = state_dir / MIRROR_SYNC_LOCK_FILENAME
    try:
        parent_fd, leaf_name = open_parent_dir_nofollow(
            lock_path,
            create_missing=False,
            error_cls=MirrorSecurityError,
            label="sync.lock",
        )
    except (FileNotFoundError, NotADirectoryError, MirrorSecurityError, OSError):
        return None
    fd: int | None = None
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(leaf_name, flags, dir_fd=parent_fd)
        except OSError:
            return None
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                return True
            return None
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        return False
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        os.close(parent_fd)


def read_mirror_sync_progress(
    state_dir: Path | str,
    *,
    stale_after_s: float = MIRROR_SYNC_PROGRESS_STALE_SECONDS,
    lock_grace_s: float = MIRROR_SYNC_PROGRESS_LOCK_GRACE_SECONDS,
) -> dict[str, Any] | None:
    """Read `state_dir/sync_progress.json` safely (`O_NOFOLLOW | O_NONBLOCK`, <= 16 KiB).

    Refuses symlinks, non-regular files, and oversized files with `MirrorSecurityError`.
    Detects stale/crashed `"syncing"` entries (older than `stale_after_s` or unlocked `sync.lock`).
    """
    sdir = Path(state_dir).expanduser()
    target = sdir / MIRROR_SYNC_PROGRESS_FILENAME
    try:
        parent_fd, leaf_name = open_parent_dir_nofollow(
            target,
            create_missing=False,
            error_cls=MirrorSecurityError,
            label="sync_progress.json",
        )
    except (FileNotFoundError, NotADirectoryError):
        return None

    fd: int | None = None
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(leaf_name, flags, dir_fd=parent_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EMLINK):
                raise MirrorSecurityError(f"Refusing symlink sync_progress.json: {target}") from exc
            if exc.errno in (errno.ENXIO, errno.EAGAIN, errno.EWOULDBLOCK):
                raise MirrorSecurityError(f"Refusing non-regular sync_progress.json: {target}") from exc
            raise
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise MirrorSecurityError(f"Refusing non-regular sync_progress.json: {target}")
        if st.st_size > MIRROR_SYNC_PROGRESS_MAX_BYTES:
            raise MirrorSecurityError(
                f"sync_progress.json exceeds {MIRROR_SYNC_PROGRESS_MAX_BYTES} bytes."
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(4096, MIRROR_SYNC_PROGRESS_MAX_BYTES - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > MIRROR_SYNC_PROGRESS_MAX_BYTES:
                raise MirrorSecurityError(
                    f"sync_progress.json exceeds {MIRROR_SYNC_PROGRESS_MAX_BYTES} bytes."
                )
            chunks.append(chunk)
        raw = b"".join(chunks)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        os.close(parent_fd)

    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(parsed, Mapping):
        return None
    if parsed.get("schema_version") != MIRROR_SYNC_PROGRESS_SCHEMA_VERSION:
        return None

    raw_state = str(parsed.get("state") or "").strip().lower()
    raw_phase = str(parsed.get("phase") or "").strip().lower()
    if raw_state not in _SYNC_PROGRESS_VALID_STATES or raw_phase not in _SYNC_PROGRESS_VALID_PHASES:
        return None

    started_iso = _sanitize_progress_iso(parsed.get("started_at"))
    updated_iso = _sanitize_progress_iso(parsed.get("updated_at"))
    out = build_mirror_sync_progress(
        state=raw_state,
        phase=raw_phase,
        processed_files=parsed.get("processed_files", 0),  # type: ignore[arg-type]
        total_files=parsed.get("total_files", 0),  # type: ignore[arg-type]
        percent=parsed.get("percent"),  # type: ignore[arg-type]
        started_at=started_iso,
        updated_at=updated_iso,
        elapsed_s=parsed.get("elapsed_s", 0.0),  # type: ignore[arg-type]
        error_code=str(parsed.get("error_code") or ""),
    )
    out["started_at"] = started_iso
    out["updated_at"] = updated_iso

    if out["state"] == "syncing":
        ref_dt = _parse_progress_iso_dt(updated_iso) or _parse_progress_iso_dt(started_iso)
        is_stale = False
        if ref_dt is None:
            is_stale = True
        else:
            age_s = (datetime.now(timezone.utc) - ref_dt).total_seconds()
            if age_s > float(stale_after_s):
                is_stale = True
            else:
                lock_held = _probe_mirror_sync_lock_held(sdir)
                if lock_held is False and (
                    out["phase"] in ("masking", "committing") or age_s > float(lock_grace_s)
                ):
                    is_stale = True
        if is_stale:
            out["state"] = "error"
            out["phase"] = "error"
            out["error_code"] = "sync_stale"

    return out


# ---------------------------------------------------------------------------
# Incremental `Real -> Mirror` Sync
# ---------------------------------------------------------------------------


def _prune_stale_mirror_files(mirror_root: Path, keep_relpaths: set[str]) -> int:
    """Remove any non-`.git` files in `mirror_root` not in `keep_relpaths`."""
    removed = 0

    def _walk(cur_dir: Path, prefix: str) -> None:
        nonlocal removed
        try:
            with os.scandir(cur_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            return
        for entry in entries:
            name = entry.name
            if name == ".git" and not prefix:
                continue
            rel = f"{prefix}/{name}" if prefix else name
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                raise MirrorSecurityError(f"Refusing unexpected symlink inside mirror_root: {cur_dir / name}")
            if stat.S_ISDIR(st.st_mode):
                _walk(cur_dir / name, rel)
                try:
                    os.rmdir(cur_dir / name)
                except OSError:
                    pass
            elif stat.S_ISREG(st.st_mode):
                if rel not in keep_relpaths:
                    if _unlink_regular_file_nofollow(cur_dir / name, stop_prune_at=mirror_root, label="mirror file"):
                        removed += 1

    _walk(mirror_root, "")
    return removed


def _detect_mirror_seed_sources(
    source_root: Path,
    discovered: Sequence[tuple[str, Path, os.stat_result]],
) -> tuple[SeedSourceSpec, ...]:
    """Auto-detect deterministic read-only local entity seed sources on `source_root`."""
    sources: list[SeedSourceSpec] = []
    git_entry = source_root / ".git"
    try:
        st_git = os.lstat(git_entry)
    except OSError:
        st_git = None
    if (
        st_git is not None
        and not stat.S_ISLNK(st_git.st_mode)
        and (stat.S_ISDIR(st_git.st_mode) or stat.S_ISREG(st_git.st_mode))
    ):
        sources.append(SeedSourceSpec(kind="git", path=source_root))

    has_markdown = any(Path(rel).suffix.lower() in _MARKDOWN_DOC_EXTENSIONS for rel, _, _ in discovered)
    if not has_markdown:
        obs_entry = source_root / ".obsidian"
        try:
            st_obs = os.lstat(obs_entry)
        except OSError:
            st_obs = None
        if st_obs is not None and not stat.S_ISLNK(st_obs.st_mode) and stat.S_ISDIR(st_obs.st_mode):
            has_markdown = True
    if has_markdown:
        sources.append(SeedSourceSpec(kind="markdown_vault", path=source_root))
    return tuple(sources)


def sync_project_mirror(
    config: ProjectMirrorConfig,
    *,
    force_full: bool = False,
    force_full_rebuild: bool = False,
    prune_orphaned: bool = False,
    live_files: Mapping[str, str] | None = None,
    encrypt_at_rest: bool = False,
    keystore: MirrorKeyStore | None = None,
    aead_cls: Any | None = None,
    seed_entities: bool | None = None,
    extra_known_names: Iterable[str] = (),
    extra_known_orgs: Iterable[str] = (),
    learned_person_names: Sequence[str] | None = None,
    progress_callback: Callable[[dict[str, Any]], None] | None = None,
    max_parallel_workers: int | None = None,
    newmean_pii_enabled: bool = True,
) -> MirrorSyncResult:
    """Synchronize `source_root -> mirror_root` incrementally with persistent pseudonymization."""
    if not isinstance(newmean_pii_enabled, bool):
        raise ContractValidationError("newmean_pii_enabled must be a bool.")
    started = time.monotonic()
    started_at_iso = utc_now_iso()
    _validate_config_roots(config, require_source_exists=True)
    _ensure_dir_nofollow(config.state_dir, mode=0o700, label="state_dir")

    progress_state: dict[str, Any] = {
        "processed": 0,
        "total": 0,
        "last_write_mono": 0.0,
    }

    def _emit_progress(
        state: str,
        phase: str,
        processed: int,
        total: int,
        *,
        error_code: str = "",
        force: bool = False,
    ) -> None:
        progress_state["processed"] = processed
        progress_state["total"] = total
        now_m = time.monotonic()
        if (
            not force
            and (now_m - float(progress_state["last_write_mono"])) < MIRROR_SYNC_PROGRESS_THROTTLE_SECONDS
        ):
            return
        prog = build_mirror_sync_progress(
            state=state,
            phase=phase,
            processed_files=processed,
            total_files=total,
            percent=100 if (state == "idle" and phase == "done") else None,
            started_at=started_at_iso,
            updated_at=utc_now_iso(),
            elapsed_s=max(0.0, now_m - started),
            error_code=error_code,
        )
        write_mirror_sync_progress(config.state_dir, prog)
        progress_state["last_write_mono"] = now_m
        if progress_callback is not None:
            try:
                progress_callback(dict(prog))
            except Exception:
                pass

    lock_fd = _acquire_mirror_sync_lock(config.state_dir)
    sync_succeeded = False
    sync_error_code = ""
    try:
        _emit_progress("syncing", "scanning", 0, 0, force=True)
        res = _sync_project_mirror_locked(
            config,
            started=started,
            force_full=force_full,
            force_full_rebuild=force_full_rebuild,
            prune_orphaned=prune_orphaned,
            live_files=live_files,
            encrypt_at_rest=encrypt_at_rest,
            keystore=keystore,
            aead_cls=aead_cls,
            seed_entities=seed_entities,
            extra_known_names=extra_known_names,
            extra_known_orgs=extra_known_orgs,
            learned_person_names=learned_person_names,
            emit_progress=_emit_progress,
            max_parallel_workers=max_parallel_workers,
            newmean_pii_enabled=newmean_pii_enabled,
        )
        sync_succeeded = True
        _emit_progress("idle", "done", res.scanned_files, res.scanned_files, force=True)
        return res
    except BaseException as exc:
        sync_error_code = _classify_sync_error_code(exc)
        raise
    finally:
        if not sync_succeeded:
            try:
                _emit_progress(
                    "error",
                    "error",
                    int(progress_state["processed"]),
                    int(progress_state["total"]),
                    error_code=sync_error_code or "sync_failed",
                    force=True,
                )
            except Exception:
                pass
        _release_mirror_sync_lock(lock_fd)


def _sync_project_mirror_locked(
    config: ProjectMirrorConfig,
    *,
    started: float,
    force_full: bool,
    force_full_rebuild: bool,
    prune_orphaned: bool,
    live_files: Mapping[str, str] | None,
    encrypt_at_rest: bool,
    keystore: MirrorKeyStore | None,
    aead_cls: Any | None,
    seed_entities: bool | None,
    extra_known_names: Iterable[str],
    extra_known_orgs: Iterable[str],
    learned_person_names: Sequence[str] | None,
    emit_progress: Callable[..., None],
    max_parallel_workers: int | None,
    newmean_pii_enabled: bool = True,
) -> MirrorSyncResult:
    git_dir = config.mirror_root / ".git"
    try:
        st_git = os.lstat(git_dir)
    except (FileNotFoundError, NotADirectoryError):
        had_existing_git_dir = False
    else:
        if stat.S_ISLNK(st_git.st_mode):
            raise MirrorSecurityError(f"Refusing symlink .git inside mirror_root: {git_dir}")
        had_existing_git_dir = True
    _ensure_mirror_git_repo(config.mirror_root)
    existing_head_sha = _git_head_sha(config.mirror_root)
    unborn_head = existing_head_sha is None

    warnings: list[str] = []
    store = ProjectPseudonymStore.load_or_create(
        config.state_dir,
        config.project_id,
        airlock_mode=config.airlock_mode,
        encrypt_at_rest=encrypt_at_rest,
        keystore=keystore,
        aead_cls=aead_cls,
    )

    # 1. Discover eligible source files (no symlinks, skipping binary/ignored/oversized).
    discovered, skipped_files = _discover_source_files(
        config.source_root,
        extra_exclude_globs=config.extra_exclude_globs,
        max_file_bytes=config.max_file_bytes,
        respect_gitignore=(config.profile == "code"),
    )
    scanned_files = len(discovered)
    discovered_relpaths = [rel for rel, _, _ in discovered]
    discovered_set = set(discovered_relpaths)
    emit_progress("syncing", "masking", 0, scanned_files, force=True)

    # 1b. Optional deterministic local entity seeding (git + markdown) with cached fingerprints.
    # Run BEFORE computing `cur_policy_fp` so newly seeded entities or `seed_entities=False`
    # invalidate `policy_fingerprint`, triggering a full re-mask and mirror git history purge.
    eff_seed = config.seed_entities if seed_entities is None else bool(seed_entities)
    seeded_names: tuple[str, ...] = ()
    seeded_orgs: tuple[str, ...] = ()
    seeding_skipped_unchanged = False
    if eff_seed:
        seed_sources = _detect_mirror_seed_sources(config.source_root, discovered)
        if seed_sources:
            seed_ks = store._keystore if store._keystore is not None else keystore
            seed_enc = bool(store.encrypt_at_rest and seed_ks is not None)
            seed_mgr = EntitySeedManager(
                seed_sources,
                state_dir=config.state_dir,
                encrypt_at_rest=seed_enc,
                keystore=seed_ks if seed_enc else None,
                project_id=config.project_id,
                aead_cls=aead_cls,
            )
            try:
                seed_mgr.load_state()
            except (EntitySeederSecurityError, OptionalDependencyError):
                raise
            except EntitySeederError as exc:
                warnings.append(
                    f"Entity seed cache reload skipped ({type(exc).__name__}); re-scanning sources."
                )
            try:
                seed_summary = seed_mgr.refresh(force=False, strict=False, save=False)
                seeded_names = seed_summary.snapshot.names
                seeded_orgs = seed_summary.snapshot.orgs
                seeding_skipped_unchanged = bool(seed_summary.skipped_unchanged)
                if seed_summary.refreshed:
                    seed_mgr.save_state()
                for sid, reason in sorted(seed_summary.errors.items()):
                    warnings.append(
                        f"Entity seeding warning for {sanitize_audit_text(sid, max_length=64)}: "
                        f"{sanitize_audit_text(reason, max_length=120)}"
                    )
            except (EntitySeederSecurityError, OptionalDependencyError):
                raise
            except Exception as exc:
                warnings.append(
                    f"Entity seeding skipped non-fatal error: {type(exc).__name__}"
                )

    eff_learned_names: tuple[str, ...] = (
        tuple(learned_person_names)
        if (config.profile == "vault" and learned_person_names)
        else ()
    )
    combined_external_names = (
        merge_known_entities(extra_known_names, eff_learned_names)
        if eff_learned_names
        else tuple(extra_known_names)
    )
    merged_names = (
        merge_known_entities(seeded_names, combined_external_names)
        if (seeded_names or combined_external_names)
        else ()
    )
    merged_orgs = (
        merge_known_entities(seeded_orgs, extra_known_orgs)
        if (seeded_orgs or extra_known_orgs)
        else ()
    )

    cur_policy_fp = _compute_policy_fingerprint(
        config,
        seed_entities=eff_seed,
        extra_known_names=merged_names,
        extra_known_orgs=merged_orgs,
        newmean_pii_enabled=newmean_pii_enabled,
    )
    has_prior_state = bool(store.file_manifest or store.base_commit_sha or store.real_to_mask)
    purged_invalid_vault_entries = store.purge_invalid_vault_entries(
        allowed_known_names=merged_names,
        allowed_known_orgs=merged_orgs,
    )
    policy_changed = has_prior_state and (store.policy_fingerprint != cur_policy_fp)

    effective_force = bool(
        force_full
        or force_full_rebuild
        or store.needs_full_rebuild
        or unborn_head
        or purged_invalid_vault_entries > 0
    )
    purge_git_history = bool(store.needs_full_rebuild or purged_invalid_vault_entries > 0)

    if config.mode == "ephemeral":
        if has_prior_state:
            store._reset_ephemeral_mappings()
        effective_force = True
        purge_git_history = True
    elif purged_invalid_vault_entries > 0:
        effective_force = True
        purge_git_history = True
        warnings.append(
            f"Purged {purged_invalid_vault_entries} invalid legacy vault entries; "
            "rebuilding mirror and purging prior git history."
        )
    elif policy_changed:
        effective_force = True
        purge_git_history = True
        warnings.append("Mirror masking/exclusion policy changed; rebuilding mirror and purging prior git history.")
    elif unborn_head and has_prior_state:
        purge_git_history = True
        warnings.append(
            "Mirror git repository had an unborn HEAD; forcing full re-verification and fresh base commit."
        )

    if effective_force:
        store.real_relpath_to_mirror_relpath.clear()
        store.mirror_relpath_to_real_relpath.clear()
        store.real_stem_to_mirror_stem.clear()
        store.mirror_stem_to_real_stem.clear()
        store.file_manifest.clear()

    # Defer `_reset_mirror_git_history()` until step 6 (right before `git add -A` + `git commit`)
    # so any mid-sync failure leaves the prior valid `HEAD` intact. Skip dirty-path git probes
    # when `HEAD` is unborn or `effective_force` is set (stat-fast reuse is already bypassed).
    if unborn_head or effective_force:
        dirty_mirror_paths: set[str] = set()
    else:
        dirty_mirror_paths = _git_dirty_mirror_paths(
            config.mirror_root,
            store.base_commit_sha or MIRROR_BRANCH_NAME,
        )

    # Ensure we are on `mirror-base` branch if the repo already has commits
    # (skip when purging git history, which re-initializes `mirror-base` right before commit).
    if not purge_git_history and not unborn_head and _git_ref_exists(config.mirror_root, MIRROR_BRANCH_NAME):
        cur_branch_res = _run_git(config.mirror_root, ["rev-parse", "--abbrev-ref", "HEAD"], check=False)
        if cur_branch_res.returncode == 0 and str(cur_branch_res.stdout).strip() != MIRROR_BRANCH_NAME:
            _run_git(config.mirror_root, ["checkout", MIRROR_BRANCH_NAME])

    session = store.build_airlock_session(
        config,
        extra_known_names=merged_names,
        extra_known_orgs=merged_orgs,
        newmean_pii_enabled=newmean_pii_enabled,
    )

    default_workers = min(MIRROR_PARALLEL_MAX_WORKERS, max(1, os.cpu_count() or 4))
    if max_parallel_workers is None:
        eff_workers = default_workers
    else:
        eff_workers = max(1, min(MIRROR_PARALLEL_MAX_WORKERS, int(max_parallel_workers)))

    newmean_detector = (
        session.get_newmean_detector()
        if (config.profile != "code" and eff_workers >= 2)
        else None
    )
    allow_dates = "DATE" not in session.config.disabled_mask_labels
    allow_amounts = "AMOUNT" not in session.config.disabled_mask_labels
    parallel_pool: ThreadPoolExecutor | None = None

    def _ensure_parallel_pool() -> ThreadPoolExecutor | None:
        nonlocal parallel_pool
        if newmean_detector is None:
            return None
        if parallel_pool is None:
            # Warm up the redactor once on the main thread before spinning up worker threads.
            newmean_detector._ensure_redactor()
            parallel_pool = ThreadPoolExecutor(
                max_workers=eff_workers,
                thread_name_prefix="mirror-ner",
            )
        return parallel_pool

    try:
        # 2. Pre-build folder entity hints and consistent mirror filename/stem maps (`vault` profile).
        known_entities: list[tuple[str, str]] = (
            _extract_folder_entity_hints(discovered_relpaths) if config.profile == "vault" else []
        )
        used_mirror_relpaths: set[str] = set()
        if not effective_force:
            for rel in discovered_relpaths:
                existing_mir = store.real_relpath_to_mirror_relpath.get(rel)
                if existing_mir is not None:
                    used_mirror_relpaths.add(existing_mir)

        vault_seg_session = (
            _build_vault_relpath_seg_session(session) if config.profile == "vault" else None
        )
        precomputed_seg_spans: dict[str, list[EntitySpan]] | None = None
        if config.profile == "vault" and newmean_detector is not None:
            unique_seg_texts: list[str] = []
            seen_seg_texts: set[str] = set()
            for rel in discovered_relpaths:
                existing_mir = None if effective_force else store.real_relpath_to_mirror_relpath.get(rel)
                if existing_mir is not None:
                    continue
                parts = rel.split("/")
                for idx, part in enumerate(parts):
                    stem = Path(part).stem if idx == len(parts) - 1 else part
                    seg_text = _prepare_vault_relpath_seg_text(
                        stem,
                        custom_strip_terms=config.custom_strip_terms,
                    )
                    if seg_text not in seen_seg_texts:
                        seen_seg_texts.add(seg_text)
                        unique_seg_texts.append(seg_text)
            if len(unique_seg_texts) >= 2:
                seg_pool = _ensure_parallel_pool()
                if seg_pool is not None:
                    def _detect_seg(seg_in: str) -> list[EntitySpan]:
                        return newmean_detector.detect(
                            seg_in,
                            enable_date_detection=False,
                            enable_amount_detection=False,
                        )

                    seg_results = list(seg_pool.map(_detect_seg, unique_seg_texts))
                    precomputed_seg_spans = dict(zip(unique_seg_texts, seg_results))

        planned_mirror_relpath: dict[str, str] = {}
        for rel in discovered_relpaths:
            if config.profile == "code":
                mir_rel = rel
                used_mirror_relpaths.add(mir_rel)
            else:
                existing_mir = None if effective_force else store.real_relpath_to_mirror_relpath.get(rel)
                if existing_mir is not None:
                    mir_rel = existing_mir
                else:
                    mir_rel = _mask_vault_relpath(
                        rel,
                        session,
                        known_entities=known_entities,
                        custom_strip_terms=config.custom_strip_terms,
                        used_mirror_relpaths=used_mirror_relpaths,
                        seg_session=vault_seg_session,
                        precomputed_seg_spans=precomputed_seg_spans,
                    )
            planned_mirror_relpath[rel] = mir_rel
            store.real_relpath_to_mirror_relpath[rel] = mir_rel
            store.mirror_relpath_to_real_relpath[mir_rel] = rel

            real_stem = Path(rel).stem
            mir_stem = Path(mir_rel).stem
            if config.profile == "vault" and real_stem and mir_stem and real_stem != mir_stem:
                store.real_stem_to_mirror_stem[real_stem] = mir_stem
                store.mirror_stem_to_real_stem[mir_stem] = real_stem

        # 3. Incremental sync of discovered files in bounded batches with optional parallel
        #    `newmean_pii` pre-detection and 100% deterministic sequential vault/manifest/disk updates.
        synced_files = 0
        unchanged_files = 0
        strict_excluded_count = 0
        blocked_files: list[str] = []
        entities_masked_counts: dict[str, int] = {}
        permanent_strip_counts: dict[str, int] = {}
        active_mirror_paths: set[str] = set()
        processed_files = 0

        for batch_start in range(0, scanned_files, MIRROR_PARALLEL_BATCH_SIZE):
            batch = discovered[batch_start : batch_start + MIRROR_PARALLEL_BATCH_SIZE]
            # Phase A: sequential stat-fast check, safe O_NOFOLLOW read, STRICT classification,
            # and pure pre-Airlock text preparation (zero vault/store mutations).
            batch_items: list[tuple[str, Any]] = []
            mask_indices: list[int] = []
            mask_inputs: list[tuple[str, bool]] = []

            for rel, src_path, st in batch:
                mir_rel = planned_mirror_relpath[rel]
                mir_path = config.mirror_root / mir_rel
                prev = store.file_manifest.get(rel)
                expected_mirror_mode = _mirror_file_mode_from_source(st.st_mode)

                # Stat-fast unchanged check when not forcing a full rebuild.
                # Self-heal legacy manifests whose `excluded_strict` entry lacks a valid `strict_reason`.
                if (
                    not effective_force
                    and prev is not None
                    and prev.get("mtime_ns") == st.st_mtime_ns
                    and prev.get("size") == st.st_size
                    and prev.get("mirror_relpath") == mir_rel
                    and mir_rel not in dirty_mirror_paths
                ):
                    was_strict = bool(prev.get("excluded_strict", False))
                    has_valid_reason = (
                        not was_strict
                        or (
                            isinstance(prev.get("strict_reason"), str)
                            and prev.get("strict_reason") in VALID_SENSITIVE_REASONS
                        )
                    )
                    if has_valid_reason:
                        if was_strict and not config.strict_stub_text:
                            batch_items.append(("unchanged_strict_nostub", None))
                            continue
                        cur_mir_mode = _lstat_regular_file_mode_nofollow(
                            mir_path,
                            label=f"mirror file {mir_rel}",
                        )
                        if cur_mir_mode is not None:
                            batch_items.append(
                                (
                                    "unchanged_existing",
                                    (mir_rel, mir_path, was_strict, cur_mir_mode, expected_mirror_mode),
                                )
                            )
                            continue

                # Read source file safely (`O_NOFOLLOW`), skip binary files.
                try:
                    raw_bytes = _read_regular_file_nofollow(
                        src_path,
                        max_bytes=config.max_file_bytes,
                        label=f"source file {rel}",
                    )
                except MirrorSecurityError:
                    batch_items.append(("skip", None))
                    continue

                if b"\x00" in raw_bytes:
                    batch_items.append(("skip", None))
                    continue
                try:
                    raw_text = raw_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    batch_items.append(("skip", None))
                    continue

                raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()

                # Vault profile sensitivity classification & STRICT exclusion handling.
                # Check hard-locked secret/credential files AND Hard-Floor content (secrets, IBANs,
                # BSNs/SSNs, payment cards) UNCONDITIONALLY before sensitivity or allowlist checks
                # so Hard-Floor files can NEVER be copied into a regular Frontier mirror.
                is_hard_locked = False
                has_hard_floor_content = False
                strict_reason = ""
                manual_override: Literal["sensitive", "normal", "none"] = "none"
                if config.profile == "vault":
                    is_hard_locked = _is_hard_locked_secret_file(
                        rel,
                        raw_text,
                        src_path=src_path,
                        source_root=config.source_root,
                    )
                    has_hard_floor_content = _has_hard_floor_secret_or_id(raw_text)
                    if has_hard_floor_content:
                        sensitivity = SensitivityLevel.STRICT
                        strict_reason = "hard_floor_secret_blocked"
                    elif is_hard_locked:
                        sensitivity = SensitivityLevel.STRICT
                        strict_reason = "hard_secret"
                    else:
                        sensitivity, strict_reason = classify_note_sensitivity_with_reason(rel, raw_text)
                        manual_override = resolve_strict_override(
                            rel,
                            strict_allowlist=config.strict_allowlist,
                            strict_additions=config.strict_additions,
                        )
                        if manual_override == "sensitive":
                            if sensitivity != SensitivityLevel.STRICT:
                                sensitivity = SensitivityLevel.STRICT
                                strict_reason = "manual_sensitive"
                            elif not strict_reason:
                                strict_reason = "manual_sensitive"
                else:
                    sensitivity = SensitivityLevel.MEDIUM

                is_strict_allowlisted = False
                if config.profile == "vault" and (
                    is_hard_locked or has_hard_floor_content or sensitivity == SensitivityLevel.STRICT
                ):
                    eligible_for_soft_override = (
                        not is_hard_locked
                        and not has_hard_floor_content
                        and (manual_override == "normal" or not config.exclude_strict)
                    )
                    if eligible_for_soft_override:
                        is_strict_allowlisted = manual_override == "normal"
                    else:
                        eff_strict_reason = (
                            strict_reason if strict_reason in VALID_SENSITIVE_REASONS else "sensitive_content"
                        )
                        batch_items.append(
                            (
                                "strict_exclude",
                                (rel, mir_rel, mir_path, st, raw_sha256, sensitivity, eff_strict_reason),
                            )
                        )
                        continue

                prepared = _prepare_mirror_mask_input(raw_text, config=config, relpath=rel)
                item_idx = len(batch_items)
                batch_items.append(
                    (
                        "mask",
                        (
                            rel,
                            mir_rel,
                            mir_path,
                            st,
                            raw_sha256,
                            expected_mirror_mode,
                            sensitivity,
                            is_strict_allowlisted,
                            prepared,
                        ),
                    )
                )
                mask_indices.append(item_idx)
                mask_inputs.append((prepared.stage3_safe, prepared.is_source_code))

            # Phase B: parallel `newmean_pii` pre-detection for the non-STRICT text files in this batch.
            precomputed_by_item_idx: dict[int, list[EntitySpan]] = {}
            if newmean_detector is not None and len(mask_inputs) >= 2:
                batch_pool = _ensure_parallel_pool()
                if batch_pool is not None:
                    def _detect_one(item_in: tuple[str, bool]) -> list[EntitySpan]:
                        text_in, preserve_code = item_in
                        return newmean_detector.detect(
                            text_in,
                            enable_date_detection=allow_dates,
                            enable_amount_detection=allow_amounts,
                            preserve_code_syntax=preserve_code,
                        )

                    detected_results = list(batch_pool.map(_detect_one, mask_inputs))
                    for idx_pos, spans in zip(mask_indices, detected_results):
                        precomputed_by_item_idx[idx_pos] = spans

            # Phase C: 100% deterministic sequential vault updates, leak guards, atomic writes & manifest.
            for item_idx, (kind, payload_item) in enumerate(batch_items):
                if kind == "unchanged_strict_nostub":
                    unchanged_files += 1
                    strict_excluded_count += 1
                elif kind == "unchanged_existing":
                    mir_rel, mir_path, was_strict, cur_mir_mode, expected_mirror_mode = payload_item
                    if was_strict:
                        unchanged_files += 1
                        strict_excluded_count += 1
                    elif cur_mir_mode != expected_mirror_mode:
                        _fchmod_regular_file_nofollow(
                            mir_path,
                            expected_mirror_mode,
                            label=f"mirror file {mir_rel}",
                        )
                        synced_files += 1
                    else:
                        unchanged_files += 1
                    active_mirror_paths.add(mir_rel)
                elif kind == "skip":
                    skipped_files += 1
                elif kind == "strict_exclude":
                    rel, mir_rel, mir_path, st, raw_sha256, sensitivity, eff_strict_reason = payload_item
                    strict_excluded_count += 1
                    if config.strict_stub_text:
                        _atomic_write_nofollow(
                            mir_path,
                            config.strict_stub_text.encode("utf-8"),
                            file_mode=0o600,
                            label=f"mirror stub {mir_rel}",
                        )
                        active_mirror_paths.add(mir_rel)
                    else:
                        _unlink_regular_file_nofollow(
                            mir_path,
                            stop_prune_at=config.mirror_root,
                            label="strict mirror file",
                        )
                    store.file_manifest[rel] = {
                        "mtime_ns": st.st_mtime_ns,
                        "size": st.st_size,
                        "sha256": raw_sha256,
                        "mirror_relpath": mir_rel,
                        "sensitivity": sensitivity.value,
                        "excluded_strict": True,
                        "strict_allowlisted": False,
                        "strict_reason": eff_strict_reason,
                    }
                    synced_files += 1
                elif kind == "mask":
                    (
                        rel,
                        mir_rel,
                        mir_path,
                        st,
                        raw_sha256,
                        expected_mirror_mode,
                        sensitivity,
                        is_strict_allowlisted,
                        prepared,
                    ) = payload_item
                    # Mask and run fail-closed outbound leak check BEFORE writing to mirror_root.
                    try:
                        masked_text, ent_counts, perm_counts = _mask_content_for_mirror(
                            "",
                            config=config,
                            session=session,
                            store=store,
                            known_entities=known_entities,
                            relpath=rel,
                            prepared=prepared,
                            precomputed_ner_spans=precomputed_by_item_idx.get(item_idx),
                        )
                    except AirlockSecurityError as exc:
                        blocked_files.append(rel)
                        warnings.append(
                            f"Blocked file due to outbound leak guard: {sanitize_audit_text(str(exc), max_length=160)}"
                        )
                        processed_files += 1
                        continue

                    _atomic_write_nofollow(
                        mir_path,
                        masked_text.encode("utf-8"),
                        file_mode=expected_mirror_mode,
                        preserve_mtime_ns=st.st_mtime_ns,
                        label=f"mirror file {mir_rel}",
                    )
                    active_mirror_paths.add(mir_rel)
                    synced_files += 1
                    for k, v in ent_counts.items():
                        entities_masked_counts[k] = entities_masked_counts.get(k, 0) + v
                    for k, v in perm_counts.items():
                        permanent_strip_counts[k] = permanent_strip_counts.get(k, 0) + v

                    store.file_manifest[rel] = {
                        "mtime_ns": st.st_mtime_ns,
                        "size": st.st_size,
                        "sha256": raw_sha256,
                        "mirror_relpath": mir_rel,
                        "sensitivity": sensitivity.value,
                        "excluded_strict": False,
                        "strict_allowlisted": is_strict_allowlisted,
                    }

                processed_files += 1

            # Persist batch progress (force after each batch when multi-batch, or throttled >= 0.3s).
            emit_progress(
                "syncing",
                "masking",
                processed_files,
                scanned_files,
                force=(scanned_files > MIRROR_PARALLEL_BATCH_SIZE),
            )
    finally:
        if parallel_pool is not None:
            parallel_pool.shutdown(wait=True, cancel_futures=True)

    # 4. Delete mirror files whose source files were removed.
    deleted_files = 0
    removed_real_paths = [rel for rel in list(store.file_manifest.keys()) if rel not in discovered_set]
    for removed_rel in removed_real_paths:
        old_entry = store.file_manifest.pop(removed_rel, {})
        old_mir = store.real_relpath_to_mirror_relpath.pop(removed_rel, None) or old_entry.get("mirror_relpath")
        if isinstance(old_mir, str) and old_mir:
            store.mirror_relpath_to_real_relpath.pop(old_mir, None)
            if _unlink_regular_file_nofollow(
                config.mirror_root / old_mir,
                stop_prune_at=config.mirror_root,
                label="deleted mirror file",
            ):
                deleted_files += 1

    # Also clean up any orphan entries in path maps not in discovered_set.
    for orphan_rel in [r for r in list(store.real_relpath_to_mirror_relpath.keys()) if r not in discovered_set]:
        old_mir = store.real_relpath_to_mirror_relpath.pop(orphan_rel, None)
        if old_mir:
            store.mirror_relpath_to_real_relpath.pop(old_mir, None)

    # 5. Sync optional `_live/` context files through the exact same persistent AirlockSession.
    live_files_synced = 0
    active_live_paths: set[str] = set()
    if live_files is not None:
        for raw_live_path, raw_live_content in sorted(live_files.items()):
            norm_live = _validate_safe_relpath(raw_live_path, label="live_file path")
            if not (norm_live == LIVE_DIR_PREFIX or norm_live.startswith(f"{LIVE_DIR_PREFIX}/")):
                norm_live = f"{LIVE_DIR_PREFIX}/{norm_live}"
            if norm_live == LIVE_DIR_PREFIX:
                raise MirrorSecurityError("live_file path must name a file under _live/.")
            try:
                masked_live, ent_counts, perm_counts = _mask_content_for_mirror(
                    str(raw_live_content),
                    config=config,
                    session=session,
                    store=store,
                    known_entities=known_entities,
                    relpath=norm_live,
                )
            except AirlockSecurityError as exc:
                blocked_files.append(norm_live)
                warnings.append(
                    f"Blocked live file due to outbound leak guard: {sanitize_audit_text(str(exc), max_length=160)}"
                )
                continue
            _atomic_write_nofollow(
                config.mirror_root / norm_live,
                masked_live.encode("utf-8"),
                file_mode=0o600,
                label=f"live mirror file {norm_live}",
            )
            active_live_paths.add(norm_live)
            live_files_synced += 1
            for k, v in ent_counts.items():
                entities_masked_counts[k] = entities_masked_counts.get(k, 0) + v
            for k, v in perm_counts.items():
                permanent_strip_counts[k] = permanent_strip_counts.get(k, 0) + v

    # Preserve existing `_live/` files when `live_files is None` and not `effective_force`.
    keep_paths = set(active_mirror_paths) | active_live_paths
    if live_files is None and not effective_force:
        live_root = config.mirror_root / LIVE_DIR_PREFIX
        if live_root.is_dir() and not live_root.is_symlink():
            for root_p, _dirs, files in os.walk(live_root, followlinks=False):
                for fname in files:
                    rel_live = Path(root_p, fname).relative_to(config.mirror_root).as_posix()
                    keep_paths.add(rel_live)

    # Prune stale mirror files when rebuilding or cleaning removed `_live/` files.
    if effective_force or live_files is not None:
        pruned = _prune_stale_mirror_files(config.mirror_root, keep_paths)
        if not effective_force:
            # Pruned files outside removed_real_paths were stale `_live/` files.
            pass
        elif pruned and deleted_files == 0:
            deleted_files += 0  # Rebuild cleanup already accounted for.

    # 6. Purge prior git history (if requested) or scrub any pre-existing unborn `.git`
    # right before committing so the unborn-HEAD window is minimized, any mid-sync failure
    # leaves the prior valid HEAD intact, and stale lockfiles / stray refs / non-standard
    # unborn branches are completely cleared before creating the fresh `mirror-base` commit.
    emit_progress("syncing", "committing", scanned_files, scanned_files, force=True)
    if purge_git_history or (unborn_head and had_existing_git_dir):
        _reset_mirror_git_history(config.mirror_root)
        store.base_commit_sha = None

    # Commit cleanly onto `mirror-base` if dirty (or create initial base commit when HEAD is unborn).
    committed = False
    has_head = _git_head_sha(config.mirror_root) is not None
    status_res = _run_git(config.mirror_root, ["status", "--porcelain"])
    is_dirty = bool(str(status_res.stdout).strip())

    if is_dirty or not has_head:
        _run_git(config.mirror_root, ["add", "-A"])
        staged_res = _run_git(config.mirror_root, ["diff", "--cached", "--quiet"], check=False)
        if staged_res.returncode != 0:
            _run_git(
                config.mirror_root,
                ["commit", "-m", f"mirror-sync: {config.project_id} gen {store.generation}", "--no-verify"],
            )
            committed = True
        elif not has_head:
            _run_git(
                config.mirror_root,
                [
                    "commit",
                    "--allow-empty",
                    "-m",
                    f"mirror-init: {config.project_id} gen {store.generation}",
                    "--no-verify",
                ],
            )
            committed = True

    commit_sha = _git_head_sha(config.mirror_root)

    # 7. Persist updated vault mappings, manifest, policy_fingerprint, and base_commit_sha atomically.
    store.sync_from_vault(session.vault)
    if prune_orphaned:
        store.prune_orphaned_entities(
            mirror_root=config.mirror_root,
            max_file_bytes=config.max_file_bytes,
        )
    store.needs_full_rebuild = False
    store.base_commit_sha = commit_sha
    store.policy_fingerprint = cur_policy_fp
    store.save()

    elapsed_ms = (time.monotonic() - started) * 1000.0
    return MirrorSyncResult(
        project_id=config.project_id,
        profile=config.profile,
        mode=config.mode,
        generation=store.generation,
        scanned_files=scanned_files,
        synced_files=synced_files,
        unchanged_files=unchanged_files,
        deleted_files=deleted_files,
        skipped_files=skipped_files,
        strict_excluded_count=strict_excluded_count,
        live_files_synced=live_files_synced,
        blocked_files=tuple(blocked_files),
        commit_sha=commit_sha,
        committed=committed,
        elapsed_ms=elapsed_ms,
        entities_masked_counts=entities_masked_counts,
        permanent_strip_counts=permanent_strip_counts,
        warnings=tuple(warnings),
        seeded_names_count=len(seeded_names),
        seeded_orgs_count=len(seeded_orgs),
        seeding_skipped_unchanged=seeding_skipped_unchanged,
    )


# ---------------------------------------------------------------------------
# `Mirror -> Real` Diff, Deterministic Un-Mask, Reconciliation & Apply
# ---------------------------------------------------------------------------


def _find_unresolved_placeholders(text: str, session_nonce: str) -> tuple[str, ...]:
    """Detect any unresolved `<<ENTITY_...>>` or nonce-tagged filename placeholders after un-masking."""
    if not text:
        return ()
    found: dict[str, None] = {}
    for m in TYPED_TOKEN_RE.finditer(text):
        found[m.group(0)] = None
    for m in _GENERIC_UNRESOLVED_PLACEHOLDER_RE.finditer(text):
        found[m.group(0)] = None
    nonce_tok_re = re.compile(
        rf"\b(?:PERSON|ORG|LOC|EMAIL|PHONE|IBAN|NATIONAL_ID|CARD|SECRET|DATE|AMOUNT)_{re.escape(session_nonce)}_[1-9]\d{{0,4}}\b"
    )
    for m in nonce_tok_re.finditer(text):
        found[m.group(0)] = None
    return tuple(found.keys())


def _collect_mirror_changes(
    mirror_root: Path,
    base_ref: str,
) -> list[tuple[Literal["modified", "added", "deleted"], str]]:
    """Collect tracked changes vs `base_ref` plus untracked files in `mirror_root`."""
    changes: dict[str, Literal["modified", "added", "deleted"]] = {}

    if _git_ref_exists(mirror_root, base_ref):
        diff_res = _run_git(
            mirror_root,
            ["diff", "--name-status", "-z", "--no-renames", base_ref],
            check=True,
            text=False,
        )
        raw_out: bytes = diff_res.stdout or b""
        tokens = [t for t in raw_out.split(b"\x00") if t]
        idx = 0
        while idx + 1 < len(tokens):
            code = tokens[idx].decode("utf-8", errors="replace").strip()
            path_str = tokens[idx + 1].decode("utf-8", errors="replace").replace("\\", "/")
            idx += 2
            if not path_str:
                continue
            if code.startswith("A"):
                changes[path_str] = "added"
            elif code.startswith("D"):
                changes[path_str] = "deleted"
            else:
                changes[path_str] = "modified"

    untracked_res = _run_git(
        mirror_root,
        ["ls-files", "--others", "--exclude-standard", "-z"],
        check=True,
        text=False,
    )
    raw_untracked: bytes = untracked_res.stdout or b""
    for item in raw_untracked.split(b"\x00"):
        if not item:
            continue
        path_str = item.decode("utf-8", errors="replace").replace("\\", "/")
        changes.setdefault(path_str, "added")

    return [(changes[p], p) for p in sorted(changes.keys())]


def count_mirror_git_pending_changes(
    mirror_root: Path | str,
    *,
    base_ref: str = MIRROR_BRANCH_NAME,
) -> int | None:
    """Count pending modified/added/deleted mirror files via git without decrypting the pseudonym store.

    Returns `None` if `mirror_root` is not an initialized git mirror or git inspection fails.
    """
    mroot = Path(mirror_root)
    try:
        if not (mroot / ".git").is_dir():
            return None
        raw_changes = _collect_mirror_changes(mroot, base_ref)
    except Exception:
        return None
    count = 0
    for _status, mir_rel in raw_changes:
        if mir_rel == LIVE_DIR_PREFIX or mir_rel.startswith(f"{LIVE_DIR_PREFIX}/"):
            continue
        if mir_rel == ".git" or mir_rel.startswith(".git/"):
            continue
        if any(seg in _ALWAYS_SKIP_DIRS for seg in Path(mir_rel).parts) or mir_rel.endswith((".pyc", ".pyo")):
            continue
        count += 1
    return count


def inspect_mirror_diff(
    config: ProjectMirrorConfig,
    *,
    keystore: MirrorKeyStore | None = None,
    aead_cls: Any | None = None,
) -> MirrorDiffReport:
    """Inspect changes in `mirror_root`, deterministically un-mask, and run 3-way reconciliation."""
    _validate_config_roots(config, require_source_exists=True)
    if not (config.mirror_root / ".git").is_dir():
        raise MirrorConflictError(f"mirror_root is not an initialized git mirror: {config.mirror_root}")

    try:
        store = ProjectPseudonymStore.load(
            config.state_dir,
            project_id=config.project_id,
            keystore=keystore,
            aead_cls=aead_cls,
        )
    except FileNotFoundError as exc:
        raise MirrorConflictError(
            f"Missing pseudonym store for project {config.project_id!r}; run sync_project_mirror first."
        ) from exc

    session = store.build_airlock_session(config)
    base_ref = (
        store.base_commit_sha
        if (store.base_commit_sha and _git_ref_exists(config.mirror_root, store.base_commit_sha))
        else MIRROR_BRANCH_NAME
    )
    head_sha = _git_head_sha(config.mirror_root)
    raw_changes = _collect_mirror_changes(config.mirror_root, base_ref)

    file_diffs: list[MirrorFileDiff] = []
    risk_entries: list[DiffRiskEntry] = []
    ignored_live: list[str] = []
    report_warnings: list[str] = []
    conflict_count = 0
    strict_blocked_count = 0
    unresolved_count = 0

    for status, mir_rel in raw_changes:
        if mir_rel == LIVE_DIR_PREFIX or mir_rel.startswith(f"{LIVE_DIR_PREFIX}/"):
            ignored_live.append(mir_rel)
            continue
        if mir_rel == ".git" or mir_rel.startswith(".git/"):
            continue
        if any(seg in _ALWAYS_SKIP_DIRS for seg in Path(mir_rel).parts) or mir_rel.endswith((".pyc", ".pyo")):
            continue

        clean_mir = _validate_safe_relpath(mir_rel, label="mirror_relpath")
        real_rel = _unmask_mirror_relpath(clean_mir, session, store)
        manifest_entry = store.file_manifest.get(real_rel)

        # Reject any edit targeting a STRICT-excluded file.
        if manifest_entry is not None and bool(manifest_entry.get("excluded_strict", False)):
            strict_blocked_count += 1
            conflict_count += 1
            file_diffs.append(
                MirrorFileDiff(
                    status=status,
                    mirror_relpath=clean_mir,
                    real_relpath=real_rel,
                    unified_diff="",
                    restored_content=None,
                    conflict=True,
                    conflict_reason="strict_excluded_file",
                    blocked_strict_edit=True,
                    has_unresolved_placeholders=False,
                    unresolved_placeholders=(),
                    warnings=("Refusing edit targeting STRICT-excluded file.",),
                    applicable=False,
                )
            )
            continue

        # 3-way conflict check against current real file on disk first so hunk-level
        # reconciliation can preserve original untouched secrets/redacted regions verbatim.
        real_path = config.source_root / real_rel
        reject_symlinks(real_path, error_cls=MirrorSecurityError, label=f"real file {real_rel}")

        real_exists = False
        real_before_text = ""
        current_sha256: str | None = None
        real_mode: int | None = None
        try:
            real_bytes, real_mode = _read_regular_file_and_mode_nofollow(
                real_path,
                label=f"real file {real_rel}",
            )
            real_exists = True
            current_sha256 = hashlib.sha256(real_bytes).hexdigest()
            real_before_text = real_bytes.decode("utf-8", errors="replace")
        except FileNotFoundError:
            real_exists = False

        conflict = False
        conflict_reason: str | None = None
        file_warnings: list[str] = []

        if manifest_entry is not None:
            base_sha = str(manifest_entry.get("sha256") or "")
            if real_exists:
                if current_sha256 != base_sha:
                    conflict = True
                    conflict_reason = "real_file_modified_since_sync"
                    file_warnings.append(
                        "3-way conflict: real file changed on disk since last mirror-base sync."
                    )
            else:
                if status != "deleted":
                    conflict = True
                    conflict_reason = "real_file_deleted_since_sync"
                    file_warnings.append(
                        "3-way conflict: real file was deleted locally since last mirror-base sync."
                    )
        else:
            if real_exists and status == "added":
                conflict = True
                conflict_reason = "real_file_already_exists"
                file_warnings.append(
                    "3-way conflict: newly added mirror file already exists in source_root."
                )

        # Un-mask content for added/modified files (reading mirror file strictly via O_NOFOLLOW).
        restored_content: str | None = None
        unresolved: tuple[str, ...] = ()
        mir_mode: int | None = None
        mir_bytes_raw: bytes = b""
        mir_text_for_risk: str | None = None
        base_mir_text_for_risk: str | None = None
        touched_redacted_for_risk = False

        def _unmask_fragment(fragment: str) -> str:
            if config.profile == "vault":
                after_links = _restore_wikilinks_from_mirror(fragment, session=session, store=store)
            else:
                after_links = fragment
            return session.rehydrate(after_links)

        if status != "deleted":
            mir_bytes, mir_mode = _read_regular_file_and_mode_nofollow(
                config.mirror_root / clean_mir,
                max_bytes=config.max_file_bytes,
                label=f"mirror file {clean_mir}",
            )
            mir_bytes_raw = mir_bytes
            try:
                mir_text = mir_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise MirrorConflictError(f"Mirror file {clean_mir!r} is not valid UTF-8.") from exc
            mir_text_for_risk = mir_text

            base_mir_text = (
                _git_show_file(config.mirror_root, base_ref, clean_mir)
                if (status == "modified" and real_exists)
                else None
            )
            base_mir_text_for_risk = base_mir_text

            if base_mir_text is not None:
                base_lines = base_mir_text.splitlines(keepends=True)
                edit_lines = mir_text.splitlines(keepends=True)
                real_lines = real_before_text.splitlines(keepends=True)

                # Build optional line-span map from base mirror lines -> real source lines
                # (1:1 for ordinary files; collapses multi-line PEM blocks cleanly).
                line_map: list[tuple[int, int]] | None = None
                if len(base_lines) == len(real_lines):
                    line_map = [(i, i + 1) for i in range(len(base_lines))]
                elif not conflict:
                    # Handle multi-line PEM blocks collapsed to a single [SECRET_REDACTED] line.
                    collapsed_text, _ = _PEM_COMPLETE_RE.subn("[SECRET_REDACTED]", real_before_text)
                    if len(collapsed_text.splitlines(keepends=True)) == len(base_lines):
                        pem_line_ranges: list[tuple[int, int]] = []
                        for pm in _PEM_COMPLETE_RE.finditer(real_before_text):
                            s_line = real_before_text[: pm.start()].count("\n")
                            e_line = real_before_text[: pm.end()].count("\n") + 1
                            pem_line_ranges.append((s_line, e_line))
                        built_map: list[tuple[int, int]] = []
                        r_idx = 0
                        p_idx = 0
                        while r_idx < len(real_lines):
                            if p_idx < len(pem_line_ranges) and r_idx == pem_line_ranges[p_idx][0]:
                                s_l, e_l = pem_line_ranges[p_idx]
                                built_map.append((s_l, e_l))
                                r_idx = e_l
                                p_idx += 1
                            else:
                                built_map.append((r_idx, r_idx + 1))
                                r_idx += 1
                        if len(built_map) == len(base_lines):
                            line_map = built_map

                if line_map is not None:
                    matcher = difflib.SequenceMatcher(None, base_lines, edit_lines, autojunk=False)
                    out_lines: list[str] = []
                    changed_unmasked_parts: list[str] = []
                    touched_redacted = False
                    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
                        if tag == "equal":
                            for b_idx in range(i1, i2):
                                rs, re_ = line_map[b_idx]
                                out_lines.extend(real_lines[rs:re_])
                        elif tag == "insert":
                            ins_unmasked = _unmask_fragment("".join(edit_lines[j1:j2]))
                            changed_unmasked_parts.append(ins_unmasked)
                            out_lines.extend(ins_unmasked.splitlines(keepends=True))
                        elif tag in ("replace", "delete"):
                            base_slice_text = "".join(base_lines[i1:i2])
                            if _HARD_REDACT_MARKER_RE.search(base_slice_text):
                                touched_redacted = True
                            if tag == "replace":
                                rep_unmasked = _unmask_fragment("".join(edit_lines[j1:j2]))
                                changed_unmasked_parts.append(rep_unmasked)
                                out_lines.extend(rep_unmasked.splitlines(keepends=True))
                    restored_content = "".join(out_lines)
                    unresolved = _find_unresolved_placeholders(
                        "".join(changed_unmasked_parts), store.session_nonce
                    )
                    if touched_redacted:
                        touched_redacted_for_risk = True
                    if touched_redacted and not conflict:
                        conflict = True
                        conflict_reason = "ambiguous_redacted_region_edited"
                        file_warnings.append(
                            "Blocked edit touching a permanently redacted region; review manually to avoid losing original secrets/values."
                        )
                else:
                    # Line count diverged and could not be aligned safely; never overwrite redacted data.
                    restored_content = _unmask_fragment(mir_text)
                    unresolved = _find_unresolved_placeholders(restored_content, store.session_nonce)
                    if _HARD_REDACT_MARKER_RE.search(base_mir_text):
                        touched_redacted_for_risk = True
                        if not conflict:
                            conflict = True
                            conflict_reason = "ambiguous_redacted_region_edited"
                            file_warnings.append(
                                "Blocked apply because permanently redacted regions could not be aligned cleanly with the original file."
                            )
            else:
                restored_content = _unmask_fragment(mir_text)
                unresolved = _find_unresolved_placeholders(restored_content, store.session_nonce)

            if unresolved:
                unresolved_count += 1
                file_warnings.append(
                    f"Found {len(unresolved)} unresolved placeholder(s) remaining after un-masking; refusing automatic apply."
                )

        if conflict:
            conflict_count += 1

        after_text = "" if status == "deleted" else (restored_content or "")
        diff_text = "".join(
            difflib.unified_diff(
                real_before_text.splitlines(keepends=True),
                after_text.splitlines(keepends=True),
                fromfile=f"a/{real_rel}",
                tofile=f"b/{real_rel}",
            )
        )

        sanitized_real_mode = (
            _sanitize_file_mode(real_mode, default=0o644)
            if real_mode is not None
            else None
        )
        if real_exists and sanitized_real_mode is not None:
            computed_file_mode = sanitized_real_mode
        elif status != "deleted":
            if (
                (mir_mode is not None and (mir_mode & 0o100) != 0)
                or mir_bytes_raw.startswith(b"#!")
                or (restored_content is not None and restored_content.startswith("#!"))
            ):
                computed_file_mode = 0o755
            else:
                computed_file_mode = 0o644
        else:
            computed_file_mode = 0o644

        if (
            status == "modified"
            and real_exists
            and not conflict
            and not unresolved
            and after_text == real_before_text
            and sanitized_real_mode is not None
            and computed_file_mode == sanitized_real_mode
        ):
            continue

        file_diffs.append(
            MirrorFileDiff(
                status=status,
                mirror_relpath=clean_mir,
                real_relpath=real_rel,
                unified_diff=diff_text,
                restored_content=restored_content,
                conflict=conflict,
                conflict_reason=conflict_reason,
                blocked_strict_edit=False,
                has_unresolved_placeholders=bool(unresolved),
                unresolved_placeholders=unresolved,
                warnings=tuple(file_warnings),
                applicable=not conflict and not unresolved,
                file_mode=computed_file_mode,
            )
        )
        risk_entries.append(
            DiffRiskEntry(
                path=real_rel,
                unified_diff=diff_text,
                old_content=real_before_text if real_exists else None,
                new_content=after_text if status != "deleted" else None,
                status=status,
            )
        )
        if touched_redacted_for_risk and base_mir_text_for_risk is not None and mir_text_for_risk is not None:
            mir_diff_text = "".join(
                difflib.unified_diff(
                    base_mir_text_for_risk.splitlines(keepends=True),
                    mir_text_for_risk.splitlines(keepends=True),
                    fromfile=f"a/{real_rel}",
                    tofile=f"b/{real_rel}",
                )
            )
            risk_entries.append(
                DiffRiskEntry(
                    path=real_rel,
                    unified_diff=mir_diff_text,
                    status=status,
                )
            )

    if ignored_live:
        report_warnings.append(
            f"Ignored {len(ignored_live)} read-only _live/ file edit(s); _live/ never writes back to source."
        )

    diff_risk_report = scan_diff_risks(risk_entries)

    return MirrorDiffReport(
        project_id=config.project_id,
        base_commit_sha=store.base_commit_sha,
        head_commit_sha=head_sha,
        files=tuple(file_diffs),
        ignored_live_files=tuple(ignored_live),
        conflict_count=conflict_count,
        strict_blocked_count=strict_blocked_count,
        unresolved_placeholder_count=unresolved_count,
        warnings=tuple(report_warnings),
        diff_risk=diff_risk_report,
    )


def apply_mirror_diff(
    config: ProjectMirrorConfig,
    *,
    dry_run: bool = False,
    selected_paths: Sequence[str] | None = None,
    force_overwrite_conflicts: bool = False,
    keystore: MirrorKeyStore | None = None,
    aead_cls: Any | None = None,
    learned_person_names: Sequence[str] | None = None,
) -> MirrorApplyResult:
    """Apply approved un-masked mirror diffs back to `source_root` and re-sync `mirror-base`."""
    started = time.monotonic()
    report = inspect_mirror_diff(config, keystore=keystore, aead_cls=aead_cls)

    selected_set: set[str] | None = None
    if selected_paths is not None:
        selected_set = {
            norm
            for p in selected_paths
            if isinstance(p, str) and (norm := _normalize_filter_relpath(p))
        }

    applied_files: list[str] = []
    deleted_files: list[str] = []
    skipped_files: list[str] = []
    conflict_files: list[str] = []
    strict_blocked_files: list[str] = []
    warnings: list[str] = list(report.warnings)
    applied_pairs: list[tuple[str, str, str]] = []  # (status, real_rel, mirror_rel)

    for fdiff in report.files:
        if selected_set is not None:
            if fdiff.real_relpath not in selected_set and fdiff.mirror_relpath not in selected_set:
                skipped_files.append(fdiff.real_relpath)
                continue

        if fdiff.blocked_strict_edit:
            strict_blocked_files.append(fdiff.real_relpath)
            warnings.append("Blocked write targeting STRICT-excluded file.")
            continue

        if fdiff.conflict and not force_overwrite_conflicts:
            conflict_files.append(fdiff.real_relpath)
            warnings.append(
                f"Skipped conflicted file ({fdiff.conflict_reason or 'conflict'}); pass force_overwrite_conflicts=True to override."
            )
            continue

        if fdiff.has_unresolved_placeholders and not force_overwrite_conflicts:
            conflict_files.append(fdiff.real_relpath)
            warnings.append(
                "Blocked file with unresolved placeholder token(s); fix placeholders or pass force_overwrite_conflicts=True."
            )
            continue

        if fdiff.has_unresolved_placeholders:
            warnings.append("Applied file contained unresolved placeholder token(s) via explicit override.")

        safe_real = _validate_safe_relpath(fdiff.real_relpath, label="apply target")
        target_path = config.source_root / safe_real
        reject_symlinks(target_path, error_cls=MirrorSecurityError, label="apply target")
        # Confirm target stays strictly inside source_root.
        src_real = Path(os.path.realpath(str(config.source_root)))
        tgt_parent_real = Path(os.path.realpath(str(target_path.parent)))
        if tgt_parent_real != src_real and not _is_subpath(tgt_parent_real, src_real):
            raise MirrorSecurityError(f"Apply target escapes source_root: {safe_real!r}")

        if dry_run:
            if fdiff.status == "deleted":
                deleted_files.append(safe_real)
            else:
                applied_files.append(safe_real)
            continue

        if fdiff.status == "deleted":
            _unlink_regular_file_nofollow(
                target_path,
                stop_prune_at=config.source_root,
                label=f"apply delete {safe_real}",
            )
            deleted_files.append(safe_real)
            applied_pairs.append(("deleted", safe_real, fdiff.mirror_relpath))
        else:
            content_bytes = (fdiff.restored_content or "").encode("utf-8")
            existing_mode = _lstat_regular_file_mode_nofollow(
                target_path,
                label=f"apply target {safe_real}",
            )
            if existing_mode is not None:
                target_mode = _sanitize_file_mode(existing_mode, default=0o644)
            else:
                mir_mode = _lstat_regular_file_mode_nofollow(
                    config.mirror_root / fdiff.mirror_relpath,
                    label=f"mirror file {fdiff.mirror_relpath}",
                )
                if (
                    (mir_mode is not None and (mir_mode & 0o100) != 0)
                    or content_bytes.startswith(b"#!")
                    or (fdiff.file_mode & 0o100) != 0
                ):
                    target_mode = 0o755
                else:
                    target_mode = _sanitize_file_mode(fdiff.file_mode, default=0o644)
            _atomic_write_nofollow(
                target_path,
                content_bytes,
                file_mode=target_mode,
                label=f"apply write {safe_real}",
            )
            applied_files.append(safe_real)
            applied_pairs.append((fdiff.status, safe_real, fdiff.mirror_relpath))

    resync_result: MirrorSyncResult | None = None
    if not dry_run and (applied_files or deleted_files):
        eff_learned_names: tuple[str, ...] = (
            tuple(learned_person_names)
            if (config.profile == "vault" and learned_person_names)
            else ()
        )
        has_remaining_edits = bool(skipped_files or conflict_files or strict_blocked_files)
        if not has_remaining_edits:
            was_encrypted = _lstat_store_file_exists(
                config.state_dir / ProjectPseudonymStore.ENCRYPTED_FILENAME,
                label=ProjectPseudonymStore.ENCRYPTED_FILENAME,
            )
            resync_result = sync_project_mirror(
                config,
                force_full=False,
                encrypt_at_rest=was_encrypted,
                keystore=keystore,
                aead_cls=aead_cls,
                learned_person_names=eff_learned_names or None,
            )
        else:
            # Partial apply: advance ONLY the approved files in the pseudonym store and git base
            # commit so skipped/conflicting/strict-blocked edits remain intact in mirror_root!
            resync_started = time.monotonic()
            store = ProjectPseudonymStore.load(
                config.state_dir,
                project_id=config.project_id,
                keystore=keystore,
                aead_cls=aead_cls,
            )
            session = store.build_airlock_session(
                config,
                extra_known_names=eff_learned_names,
            )
            mir_paths_to_commit: list[str] = []
            ent_totals: dict[str, int] = {}
            perm_totals: dict[str, int] = {}

            for st_kind, real_rel, mir_rel in applied_pairs:
                if st_kind == "deleted":
                    store.file_manifest.pop(real_rel, None)
                    old_mir = store.real_relpath_to_mirror_relpath.pop(real_rel, None)
                    if old_mir:
                        store.mirror_relpath_to_real_relpath.pop(old_mir, None)
                    mir_paths_to_commit.append(mir_rel)
                else:
                    real_p = config.source_root / real_rel
                    raw_b = _read_regular_file_nofollow(
                        real_p,
                        max_bytes=config.max_file_bytes,
                        label=f"applied real file {real_rel}",
                    )
                    st_stat = os.lstat(real_p)
                    raw_t = raw_b.decode("utf-8", errors="replace")
                    sens = classify_note_sensitivity(real_rel, raw_t) if config.profile == "vault" else SensitivityLevel.MEDIUM
                    masked_t, e_cnt, p_cnt = _mask_content_for_mirror(
                        raw_t,
                        config=config,
                        session=session,
                        store=store,
                        known_entities=(),
                        relpath=real_rel,
                    )
                    _atomic_write_nofollow(
                        config.mirror_root / mir_rel,
                        masked_t.encode("utf-8"),
                        file_mode=_mirror_file_mode_from_source(st_stat.st_mode),
                        label=f"applied mirror file {mir_rel}",
                    )
                    for k, v in e_cnt.items():
                        ent_totals[k] = ent_totals.get(k, 0) + v
                    for k, v in p_cnt.items():
                        perm_totals[k] = perm_totals.get(k, 0) + v
                    store.real_relpath_to_mirror_relpath[real_rel] = mir_rel
                    store.mirror_relpath_to_real_relpath[mir_rel] = real_rel
                    store.file_manifest[real_rel] = {
                        "mtime_ns": st_stat.st_mtime_ns,
                        "size": st_stat.st_size,
                        "sha256": hashlib.sha256(raw_b).hexdigest(),
                        "mirror_relpath": mir_rel,
                        "sensitivity": sens.value,
                        "excluded_strict": False,
                    }
                    mir_paths_to_commit.append(mir_rel)

            # If the agent committed changes in mirror_root on top of base_commit_sha, reset HEAD
            # back to base_commit_sha with --mixed (preserving all working-tree edits/deletions)
            # so we commit ONLY the approved files and keep remaining edits visible in git diff!
            base_ref = (
                store.base_commit_sha
                if (store.base_commit_sha and _git_ref_exists(config.mirror_root, store.base_commit_sha))
                else None
            )
            cur_head = _git_head_sha(config.mirror_root)
            if base_ref and cur_head and cur_head != base_ref:
                _run_git(config.mirror_root, ["reset", "--mixed", base_ref])

            committed = False
            if mir_paths_to_commit:
                _run_git(config.mirror_root, ["add", "-A", "--", *mir_paths_to_commit])
                staged_check = _run_git(
                    config.mirror_root,
                    ["diff", "--cached", "--quiet", "--", *mir_paths_to_commit],
                    check=False,
                )
                if staged_check.returncode != 0:
                    _run_git(
                        config.mirror_root,
                        [
                            "commit",
                            "--only",
                            "-m",
                            f"mirror-apply-partial: {config.project_id} ({len(mir_paths_to_commit)} file(s))",
                            "--no-verify",
                            "--",
                            *mir_paths_to_commit,
                        ],
                    )
                    committed = True

            commit_sha = _git_head_sha(config.mirror_root)
            store.sync_from_vault(session.vault)
            store.base_commit_sha = commit_sha
            store.save()
            resync_result = MirrorSyncResult(
                project_id=config.project_id,
                profile=config.profile,
                mode=config.mode,
                generation=store.generation,
                scanned_files=len(applied_pairs),
                synced_files=len(applied_files),
                unchanged_files=0,
                deleted_files=len(deleted_files),
                skipped_files=len(skipped_files),
                strict_excluded_count=len(strict_blocked_files),
                live_files_synced=0,
                blocked_files=(),
                commit_sha=commit_sha,
                committed=committed,
                elapsed_ms=(time.monotonic() - resync_started) * 1000.0,
                entities_masked_counts=ent_totals,
                permanent_strip_counts=perm_totals,
                warnings=("Partial apply preserved remaining skipped/conflicting mirror edits.",),
            )

    elapsed_ms = (time.monotonic() - started) * 1000.0
    return MirrorApplyResult(
        project_id=config.project_id,
        dry_run=dry_run,
        applied_files=tuple(applied_files),
        deleted_files=tuple(deleted_files),
        skipped_files=tuple(skipped_files),
        conflict_files=tuple(conflict_files),
        strict_blocked_files=tuple(strict_blocked_files),
        warnings=tuple(warnings),
        resync_result=resync_result,
        elapsed_ms=elapsed_ms,
    )


# ---------------------------------------------------------------------------
# macOS OS-Level Seatbelt Sandbox Builder & Runner
# ---------------------------------------------------------------------------


def _escape_seatbelt_str(value: str) -> str:
    if "\x00" in value or "\n" in value or "\r" in value:
        raise MirrorSecurityError("Seatbelt path must not contain NUL or newline characters.")
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _resolve_seatbelt_subpath(path: Path | str) -> str:
    p = Path(path)
    if not str(p).strip():
        raise MirrorSecurityError("Seatbelt path must not be empty.")
    return os.path.realpath(str(p.expanduser()))


def build_seatbelt_sandbox_profile(
    mirror_root: Path | str,
    *,
    source_root: Path | str | None = None,
    deny_paths: Sequence[Path | str] = (),
    allow_network: bool = False,
    temp_dir: Path | str | None = None,
) -> str:
    """Build a strict `(deny default)` macOS Seatbelt `(version 1)` profile isolating a command to `mirror_root`.

    In macOS Seatbelt, the **last matching rule wins**:
    1. Starts with `(deny default)` (fail-closed kernel baseline) with minimal explicit
       allowlists for process exec/fork/same-sandbox signal, self process-info, JIT
       (`dynamic-code-generation` for Node/V8), `com.apple.system.logger` Mach lookup,
       pseudo-device `file-ioctl`, and non-identifying `sysctl-read` (explicitly denying
       `kern.proc`, `kern.hostname`, `kern.nisdomainname`, and `kern.uuid`). Defense-in-depth
       explicit denies lock down `appleevent-send`, `lsopen`, `mach-lookup`, `process-info*`,
       `iokit-get-properties`, `ipc-posix-shm* ipc-sysv*`, and `network*` (default `allow_network=False`).
    2. Explicit minimal read-only + `file-map-executable` system runtime paths (`/System`,
       `/usr`, `/bin`, `/sbin`, `/Library/Frameworks`, `/Library/Apple`,
       `/Library/Developer/CommandLineTools`, `/opt/homebrew`, explicit `/private/etc`
       literals without `/etc/hosts`, explicit `/private/var/db/{timezone,dyld,xcode_select_link}`,
       `/private/var/select`), plus explicit pseudo-device read/write literals (`/dev/null`,
       `/dev/zero`, `/dev/random`, `/dev/urandom`, `/dev/tty`, `/dev/dtracehelper`,
       `/dev/autofs_nowait`, and `(subpath "/dev/fd")`, never exposing `/dev/ttys*`), allow
       macOS binaries, Python, unittest, git, and Node to run offline without exposing host
       config or user data.
    3. Explicit `(deny file-read* file-write* (subpath "..."))` rules deny `/opt/homebrew/etc`,
       `/opt/homebrew/var`, `/usr/local/etc`, and `/usr/local/var` (before the targeted
       read-only OpenSSL/CA cert allowlist), standard sensitive user directories, `source_root`,
       and `deny_paths`. `temp_dir` must be strictly disjoint from `source_root` and `deny_paths`.
    4. Minimal `file-read-metadata` on literal ancestor directories permits `getcwd()` /
       `realpath()` traversal without allowing directory listing in denied parents.
    5. Explicit `(allow file-read* file-write* (subpath "<resolved_mirror_root>"))` (and
       optional ephemeral per-exec `temp_dir`) is followed by final
       `(deny file-write-create (vnode-type SYMLINK))` and `.git`/`_live` write denies so
       sandboxed code can never create symlinks or mutate protected paths inside mirrors.
    """
    mir_path = Path(mirror_root)
    reject_symlinks(mir_path, error_cls=MirrorSecurityError, label="mirror_root")
    resolved_mirror = _resolve_seatbelt_subpath(mir_path)
    resolved_mirror_path = Path(resolved_mirror)

    resolved_temp: str | None = None
    resolved_temp_path: Path | None = None
    if temp_dir is not None:
        tmp_p = Path(temp_dir)
        reject_symlinks(tmp_p, error_cls=MirrorSecurityError, label="temp_dir")
        resolved_temp = _resolve_seatbelt_subpath(tmp_p)
        resolved_temp_path = Path(resolved_temp)

    home_dir = Path.home()
    deny_candidates: list[str] = []

    def _add_deny(raw: Path | str) -> None:
        resolved = _resolve_seatbelt_subpath(raw)
        if resolved == resolved_mirror or _is_subpath(Path(resolved), resolved_mirror_path):
            if resolved != resolved_mirror:
                return
            raise MirrorSecurityError("Cannot deny mirror_root itself inside its own Seatbelt profile.")
        if resolved not in deny_candidates:
            deny_candidates.append(resolved)

    # 1. Standard sensitive user directories (computed dynamically from Path.home()).
    for rel_dir in STANDARD_SENSITIVE_HOME_RELDIRS:
        _add_deny(home_dir / rel_dir)

    # 2. Explicit source_root if supplied.
    if source_root is not None:
        src_p = Path(source_root)
        reject_symlinks(src_p, error_cls=MirrorSecurityError, label="source_root")
        src_resolved = _resolve_seatbelt_subpath(src_p)
        src_resolved_path = Path(src_resolved)
        if _is_subpath(src_resolved_path, resolved_mirror_path):
            raise MirrorSecurityError("source_root must not reside inside mirror_root.")
        if resolved_temp_path is not None and (
            _is_subpath(resolved_temp_path, src_resolved_path)
            or _is_subpath(src_resolved_path, resolved_temp_path)
        ):
            raise MirrorSecurityError("temp_dir must be strictly disjoint from source_root.")
        _add_deny(src_resolved)

    # 3. Caller-provided deny_paths.
    for dp in deny_paths:
        dp_resolved = _resolve_seatbelt_subpath(dp)
        dp_resolved_path = Path(dp_resolved)
        if _is_subpath(dp_resolved_path, resolved_mirror_path):
            raise MirrorSecurityError(f"deny_path must not reside inside mirror_root: {dp}")
        if resolved_temp_path is not None and (
            _is_subpath(resolved_temp_path, dp_resolved_path)
            or _is_subpath(dp_resolved_path, resolved_temp_path)
        ):
            raise MirrorSecurityError(f"temp_dir must be strictly disjoint from deny_path: {dp}")
        _add_deny(dp_resolved)

    lines: list[str] = [
        "(version 1)",
        "(deny default)",
        # Minimal process execution & self-inspection primitives required by dyld/Python/Git/Node.
        "(allow process-exec)",
        "(allow process-fork)",
        "(allow signal (target same-sandbox))",
        "(allow dynamic-code-generation)",
        # Defense-in-depth explicit denies for macOS IPC, Mach services, process inspection, and SHM.
        "(deny appleevent-send)",
        "(deny lsopen)",
        "(deny mach-lookup)",
        "(allow mach-lookup\n"
        '    (global-name "com.apple.system.logger")\n'
        ")",
        "(deny process-info*)",
        "(allow process-info-pidinfo (target self))",
        "(allow process-info-setcontrol (target self))",
        "(allow process-info-dirtycontrol (target self))",
        "(allow process-info-rusage (target self))",
        "(allow sysctl-read)",
        '(deny sysctl-read (sysctl-name-prefix "kern.proc"))',
        '(deny sysctl-read (sysctl-name "kern.hostname") (sysctl-name "kern.nisdomainname") (sysctl-name "kern.uuid"))',
        "(deny iokit-get-properties)",
        "(deny ipc-posix-shm* ipc-sysv*)",
        "(allow file-ioctl\n"
        '    (literal "/dev/null")\n'
        '    (literal "/dev/zero")\n'
        '    (literal "/dev/tty")\n'
        '    (literal "/dev/dtracehelper")\n'
        ")",
    ]
    if allow_network:
        lines.append("(allow network*)")
    else:
        lines.append("(deny network*)")

    # Explicit defense-in-depth filesystem deny baseline.
    lines.append("(deny file-read* file-write*)")

    # Minimal read-only OS runtime resources required for shells, git, Python, and Node.
    # Never allow /private/etc (or /etc/hosts), /Library/Preferences, or broad /private/var/db.
    readonly_runtime_subpaths: list[str] = [
        "/System",
        "/usr",
        "/bin",
        "/sbin",
        "/Library/Frameworks",
        "/Library/Apple",
        "/Library/Developer/CommandLineTools",
        "/opt/homebrew",
        "/private/etc/ssl/certs",
        "/private/var/db/timezone",
        "/private/var/db/dyld",
        "/private/var/select",
    ]
    # Also allow the active Python interpreter prefix read-only if installed outside standard system roots
    # (never if inside source_root or deny_candidates).
    home_resolved = Path(os.path.realpath(str(home_dir)))
    for py_prefix in (sys.base_prefix, sys.prefix):
        if py_prefix:
            py_real = os.path.realpath(py_prefix)
            if (
                py_real not in readonly_runtime_subpaths
                and not _is_subpath(Path(py_real), home_resolved)
                and not any(py_real == d or _is_subpath(Path(py_real), Path(d)) for d in deny_candidates)
            ):
                readonly_runtime_subpaths.append(py_real)

    readonly_runtime_literals: list[str] = [
        "/private/etc/ssl/cert.pem",
        "/private/etc/localtime",
        "/private/etc/protocols",
        "/private/etc/services",
        "/private/var/db/xcode_select_link",
        "/",
        "/etc",
        "/var",
        "/tmp",
        "/dev/null",
        "/dev/zero",
        "/dev/random",
        "/dev/urandom",
        "/dev/tty",
        "/dev/dtracehelper",
        "/dev/autofs_nowait",
    ]
    if allow_network:
        readonly_runtime_literals.append("/private/etc/resolv.conf")

    readonly_runtime_metadata_literals: tuple[str, ...] = (
        "/private",
        "/private/etc",
        "/private/var",
        "/private/var/db",
        "/private/tmp",
        "/Library",
        "/opt",
        "/dev",
    )

    lines.append("(allow file-map-executable")
    for rt_path in readonly_runtime_subpaths:
        lines.append(f'    (subpath "{_escape_seatbelt_str(rt_path)}")')
    lines.append(")")
    lines.append("(allow file-read*")
    for rt_path in readonly_runtime_subpaths:
        lines.append(f'    (subpath "{_escape_seatbelt_str(rt_path)}")')
    lines.append('    (subpath "/dev/fd")')
    for lit_path in readonly_runtime_literals:
        lines.append(f'    (literal "{_escape_seatbelt_str(lit_path)}")')
    lines.append(")")
    lines.append("(allow file-read-metadata")
    for meta_path in readonly_runtime_metadata_literals:
        lines.append(f'    (literal "{_escape_seatbelt_str(meta_path)}")')
    lines.append(")")

    # Explicitly deny Homebrew and /usr/local config/state subdirectories after allowing
    # /opt/homebrew and /usr, allowing ONLY read-only OpenSSL/CA runtime config needed by Python/Node.
    lines.append(
        "(deny file-read* file-write*\n"
        '    (subpath "/opt/homebrew/etc")\n'
        '    (subpath "/opt/homebrew/var")\n'
        '    (subpath "/usr/local/etc")\n'
        '    (subpath "/usr/local/var")\n'
        ")"
    )
    lines.append(
        "(allow file-read*\n"
        '    (regex #"^/(opt/homebrew|usr/local)/etc/openssl@[0-9]+/")\n'
        '    (subpath "/opt/homebrew/etc/ca-certificates")\n'
        '    (subpath "/usr/local/etc/ca-certificates")\n'
        ")"
    )

    # Allow writes strictly to standard Unix pseudo-devices (no host filesystem writes).
    lines.append(
        "(allow file-write*\n"
        '    (literal "/dev/null")\n'
        '    (literal "/dev/zero")\n'
        '    (literal "/dev/tty")\n'
        '    (literal "/dev/dtracehelper")\n'
        '    (subpath "/dev/fd")\n'
        ")"
    )

    # Explicit defense-in-depth denies for sensitive home directories, source_root, and deny_paths.
    for dpath in deny_candidates:
        escaped = _escape_seatbelt_str(dpath)
        lines.append(f'(deny file-read* file-write* (subpath "{escaped}"))')

    # Allow metadata-only stat traversal on exact literal parent prefixes of mirror_root (and temp_dir)
    # so `getcwd()`/`realpath()` succeed when mirror_root lives under a denied parent like `~/.local/state`.
    ancestors: list[str] = []
    for base_p in (resolved_mirror_path, resolved_temp_path):
        if base_p is None:
            continue
        for anc in reversed(base_p.parents):
            anc_s = str(anc)
            if anc_s and anc_s not in ancestors:
                ancestors.append(anc_s)
    if ancestors:
        lines.append("(allow file-read-metadata")
        for anc_s in ancestors:
            lines.append(f'    (literal "{_escape_seatbelt_str(anc_s)}")')
        lines.append(")")

    # Allow read+write strictly scoped to mirror_root (and optional ephemeral per-exec temp_dir).
    escaped_mirror = _escape_seatbelt_str(resolved_mirror)
    lines.append(f'(allow file-read* file-write* (subpath "{escaped_mirror}"))')
    if resolved_temp is not None:
        escaped_temp = _escape_seatbelt_str(resolved_temp)
        lines.append(f'(allow file-read* file-write* (subpath "{escaped_temp}"))')

    # LAST RULES (Seatbelt last-match-wins):
    # 1. Block symlink creation everywhere (including inside mirror_root / temp_dir) at kernel level (EPERM).
    lines.append("(deny file-write-create (vnode-type SYMLINK))")

    # 2. Never allow sandboxed commands to write, unlink, rename, or modify metadata under
    # `<mirror_root>/.git` (prevents tampering with `.git/hooks` or `.git/config`) or
    # read-only `<mirror_root>/_live` snapshots.
    escaped_git = _escape_seatbelt_str(os.path.join(resolved_mirror, ".git"))
    escaped_live = _escape_seatbelt_str(os.path.join(resolved_mirror, LIVE_DIR_PREFIX))
    lines.append(
        "(deny file-write*\n"
        f'    (literal "{escaped_git}")\n'
        f'    (subpath "{escaped_git}")\n'
        f'    (literal "{escaped_live}")\n'
        f'    (subpath "{escaped_live}")\n'
        ")"
    )
    return "\n".join(lines) + "\n"


def _filter_safe_sandbox_path(raw_path: str | None) -> str:
    """Keep only allowlisted system/Homebrew bin directories; never inherit user-home PATH segments."""
    if not raw_path:
        return _SANDBOX_DEFAULT_PATH
    kept: list[str] = []
    seen: set[str] = set()
    for seg in raw_path.split(os.pathsep):
        norm = seg.strip().rstrip("/")
        if not norm:
            continue
        if norm in _SANDBOX_ALLOWED_PATH_DIRS and norm not in seen:
            seen.add(norm)
            kept.append(norm)
    return os.pathsep.join(kept) if kept else _SANDBOX_DEFAULT_PATH


def _build_scrubbed_sandbox_env(
    extra_env: Mapping[str, str] | None = None,
    *,
    temp_dir: Path | str | None = None,
) -> dict[str, str]:
    """Construct a minimal scrubbed environment without host HOME/TMPDIR, user PATH entries, or credentials."""
    scrubbed: dict[str, str] = {}
    for key in _SANDBOX_SAFE_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            scrubbed[key] = val
    scrubbed["PATH"] = _filter_safe_sandbox_path(os.environ.get("PATH"))

    # Never leak real host HOME or per-user TMPDIR into sandboxed processes.
    scrubbed["HOME"] = "/var/empty"
    scrubbed["TMPDIR"] = str(temp_dir) if temp_dir is not None else "/var/empty"
    scrubbed["PYTHONNOUSERSITE"] = "1"
    scrubbed["PYTHONDONTWRITEBYTECODE"] = "1"

    if extra_env:
        for k, v in extra_env.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise ContractValidationError("Sandbox env keys and values must be strings.")
            if "\x00" in k or "\x00" in v or "=" in k or not k:
                raise MirrorSecurityError(f"Invalid sandbox environment variable key/value: {k!r}")
            scrubbed[k] = v
    return scrubbed


def _unquote_deep_sandbox(value: str, *, max_rounds: int = 4) -> str:
    cur = value
    for _ in range(max_rounds):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def validate_sandbox_exec_argv(
    raw_argv: Any,
    *,
    mirror_root: Path | None = None,
    allow_current_python_executable: bool = False,
) -> tuple[tuple[str, ...] | None, str]:
    """Validate ``sandbox_exec`` argv strictly (never ``shell=True``, no protected/external paths)."""
    if isinstance(raw_argv, (str, bytes, bytearray)):
        return None, "argv must be a list of non-empty strings (shell command strings are forbidden)."
    if not isinstance(raw_argv, (list, tuple)) or not raw_argv:
        return None, "argv must be a non-empty list of strings."
    if len(raw_argv) > MAX_SANDBOX_EXEC_ARGS:
        return None, f"argv exceeds maximum argument count ({MAX_SANDBOX_EXEC_ARGS})."

    argv: list[str] = []
    total_chars = 0
    mir_resolved = mirror_root.resolve() if mirror_root is not None else None
    cur_py_variants: set[str] = set()
    if allow_current_python_executable and sys.executable:
        cur_py_variants.add(sys.executable)
        try:
            cur_py_variants.add(os.path.realpath(sys.executable))
        except OSError:
            pass

    for idx, item in enumerate(raw_argv):
        if not isinstance(item, str):
            return None, "Every argv element must be a string."
        if "\x00" in item:
            return None, "argv must not contain NUL bytes."
        if not item or not item.strip():
            return None, "argv must not contain empty arguments."
        is_exact_cur_python = idx == 0 and item in cur_py_variants
        if idx == 0:
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in item):
                return None, "argv[0] must not contain control characters."
            if item.strip().startswith("-"):
                return None, "argv[0] must be an executable name or relative script, not a flag."
            exe_basename = item.strip().replace("\\", "/").rsplit("/", 1)[-1].lower()
            if exe_basename in SANDBOX_EXEC_DENIED_COMMANDS:
                return None, f"argv[0] executable '{exe_basename}' is blocked by sandbox_exec security policy."

        total_chars += len(item)
        if total_chars > MAX_SANDBOX_EXEC_TOTAL_CHARS:
            return None, f"argv exceeds maximum total character length ({MAX_SANDBOX_EXEC_TOTAL_CHARS})."

        if not is_exact_cur_python:
            norm = item.replace("\\", "/")
            unq = _unquote_deep_sandbox(norm)
            for variant in (item, norm, unq):
                if _SANDBOX_EXEC_PROTECTED_REF_RE.search(variant):
                    return None, "argv must not reference protected paths (.git, _live, or .agents)."
                if _SANDBOX_EXEC_PARENT_TRAVERSAL_RE.search(variant):
                    return None, "argv must not contain parent directory traversal ('..')."
                stripped_v = variant.strip()
                if (
                    stripped_v.startswith(("/", "\\", "~"))
                    or _SANDBOX_EXEC_FLAG_OUTSIDE_PATH_RE.search(variant)
                    or _SANDBOX_EXEC_TILDE_REF_RE.search(variant)
                    or _SANDBOX_EXEC_WIN_DRIVE_RE.search(variant)
                    or _POSIX_PATH_RE.search(variant)
                    or _TILDE_PATH_RE.search(variant)
                    or _FILE_URI_RE.search(variant)
                    or _WINDOWS_PATH_RE.search(variant)
                ):
                    return None, "argv must not pass absolute, home-relative, or outside-mirror paths."

            # If a mirror is mounted and the arg (or flag RHS) looks like a relative path inside it,
            # reject symlinks or resolved paths escaping the mirror.
            if mirror_root is not None and mir_resolved is not None and len(item) <= 256:
                path_cands: list[str] = []
                if not item.startswith("-") and not any(ch.isspace() for ch in item):
                    path_cands.append(norm)
                elif item.startswith("-") and "=" in item:
                    rhs = norm.split("=", 1)[1].strip()
                    if rhs and not any(ch.isspace() for ch in rhs):
                        path_cands.append(rhs)
                for cand_norm in path_cands:
                    parts = [p for p in cand_norm.split("/") if p and p != "."]
                    cur = mirror_root
                    for part in parts:
                        cur = cur / part
                        try:
                            st = os.lstat(cur)
                        except OSError:
                            break
                        if stat.S_ISLNK(st.st_mode):
                            return None, "argv must not reference symlink paths inside the workspace."
                    try:
                        cand_res = (mirror_root / cand_norm).resolve()
                    except OSError:
                        cand_res = None
                    if (
                        cand_res is not None
                        and cand_res != mir_resolved
                        and not str(cand_res).startswith(str(mir_resolved) + os.sep)
                    ):
                        return None, "argv path escapes the mounted mirror."

        argv.append(item)

    return tuple(argv), ""


def list_mirror_symlinks(mirror_root: Path) -> frozenset[str]:
    """Return relative POSIX paths of any existing symlinks inside ``mirror_root`` without following links."""
    if not mirror_root.exists() or not mirror_root.is_dir():
        return frozenset()
    reject_symlinks(mirror_root, error_cls=MirrorSecurityError, label="mirror_root")
    found: set[str] = set()
    if hasattr(os, "fwalk"):
        for cur, dirs, files, dirfd in os.fwalk(mirror_root, follow_symlinks=False):
            cur_path = Path(cur)
            keep_dirs: list[str] = []
            for dname in dirs:
                try:
                    st = os.lstat(dname, dir_fd=dirfd)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    found.add((cur_path / dname).relative_to(mirror_root).as_posix())
                else:
                    keep_dirs.append(dname)
            dirs[:] = keep_dirs
            for fname in files:
                try:
                    st = os.lstat(fname, dir_fd=dirfd)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    found.add((cur_path / fname).relative_to(mirror_root).as_posix())
    else:
        for cur, dirs, files in os.walk(mirror_root, followlinks=False):
            cur_path = Path(cur)
            keep_dirs = []
            for dname in dirs:
                dpath = cur_path / dname
                try:
                    st = os.lstat(dpath)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    found.add(dpath.relative_to(mirror_root).as_posix())
                else:
                    keep_dirs.append(dname)
            dirs[:] = keep_dirs
            for fname in files:
                fpath = cur_path / fname
                try:
                    st = os.lstat(fpath)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    found.add(fpath.relative_to(mirror_root).as_posix())
    return frozenset(found)


def _unlink_symlink_nofollow(target: Path, *, mirror_root: Path | None = None) -> None:
    """Safely unlink a symlink leaf via stepwise ``dir_fd`` + ``O_NOFOLLOW`` (zero intermediate-dir TOCTOU)."""
    if mirror_root is not None:
        reject_symlinks(mirror_root, error_cls=MirrorSecurityError, label="mirror_root")
        mir_real = Path(os.path.realpath(str(mirror_root)))
        parent_real = Path(os.path.realpath(str(target.parent)))
        if parent_real != mir_real and not _is_subpath(parent_real, mir_real):
            raise MirrorSecurityError(f"Refusing symlink unlink outside mirror_root: {target}")
    pfd, leaf_name = open_parent_dir_nofollow(
        target,
        create_missing=False,
        error_cls=MirrorSecurityError,
        label="mirror symlink parent",
        allow_leaf_symlink=True,
    )
    try:
        st = os.lstat(leaf_name, dir_fd=pfd)
        if stat.S_ISLNK(st.st_mode):
            os.unlink(leaf_name, dir_fd=pfd)
    finally:
        os.close(pfd)


def cleanup_mirror_symlinks(
    mirror_root: Path,
    *,
    ignore_relpaths: frozenset[str] = frozenset(),
) -> tuple[str, ...]:
    """Scan ``mirror_root`` for newly created symlinks, unlink them safely (``O_NOFOLLOW``), and return their relpaths.

    Raises ``MirrorSecurityError`` if any newly created symlink cannot be unlinked.
    """
    if not mirror_root.exists() or not mirror_root.is_dir():
        return ()
    removed: list[str] = []
    failed: list[str] = []
    for rel in sorted(list_mirror_symlinks(mirror_root)):
        if rel in ignore_relpaths:
            continue
        target = mirror_root / rel
        try:
            _unlink_symlink_nofollow(target, mirror_root=mirror_root)
            removed.append(rel)
        except FileNotFoundError:
            removed.append(rel)
        except (OSError, MirrorSecurityError) as exc:
            failed.append(f"{rel} ({type(exc).__name__})")
    if failed:
        raise MirrorSecurityError(
            f"Failed to remove newly created mirror symlink(s): {', '.join(failed)}"
        )
    return tuple(removed)


def run_in_masked_sandbox(
    cmd: Sequence[str],
    *,
    config: ProjectMirrorConfig,
    deny_paths: Sequence[Path | str] = (),
    timeout_s: float = 60.0,
    env: Mapping[str, str] | None = None,
    allow_network: bool = False,
) -> SandboxRunResult:
    """Execute `cmd` inside macOS `sandbox-exec` restricted to `config.mirror_root`."""
    if isinstance(cmd, (str, bytes)) or not isinstance(cmd, Sequence) or not cmd:
        raise ContractValidationError("cmd must be a non-empty sequence of string arguments.")
    argv = tuple(str(arg) for arg in cmd)
    if any(not arg or "\x00" in arg for arg in argv):
        raise ContractValidationError("cmd arguments must be non-empty strings without NUL bytes.")
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or not math.isfinite(float(timeout_s)) or float(timeout_s) <= 0.0:
        raise ContractValidationError("timeout_s must be a finite positive number.")

    _validate_config_roots(config, require_source_exists=False)
    if not config.mirror_root.exists() or not config.mirror_root.is_dir():
        raise MirrorSecurityError(f"mirror_root does not exist or is not a directory: {config.mirror_root}")

    sandbox_bin = shutil.which("sandbox-exec") or ("/usr/bin/sandbox-exec" if os.path.isfile("/usr/bin/sandbox-exec") else None)
    if sys.platform != "darwin" or not sandbox_bin:
        raise MirrorSecurityError(
            "macOS Seatbelt `sandbox-exec` is unavailable on this platform; refusing to run unsandboxed."
        )

    # Dedicated ephemeral per-exec 0700 tmpdir (never leaks real host per-user $TMPDIR).
    tmp_parent = "/private/tmp" if os.path.isdir("/private/tmp") else None
    ephemeral_tmp = os.path.realpath(tempfile.mkdtemp(prefix="apk-sb-tmp-", dir=tmp_parent))

    try:
        profile = build_seatbelt_sandbox_profile(
            config.mirror_root,
            source_root=config.source_root,
            deny_paths=(config.state_dir, *deny_paths),
            allow_network=allow_network,
            temp_dir=ephemeral_tmp,
        )
        sandbox_env = _build_scrubbed_sandbox_env(env, temp_dir=ephemeral_tmp)
        resolved_cwd = _resolve_seatbelt_subpath(config.mirror_root)

        started = time.monotonic()
        try:
            proc = subprocess.run(
                [sandbox_bin, "-p", profile, "--", *argv],
                cwd=resolved_cwd,
                env=sandbox_env,
                shell=False,
                capture_output=True,
                text=True,
                timeout=float(timeout_s),
                check=False,
            )
            elapsed_ms = (time.monotonic() - started) * 1000.0
            return SandboxRunResult(
                returncode=proc.returncode,
                stdout=proc.stdout or "",
                stderr=proc.stderr or "",
                timed_out=False,
                elapsed_ms=elapsed_ms,
                sandbox_profile=profile,
                command=argv,
            )
        except subprocess.TimeoutExpired as exc:
            elapsed_ms = (time.monotonic() - started) * 1000.0
            out_str = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err_str = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            return SandboxRunResult(
                returncode=-1,
                stdout=out_str,
                stderr=err_str,
                timed_out=True,
                elapsed_ms=elapsed_ms,
                sandbox_profile=profile,
                command=argv,
            )
    finally:
        shutil.rmtree(ephemeral_tmp, ignore_errors=True)


# ---------------------------------------------------------------------------
# Standard Portable Repo / Vault Onboarding Routine & Project Registry
# ---------------------------------------------------------------------------

_CODE_REPO_MARKERS: frozenset[str] = frozenset({
    "pyproject.toml",
    "setup.py",
    "package.json",
    "Cargo.toml",
    "go.mod",
    "Gemfile",
    "pom.xml",
    "build.gradle",
    "CMakeLists.txt",
    "Makefile",
})
_MARKDOWN_EXTS: frozenset[str] = frozenset({".md", ".markdown", ".txt", ".org", ".rst"})


def derive_safe_project_id(source_root: Path | str) -> str:
    """Derive a clean safe mirror `project_id` (`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`) from a path."""
    name = Path(source_root).expanduser().resolve().name or "project"
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", name.strip().lower()).strip("._-")
    if not slug or not slug[0].isalnum():
        slug = f"proj-{slug}" if slug else "project"
    return slug[:64]


def detect_mirror_profile(source_root: Path | str) -> MirrorProfile:
    """Auto-detect whether `source_root` is an Obsidian/notes `'vault'` or a `'code'` repository."""
    root = Path(source_root).expanduser()
    reject_symlinks(root, error_cls=MirrorSecurityError, label="source_root")
    if not root.is_dir():
        raise ContractValidationError(f"source_root is not an existing directory: {root}")

    if (root / ".obsidian").is_dir():
        return "vault"

    has_code_marker = any((root / marker).is_file() for marker in _CODE_REPO_MARKERS)
    discovered, _ = _discover_source_files(root)
    if not discovered:
        return "code" if has_code_marker else "vault"

    md_count = sum(1 for rel, _, _ in discovered if Path(rel).suffix.lower() in _MARKDOWN_EXTS)
    md_ratio = md_count / max(1, len(discovered))
    if md_ratio >= 0.65 and not has_code_marker:
        return "vault"
    return "code"


@dataclass(frozen=True)
class MirrorProjectEntry:
    """Metadata-only registry record for one onboarded masked mirror project."""

    project_id: str
    source_root: str
    mirror_root: str
    state_dir: str
    profile: MirrorProfile
    mode: MirrorMode = "persistent"
    exclude_strict: bool = True
    custom_strip_terms: tuple[str, ...] = ()
    onboarded_at: str = ""
    last_sync_at: str = ""
    last_commit_sha: str | None = None
    files_synced: int = 0
    strict_excluded_count: int = 0
    blocked_files_count: int = 0
    inherit_workspace_rules: bool = True
    seed_entities: bool = True

    def to_config(self) -> ProjectMirrorConfig:
        return ProjectMirrorConfig(
            project_id=self.project_id,
            source_root=Path(self.source_root),
            mirror_root=Path(self.mirror_root),
            state_dir=Path(self.state_dir),
            profile=self.profile,
            mode=self.mode,
            exclude_strict=self.exclude_strict,
            custom_strip_terms=self.custom_strip_terms,
            inherit_workspace_rules=self.inherit_workspace_rules,
            seed_entities=self.seed_entities,
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "project_id": self.project_id,
            "source_root": self.source_root,
            "mirror_root": self.mirror_root,
            "state_dir": self.state_dir,
            "profile": self.profile,
            "mode": self.mode,
            "exclude_strict": self.exclude_strict,
            "inherit_workspace_rules": self.inherit_workspace_rules,
            "seed_entities": self.seed_entities,
            "custom_strip_terms_count": len(self.custom_strip_terms),
            "onboarded_at": self.onboarded_at,
            "last_sync_at": self.last_sync_at,
            "last_commit_sha": self.last_commit_sha,
            "files_synced": self.files_synced,
            "strict_excluded_count": self.strict_excluded_count,
            "blocked_files_count": self.blocked_files_count,
        }
        if self.state_dir:
            try:
                sp = read_mirror_sync_progress(Path(self.state_dir))
            except (MirrorSecurityError, OSError):
                sp = None
            if sp is not None:
                out["sync_progress"] = sp
        return out


class MirrorProjectRegistry:
    """Persistent `0600` registry of onboarded customer repos/vaults under `<mirrors_root>/projects.json`."""

    FILENAME = "projects.json"

    def __init__(self, mirrors_root: Path | str) -> None:
        self.mirrors_root = Path(mirrors_root).expanduser()
        reject_symlinks(self.mirrors_root, error_cls=MirrorSecurityError, label="mirrors_root")
        self._entries: dict[str, MirrorProjectEntry] = {}

    @property
    def registry_path(self) -> Path:
        return self.mirrors_root / self.FILENAME

    def get(self, project_id: str) -> MirrorProjectEntry | None:
        return self._entries.get(str(project_id or "").strip())

    def list_entries(self) -> tuple[MirrorProjectEntry, ...]:
        return tuple(self._entries[k] for k in sorted(self._entries.keys()))

    def remove(self, project_id: str) -> bool:
        return self._entries.pop(str(project_id or "").strip(), None) is not None

    def upsert(
        self,
        config: ProjectMirrorConfig,
        sync_result: MirrorSyncResult | None = None,
    ) -> MirrorProjectEntry:
        now = utc_now_iso()
        prev = self._entries.get(config.project_id)
        entry = MirrorProjectEntry(
            project_id=config.project_id,
            source_root=str(config.source_root),
            mirror_root=str(config.mirror_root),
            state_dir=str(config.state_dir),
            profile=config.profile,
            mode=config.mode,
            exclude_strict=config.exclude_strict,
            custom_strip_terms=tuple(config.custom_strip_terms),
            onboarded_at=(prev.onboarded_at if prev and prev.onboarded_at else now),
            last_sync_at=(now if sync_result is not None else (prev.last_sync_at if prev else "")),
            last_commit_sha=(
                sync_result.commit_sha
                if sync_result is not None
                else (prev.last_commit_sha if prev else None)
            ),
            files_synced=(
                (sync_result.synced_files + sync_result.unchanged_files)
                if sync_result is not None
                else (prev.files_synced if prev else 0)
            ),
            strict_excluded_count=(
                sync_result.strict_excluded_count
                if sync_result is not None
                else (prev.strict_excluded_count if prev else 0)
            ),
            blocked_files_count=(
                len(sync_result.blocked_files)
                if sync_result is not None
                else (prev.blocked_files_count if prev else 0)
            ),
            inherit_workspace_rules=bool(config.inherit_workspace_rules),
            seed_entities=bool(config.seed_entities),
        )
        self._entries[config.project_id] = entry
        return entry

    def save(self) -> Path:
        payload = {
            "schema_version": MIRROR_REGISTRY_SCHEMA_VERSION,
            "updated_at": utc_now_iso(),
            "projects": {
                pid: {
                    "project_id": e.project_id,
                    "source_root": e.source_root,
                    "mirror_root": e.mirror_root,
                    "state_dir": e.state_dir,
                    "profile": e.profile,
                    "mode": e.mode,
                    "exclude_strict": e.exclude_strict,
                    "custom_strip_terms": list(e.custom_strip_terms),
                    "onboarded_at": e.onboarded_at,
                    "last_sync_at": e.last_sync_at,
                    "last_commit_sha": e.last_commit_sha,
                    "files_synced": e.files_synced,
                    "strict_excluded_count": e.strict_excluded_count,
                    "blocked_files_count": e.blocked_files_count,
                    "inherit_workspace_rules": e.inherit_workspace_rules,
                    "seed_entities": e.seed_entities,
                }
                for pid, e in sorted(self._entries.items())
            },
        }
        raw = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
        _atomic_write_nofollow(
            self.registry_path,
            raw,
            file_mode=0o600,
            dir_mode=0o700,
            label="projects.json",
        )
        return self.registry_path

    @classmethod
    def load_or_create(cls, mirrors_root: Path | str) -> MirrorProjectRegistry:
        reg = cls(mirrors_root)
        target = reg.registry_path
        try:
            os.lstat(target)
            exists = True
        except FileNotFoundError:
            exists = False
        if not exists:
            return reg
        raw = _read_regular_file_nofollow(target, label="projects.json")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise MirrorConflictError(f"Corrupted mirror projects.json: {exc}") from exc
        if not isinstance(data, dict) or data.get("schema_version") != MIRROR_REGISTRY_SCHEMA_VERSION:
            raise MirrorConflictError("Unsupported mirror registry schema_version.")
        projects = data.get("projects") or {}
        if not isinstance(projects, Mapping):
            raise MirrorConflictError("Invalid projects map in mirror registry.")
        for pid, item in projects.items():
            if not isinstance(item, Mapping):
                continue
            prof = str(item.get("profile") or "code")
            if prof not in ("vault", "code"):
                prof = "code"
            mode_v = str(item.get("mode") or "persistent")
            if mode_v not in ("persistent", "ephemeral"):
                mode_v = "persistent"
            reg._entries[str(pid)] = MirrorProjectEntry(
                project_id=str(item.get("project_id") or pid),
                source_root=str(item.get("source_root") or ""),
                mirror_root=str(item.get("mirror_root") or ""),
                state_dir=str(item.get("state_dir") or ""),
                profile=prof,  # type: ignore[arg-type]
                mode=mode_v,  # type: ignore[arg-type]
                exclude_strict=bool(item.get("exclude_strict", True)),
                custom_strip_terms=tuple(str(t) for t in (item.get("custom_strip_terms") or ()) if str(t).strip()),
                onboarded_at=str(item.get("onboarded_at") or ""),
                last_sync_at=str(item.get("last_sync_at") or ""),
                last_commit_sha=str(item["last_commit_sha"]) if item.get("last_commit_sha") else None,
                files_synced=int(item.get("files_synced", 0) or 0),
                strict_excluded_count=int(item.get("strict_excluded_count", 0) or 0),
                blocked_files_count=int(item.get("blocked_files_count", 0) or 0),
                inherit_workspace_rules=bool(item.get("inherit_workspace_rules", True)),
                seed_entities=bool(item.get("seed_entities", True)),
            )
        return reg


@dataclass(frozen=True)
class MirrorOnboardReport:
    """Result of running the standard portable repo/vault onboarding routine."""

    entry: MirrorProjectEntry
    sync_result: MirrorSyncResult
    profile_auto_detected: bool
    sandbox_verified: bool
    sandbox_note: str
    registry_path: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "project": self.entry.to_dict(),
            "sync": self.sync_result.to_dict(),
            "profile_auto_detected": self.profile_auto_detected,
            "sandbox_verified": self.sandbox_verified,
            "sandbox_note": self.sandbox_note,
            "registry_path": self.registry_path,
        }

    def format_markdown(self) -> str:
        s = self.sync_result
        ent_summary = ", ".join(f"{k}={v}" for k, v in sorted(s.entities_masked_counts.items())) or "none"
        perm_summary = ", ".join(f"{k}={v}" for k, v in sorted(s.permanent_strip_counts.items())) or "none"
        lines = [
            f"### Masked Mirror Onboarded: `{self.entry.project_id}`",
            f"- Profile: `{self.entry.profile}` ({'auto-detected' if self.profile_auto_detected else 'explicit'}) | Mode: `{self.entry.mode}`",
            f"- Mirror worktree: `{self.entry.mirror_root}`",
            f"- Private key store (`0600`): `{self.entry.state_dir}`",
            f"- Files: scanned={s.scanned_files}, synced={s.synced_files}, unchanged={s.unchanged_files}, strict_excluded={s.strict_excluded_count}, blocked={len(s.blocked_files)} ({s.elapsed_ms:.0f} ms)",
            f"- Reversibly masked: {ent_summary}",
            f"- Permanently stripped (Hard Safety Floor): {perm_summary}",
            f"- OS Seatbelt sandbox probe: {'VERIFIED' if self.sandbox_verified else 'SKIPPED/UNAVAILABLE'} ({self.sandbox_note})",
        ]
        return "\n".join(lines)


def onboard_project_mirror(
    source_root: Path | str,
    *,
    mirrors_root: Path | str,
    project_id: str | None = None,
    profile: MirrorProfile | Literal["auto"] = "auto",
    mode: MirrorMode = "persistent",
    exclude_strict: bool = True,
    strict_allowlist: Sequence[str] = (),
    strict_additions: Sequence[str] = (),
    custom_strip_terms: Sequence[str] = (),
    disabled_mask_labels: Sequence[str] = (),
    permanent_strip_labels: Sequence[str] = (),
    extra_exclude_globs: Sequence[str] = (),
    live_files: Mapping[str, str] | None = None,
    verify_sandbox: bool = True,
    encrypt_at_rest: bool = False,
    keystore: MirrorKeyStore | None = None,
    aead_cls: Any | None = None,
    seed_entities: bool = True,
    extra_known_names: Iterable[str] = (),
    extra_known_orgs: Iterable[str] = (),
    learned_person_names: Sequence[str] | None = None,
    progress_callback: Callable[[dict[str, Any]], None] | None = None,
) -> MirrorOnboardReport:
    """Standard one-step onboarding routine to wrap any local repo or Obsidian vault in a masked mirror."""
    src_path = Path(source_root).expanduser()
    reject_symlinks(src_path, error_cls=MirrorSecurityError, label="source_root")
    if not src_path.is_dir():
        raise ContractValidationError(f"source_root is not an existing directory: {src_path}")

    base = Path(mirrors_root).expanduser()
    reject_symlinks(base, error_cls=MirrorSecurityError, label="mirrors_root")

    pid = (project_id.strip() if isinstance(project_id, str) and project_id.strip() else derive_safe_project_id(src_path))
    auto_detected = profile == "auto"
    resolved_profile: MirrorProfile = detect_mirror_profile(src_path) if auto_detected else profile

    cfg = ProjectMirrorConfig(
        project_id=pid,
        source_root=src_path.resolve(),
        mirror_root=base / "worktrees" / pid,
        state_dir=base / "state" / pid,
        profile=resolved_profile,
        mode=mode,
        exclude_strict=bool(exclude_strict),
        strict_allowlist=tuple(strict_allowlist),
        strict_additions=tuple(strict_additions),
        custom_strip_terms=tuple(custom_strip_terms),
        disabled_mask_labels=tuple(disabled_mask_labels),
        permanent_strip_labels=tuple(permanent_strip_labels),
        extra_exclude_globs=tuple(extra_exclude_globs),
        seed_entities=bool(seed_entities),
    )

    sync_res = sync_project_mirror(
        cfg,
        force_full=False,
        live_files=live_files,
        encrypt_at_rest=encrypt_at_rest,
        keystore=keystore,
        aead_cls=aead_cls,
        seed_entities=bool(seed_entities),
        extra_known_names=extra_known_names,
        extra_known_orgs=extra_known_orgs,
        learned_person_names=learned_person_names,
        progress_callback=progress_callback,
    )

    sandbox_verified = False
    sandbox_note = "disabled by caller"
    if verify_sandbox:
        if sys.platform == "darwin" and (shutil.which("sandbox-exec") or os.path.isfile("/usr/bin/sandbox-exec")):
            probe = run_in_masked_sandbox(
                [
                    "/bin/sh",
                    "-c",
                    'ls -1 >/dev/null 2>&1 && ! ls "$1" >/dev/null 2>&1 && ! ls "$2" >/dev/null 2>&1',
                    "_",
                    str(cfg.source_root),
                    str(cfg.state_dir),
                ],
                config=cfg,
                timeout_s=15.0,
                allow_network=False,
            )
            sandbox_verified = probe.returncode == 0 and not probe.timed_out
            sandbox_note = (
                "mirror readable; source_root and state_dir denied by OS Seatbelt"
                if sandbox_verified
                else f"seatbelt probe returned rc={probe.returncode}"
            )
        else:
            sandbox_note = "macOS sandbox-exec unavailable on this platform"

    reg = MirrorProjectRegistry.load_or_create(base)
    entry = reg.upsert(cfg, sync_res)
    reg_path = reg.save()

    return MirrorOnboardReport(
        entry=entry,
        sync_result=sync_res,
        profile_auto_detected=auto_detected,
        sandbox_verified=sandbox_verified,
        sandbox_note=sandbox_note,
        registry_path=str(reg_path),
    )


# ---------------------------------------------------------------------------
# Portable Copy-on-Write Mirror Clones & Per-Thread Staged Proposal Store
# ---------------------------------------------------------------------------


def _list_mirror_special_files(root: Path) -> frozenset[str]:
    """Return relative POSIX paths of non-regular, non-directory, non-symlink entries (FIFOs, sockets, devices)."""
    if not root.exists() or not root.is_dir():
        return frozenset()
    reject_symlinks(root, error_cls=MirrorSecurityError, label="mirror_root")
    found: set[str] = set()
    if hasattr(os, "fwalk"):
        for cur, dirs, files, dirfd in os.fwalk(root, follow_symlinks=False):
            cur_path = Path(cur)
            keep_dirs: list[str] = []
            for dname in dirs:
                try:
                    st = os.lstat(dname, dir_fd=dirfd)
                except OSError:
                    continue
                if stat.S_ISDIR(st.st_mode):
                    keep_dirs.append(dname)
                elif not stat.S_ISLNK(st.st_mode) and not stat.S_ISREG(st.st_mode):
                    found.add((cur_path / dname).relative_to(root).as_posix())
            dirs[:] = keep_dirs
            for fname in files:
                try:
                    st = os.lstat(fname, dir_fd=dirfd)
                except OSError:
                    continue
                if (
                    not stat.S_ISREG(st.st_mode)
                    and not stat.S_ISDIR(st.st_mode)
                    and not stat.S_ISLNK(st.st_mode)
                ):
                    found.add((cur_path / fname).relative_to(root).as_posix())
    else:
        for cur, dirs, files in os.walk(root, followlinks=False):
            cur_path = Path(cur)
            keep_dirs = []
            for dname in dirs:
                dpath = cur_path / dname
                try:
                    st = os.lstat(dpath)
                except OSError:
                    continue
                if stat.S_ISDIR(st.st_mode):
                    keep_dirs.append(dname)
                elif not stat.S_ISLNK(st.st_mode) and not stat.S_ISREG(st.st_mode):
                    found.add(dpath.relative_to(root).as_posix())
            dirs[:] = keep_dirs
            for fname in files:
                fpath = cur_path / fname
                try:
                    st = os.lstat(fpath)
                except OSError:
                    continue
                if (
                    not stat.S_ISREG(st.st_mode)
                    and not stat.S_ISDIR(st.st_mode)
                    and not stat.S_ISLNK(st.st_mode)
                ):
                    found.add(fpath.relative_to(root).as_posix())
    return frozenset(found)


def _validate_clone_prefix(prefix: str) -> str:
    """Validate a CoW clone directory prefix; reject leading dashes, separators, traversal, and control chars."""
    if not isinstance(prefix, str) or not prefix:
        raise MirrorSecurityError("Clone prefix must be a non-empty string.")
    if prefix.startswith("-"):
        raise MirrorSecurityError(f"Unsafe clone prefix rejected: {prefix!r}")
    if any(ch in prefix for ch in ("/", "\\", "\x00")) or ".." in prefix:
        raise MirrorSecurityError(f"Unsafe clone prefix rejected: {prefix!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in prefix):
        raise MirrorSecurityError("Control characters in clone prefix are not permitted.")
    if prefix in (".", "..") or len(prefix) > 64:
        raise MirrorSecurityError(f"Invalid clone prefix: {prefix!r}")
    return prefix


def _rmtree_dir_fd_nofollow(dir_fd: int) -> None:
    """Recursively clear a directory strictly via `dir_fd` + `O_NOFOLLOW` without following symlinks."""
    try:
        os.fchmod(dir_fd, 0o700)
    except OSError:
        pass
    dir_flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        dir_flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        dir_flags |= os.O_NOFOLLOW

    for entry in os.listdir(dir_fd):
        try:
            st = os.lstat(entry, dir_fd=dir_fd)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            try:
                os.unlink(entry, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
            continue
        sub_fd = os.open(entry, dir_flags, dir_fd=dir_fd)
        try:
            _rmtree_dir_fd_nofollow(sub_fd)
        finally:
            os.close(sub_fd)
        try:
            os.rmdir(entry, dir_fd=dir_fd)
        except FileNotFoundError:
            pass


def _safe_rmtree_nofollow(target_dir: Path, *, allowed_parent: Path) -> bool:
    """Remove `target_dir` under `allowed_parent` strictly via `dir_fd` + `O_NOFOLLOW`."""
    reject_symlinks(allowed_parent, error_cls=MirrorSecurityError, label="clone_base_dir")
    parent_real = Path(os.path.realpath(str(allowed_parent)))
    target_parent_real = Path(os.path.realpath(str(target_dir.parent)))
    if target_parent_real != parent_real and not _is_subpath(target_parent_real, parent_real):
        raise MirrorSecurityError(f"Refusing cleanup outside clone_base_dir: {target_dir}")

    try:
        pfd, leaf_name = open_parent_dir_nofollow(
            target_dir,
            create_missing=False,
            error_cls=MirrorSecurityError,
            label="clone cleanup parent",
            allow_leaf_symlink=True,
        )
    except FileNotFoundError:
        return False

    try:
        try:
            st = os.lstat(leaf_name, dir_fd=pfd)
        except FileNotFoundError:
            return False
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            os.unlink(leaf_name, dir_fd=pfd)
            return True

        dir_flags = os.O_RDONLY
        if hasattr(os, "O_DIRECTORY"):
            dir_flags |= os.O_DIRECTORY
        if hasattr(os, "O_NOFOLLOW"):
            dir_flags |= os.O_NOFOLLOW
        sub_fd = os.open(leaf_name, dir_flags, dir_fd=pfd)
        try:
            _rmtree_dir_fd_nofollow(sub_fd)
        finally:
            os.close(sub_fd)
        try:
            os.rmdir(leaf_name, dir_fd=pfd)
        except FileNotFoundError:
            pass
        return True
    finally:
        os.close(pfd)


@contextlib.contextmanager
def create_cow_mirror_clone(
    mirror_root: Path | str,
    *,
    clone_base_dir: Path | str | None = None,
    prefix: str = "mirror-run-",
) -> Iterator[Path]:
    """Context manager yielding a fresh `0700` CoW clone of `mirror_root` and cleaning it up on exit."""
    safe_prefix = _validate_clone_prefix(prefix)
    if not isinstance(mirror_root, (Path, str)) or not str(mirror_root).strip():
        raise ContractValidationError("mirror_root must be a non-empty Path or str.")

    src = Path(mirror_root).expanduser()
    reject_symlinks(src, error_cls=MirrorSecurityError, label="mirror_root")
    try:
        src_st = os.lstat(src)
    except OSError as exc:
        raise MirrorSecurityError(f"mirror_root does not exist: {src}") from exc
    if stat.S_ISLNK(src_st.st_mode) or not stat.S_ISDIR(src_st.st_mode):
        raise MirrorSecurityError(f"mirror_root must be an existing non-symlink directory: {src}")

    if list_mirror_symlinks(src):
        raise MirrorSecurityError(f"Refusing to clone mirror_root containing symlinks: {src}")
    if _list_mirror_special_files(src):
        raise MirrorSecurityError(f"Refusing to clone mirror_root containing special files: {src}")

    if clone_base_dir is None:
        uid_suffix = f"-{os.getuid()}" if hasattr(os, "getuid") else ""
        base_dir = (
            Path(os.path.realpath(tempfile.gettempdir()))
            / f"ai-privacy-kit-cow-clones{uid_suffix}"
        )
    else:
        if not isinstance(clone_base_dir, (Path, str)) or not str(clone_base_dir).strip():
            raise ContractValidationError("clone_base_dir must be a non-empty Path or str.")
        base_dir = Path(clone_base_dir).expanduser()

    reject_symlinks(base_dir, error_cls=MirrorSecurityError, label="clone_base_dir")
    src_real = Path(os.path.realpath(str(src)))
    base_real = Path(os.path.realpath(str(base_dir)))
    if base_real == src_real or _is_subpath(base_real, src_real):
        raise MirrorSecurityError("clone_base_dir must not equal or reside inside mirror_root.")

    _ensure_dir_nofollow(base_dir, mode=0o700, label="clone_base_dir")
    base_real = Path(os.path.realpath(str(base_dir)))
    if base_real == src_real or _is_subpath(base_real, src_real):
        raise MirrorSecurityError("clone_base_dir must not equal or reside inside mirror_root.")

    clone_path = base_real / f"{safe_prefix}{secrets.token_hex(8)}"
    clone_real = Path(os.path.realpath(str(clone_path)))
    if (
        clone_real == src_real
        or _is_subpath(clone_real, src_real)
        or _is_subpath(src_real, clone_real)
    ):
        raise MirrorSecurityError("Clone path must be strictly disjoint from mirror_root.")

    cloned = False
    try:
        if sys.platform == "darwin" and os.path.isfile("/bin/cp"):
            res = subprocess.run(
                ["/bin/cp", "-cRp", "--", str(src_real), str(clone_path)],
                capture_output=True,
                text=True,
                check=False,
                shell=False,
            )
            if res.returncode == 0:
                cloned = True
            else:
                _safe_rmtree_nofollow(clone_path, allowed_parent=base_real)
        elif sys.platform.startswith("linux"):
            cp_bin = shutil.which("cp") or ("/bin/cp" if os.path.isfile("/bin/cp") else None)
            if cp_bin:
                res = subprocess.run(
                    [cp_bin, "--reflink=auto", "-a", "--", str(src_real), str(clone_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                    shell=False,
                )
                if res.returncode == 0:
                    cloned = True
                else:
                    _safe_rmtree_nofollow(clone_path, allowed_parent=base_real)

        if not cloned:
            if list_mirror_symlinks(src_real):
                raise MirrorSecurityError(f"Refusing to clone mirror_root containing symlinks: {src}")
            if _list_mirror_special_files(src_real):
                raise MirrorSecurityError(
                    f"Refusing to clone mirror_root containing special files: {src}"
                )
            shutil.copytree(src_real, clone_path, symlinks=False, ignore_dangling_symlinks=True)

        clone_fd = _open_dir_nofollow(clone_path, label="cow clone dir")
        try:
            os.fchmod(clone_fd, 0o700)
            try:
                os.utime(clone_fd, None)
            except (NotImplementedError, TypeError, OSError):
                if os.utime in os.supports_follow_symlinks:
                    os.utime(clone_path, None, follow_symlinks=False)
                else:
                    reject_symlinks(clone_path, error_cls=MirrorSecurityError, label="cow clone dir")
                    os.utime(clone_path, None)
        finally:
            os.close(clone_fd)

        if list_mirror_symlinks(clone_path):
            raise MirrorSecurityError(f"Refusing CoW clone containing symlinks: {clone_path}")
        if _list_mirror_special_files(clone_path):
            raise MirrorSecurityError(f"Refusing CoW clone containing special files: {clone_path}")

        yield clone_path
    finally:
        _safe_rmtree_nofollow(clone_path, allowed_parent=base_real)


def cleanup_stale_cow_clones(
    clone_base_dir: Path | str,
    *,
    prefix: str = "mirror-run-",
    max_age_seconds: float = 3600.0,
) -> int:
    """Remove orphaned CoW clone directories older than `max_age_seconds` under `clone_base_dir`."""
    safe_prefix = _validate_clone_prefix(prefix)
    if (
        isinstance(max_age_seconds, bool)
        or not isinstance(max_age_seconds, (int, float))
        or not math.isfinite(float(max_age_seconds))
        or float(max_age_seconds) < 0.0
    ):
        raise ContractValidationError("max_age_seconds must be a finite non-negative number.")

    base_dir = Path(clone_base_dir).expanduser()
    reject_symlinks(base_dir, error_cls=MirrorSecurityError, label="clone_base_dir")
    if not base_dir.exists():
        return 0

    base_fd = _open_dir_nofollow(base_dir, label="clone_base_dir")
    removed = 0
    now = time.time()
    limit = float(max_age_seconds)
    try:
        entries = sorted(os.listdir(base_fd))
        stale_names: list[str] = []
        for name in entries:
            if not name.startswith(safe_prefix):
                continue
            try:
                st = os.lstat(name, dir_fd=base_fd)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                continue
            if (now - st.st_mtime) >= limit:
                stale_names.append(name)
    finally:
        os.close(base_fd)

    for name in stale_names:
        if _safe_rmtree_nofollow(base_dir / name, allowed_parent=base_dir):
            removed += 1
    return removed


def generate_proposal_id() -> str:
    """Generate a collision-safe staged proposal ID matching `^prop_[a-f0-9]{8}$`."""
    return f"prop_{secrets.token_hex(4)}"


def _validate_proposal_id(proposal_id: str) -> str:
    """Strictly validate `proposal_id` before any filesystem path join (zero path traversal)."""
    if not isinstance(proposal_id, str) or not _PROPOSAL_ID_RE.fullmatch(proposal_id):
        raise MirrorSecurityError(
            f"Invalid proposal_id {proposal_id!r}; expected exact pattern ^prop_[a-f0-9]{{8}}$."
        )
    return proposal_id


def _parse_iso_timestamp_seconds(ts: str) -> float | None:
    if not isinstance(ts, str) or not ts.strip():
        return None
    raw = ts.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _count_diff_lines(unified_diff: str) -> tuple[int, int]:
    added = 0
    removed = 0
    for line in unified_diff.splitlines():
        if line.startswith("+++") or line.startswith("---"):
            continue
        if line.startswith("+"):
            added += 1
        elif line.startswith("-"):
            removed += 1
    return added, removed


@dataclass(frozen=True)
class StagedProposalFile:
    """One staged file edit stored inside a per-thread `StagedProposal`."""

    project_id: str
    real_relpath: str
    mirror_relpath: str
    action: Literal["modified", "added", "deleted"]
    status: str = "ready"
    conflict_reason: str | None = None
    added_lines: int = 0
    removed_lines: int = 0
    file_mode: int = 0o644
    diff_preview: str = ""
    restored_content: str | None = None
    masked_content: str | None = None
    base_source_sha256: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.project_id, str) or not _SAFE_PROJECT_ID_RE.fullmatch(
            self.project_id.strip()
        ):
            raise ContractValidationError(
                "StagedProposalFile.project_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$."
            )
        object.__setattr__(self, "project_id", self.project_id.strip())
        object.__setattr__(
            self,
            "real_relpath",
            _validate_safe_relpath(self.real_relpath, label="staged real_relpath"),
        )
        object.__setattr__(
            self,
            "mirror_relpath",
            _validate_safe_relpath(self.mirror_relpath, label="staged mirror_relpath"),
        )
        if self.action not in ("modified", "added", "deleted"):
            raise ContractValidationError(
                f"Invalid StagedProposalFile.action {self.action!r}; expected modified/added/deleted."
            )
        if not isinstance(self.status, str) or not self.status.strip():
            raise ContractValidationError("StagedProposalFile.status must be a non-empty string.")
        object.__setattr__(self, "status", self.status.strip())
        if isinstance(self.added_lines, bool) or not isinstance(self.added_lines, int) or self.added_lines < 0:
            raise ContractValidationError("added_lines must be a non-negative integer.")
        if isinstance(self.removed_lines, bool) or not isinstance(self.removed_lines, int) or self.removed_lines < 0:
            raise ContractValidationError("removed_lines must be a non-negative integer.")
        if isinstance(self.file_mode, bool) or not isinstance(self.file_mode, int) or self.file_mode < 0:
            raise ContractValidationError("file_mode must be a non-negative integer.")
        object.__setattr__(self, "file_mode", _sanitize_file_mode(self.file_mode, default=0o644))
        if self.conflict_reason is not None and not isinstance(self.conflict_reason, str):
            raise ContractValidationError("conflict_reason must be a string or None.")
        if not isinstance(self.diff_preview, str):
            raise ContractValidationError("diff_preview must be a string.")
        if self.restored_content is not None and not isinstance(self.restored_content, str):
            raise ContractValidationError("restored_content must be a string or None.")
        if self.masked_content is not None and not isinstance(self.masked_content, str):
            raise ContractValidationError("masked_content must be a string or None.")
        if self.base_source_sha256 is not None:
            if not isinstance(self.base_source_sha256, str) or not re.fullmatch(
                r"[a-f0-9]{64}", self.base_source_sha256
            ):
                raise ContractValidationError("base_source_sha256 must be a 64-char lowercase hex SHA-256 or None.")

    def to_dict(self) -> dict[str, Any]:
        """Metadata-only summary safe for audit/status logs (omits raw restored/masked contents)."""
        return {
            "project_id": self.project_id,
            "mirror_relpath": sanitize_audit_text(self.mirror_relpath, max_length=200),
            "action": self.action,
            "status": self.status,
            "conflict_reason": self.conflict_reason,
            "added_lines": self.added_lines,
            "removed_lines": self.removed_lines,
            "file_mode": self.file_mode,
            "has_base_source_sha256": self.base_source_sha256 is not None,
        }

    def to_storage_dict(self) -> dict[str, Any]:
        """Full representation for `0600` local proposal storage."""
        return {
            "project_id": self.project_id,
            "real_relpath": self.real_relpath,
            "mirror_relpath": self.mirror_relpath,
            "action": self.action,
            "status": self.status,
            "conflict_reason": self.conflict_reason,
            "added_lines": self.added_lines,
            "removed_lines": self.removed_lines,
            "file_mode": self.file_mode,
            "diff_preview": self.diff_preview,
            "restored_content": self.restored_content,
            "masked_content": self.masked_content,
            "base_source_sha256": self.base_source_sha256,
        }

    @classmethod
    def from_storage_dict(cls, data: Mapping[str, Any]) -> StagedProposalFile:
        if not isinstance(data, Mapping):
            raise MirrorConflictError("Invalid staged proposal file record.")

        def _req_str(key: str, *, default: str | None = None) -> str:
            if key not in data:
                if default is not None:
                    return default
                raise ValueError(f"Missing required string field {key!r}.")
            val = data[key]
            if not isinstance(val, str):
                raise ValueError(f"Field {key!r} must be a string.")
            return val

        def _opt_str(key: str) -> str | None:
            val = data.get(key)
            if val is None:
                return None
            if not isinstance(val, str):
                raise ValueError(f"Field {key!r} must be a string or null.")
            return val

        def _req_int(key: str, *, default: int) -> int:
            if key not in data:
                return default
            val = data[key]
            if isinstance(val, bool) or not isinstance(val, int):
                raise ValueError(f"Field {key!r} must be an integer.")
            return val

        try:
            action_raw = _req_str("action")
            if action_raw not in ("modified", "added", "deleted"):
                raise MirrorConflictError(f"Unsupported staged file action: {action_raw!r}")
            return cls(
                project_id=_req_str("project_id"),
                real_relpath=_req_str("real_relpath"),
                mirror_relpath=_req_str("mirror_relpath"),
                action=action_raw,  # type: ignore[arg-type]
                status=_req_str("status", default="ready"),
                conflict_reason=_opt_str("conflict_reason"),
                added_lines=_req_int("added_lines", default=0),
                removed_lines=_req_int("removed_lines", default=0),
                file_mode=_req_int("file_mode", default=0o644),
                diff_preview=_req_str("diff_preview", default=""),
                restored_content=_opt_str("restored_content"),
                masked_content=_opt_str("masked_content"),
                base_source_sha256=_opt_str("base_source_sha256"),
            )
        except (ContractValidationError, MirrorSecurityError, TypeError, ValueError) as exc:
            raise MirrorConflictError(f"Corrupted staged proposal file entry: {exc}") from exc


@dataclass(frozen=True)
class StagedProposal:
    """Per-thread staged proposal persisted as a `0600` JSON file."""

    proposal_id: str
    created_at: str
    project_ids: tuple[str, ...]
    files: tuple[StagedProposalFile, ...] = ()

    def __post_init__(self) -> None:
        _validate_proposal_id(self.proposal_id)
        if not isinstance(self.created_at, str) or not self.created_at.strip():
            raise ContractValidationError("StagedProposal.created_at must be a non-empty ISO timestamp string.")
        norm_files = tuple(self.files)
        for sf in norm_files:
            if not isinstance(sf, StagedProposalFile):
                raise ContractValidationError("StagedProposal.files entries must be StagedProposalFile instances.")
        norm_pids = tuple(dict.fromkeys(str(p).strip() for p in self.project_ids if str(p).strip()))
        if not norm_pids and norm_files:
            norm_pids = tuple(dict.fromkeys(sf.project_id for sf in norm_files))
        for pid in norm_pids:
            if not _SAFE_PROJECT_ID_RE.fullmatch(pid):
                raise ContractValidationError(f"Invalid project_id in StagedProposal: {pid!r}")
        object.__setattr__(self, "project_ids", norm_pids)
        object.__setattr__(self, "files", norm_files)

    def files_for_project(self, project_id: str) -> tuple[StagedProposalFile, ...]:
        pid = str(project_id or "").strip()
        return tuple(sf for sf in self.files if sf.project_id == pid)

    def files_by_project(self) -> dict[str, tuple[StagedProposalFile, ...]]:
        grouped: dict[str, list[StagedProposalFile]] = {pid: [] for pid in self.project_ids}
        for sf in self.files:
            grouped.setdefault(sf.project_id, []).append(sf)
        return {pid: tuple(items) for pid, items in grouped.items()}

    def to_dict(self) -> dict[str, Any]:
        """Metadata-only summary safe for audit/status logs (zero raw content)."""
        return {
            "proposal_id": self.proposal_id,
            "created_at": self.created_at,
            "project_ids": list(self.project_ids),
            "files_count": len(self.files),
            "files": [sf.to_dict() for sf in self.files],
        }

    def to_storage_dict(self) -> dict[str, Any]:
        """Full representation for `0600` local proposal JSON storage."""
        return {
            "schema_version": STAGED_PROPOSAL_SCHEMA_VERSION,
            "proposal_id": self.proposal_id,
            "created_at": self.created_at,
            "project_ids": list(self.project_ids),
            "files": [sf.to_storage_dict() for sf in self.files],
        }

    @classmethod
    def from_storage_dict(cls, data: Mapping[str, Any]) -> StagedProposal:
        if not isinstance(data, Mapping):
            raise MirrorConflictError("Corrupted staged proposal payload: expected JSON object.")
        if data.get("schema_version") != STAGED_PROPOSAL_SCHEMA_VERSION:
            raise MirrorConflictError("Unsupported staged proposal schema_version.")
        pid_raw = data.get("proposal_id")
        if not isinstance(pid_raw, str):
            raise MirrorConflictError("Corrupted staged proposal payload: proposal_id must be a string.")
        try:
            _validate_proposal_id(pid_raw)
        except MirrorSecurityError as exc:
            raise MirrorConflictError(str(exc)) from exc
        created_raw = data.get("created_at")
        if not isinstance(created_raw, str):
            raise MirrorConflictError("Corrupted staged proposal payload: created_at must be a string.")
        raw_files = data.get("files")
        parsed_files: list[StagedProposalFile] = []
        if isinstance(raw_files, Sequence) and not isinstance(raw_files, (str, bytes, bytearray)):
            for item in raw_files:
                parsed_files.append(StagedProposalFile.from_storage_dict(item))
        elif isinstance(raw_files, Mapping):
            for proj_key in sorted(raw_files.keys()):
                items = raw_files[proj_key]
                if not isinstance(items, Sequence) or isinstance(items, (str, bytes, bytearray)):
                    raise MirrorConflictError("Invalid per-project files list in staged proposal.")
                for item in items:
                    parsed_files.append(StagedProposalFile.from_storage_dict(item))
        else:
            raise MirrorConflictError("Invalid files field in staged proposal.")

        raw_pids = data.get("project_ids")
        if raw_pids is None:
            raw_pids = ()
        if not isinstance(raw_pids, Sequence) or isinstance(raw_pids, (str, bytes, bytearray)):
            raise MirrorConflictError("Invalid project_ids field in staged proposal.")
        if any(not isinstance(p, str) for p in raw_pids):
            raise MirrorConflictError("Invalid project_ids entry in staged proposal: expected string.")
        try:
            return cls(
                proposal_id=pid_raw,
                created_at=created_raw,
                project_ids=tuple(raw_pids),
                files=tuple(parsed_files),
            )
        except (ContractValidationError, MirrorSecurityError) as exc:
            raise MirrorConflictError(f"Corrupted staged proposal metadata: {exc}") from exc


class StagedProposalStore:
    """Stores per-thread staged proposals as individual `0600` JSON files under `proposals_dir` (`0700`)."""

    def __init__(
        self,
        proposals_dir: Path | str,
        *,
        max_proposal_bytes: int = DEFAULT_PROPOSAL_MAX_BYTES,
    ) -> None:
        if not isinstance(proposals_dir, (Path, str)) or not str(proposals_dir).strip():
            raise ContractValidationError("proposals_dir must be a non-empty Path or str.")
        if (
            isinstance(max_proposal_bytes, bool)
            or not isinstance(max_proposal_bytes, int)
            or max_proposal_bytes < 1024
        ):
            raise ContractValidationError("max_proposal_bytes must be an integer >= 1024.")
        self.proposals_dir = Path(proposals_dir).expanduser()
        reject_symlinks(self.proposals_dir, error_cls=MirrorSecurityError, label="proposals_dir")
        self.max_proposal_bytes = max_proposal_bytes

    def _proposal_path(self, proposal_id: str) -> Path:
        pid = _validate_proposal_id(proposal_id)
        return self.proposals_dir / f"{pid}.json"

    def save(self, proposal: StagedProposal) -> Path:
        """Persist `proposal` atomically (`0600` via `O_NOFOLLOW` + `fchmod`) and sweep expired proposals."""
        if not isinstance(proposal, StagedProposal):
            raise ContractValidationError("proposal must be a StagedProposal instance.")
        target = self._proposal_path(proposal.proposal_id)
        _ensure_dir_nofollow(self.proposals_dir, mode=0o700, label="proposals_dir")
        self.gc_expired(max_age_seconds=DEFAULT_PROPOSAL_MAX_AGE_SECONDS)
        raw = (
            json.dumps(proposal.to_storage_dict(), ensure_ascii=False, indent=2, sort_keys=True)
            + "\n"
        ).encode("utf-8")
        if len(raw) > self.max_proposal_bytes:
            raise MirrorSecurityError(
                f"Staged proposal exceeds max_proposal_bytes ({self.max_proposal_bytes})."
            )
        _atomic_write_nofollow(
            target,
            raw,
            file_mode=0o600,
            dir_mode=0o700,
            label=f"proposal {proposal.proposal_id}",
        )
        return target

    def load(self, proposal_id: str) -> StagedProposal | None:
        """Load one staged proposal by strictly validated `proposal_id` (`O_RDONLY | O_NOFOLLOW`, bounded read)."""
        target = self._proposal_path(proposal_id)
        reject_symlinks(self.proposals_dir, error_cls=MirrorSecurityError, label="proposals_dir")
        try:
            raw = _read_regular_file_nofollow(
                target,
                max_bytes=self.max_proposal_bytes,
                label=f"proposal {proposal_id}",
            )
        except FileNotFoundError:
            return None
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise MirrorConflictError(f"Corrupted staged proposal JSON ({proposal_id}): {exc}") from exc
        proposal = StagedProposal.from_storage_dict(data)
        if proposal.proposal_id != proposal_id:
            raise MirrorConflictError(
                f"Proposal ID mismatch in file {proposal_id}.json: found {proposal.proposal_id!r}."
            )
        return proposal

    def delete(self, proposal_id: str) -> bool:
        """Unlink a staged proposal cleanly via `O_NOFOLLOW`; returns True if removed."""
        target = self._proposal_path(proposal_id)
        reject_symlinks(self.proposals_dir, error_cls=MirrorSecurityError, label="proposals_dir")
        return _unlink_regular_file_nofollow(target, label=f"proposal {proposal_id}")

    def list_active(self) -> list[StagedProposal]:
        """List all valid active staged proposals sorted newest-first."""
        reject_symlinks(self.proposals_dir, error_cls=MirrorSecurityError, label="proposals_dir")
        if not self.proposals_dir.exists():
            return []
        dir_fd = _open_dir_nofollow(self.proposals_dir, label="proposals_dir")
        candidate_ids: list[str] = []
        try:
            for name in sorted(os.listdir(dir_fd)):
                if not name.endswith(".json"):
                    continue
                stem = name[:-5]
                if not _PROPOSAL_ID_RE.fullmatch(stem):
                    continue
                try:
                    st = os.lstat(name, dir_fd=dir_fd)
                except FileNotFoundError:
                    continue
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    continue
                candidate_ids.append(stem)
        finally:
            os.close(dir_fd)

        proposals: list[StagedProposal] = []
        for pid in candidate_ids:
            loaded = self.load(pid)
            if loaded is not None:
                proposals.append(loaded)
        proposals.sort(
            key=lambda p: (
                ts if (ts := _parse_iso_timestamp_seconds(p.created_at)) is not None else float("-inf"),
                p.proposal_id,
            ),
            reverse=True,
        )
        return proposals

    def gc_expired(self, *, max_age_seconds: float = DEFAULT_PROPOSAL_MAX_AGE_SECONDS) -> int:
        """Delete staged proposals older than `max_age_seconds` (checked by file mtime and `created_at`)."""
        if (
            isinstance(max_age_seconds, bool)
            or not isinstance(max_age_seconds, (int, float))
            or not math.isfinite(float(max_age_seconds))
            or float(max_age_seconds) < 0.0
        ):
            raise ContractValidationError("max_age_seconds must be a finite non-negative number.")
        reject_symlinks(self.proposals_dir, error_cls=MirrorSecurityError, label="proposals_dir")
        if not self.proposals_dir.exists():
            return 0
        dir_fd = _open_dir_nofollow(self.proposals_dir, label="proposals_dir")
        removed = 0
        now = time.time()
        limit = float(max_age_seconds)
        try:
            for name in sorted(os.listdir(dir_fd)):
                if not name.endswith(".json"):
                    continue
                stem = name[:-5]
                if not _PROPOSAL_ID_RE.fullmatch(stem):
                    continue
                try:
                    st = os.lstat(name, dir_fd=dir_fd)
                except FileNotFoundError:
                    continue
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    continue
                expired = (now - st.st_mtime) >= limit
                if not expired:
                    try:
                        raw = _read_regular_file_nofollow(
                            self.proposals_dir / name,
                            max_bytes=self.max_proposal_bytes,
                            label=f"proposal {stem}",
                        )
                        data = json.loads(raw.decode("utf-8"))
                        if isinstance(data, Mapping):
                            created_ts = _parse_iso_timestamp_seconds(str(data.get("created_at") or ""))
                            if created_ts is not None and (now - created_ts) >= limit:
                                expired = True
                    except (OSError, UnicodeDecodeError, ValueError, MirrorSecurityError):
                        pass
                if expired:
                    try:
                        os.unlink(name, dir_fd=dir_fd)
                        removed += 1
                    except FileNotFoundError:
                        pass
        finally:
            os.close(dir_fd)
        return removed


def _extract_turn_text(turn: Mapping[str, Any]) -> str:
    content = turn.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, Sequence) and not isinstance(content, (bytes, bytearray)):
        parts: list[str] = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, Mapping):
                txt = block.get("text")
                if isinstance(txt, str):
                    parts.append(txt)
        return "\n".join(parts)
    text_fallback = turn.get("text")
    return text_fallback if isinstance(text_fallback, str) else ""


def _find_proposal_id_in_text(text: str) -> str | None:
    if not isinstance(text, str) or not text:
        return None
    labeled = [
        cand for cand in _PROPOSAL_ID_LABELED_RE.findall(text) if _PROPOSAL_ID_RE.fullmatch(cand)
    ]
    if labeled:
        return labeled[-1]
    inline = [
        cand for cand in _PROPOSAL_ID_INLINE_RE.findall(text) if _PROPOSAL_ID_RE.fullmatch(cand)
    ]
    if inline:
        return inline[-1]
    return None


def extract_proposal_id_from_turns(
    prior_turns: Sequence[Mapping[str, Any]],
    latest_text: str = "",
) -> str | None:
    """Resolve an active proposal ID from `latest_text` first, else the most recent assistant turn."""
    explicit = _find_proposal_id_in_text(latest_text)
    if explicit is not None:
        return explicit

    if not isinstance(prior_turns, Sequence) or isinstance(prior_turns, (str, bytes, bytearray)):
        return None

    for turn in reversed(prior_turns):
        if not isinstance(turn, Mapping):
            continue
        role = str(turn.get("role") or "").strip().lower()
        if role != "assistant":
            continue
        found = _find_proposal_id_in_text(_extract_turn_text(turn))
        if found is not None:
            return found
    return None


def _normalize_filter_relpath(raw: str) -> str:
    """Normalize a filter/selection relative path without stripping leading dotfiles (e.g. `.gitignore`)."""
    p = raw.replace("\\", "/").strip()
    while p.startswith("./"):
        p = p[2:]
    p = p.lstrip("/")
    while p.startswith("./"):
        p = p[2:]
    return p


def _normalize_session_edited_filter(
    session_edited_files: Mapping[str, Sequence[str]] | Sequence[str] | None,
) -> tuple[dict[str, set[str]] | None, set[str] | None]:
    if session_edited_files is None:
        return None, None
    if isinstance(session_edited_files, Mapping):
        per_proj: dict[str, set[str]] = {}
        for k, vals in session_edited_files.items():
            pid = str(k).strip()
            if not pid or isinstance(vals, (str, bytes, bytearray)):
                continue
            per_proj[pid] = {
                norm
                for p in vals
                if isinstance(p, str) and (norm := _normalize_filter_relpath(p))
            }
        return per_proj, None
    if isinstance(session_edited_files, Sequence) and not isinstance(
        session_edited_files, (str, bytes, bytearray)
    ):
        global_set = {
            norm
            for p in session_edited_files
            if isinstance(p, str) and (norm := _normalize_filter_relpath(p))
        }
        return None, global_set
    raise ContractValidationError(
        "session_edited_files must be a Mapping[str, Sequence[str]], Sequence[str], or None."
    )


def _lookup_project_config(
    project_configs: Mapping[str, ProjectMirrorConfig],
    project_id: str,
) -> ProjectMirrorConfig | None:
    cfg = project_configs.get(project_id)
    if cfg is not None:
        return cfg
    for candidate in project_configs.values():
        if candidate.project_id == project_id:
            return candidate
    return None


def stage_mirror_diff_as_proposal(
    project_configs: Mapping[str, ProjectMirrorConfig],
    *,
    store: StagedProposalStore,
    proposal_id: str | None = None,
    session_edited_files: Mapping[str, Sequence[str]] | Sequence[str] | None = None,
    keystore: MirrorKeyStore | None = None,
    aead_cls: Any | None = None,
) -> StagedProposal | None:
    """Inspect mirror diffs across `project_configs` and persist a `StagedProposal` when >= 1 file changed."""
    if not isinstance(store, StagedProposalStore):
        raise ContractValidationError("store must be a StagedProposalStore instance.")
    pid_final = _validate_proposal_id(proposal_id) if proposal_id is not None else generate_proposal_id()
    per_proj_filter, global_filter = _normalize_session_edited_filter(session_edited_files)

    staged_files: list[StagedProposalFile] = []
    touched_projects: list[str] = []

    for map_key in sorted(project_configs.keys()):
        cfg = project_configs[map_key]
        report = inspect_mirror_diff(cfg, keystore=keystore, aead_cls=aead_cls)

        proj_allowed: set[str] | None = None
        if per_proj_filter is not None:
            proj_allowed = per_proj_filter.get(cfg.project_id)
            if proj_allowed is None and map_key != cfg.project_id:
                proj_allowed = per_proj_filter.get(map_key)
            if proj_allowed is None:
                proj_allowed = set()

        for fdiff in report.files:
            if proj_allowed is not None:
                if (
                    fdiff.real_relpath not in proj_allowed
                    and fdiff.mirror_relpath not in proj_allowed
                ):
                    continue
            elif global_filter is not None:
                if (
                    fdiff.real_relpath not in global_filter
                    and fdiff.mirror_relpath not in global_filter
                    and f"{cfg.project_id}/{fdiff.real_relpath}" not in global_filter
                    and f"{cfg.project_id}/{fdiff.mirror_relpath}" not in global_filter
                ):
                    continue

            if fdiff.blocked_strict_edit:
                sf_status = "strict_blocked"
                sf_reason = fdiff.conflict_reason or "strict_excluded_file"
            elif fdiff.conflict:
                sf_status = "conflict"
                sf_reason = fdiff.conflict_reason or "conflict"
            elif fdiff.has_unresolved_placeholders:
                sf_status = "unresolved_placeholders"
                sf_reason = fdiff.conflict_reason or "unresolved_placeholders"
            else:
                sf_status = "ready"
                sf_reason = None

            added_lines, removed_lines = _count_diff_lines(fdiff.unified_diff)

            real_path = cfg.source_root / fdiff.real_relpath
            reject_symlinks(real_path, error_cls=MirrorSecurityError, label=f"real file {fdiff.real_relpath}")
            base_sha: str | None = None
            try:
                real_bytes = _read_regular_file_nofollow(
                    real_path,
                    label=f"real file {fdiff.real_relpath}",
                )
                base_sha = hashlib.sha256(real_bytes).hexdigest()
            except FileNotFoundError:
                base_sha = None

            masked_content: str | None = None
            if fdiff.status != "deleted" and not fdiff.blocked_strict_edit:
                mir_bytes = _read_regular_file_nofollow(
                    cfg.mirror_root / fdiff.mirror_relpath,
                    max_bytes=cfg.max_file_bytes,
                    label=f"mirror file {fdiff.mirror_relpath}",
                )
                try:
                    masked_content = mir_bytes.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise MirrorConflictError(
                        f"Mirror file {fdiff.mirror_relpath!r} is not valid UTF-8."
                    ) from exc

            staged_files.append(
                StagedProposalFile(
                    project_id=cfg.project_id,
                    real_relpath=fdiff.real_relpath,
                    mirror_relpath=fdiff.mirror_relpath,
                    action=fdiff.status,
                    status=sf_status,
                    conflict_reason=sf_reason,
                    added_lines=added_lines,
                    removed_lines=removed_lines,
                    file_mode=fdiff.file_mode,
                    diff_preview=fdiff.unified_diff,
                    restored_content=fdiff.restored_content,
                    masked_content=masked_content,
                    base_source_sha256=base_sha,
                )
            )
            if cfg.project_id not in touched_projects:
                touched_projects.append(cfg.project_id)

    if not staged_files:
        return None

    proposal = StagedProposal(
        proposal_id=pid_final,
        created_at=utc_now_iso(),
        project_ids=tuple(touched_projects),
        files=tuple(staged_files),
    )
    store.save(proposal)
    return proposal


stage_mirror_proposal = stage_mirror_diff_as_proposal


def apply_staged_proposal(
    proposal: StagedProposal,
    project_configs: Mapping[str, ProjectMirrorConfig],
    *,
    selected_paths: Sequence[str] | None = None,
    force_conflicts: bool = False,
    keystore: MirrorKeyStore | None = None,
    aead_cls: Any | None = None,
    learned_person_names: Sequence[str] | None = None,
) -> dict[str, MirrorApplyResult]:
    """Re-verify `base_source_sha256` against real disk and atomically apply a `StagedProposal`."""
    if not isinstance(proposal, StagedProposal):
        raise ContractValidationError("proposal must be a StagedProposal instance.")

    selected_set: set[str] | None = None
    if selected_paths is not None:
        selected_set = {
            norm
            for p in selected_paths
            if isinstance(p, str) and (norm := _normalize_filter_relpath(p))
        }

    grouped = proposal.files_by_project()
    results: dict[str, MirrorApplyResult] = {}

    for pid, proj_files in grouped.items():
        started = time.monotonic()
        cfg = _lookup_project_config(project_configs, pid)
        if cfg is None:
            raise MirrorConflictError(f"Missing ProjectMirrorConfig for staged proposal project_id {pid!r}.")
        _validate_config_roots(cfg, require_source_exists=True)

        pstore: ProjectPseudonymStore | None = None
        try:
            pstore = ProjectPseudonymStore.load(
                cfg.state_dir,
                project_id=cfg.project_id,
                keystore=keystore,
                aead_cls=aead_cls,
            )
        except FileNotFoundError:
            pstore = None

        applied_files: list[str] = []
        deleted_files: list[str] = []
        skipped_files: list[str] = []
        conflict_files: list[str] = []
        strict_blocked_files: list[str] = []
        warnings: list[str] = []

        src_real = Path(os.path.realpath(str(cfg.source_root)))

        for sf in proj_files:
            if selected_set is not None:
                if (
                    sf.real_relpath not in selected_set
                    and sf.mirror_relpath not in selected_set
                    and f"{pid}/{sf.real_relpath}" not in selected_set
                    and f"{pid}/{sf.mirror_relpath}" not in selected_set
                ):
                    skipped_files.append(sf.real_relpath)
                    continue

            safe_real = _validate_safe_relpath(sf.real_relpath, label="staged apply target")

            # STRICT exclusion is never overridable, even with force_conflicts=True.
            is_strict = sf.status == "strict_blocked" or sf.conflict_reason == "strict_excluded_file"
            if not is_strict and pstore is not None:
                manifest_entry = pstore.file_manifest.get(safe_real)
                if manifest_entry is not None and bool(manifest_entry.get("excluded_strict", False)):
                    is_strict = True
            if is_strict:
                strict_blocked_files.append(safe_real)
                warnings.append("Blocked staged write targeting STRICT-excluded file.")
                continue

            target_path = cfg.source_root / safe_real
            reject_symlinks(target_path, error_cls=MirrorSecurityError, label="staged apply target")
            tgt_parent_real = Path(os.path.realpath(str(target_path.parent)))
            if tgt_parent_real != src_real and not _is_subpath(tgt_parent_real, src_real):
                raise MirrorSecurityError(f"Staged apply target escapes source_root: {safe_real!r}")

            if sf.status in ("conflict", "unresolved_placeholders") and not force_conflicts:
                conflict_files.append(safe_real)
                warnings.append(
                    f"Skipped conflicted staged file ({sf.conflict_reason or sf.status}); pass force_conflicts=True to override."
                )
                continue

            # Re-verify current real file hash against base_source_sha256 captured at staging time.
            current_exists = False
            current_sha: str | None = None
            current_mode: int | None = None
            try:
                real_bytes, current_mode = _read_regular_file_and_mode_nofollow(
                    target_path,
                    label=f"staged target {safe_real}",
                )
                current_exists = True
                current_sha = hashlib.sha256(real_bytes).hexdigest()
            except FileNotFoundError:
                current_exists = False

            drift_reason: str | None = None
            if sf.base_source_sha256 is None:
                if current_exists:
                    drift_reason = "real_file_created_since_staging"
            else:
                if not current_exists:
                    if sf.action != "deleted":
                        drift_reason = "real_file_deleted_since_staging"
                elif current_sha != sf.base_source_sha256:
                    drift_reason = "real_file_modified_since_staging"

            if drift_reason is not None and not force_conflicts:
                conflict_files.append(safe_real)
                warnings.append(
                    f"Skipped file due to external modification since staging ({drift_reason}); pass force_conflicts=True to override."
                )
                continue

            if sf.action == "deleted":
                _unlink_regular_file_nofollow(
                    target_path,
                    stop_prune_at=cfg.source_root,
                    label=f"staged delete {safe_real}",
                )
                deleted_files.append(safe_real)
            else:
                if sf.restored_content is None:
                    conflict_files.append(safe_real)
                    warnings.append(
                        "Skipped staged file because restored_content is missing."
                    )
                    continue
                content_bytes = sf.restored_content.encode("utf-8")
                if current_exists and current_mode is not None:
                    target_mode = _sanitize_file_mode(current_mode, default=0o644)
                else:
                    target_mode = _sanitize_file_mode(sf.file_mode, default=0o644)
                    if content_bytes.startswith(b"#!") and (target_mode & 0o100) == 0:
                        target_mode = 0o755
                _atomic_write_nofollow(
                    target_path,
                    content_bytes,
                    file_mode=target_mode,
                    label=f"staged write {safe_real}",
                )
                applied_files.append(safe_real)

        resync_result: MirrorSyncResult | None = None
        if (applied_files or deleted_files) and (cfg.mirror_root / ".git").is_dir():
            was_encrypted = (
                bool(pstore.encrypt_at_rest)
                if pstore is not None
                else _lstat_store_file_exists(
                    cfg.state_dir / ProjectPseudonymStore.ENCRYPTED_FILENAME,
                    label=ProjectPseudonymStore.ENCRYPTED_FILENAME,
                )
            )
            resync_result = sync_project_mirror(
                cfg,
                force_full=False,
                encrypt_at_rest=was_encrypted,
                keystore=keystore,
                aead_cls=aead_cls,
                learned_person_names=(
                    tuple(learned_person_names)
                    if (cfg.profile == "vault" and learned_person_names)
                    else None
                ),
            )

        results[pid] = MirrorApplyResult(
            project_id=cfg.project_id,
            dry_run=False,
            applied_files=tuple(applied_files),
            deleted_files=tuple(deleted_files),
            skipped_files=tuple(skipped_files),
            conflict_files=tuple(conflict_files),
            strict_blocked_files=tuple(strict_blocked_files),
            warnings=tuple(warnings),
            resync_result=resync_result,
            elapsed_ms=(time.monotonic() - started) * 1000.0,
        )

    return results


def reoverlay_staged_proposal(
    proposal: StagedProposal,
    clone_configs: Mapping[str, ProjectMirrorConfig],
) -> int:
    """Re-overlay a thread's prior staged `masked_content` edits (and deletions) safely onto fresh CoW clones."""
    if not isinstance(proposal, StagedProposal):
        raise ContractValidationError("proposal must be a StagedProposal instance.")

    overlaid = 0
    for sf in proposal.files:
        cfg = _lookup_project_config(clone_configs, sf.project_id)
        if cfg is None:
            continue
        if sf.status == "strict_blocked" or sf.conflict_reason == "strict_excluded_file":
            continue

        safe_mir = _validate_safe_relpath(sf.mirror_relpath, label="reoverlay mirror_relpath")
        if safe_mir == LIVE_DIR_PREFIX or safe_mir.startswith(f"{LIVE_DIR_PREFIX}/"):
            continue

        reject_symlinks(cfg.mirror_root, error_cls=MirrorSecurityError, label="clone mirror_root")
        mir_real = Path(os.path.realpath(str(cfg.mirror_root)))
        target_path = cfg.mirror_root / safe_mir
        reject_symlinks(target_path, error_cls=MirrorSecurityError, label="reoverlay target")
        tgt_parent_real = Path(os.path.realpath(str(target_path.parent)))
        if tgt_parent_real != mir_real and not _is_subpath(tgt_parent_real, mir_real):
            raise MirrorSecurityError(f"Reoverlay target escapes clone mirror_root: {safe_mir!r}")

        if sf.action == "deleted":
            _unlink_regular_file_nofollow(
                target_path,
                stop_prune_at=cfg.mirror_root,
                label=f"reoverlay delete {safe_mir}",
            )
            overlaid += 1
        else:
            if sf.masked_content is None:
                continue
            clone_mode = 0o700 if (sf.file_mode & 0o100) != 0 else 0o600
            _atomic_write_nofollow(
                target_path,
                sf.masked_content.encode("utf-8"),
                file_mode=clone_mode,
                label=f"reoverlay write {safe_mir}",
            )
            overlaid += 1

    return overlaid


def has_plaintext_pseudonym_maps(
    mirrors_root: Path | str | None,
    *,
    max_entries: int = 2000,
    max_depth: int = 4,
) -> bool:
    """Read-only check returning True if `mirrors_root` contains any plaintext `pseudonym_map.json`.

    Uses `os.lstat` / `os.scandir` without following symlinks, skips worktrees/cow/.git,
    and also inspects registered project `state_dir` entries from `projects.json`.
    """
    if mirrors_root is None:
        return False
    root = Path(mirrors_root).expanduser()
    try:
        st_root = os.lstat(root)
    except OSError:
        return False
    if stat.S_ISLNK(st_root.st_mode) or not stat.S_ISDIR(st_root.st_mode):
        return False

    registry_path = root / MirrorProjectRegistry.FILENAME
    try:
        st_reg = os.lstat(registry_path)
    except OSError:
        st_reg = None
    if st_reg is not None and (not stat.S_ISLNK(st_reg.st_mode)) and stat.S_ISREG(st_reg.st_mode):
        try:
            reg = MirrorProjectRegistry.load_or_create(root)
            for entry in reg.list_entries():
                cand = Path(entry.state_dir) / ProjectPseudonymStore.FILENAME
                try:
                    st_c = os.lstat(cand)
                    if (not stat.S_ISLNK(st_c.st_mode)) and stat.S_ISREG(st_c.st_mode):
                        return True
                except OSError:
                    continue
        except Exception:
            pass

    skip_dirs = frozenset({"worktrees", "cow", ".git"})
    visited = 0
    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack and visited < max_entries:
        cur_dir, depth = stack.pop()
        if depth > max_depth:
            continue
        try:
            with os.scandir(cur_dir) as it:
                entries = list(it)
        except OSError:
            continue
        for entry in entries:
            visited += 1
            if visited > max_entries:
                break
            try:
                est = os.lstat(entry.path)
            except OSError:
                continue
            if stat.S_ISLNK(est.st_mode):
                continue
            if stat.S_ISREG(est.st_mode) and entry.name == ProjectPseudonymStore.FILENAME:
                return True
            if stat.S_ISDIR(est.st_mode) and entry.name not in skip_dirs and depth < max_depth:
                stack.append((Path(entry.path), depth + 1))
    return False


# ---------------------------------------------------------------------------
# Shared Sandbox Contracts & Shield/Path Helpers
# ---------------------------------------------------------------------------

_SAFE_WORKSPACE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
_SAFE_ACTION_KIND_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$")
_REDACTION_MARKER_RE = re.compile(r"\[([A-Z0-9_]+)_REDACTED\]")
_ESCAPED_TOKEN_RE = re.compile(r"<<([A-Z]+(?:\\_?[A-Z]+)*)\\_([0-9a-f]+)\\_([1-9]\d{0,4})>>")
_URI_SCHEME_PREFIX_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_AUTO_LOCAL_LIMIT_NOTE = "Routed locally (100% on-device) because matching note(s) are marked STRICT"


def _quote_preserving_uri_scheme(value: str, *, safe: str) -> str:
    """Percent-encode `value` while preserving any leading URI scheme prefix (`scheme://`)."""
    m = _URI_SCHEME_PREFIX_RE.match(value)
    if m is not None:
        prefix = m.group(0)
        return prefix + urllib.parse.quote(value[len(prefix) :], safe=safe)
    return urllib.parse.quote(value, safe=safe)


def _replace_with_url_variants(
    text: str,
    mapping: Mapping[str, str],
    *,
    quote_safe: str,
    word_boundary: bool = False,
) -> str:
    """Replace mapped mirror refs/relpaths/stems across raw, `%20`, and full percent-encoded forms."""
    if not text or not mapping:
        return text
    has_pct = "%" in text
    pairs: dict[str, str] = {}
    for mir, real in mapping.items():
        if not mir or mir == real:
            continue
        pairs[mir] = real
        if not has_pct:
            continue
        enc_space_mir = mir.replace(" ", "%20")
        if enc_space_mir != mir:
            enc_space_real = real.replace(" ", "%20")
            if enc_space_mir != enc_space_real and enc_space_mir not in pairs and enc_space_mir not in mapping:
                pairs[enc_space_mir] = enc_space_real
        enc_full_mir = _quote_preserving_uri_scheme(mir, safe=quote_safe)
        if enc_full_mir != mir:
            enc_full_real = _quote_preserving_uri_scheme(real, safe=quote_safe)
            if enc_full_mir != enc_full_real and enc_full_mir not in pairs and enc_full_mir not in mapping:
                pairs[enc_full_mir] = enc_full_real
    cur = text
    for src in sorted(pairs.keys(), key=len, reverse=True):
        if src not in cur:
            continue
        dst = pairs[src]
        if word_boundary:
            cur = re.sub(
                rf"(?:(?<!\w)|(?<=%[0-9A-Fa-f]{{2}})){re.escape(src)}(?!\w)",
                lambda _m, _dst=dst: _dst,
                cur,
            )
        else:
            cur = cur.replace(src, dst)
    return cur


@dataclass(frozen=True)
class SandboxWorkspace:
    """One mounted masked mirror workspace exposed to a sandboxed frontier agent."""

    name: str
    config: ProjectMirrorConfig
    description: str = ""

    def __post_init__(self) -> None:
        clean = str(self.name or "").strip()
        if not _SAFE_WORKSPACE_NAME_RE.fullmatch(clean):
            raise ContractValidationError(
                f"Invalid workspace name {self.name!r}; use 1-32 alphanumeric/._- characters."
            )
        if not isinstance(self.config, ProjectMirrorConfig):
            raise ContractValidationError("SandboxWorkspace.config must be a ProjectMirrorConfig.")
        object.__setattr__(self, "name", clean)


@dataclass(frozen=True)
class ProposedAction:
    """Structured host-boundary action proposed by a sandboxed agent."""

    proposal_id: str
    kind: str
    title: str
    command_preview: str = ""
    args: dict[str, Any] = field(default_factory=dict)
    requires_confirmation: bool = True
    status: Literal["pending_confirmation", "executed", "blocked_policy", "failed"] = "pending_confirmation"
    reason: str = ""
    output: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.proposal_id, str) or not self.proposal_id.strip():
            raise ContractValidationError("ProposedAction.proposal_id must be a non-empty string.")
        if not isinstance(self.kind, str) or not _SAFE_ACTION_KIND_RE.fullmatch(self.kind.strip()):
            raise ContractValidationError(f"Invalid ProposedAction.kind: {self.kind!r}.")
        if not isinstance(self.title, str) or not self.title.strip():
            raise ContractValidationError("ProposedAction.title must be a non-empty string.")
        if not isinstance(self.command_preview, str):
            raise ContractValidationError("ProposedAction.command_preview must be a string.")
        if not isinstance(self.args, Mapping):
            raise ContractValidationError("ProposedAction.args must be a mapping.")
        if not isinstance(self.requires_confirmation, bool):
            raise ContractValidationError("ProposedAction.requires_confirmation must be a bool.")
        object.__setattr__(self, "proposal_id", self.proposal_id.strip())
        object.__setattr__(self, "kind", self.kind.strip())
        object.__setattr__(self, "title", self.title.strip())
        object.__setattr__(self, "args", dict(self.args))

    def to_dict(self) -> dict[str, Any]:
        return {
            "proposal_id": self.proposal_id,
            "kind": self.kind,
            "title": self.title,
            "command_preview": self.command_preview,
            "args": dict(self.args),
            "requires_confirmation": self.requires_confirmation,
            "status": self.status,
            "reason": self.reason,
            "output": self.output,
        }

    def to_audit_dict(self) -> dict[str, Any]:
        return {
            "proposal_id": sanitize_audit_text(self.proposal_id, max_length=48),
            "kind": sanitize_audit_text(self.kind, max_length=48),
            "requires_confirmation": self.requires_confirmation,
            "status": self.status,
            "reason": sanitize_audit_text(self.reason, max_length=160),
        }


@dataclass(frozen=True)
class SandboxToolStep:
    """Metadata-only trace entry for one tool invocation inside the sandbox."""

    turn: int
    tool: str
    workspace: str
    ok: bool
    elapsed_ms: float
    output_chars: int
    egress_bytes: int = 0
    detail: str = ""
    error_code: str = ""

    def to_audit_dict(self) -> dict[str, Any]:
        return {
            "turn": self.turn,
            "tool": sanitize_audit_text(self.tool, max_length=32),
            "workspace": sanitize_audit_text(self.workspace, max_length=48),
            "ok": self.ok,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "output_chars": self.output_chars,
            "egress_bytes": self.egress_bytes,
            "detail": sanitize_audit_text(self.detail, max_length=160),
            "error_code": sanitize_audit_text(self.error_code, max_length=48),
        }


def format_limits_summary(
    limits_hit: Sequence[str],
    strict_hits: Sequence[str] = (),
) -> str:
    """Format a concise, transparent human-readable summary of active guardrails and limits.

    Never includes raw strict file contents; lists only safe relative paths for STRICT hits.
    """
    notes: list[str] = []
    seen_notes: set[str] = set()

    def _add(text: str) -> None:
        cleaned = text.strip()
        if cleaned and cleaned not in seen_notes:
            seen_notes.add(cleaned)
            notes.append(cleaned)

    safe_strict_paths = tuple(
        dict.fromkeys(
            sanitize_audit_text(str(p).strip(), max_length=160)
            for p in strict_hits
            if isinstance(p, str) and p.strip()
        )
    )
    strict_suffix = ""
    if safe_strict_paths:
        shown = ", ".join(safe_strict_paths[:5])
        extra = f" (+{len(safe_strict_paths) - 5} more)" if len(safe_strict_paths) > 5 else ""
        strict_suffix = f" ({shown}{extra})"

    for raw in limits_hit:
        code = str(raw or "").strip()
        if not code:
            continue
        if code in ("auto_routed_local_for_strict", _AUTO_LOCAL_LIMIT_NOTE):
            _add(_AUTO_LOCAL_LIMIT_NOTE + (f" [STRICT: {', '.join(safe_strict_paths[:5])}]" if safe_strict_paths else ""))
        elif code == "strict_files_withheld":
            _add(
                f"STRICT-protected file(s) withheld from cloud{strict_suffix}; "
                "allowlist specific files (masked) in Privacy Control Center -> Sandbox -> Strict File Exceptions"
            )
        elif code == "wall_clock_limit":
            _add("Wall-clock safety time limit reached (stopped tool exploration early)")
        elif code == "max_turns_reached":
            _add("Reached maximum tool-exploration turns")
        elif code == "local_only_lockdown":
            _add("Cloud frontier disabled under local-only lockdown / Maximum Privacy")
        elif code == "circuit_breaker_dead_end":
            _add("Stopped early after repeated policy or availability dead ends")
        elif code == "local_strict_fallback_unavailable":
            _add("Local-only fallback was unavailable for STRICT note(s)")
        elif code.startswith("tool_disabled:"):
            tool_nm = sanitize_audit_text(code.split(":", 1)[1], max_length=48) or "unknown"
            _add(f"Tool `{tool_nm}` disabled by policy")
        else:
            _add(sanitize_audit_text(code, max_length=180))

    if not notes and safe_strict_paths:
        _add(f"STRICT-protected file(s) encountered{strict_suffix}")
    if not notes:
        return ""
    return "Active limits/guardrails: " + "; ".join(notes) + "."


@dataclass(frozen=True)
class SandboxAgentResult:
    """Final result from a sandboxed agent run (with locally re-hydrated answer)."""

    status: SandboxStatus
    final_answer: str
    masked_final_answer: str = ""
    turns_used: int = 0
    steps: tuple[SandboxToolStep, ...] = ()
    files_read: tuple[str, ...] = ()
    edited_files: tuple[str, ...] = ()
    proposed_actions: tuple[ProposedAction, ...] = ()
    entities_masked_counts: dict[str, int] = field(default_factory=dict)
    hidden_items: list[dict[str, str]] = field(default_factory=list)
    web_searches: int = 0
    bytes_outbound: int = 0
    unrestored_tokens: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    limits_hit: tuple[str, ...] = ()
    strict_hits: tuple[str, ...] = ()
    limits_summary: str = ""
    elapsed_ms: float = 0.0
    error: str | None = None

    def __post_init__(self) -> None:
        if not self.limits_summary and (self.limits_hit or self.strict_hits):
            object.__setattr__(
                self,
                "limits_summary",
                format_limits_summary(self.limits_hit, self.strict_hits),
            )

    def format_limits_summary(self) -> str:
        """Return a concise human-readable summary of all guardrails/limits hit during this run."""
        return self.limits_summary or format_limits_summary(self.limits_hit, self.strict_hits)

    def to_audit_dict(self) -> dict[str, Any]:
        """Strictly metadata-only audit summary (zero raw prompts, answers, original PII, or hidden_items)."""
        return {
            "status": self.status,
            "turns_used": self.turns_used,
            "step_count": len(self.steps),
            "files_read_count": len(self.files_read),
            "edited_files_count": len(self.edited_files),
            "proposed_actions_count": len(self.proposed_actions),
            "proposed_actions": [p.to_audit_dict() for p in self.proposed_actions],
            "entities_masked_counts": dict(self.entities_masked_counts),
            "hidden_items_count": len(self.hidden_items),
            "web_searches": self.web_searches,
            "bytes_outbound": self.bytes_outbound,
            "unrestored_token_count": len(self.unrestored_tokens),
            "answer_chars": len(self.final_answer),
            "elapsed_ms": round(self.elapsed_ms, 2),
            "warnings": [sanitize_audit_text(w, max_length=200) for w in self.warnings],
            "limits_hit": [sanitize_audit_text(x, max_length=160) for x in self.limits_hit],
            "strict_hits_count": len(self.strict_hits),
            "error": sanitize_audit_text(self.error, max_length=200) if self.error else None,
            "steps": [s.to_audit_dict() for s in self.steps],
        }


def _rewrite_source_paths_to_mirror_paths(
    text: str,
    workspaces: Sequence[SandboxWorkspace],
    stores: Mapping[str, ProjectPseudonymStore],
    extra_path_rewrites: Mapping[str, str] = (),
) -> tuple[str, dict[str, str]]:
    """Rewrite absolute `source_root/<rel>` (and extra allowlisted dirs) into safe `ws/<mir_rel>`."""
    out = text
    mirror_to_display: dict[str, str] = {}
    if extra_path_rewrites:
        for raw_prefix in sorted(extra_path_rewrites.keys(), key=len, reverse=True):
            target_prefix = str(extra_path_rewrites[raw_prefix]).strip().rstrip("/")
            if not raw_prefix or not target_prefix:
                continue
            for pfx in sorted({raw_prefix, raw_prefix.rstrip("/")}, key=len, reverse=True):
                if pfx and pfx in out:
                    pat = re.compile(re.escape(pfx) + r"/([^\s\"'`<>()\[\]{},;]+)")

                    def _repl_extra(m: re.Match[str], _tgt: str = target_prefix) -> str:
                        rel = m.group(1).strip().lstrip("/")
                        return f"{_tgt}/{rel}"

                    out = pat.sub(_repl_extra, out)

    ordered = sorted(
        workspaces,
        key=lambda w: len(str(w.config.source_root.resolve())),
        reverse=True,
    )
    for ws in ordered:
        src_resolved = str(ws.config.source_root.resolve())
        src_raw = str(ws.config.source_root.expanduser())
        store = stores.get(ws.name)
        for prefix in sorted({src_resolved, src_raw}, key=len, reverse=True):
            if not prefix or prefix not in out:
                continue
            pat = re.compile(re.escape(prefix) + r"/([^\s\"'`<>()\[\]{},;]+)")

            def _repl(m: re.Match[str], _ws: SandboxWorkspace = ws, _st: ProjectPseudonymStore | None = store) -> str:
                rel = m.group(1).strip().lstrip("/")
                mir_rel = rel
                if _st is not None and rel in _st.real_relpath_to_mirror_relpath:
                    mir_rel = _st.real_relpath_to_mirror_relpath[rel]
                safe_ref = f"{_ws.name}/{mir_rel}"
                mirror_to_display[safe_ref] = f"{_ws.name}/{rel}"
                return safe_ref

            out = pat.sub(_repl, out)
            if prefix in out:
                out = out.replace(prefix, f"[{ws.name}_root]")
    return out, mirror_to_display


def _token_label(token: str) -> str:
    inner = token[2:-2] if token.startswith("<<") and token.endswith(">>") else token
    parts = inner.rsplit("_", 2)
    return parts[0] if len(parts) == 3 and parts[0] else "ENTITY"


def _extract_redaction_diffs(before: str, after: str) -> list[tuple[str, str, str]]:
    """Return `[(label, original, placeholder), ...]` for redaction markers introduced in `after`."""
    if before == after or not _REDACTION_MARKER_RE.search(after):
        return []
    out: list[tuple[str, str, str]] = []
    sm = difflib.SequenceMatcher(None, before, after)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag != "replace":
            continue
        orig_seg = before[i1:i2].strip()
        new_seg = after[j1:j2].strip()
        markers = list(_REDACTION_MARKER_RE.finditer(new_seg))
        if len(markers) == 1 and orig_seg:
            m = markers[0]
            out.append((m.group(1), orig_seg, m.group(0)))
        else:
            for m in markers:
                out.append((m.group(1), orig_seg or "[redacted]", m.group(0)))
    return out


class _ShieldTracker:
    """Tracks real masked and stripped items touched across a single sandboxed run."""

    def __init__(self) -> None:
        self.counts: dict[str, int] = {}
        self.items: list[dict[str, str]] = []
        self._seen: set[tuple[str, str, str, str]] = set()

    def record_item(
        self,
        label: str,
        original: str,
        placeholder: str,
        action: Literal["masked", "stripped"],
    ) -> None:
        norm_lbl = str(label or "").strip().upper()
        orig = re.sub(r"[\r\n\t\x00-\x1f\x7f]+", " ", str(original or "")).strip()[:200]
        ph = re.sub(r"[\r\n\t\x00-\x1f\x7f]+", " ", str(placeholder or "")).strip()[:160]
        if not norm_lbl or not orig or not ph:
            return
        key = (norm_lbl, orig, ph, action)
        if key in self._seen:
            return
        self._seen.add(key)
        self.counts[norm_lbl] = self.counts.get(norm_lbl, 0) + 1
        self.items.append(
            {
                "label": norm_lbl,
                "original": orig,
                "placeholder": ph,
                "action": action,
            }
        )

    def record_hard_redactions(
        self,
        before: str,
        after: str,
        perm_counts: Mapping[str, int],
    ) -> None:
        if not perm_counts:
            return
        diffs = _extract_redaction_diffs(before, after)
        seen_labels: dict[str, int] = {}
        for lbl, orig, ph in diffs:
            norm_lbl = "SECRET" if lbl == "AUTH" else lbl
            self.record_item(norm_lbl, orig, ph, "stripped")
            seen_labels[norm_lbl] = seen_labels.get(norm_lbl, 0) + 1
        for raw_lbl, cnt in perm_counts.items():
            if not isinstance(cnt, int) or cnt <= 0:
                continue
            norm_lbl = str(raw_lbl).strip().upper()
            if seen_labels.get(norm_lbl, 0) == 0:
                self.record_item(norm_lbl, f"[{norm_lbl.lower()}_redacted]", f"[{norm_lbl}_REDACTED]", "stripped")

    def record_custom_strips(self, before: str, after: str, hit_count: int) -> None:
        if hit_count <= 0 or before == after:
            return
        diffs = _extract_redaction_diffs(before, after)
        recorded = False
        for lbl, orig, ph in diffs:
            if lbl == "CUSTOM":
                self.record_item("CUSTOM_REDACTED", orig, ph, "stripped")
                recorded = True
        if not recorded:
            self.record_item("CUSTOM_REDACTED", "[custom_term]", "[CUSTOM_REDACTED]", "stripped")

    def record_tokens_in_text(
        self,
        text: str,
        stores: Mapping[str, ProjectPseudonymStore],
        sessions: Mapping[str, AirlockSession],
        extra_sessions: Sequence[AirlockSession] = (),
    ) -> None:
        if not text or "<<" not in text:
            return
        for tok in TYPED_TOKEN_RE.findall(text):
            real_val: str | None = None
            for store in stores.values():
                if tok in store.mask_to_real:
                    real_val = store.mask_to_real[tok]
                    break
            if real_val is None:
                for sess in sessions.values():
                    if tok in sess.vault.mask_to_real:
                        real_val = sess.vault.mask_to_real[tok]
                        break
            if real_val is None:
                for ext in extra_sessions:
                    if tok in ext.vault.mask_to_real:
                        real_val = ext.vault.mask_to_real[tok]
                        break
            if real_val:
                self.record_item(_token_label(tok), real_val, tok, "masked")

    def merge_hidden_items(
        self,
        items: Sequence[Mapping[str, Any]],
        extra_counts: Mapping[str, int] | None = None,
    ) -> None:
        for item in items:
            if not isinstance(item, Mapping):
                continue
            lbl = str(item.get("label") or "")
            orig = str(item.get("original") or "")
            ph = str(item.get("placeholder") or "")
            act = str(item.get("action") or "masked").strip().lower()
            if act not in ("masked", "stripped"):
                act = "masked"
            self.record_item(lbl, orig, ph, act)  # type: ignore[arg-type]
        if extra_counts:
            for k, v in extra_counts.items():
                norm_k = str(k).strip().upper()
                if isinstance(v, int) and not isinstance(v, bool) and v > 0 and norm_k:
                    if norm_k not in self.counts:
                        self.counts[norm_k] = v


_MIRROR_MAP_INTERNAL_TOP_DIRS: frozenset[str] = frozenset({".git", LIVE_DIR_PREFIX, ".agents"})
_MIRROR_MAP_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def _normalize_masked_mirror_relpath(raw: Any) -> str | None:
    """Validate and normalize an already-masked mirror relpath; return None if unsafe."""
    if not isinstance(raw, str):
        return None
    if "\x00" in raw or "\r" in raw or "\n" in raw:
        return None
    cleaned = raw.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if not cleaned or cleaned.startswith("/") or cleaned.startswith("~"):
        return None
    if _MIRROR_MAP_WIN_DRIVE_RE.match(cleaned):
        return None
    parts = [p for p in cleaned.split("/") if p]
    if not parts:
        return None
    if any(p in (".", "..") for p in parts):
        return None
    if parts[0].lower() in _MIRROR_MAP_INTERNAL_TOP_DIRS:
        return None
    return "/".join(parts)


def _truncate_mirror_map_utf8_safe(text: str, max_chars: int) -> str:
    """Truncate text strictly to ``<= max_chars`` valid UTF-8 characters."""
    safe = text.encode("utf-8", errors="ignore").decode("utf-8")
    if len(safe) <= max_chars:
        return safe
    suffix = "\n... [truncated]"
    if max_chars <= len(suffix):
        short_suffix = "..."
        if max_chars <= len(short_suffix):
            return safe[:max_chars]
        return safe[: max_chars - len(short_suffix)].rstrip() + short_suffix
    budget = max_chars - len(suffix)
    cut = safe[:budget]
    last_nl = cut.rfind("\n")
    if last_nl > 0:
        cut = cut[:last_nl]
    return cut.rstrip() + suffix


_COMPACT_MAP_GENERIC_EXCLUDED_STEMS: frozenset[str] = frozenset({
    "readme",
    "index",
    "notes",
    "note",
    "main",
    "init",
    "__init__",
    "todo",
    "changelog",
    "license",
    "summary",
    "overview",
    "draft",
    "untitled",
    "test",
    "config",
    "settings",
    "data",
    "file",
    "doc",
    "docs",
})


def _normalize_excluded_relpath(raw: Any) -> str | None:
    """Normalize a manifest or mapping relpath for fail-closed exclusion tracking."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.strip("/")
    return cleaned or None


def _verify_compact_mirror_map_leak_free(
    text: str,
    loaded_projects: Sequence[tuple[ProjectMirrorConfig, ProjectPseudonymStore]],
    excluded_real_paths: Sequence[str],
    *,
    candidate_paths: Sequence[str] = (),
) -> None:
    """Fail closed if any local path, hard-floor secret, custom term, or unmasked real entity/path appears."""
    if not text and not candidate_paths:
        return
    if text and _has_surviving_local_path(text):
        raise MirrorSecurityError("Compact mirror map blocked: local filesystem path detected.")
    if text:
        _, residual_hard = hard_redact_mirror_text(text, preserve_code_syntax=False)
        if residual_hard:
            raise MirrorSecurityError(
                f"Compact mirror map blocked: hard safety floor item survived ({sorted(residual_hard)})."
            )

    text_low = text.lower()
    candidate_low_set = {p.lower() for p in candidate_paths if p}
    candidate_blob = "\n".join(p for p in candidate_paths if p)
    candidate_blob_low = candidate_blob.lower()

    for raw_exc in excluded_real_paths:
        norm_exc = _normalize_excluded_relpath(raw_exc)
        if not norm_exc or len(norm_exc) < 4:
            continue
        exc_low = norm_exc.lower()
        if exc_low in candidate_low_set or exc_low in text_low:
            raise MirrorSecurityError(
                "Compact mirror map blocked: excluded STRICT real path appeared in output."
            )
        exc_path_obj = Path(norm_exc)
        exc_base = exc_path_obj.name
        exc_stem = exc_path_obj.stem
        if len(exc_stem) >= 4 and exc_stem.lower() not in _COMPACT_MAP_GENERIC_EXCLUDED_STEMS:
            needles: list[str] = []
            if len(exc_base) >= 4:
                needles.append(exc_base)
            if exc_stem != exc_base:
                needles.append(exc_stem)
            for needle in needles:
                needle_low = needle.lower()
                in_text = needle_low in text_low
                in_cands = bool(candidate_blob_low) and needle_low in candidate_blob_low
                if not in_text and not in_cands:
                    continue
                left_b = r"(?<!\w)" if (needle[0].isalnum() or needle[0] == "_") else ""
                right_b = r"(?!\w)" if (needle[-1].isalnum() or needle[-1] == "_") else ""
                pat = f"{left_b}{re.escape(needle)}{right_b}"
                if (in_text and re.search(pat, text, re.IGNORECASE)) or (
                    in_cands and re.search(pat, candidate_blob, re.IGNORECASE)
                ):
                    raise MirrorSecurityError(
                        "Compact mirror map blocked: excluded STRICT filename appeared in output."
                    )

    for cfg, store in loaded_projects:
        if cfg.custom_strip_terms and (
            (text and _has_surviving_custom_term(text, cfg.custom_strip_terms))
            or (candidate_blob and _has_surviving_custom_term(candidate_blob, cfg.custom_strip_terms))
        ):
            raise MirrorSecurityError(
                "Compact mirror map blocked: configured Never-Send custom strip term appeared in output."
            )
        session = store.build_airlock_session(cfg)
        try:
            session.verify_no_outbound_leaks(text, preserve_code_syntax=False)
        except AirlockSecurityError as exc:
            raise MirrorSecurityError(
                f"Compact mirror map blocked by outbound leak guard: {exc}"
            ) from exc
        for mask_tok, real_val in store.mask_to_real.items():
            if not isinstance(real_val, str) or len(real_val) < 4:
                continue
            lbl = _token_label(mask_tok)
            if lbl in {"DATE", "AMOUNT"}:
                continue
            real_low = real_val.lower()
            in_text = real_low in text_low
            in_cands = bool(candidate_blob_low) and real_low in candidate_blob_low
            if not in_text and not in_cands:
                continue
            left_b = r"(?<!\w)" if (real_val[0].isalnum() or real_val[0] == "_") else ""
            right_b = r"(?!\w)" if (real_val[-1].isalnum() or real_val[-1] == "_") else ""
            pat = f"{left_b}{re.escape(real_val)}{right_b}"
            if (in_text and re.search(pat, text, re.IGNORECASE)) or (
                in_cands and re.search(pat, candidate_blob, re.IGNORECASE)
            ):
                raise MirrorSecurityError(
                    f"Compact mirror map blocked: unmasked {lbl} entity appeared in output."
                )
        for real_stem, mir_stem in store.real_stem_to_mirror_stem.items():
            if not real_stem or len(real_stem) < 4 or real_stem == mir_stem:
                continue
            real_low = real_stem.lower()
            in_text = real_low in text_low
            in_cands = bool(candidate_blob_low) and real_low in candidate_blob_low
            if not in_text and not in_cands:
                continue
            left_b = r"(?<!\w)" if (real_stem[0].isalnum() or real_stem[0] == "_") else ""
            right_b = r"(?!\w)" if (real_stem[-1].isalnum() or real_stem[-1] == "_") else ""
            pat = f"{left_b}{re.escape(real_stem)}{right_b}"
            if (in_text and re.search(pat, text, re.IGNORECASE)) or (
                in_cands and re.search(pat, candidate_blob, re.IGNORECASE)
            ):
                raise MirrorSecurityError(
                    "Compact mirror map blocked: unmasked real filename stem appeared in output."
                )


def build_compact_mirror_map(
    configs: Sequence[ProjectMirrorConfig],
    *,
    max_chars: int = 2000,
    max_entries_per_project: int = 50,
    keystore: MirrorKeyStore | None = None,
) -> str:
    """Build a concise, deterministic Turn-1 layout map from already-masked mirror relpaths.

    Reads ONLY already-masked mirror relpaths from each project's
    ``ProjectPseudonymStore.file_manifest`` (excluding any ``excluded_strict`` or
    ``blocked`` entries, and falling back to ``mirror_relpath_to_real_relpath`` keys
    only when ``file_manifest`` is empty). NEVER reads or exposes real/unmasked paths
    or filenames, and runs fail-closed outbound leak verification before returning.
    """
    if isinstance(configs, (str, bytes, bytearray)) or not isinstance(configs, Sequence):
        raise ContractValidationError("configs must be a sequence of ProjectMirrorConfig.")
    if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars < 1:
        raise ContractValidationError("max_chars must be a positive integer.")
    if (
        isinstance(max_entries_per_project, bool)
        or not isinstance(max_entries_per_project, int)
        or max_entries_per_project < 1
    ):
        raise ContractValidationError("max_entries_per_project must be a positive integer.")

    norm_configs: list[ProjectMirrorConfig] = []
    for idx, cfg in enumerate(configs):
        if not isinstance(cfg, ProjectMirrorConfig):
            raise ContractValidationError(
                f"configs[{idx}] must be a ProjectMirrorConfig instance."
            )
        norm_configs.append(cfg)

    if not norm_configs:
        return ""

    sections: list[str] = []
    loaded_projects: list[tuple[ProjectMirrorConfig, ProjectPseudonymStore]] = []
    excluded_real_paths: list[str] = []
    all_candidate_paths: list[str] = []

    for cfg in norm_configs:
        try:
            store = ProjectPseudonymStore.load(
                cfg.state_dir,
                project_id=cfg.project_id,
                keystore=keystore,
            )
        except FileNotFoundError:
            sections.append(f"Workspace '{cfg.project_id}' ({cfg.profile}, 0 files — not synced)")
            continue

        loaded_projects.append((cfg, store))
        masked_paths: set[str] = set()
        project_excluded_low: set[str] = set()
        if store.file_manifest:
            for real_key, meta in store.file_manifest.items():
                if not isinstance(meta, Mapping):
                    continue
                is_excluded = (
                    bool(meta.get("excluded_strict"))
                    or bool(meta.get("blocked"))
                    or str(meta.get("status") or "").strip().lower() == "blocked"
                )
                if is_excluded:
                    norm_real = _normalize_excluded_relpath(real_key)
                    if norm_real is not None:
                        excluded_real_paths.append(norm_real)
                        project_excluded_low.add(norm_real.lower())
                    norm_exc_mir = _normalize_excluded_relpath(meta.get("mirror_relpath"))
                    if norm_exc_mir is not None:
                        project_excluded_low.add(norm_exc_mir.lower())
                        if norm_exc_mir != norm_real:
                            excluded_real_paths.append(norm_exc_mir)
                    continue
                norm_mir = _normalize_masked_mirror_relpath(meta.get("mirror_relpath"))
                if norm_mir is not None:
                    masked_paths.add(norm_mir)
        elif store.mirror_relpath_to_real_relpath:
            for mir_key, real_val in store.mirror_relpath_to_real_relpath.items():
                norm_mir = _normalize_masked_mirror_relpath(mir_key)
                norm_real = _normalize_excluded_relpath(real_val)
                is_fallback_excluded = False
                if norm_real is not None:
                    if _is_hard_locked_secret_file(norm_real):
                        is_fallback_excluded = True
                    elif cfg.profile == "vault" and cfg.exclude_strict:
                        override = resolve_strict_override(
                            norm_real,
                            strict_allowlist=cfg.strict_allowlist,
                            strict_additions=cfg.strict_additions,
                            case_insensitive=True,
                        )
                        if override == "sensitive" or (
                            override != "normal"
                            and classify_note_sensitivity(norm_real, "") == SensitivityLevel.STRICT
                        ):
                            is_fallback_excluded = True
                if not is_fallback_excluded and norm_mir is not None and _is_hard_locked_secret_file(norm_mir):
                    is_fallback_excluded = True
                if is_fallback_excluded:
                    if norm_real is not None:
                        excluded_real_paths.append(norm_real)
                        project_excluded_low.add(norm_real.lower())
                    if norm_mir is not None:
                        project_excluded_low.add(norm_mir.lower())
                        if norm_mir != norm_real:
                            excluded_real_paths.append(norm_mir)
                    continue
                if norm_mir is not None:
                    masked_paths.add(norm_mir)

        # Record pre-filter candidate paths for fail-closed leak verification, and strip
        # any normalized excluded paths from `masked_paths` BEFORE rendering.
        all_candidate_paths.extend(sorted(masked_paths))
        if project_excluded_low:
            masked_paths = {p for p in masked_paths if p.lower() not in project_excluded_low}

        visible = sorted(masked_paths)
        if not visible:
            sections.append(f"Workspace '{cfg.project_id}' ({cfg.profile}, 0 files)")
            continue

        root_files = [p for p in visible if "/" not in p]
        by_dir: dict[str, list[str]] = {}
        for rel in visible:
            if "/" in rel:
                top_dir, rest = rel.split("/", 1)
                by_dir.setdefault(top_dir, []).append(rest)
        dir_names = sorted(by_dir.keys())

        total_file_word = "file" if len(visible) == 1 else "files"
        lines: list[str] = [
            f"Workspace '{cfg.project_id}' ({cfg.profile}, {len(visible)} {total_file_word}):"
        ]
        remaining_budget = max_entries_per_project

        # Reserve room so top-level folders stay visible even when many root files exist.
        if root_files and remaining_budget > 0:
            if dir_names:
                reserved_for_dirs = min(len(dir_names), max(1, max_entries_per_project // 2))
                root_cap = min(len(root_files), max(1, remaining_budget - reserved_for_dirs))
            else:
                root_cap = min(len(root_files), remaining_budget)
            shown_root = root_files[:root_cap]
            extra_root = len(root_files) - len(shown_root)
            suffix = f" (+{extra_root} more)" if extra_root > 0 else ""
            lines.append(f"  root ({len(root_files)}): {', '.join(shown_root)}{suffix}")
            remaining_budget = max(0, remaining_budget - len(shown_root))

        if dir_names:
            shown_dirs = 0
            for idx, top_dir in enumerate(dir_names):
                if remaining_budget <= 0:
                    break
                files_in_dir = by_dir[top_dir]
                dirs_left_after = len(dir_names) - idx - 1
                # Keep at least 1 slot per remaining folder before spending extra slots on samples.
                avail_for_this = max(1, remaining_budget - dirs_left_after)
                sample_cap = min(len(files_in_dir), 4, avail_for_this)
                # Prefer shallow files first, then deterministic alphabetical order.
                ordered_samples = sorted(
                    files_in_dir,
                    key=lambda rel_sub: (rel_sub.count("/"), rel_sub),
                )
                samples = ordered_samples[:sample_cap]
                extra_in_dir = len(files_in_dir) - len(samples)
                file_word = "file" if len(files_in_dir) == 1 else "files"
                if samples:
                    more = f" (+{extra_in_dir} more)" if extra_in_dir > 0 else ""
                    lines.append(
                        f"  {top_dir}/ ({len(files_in_dir)} {file_word}): {', '.join(samples)}{more}"
                    )
                    remaining_budget = max(0, remaining_budget - len(samples))
                else:
                    lines.append(f"  {top_dir}/ ({len(files_in_dir)} {file_word})")
                    remaining_budget = max(0, remaining_budget - 1)
                shown_dirs += 1

            hidden_dirs = len(dir_names) - shown_dirs
            if hidden_dirs > 0:
                lines.append(f"  ... (+{hidden_dirs} more folders)")

        sections.append("\n".join(lines))

    raw_output = "\n\n".join(sections)
    bounded = _truncate_mirror_map_utf8_safe(raw_output, max_chars)
    _verify_compact_mirror_map_leak_free(
        bounded,
        loaded_projects,
        excluded_real_paths,
        candidate_paths=all_candidate_paths,
    )
    return bounded


__all__ = [
    "DEFAULT_MAX_FILE_BYTES",
    "DEFAULT_MAX_TURNS",
    "DEFAULT_MAX_WALL_SECONDS",
    "DEFAULT_PROPOSAL_MAX_AGE_SECONDS",
    "DEFAULT_PROPOSAL_MAX_BYTES",
    "DEFAULT_STRICT_STUB_TEXT",
    "HARD_SAFETY_FLOOR_LABELS",
    "LIVE_DIR_PREFIX",
    "LocalStrictFallbackFn",
    "MIRROR_BRANCH_NAME",
    "MIRROR_MANIFEST_SCHEMA_VERSION",
    "MIRROR_PARALLEL_BATCH_SIZE",
    "MIRROR_PARALLEL_MAX_WORKERS",
    "MIRROR_REGISTRY_SCHEMA_VERSION",
    "MIRROR_STORE_SCHEMA_VERSION",
    "MIRROR_SYNC_LOCK_FILENAME",
    "MIRROR_SYNC_PROGRESS_FILENAME",
    "MIRROR_SYNC_PROGRESS_MAX_BYTES",
    "MIRROR_SYNC_PROGRESS_SCHEMA_VERSION",
    "MIRROR_SYNC_PROGRESS_STALE_SECONDS",
    "MirrorApplyResult",
    "MirrorConflictError",
    "MirrorDiffReport",
    "MirrorFileDiff",
    "MirrorMode",
    "MirrorOnboardReport",
    "MirrorProfile",
    "MirrorProjectEntry",
    "MirrorProjectRegistry",
    "MirrorSecurityError",
    "MirrorSyncResult",
    "ProjectMirrorConfig",
    "ProjectPseudonymStore",
    "ProposedAction",
    "SANDBOX_AGENT_SYSTEM_PREFIX",
    "SANDBOX_DEAD_END_ERROR_CODES",
    "SENSITIVE_REASON_LABELS",
    "STAGED_PROPOSAL_SCHEMA_VERSION",
    "STANDARD_SENSITIVE_HOME_RELDIRS",
    "SandboxAgentError",
    "SandboxAgentResult",
    "SandboxRunResult",
    "SandboxStatus",
    "SandboxToolStep",
    "SandboxWorkspace",
    "StagedProposal",
    "StagedProposalFile",
    "StagedProposalStore",
    "StrictFilePolicy",
    "VALID_SENSITIVE_REASONS",
    "_ESCAPED_TOKEN_RE",
    "_ShieldTracker",
    "_replace_with_url_variants",
    "_rewrite_source_paths_to_mirror_paths",
    "apply_mirror_diff",
    "apply_staged_proposal",
    "build_compact_mirror_map",
    "build_mirror_sync_progress",
    "build_seatbelt_sandbox_profile",
    "classify_note_sensitivity",
    "classify_note_sensitivity_with_reason",
    "cleanup_stale_cow_clones",
    "count_mirror_git_pending_changes",
    "create_cow_mirror_clone",
    "derive_safe_project_id",
    "detect_mirror_profile",
    "extract_proposal_id_from_turns",
    "format_limits_summary",
    "generate_proposal_id",
    "hard_redact_mirror_text",
    "has_plaintext_pseudonym_maps",
    "inspect_mirror_diff",
    "migrate_pseudonym_store_encryption",
    "onboard_project_mirror",
    "read_mirror_sync_progress",
    "reoverlay_staged_proposal",
    "resolve_strict_override",
    "run_in_masked_sandbox",
    "stage_mirror_diff_as_proposal",
    "stage_mirror_proposal",
    "sync_project_mirror",
    "write_mirror_sync_progress",
]
