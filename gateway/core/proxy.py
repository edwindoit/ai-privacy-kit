"""Local OpenAI & Anthropic Compatible Streaming Privacy Proxy (Python 3 stdlib only).

Security & privacy invariants:
- Bind policy (fail closed):
  - Defaults strictly to loopback (`127.0.0.1:8787`), no auth required by default
    (optional high-entropy bearer token supported).
  - Opt-in Tailscale CGNAT (`100.64.0.0/10` / `fd7a:115c:a1e0::/48`) requires
    `allow_tailscale_bind=True` AND a high-entropy bearer token loaded from a
    strict `0600` non-symlink file or explicit secret env var, enforcing
    constant-time `hmac.compare_digest` Authorization checks on every non-`/health`
    endpoint.
  - Hard-refuses binding to `0.0.0.0`, `::`, RFC1918 LAN IPs, or public IPs.
- DNS rebinding protection: strict `Host` header validation (`403` on mismatch).
- Hard request body cap (`max_body_bytes`, default 2 MiB -> `413`), strict JSON
  parsing (rejects duplicate keys, `NaN`, `Infinity`), and security response headers
  (`X-Content-Type-Options: nosniff`, `Cache-Control: no-store`,
  `Referrer-Policy: no-referrer`).
- Routes requests through `PrivacyRouter`, masks outbound messages via per-session
  `AirlockSession` on Tier 3A, dispatches via pluggable `UpstreamDispatcher` (default
  safe HTTP transport using `build_safe_opener()`), re-hydrates non-streaming and
  SSE streaming responses via `StreamRehydrator` (per-block for Anthropic), and
  persists metadata-only `GatewayAuditRecord` entries to `AuditLedger`.
"""

from __future__ import annotations

import base64
from concurrent.futures import Future, ThreadPoolExecutor
import contextlib
import copy
import ctypes
from datetime import datetime, timedelta, timezone
import errno
import hashlib
import hmac
import html
import http.client
import http.server
import importlib.resources
import importlib.util
import ipaddress
import json
import math
import os
import plistlib
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import OrderedDict
from dataclasses import dataclass, field, replace as _dc_replace
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Literal, Mapping, Protocol, Sequence, runtime_checkable

from .airlock import (
    AirlockConfig,
    AirlockError,
    AirlockMode,
    AirlockSecurityError,
    AirlockSession,
    EntitySpan,
    MIN_VAULT_MAX_ENTRIES,
    OptionalDependencyError,
    StreamRehydrator,
    TokenIdMode,
    format_encoded_span_fingerprint,
)
from .browser_agent import (
    LocalBrowserDriverInfo,
    discover_local_browser_driver,
    sanitize_driver_version,
)
from .contracts import (
    AUDIT_SCHEMA_VERSION,
    BudgetExceededError,
    ContractValidationError,
    CoreGatewayError,
    EgressBlockedError,
    EgressPolicyError,
    LocalUnavailableError,
    _reject_duplicate_json_keys,
    _reject_json_constant,
    parse_strict_json as _core_parse_strict_json,
    Preset,
    RequestEnvelope,
    RoutingDecision,
    SensitivityLevel,
    SpendError,
    Tier,
    UnknownPricingError,
    VALID_PRESETS,
    normalize_preset,
    normalize_sensitivity,
)
from .control_center import (
    CONTROL_CENTER_SCHEMA_VERSION,
    CURATED_TEE_PROVIDERS,
    CURATED_ZDR_TEE_MODELS,
    ControlCenterSettings,
    ControlCenterStore,
    ControlCenterValidationError,
    DEFAULT_TEE_PROXY_URLS,
    EXECUTION_LANES,
    HARD_LOCKED_STRIP_ENTITIES,
    LOCAL_TEE_PROXY_PROVIDERS,
    LOCKED_SAFETY_INVARIANTS,
    RECOMMENDED_TEE_MODEL,
    SENSITIVE_SYSTEM_APPS_BLOCKLIST,
    TUNABLE_ENTITY_LABELS,
    VALID_TEE_PROVIDERS,
    apply_settings_custom_strip,
    build_privacy_advisor_payload,
    classify_tee_trust_level,
    compute_recommendations,
    is_local_only_lockdown,
    normalize_local_tee_proxy_endpoint,
    probe_local_endpoints,
    run_ab_comparison,
    run_privacy_sandbox,
    tee_proxy_startup_hint,
    validate_execution_lane,
)
from .dashboard import (
    compute_dashboard_analytics,
    dashboard_csp_header,
    render_dashboard_html,
)
from .diff_risk import scan_diff_risks
from .egress import (
    Reservation,
    SpendGuard,
    build_safe_opener,
    validate_egress_url,
    validate_local_endpoint_url,
)
from .gliner_learner import load_learned_person_names
from .keystore import (
    DEFAULT_PSEUDONYM_CIPHER,
    DEFAULT_PSEUDONYM_PQ_LEVEL,
    KeyFileKeyStore,
    KeyStoreError,
    MAX_SECRET_KEY_FILE_BYTES,
    MirrorKeyStore,
    VALID_KEYSTORE_BACKENDS,
    detect_pseudonym_encryption_capability,
    load_secret_key,
    resolve_default_keystore,
)
from .masked_mirror import (
    DEFAULT_PROPOSAL_MAX_AGE_SECONDS,
    MIRROR_SYNC_PROGRESS_SCHEMA_VERSION,
    MirrorConflictError,
    MirrorProjectEntry,
    MirrorProjectRegistry,
    MirrorSecurityError,
    ProjectMirrorConfig,
    ProjectPseudonymStore,
    SENSITIVE_REASON_LABELS,
    STANDARD_SENSITIVE_HOME_RELDIRS,
    StagedProposal,
    StagedProposalStore,
    VALID_SENSITIVE_REASONS,
    _classify_sync_error_code,
    _ensure_dir_nofollow,
    _is_hard_locked_secret_file,
    _is_subpath,
    _normalize_filter_relpath,
    _probe_mirror_sync_lock_held,
    _validate_config_roots,
    _validate_proposal_id,
    _validate_safe_relpath,
    apply_staged_proposal,
    build_mirror_sync_progress,
    classify_note_sensitivity,
    derive_safe_project_id,
    detect_mirror_profile,
    has_plaintext_pseudonym_maps,
    inspect_mirror_diff,
    migrate_pseudonym_store_encryption,
    onboard_project_mirror,
    read_mirror_sync_progress,
    resolve_strict_override,
    sync_project_mirror,
    write_mirror_sync_progress,
)
from .reconciler_review import (
    LocalReconcilerReviewer,
    ReconcilerFileInput,
    is_review_result_blocked,
)
from .router import PrivacyRouter, TierAvailability
from .sandbox_bridge import (
    SandboxBridgeError,
    SandboxBridgeResult,
    is_sandbox_bridge_model,
    list_sandbox_bridge_models,
    strip_airlock_model_prefix,
)
from .telemetry import (
    AuditLedger,
    DEFAULT_RECENT_LIMIT,
    DEFAULT_SHIELD_RING_MAX_EVENTS,
    LocalHiddenItem,
    LocalShieldEventLog,
    MAX_HIDDEN_ITEMS_PER_EVENT,
    MAX_RECENT_LIMIT,
    SENSITIVE_FINGERPRINT_LABELS,
    TelemetrySecurityError,
    build_audit_record,
    format_leaves_machine_summary,
    generate_trace_id,
    mask_sensitive_fingerprint,
    open_parent_dir_nofollow,
    reject_symlinks,
    sanitize_audit_text,
    sanitize_error_code,
    sanitize_tool_decisions,
    sanitize_tool_sink_decisions,
)
from .tool_restore import (
    AnthropicToolCallStreamBuffer,
    ImagePolicyBlockedError,
    MaskedProtocolRequest,
    OpenAIToolCallStreamBuffer,
    ToolProtocolError,
    ToolRestoreDecision,
    ToolSinkPolicy,
    decode_bounded_base64_image,
    mask_anthropic_request_content,
    mask_openai_request_content,
    parse_image_data_uri,
    restore_tool_call_arguments,
)
from .vision_reader import (
    ImagePolicyMode,
    ImageReadResult,
    LocalVisionReader,
    VisionReaderConfig,
    VisionSecurityError,
    parse_image_policy_mode,
)


DEFAULT_PROXY_HOST = "127.0.0.1"
DEFAULT_PROXY_PORT = 8787
DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB
DEFAULT_MAX_SSE_LINE_BYTES = 256 * 1024  # 256 KiB
DEFAULT_MAX_SSE_STREAM_BYTES = 16 * 1024 * 1024  # 16 MiB
DEFAULT_MAX_GUIDE_HTML_BYTES = 512 * 1024  # 512 KiB
DEFAULT_MAX_PREVIEW_BYTES = 32 * 1024  # 32 KiB
DEFAULT_MAX_PROPOSAL_DIFF_CHARS = 16 * 1024  # 16 KiB
DEFAULT_REQUEST_TIMEOUT_S = 30.0
DEFAULT_SESSION_TTL_S = 1800.0  # 30 minutes
DEFAULT_PROXY_VAULT_MAX_ENTRIES = 10_000
MIN_AUTO_PREFIX_USER_CHARS = 16
MAX_CLIENT_SESSION_META_CHARS = 512
_CLIENT_SESSION_HEADERS: tuple[tuple[str, str], ...] = (
    ("X-Session-Id", "header:x-session-id"),
    ("OpenAI-Session-Id", "header:openai-session-id"),
    ("Anthropic-Session-Id", "header:anthropic-session-id"),
    ("X-Conversation-Id", "header:x-conversation-id"),
)
DEFAULT_MIRRORS_CACHE_TTL_S = 15.0
DEFAULT_DASHBOARD_INITIAL_EVENTS = 60
DEFAULT_ACTIVITY_LIMIT = 50
MAX_ACTIVITY_LIMIT = 200
MAX_ACTIVITY_OFFSET = 10_000
MAX_TOOL_CALLS_PER_THREAD = 50
_TOOL_CALL_TIME_WINDOW_SECONDS = 300.0
DEFAULT_BROWSER_DRIVER_CACHE_TTL_S = 60.0
DEFAULT_BROWSER_DRIVER_REFRESH_DEBOUNCE_S = 2.0
DEFAULT_GLINER_RUN_TIMEOUT_S = 90.0
DEFAULT_DIAGNOSTICS_RATE_LIMIT_MAX = 10
DEFAULT_DIAGNOSTICS_RATE_LIMIT_WINDOW_S = 60.0

_DEFAULT_DIAGNOSTICS_LOCK = threading.Lock()
_DEFAULT_DIAGNOSTICS_RUNNERS: dict[str, Callable[..., Any]] = {}


def register_default_diagnostics_runners(
    *,
    selftest_runner: Callable[[], Any] | None = None,
    doctor_runner: Callable[..., Any] | None = None,
    bug_report_builder: Callable[..., Mapping[str, Any]] | None = None,
    selftest_sanitizer: Callable[[Any], dict[str, Any]] | None = None,
    doctor_sanitizer: Callable[[Any], dict[str, Any]] | None = None,
    text_sanitizer: Callable[[str], str] | None = None,
    cloud_retention_detector: Callable[..., Mapping[str, Any]] | None = None,
    cloud_retention_applier: Callable[..., Mapping[str, Any]] | None = None,
) -> None:
    """Register default diagnostics callables without introducing a proxy -> diagnostics import cycle."""
    with _DEFAULT_DIAGNOSTICS_LOCK:
        if selftest_runner is not None:
            _DEFAULT_DIAGNOSTICS_RUNNERS["selftest"] = selftest_runner
        if doctor_runner is not None:
            _DEFAULT_DIAGNOSTICS_RUNNERS["doctor"] = doctor_runner
        if bug_report_builder is not None:
            _DEFAULT_DIAGNOSTICS_RUNNERS["bug_report"] = bug_report_builder
        if selftest_sanitizer is not None:
            _DEFAULT_DIAGNOSTICS_RUNNERS["selftest_sanitizer"] = selftest_sanitizer
        if doctor_sanitizer is not None:
            _DEFAULT_DIAGNOSTICS_RUNNERS["doctor_sanitizer"] = doctor_sanitizer
        if text_sanitizer is not None:
            _DEFAULT_DIAGNOSTICS_RUNNERS["text_sanitizer"] = text_sanitizer
        if cloud_retention_detector is not None:
            _DEFAULT_DIAGNOSTICS_RUNNERS["cloud_retention_detector"] = cloud_retention_detector
        if cloud_retention_applier is not None:
            _DEFAULT_DIAGNOSTICS_RUNNERS["cloud_retention_applier"] = cloud_retention_applier
_DEFAULT_BROWSER_INSTALL_COMMAND = "npm install -g playwright && playwright install chromium"
_DEFAULT_DESKTOP_DRIVER_NAME = "macOS Accessibility + Local Vision"
_DEFAULT_DESKTOP_PERMISSIONS_HINT = (
    "Grant Accessibility and Screen Recording permissions in System Settings "
    "to enable local desktop control."
)
_ALLOWED_DESKTOP_PERMISSIONS: frozenset[str] = frozenset({"screen_recording", "accessibility"})
_MACOS_PRIVACY_SETTINGS_URLS: dict[str, str] = {
    "screen_recording": "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture",
    "accessibility": "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility",
}
_MAX_FRESH_TCC_PROBE_STDOUT_BYTES = 4096
_DEFAULT_FRESH_TCC_PROBE_TIMEOUT_S = 3.0
_DESKTOP_AUTO_RESTART_DELAY_S = 0.2
_MANAGED_MACOS_LAUNCHAGENT_PREFIX = "com.ai-privacy-kit."
_FRESH_MACOS_TCC_PROBE_SCRIPT = (
    "import ctypes, json\n"
    "sr = None\n"
    "ax = None\n"
    "try:\n"
    "    cg = ctypes.CDLL('/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics')\n"
    "    pf = cg.CGPreflightScreenCaptureAccess\n"
    "    pf.argtypes = []\n"
    "    pf.restype = ctypes.c_bool\n"
    "    sr = bool(pf())\n"
    "except Exception:\n"
    "    sr = None\n"
    "try:\n"
    "    aps = ctypes.CDLL('/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices')\n"
    "    axf = aps.AXIsProcessTrusted\n"
    "    axf.argtypes = []\n"
    "    axf.restype = ctypes.c_bool\n"
    "    ax = bool(axf())\n"
    "except Exception:\n"
    "    ax = None\n"
    "print(json.dumps({'screen_recording_granted': sr, 'accessibility_granted': ax}))\n"
)
_PYTHON_BASENAME_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?$", re.IGNORECASE)
_VALID_KEYSTORE_BACKENDS: frozenset[str] = VALID_KEYSTORE_BACKENDS
_DEFAULT_PSEUDONYM_CIPHER = DEFAULT_PSEUDONYM_CIPHER
_DEFAULT_PSEUDONYM_PQ_LEVEL = DEFAULT_PSEUDONYM_PQ_LEVEL
_PERMANENT_EXTRA_ENTITY_LABELS: frozenset[str] = frozenset(HARD_LOCKED_STRIP_ENTITIES) | frozenset({
    "API_KEY",
    "PRIVATE_KEY",
    "PASSWORD",
    "AUTH",
    "BSN",
    "SSN",
    "PASSPORT",
})
_SAFE_TOOL_CALL_NAMES: frozenset[str] = frozenset({
    "search_comms",
    "get_calendar",
    "search_threads",
    "web_search",
    "web_fetch",
    "web_browse",
    "desktop_act",
    "analyze_table",
    "propose_action",
    "read_image",
    "sandbox_exec",
    "spawn_subagent",
})
_MCP_TOOL_SUMMARY_RE = re.compile(
    r"^MCP\s+([a-z][a-z0-9_]{1,40})(?:\s*\([^)]{1,120}\))?:\s*(.*)$"
)
_TC_EVENT_ID_RE = re.compile(r"^tc:([A-Za-z0-9._-]{1,64}):[0-9a-f]{4,16}$")
_SUBAGENT_STATUS_RE = re.compile(
    r"\bstatus=(ok|blocked_leak|blocked|error|failed)\b", re.IGNORECASE
)
MIN_BEARER_TOKEN_LEN = 24
MIN_BEARER_DISTINCT_CHARS = 10
MIN_SESSION_ID_DISTINCT_CHARS = 6
MAX_TOKEN_FILE_BYTES = 4096
MAX_SESSIONS_IN_MEMORY = 256
MAX_UINT_DIGITS = 16

_TAILSCALE_CGNAT_V4 = ipaddress.ip_network("100.64.0.0/10")
_TAILSCALE_ULA_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")
_TS_NET_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.ts\.net$"
)
_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_MODEL_COLON_PREFIX_RE = re.compile(r"^privacy:([A-Za-z0-9-]+)(?:/(.+))?$")
_MODEL_SLASH_PREFIX_RE = re.compile(r"^privacy/([A-Za-z0-9-]+)(?:/(.+))?$")
_IDENTIFIER_HINT_RE = re.compile(
    r"(?:\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b"
    r"|(?<!\d)\+[1-9]\d{0,2}[\s.-]?\(?\d{1,4}\)?(?:[\s.-]?\d{2,4}){2,4}(?!\d))"
)
_INLINE_SCRIPT_RE = re.compile(r"<script\b[^>]*>([\s\S]*?)</script>", re.IGNORECASE)
_CONTROL_TOKEN_META_RE = re.compile(
    r"""<meta\b[^>]*\bname\s*=\s*(?:"privacy-control-token"|'privacy-control-token'|privacy-control-token)(?=[\s/>])[^>]*>[ \t]*\r?\n?""",
    re.IGNORECASE,
)
_HEAD_CLOSE_RE = re.compile(r"</head\s*>", re.IGNORECASE)
_SAFE_CONTROL_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.-]{1,256}$")
_SAFE_MIRROR_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_PROPOSAL_ACTION_PATH_RE = re.compile(r"^/v1/control/proposals/([^/]+)/(apply|reject)$")
_PREVIEW_ALLOWED_EXTS: frozenset[str] = frozenset({".md", ".markdown", ".txt", ".rst"})
_ABS_PATH_SCRUB_RE = re.compile(
    r"(?:[A-Za-z]:\\[^\s'\"<>|]+|~\/[^\s'\"<>|]+|(?<![A-Za-z0-9_:/])/(?:[A-Za-z0-9._-]+/)+[A-Za-z0-9._-]*)"
)
_LOCAL_PATH_REDACTED_MARKER = "[LOCAL_PATH_REDACTED]"
_LOCAL_PATH_REDACTED_CI_RE = re.compile(r"\[local_path_redacted\]", re.IGNORECASE)
_ALLOWED_ACTIVITY_SENSITIVITIES: frozenset[str] = frozenset(
    {"strict", "high", "medium", "low", "public", "unknown"}
)
_SAFE_ACTIVITY_ENTITY_LABEL_RE = re.compile(r"^[A-Z0-9][A-Z0-9_.-]{0,31}$")
_MAX_ACTIVITY_ENTITY_LABELS = 64
_STRICT_GROUP_ORDER: tuple[str, ...] = ("health", "tax_payroll", "legal_hr", "personal", "other")
_SECRET_SCAN_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".obsidian",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        "dist",
        "build",
    }
)
_STRICT_GROUP_TOKENS: dict[str, frozenset[str]] = {
    "health": frozenset(
        {
            "health",
            "medical",
            "medisch",
            "gezondheid",
            "doctor",
            "huisarts",
            "ziekenhuis",
            "hospital",
            "clinic",
            "patient",
            "lab",
            "labs",
            "bloedonderzoek",
            "blood",
            "therapy",
            "therapie",
            "recept",
            "prescription",
            "diagnosis",
            "diagnose",
            "mental",
            "psych",
            "dental",
            "tandarts",
            "pharmacy",
            "apotheek",
            "symptom",
            "wellbeing",
        }
    ),
    "tax_payroll": frozenset(
        {
            "tax",
            "taxes",
            "belasting",
            "belastingaangifte",
            "fiscaal",
            "fiscal",
            "payroll",
            "salary",
            "salaris",
            "salarisstrook",
            "loonstrook",
            "payslip",
            "paystub",
            "invoice",
            "invoices",
            "factuur",
            "facturen",
            "bank",
            "banking",
            "bankafschrift",
            "iban",
            "mortgage",
            "hypotheek",
            "pension",
            "pensioen",
            "finance",
            "finances",
            "financial",
            "accounting",
            "bookkeeping",
            "boekhouding",
            "belastingdienst",
            "jaarrekening",
            "omzetbelasting",
            "inkomstenbelasting",
            "vennootschapsbelasting",
            "loonheffing",
            "declaratieoverzicht",
            "vat",
            "btw",
            "irs",
            "w2",
            "1099",
        }
    ),
    "legal_hr": frozenset(
        {
            "legal",
            "lawyer",
            "advocaat",
            "contract",
            "contracts",
            "nda",
            "hr",
            "employee",
            "employees",
            "hiring",
            "termination",
            "performance",
            "complaint",
            "dispute",
            "lawsuit",
            "court",
            "compliance",
            "gdpr",
            "will",
            "notary",
            "notaris",
            "passport",
            "paspoort",
            "bsn",
            "ssn",
            "visa",
        }
    ),
    "personal": frozenset(
        {
            "personal",
            "persoonlijk",
            "private",
            "prive",
            "journal",
            "diary",
            "dagboek",
            "family",
            "familie",
            "friends",
            "vrienden",
            "reflection",
            "reflections",
            "relationship",
            "relationships",
            "kids",
            "children",
            "partner",
            "birthday",
        }
    ),
}
_STRICT_REASON_TO_GROUP: Mapping[str, str] = {
    "blood_dosage": "health",
    "clinical_terms": "health",
    "tax_finance": "tax_payroll",
    "iban": "tax_payroll",
    "payment_card": "tax_payroll",
    "legal_hr": "legal_hr",
    "national_id": "legal_hr",
    "hard_secret": "legal_hr",
    "personal_note": "personal",
}
DEFAULT_MIRROR_FILES_LIMIT = 60
MAX_MIRROR_FILES_LIMIT = 200
MAX_MIRROR_FILES_QUERY_CHARS = 120
MAX_MIRROR_FILES_FOLDERS = 100
_FORBIDDEN_EXACT_SYSTEM_DIRS: frozenset[str] = frozenset(
    {
        "/",
        "/private",
        "/private/var",
        "/private/var/folders",
        "/private/tmp",
        "/var",
        "/var/folders",
        "/tmp",
        "/Volumes",
        "/Applications",
        "/opt",
    }
)
_PRIVATE_OR_VAR_SUBTREES: tuple[str, ...] = ("/private", "/var")
_ALLOWED_TEMP_PARENT_ROOTS: tuple[str, ...] = (
    "/private/var/folders",
    "/var/folders",
    "/private/tmp",
    "/tmp",
)
_FORBIDDEN_SYSTEM_SUBTREES: tuple[str, ...] = (
    "/etc",
    "/private/etc",
    "/System",
    "/Library",
    "/private/var/db",
    "/private/var/root",
    "/private/var/run",
    "/private/var/log",
    "/private/var/vm",
    "/private/var/backups",
    "/private/var/audit",
    "/bin",
    "/sbin",
    "/usr",
    "/boot",
    "/dev",
    "/proc",
    "/sys",
    "/root",
)
_EXTRA_SENSITIVE_HOME_RELDIRS: tuple[str, ...] = (
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".npm",
    ".pki",
    "Library",
    "Library/Keychains",
    "Library/Application Support",
)

SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("X-Content-Type-Options", "nosniff"),
    ("Cache-Control", "no-store"),
    ("Referrer-Policy", "no-referrer"),
)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class ProxyError(CoreGatewayError):
    """Base error for Local Privacy Proxy failures."""


class ProxyBindError(ProxyError):
    """Raised when bind host or port violates the fail-closed bind policy."""


class ProxyAuthError(ProxyError):
    """Raised when bearer token configuration or file security fails closed."""


class UpstreamUnavailableError(ProxyError):
    """Raised when no upstream backend is available for the routed tier."""


class UpstreamDispatchError(ProxyError):
    """Raised when upstream inference dispatch fails."""


class _HttpRequestError(Exception):
    """Internal typed HTTP error mapped directly to a JSON response."""

    def __init__(
        self,
        status: int,
        error_type: str,
        code: str,
        message: str,
        *,
        extra_headers: Mapping[str, str] | None = None,
        close_connection: bool = False,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.error_type = error_type
        self.code = code
        self.message = message
        self.extra_headers = dict(extra_headers or {})
        self.close_connection = close_connection


# ---------------------------------------------------------------------------
# Strict Bind, Token, Host-Header, and JSON Validation Helpers
# ---------------------------------------------------------------------------


def _parse_bounded_ascii_uint(raw: str, *, max_digits: int = MAX_UINT_DIGITS) -> int | None:
    """Parse an ASCII unsigned integer after bounding digit count to prevent int() DoS."""
    if not isinstance(raw, str) or not raw or len(raw) > max_digits:
        return None
    if not (raw.isascii() and raw.isdigit()):
        return None
    return int(raw)


def _architecture_guide_csp_header(html_doc: str) -> str:
    """Compute a strict SHA-256 CSP header matching all inline ``<script>`` blocks."""
    scripts = _INLINE_SCRIPT_RE.findall(html_doc)
    if scripts:
        script_src = " ".join(
            f"'sha256-{base64.b64encode(hashlib.sha256(body.encode('utf-8')).digest()).decode('ascii')}'"
            for body in scripts
        )
    else:
        script_src = "'none'"
    return (
        f"default-src 'none'; "
        f"connect-src 'self'; "
        f"img-src 'self' data:; "
        f"style-src 'unsafe-inline'; "
        f"script-src {script_src}; "
        f"base-uri 'none'; "
        f"form-action 'none'; "
        f"frame-ancestors 'self'"
    )


def _inject_architecture_guide_control_token(html_doc: str, control_token: str | None) -> str:
    """Strip any pre-existing control-token meta tag and inject a fresh one before ``</head>``.

    Preserves every ``<script>...</script>`` block verbatim so the strict SHA-256 CSP
    hash stays identical. When ``control_token`` is ``None`` or empty (for example on
    non-loopback requests), only strips any pre-existing tag and injects nothing.
    """
    parts: list[str] = []
    last = 0
    for match in _INLINE_SCRIPT_RE.finditer(html_doc):
        parts.append(_CONTROL_TOKEN_META_RE.sub("", html_doc[last : match.start()]))
        parts.append(match.group(0))
        last = match.end()
    parts.append(_CONTROL_TOKEN_META_RE.sub("", html_doc[last:]))
    cleaned = "".join(parts)

    if not isinstance(control_token, str):
        return cleaned
    tok = control_token.strip()
    if not tok or not _SAFE_CONTROL_TOKEN_RE.fullmatch(tok):
        return cleaned

    head_close = _HEAD_CLOSE_RE.search(cleaned)
    if head_close is None:
        return cleaned
    meta_tag = f'<meta name="privacy-control-token" content="{html.escape(tok, quote=True)}">\n'
    return cleaned[: head_close.start()] + meta_tag + cleaned[head_close.start() :]


def _default_docs_guide_path() -> Path:
    """Return the canonical git-checkout path to ``docs/architecture-guide.html``."""
    return Path(__file__).resolve().parents[2] / "docs" / "architecture-guide.html"


def _load_guide_from_path(
    target: Path,
    *,
    max_bytes: int = DEFAULT_MAX_GUIDE_HTML_BYTES,
) -> tuple[str, str] | None:
    """Safely read one guide HTML file via ``O_RDONLY | O_NOFOLLOW`` + ``fstat``."""
    try:
        parent_fd, leaf_name = open_parent_dir_nofollow(
            target,
            create_missing=False,
            error_cls=ProxyError,
            label="architecture guide path",
        )
    except (FileNotFoundError, ProxyError, OSError):
        return None
    try:
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        try:
            fd = os.open(leaf_name, flags, dir_fd=parent_fd)
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
                return None
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, min(65_536, max_bytes - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    return None
                chunks.append(chunk)
            raw = b"".join(chunks)
        except OSError:
            return None
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)
    try:
        html_doc = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return html_doc, _architecture_guide_csp_header(html_doc)


def _load_packaged_architecture_guide_html(
    *,
    max_bytes: int = DEFAULT_MAX_GUIDE_HTML_BYTES,
) -> tuple[str, str] | None:
    """Load the wheel-bundled ``gateway/assets/architecture-guide.html`` safely."""
    try:
        resource = importlib.resources.files("gateway").joinpath("assets/architecture-guide.html")
    except Exception:
        return None
    if isinstance(resource, Path):
        return _load_guide_from_path(resource, max_bytes=max_bytes)
    try:
        with resource.open("rb") as fh:
            raw = fh.read(max_bytes + 1)
    except (FileNotFoundError, OSError, ValueError):
        return None
    if len(raw) > max_bytes:
        return None
    try:
        html_doc = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return html_doc, _architecture_guide_csp_header(html_doc)


def _load_architecture_guide_html(
    guide_path: Path | None = None,
    *,
    max_bytes: int = DEFAULT_MAX_GUIDE_HTML_BYTES,
) -> tuple[str, str] | None:
    """Safely load the architecture guide HTML and strict SHA-256 CSP header.

    When ``guide_path`` is explicit, reads only that path via ``O_RDONLY | O_NOFOLLOW``.
    Otherwise checks ``docs/architecture-guide.html`` in a git checkout first, then
    falls back to the packaged ``gateway/assets/architecture-guide.html`` wheel asset.
    """
    if guide_path is not None:
        return _load_guide_from_path(guide_path, max_bytes=max_bytes)
    loaded = _load_guide_from_path(_default_docs_guide_path(), max_bytes=max_bytes)
    if loaded is not None:
        return loaded
    return _load_packaged_architecture_guide_html(max_bytes=max_bytes)


_ISO8601_TIMESTAMP_RE = re.compile(
    r"^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])"
    r"T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,9})?"
    r"(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$"
)
_MIRROR_STATUS_TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_WIN_DRIVE_PREFIX_RE = re.compile(r"(?:^|[\s'\"(\[])[A-Za-z]:")


def _sanitize_mirror_ident(raw: Any, *, max_length: int = 80) -> str:
    """Validate and return a safe non-path mirror identifier, or '' if unsafe."""
    if not isinstance(raw, str):
        return ""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return ""
    cleaned = raw.strip()
    if (
        not cleaned
        or len(cleaned) > max_length
        or "/" in cleaned
        or "\\" in cleaned
        or "~" in cleaned
        or ".." in cleaned
        or _WIN_DRIVE_PREFIX_RE.search(cleaned)
    ):
        return ""
    safe = sanitize_audit_text(cleaned, max_length=max_length).strip()
    if (
        not safe
        or "/" in safe
        or "\\" in safe
        or "~" in safe
        or ".." in safe
        or _WIN_DRIVE_PREFIX_RE.search(safe)
    ):
        return ""
    return safe


def _sanitize_mirror_status_token(raw: Any, *, default: str) -> str:
    """Restrict mirror status to a safe non-path token."""
    if raw is None:
        return default
    if not isinstance(raw, str):
        return "unknown"
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return "unknown"
    cleaned = raw.strip()
    if not cleaned:
        return default
    low = cleaned.lower()
    if _MIRROR_STATUS_TOKEN_RE.fullmatch(low):
        return low
    return "unknown"


def _sanitize_iso8601_timestamp(raw: Any) -> str:
    """Validate a strict ISO-8601 timestamp with timezone, or return ''."""
    if not isinstance(raw, str):
        return ""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return ""
    cleaned = raw.strip()
    if not cleaned or len(cleaned) > 40 or not _ISO8601_TIMESTAMP_RE.fullmatch(cleaned):
        return ""
    iso_for_parse = re.sub(r"(\.\d{6})\d+", r"\1", cleaned)
    try:
        datetime.fromisoformat(iso_for_parse)
    except ValueError:
        return ""
    return cleaned


_SYNC_PROGRESS_SAFE_STATES: frozenset[str] = frozenset({"idle", "syncing", "error"})
_SYNC_PROGRESS_SAFE_PHASES: frozenset[str] = frozenset(
    {"idle", "scanning", "masking", "committing", "done", "error"}
)
_SYNC_PROGRESS_SAFE_ERROR_RE = re.compile(r"^[a-z0-9_]{0,64}$")


def _sanitize_mirror_sync_progress(raw: Any) -> dict[str, Any] | None:
    """Strictly allowlist metadata-only `mirror_sync_progress.v1` fields (zero paths/filenames/PII)."""
    if not isinstance(raw, Mapping):
        return None
    if raw.get("schema_version") != MIRROR_SYNC_PROGRESS_SCHEMA_VERSION:
        return None
    state = str(raw.get("state") or "").strip().lower()
    phase = str(raw.get("phase") or "").strip().lower()
    if state not in _SYNC_PROGRESS_SAFE_STATES or phase not in _SYNC_PROGRESS_SAFE_PHASES:
        return None
    proc = _safe_nonneg_int(raw.get("processed_files", 0))
    tot = _safe_nonneg_int(raw.get("total_files", 0))
    if tot > 0 and proc > tot:
        proc = tot
    raw_pct = raw.get("percent", 0)
    pct = max(0, min(100, raw_pct)) if (isinstance(raw_pct, int) and not isinstance(raw_pct, bool)) else 0
    raw_elapsed = raw.get("elapsed_s", 0.0)
    try:
        elapsed_f = float(raw_elapsed) if not isinstance(raw_elapsed, bool) else 0.0
    except (TypeError, ValueError):
        elapsed_f = 0.0
    if not math.isfinite(elapsed_f) or elapsed_f < 0.0:
        elapsed_f = 0.0
    raw_err = str(raw.get("error_code") or "").strip().lower()
    err_code = raw_err if _SYNC_PROGRESS_SAFE_ERROR_RE.fullmatch(raw_err) else "sync_failed"
    return {
        "schema_version": MIRROR_SYNC_PROGRESS_SCHEMA_VERSION,
        "state": state,
        "phase": phase,
        "processed_files": proc,
        "total_files": tot,
        "percent": pct,
        "started_at": _sanitize_iso8601_timestamp(raw.get("started_at")),
        "updated_at": _sanitize_iso8601_timestamp(raw.get("updated_at")),
        "elapsed_s": round(elapsed_f, 1),
        "error_code": err_code,
    }


def _sanitize_mirror_status(raw: Any) -> dict[str, Any] | None:
    """Normalize and sanitize read-only mirror status metadata (zero raw paths or secrets)."""
    if raw is None:
        return None
    raw_projects: Sequence[Any] = ()
    top_last_sync = ""
    if isinstance(raw, Mapping):
        cand = raw.get("projects")
        if isinstance(cand, Sequence) and not isinstance(cand, (str, bytes, bytearray)):
            raw_projects = cand
        top_last_sync = _sanitize_iso8601_timestamp(raw.get("last_sync_at"))
    elif isinstance(raw, Sequence) and not isinstance(raw, (str, bytes, bytearray)):
        raw_projects = raw
    else:
        return None

    projects: list[dict[str, Any]] = []
    for item in raw_projects:
        if len(projects) >= 50:
            break
        if not isinstance(item, Mapping):
            continue
        clean_name = _sanitize_mirror_ident(item.get("name"))
        clean_pid = _sanitize_mirror_ident(item.get("project_id"))
        if not clean_name and not clean_pid:
            continue
        if not clean_name:
            clean_name = clean_pid
        if not clean_pid:
            clean_pid = clean_name
        clean_item_ts = _sanitize_iso8601_timestamp(item.get("last_sync_at"))
        clean_sp = _sanitize_mirror_sync_progress(item.get("sync_progress"))
        default_status = (
            "syncing"
            if (clean_sp is not None and clean_sp.get("state") == "syncing")
            else ("ready" if clean_item_ts else "onboarded")
        )
        clean_status = _sanitize_mirror_status_token(item.get("status"), default=default_status)
        if clean_sp is not None and clean_sp.get("state") == "syncing":
            clean_status = "syncing"
        raw_files = item.get("files") if item.get("files") is not None else item.get("files_synced", 0)
        entry: dict[str, Any] = {
            "name": clean_name,
            "project_id": clean_pid,
            "status": clean_status,
            "files": _safe_nonneg_int(raw_files),
            "strict_excluded_count": _safe_nonneg_int(item.get("strict_excluded_count", 0)),
            "blocked_files_count": _safe_nonneg_int(item.get("blocked_files_count", 0)),
            "sync_progress": clean_sp,
        }
        prof = str(item.get("profile") or "").strip().lower()
        if prof in ("vault", "code"):
            entry["profile"] = prof
        mode_v = str(item.get("mode") or "").strip().lower()
        if mode_v in ("persistent", "ephemeral"):
            entry["mode"] = mode_v
        if clean_item_ts:
            entry["last_sync_at"] = clean_item_ts
        projects.append(entry)

    last_sync_at = top_last_sync or max(
        (str(p.get("last_sync_at") or "") for p in projects),
        default="",
    )
    return {
        "projects": projects,
        "last_sync_at": last_sync_at,
        "project_count": len(projects),
    }


def _is_regular_file_nofollow(path: Path) -> bool:
    """Return True iff `path` exists as a regular non-symlink file."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return (not stat.S_ISLNK(st.st_mode)) and stat.S_ISREG(st.st_mode)


def _safe_nonneg_int(val: Any) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        return 0
    return val


def _scrub_tee_proxy_url(raw: Any) -> str:
    """Return scheme://host[:port][/path] with zero userinfo, query, fragment, or keys."""
    if not isinstance(raw, str):
        return ""
    cleaned = raw.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return ""
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return ""
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return ""
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return ""
    try:
        port = parsed.port
    except ValueError:
        return ""
    host_fmt = f"[{host}]" if ":" in host else host
    base = f"{scheme}://{host_fmt}:{port}" if port is not None else f"{scheme}://{host_fmt}"
    path = (parsed.path or "").rstrip("/")
    if path and not path.startswith("/"):
        path = "/" + path
    return sanitize_audit_text(f"{base}{path}", max_length=160)


def _scrub_local_model_url(raw: Any) -> str:
    """Return strictly host-only ``scheme://host[:port]`` with zero userinfo, path, query, or keys."""
    if not isinstance(raw, str):
        return ""
    cleaned = raw.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return ""
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return ""
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return ""
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return ""
    try:
        port = parsed.port
    except ValueError:
        return ""
    host_fmt = f"[{host}]" if ":" in host else host
    if port is not None:
        return sanitize_audit_text(f"{scheme}://{host_fmt}:{port}", max_length=128)
    return sanitize_audit_text(f"{scheme}://{host_fmt}", max_length=128)


def _map_browser_driver_name(driver_kind: str) -> str:
    low = str(driver_kind or "").strip().lower()
    if low == "opencode_browse":
        return "OpenCode Browse"
    if low == "playwright_cli":
        return "Playwright"
    return "None"


def _parse_activity_iso_dt(raw: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp into a UTC-aware ``datetime``, or return ``None``."""
    ts = _sanitize_iso8601_timestamp(raw)
    if not ts:
        return None
    iso_for_parse = re.sub(r"(\.\d{6})\d+", r"\1", ts)
    try:
        dt = datetime.fromisoformat(iso_for_parse)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _sanitize_gliner_status(
    raw: Any,
    *,
    has_run_fn: bool,
    is_running: bool,
    enabled: bool = True,
) -> dict[str, Any]:
    """Return strict allowlisted GLiNER learner metadata (zero paths or entity names)."""
    if not isinstance(raw, Mapping):
        return {
            "enabled": bool(enabled),
            "installed": False,
            "scheduled": False,
            "last_run_at": "",
            "learned_count": 0,
            "can_run_now": False,
        }
    installed = raw.get("installed") if isinstance(raw.get("installed"), bool) else False
    scheduled = raw.get("scheduled") if isinstance(raw.get("scheduled"), bool) else False
    last_run_at = _sanitize_iso8601_timestamp(raw.get("last_run_at"))
    learned_count = _safe_nonneg_int(raw.get("learned_count", 0))
    raw_can_run = raw.get("can_run_now")
    provider_allows = raw_can_run if isinstance(raw_can_run, bool) else True
    can_run = bool(installed and has_run_fn and not is_running and provider_allows)
    out: dict[str, Any] = {
        "enabled": bool(enabled),
        "installed": installed,
        "scheduled": scheduled,
        "last_run_at": last_run_at,
        "learned_count": learned_count,
        "can_run_now": can_run,
    }
    if "status" in raw and raw.get("status") is not None:
        out["status"] = _sanitize_mirror_status_token(raw.get("status"), default="idle")
    return out


def _sanitize_gliner_run_result(raw: Any) -> dict[str, Any]:
    """Return strict allowlisted GLiNER run metadata (NEVER raw names, paths, or stderr)."""
    if not isinstance(raw, Mapping):
        return {
            "ok": True,
            "status": "ok",
            "learned_count": 0,
            "new_names_added": 0,
            "files_scanned": 0,
            "last_run_at": "",
        }
    ok_raw = raw.get("ok")
    is_ok = ok_raw if isinstance(ok_raw, bool) else True
    status_tok = _sanitize_mirror_status_token(
        raw.get("status"),
        default="ok" if is_ok else "error",
    )
    return {
        "ok": is_ok,
        "status": status_tok,
        "learned_count": _safe_nonneg_int(raw.get("learned_count", 0)),
        "new_names_added": _safe_nonneg_int(raw.get("new_names_added", 0)),
        "files_scanned": _safe_nonneg_int(raw.get("files_scanned", 0)),
        "last_run_at": _sanitize_iso8601_timestamp(raw.get("last_run_at")),
    }


def _sanitize_grant_target_name(raw: Any) -> str:
    """Return a safe short app display name (1-64 chars, [A-Za-z0-9 ._-] only, zero host paths)."""
    if isinstance(raw, os.PathLike):
        raw = os.fspath(raw)
    if not isinstance(raw, str):
        return ""
    text = "".join(ch for ch in raw if ord(ch) >= 32 and ord(ch) != 127).strip()
    if not text:
        return ""
    if "/" in text or "\\" in text:
        parts = [seg.strip() for seg in re.split(r"[/\\]+", text) if seg.strip()]
        if not parts:
            return ""
        app_parts = [seg for seg in parts if seg.lower().endswith(".app") and len(seg) > 4]
        candidate = app_parts[-1] if app_parts else parts[-1]
    else:
        candidate = text
    if candidate.lower().endswith(".app") and len(candidate) > 4:
        candidate = candidate[:-4]
    cleaned = re.sub(r"[^A-Za-z0-9 ._-]+", "", candidate)
    cleaned = re.sub(r"\s+", " ", cleaned).strip().lstrip(".")
    if not cleaned:
        return ""
    return cleaned[:64].strip()


def _read_app_bundle_display_name(app_dir: Path) -> str:
    """Safely read CFBundleDisplayName or CFBundleName from a macOS `.app` Info.plist."""
    plist_path = app_dir / "Contents" / "Info.plist"
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(plist_path), flags)
    except OSError:
        return ""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > 262_144:
            return ""
        raw_bytes = os.read(fd, 262_144)
    except OSError:
        return ""
    finally:
        os.close(fd)
    try:
        info = plistlib.loads(raw_bytes)
    except Exception:
        return ""
    if not isinstance(info, Mapping):
        return ""
    for key in ("CFBundleDisplayName", "CFBundleName"):
        cand = _sanitize_grant_target_name(info.get(key))
        if cand:
            return cand
    return ""


def _detect_macos_grant_target_name() -> str:
    """Inspect the running process safely on macOS and return its short display name."""
    if sys.platform != "darwin":
        return ""
    raw_exe = str(sys.executable or "").strip()
    candidates: list[Path] = []
    if raw_exe:
        exe_path = Path(raw_exe)
        candidates.append(exe_path)
        try:
            real_path = Path(os.path.realpath(raw_exe))
            if real_path != exe_path:
                candidates.append(real_path)
        except OSError:
            pass
    for candidate_path in candidates:
        for parent in candidate_path.parents:
            if parent.name.lower().endswith(".app"):
                from_plist = _read_app_bundle_display_name(parent)
                if from_plist:
                    return from_plist
                from_dir = _sanitize_grant_target_name(parent.name)
                if from_dir:
                    return from_dir
    base = os.path.basename(raw_exe) if raw_exe else ""
    if base:
        if _PYTHON_BASENAME_RE.fullmatch(base):
            return "Python"
        cleaned = _sanitize_grant_target_name(base)
        if cleaned:
            return cleaned
    return "Python"


def _probe_macos_desktop_permissions() -> dict[str, Any]:
    """Read-only, non-prompting macOS TCC check for Screen Recording and Accessibility."""
    if sys.platform != "darwin":
        return {
            "screen_recording_granted": None,
            "accessibility_granted": None,
            "grant_target_name": "",
        }
    screen_recording: bool | None = None
    try:
        cg = ctypes.CDLL("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
        preflight = cg.CGPreflightScreenCaptureAccess
        preflight.argtypes = []
        preflight.restype = ctypes.c_bool
        screen_recording = bool(preflight())
    except Exception:
        screen_recording = None

    accessibility: bool | None = None
    try:
        app_services = ctypes.CDLL(
            "/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices"
        )
        is_trusted = app_services.AXIsProcessTrusted
        is_trusted.argtypes = []
        is_trusted.restype = ctypes.c_bool
        accessibility = bool(is_trusted())
    except Exception:
        accessibility = None

    return {
        "screen_recording_granted": screen_recording,
        "accessibility_granted": accessibility,
        "grant_target_name": _detect_macos_grant_target_name() or "Python",
    }


def _probe_macos_desktop_permissions_fresh(
    timeout_s: float = _DEFAULT_FRESH_TCC_PROBE_TIMEOUT_S,
) -> dict[str, Any] | None:
    """Spawn a tiny read-only 1-shot subprocess to query uncached macOS TCC permissions."""
    if sys.platform != "darwin":
        return None
    if (
        isinstance(timeout_s, bool)
        or not isinstance(timeout_s, (int, float))
        or not math.isfinite(float(timeout_s))
        or float(timeout_s) <= 0.0
    ):
        return None
    exe = sys.executable
    if not isinstance(exe, str) or not exe:
        return None
    try:
        proc = subprocess.run(
            [exe, "-I", "-c", _FRESH_MACOS_TCC_PROBE_SCRIPT],
            shell=False,
            timeout=float(timeout_s),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
        )
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    raw_out = proc.stdout
    if not isinstance(raw_out, str):
        return None
    if len(raw_out.encode("utf-8", errors="replace")) > _MAX_FRESH_TCC_PROBE_STDOUT_BYTES:
        return None
    text_out = raw_out.strip()
    if not text_out:
        return None
    try:
        parsed = _core_parse_strict_json(text_out, require_object=True)
    except Exception:
        return None
    if not isinstance(parsed, Mapping):
        return None
    if set(parsed.keys()) != {"screen_recording_granted", "accessibility_granted"}:
        return None
    sr = parsed.get("screen_recording_granted")
    ax = parsed.get("accessibility_granted")
    if sr is not None and not isinstance(sr, bool):
        return None
    if ax is not None and not isinstance(ax, bool):
        return None
    if sr is None and ax is None:
        return None
    return {
        "screen_recording_granted": sr,
        "accessibility_granted": ax,
    }


def _is_managed_macos_launchagent(env: Mapping[str, str] | None = None) -> bool:
    """Return True only on macOS when running under a managed ai-privacy-kit LaunchAgent."""
    if sys.platform != "darwin":
        return False
    source = os.environ if env is None else env
    raw_xpc = source.get("XPC_SERVICE_NAME")
    if not isinstance(raw_xpc, str):
        return False
    xpc = raw_xpc.strip()
    return (
        xpc.startswith(_MANAGED_MACOS_LAUNCHAGENT_PREFIX)
        and len(xpc) > len(_MANAGED_MACOS_LAUNCHAGENT_PREFIX)
    )


def _reap_subprocess_quietly(proc: Any) -> None:
    try:
        proc.wait(timeout=15.0)
    except Exception:
        pass


def _request_macos_desktop_permission(permission: str) -> dict[str, Any]:
    """Trigger the native macOS permission dialog and open the matching System Settings pane."""
    if not isinstance(permission, str) or permission not in _ALLOWED_DESKTOP_PERMISSIONS:
        raise ValueError("permission must be 'screen_recording' or 'accessibility'.")
    if sys.platform != "darwin":
        return {
            "ok": False,
            "unsupported": True,
            "permission": permission,
            "prompted": False,
            "opened_settings": False,
            "already_granted": False,
            "screen_recording_granted": None,
            "accessibility_granted": None,
            "grant_target_name": "",
        }

    before = _probe_macos_desktop_permissions()
    already_granted = (
        before.get("screen_recording_granted") is True
        if permission == "screen_recording"
        else before.get("accessibility_granted") is True
    )
    prompted = False

    if not already_granted:
        if permission == "screen_recording":
            cg = ctypes.CDLL("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
            req_fn = cg.CGRequestScreenCaptureAccess
            req_fn.argtypes = []
            req_fn.restype = ctypes.c_bool
            req_fn()
            prompted = True
        else:
            cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
            app_services = ctypes.CDLL(
                "/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices"
            )
            prompt_key = ctypes.c_void_p.in_dll(app_services, "kAXTrustedCheckOptionPrompt")
            cf_true = ctypes.c_void_p.in_dll(cf, "kCFBooleanTrue")
            key_cbs = ctypes.addressof(ctypes.c_byte.in_dll(cf, "kCFTypeDictionaryKeyCallBacks"))
            val_cbs = ctypes.addressof(ctypes.c_byte.in_dll(cf, "kCFTypeDictionaryValueCallBacks"))

            cf_dict_create = cf.CFDictionaryCreate
            cf_dict_create.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_void_p),
                ctypes.POINTER(ctypes.c_void_p),
                ctypes.c_ssize_t,
                ctypes.c_void_p,
                ctypes.c_void_p,
            ]
            cf_dict_create.restype = ctypes.c_void_p

            cf_release = cf.CFRelease
            cf_release.argtypes = [ctypes.c_void_p]
            cf_release.restype = None

            ax_with_opts = app_services.AXIsProcessTrustedWithOptions
            ax_with_opts.argtypes = [ctypes.c_void_p]
            ax_with_opts.restype = ctypes.c_bool

            keys_arr = (ctypes.c_void_p * 1)(prompt_key.value)
            vals_arr = (ctypes.c_void_p * 1)(cf_true.value)
            opts_ref = cf_dict_create(None, keys_arr, vals_arr, 1, key_cbs, val_cbs)
            if not opts_ref:
                raise RuntimeError("Failed to allocate CoreFoundation options dictionary.")
            try:
                ax_with_opts(opts_ref)
                prompted = True
            finally:
                cf_release(opts_ref)

    settings_url = _MACOS_PRIVACY_SETTINGS_URLS[permission]
    opened_settings = False
    proc = subprocess.Popen(
        ["/usr/bin/open", settings_url],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    opened_settings = True
    if callable(getattr(proc, "wait", None)):
        threading.Thread(
            target=_reap_subprocess_quietly,
            args=(proc,),
            name="macos-settings-open-reaper",
            daemon=True,
        ).start()

    after = _probe_macos_desktop_permissions()
    return {
        "ok": True,
        "permission": permission,
        "prompted": prompted,
        "opened_settings": opened_settings,
        "already_granted": already_granted,
        "screen_recording_granted": after.get("screen_recording_granted"),
        "accessibility_granted": after.get("accessibility_granted"),
        "grant_target_name": _sanitize_grant_target_name(after.get("grant_target_name")) or "Python",
    }


def _sanitize_desktop_permission_response(
    raw: Mapping[str, Any],
    *,
    permission: str,
) -> dict[str, Any]:
    """Return strict allowlisted desktop permission request metadata (zero paths/secrets)."""
    sr_raw = raw.get("screen_recording_granted")
    ax_raw = raw.get("accessibility_granted")
    sr = sr_raw if isinstance(sr_raw, bool) else None
    ax = ax_raw if isinstance(ax_raw, bool) else None
    target = _sanitize_grant_target_name(raw.get("grant_target_name"))
    if not target and sys.platform == "darwin":
        target = _detect_macos_grant_target_name() or "Python"
    return {
        "ok": True,
        "permission": permission,
        "prompted": raw.get("prompted") if isinstance(raw.get("prompted"), bool) else False,
        "opened_settings": (
            raw.get("opened_settings") if isinstance(raw.get("opened_settings"), bool) else False
        ),
        "already_granted": (
            raw.get("already_granted") if isinstance(raw.get("already_granted"), bool) else False
        ),
        "screen_recording_granted": sr,
        "accessibility_granted": ax,
        "grant_target_name": target,
    }


def _mirror_registry_signature(mirrors_root: Path) -> tuple[int, int, int] | None:
    """Return `(ino, mtime_ns, size)` for the mirror registry file via `os.lstat`, or None."""
    reg_path = mirrors_root / MirrorProjectRegistry.FILENAME
    try:
        st = os.lstat(reg_path)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return None
    return (int(st.st_ino), int(st.st_mtime_ns), int(st.st_size))


def _extract_audit_session_id(entry: Mapping[str, Any]) -> str:
    """Extract sanitized session_id from a top-level audit entry or its call metadata."""
    raw = entry.get("session_id")
    if isinstance(raw, str) and raw.strip():
        return sanitize_audit_text(raw.strip(), max_length=128)
    calls = entry.get("provider_calls_metadata")
    if isinstance(calls, Sequence) and not isinstance(calls, (str, bytes)):
        for call in calls:
            if isinstance(call, Mapping):
                csid = call.get("session_id")
                if isinstance(csid, str) and csid.strip():
                    return sanitize_audit_text(csid.strip(), max_length=128)
    return ""


def _truncate_activity_text(text: str, *, max_length: int) -> str:
    """Apply `sanitize_audit_text` and cap length without slicing `[LOCAL_PATH_REDACTED]`."""
    cleaned = sanitize_audit_text(text, max_length=0)
    if max_length <= 0 or len(cleaned) <= max_length:
        return cleaned
    marker = _LOCAL_PATH_REDACTED_MARKER
    cut = max(1, max_length - 3)
    for match in re.finditer(re.escape(marker), cleaned):
        if match.start() < cut < match.end():
            if match.start() == 0:
                return marker if len(marker) <= max_length else ""
            cut = match.start()
            break
    prefix = cleaned[:cut].rstrip()
    if not prefix:
        return marker if len(marker) <= max_length else ""
    return prefix + "..."


def _normalize_activity_sensitivity(raw: Any) -> str:
    """Restrict activity sensitivity strings to the known allowlist."""
    val = str(raw or "").strip().lower()
    return val if val in _ALLOWED_ACTIVITY_SENSITIVITIES else "unknown"


def _scrub_mirror_warning(
    raw: Any,
    *,
    known_roots: Sequence[Path | str | None] = (),
) -> str:
    """Scrub raw absolute host paths (including space-containing roots) and secrets from a warning."""
    text = str(raw or "").strip()
    if not text:
        return ""
    exact_roots: list[str] = []
    try:
        home_raw = Path.home()
        exact_roots.append(str(home_raw))
        exact_roots.append(os.path.realpath(str(home_raw)))
    except Exception:
        pass
    for root in known_roots:
        if root is None:
            continue
        r_str = str(root).strip()
        if not r_str:
            continue
        exact_roots.append(r_str)
        try:
            exact_roots.append(os.path.realpath(r_str))
        except Exception:
            pass
    unique_roots = sorted(
        {r.rstrip("/\\") for r in exact_roots if len(r.rstrip("/\\")) > 1},
        key=len,
        reverse=True,
    )
    scrubbed = text
    re_flags = re.IGNORECASE if sys.platform == "darwin" else 0
    for r_str in unique_roots:
        scrubbed = re.sub(re.escape(r_str), _LOCAL_PATH_REDACTED_MARKER, scrubbed, flags=re_flags)
    scrubbed = _ABS_PATH_SCRUB_RE.sub(_LOCAL_PATH_REDACTED_MARKER, scrubbed)
    scrubbed = re.sub(
        r"(?:\[LOCAL_PATH_REDACTED\])+(?:/\[LOCAL_PATH_REDACTED\])*",
        _LOCAL_PATH_REDACTED_MARKER,
        scrubbed,
    )
    return _truncate_activity_text(scrubbed, max_length=240)


def _fold_ascii_lower(text: str) -> str:
    return unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii").lower()


def _classify_strict_group(relpath: str) -> str:
    parts = [p for p in relpath.split("/") if p]
    dir_tokens = {
        tok
        for part in parts[:-1]
        for tok in re.split(r"[^a-z0-9]+", _fold_ascii_lower(part))
        if tok
    }
    if dir_tokens:
        for group in _STRICT_GROUP_ORDER:
            if group == "other":
                continue
            if dir_tokens & _STRICT_GROUP_TOKENS[group]:
                return group
    tokens = {tok for tok in re.split(r"[^a-z0-9]+", _fold_ascii_lower(relpath)) if tok}
    for group in _STRICT_GROUP_ORDER:
        if group == "other":
            continue
        if tokens & _STRICT_GROUP_TOKENS[group]:
            return group
    return "other"


def _group_strict_paths(
    relpaths: Sequence[str],
    *,
    reasons: Mapping[str, str] | None = None,
    max_items: int = 2000,
) -> dict[str, list[str]]:
    buckets: dict[str, list[str]] = {k: [] for k in _STRICT_GROUP_ORDER}
    seen: set[str] = set()
    for raw in relpaths:
        if len(seen) >= max_items:
            break
        try:
            norm = _validate_safe_relpath(str(raw), label="strict relpath")
        except MirrorSecurityError:
            continue
        if norm in seen:
            continue
        seen.add(norm)
        raw_reason: Any = None
        if isinstance(reasons, Mapping):
            raw_reason = reasons.get(norm)
            if raw_reason is None and str(raw) in reasons:
                raw_reason = reasons.get(str(raw))
        reason_code = (
            raw_reason.strip()
            if isinstance(raw_reason, str) and raw_reason.strip() in VALID_SENSITIVE_REASONS
            else ""
        )
        group = _STRICT_REASON_TO_GROUP.get(reason_code) or _classify_strict_group(norm)
        buckets[group].append(norm)
    out: dict[str, list[str]] = {}
    for group in _STRICT_GROUP_ORDER:
        if buckets[group]:
            out[group] = sorted(buckets[group])
    return out


def _validate_mirror_project_id_strict(raw: Any, *, field_name: str = "project_id") -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise _HttpRequestError(
            400,
            "invalid_request_error",
            "invalid_project_id",
            f"Field {field_name!r} must be a non-empty string.",
        )
    cleaned = raw.strip()
    if ".." in cleaned or not _SAFE_MIRROR_PROJECT_ID_RE.fullmatch(cleaned):
        raise _HttpRequestError(
            400,
            "invalid_request_error",
            "invalid_project_id",
            f"Field {field_name!r} must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$ and must not contain '..'.",
        )
    return cleaned


def _norm_path_for_compare(path: Path | str) -> Path:
    """Normalize a path for containment checks (case-insensitive on macOS APFS/HFS+)."""
    norm = os.path.normpath(str(path))
    if sys.platform == "darwin":
        norm = norm.lower()
    return Path(norm)


def _is_forbidden_onboard_path(candidate: Path) -> bool:
    """Return True if `candidate` targets a forbidden system root, home ancestor, or sensitive subdir."""
    cand_cmp = _norm_path_for_compare(candidate)
    if cand_cmp == cand_cmp.parent:
        return True
    forbidden_exact = {str(_norm_path_for_compare(d)) for d in _FORBIDDEN_EXACT_SYSTEM_DIRS}
    if str(cand_cmp) in forbidden_exact:
        return True

    # Block the entire /private and /var subtrees by default, allowing ONLY strict
    # subdirectories inside /private/var/folders, /var/folders, /private/tmp, and /tmp.
    for restricted_root in _PRIVATE_OR_VAR_SUBTREES:
        rr_cmp = _norm_path_for_compare(restricted_root)
        if cand_cmp == rr_cmp or _is_subpath(cand_cmp, rr_cmp):
            in_allowed_temp = any(
                cand_cmp != _norm_path_for_compare(allowed_root)
                and _is_subpath(cand_cmp, _norm_path_for_compare(allowed_root))
                for allowed_root in _ALLOWED_TEMP_PARENT_ROOTS
            )
            if not in_allowed_temp:
                return True

    for subtree in _FORBIDDEN_SYSTEM_SUBTREES:
        sub_cmp = _norm_path_for_compare(subtree)
        if cand_cmp == sub_cmp or _is_subpath(cand_cmp, sub_cmp):
            return True

    try:
        home_raw = Path.home()
        home_real = Path(os.path.realpath(str(home_raw)))
    except Exception:
        home_raw = None
        home_real = None
    home_roots = [p for p in {home_raw, home_real} if p is not None]
    sensitive_rels = tuple(dict.fromkeys((*STANDARD_SENSITIVE_HOME_RELDIRS, *_EXTRA_SENSITIVE_HOME_RELDIRS)))
    for hroot in home_roots:
        hroot_cmp = _norm_path_for_compare(hroot)
        # Reject Path.home() itself AND any ancestor of Path.home() (e.g. home parent dir or root).
        if cand_cmp == hroot_cmp or _is_subpath(hroot_cmp, cand_cmp):
            return True
        for rel in sensitive_rels:
            sens_cmp = _norm_path_for_compare(hroot / rel)
            if cand_cmp == sens_cmp or _is_subpath(cand_cmp, sens_cmp):
                return True
    return False


def _validate_onboard_source_path(
    raw_path: Any,
    *,
    mirrors_root: Path | None = None,
    proposals_dir: Path | None = None,
) -> Path:
    """Validate an onboard `source_path` fail-closed (non-symlink existing safe directory)."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise _HttpRequestError(
            400,
            "invalid_request_error",
            "invalid_source_path",
            "Field 'source_path' must be a non-empty directory path.",
        )
    if "\x00" in raw_path or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path):
        raise _HttpRequestError(
            400,
            "invalid_request_error",
            "invalid_source_path",
            "Field 'source_path' contains invalid control characters.",
        )
    cleaned = raw_path.strip()
    raw_obj = Path(cleaned)
    if ".." in raw_obj.parts:
        raise _HttpRequestError(
            403,
            "forbidden",
            "forbidden_source_path",
            "Parent traversal '..' is not permitted in 'source_path'.",
        )
    expanded = raw_obj.expanduser()
    if not expanded.is_absolute():
        raise _HttpRequestError(
            400,
            "invalid_request_error",
            "invalid_source_path",
            "Field 'source_path' must be an absolute path or start with '~'.",
        )

    # Check lexical forbidden roots BEFORE touching the filesystem (so missing ~/.ssh etc. fail closed with 403).
    if _is_forbidden_onboard_path(expanded):
        raise _HttpRequestError(
            403,
            "forbidden",
            "forbidden_source_path",
            "Source directory is inside a forbidden system or sensitive directory.",
        )
    expanded_cmp = _norm_path_for_compare(expanded)
    for managed_root in (mirrors_root, proposals_dir):
        if managed_root is None:
            continue
        managed_cmp = _norm_path_for_compare(managed_root.expanduser())
        if (
            expanded_cmp == managed_cmp
            or _is_subpath(expanded_cmp, managed_cmp)
            or _is_subpath(managed_cmp, expanded_cmp)
        ):
            raise _HttpRequestError(
                403,
                "forbidden",
                "forbidden_source_path",
                "Source directory must be disjoint from gateway mirror and proposal storage.",
            )

    try:
        st = os.lstat(expanded)
    except FileNotFoundError as exc:
        raise _HttpRequestError(
            400,
            "invalid_request_error",
            "source_path_not_found",
            "Source directory does not exist.",
        ) from exc
    except OSError as exc:
        raise _HttpRequestError(
            400,
            "invalid_request_error",
            "invalid_source_path",
            "Unable to inspect source directory.",
        ) from exc

    if stat.S_ISLNK(st.st_mode):
        raise _HttpRequestError(
            403,
            "forbidden",
            "symlink_source_path_forbidden",
            "Refusing symlink as mirror source directory.",
        )
    if not stat.S_ISDIR(st.st_mode):
        raise _HttpRequestError(
            400,
            "invalid_request_error",
            "source_path_not_directory",
            "Source path must be an existing directory.",
        )

    try:
        reject_symlinks(expanded, error_cls=MirrorSecurityError, label="source_path")
    except MirrorSecurityError as exc:
        raise _HttpRequestError(
            403,
            "forbidden",
            "symlink_source_path_forbidden",
            "Refusing source directory containing symlink components.",
        ) from exc

    resolved = Path(os.path.realpath(str(expanded)))
    if _is_forbidden_onboard_path(resolved):
        raise _HttpRequestError(
            403,
            "forbidden",
            "forbidden_source_path",
            "Resolved source directory is inside a forbidden system or sensitive directory.",
        )

    resolved_cmp = _norm_path_for_compare(resolved)
    for managed_root in (mirrors_root, proposals_dir):
        if managed_root is None:
            continue
        managed_real_cmp = _norm_path_for_compare(os.path.realpath(str(managed_root.expanduser())))
        if (
            resolved_cmp == managed_real_cmp
            or _is_subpath(resolved_cmp, managed_real_cmp)
            or _is_subpath(managed_real_cmp, resolved_cmp)
        ):
            raise _HttpRequestError(
                403,
                "forbidden",
                "forbidden_source_path",
                "Source directory must be disjoint from gateway mirror and proposal storage.",
            )

    return resolved


def _read_preview_file_nofollow(
    source_root: Path,
    norm_rel: str,
    *,
    max_bytes: int = DEFAULT_MAX_PREVIEW_BYTES,
) -> tuple[bytes, bool]:
    """Safely read up to `max_bytes` from `source_root / norm_rel` strictly via dir_fd + O_NOFOLLOW."""
    reject_symlinks(source_root, error_cls=MirrorSecurityError, label="source_root")
    root_real = Path(os.path.realpath(str(source_root)))
    parts = [p for p in norm_rel.split("/") if p]
    if not parts:
        raise MirrorSecurityError("Empty preview relative path.")

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)

    cur_fd = os.open(str(root_real), dir_flags)
    try:
        for seg in parts[:-1]:
            try:
                nxt_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                raise
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise MirrorSecurityError("Refusing symlink or non-directory component in preview path.") from exc
                raise
            os.close(cur_fd)
            cur_fd = nxt_fd

        try:
            fd = os.open(parts[-1], file_flags, dir_fd=cur_fd)
        except FileNotFoundError:
            raise
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise MirrorSecurityError("Refusing symlink file in preview.") from exc
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise MirrorSecurityError("Preview target is not a regular file.")
            target_real = Path(os.path.realpath(str(root_real / norm_rel)))
            if not _is_subpath(target_real, root_real):
                raise MirrorSecurityError("Preview target escapes project source root.")
            chunks: list[bytes] = []
            total = 0
            limit = max_bytes + 1
            while total < limit:
                chunk = os.read(fd, min(65_536, limit - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            raw = b"".join(chunks)
        finally:
            os.close(fd)
    finally:
        os.close(cur_fd)

    truncated = len(raw) > max_bytes
    return raw[:max_bytes], truncated


def _compute_proposal_expires_at(created_at: str) -> str:
    clean_ts = _sanitize_iso8601_timestamp(created_at)
    if not clean_ts:
        return ""
    iso_parse = re.sub(r"(\.\d{6})\d+", r"\1", clean_ts)
    try:
        dt = datetime.fromisoformat(iso_parse)
        exp = dt.astimezone(timezone.utc) + timedelta(seconds=DEFAULT_PROPOSAL_MAX_AGE_SECONDS)
        return exp.strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return ""


def _count_locked_secret_files(source_root: Path, *, max_entries: int = 20_000) -> int:
    """Count hard-locked secret/credential files under `source_root` without following symlinks."""
    try:
        reject_symlinks(source_root, error_cls=MirrorSecurityError, label="source_root")
        if not source_root.is_dir():
            return 0
    except (MirrorSecurityError, OSError):
        return 0

    count = 0
    visited = 0

    def _walk(cur_dir: Path, rel_prefix: str) -> None:
        nonlocal count, visited
        if visited >= max_entries:
            return
        try:
            with os.scandir(cur_dir) as it:
                entries = list(it)
        except OSError:
            return
        for entry in entries:
            if visited >= max_entries:
                return
            visited += 1
            name = entry.name
            if name in (".", ".."):
                continue
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                continue
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            if stat.S_ISDIR(st.st_mode):
                if name in _SECRET_SCAN_SKIP_DIRS:
                    continue
                _walk(cur_dir / name, rel)
                continue
            if stat.S_ISREG(st.st_mode) and _is_hard_locked_secret_file(rel):
                count += 1

    _walk(source_root, "")
    return count


def validate_bearer_token_strength(token: str) -> str:
    """Validate that a bearer token is high-entropy and free of whitespace/control chars."""
    if not isinstance(token, str):
        raise ProxyAuthError("Bearer token must be a string.")
    cleaned = token.strip()
    if len(cleaned) < MIN_BEARER_TOKEN_LEN:
        raise ProxyAuthError(
            f"Bearer token is too short (minimum {MIN_BEARER_TOKEN_LEN} characters required)."
        )
    if any(ch.isspace() or ord(ch) < 33 or ord(ch) > 126 for ch in cleaned):
        raise ProxyAuthError("Bearer token must contain only printable ASCII non-whitespace characters.")
    if len(set(cleaned)) < MIN_BEARER_DISTINCT_CHARS:
        raise ProxyAuthError(
            f"Bearer token has insufficient entropy (minimum {MIN_BEARER_DISTINCT_CHARS} distinct characters required)."
        )
    return cleaned


def load_bearer_token(
    *,
    token_file: Path | str | None = None,
    token_env_var: str | None = None,
    bearer_token: str | None = None,
) -> str | None:
    """Load and validate a bearer token from a strict `0600` non-symlink file, env var, or string."""
    if token_file is not None:
        target = Path(token_file)
        try:
            parent_fd, leaf_name = open_parent_dir_nofollow(
                target,
                create_missing=False,
                error_cls=ProxyAuthError,
                label="token file path",
            )
        except FileNotFoundError as exc:
            raise ProxyAuthError(f"Bearer token file directory does not exist: {target}") from exc
        try:
            flags = os.O_RDONLY
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                fd = os.open(leaf_name, flags, dir_fd=parent_fd)
            except FileNotFoundError as exc:
                raise ProxyAuthError(f"Bearer token file does not exist: {target}") from exc
            except OSError as exc:
                raise ProxyAuthError(f"Refusing to open bearer token file {target}: {exc}") from exc
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise ProxyAuthError(f"Bearer token path is not a regular file: {target}")
                mode = stat.S_IMODE(st.st_mode)
                if (mode & 0o077) != 0:
                    raise ProxyAuthError(
                        f"Refusing insecure bearer token file permissions ({oct(mode)}); "
                        f"must be 0600 with zero group/world access."
                    )
                if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
                    raise ProxyAuthError("Refusing bearer token file not owned by current user.")
                raw = os.read(fd, MAX_TOKEN_FILE_BYTES + 1)
                if len(raw) > MAX_TOKEN_FILE_BYTES:
                    raise ProxyAuthError("Bearer token file exceeds maximum allowed size.")
            finally:
                os.close(fd)
        finally:
            os.close(parent_fd)
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ProxyAuthError("Bearer token file must be valid UTF-8.") from exc
        return validate_bearer_token_strength(decoded)

    if token_env_var is not None:
        if not isinstance(token_env_var, str) or not token_env_var.strip():
            raise ProxyAuthError("token_env_var must be a non-empty environment variable name.")
        env_val = os.environ.get(token_env_var.strip())
        if env_val is None or not env_val.strip():
            raise ProxyAuthError(f"Bearer token environment variable {token_env_var!r} is unset or empty.")
        return validate_bearer_token_strength(env_val)

    if bearer_token is not None:
        return validate_bearer_token_strength(bearer_token)

    return None


def _parse_client_ip(raw_ip: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an IP literal (stripping optional IPv6 brackets / zone IDs and unwrapping IPv4-mapped IPv6)."""
    if isinstance(raw_ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        ip = raw_ip
    elif isinstance(raw_ip, str):
        s = raw_ip.strip()
        if not s:
            return None
        if s.startswith("[") and s.endswith("]"):
            s = s[1:-1]
        if "%" in s:
            s = s.split("%", 1)[0]
        if not s:
            return None
        try:
            ip = ipaddress.ip_address(s)
        except ValueError:
            return None
    else:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _is_tailscale_ip(ip: Any) -> bool:
    """Return True if `ip` is in Tailscale RFC 6598 CGNAT (`100.64.0.0/10`) or ULA (`fd7a:115c:a1e0::/48`)."""
    parsed = _parse_client_ip(ip)
    if parsed is None:
        return False
    if isinstance(parsed, ipaddress.IPv4Address):
        return parsed in _TAILSCALE_CGNAT_V4
    return parsed in _TAILSCALE_ULA_V6


def _is_loopback_ip(ip: Any) -> bool:
    """Return True if `ip` is a loopback address (`127.0.0.0/8`, `::1`, or IPv4-mapped loopback)."""
    parsed = _parse_client_ip(ip)
    return parsed is not None and parsed.is_loopback


def validate_bind_host(host: str, *, allow_tailscale_bind: bool = False) -> tuple[str, Literal["loopback", "tailscale"]]:
    """Validate proxy bind address against the fail-closed loopback / opt-in Tailscale policy.

    - Loopback (`localhost`, `127.0.0.0/8`, `::1`): always permitted.
    - Tailscale CGNAT (`100.64.0.0/10`) / ULA (`fd7a:115c:a1e0::/48`): permitted ONLY
      when `allow_tailscale_bind=True`.
    - `0.0.0.0`, `::`, RFC1918 LAN IPs, link-local, multicast, public IPs, and
      arbitrary hostnames: unconditionally refused.
    """
    if not isinstance(host, str) or not host.strip():
        raise ProxyBindError("Bind host must be a non-empty string.")
    if not isinstance(allow_tailscale_bind, bool):
        raise ProxyBindError("allow_tailscale_bind must be a bool.")

    raw = host.strip()
    if any(ch.isspace() or ord(ch) < 32 for ch in raw):
        raise ProxyBindError("Bind host must not contain whitespace or control characters.")

    if raw.lower() == "localhost":
        return "127.0.0.1", "loopback"

    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]

    try:
        ip = ipaddress.ip_address(raw)
    except ValueError as exc:
        raise ProxyBindError(
            f"Refusing non-IP bind host {host!r}; only loopback or opt-in Tailscale CGNAT IPs are allowed."
        ) from exc

    check_ip = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None else ip

    if check_ip.is_unspecified:
        raise ProxyBindError(f"Refusing wildcard bind host {host!r} (0.0.0.0 / :: is forbidden).")
    if check_ip.is_loopback:
        return str(ip), "loopback"

    is_tailscale = (
        (isinstance(check_ip, ipaddress.IPv4Address) and check_ip in _TAILSCALE_CGNAT_V4)
        or (isinstance(check_ip, ipaddress.IPv6Address) and check_ip in _TAILSCALE_ULA_V6)
    )
    if is_tailscale:
        if not allow_tailscale_bind:
            raise ProxyBindError(
                f"Refusing Tailscale CGNAT bind host {host!r} without explicit allow_tailscale_bind=True."
            )
        return str(ip), "tailscale"

    raise ProxyBindError(
        f"Refusing non-loopback/non-Tailscale bind host {host!r} "
        f"(LAN/RFC1918 and public interfaces are forbidden)."
    )


def _parse_host_header(raw_value: str) -> tuple[str, int | None] | None:
    if not isinstance(raw_value, str):
        return None
    val = raw_value.strip()
    if not val or any(ch.isspace() or ord(ch) < 33 or ch in "@/\\?#" for ch in val):
        return None

    host_part: str
    port_part: str | None = None

    if val.startswith("["):
        end_bracket = val.find("]")
        if end_bracket <= 1:
            return None
        host_part = val[1:end_bracket]
        rest = val[end_bracket + 1 :]
        if rest:
            if not rest.startswith(":"):
                return None
            port_part = rest[1:]
        try:
            ip = ipaddress.ip_address(host_part)
        except ValueError:
            return None
        if not isinstance(ip, ipaddress.IPv6Address):
            return None
        norm_host = str(ip)
    else:
        if val.count(":") > 1:
            return None
        if ":" in val:
            host_part, port_part = val.rsplit(":", 1)
        else:
            host_part = val
        if not host_part:
            return None
        try:
            ip = ipaddress.ip_address(host_part)
            norm_host = str(ip)
        except ValueError:
            norm_host = host_part.lower()

    port: int | None = None
    if port_part is not None:
        port = _parse_bounded_ascii_uint(port_part, max_digits=5)
        if port is None or port < 1 or port > 65535:
            return None

    return norm_host, port


def validate_host_header(
    host_headers: Sequence[str],
    *,
    bind_host: str,
    bind_port: int,
    allow_tailscale_bind: bool,
    extra_allowed_hosts: Sequence[str] = (),
) -> bool:
    """Strict DNS-rebinding guard validating the HTTP `Host` header."""
    if len(host_headers) != 1:
        return False
    parsed = _parse_host_header(host_headers[0])
    if parsed is None:
        return False
    host, port = parsed

    allowed_hosts: set[str] = {"localhost", "127.0.0.1", "::1", bind_host.lower()}
    allowed_host_ports: set[tuple[str, int]] = set()
    for extra in extra_allowed_hosts:
        if isinstance(extra, str) and extra.strip():
            ep = _parse_host_header(extra.strip())
            if ep is not None:
                eh, eport = ep
                if eport is not None:
                    allowed_host_ports.add((eh, eport))
                else:
                    allowed_hosts.add(eh)

    # Exact `(host, port)` match for explicit reverse-proxy origins (e.g. Tailscale Serve).
    if port is not None and (host, port) in allowed_host_ports:
        return True

    if port is not None and bind_port > 0 and port != bind_port:
        return False

    if host in allowed_hosts:
        return True
    if allow_tailscale_bind and _TS_NET_HOST_RE.fullmatch(host):
        return True
    return False


MAX_ALLOWED_HOST_HEADERS = 16
_MAX_ALLOWED_HOST_HEADER_LEN = 260
_ALLOWED_HOST_NAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)


def validate_allowed_host_header(raw: str) -> str:
    """Strictly validate and normalize one opt-in reverse-proxy Host header (`host` or `host:port`).

    Accepts non-empty ASCII hostnames, IPv4 addresses, or bracketed IPv6 addresses with an
    optional `:port` (1..65535). Rejects whitespace, control characters, URL schemes (`http://`),
    paths (`/`), wildcards (`*`), userinfo (`@`), invalid ports, or entries rejected by
    `_parse_host_header`. Returns canonical lowercase `host[:port]` (bracketing IPv6).
    """
    if not isinstance(raw, str) or not raw:
        raise ContractValidationError("Allowed host header must be a non-empty string.")
    if len(raw) > _MAX_ALLOWED_HOST_HEADER_LEN:
        raise ContractValidationError(
            f"Allowed host header exceeds maximum length of {_MAX_ALLOWED_HOST_HEADER_LEN} characters."
        )
    if not raw.isascii() or any(ord(ch) <= 32 or ord(ch) == 127 or ch.isspace() for ch in raw):
        raise ContractValidationError(
            "Allowed host header must contain only printable ASCII characters without whitespace or control chars."
        )
    if "://" in raw:
        raise ContractValidationError(
            f"Allowed host header must not include a URL scheme: {raw!r}."
        )
    if any(ch in raw for ch in ("/", "\\", "*", "@", "?", "#", ",", ";", "'", '"', "%")):
        raise ContractValidationError(
            f"Allowed host header contains forbidden characters: {raw!r}."
        )

    parsed = _parse_host_header(raw)
    if parsed is None:
        raise ContractValidationError(
            f"Invalid allowed host header (expected host or host:port): {raw!r}."
        )
    norm_host, port = parsed

    if raw.startswith("["):
        end_idx = raw.find("]")
        remainder = raw[end_idx + 1 :]
        port_raw = remainder[1:] if remainder.startswith(":") else None
        is_ipv6 = True
    else:
        if "[" in raw or "]" in raw:
            raise ContractValidationError(f"Malformed brackets in allowed host header: {raw!r}.")
        port_raw = raw.rsplit(":", 1)[1] if ":" in raw else None
        is_ipv6 = False

    if port is not None and port_raw != str(port):
        raise ContractValidationError(f"Invalid port formatting in allowed host header: {raw!r}.")

    if not is_ipv6:
        try:
            ipaddress.IPv4Address(norm_host)
        except ValueError:
            if len(norm_host) > 253 or not _ALLOWED_HOST_NAME_RE.fullmatch(norm_host):
                raise ContractValidationError(
                    f"Invalid hostname in allowed host header: {raw!r}."
                )

    host_rendered = f"[{norm_host}]" if is_ipv6 else norm_host
    if port is not None:
        return f"{host_rendered}:{port}"
    return host_rendered


def normalize_allowed_host_headers(raw_hosts: Sequence[str]) -> tuple[str, ...]:
    """Validate, lowercase-normalize, deduplicate, and bound ``allowed_host_headers``."""
    if isinstance(raw_hosts, (str, bytes)) or not isinstance(raw_hosts, (tuple, list)):
        raise ContractValidationError(
            "allowed_host_headers must be a tuple or list of host[:port] strings."
        )
    deduped: list[str] = []
    seen: set[str] = set()
    for item in raw_hosts:
        norm = validate_allowed_host_header(item)
        if norm not in seen:
            seen.add(norm)
            deduped.append(norm)
            if len(deduped) > MAX_ALLOWED_HOST_HEADERS:
                raise ContractValidationError(
                    f"allowed_host_headers supports at most {MAX_ALLOWED_HOST_HEADERS} entries."
                )
    return tuple(deduped)


MAX_CONTROL_CORS_ORIGINS = 16
_MAX_CORS_ORIGIN_LEN = 256
_CONTROL_CORS_ALLOWED_METHODS: Mapping[str, str] = {
    "/v1/control/state": "GET, OPTIONS",
    "/v1/control/settings": "POST, OPTIONS",
}
_CONTROL_CORS_ALLOW_HEADERS = "Content-Type, X-Privacy-Control-Token, X-Privacy-Client"
_CONTROL_CORS_MAX_AGE = "600"
_CORS_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]{1,31}$")
_CORS_CUSTOM_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
_CORS_HEADER_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9a-z]{1,128}$")
_MAX_CORS_REQUEST_HEADERS = 64
_FORBIDDEN_CORS_SCHEMES: frozenset[str] = frozenset({
    "javascript",
    "data",
    "vbscript",
    "file",
    "blob",
    "about",
    "ws",
    "wss",
    "ftp",
    "ftps",
    "gopher",
    "filesystem",
    "view-source",
    "chrome",
    "chrome-untrusted",
    "edge",
    "devtools",
})


def validate_cors_origin(raw: str) -> str:
    """Strictly validate and normalize one opt-in CORS origin for Control Center endpoints.

    Allows ONLY exact ``scheme://host[:port]`` origins:
    - Custom desktop app schemes matching ``^[a-z][a-z0-9+.-]{1,31}$`` (excluding
      forbidden script, legacy, and browser-internal schemes in ``_FORBIDDEN_CORS_SCHEMES``)
      with a valid lowercase host (e.g., ``deskapp://app``, ``tauri://localhost``, ``app://desktop``), OR
    - Loopback ``http(s)://127.0.0.1[:port]``, ``http(s)://localhost[:port]``, or
      ``http(s)://[::1][:port]``.

    Rejects wildcards (``*``), ``null``, arbitrary public HTTP(S) origins, whitespace,
    control characters, embedded credentials, paths (including trailing ``/``), queries,
    and fragments. Returns the canonical lowercase ``scheme://host[:port]`` string.
    """
    if not isinstance(raw, str) or not raw:
        raise ContractValidationError("CORS origin must be a non-empty string.")
    if len(raw) > _MAX_CORS_ORIGIN_LEN:
        raise ContractValidationError(
            f"CORS origin exceeds maximum length of {_MAX_CORS_ORIGIN_LEN} characters."
        )
    if not raw.isascii() or any(ord(ch) <= 31 or ord(ch) == 127 or ch.isspace() for ch in raw):
        raise ContractValidationError(
            "CORS origin must contain only printable ASCII characters without whitespace or control chars."
        )
    if raw == "*" or raw.lower() == "null":
        raise ContractValidationError(f"Wildcard or null CORS origin is forbidden: {raw!r}.")
    if any(ch in raw for ch in ("@", "?", "#", "\\")):
        raise ContractValidationError(
            "CORS origin must not contain credentials, query strings, fragments, or backslashes."
        )
    if "://" not in raw:
        raise ContractValidationError("CORS origin must have exact 'scheme://host[:port]' form.")
    scheme_raw, authority = raw.split("://", 1)
    if not scheme_raw or not authority or "/" in authority:
        raise ContractValidationError(
            "CORS origin must have exact 'scheme://host[:port]' form with no path."
        )

    scheme = scheme_raw.lower()
    if not _CORS_SCHEME_RE.fullmatch(scheme) or scheme in _FORBIDDEN_CORS_SCHEMES:
        raise ContractValidationError(f"Unsupported or forbidden CORS origin scheme: {scheme!r}.")

    parsed = urllib.parse.urlsplit(raw)
    if (
        parsed.path != ""
        or parsed.query != ""
        or parsed.fragment != ""
        or parsed.username is not None
        or parsed.password is not None
        or parsed.netloc != authority
    ):
        raise ContractValidationError("CORS origin must be a bare 'scheme://host[:port]' origin.")

    port_str: str | None = None
    is_ipv6 = False
    if authority.startswith("["):
        end_idx = authority.find("]")
        if end_idx <= 1:
            raise ContractValidationError("Malformed bracketed IPv6 host in CORS origin.")
        ip_literal = authority[1:end_idx]
        remainder = authority[end_idx + 1 :]
        if "%" in ip_literal:
            raise ContractValidationError("IPv6 zone identifiers are forbidden in CORS origin.")
        try:
            ipv6 = ipaddress.IPv6Address(ip_literal)
        except ValueError as exc:
            raise ContractValidationError("Invalid IPv6 address in CORS origin.") from exc
        if remainder:
            if not remainder.startswith(":"):
                raise ContractValidationError("Malformed port in IPv6 CORS origin.")
            port_str = remainder[1:]
        host_norm = str(ipv6)
        is_ipv6 = True
    else:
        if "[" in authority or "]" in authority:
            raise ContractValidationError("Malformed host brackets in CORS origin.")
        if authority.count(":") > 1:
            raise ContractValidationError("Malformed host:port in CORS origin.")
        if ":" in authority:
            host_raw, port_str = authority.rsplit(":", 1)
        else:
            host_raw = authority
        if not host_raw:
            raise ContractValidationError("CORS origin host must not be empty.")
        host_norm = host_raw.lower()

    port_norm: int | None = None
    if port_str is not None:
        port_norm = _parse_bounded_ascii_uint(port_str, max_digits=5)
        if port_norm is None or port_norm < 1 or port_norm > 65535 or port_str != str(port_norm):
            raise ContractValidationError(f"Invalid CORS origin port: {port_str!r}.")

    if scheme in ("http", "https"):
        if is_ipv6:
            if host_norm != "::1":
                raise ContractValidationError(
                    "HTTP(S) CORS origins are restricted strictly to loopback (127.0.0.1, localhost, [::1])."
                )
        elif host_norm not in ("127.0.0.1", "localhost"):
            raise ContractValidationError(
                "HTTP(S) CORS origins are restricted strictly to loopback (127.0.0.1, localhost, [::1])."
            )
    else:
        if is_ipv6 or len(host_norm) > 253 or not _CORS_CUSTOM_HOST_RE.fullmatch(host_norm):
            raise ContractValidationError(
                f"Invalid host for custom desktop app CORS origin scheme {scheme!r}."
            )

    host_rendered = f"[{host_norm}]" if is_ipv6 else host_norm
    if port_norm is not None:
        return f"{scheme}://{host_rendered}:{port_norm}"
    return f"{scheme}://{host_rendered}"


def normalize_control_cors_origins(raw_origins: Sequence[str]) -> tuple[str, ...]:
    """Validate, lowercase-normalize, deduplicate, and bound ``control_cors_allowed_origins``."""
    if isinstance(raw_origins, (str, bytes)) or not isinstance(raw_origins, (tuple, list)):
        raise ContractValidationError(
            "control_cors_allowed_origins must be a tuple or list of origin strings."
        )
    deduped: list[str] = []
    seen: set[str] = set()
    for item in raw_origins:
        norm = validate_cors_origin(item)
        if norm not in seen:
            seen.add(norm)
            deduped.append(norm)
            if len(deduped) > MAX_CONTROL_CORS_ORIGINS:
                raise ContractValidationError(
                    f"control_cors_allowed_origins supports at most {MAX_CONTROL_CORS_ORIGINS} entries."
                )
    return tuple(deduped)


def parse_strict_json(raw: bytes) -> dict[str, Any]:
    """Strictly decode a UTF-8 JSON object, rejecting duplicate keys and NaN/Infinity."""
    return _core_parse_strict_json(raw, require_object=True)


def resolve_preset_and_model(
    raw_model: str,
    header_preset: str | None,
    *,
    default_preset: Preset = Preset.AUTO,
) -> tuple[Preset, str | None]:
    """Resolve effective `Preset` and target upstream model from header and/or model prefix.

    Supports both `X-Privacy-Preset` header and model-name prefixes:
    - `privacy:<preset>/<model>` or `privacy:<preset>`
    - `privacy/<preset>/<model>` or `privacy/<preset>`
    Raises `ContractValidationError` on invalid preset or conflicting header vs prefix.
    """
    if not isinstance(raw_model, str) or not raw_model.strip():
        raise ContractValidationError("Field 'model' must be a non-empty string.")
    cleaned_model = raw_model.strip()

    prefix_preset: Preset | None = None
    target_model: str | None = cleaned_model

    for pattern in (_MODEL_COLON_PREFIX_RE, _MODEL_SLASH_PREFIX_RE):
        m = pattern.fullmatch(cleaned_model)
        if m:
            prefix_preset = normalize_preset(m.group(1))
            remainder = (m.group(2) or "").strip()
            target_model = remainder if remainder else None
            break

    parsed_header: Preset | None = None
    if header_preset is not None and header_preset.strip():
        parsed_header = normalize_preset(header_preset)

    if prefix_preset is not None and parsed_header is not None and prefix_preset != parsed_header:
        raise ContractValidationError(
            f"Conflicting privacy presets: header={parsed_header.value!r} vs model prefix={prefix_preset.value!r}."
        )

    effective_preset = parsed_header or prefix_preset or default_preset
    return effective_preset, target_model


# ---------------------------------------------------------------------------
# Pluggable Upstream Dispatcher Contract & Default Safe HTTP Dispatcher
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class UpstreamRequest:
    """Sanitized/masked request passed from the privacy proxy to an upstream dispatcher."""

    protocol: Literal["openai", "anthropic"]
    request_id: str
    model: str
    messages: tuple[dict[str, Any], ...]
    system: str | None
    stream: bool
    max_tokens: int | None
    decision: RoutingDecision
    extra_params: dict[str, Any] = field(default_factory=dict)
    session_id: str | None = None
    tools: tuple[dict[str, Any], ...] = ()
    tool_choice: Any = None
    parallel_tool_calls: bool | None = None
    raw_system: Any = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class UpstreamResult:
    """Result returned by an upstream dispatcher (non-streaming text/tools or streaming deltas)."""

    provider_id: str
    model: str
    content: str = ""
    chunks: Iterable[str | tuple[int, str] | Mapping[str, Any]] | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    finish_reason: str | None = None
    actual_cost_usd: float | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    bytes_outbound: int | None = None
    cost_already_committed: bool = False
    exact_cost_settled: bool = False
    tool_calls: tuple[dict[str, Any], ...] = ()
    content_blocks: tuple[dict[str, Any], ...] = ()


@runtime_checkable
class UpstreamDispatcher(Protocol):
    """Pluggable backend dispatcher invoked by `PrivacyProxyServer` after routing & masking."""

    def dispatch(self, request: UpstreamRequest) -> UpstreamResult:
        """Dispatch one routed (and Airlock-masked when applicable) request upstream."""
        ...


@dataclass(frozen=True)
class UpstreamEndpoint:
    """Configuration for one remote or local HTTP upstream endpoint."""

    url: str
    provider_id: str
    protocol: Literal["openai", "anthropic"] = "openai"
    api_key: str | None = None
    allowed_hosts: tuple[str, ...] = ()
    default_model: str | None = None
    timeout_s: float = 120.0
    extra_headers: Mapping[str, str] = field(default_factory=dict)
    max_sse_line_bytes: int = DEFAULT_MAX_SSE_LINE_BYTES
    max_sse_stream_bytes: int = DEFAULT_MAX_SSE_STREAM_BYTES

    def __post_init__(self) -> None:
        if (
            isinstance(self.timeout_s, bool)
            or not isinstance(self.timeout_s, (int, float))
            or not math.isfinite(float(self.timeout_s))
            or float(self.timeout_s) <= 0.0
        ):
            raise ContractValidationError(
                f"UpstreamEndpoint.timeout_s must be a finite positive number, got {self.timeout_s!r}."
            )
        if (
            isinstance(self.max_sse_line_bytes, bool)
            or not isinstance(self.max_sse_line_bytes, int)
            or self.max_sse_line_bytes < 256
        ):
            raise ContractValidationError("max_sse_line_bytes must be an integer >= 256.")
        if (
            isinstance(self.max_sse_stream_bytes, bool)
            or not isinstance(self.max_sse_stream_bytes, int)
            or self.max_sse_stream_bytes < self.max_sse_line_bytes
        ):
            raise ContractValidationError(
                "max_sse_stream_bytes must be an integer >= max_sse_line_bytes."
            )


def _iter_bounded_sse_lines(
    resp: Any,
    *,
    max_line_bytes: int = DEFAULT_MAX_SSE_LINE_BYTES,
    max_stream_bytes: int = DEFAULT_MAX_SSE_STREAM_BYTES,
) -> Iterator[str]:
    """Read SSE lines with strict per-line and total-stream byte caps."""
    total_bytes = 0
    while True:
        raw_line = resp.readline(max_line_bytes + 1)
        if not raw_line:
            break
        line_len = len(raw_line)
        if line_len > max_line_bytes:
            raise UpstreamDispatchError(
                f"Upstream SSE line exceeded maximum allowed size ({max_line_bytes} bytes)."
            )
        total_bytes += line_len
        if total_bytes > max_stream_bytes:
            raise UpstreamDispatchError(
                f"Upstream SSE stream exceeded maximum allowed size ({max_stream_bytes} bytes)."
            )
        yield raw_line.decode("utf-8", errors="replace")


def _resolve_settled_cost(
    *,
    decision: RoutingDecision,
    reservation: Reservation | None,
    upstream_res: UpstreamResult | None,
    pricing_map: Mapping[str, ModelPricing] | None,
    failed_after_dispatch: bool = False,
) -> float:
    """Compute settled USD cost for SpendGuard and AuditLedger (never $0.0 on unknown paid calls)."""
    worst = (
        reservation.reserved_usd
        if reservation is not None
        else float(decision.estimated_max_cost_usd)
    )
    if failed_after_dispatch:
        if reservation is not None:
            return min(
                reservation.reserved_usd,
                reservation.per_attempt_worst_case_usd * max(1, reservation.dispatched_attempts),
            )
        return worst
    if upstream_res is not None and upstream_res.actual_cost_usd is not None:
        return float(upstream_res.actual_cost_usd)
    if (
        upstream_res is not None
        and (upstream_res.input_tokens > 0 or upstream_res.output_tokens > 0)
        and pricing_map
    ):
        pricing = pricing_map.get(decision.selected_model or "") or pricing_map.get(
            upstream_res.model or ""
        )
        if pricing is not None:
            return pricing.estimate_cost_usd(
                upstream_res.input_tokens, upstream_res.output_tokens
            )
    if reservation is not None:
        return worst
    return 0.0


def _commit_reservation_safe(
    reservation: Reservation | None,
    actual_cost: float,
    *,
    include_failed_attempts: bool = True,
) -> tuple[float, BudgetExceededError | None]:
    """Commit `actual_cost` on `reservation`, never leaking `reserved_usd` on overflow."""
    if reservation is None or reservation.status != "reserved":
        return float(actual_cost), None
    try:
        settled = reservation.commit(
            actual_cost, include_failed_attempts=include_failed_attempts
        )
        return settled, None
    except BudgetExceededError as exc:
        # Actual spend exceeded reserved headroom + remaining cap.
        # Settle the full reserved amount so `reserved_usd` never leaks,
        # and surface the BudgetExceededError for fail-closed handling & audit.
        try:
            settled = reservation.commit(
                reservation.reserved_usd, include_failed_attempts=False
            )
        except SpendError:
            settled = reservation.reserved_usd
        return settled, exc


def _iter_openai_sse_events(
    resp: Any,
    *,
    max_line_bytes: int = DEFAULT_MAX_SSE_LINE_BYTES,
    max_stream_bytes: int = DEFAULT_MAX_SSE_STREAM_BYTES,
) -> Iterator[dict[str, Any]]:
    """Yield parsed OpenAI SSE chunk dicts (text, tool_calls, usage, finish_reason)."""
    current_event: str | None = None
    saw_done = False
    try:
        for raw_line in _iter_bounded_sse_lines(
            resp, max_line_bytes=max_line_bytes, max_stream_bytes=max_stream_bytes
        ):
            line = raw_line.rstrip("\r\n")
            if not line:
                current_event = None
                continue
            if line.startswith(":"):
                continue
            if line.startswith("event:"):
                current_event = line[6:].strip()
                continue
            if not line.startswith("data:"):
                continue
            data_str = line[5:].strip()
            if not data_str:
                continue
            if current_event == "error":
                raise UpstreamDispatchError("Upstream OpenAI SSE stream emitted an error event.")
            if data_str == "[DONE]":
                saw_done = True
                break
            try:
                evt = json.loads(data_str)
            except ValueError:
                continue
            if not isinstance(evt, dict):
                continue
            if evt.get("type") == "error" or ("error" in evt and evt["error"] is not None):
                raise UpstreamDispatchError("Upstream OpenAI SSE stream emitted an error frame.")
            yield evt
        if not saw_done:
            raise UpstreamDispatchError(
                "Upstream OpenAI SSE stream ended prematurely before terminal event."
            )
    finally:
        try:
            resp.close()
        except Exception:
            pass


def _iter_openai_sse_text_chunks(
    resp: Any,
    *,
    max_line_bytes: int = DEFAULT_MAX_SSE_LINE_BYTES,
    max_stream_bytes: int = DEFAULT_MAX_SSE_STREAM_BYTES,
) -> Iterator[str]:
    inner = _iter_openai_sse_events(
        resp, max_line_bytes=max_line_bytes, max_stream_bytes=max_stream_bytes
    )
    try:
        for evt in inner:
            choices = evt.get("choices")
            if isinstance(choices, list) and choices:
                delta = choices[0].get("delta") if isinstance(choices[0], dict) else None
                if isinstance(delta, dict):
                    content = delta.get("content")
                    if isinstance(content, str) and content:
                        yield content
    finally:
        inner.close()


def _iter_anthropic_sse_events(
    resp: Any,
    *,
    max_line_bytes: int = DEFAULT_MAX_SSE_LINE_BYTES,
    max_stream_bytes: int = DEFAULT_MAX_SSE_STREAM_BYTES,
) -> Iterator[dict[str, Any]]:
    """Yield parsed Anthropic SSE event dicts (text, tool_use, thinking, message_delta, etc.)."""
    current_event: str | None = None
    saw_message_stop = False
    try:
        for raw_line in _iter_bounded_sse_lines(
            resp, max_line_bytes=max_line_bytes, max_stream_bytes=max_stream_bytes
        ):
            line = raw_line.rstrip("\r\n")
            if not line:
                current_event = None
                continue
            if line.startswith(":"):
                continue
            if line.startswith("event:"):
                current_event = line[6:].strip()
                continue
            if not line.startswith("data:"):
                continue
            data_str = line[5:].strip()
            if not data_str:
                continue
            if current_event == "error":
                raise UpstreamDispatchError("Upstream Anthropic SSE stream emitted an error event.")
            try:
                evt = json.loads(data_str)
            except ValueError:
                continue
            if not isinstance(evt, dict):
                continue
            evt_type = evt.get("type")
            if evt_type == "error" or ("error" in evt and evt["error"] is not None):
                raise UpstreamDispatchError("Upstream Anthropic SSE stream emitted an error frame.")
            if evt_type == "message_stop" or current_event == "message_stop":
                saw_message_stop = True
                yield evt
                break
            yield evt
        if not saw_message_stop:
            raise UpstreamDispatchError(
                "Upstream Anthropic SSE stream ended prematurely before terminal event."
            )
    finally:
        try:
            resp.close()
        except Exception:
            pass


def _iter_anthropic_sse_text_chunks(
    resp: Any,
    *,
    max_line_bytes: int = DEFAULT_MAX_SSE_LINE_BYTES,
    max_stream_bytes: int = DEFAULT_MAX_SSE_STREAM_BYTES,
) -> Iterator[tuple[int, str]]:
    inner = _iter_anthropic_sse_events(
        resp, max_line_bytes=max_line_bytes, max_stream_bytes=max_stream_bytes
    )
    try:
        for evt in inner:
            if evt.get("type") == "content_block_delta":
                idx = evt.get("index", 0)
                delta = evt.get("delta")
                if (
                    isinstance(idx, int)
                    and not isinstance(idx, bool)
                    and isinstance(delta, dict)
                    and delta.get("type") == "text_delta"
                ):
                    text = delta.get("text")
                    if isinstance(text, str) and text:
                        yield (idx, text)
    finally:
        inner.close()


def enforce_minimal_retention_payload(
    payload: Mapping[str, Any],
    *,
    target_url: str = "",
    endpoint_path: str = "",
) -> dict[str, Any]:
    """Enforce provider-supported minimal-retention request fields without mutating non-matching hosts.

    - Targeting ``api.openai.com`` (Chat Completions or Responses API): sets ``"store": False``.
    - Targeting ``openrouter.ai``: enforces ``provider.zdr = True`` and
      ``provider.data_collection = "deny"``.
    - All other destinations (local llama.cpp, Ollama, LM Studio, custom endpoints, Anthropic):
      returns a shallow copy unchanged so strict third-party servers never reject unknown fields.
    """
    out = dict(payload)
    parsed = urllib.parse.urlsplit(str(target_url or "").strip())
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    path = (str(endpoint_path or "").strip() or parsed.path or "").strip().lower().rstrip("/")

    if host == "api.openai.com":
        if not path or path.endswith("/chat/completions") or path.endswith("/responses"):
            out["store"] = False
    elif host == "openrouter.ai":
        if not path or path.endswith("/chat/completions") or path.endswith("/responses"):
            existing_provider = out.get("provider")
            provider_cfg = dict(existing_provider) if isinstance(existing_provider, Mapping) else {}
            provider_cfg["zdr"] = True
            provider_cfg["data_collection"] = "deny"
            out["provider"] = provider_cfg
    return out


class HttpUpstreamDispatcher:
    """Default safe HTTP upstream dispatcher using `build_safe_opener()` (no proxy, no redirects)."""

    def __init__(
        self,
        endpoints: Mapping[Tier, UpstreamEndpoint] | None = None,
        *,
        opener: urllib.request.OpenerDirector | None = None,
    ) -> None:
        self._endpoints: dict[Tier, UpstreamEndpoint] = dict(endpoints or {})
        self._opener = opener or build_safe_opener()

    def dispatch(self, request: UpstreamRequest) -> UpstreamResult:
        endpoint = self._endpoints.get(request.decision.tier)
        if endpoint is None:
            raise UpstreamUnavailableError(
                f"No upstream endpoint configured for tier {request.decision.tier.value!r}."
            )

        # Tier 1 local MUST stay strictly on loopback/Tailscale; never permit public allowed_hosts.
        allow_public_hosts = request.decision.tier != Tier.TIER_1_LOCAL
        effective_allowed_hosts: tuple[str, ...] = endpoint.allowed_hosts if allow_public_hosts else ()
        safe_url = validate_egress_url(endpoint.url, allowed_hosts=effective_allowed_hosts)
        target_model = request.model or endpoint.default_model or request.decision.selected_model or "default"

        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "text/event-stream" if request.stream else "application/json",
        }
        for k, v in endpoint.extra_headers.items():
            headers[k] = v

        if endpoint.protocol == "anthropic":
            if endpoint.api_key:
                headers["x-api-key"] = endpoint.api_key
            headers.setdefault("anthropic-version", "2023-06-01")
            payload: dict[str, Any] = {
                "model": target_model,
                "max_tokens": request.max_tokens or 1024,
                "messages": [copy.deepcopy(m) for m in request.messages],
                "stream": request.stream,
            }
            if request.raw_system is not None:
                payload["system"] = copy.deepcopy(request.raw_system)
            elif request.system:
                payload["system"] = request.system
            if request.tools:
                payload["tools"] = [copy.deepcopy(t) for t in request.tools]
            if request.tool_choice is not None:
                payload["tool_choice"] = copy.deepcopy(request.tool_choice)
        else:
            if endpoint.api_key:
                headers["Authorization"] = f"Bearer {endpoint.api_key}"
            msgs: list[dict[str, Any]] = []
            if request.system:
                msgs.append({"role": "system", "content": request.system})
            msgs.extend(copy.deepcopy(m) for m in request.messages)
            payload = {
                "model": target_model,
                "messages": msgs,
                "stream": request.stream,
            }
            if request.max_tokens is not None:
                payload["max_tokens"] = request.max_tokens
            if request.tools:
                payload["tools"] = [copy.deepcopy(t) for t in request.tools]
            if request.tool_choice is not None:
                payload["tool_choice"] = copy.deepcopy(request.tool_choice)
            if request.parallel_tool_calls is not None:
                payload["parallel_tool_calls"] = request.parallel_tool_calls

        for param_key in ("temperature", "top_p"):
            if param_key in request.extra_params:
                payload[param_key] = request.extra_params[param_key]

        payload = enforce_minimal_retention_payload(payload, target_url=safe_url)
        body = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
        http_req = urllib.request.Request(safe_url, data=body, headers=headers, method="POST")

        # Mark spend reservation dispatched strictly AFTER validate_egress_url() passes,
        # right before transmitting bytes on the wire.
        reservation = (
            request.decision.reservation
            if isinstance(request.decision.reservation, Reservation)
            else None
        )
        if reservation is not None and reservation.status == "reserved" and reservation.dispatched_attempts == 0:
            reservation.mark_dispatched(1)

        try:
            resp = self._opener.open(http_req, timeout=endpoint.timeout_s)
        except EgressBlockedError:
            raise
        except urllib.error.HTTPError as exc:
            code = exc.code
            try:
                exc.close()
            except Exception:
                pass
            raise UpstreamDispatchError(f"Upstream HTTP error {code} from {endpoint.provider_id}.") from exc
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
            raise UpstreamUnavailableError(f"Upstream {endpoint.provider_id} unreachable: {exc}") from exc

        if request.stream:
            same_protocol = endpoint.protocol == request.protocol
            if endpoint.protocol == "anthropic":
                chunk_iter: Iterator[Any] = (
                    _iter_anthropic_sse_events(
                        resp,
                        max_line_bytes=endpoint.max_sse_line_bytes,
                        max_stream_bytes=endpoint.max_sse_stream_bytes,
                    )
                    if same_protocol
                    else _iter_anthropic_sse_text_chunks(
                        resp,
                        max_line_bytes=endpoint.max_sse_line_bytes,
                        max_stream_bytes=endpoint.max_sse_stream_bytes,
                    )
                )
            else:
                chunk_iter = (
                    _iter_openai_sse_events(
                        resp,
                        max_line_bytes=endpoint.max_sse_line_bytes,
                        max_stream_bytes=endpoint.max_sse_stream_bytes,
                    )
                    if same_protocol
                    else _iter_openai_sse_text_chunks(
                        resp,
                        max_line_bytes=endpoint.max_sse_line_bytes,
                        max_stream_bytes=endpoint.max_sse_stream_bytes,
                    )
                )
            return UpstreamResult(
                provider_id=endpoint.provider_id,
                model=target_model,
                chunks=chunk_iter,
                finish_reason="end_turn" if request.protocol == "anthropic" else "stop",
            )

        try:
            raw_resp = resp.read(DEFAULT_MAX_BODY_BYTES + 1)
        finally:
            try:
                resp.close()
            except Exception:
                pass
        if len(raw_resp) > DEFAULT_MAX_BODY_BYTES:
            raise UpstreamDispatchError("Upstream response exceeded maximum permitted size.")
        try:
            parsed = json.loads(raw_resp.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise UpstreamDispatchError(f"Malformed JSON response from upstream {endpoint.provider_id}.") from exc
        if not isinstance(parsed, dict):
            raise UpstreamDispatchError("Upstream response must be a JSON object.")

        if endpoint.protocol == "anthropic":
            raw_blocks = parsed.get("content")
            blocks_list = (
                [copy.deepcopy(b) for b in raw_blocks if isinstance(b, dict)]
                if isinstance(raw_blocks, list)
                else []
            )
            text_parts = [
                b.get("text", "")
                for b in blocks_list
                if b.get("type") == "text" and isinstance(b.get("text"), str)
            ]
            usage = parsed.get("usage") if isinstance(parsed.get("usage"), dict) else {}
            return UpstreamResult(
                provider_id=endpoint.provider_id,
                model=str(parsed.get("model") or target_model),
                content="".join(text_parts),
                content_blocks=tuple(blocks_list),
                input_tokens=_safe_nonneg_int(usage.get("input_tokens")),
                output_tokens=_safe_nonneg_int(usage.get("output_tokens")),
                finish_reason=str(parsed.get("stop_reason") or "end_turn"),
            )

        choices = parsed.get("choices") or []
        content = ""
        tool_calls_list: list[dict[str, Any]] = []
        finish_reason = "stop"
        if isinstance(choices, list) and choices and isinstance(choices[0], dict):
            msg = choices[0].get("message")
            if isinstance(msg, dict):
                if isinstance(msg.get("content"), str):
                    content = msg["content"]
                raw_tcs = msg.get("tool_calls")
                if isinstance(raw_tcs, list):
                    tool_calls_list = [copy.deepcopy(tc) for tc in raw_tcs if isinstance(tc, dict)]
            if isinstance(choices[0].get("finish_reason"), str):
                finish_reason = choices[0]["finish_reason"]
        usage = parsed.get("usage") if isinstance(parsed.get("usage"), dict) else {}
        return UpstreamResult(
            provider_id=endpoint.provider_id,
            model=str(parsed.get("model") or target_model),
            content=content,
            tool_calls=tuple(tool_calls_list),
            input_tokens=_safe_nonneg_int(usage.get("prompt_tokens")),
            output_tokens=_safe_nonneg_int(usage.get("completion_tokens")),
            finish_reason=finish_reason,
        )

    def dispatch_local_tee_proxy(
        self,
        request: UpstreamRequest,
        *,
        tee_provider: str,
        tee_proxy_url: str,
        model: str | None = None,
        api_key_file: Path | str | None = None,
        env: Mapping[str, str] | None = None,
        home_dir: Path | str | None = None,
        timeout_s: float = 120.0,
        allow_tailscale: bool = True,
    ) -> UpstreamResult:
        """Dispatch an OpenAI-compatible chat request to a local verified E2EE TEE proxy (fail-closed)."""
        return dispatch_local_tee_proxy_chat(
            request,
            tee_provider=tee_provider,
            tee_proxy_url=tee_proxy_url,
            model=model,
            api_key_file=api_key_file,
            env=env,
            home_dir=home_dir,
            timeout_s=timeout_s,
            opener=self._opener,
            allow_tailscale=allow_tailscale,
        )


TEE_PROVIDER_KEY_ENV_VARS: dict[str, str] = {
    "tinfoil": "TINFOIL_API_KEY",
    "maple": "MAPLE_API_KEY",
    "custom_tee_proxy": "CUSTOM_TEE_PROXY_API_KEY",
}


def default_tee_api_key_path(
    tee_provider: str,
    *,
    home_dir: Path | str | None = None,
) -> Path | None:
    """Return the canonical `0600` API-key file path for a local TEE proxy provider."""
    prov = str(tee_provider or "").strip().lower()
    base_home = Path(home_dir).expanduser() if home_dir is not None else Path.home()
    if prov == "tinfoil":
        return base_home / ".config" / "tinfoil" / "api-key"
    if prov == "maple":
        return base_home / ".config" / "maple" / "api-key"
    return None


_TEE_PROBE_KEY_ENV_VARS: dict[str, str] = {
    **TEE_PROVIDER_KEY_ENV_VARS,
    "openrouter_tee": "OPENROUTER_API_KEY",
}
_TEE_PROBE_MAX_TIMEOUT_S = 1.0
_TEE_PROBE_MAX_RESPONSE_BYTES = 4096
_INLINE_HTTP_URL_RE = re.compile(r"https?://[^\s'\"<>()]+", re.IGNORECASE)


def _tee_probe_api_key_path(
    tee_provider: str,
    *,
    home_dir: Path | str | None = None,
) -> Path | None:
    """Return the canonical `0600` API-key file path for TEE health presence checks."""
    prov = str(tee_provider or "").strip().lower()
    if prov == "openrouter_tee":
        base_home = Path(home_dir).expanduser() if home_dir is not None else Path.home()
        return base_home / ".config" / "openrouter" / "api-key"
    return default_tee_api_key_path(prov, home_dir=home_dir)


def _check_tee_api_key_presence(
    tee_provider: str,
    *,
    home_dir: Path | str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[bool, str]:
    """Check whether a valid TEE API key file or env var is present without ever reading the file.

    Returns ``(is_configured, reason)`` where ``reason`` is one of
    ``"file"``, ``"env"``, ``"missing"``, ``"empty"``, or ``"insecure"``.
    Never opens or reads key bytes, never follows symlinks, and never leaks local paths.
    """
    prov = str(tee_provider or "").strip().lower()
    key_path = _tee_probe_api_key_path(prov, home_dir=home_dir)
    if key_path is not None:
        try:
            parent_fd, leaf_name = open_parent_dir_nofollow(
                key_path,
                create_missing=False,
                error_cls=OSError,
                label="TEE API key file",
            )
        except FileNotFoundError:
            parent_fd = None
            leaf_name = ""
        except OSError:
            return (False, "insecure")

        if parent_fd is not None:
            try:
                st = os.lstat(leaf_name, dir_fd=parent_fd)
            except FileNotFoundError:
                st = None
            except OSError:
                return (False, "insecure")
            finally:
                os.close(parent_fd)

            if st is not None:
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    return (False, "insecure")
                if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
                    return (False, "insecure")
                if (st.st_mode & 0o7177) != 0 or (st.st_mode & 0o400) == 0:
                    return (False, "insecure")
                if st.st_size <= 0:
                    return (False, "empty")
                if st.st_size > MAX_SECRET_KEY_FILE_BYTES:
                    return (False, "too_large")
                return (True, "file")

    env_map: Mapping[str, str] = os.environ if env is None else env
    env_name = _TEE_PROBE_KEY_ENV_VARS.get(prov, "")
    raw_env = env_map.get(env_name) if env_name else None
    if isinstance(raw_env, str) and bool(raw_env.strip()):
        return (True, "env")
    return (False, "missing")


def _probe_tee_endpoint(
    settings: ControlCenterSettings,
    *,
    timeout_s: float = _TEE_PROBE_MAX_TIMEOUT_S,
    opener: urllib.request.OpenerDirector | None = None,
    home_dir: Path | str | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Probe the configured TEE proxy and key presence (metadata-only, SSRF-proof, zero key reads)."""
    tee_provider = str(getattr(settings, "tee_provider", "") or "tinfoil").strip().lower()
    raw_url = str(getattr(settings, "tee_proxy_url", "") or "").strip()
    active_model = sanitize_audit_text(
        str(getattr(settings, "openweight_zdr_model", "") or "").strip(),
        max_length=128,
    )
    try:
        trust_level = classify_tee_trust_level(tee_provider, active_model)
    except Exception:
        trust_level = "policy_zdr"
    tee_verified = trust_level == "verified_e2ee_proxy"

    key_ok, key_reason = _check_tee_api_key_presence(
        tee_provider,
        home_dir=home_dir,
        env=env,
    )

    if tee_provider == "openrouter_tee":
        status = "online" if key_ok else "unconfigured"
        if key_ok:
            detail = "API key configured (provider-declared TEE)."
        elif key_reason == "insecure":
            detail = "API key file permissions must be owner-only 0600 (non-symlink)."
        elif key_reason == "empty":
            detail = "API key file is empty."
        elif key_reason == "too_large":
            detail = "API key file exceeds maximum allowed size."
        else:
            detail = "API key not configured."
        return {
            "provider": tee_provider,
            "url": "",
            "model": active_model,
            "status": status,
            "key_configured": bool(key_ok),
            "verified": False,
            "latency_ms": None,
            "detail": detail,
        }

    if not raw_url:
        return {
            "provider": tee_provider,
            "url": "",
            "model": active_model,
            "status": "unconfigured",
            "key_configured": bool(key_ok),
            "verified": False,
            "latency_ms": None,
            "detail": "TEE proxy URL not configured.",
        }

    try:
        validated_url = validate_local_endpoint_url(
            raw_url,
            allow_tailscale=True,
            allow_query=False,
        )
    except Exception:
        return {
            "provider": tee_provider,
            "url": "",
            "model": active_model,
            "status": "unconfigured",
            "key_configured": bool(key_ok),
            "verified": False,
            "latency_ms": None,
            "detail": "Blocked or invalid TEE proxy URL.",
        }

    safe_url_display = _scrub_tee_proxy_url(validated_url)
    root = validated_url.rstrip("/")
    for suffix in ("/v1/chat/completions", "/v1/models", "/v1", "/health"):
        if root.endswith(suffix):
            root = root[: -len(suffix)]
            break

    eff_timeout = max(0.1, min(float(timeout_s), _TEE_PROBE_MAX_TIMEOUT_S))
    safe_opener = opener or build_safe_opener()
    started = time.monotonic()

    online = False
    auth_required = False

    def _try_get(target_url: str, per_req_timeout: float) -> tuple[bool, bool, bool]:
        """Return ``(is_online, auth_required, try_fallback_health)``."""
        checked = validate_local_endpoint_url(
            target_url,
            allow_tailscale=True,
            allow_query=False,
        )
        req = urllib.request.Request(
            checked,
            method="GET",
            headers={"Accept": "application/json", "Connection": "close"},
        )
        try:
            with safe_opener.open(req, timeout=per_req_timeout) as resp:
                code = int(getattr(resp, "status", 200))
                resp.read(_TEE_PROBE_MAX_RESPONSE_BYTES)
                if 200 <= code < 300:
                    return (True, False, False)
                if code in (401, 403):
                    return (True, True, False)
                return (False, False, True)
        except urllib.error.HTTPError as http_err:
            code = int(getattr(http_err, "code", 0) or 0)
            try:
                http_err.read(1024)
            except Exception:
                pass
            finally:
                try:
                    http_err.close()
                except Exception:
                    pass
            if code in (401, 403):
                return (True, True, False)
            return (False, False, True)
        except Exception:
            return (False, False, False)

    online, auth_required, try_health = _try_get(f"{root}/v1/models", eff_timeout)
    if not online and try_health:
        elapsed = time.monotonic() - started
        remaining = eff_timeout - elapsed
        if remaining > 0.05:
            online, auth_required, _ = _try_get(f"{root}/health", remaining)

    latency_ms = round((time.monotonic() - started) * 1000.0, 1)
    status = "online" if online else "offline"
    verified = bool(tee_verified and status == "online" and key_ok)

    if status == "online":
        if key_ok:
            detail = (
                "Proxy online (auth required) and API key configured."
                if auth_required
                else "Proxy online and API key configured."
            )
        elif key_reason == "insecure":
            detail = "Proxy online, but API key file permissions must be owner-only 0600."
        elif key_reason == "empty":
            detail = "Proxy online, but API key file is empty."
        elif key_reason == "too_large":
            detail = "Proxy online, but API key file exceeds maximum allowed size."
        else:
            detail = "Proxy online, but API key is not configured."
    else:
        if key_ok:
            detail = "Proxy offline (API key configured)."
        elif key_reason == "insecure":
            detail = "Proxy offline; API key file permissions must be owner-only 0600."
        elif key_reason == "empty":
            detail = "Proxy offline; API key file is empty."
        elif key_reason == "too_large":
            detail = "Proxy offline; API key file exceeds maximum allowed size."
        else:
            detail = "Proxy offline and API key not configured."

    return {
        "provider": tee_provider,
        "url": safe_url_display,
        "model": active_model,
        "status": status,
        "key_configured": bool(key_ok),
        "verified": verified,
        "latency_ms": latency_ms,
        "detail": detail,
    }


def _probe_all_model_health(
    settings: ControlCenterSettings,
    *,
    timeout_s: float = 2.0,
    tee_timeout_s: float = _TEE_PROBE_MAX_TIMEOUT_S,
    opener: urllib.request.OpenerDirector | None = None,
    home_dir: Path | str | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Probe local chat, local vision, and configured TEE proxy health (metadata-only)."""
    safe_opener = opener or build_safe_opener()
    health = dict(probe_local_endpoints(settings, timeout_s=timeout_s, opener=safe_opener))
    health["tee"] = _probe_tee_endpoint(
        settings,
        timeout_s=min(float(tee_timeout_s), _TEE_PROBE_MAX_TIMEOUT_S),
        opener=safe_opener,
        home_dir=home_dir,
        env=env,
    )
    return health


def _is_loopback_url_only(raw: Any) -> bool:
    if not isinstance(raw, str):
        return False
    cleaned = raw.strip()
    if not cleaned:
        return False
    try:
        validate_local_endpoint_url(cleaned, allow_tailscale=False, allow_query=False)
        return True
    except Exception:
        return False


def _scrub_model_health_detail(raw_detail: Any, *, max_length: int = 160) -> str:
    text = str(raw_detail or "")
    scrubbed = _ABS_PATH_SCRUB_RE.sub(_LOCAL_PATH_REDACTED_MARKER, text)
    scrubbed = _INLINE_HTTP_URL_RE.sub(
        lambda m: m.group(0) if _is_loopback_url_only(m.group(0)) else "hidden address",
        scrubbed,
    )
    return sanitize_audit_text(scrubbed, max_length=max_length)


def _sanitize_model_health_for_untrusted(raw_health: Mapping[str, Any]) -> dict[str, Any]:
    """Return a copy of `model_health` free of private hosts, non-loopback URLs, paths, or secrets."""
    out: dict[str, Any] = {}
    for key, val in raw_health.items():
        if key == "checked_at" and isinstance(val, str):
            out[key] = _sanitize_iso8601_timestamp(val)
            continue
        if not isinstance(val, Mapping):
            continue
        if key == "tee":
            raw_url = val.get("url")
            safe_url = _scrub_tee_proxy_url(raw_url) if _is_loopback_url_only(raw_url) else ""
            out["tee"] = {
                "provider": sanitize_audit_text(str(val.get("provider") or ""), max_length=32),
                "url": safe_url,
                "model": sanitize_audit_text(str(val.get("model") or ""), max_length=128),
                "status": sanitize_audit_text(str(val.get("status") or ""), max_length=24),
                "key_configured": bool(val.get("key_configured", False)),
                "verified": bool(val.get("verified", False)),
                "latency_ms": (
                    float(val["latency_ms"])
                    if isinstance(val.get("latency_ms"), (int, float))
                    and not isinstance(val.get("latency_ms"), bool)
                    and math.isfinite(float(val["latency_ms"]))
                    else None
                ),
                "detail": _scrub_model_health_detail(val.get("detail")),
            }
            continue
        entry = dict(val)
        if "url" in entry:
            entry["url"] = (
                _scrub_local_model_url(entry["url"])
                if _is_loopback_url_only(entry["url"])
                else ""
            )
        if "detail" in entry and entry["detail"] is not None:
            entry["detail"] = _scrub_model_health_detail(entry["detail"])
        out[str(key)] = entry
    return out


def _scrub_secret_from_message(message: str, secret: str | None) -> str:
    cleaned = str(message or "")
    if secret and secret in cleaned:
        cleaned = cleaned.replace(secret, "[REDACTED]")
    return sanitize_audit_text(cleaned, max_length=240)


def _logical_tee_api_key_label(tee_provider: str, *, explicit: bool = False) -> str:
    """Return a non-identifying logical API-key path label (never an expanded local filesystem path)."""
    if explicit:
        return "configured 0600 API key file"
    prov = str(tee_provider or "").strip().lower()
    logical = str(CURATED_TEE_PROVIDERS.get(prov, {}).get("api_key_file") or "").strip()
    return logical or "configured 0600 API key file"


def _describe_tee_key_error_reason(exc: Exception) -> str:
    """Map an API-key loader error to a generic, path-free, secret-free, idempotent reason string."""
    low = str(exc or "").lower()
    if "symlink" in low or "eloop" in low or "too many levels of symbolic links" in low:
        return "refused symlink path component"
    if "not a regular file" in low:
        return "path is not a regular file"
    if "permission" in low or "0600" in low or "0400" in low:
        return "permissions must be owner-only 0600 or 0400"
    if "not owned by current user" in low:
        return "file is not owned by current user"
    if "maximum allowed size" in low:
        return "file exceeds maximum allowed size"
    if "printable ascii" in low or "utf-8" in low:
        return "file must contain a non-empty printable ASCII key"
    if "does not exist" in low:
        return "file does not exist"
    if "environment variable" in low:
        return "invalid API key format in environment variable"
    return "unable to load key securely; check file ownership and mode"


def load_tee_provider_api_key(
    tee_provider: str,
    *,
    api_key_file: Path | str | None = None,
    env: Mapping[str, str] | None = None,
    home_dir: Path | str | None = None,
) -> str | None:
    """Load an optional local TEE proxy API key strictly via `load_secret_key()` (0600, no symlinks).

    Resolution order:
    1. Explicit `api_key_file` (must exist, regular file, 0600/0400, non-symlink; fails closed).
    2. Default provider file (`~/.config/tinfoil/api-key` or `~/.config/maple/api-key`) when present
       (any symlink or loose-mode file fails closed immediately — never falls back to env var).
    3. Explicit environment variable (`TINFOIL_API_KEY`, `MAPLE_API_KEY`, or `CUSTOM_TEE_PROXY_API_KEY`).
    Raw key material and expanded local filesystem paths are NEVER logged or echoed in errors.
    """
    prov = str(tee_provider or "").strip().lower()
    if prov not in LOCAL_TEE_PROXY_PROVIDERS:
        raise ContractValidationError(
            f"Local TEE proxy API key loading only supports {', '.join(sorted(LOCAL_TEE_PROXY_PROVIDERS))}; got {tee_provider!r}."
        )

    if api_key_file is not None:
        logical_label = _logical_tee_api_key_label(prov, explicit=True)
        try:
            return load_secret_key(
                api_key_file=Path(api_key_file).expanduser(),
                error_cls=ProxyAuthError,
            )
        except (KeyStoreError, ProxyAuthError, ContractValidationError, OSError) as exc:
            raise ProxyAuthError(
                f"Failed to load {prov} API key securely from {logical_label}: "
                f"{_describe_tee_key_error_reason(exc)}."
            ) from exc

    default_path = default_tee_api_key_path(prov, home_dir=home_dir)
    if default_path is not None:
        logical_path = _logical_tee_api_key_label(prov)
        file_present = False
        try:
            parent_fd, leaf_name = open_parent_dir_nofollow(
                default_path,
                create_missing=False,
                error_cls=ProxyAuthError,
                label=f"{prov} API key file",
            )
        except FileNotFoundError:
            file_present = False
        except (ProxyAuthError, OSError) as exc:
            raise ProxyAuthError(
                f"Refusing insecure or unreadable {prov} API key file ({logical_path}): "
                f"{_describe_tee_key_error_reason(exc)}."
            ) from exc
        else:
            try:
                os.lstat(leaf_name, dir_fd=parent_fd)
                file_present = True
            except FileNotFoundError:
                file_present = False
            except OSError as exc:
                raise ProxyAuthError(
                    f"Refusing to inspect {prov} API key file ({logical_path}): "
                    f"{_describe_tee_key_error_reason(exc)}."
                ) from exc
            finally:
                os.close(parent_fd)

        if file_present:
            try:
                return load_secret_key(api_key_file=default_path, error_cls=ProxyAuthError)
            except (KeyStoreError, ProxyAuthError, ContractValidationError, OSError) as exc:
                raise ProxyAuthError(
                    f"Refusing insecure or unreadable {prov} API key file ({logical_path}): "
                    f"{_describe_tee_key_error_reason(exc)}."
                ) from exc

    env_map: Mapping[str, str] = os.environ if env is None else env
    env_name = TEE_PROVIDER_KEY_ENV_VARS.get(prov, "")
    raw_env = env_map.get(env_name) if env_name else None
    if raw_env is not None and raw_env != "":
        try:
            return load_secret_key(api_key=raw_env)
        except ContractValidationError as exc:
            raise ProxyAuthError(
                f"Invalid {prov} API key format in environment variable {env_name}."
            ) from exc
    return None


def dispatch_local_tee_proxy_chat(
    request: UpstreamRequest,
    *,
    tee_provider: str,
    tee_proxy_url: str,
    model: str | None = None,
    api_key_file: Path | str | None = None,
    env: Mapping[str, str] | None = None,
    home_dir: Path | str | None = None,
    timeout_s: float = 120.0,
    opener: urllib.request.OpenerDirector | None = None,
    allow_tailscale: bool = True,
) -> UpstreamResult:
    """Route a TEE chat request to a local verified E2EE TEE proxy (`tinfoil-proxy` / `maple-proxy`).

    Enforces `normalize_local_tee_proxy_endpoint(..., allow_tailscale=allow_tailscale)` and
    `build_safe_opener()`, loads provider keys strictly via `load_secret_key()`, never echoes
    raw keys in errors, and fails closed with an actionable startup hint — NEVER silently
    falling back to OpenRouter or regular cloud.
    """
    prov = str(tee_provider or "").strip().lower()
    if prov not in LOCAL_TEE_PROXY_PROVIDERS:
        raise ContractValidationError(
            f"dispatch_local_tee_proxy_chat requires a local TEE proxy provider "
            f"({', '.join(sorted(LOCAL_TEE_PROXY_PROVIDERS))}); got {tee_provider!r}."
        )

    base_url, chat_url = normalize_local_tee_proxy_endpoint(
        tee_proxy_url,
        "/chat/completions",
        prov,
        allow_tailscale=allow_tailscale,
    )
    scrubbed_base = _scrub_tee_proxy_url(base_url)
    startup_hint = tee_proxy_startup_hint(prov, scrubbed_base)

    api_key = load_tee_provider_api_key(
        prov,
        api_key_file=api_key_file,
        env=env,
        home_dir=home_dir,
    )
    eff_model = (model or "").strip() or (request.model or "").strip() or str(
        CURATED_TEE_PROVIDERS.get(prov, {}).get("default_model") or "gemma4-31b"
    )
    eff_request = (
        _dc_replace(request, model=eff_model)
        if eff_model != request.model
        else request
    )
    endpoint = UpstreamEndpoint(
        url=chat_url,
        provider_id=f"{prov}_tee_proxy",
        protocol="openai",
        api_key=api_key,
        allowed_hosts=(),
        default_model=eff_model,
        timeout_s=timeout_s,
    )
    http_dispatcher = HttpUpstreamDispatcher(
        {eff_request.decision.tier: endpoint},
        opener=opener or build_safe_opener(),
    )
    try:
        res = http_dispatcher.dispatch(eff_request)
    except EgressBlockedError:
        raise
    except (
        UpstreamUnavailableError,
        UpstreamDispatchError,
        http.client.HTTPException,
        urllib.error.URLError,
        TimeoutError,
        OSError,
    ) as exc:
        safe_reason = _scrub_secret_from_message(str(exc), api_key)
        raise UpstreamUnavailableError(
            f"Local E2EE TEE proxy ({prov}) unavailable or returned an error at {scrubbed_base}. "
            f"{startup_hint} Refusing silent cloud fallback. ({safe_reason})"
        ) from exc

    res.metadata["tee_provider"] = prov
    res.metadata["tee_trust_level"] = "verified_e2ee_proxy"
    res.metadata["tee_verified"] = True
    res.metadata["tee_proxy_url"] = scrubbed_base
    return res


def _resolve_result_provider_ids(upstream_res: UpstreamResult) -> tuple[str, ...]:
    raw_ids = upstream_res.metadata.get("provider_ids") if isinstance(upstream_res.metadata, Mapping) else None
    if isinstance(raw_ids, (list, tuple)):
        cleaned = tuple(pid for pid in raw_ids if isinstance(pid, str) and pid.strip())
        if cleaned:
            return cleaned
    return (upstream_res.provider_id,)


class MultiTierDispatcher:
    """Routes each `UpstreamRequest` to its tier-specific execution backend (fail closed).

    - `Tier.TIER_1_LOCAL`: routes to `local_endpoint` (loopback/Tailscale-validated, never
      cloud fallback), `local_dispatcher`, or `local_callback`.
    - `Tier.TIER_3A_AIRLOCK`: routes the already Airlock-masked `UpstreamRequest` through
      `airlock_dispatcher` or `airlock_endpoint` (preserving streaming and non-streaming
      `StreamRehydrator` behavior).
    """

    def __init__(
        self,
        *,
        local_endpoint: UpstreamEndpoint | None = None,
        local_dispatcher: UpstreamDispatcher | None = None,
        local_callback: Callable[[UpstreamRequest], UpstreamResult] | None = None,
        airlock_endpoint: UpstreamEndpoint | None = None,
        airlock_dispatcher: UpstreamDispatcher | None = None,
        opener: urllib.request.OpenerDirector | None = None,
    ) -> None:
        self._opener = opener or build_safe_opener()
        self._local_endpoint = local_endpoint
        self._local_http = (
            HttpUpstreamDispatcher({Tier.TIER_1_LOCAL: local_endpoint}, opener=self._opener)
            if local_endpoint is not None
            else None
        )
        self._local_dispatcher = local_dispatcher
        self._local_callback = local_callback
        self._airlock_http = (
            HttpUpstreamDispatcher({Tier.TIER_3A_AIRLOCK: airlock_endpoint}, opener=self._opener)
            if airlock_endpoint is not None
            else None
        )
        self._airlock_dispatcher = airlock_dispatcher

    def dispatch(self, request: UpstreamRequest) -> UpstreamResult:
        tier = request.decision.tier
        if tier == Tier.TIER_1_LOCAL:
            return self._dispatch_local(request)
        if tier == Tier.TIER_3A_AIRLOCK:
            return self._dispatch_airlock(request)
        raise UpstreamUnavailableError(
            f"Tier {tier.value!r} cannot be dispatched through chat proxy MultiTierDispatcher."
        )

    def _dispatch_local(self, request: UpstreamRequest) -> UpstreamResult:
        # Strict fail-closed local routing: never fall back to cloud endpoints.
        if self._local_callback is not None:
            return self._local_callback(request)
        if self._local_dispatcher is not None:
            return self._local_dispatcher.dispatch(request)
        if self._local_endpoint is not None and self._local_http is not None:
            # Re-verify loopback/Tailscale-only target before transmitting any bytes.
            validate_egress_url(self._local_endpoint.url, allowed_hosts=())
            return self._local_http.dispatch(request)
        raise UpstreamUnavailableError(
            "No local Tier 1 backend configured; refusing cloud fallback."
        )

    def _dispatch_airlock(self, request: UpstreamRequest) -> UpstreamResult:
        if self._airlock_dispatcher is not None:
            return self._airlock_dispatcher.dispatch(request)
        if self._airlock_http is not None:
            return self._airlock_http.dispatch(request)
        raise UpstreamUnavailableError(
            "No Tier 3A Airlock frontier backend configured."
        )


# ---------------------------------------------------------------------------
# Thread-Safe Bounded Per-Session Airlock Store
# ---------------------------------------------------------------------------


_ANTHROPIC_USER_ID_SESSION_RE = re.compile(r"_session_[^\s]+")


def _clean_client_session_meta(raw: Any) -> str | None:
    """Return a bounded, control-char-free non-empty session metadata string, or None."""
    if not isinstance(raw, str):
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return None
    cleaned = raw.strip()
    if not cleaned or len(cleaned) > MAX_CLIENT_SESSION_META_CHARS:
        return None
    return cleaned


def _anthropic_user_id_has_session_discriminator(uid: str) -> bool:
    """Return True only when Anthropic `metadata.user_id` carries an explicit session ID."""
    if not uid or len(uid) > MAX_CLIENT_SESSION_META_CHARS:
        return False
    if uid.startswith("{"):
        try:
            parsed = json.loads(uid)
        except (ValueError, TypeError):
            return False
        if not isinstance(parsed, dict):
            return False
        raw_sid = parsed.get("session_id")
        return _clean_client_session_meta(raw_sid) is not None
    return _ANTHROPIC_USER_ID_SESSION_RE.search(uid) is not None


def _hmac_framed_fields(key: bytes, *fields: str) -> str:
    """Compute a length-prefixed HMAC-SHA256 hex digest immune to embedded-delimiter ambiguity."""
    mac = hmac.new(key, digestmod=hashlib.sha256)
    for part in fields:
        raw = part.encode("utf-8")
        mac.update(f"{len(raw)}:".encode("ascii"))
        mac.update(raw)
        mac.update(b"\n")
    return mac.hexdigest()


def _lookup_header_ci(headers: Any, name: str) -> str | None:
    """Case-insensitive single-header lookup supporting HTTPMessage and plain mappings."""
    if headers is None:
        return None
    if hasattr(headers, "get_all"):
        vals = headers.get_all(name)
        if not vals:
            return None
        cleaned_vals: list[str] = []
        for val in vals:
            c = _clean_client_session_meta(val)
            if c is None:
                return None
            cleaned_vals.append(c)
        # Refuse ambiguous conflicting duplicate session headers.
        unique_vals = set(cleaned_vals)
        if len(unique_vals) != 1:
            return None
        return cleaned_vals[0]
    if isinstance(headers, Mapping):
        target = name.lower()
        matches: list[str] = []
        for k, v in headers.items():
            if isinstance(k, str) and k.lower() == target:
                c = _clean_client_session_meta(v)
                if c is None:
                    return None
                matches.append(c)
        if not matches or len(set(matches)) != 1:
            return None
        return matches[0]
    return None


@dataclass
class _SessionEntry:
    session: AirlockSession
    lock: threading.Lock
    last_used_at: float


class _SessionStore:
    """Thread-safe bounded LRU + sliding-TTL store pairing each `AirlockSession` with its lock."""

    def __init__(
        self,
        *,
        airlock_config: AirlockConfig,
        max_sessions: int = MAX_SESSIONS_IN_MEMORY,
        ttl_s: float = DEFAULT_SESSION_TTL_S,
        max_vault_entries: int | None = DEFAULT_PROXY_VAULT_MAX_ENTRIES,
        token_id_mode: TokenIdMode | None = "session_hmac",
        clock: Callable[[], float] | None = None,
    ) -> None:
        if token_id_mode is not None and token_id_mode not in ("session_hmac", "random_opaque"):
            raise ValueError(
                f"Unsupported token_id_mode {token_id_mode!r}; expected 'session_hmac' or 'random_opaque'."
            )
        if max_vault_entries is not None:
            if (
                isinstance(max_vault_entries, bool)
                or not isinstance(max_vault_entries, int)
                or max_vault_entries < MIN_VAULT_MAX_ENTRIES
            ):
                raise ValueError(
                    f"max_vault_entries must be None or an integer >= {MIN_VAULT_MAX_ENTRIES}."
                )
        self._token_id_mode: TokenIdMode | None = token_id_mode
        self._max_vault_entries: int | None = max_vault_entries
        self._config = self._normalize_airlock_config(airlock_config)
        self._max_sessions = max(1, int(max_sessions))
        self._ttl_s = float(ttl_s)
        self._clock = clock or time.monotonic
        # Strictly process-ephemeral 32-byte key in RAM (never persisted; fresh per proxy restart).
        self._conv_hmac_key: bytes = secrets.token_bytes(32)
        self._lock = threading.Lock()
        self._sessions: OrderedDict[str, _SessionEntry] = OrderedDict()

    def __repr__(self) -> str:
        with self._lock:
            count = len(self._sessions)
        return (
            f"_SessionStore(sessions={count}, max_sessions={self._max_sessions}, "
            f"ttl_s={self._ttl_s}, token_id_mode={self._token_id_mode!r}, "
            f"max_vault_entries={self._max_vault_entries!r})"
        )

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._sessions)

    def _normalize_airlock_config(self, airlock_config: AirlockConfig) -> AirlockConfig:
        eff_token_mode = (
            self._token_id_mode if self._token_id_mode is not None else airlock_config.token_id_mode
        )
        eff_max_entries = (
            airlock_config.max_vault_entries
            if airlock_config.max_vault_entries is not None
            else self._max_vault_entries
        )
        if (
            airlock_config.token_id_mode == eff_token_mode
            and airlock_config.max_vault_entries == eff_max_entries
        ):
            return airlock_config
        return _dc_replace(
            airlock_config,
            token_id_mode=eff_token_mode,
            max_vault_entries=eff_max_entries,
        )

    def _derive_auto_conversation_session_id(
        self,
        *,
        protocol: Literal["openai", "anthropic"],
        preset: str,
        model: str,
        headers: Any = None,
        payload: Mapping[str, Any] | None = None,
        messages: Sequence[Mapping[str, Any]] = (),
        system_text: str | None = None,
    ) -> str | None:
        """Derive a process-ephemeral opaque session key for single-conversation cache stability.

        Priority:
        1. Explicit client session metadata headers (`X-Session-Id`, `OpenAI-Session-Id`,
           `Anthropic-Session-Id`, `X-Conversation-Id`), OpenAI `prompt_cache_key`, or
           session-scoped Anthropic `metadata.user_id` (`_session_<id>` or JSON containing
           non-empty `"session_id"`) -> `auto_hdr:<32-hex HMAC>`.
        2. Conversation prefix fallback `(protocol, preset, model, static_user_scope, system_text,
           first_user_msg)` when `len(first_user_msg.strip()) >= MIN_AUTO_PREFIX_USER_CHARS` ->
           `auto_conv:<32-hex HMAC>`. Non-session-scoped Anthropic `metadata.user_id` values are
           mixed into `static_user_scope` so separate users and separate conversations stay isolated.
        3. Otherwise returns `None` so short greetings get isolated one-shot sessions even with a
           shared boilerplate system prompt.
        """
        meta_source: str | None = None
        meta_raw_id: str | None = None
        static_user_scope = ""

        # 1a. Standard case-insensitive client session headers.
        for hdr_name, src_tag in _CLIENT_SESSION_HEADERS:
            val = _lookup_header_ci(headers, hdr_name)
            if val is not None:
                meta_source = src_tag
                meta_raw_id = val
                break

        # 1b. OpenAI `prompt_cache_key`.
        if meta_raw_id is None and isinstance(payload, Mapping) and protocol == "openai":
            pck = _clean_client_session_meta(payload.get("prompt_cache_key"))
            if pck is not None:
                meta_source = "openai:prompt_cache_key"
                meta_raw_id = pck

        # 1c. Anthropic `metadata.user_id`: standalone ONLY when explicitly session-scoped;
        # otherwise fall through and mix into the conversation-prefix HMAC.
        if meta_raw_id is None and isinstance(payload, Mapping) and protocol == "anthropic":
            meta_obj = payload.get("metadata")
            if isinstance(meta_obj, Mapping):
                uid = _clean_client_session_meta(meta_obj.get("user_id"))
                if uid is not None:
                    if _anthropic_user_id_has_session_discriminator(uid):
                        meta_source = "anthropic:metadata.user_id"
                        meta_raw_id = uid
                    else:
                        static_user_scope = uid

        if meta_source is not None and meta_raw_id is not None:
            hmac_hex = _hmac_framed_fields(
                self._conv_hmac_key,
                "auto_hdr",
                protocol,
                preset,
                meta_source,
                meta_raw_id,
            )[:32]
            return f"auto_hdr:{hmac_hex}"

        # 2. Process-ephemeral conversation prefix fallback.
        first_user_msg = ""
        sys_parts: list[str] = []
        if isinstance(system_text, str) and system_text:
            sys_parts.append(system_text)
        for msg in messages:
            role = msg.get("role")
            content = _extract_plain_text_from_content(msg.get("content"))
            if role in ("system", "developer") and content:
                sys_parts.append(content)
            elif role == "user":
                first_user_msg = content
                break
        norm_system = "\n".join(sys_parts)

        if len(first_user_msg.strip()) < MIN_AUTO_PREFIX_USER_CHARS:
            return None

        hmac_hex = _hmac_framed_fields(
            self._conv_hmac_key,
            "auto_conv",
            protocol,
            preset,
            model,
            static_user_scope,
            norm_system,
            first_user_msg,
        )[:32]
        return f"auto_conv:{hmac_hex}"

    def _evict_expired_locked(self, now: float) -> None:
        expired = [
            sid
            for sid, entry in self._sessions.items()
            if (now - entry.last_used_at) >= self._ttl_s
        ]
        for sid in expired:
            self._sessions.pop(sid, None)

    def get_or_create(self, session_id: str | None) -> tuple[AirlockSession, threading.Lock]:
        if session_id is None:
            return (
                AirlockSession(f"ephem_{uuid.uuid4().hex[:12]}", config=self._config),
                threading.Lock(),
            )
        now = self._clock()
        with self._lock:
            self._evict_expired_locked(now)
            existing = self._sessions.get(session_id)
            if existing is not None:
                existing.last_used_at = now
                self._sessions.move_to_end(session_id)
                return existing.session, existing.lock
            entry = _SessionEntry(
                session=AirlockSession(session_id, config=self._config),
                lock=threading.Lock(),
                last_used_at=now,
            )
            self._sessions[session_id] = entry
            while len(self._sessions) > self._max_sessions:
                self._sessions.popitem(last=False)
            return entry.session, entry.lock

    def update_config(self, airlock_config: AirlockConfig) -> None:
        """Hot-update AirlockConfig for future sessions and existing in-memory sessions."""
        with self._lock:
            eff_cfg = self._normalize_airlock_config(airlock_config)
            self._config = eff_cfg
            for entry in self._sessions.values():
                entry.session.config = eff_cfg


# ---------------------------------------------------------------------------
# Proxy Configuration
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProxyConfig:
    """Configuration for `PrivacyProxyServer`."""

    host: str = DEFAULT_PROXY_HOST
    port: int = DEFAULT_PROXY_PORT
    allow_tailscale_bind: bool = False
    token_file: Path | str | None = None
    token_env_var: str | None = None
    bearer_token: str | None = None
    default_preset: Preset | str = Preset.AUTO
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    request_timeout_s: float = DEFAULT_REQUEST_TIMEOUT_S
    session_ttl_s: float = DEFAULT_SESSION_TTL_S
    max_sessions: int = MAX_SESSIONS_IN_MEMORY
    audit_ledger_path: Path | str | None = None
    control_settings_path: Path | str | None = None
    shield_events_path: Path | str | None = None
    mirrors_root: Path | str | None = None
    proposals_dir: Path | str | None = None
    mirror_keystore_dir: Path | str | None = None
    pseudonym_security_provider: Callable[[], Mapping[str, Any]] | None = None
    mirror_encrypt_fn: Callable[[bool, str | None], Mapping[str, Any]] | None = None
    desktop_permission_request_fn: Callable[[str], Mapping[str, Any]] | None = None
    airlock_mode: AirlockMode = "typed_token"
    airlock_config: AirlockConfig | None = None
    allowed_host_headers: tuple[str, ...] = ()
    control_cors_allowed_origins: tuple[str, ...] = ()
    control_cors_allow_tokenless_desktop: bool = False
    expose_local_shield_originals: bool = False
    mirrors_cache_ttl_s: float = DEFAULT_MIRRORS_CACHE_TTL_S
    browser_driver_cache_ttl_s: float = DEFAULT_BROWSER_DRIVER_CACHE_TTL_S
    gliner_run_timeout_s: float = DEFAULT_GLINER_RUN_TIMEOUT_S
    mirror_auto_sync_interval_s: float = 0.0
    gliner_nightly_interval_s: float = 0.0
    learned_entities_path: Path | str | None = None
    token_id_mode: TokenIdMode = "session_hmac"
    max_vault_entries: int = DEFAULT_PROXY_VAULT_MAX_ENTRIES
    vision_reader: LocalVisionReader | None = None
    image_policy_mode: ImagePolicyMode = "strict"
    tool_sink_policy: ToolSinkPolicy | None = None
    diagnostics_rate_limit_max: int = DEFAULT_DIAGNOSTICS_RATE_LIMIT_MAX
    diagnostics_rate_limit_window_s: float = DEFAULT_DIAGNOSTICS_RATE_LIMIT_WINDOW_S

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "allowed_host_headers",
            normalize_allowed_host_headers(self.allowed_host_headers),
        )
        object.__setattr__(
            self,
            "control_cors_allowed_origins",
            normalize_control_cors_origins(self.control_cors_allowed_origins),
        )
        if not isinstance(self.control_cors_allow_tokenless_desktop, bool):
            raise ContractValidationError("control_cors_allow_tokenless_desktop must be a bool.")
        if not isinstance(self.expose_local_shield_originals, bool):
            raise ContractValidationError("expose_local_shield_originals must be a bool.")
        if self.vision_reader is not None and not callable(getattr(self.vision_reader, "read_image_bytes", None)):
            raise ContractValidationError(
                "vision_reader must be a LocalVisionReader (or provide read_image_bytes) or None."
            )
        object.__setattr__(self, "image_policy_mode", parse_image_policy_mode(self.image_policy_mode))
        if self.tool_sink_policy is not None and not isinstance(self.tool_sink_policy, ToolSinkPolicy):
            raise ContractValidationError("tool_sink_policy must be a ToolSinkPolicy instance or None.")
        if (
            isinstance(self.mirrors_cache_ttl_s, bool)
            or not isinstance(self.mirrors_cache_ttl_s, (int, float))
            or not math.isfinite(float(self.mirrors_cache_ttl_s))
            or float(self.mirrors_cache_ttl_s) < 0.0
        ):
            raise ContractValidationError("mirrors_cache_ttl_s must be a finite non-negative number.")
        if (
            isinstance(self.browser_driver_cache_ttl_s, bool)
            or not isinstance(self.browser_driver_cache_ttl_s, (int, float))
            or not math.isfinite(float(self.browser_driver_cache_ttl_s))
            or float(self.browser_driver_cache_ttl_s) < 0.0
        ):
            raise ContractValidationError("browser_driver_cache_ttl_s must be a finite non-negative number.")
        if (
            isinstance(self.gliner_run_timeout_s, bool)
            or not isinstance(self.gliner_run_timeout_s, (int, float))
            or not math.isfinite(float(self.gliner_run_timeout_s))
            or float(self.gliner_run_timeout_s) <= 0.0
        ):
            raise ContractValidationError("gliner_run_timeout_s must be a finite positive number.")
        if (
            isinstance(self.mirror_auto_sync_interval_s, bool)
            or not isinstance(self.mirror_auto_sync_interval_s, (int, float))
            or not math.isfinite(float(self.mirror_auto_sync_interval_s))
            or float(self.mirror_auto_sync_interval_s) < 0.0
        ):
            raise ContractValidationError("mirror_auto_sync_interval_s must be a finite non-negative number.")
        if (
            isinstance(self.gliner_nightly_interval_s, bool)
            or not isinstance(self.gliner_nightly_interval_s, (int, float))
            or not math.isfinite(float(self.gliner_nightly_interval_s))
            or float(self.gliner_nightly_interval_s) < 0.0
        ):
            raise ContractValidationError("gliner_nightly_interval_s must be a finite non-negative number.")
        if (
            isinstance(self.diagnostics_rate_limit_max, bool)
            or not isinstance(self.diagnostics_rate_limit_max, int)
            or self.diagnostics_rate_limit_max < 1
        ):
            raise ContractValidationError("diagnostics_rate_limit_max must be an integer >= 1.")
        if (
            isinstance(self.diagnostics_rate_limit_window_s, bool)
            or not isinstance(self.diagnostics_rate_limit_window_s, (int, float))
            or not math.isfinite(float(self.diagnostics_rate_limit_window_s))
            or float(self.diagnostics_rate_limit_window_s) <= 0.0
        ):
            raise ContractValidationError("diagnostics_rate_limit_window_s must be a finite positive number.")
        if isinstance(self.port, bool) or not isinstance(self.port, int) or not (0 <= self.port <= 65535):
            raise ProxyBindError(f"Proxy port must be an integer in 0..65535, got {self.port!r}.")
        if isinstance(self.max_body_bytes, bool) or not isinstance(self.max_body_bytes, int) or self.max_body_bytes < 256:
            raise ContractValidationError("max_body_bytes must be an integer >= 256.")
        if (
            isinstance(self.request_timeout_s, bool)
            or not isinstance(self.request_timeout_s, (int, float))
            or not math.isfinite(float(self.request_timeout_s))
            or float(self.request_timeout_s) <= 0.0
        ):
            raise ContractValidationError("request_timeout_s must be a finite positive number.")
        if (
            isinstance(self.session_ttl_s, bool)
            or not isinstance(self.session_ttl_s, (int, float))
            or not math.isfinite(float(self.session_ttl_s))
            or float(self.session_ttl_s) <= 0.0
        ):
            raise ContractValidationError("session_ttl_s must be a finite positive number.")
        if isinstance(self.max_sessions, bool) or not isinstance(self.max_sessions, int) or self.max_sessions < 1:
            raise ContractValidationError("max_sessions must be an integer >= 1.")
        object.__setattr__(self, "default_preset", normalize_preset(self.default_preset))
        if self.airlock_mode != "typed_token":
            raise ContractValidationError(
                f"Unsupported airlock_mode: {self.airlock_mode!r}; only 'typed_token' is supported."
            )
        if self.token_id_mode not in ("session_hmac", "random_opaque"):
            raise ContractValidationError(
                f"Unsupported token_id_mode: {self.token_id_mode!r}."
            )
        if (
            isinstance(self.max_vault_entries, bool)
            or not isinstance(self.max_vault_entries, int)
            or self.max_vault_entries < MIN_VAULT_MAX_ENTRIES
        ):
            raise ContractValidationError(
                f"max_vault_entries must be an integer >= {MIN_VAULT_MAX_ENTRIES}."
            )


# ---------------------------------------------------------------------------
# Message Normalization, Structured Protocol & Masking Helpers
# ---------------------------------------------------------------------------

_PROXY_MAX_JSON_DEPTH = 64
_SAFE_PROTOCOL_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_OPENAI_ALLOWED_ROLES: frozenset[str] = frozenset({"system", "developer", "user", "assistant", "tool"})
_ANTHROPIC_ALLOWED_ROLES: frozenset[str] = frozenset({"user", "assistant"})
_OPENAI_ALLOWED_MESSAGE_KEYS: frozenset[str] = frozenset(
    {"role", "content", "name", "tool_calls", "tool_call_id", "refusal"}
)
_ANTHROPIC_ALLOWED_MESSAGE_KEYS: frozenset[str] = frozenset({"role", "content"})
_IMAGE_POLICY_STRICTNESS: dict[ImagePolicyMode, int] = {
    "strict": 2,
    "balanced": 1,
    "permissive": 0,
}
_ANTHROPIC_SSE_EVENT_TYPES: frozenset[str] = frozenset({
    "message_start",
    "content_block_start",
    "content_block_delta",
    "content_block_stop",
    "message_delta",
    "message_stop",
    "ping",
})


def _is_safe_protocol_id(value: Any) -> bool:
    """Return True when ``value`` is a bounded protocol identifier matching ``^[A-Za-z0-9_.:-]{1,128}$``."""
    return isinstance(value, str) and bool(_SAFE_PROTOCOL_ID_RE.fullmatch(value))


def _stricter_image_policy_mode(
    a: ImagePolicyMode,
    b: ImagePolicyMode,
) -> ImagePolicyMode:
    """Return the stricter of two image privacy policy modes (strict > balanced > permissive)."""
    return a if _IMAGE_POLICY_STRICTNESS[a] >= _IMAGE_POLICY_STRICTNESS[b] else b


def _check_json_depth(node: Any, *, max_depth: int = _PROXY_MAX_JSON_DEPTH) -> None:
    """Fail closed if a JSON container exceeds `_PROXY_MAX_JSON_DEPTH`."""
    stack: list[tuple[Any, int]] = [(node, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ToolProtocolError(
                f"JSON nesting depth exceeded maximum allowed depth ({max_depth}).",
                error_code="json_depth_exceeded",
                http_status=400,
            )
        if isinstance(cur, Mapping):
            if depth >= max_depth and cur:
                raise ToolProtocolError(
                    f"JSON nesting depth exceeded maximum allowed depth ({max_depth}).",
                    error_code="json_depth_exceeded",
                    http_status=400,
                )
            for v in cur.values():
                if isinstance(v, (Mapping, list, tuple)):
                    stack.append((v, depth + 1))
        elif isinstance(cur, (list, tuple)):
            if depth >= max_depth and cur:
                raise ToolProtocolError(
                    f"JSON nesting depth exceeded maximum allowed depth ({max_depth}).",
                    error_code="json_depth_exceeded",
                    http_status=400,
                )
            for item in cur:
                if isinstance(item, (Mapping, list, tuple)):
                    stack.append((item, depth + 1))


def _extract_plain_text_from_content(raw_content: Any) -> str:
    """Extract joined plain text from a string or structured list of text blocks."""
    if isinstance(raw_content, str):
        return raw_content
    if isinstance(raw_content, list):
        parts: list[str] = []
        for blk in raw_content:
            if isinstance(blk, str):
                parts.append(blk)
            elif isinstance(blk, Mapping):
                btype = blk.get("type")
                if btype in ("text", "input_text", "output_text") and isinstance(blk.get("text"), str):
                    parts.append(blk["text"])
        return "\n".join(parts)
    return ""


def _extract_text_content(raw_content: Any, field_name: str) -> str:
    if isinstance(raw_content, str):
        return raw_content
    if isinstance(raw_content, list):
        parts: list[str] = []
        for idx, block in enumerate(raw_content):
            if not isinstance(block, dict):
                raise _HttpRequestError(
                    400, "invalid_request_error", "invalid_content_block",
                    f"{field_name}[{idx}] must be an object.",
                )
            btype = block.get("type")
            if btype == "text" and isinstance(block.get("text"), str):
                parts.append(block["text"])
            else:
                raise _HttpRequestError(
                    400, "invalid_request_error", "unsupported_content_block",
                    f"Only text content blocks are supported in {field_name}.",
                )
        return "\n".join(parts)
    raise _HttpRequestError(
        400, "invalid_request_error", "invalid_content",
        f"{field_name} must be a string or list of text blocks.",
    )


def _normalize_messages(raw_messages: Any) -> tuple[dict[str, str], ...]:
    if not isinstance(raw_messages, list) or not raw_messages:
        raise _HttpRequestError(
            400, "invalid_request_error", "invalid_messages",
            "Field 'messages' must be a non-empty array.",
        )
    normalized: list[dict[str, str]] = []
    for idx, item in enumerate(raw_messages):
        if not isinstance(item, dict):
            raise _HttpRequestError(
                400, "invalid_request_error", "invalid_message",
                f"messages[{idx}] must be an object.",
            )
        role = item.get("role")
        if not isinstance(role, str) or not role.strip():
            raise _HttpRequestError(
                400, "invalid_request_error", "invalid_role",
                f"messages[{idx}].role must be a non-empty string.",
            )
        content = _extract_text_content(item.get("content"), f"messages[{idx}].content")
        normalized.append({"role": role.strip(), "content": content})
    return tuple(normalized)


def _collect_json_strings(node: Any, out: list[str], *, depth: int = 0) -> None:
    if depth > _PROXY_MAX_JSON_DEPTH:
        raise ToolProtocolError(
            f"JSON nesting depth exceeded maximum allowed depth ({_PROXY_MAX_JSON_DEPTH}).",
            error_code="json_depth_exceeded",
            http_status=400,
        )
    if isinstance(node, str):
        if node.strip():
            out.append(node)
    elif isinstance(node, list):
        for item in node:
            _collect_json_strings(item, out, depth=depth + 1)
    elif isinstance(node, Mapping):
        for v in node.values():
            _collect_json_strings(v, out, depth=depth + 1)


def _extract_routing_parts_from_block(
    block: Any,
    out: list[str],
    *,
    depth: int = 0,
    allow_opaque_thinking: bool = False,
) -> None:
    if depth > _PROXY_MAX_JSON_DEPTH:
        raise ToolProtocolError(
            f"JSON nesting depth exceeded maximum allowed depth ({_PROXY_MAX_JSON_DEPTH}).",
            error_code="json_depth_exceeded",
            http_status=400,
        )
    if isinstance(block, str):
        if block.strip():
            out.append(block)
        return
    if not isinstance(block, Mapping):
        return
    btype = block.get("type")
    if btype in ("image", "image_url", "input_image"):
        out.append("[image]")
        return
    if (
        allow_opaque_thinking
        and btype == "redacted_thinking"
        and isinstance(block.get("data"), str)
        and block["data"].strip()
    ):
        return
    if (
        allow_opaque_thinking
        and btype == "thinking"
        and isinstance(block.get("signature"), str)
        and block["signature"].strip()
    ):
        t_val = block.get("thinking")
        if isinstance(t_val, str) and t_val.strip():
            out.append(t_val)
        return
    if btype in ("text", "input_text", "output_text"):
        txt = block.get("text")
        if isinstance(txt, str) and txt.strip():
            out.append(txt)
        return
    if btype == "refusal":
        ref = block.get("refusal")
        if isinstance(ref, str) and ref.strip():
            out.append(ref)
        return
    if btype in ("tool_use", "server_tool_use", "mcp_tool_use"):
        tname = block.get("name")
        if isinstance(tname, str) and tname.strip():
            out.append(tname)
        if "input" in block:
            _collect_json_strings(block.get("input"), out, depth=depth + 1)
        return
    if btype in ("tool_result", "mcp_tool_result"):
        sub = block.get("content")
        if isinstance(sub, str):
            if sub.strip():
                out.append(sub)
        elif isinstance(sub, list):
            for sub_blk in sub:
                _extract_routing_parts_from_block(sub_blk, out, depth=depth + 1)
        elif sub is not None:
            _collect_json_strings(sub, out, depth=depth + 1)
        return
    for k, v in block.items():
        if k in ("type", "cache_control", "id", "tool_use_id", "is_error", "source"):
            continue
        _collect_json_strings(v, out, depth=depth + 1)


def _extract_routing_text_from_message(
    msg: Mapping[str, Any],
    *,
    protocol: Literal["openai", "anthropic"] = "openai",
) -> str:
    parts: list[str] = []
    allow_opaque_thinking = protocol == "anthropic" and msg.get("role") == "assistant"
    content = msg.get("content")
    if isinstance(content, str):
        if content.strip():
            parts.append(content)
    elif isinstance(content, list):
        for blk in content:
            _extract_routing_parts_from_block(
                blk, parts, depth=1, allow_opaque_thinking=allow_opaque_thinking
            )
    name = msg.get("name")
    if isinstance(name, str) and name.strip():
        parts.append(name)
    refusal = msg.get("refusal")
    if isinstance(refusal, str) and refusal.strip():
        parts.append(refusal)
    tool_calls = msg.get("tool_calls")
    if isinstance(tool_calls, list):
        for tc in tool_calls:
            if isinstance(tc, Mapping):
                fn = tc.get("function")
                if isinstance(fn, Mapping):
                    if isinstance(fn.get("name"), str) and fn["name"].strip():
                        parts.append(fn["name"])
                    if isinstance(fn.get("arguments"), str) and fn["arguments"].strip():
                        parts.append(fn["arguments"])
    return "\n".join(parts)


def _is_plain_text_only_message(orig_msg: Mapping[str, Any]) -> bool:
    """Return True when a message has only role+content and content is a list of plain text blocks."""
    if not (set(orig_msg.keys()) <= {"role", "content"}):
        return False
    content = orig_msg.get("content")
    if not isinstance(content, list) or not content:
        return False
    return all(
        isinstance(blk, Mapping)
        and set(blk.keys()) == {"type", "text"}
        and blk.get("type") == "text"
        and isinstance(blk.get("text"), str)
        for blk in content
    )


def _validate_structured_messages(
    raw_messages: Any,
    protocol: Literal["openai", "anthropic"],
) -> list[dict[str, Any]]:
    if not isinstance(raw_messages, list) or not raw_messages:
        raise _HttpRequestError(
            400, "invalid_request_error", "invalid_messages",
            "Field 'messages' must be a non-empty array.",
        )
    _check_json_depth(raw_messages)
    allowed_roles = _OPENAI_ALLOWED_ROLES if protocol == "openai" else _ANTHROPIC_ALLOWED_ROLES
    allowed_keys = (
        _OPENAI_ALLOWED_MESSAGE_KEYS if protocol == "openai" else _ANTHROPIC_ALLOWED_MESSAGE_KEYS
    )
    normalized: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_messages):
        if not isinstance(item, dict):
            raise _HttpRequestError(
                400, "invalid_request_error", "invalid_message",
                f"messages[{idx}] must be an object.",
            )
        unknown_keys = set(item.keys()) - allowed_keys
        if unknown_keys:
            raise _HttpRequestError(
                400, "invalid_request_error", "invalid_message_field",
                f"messages[{idx}] contains unsupported field(s) for protocol {protocol!r}.",
            )
        role = item.get("role")
        if not isinstance(role, str) or not role.strip():
            raise _HttpRequestError(
                400, "invalid_request_error", "invalid_role",
                f"messages[{idx}].role must be a non-empty string.",
            )
        role_norm = role.strip()
        if role_norm not in allowed_roles:
            raise _HttpRequestError(
                400, "invalid_request_error", "invalid_role",
                f"messages[{idx}].role {role_norm!r} is not valid for protocol {protocol!r}.",
            )
        content = item.get("content")
        has_tool_or_refusal = bool(
            item.get("tool_calls") is not None
            or item.get("refusal") is not None
        )
        if isinstance(content, str):
            pass
        elif isinstance(content, list):
            for b_idx, block in enumerate(content):
                if not isinstance(block, dict):
                    raise _HttpRequestError(
                        400, "invalid_request_error", "invalid_content_block",
                        f"messages[{idx}].content[{b_idx}] must be an object.",
                    )
        elif content is None and protocol == "openai" and has_tool_or_refusal:
            pass
        else:
            raise _HttpRequestError(
                400, "invalid_request_error", "invalid_content",
                f"messages[{idx}].content must be a string or list of content blocks.",
            )

        if protocol == "openai":
            if "name" in item and not _is_safe_protocol_id(item["name"]):
                raise _HttpRequestError(
                    400, "invalid_request_error", "invalid_message_field",
                    f"messages[{idx}].name must be a safe identifier matching ^[A-Za-z0-9_.:-]{{1,128}}$.",
                )
            if "tool_call_id" in item and not _is_safe_protocol_id(item["tool_call_id"]):
                raise _HttpRequestError(
                    400, "invalid_request_error", "invalid_tool_call_id",
                    f"messages[{idx}].tool_call_id must be a safe identifier matching ^[A-Za-z0-9_.:-]{{1,128}}$.",
                )
            if "refusal" in item and item["refusal"] is not None and not isinstance(item["refusal"], str):
                raise _HttpRequestError(
                    400, "invalid_request_error", "invalid_message_field",
                    f"messages[{idx}].refusal must be a string or null.",
                )
            if "tool_calls" in item and item["tool_calls"] is not None:
                tcs = item["tool_calls"]
                if not isinstance(tcs, list):
                    raise _HttpRequestError(
                        400, "invalid_request_error", "invalid_tool_calls",
                        f"messages[{idx}].tool_calls must be a list of objects.",
                    )
                for tc_idx, tc in enumerate(tcs):
                    if not isinstance(tc, dict):
                        raise _HttpRequestError(
                            400, "invalid_request_error", "invalid_tool_calls",
                            f"messages[{idx}].tool_calls[{tc_idx}] must be an object.",
                        )
                    if set(tc.keys()) - {"id", "type", "function"}:
                        raise _HttpRequestError(
                            400, "invalid_request_error", "invalid_tool_calls",
                            f"messages[{idx}].tool_calls[{tc_idx}] contains unsupported field(s).",
                        )
                    if not _is_safe_protocol_id(tc.get("id")):
                        raise _HttpRequestError(
                            400, "invalid_request_error", "invalid_tool_calls",
                            f"messages[{idx}].tool_calls[{tc_idx}].id must be a safe identifier.",
                        )
                    if tc.get("type") != "function":
                        raise _HttpRequestError(
                            400, "invalid_request_error", "invalid_tool_calls",
                            f"messages[{idx}].tool_calls[{tc_idx}].type must be 'function'.",
                        )
                    fn = tc.get("function")
                    if not isinstance(fn, dict) or set(fn.keys()) != {"name", "arguments"}:
                        raise _HttpRequestError(
                            400, "invalid_request_error", "invalid_tool_calls",
                            f"messages[{idx}].tool_calls[{tc_idx}].function must contain only 'name' and 'arguments'.",
                        )
                    if not _is_safe_protocol_id(fn.get("name")):
                        raise _HttpRequestError(
                            400, "invalid_request_error", "invalid_tool_calls",
                            f"messages[{idx}].tool_calls[{tc_idx}].function.name must be a safe identifier.",
                        )
                    if not isinstance(fn.get("arguments"), str):
                        raise _HttpRequestError(
                            400, "invalid_request_error", "invalid_tool_calls",
                            f"messages[{idx}].tool_calls[{tc_idx}].function.arguments must be a JSON string.",
                        )

        msg_copy = copy.deepcopy(item)
        msg_copy["role"] = role_norm
        normalized.append(msg_copy)
    return normalized


def _validate_structured_system(
    raw_system: Any,
) -> tuple[Any, str | None, bool]:
    """Validate Anthropic `system` (str or list of block dicts).

    Returns ``(copied_raw_system, joined_text_or_none, preserve_structured_list)``.
    """
    if raw_system is None:
        return None, None, False
    _check_json_depth(raw_system)
    if isinstance(raw_system, str):
        return raw_system, raw_system, False
    if isinstance(raw_system, list):
        parts: list[str] = []
        preserve_list = False
        for idx, block in enumerate(raw_system):
            if not isinstance(block, dict):
                raise _HttpRequestError(
                    400, "invalid_request_error", "invalid_content_block",
                    f"system[{idx}] must be an object.",
                )
            btype = block.get("type")
            if btype == "text" and isinstance(block.get("text"), str):
                parts.append(block["text"])
                if set(block.keys()) != {"type", "text"}:
                    preserve_list = True
            else:
                preserve_list = True
                _extract_routing_parts_from_block(block, parts, depth=1)
        return copy.deepcopy(raw_system), "\n".join(parts), preserve_list
    raise _HttpRequestError(
        400, "invalid_request_error", "invalid_content",
        "system must be a string or list of content blocks.",
    )


def _validate_tools_and_choice(
    payload: Mapping[str, Any],
    protocol: Literal["openai", "anthropic"],
) -> tuple[list[dict[str, Any]], Any, bool | None]:
    raw_tools = payload.get("tools")
    tools: list[dict[str, Any]] = []
    if raw_tools is not None:
        if not isinstance(raw_tools, list) or not all(isinstance(t, dict) for t in raw_tools):
            raise _HttpRequestError(
                400, "invalid_request_error", "invalid_tools",
                "Field 'tools' must be a list of tool definition objects.",
            )
        _check_json_depth(raw_tools)
        tools = copy.deepcopy(raw_tools)

    raw_tool_choice = payload.get("tool_choice")
    tool_choice: Any = None
    if raw_tool_choice is not None:
        _check_json_depth(raw_tool_choice)
        if protocol == "openai":
            if isinstance(raw_tool_choice, str):
                if raw_tool_choice not in ("none", "auto", "required"):
                    raise _HttpRequestError(
                        400, "invalid_request_error", "invalid_tool_choice",
                        "OpenAI string 'tool_choice' must be one of 'none', 'auto', or 'required'.",
                    )
            elif isinstance(raw_tool_choice, dict):
                fn_obj = raw_tool_choice.get("function")
                if (
                    set(raw_tool_choice.keys()) != {"type", "function"}
                    or raw_tool_choice.get("type") != "function"
                    or not isinstance(fn_obj, dict)
                    or set(fn_obj.keys()) != {"name"}
                    or not _is_safe_protocol_id(fn_obj.get("name"))
                ):
                    raise _HttpRequestError(
                        400, "invalid_request_error", "invalid_tool_choice",
                        "OpenAI object 'tool_choice' must be {'type': 'function', 'function': {'name': <safe_id>}}.",
                    )
            else:
                raise _HttpRequestError(
                    400, "invalid_request_error", "invalid_tool_choice",
                    "OpenAI 'tool_choice' must be 'none', 'auto', 'required', or a valid function selector.",
                )
        else:
            if not isinstance(raw_tool_choice, dict):
                raise _HttpRequestError(
                    400, "invalid_request_error", "invalid_tool_choice",
                    "Anthropic 'tool_choice' must be a valid tool_choice object.",
                )
            tc_type = raw_tool_choice.get("type")
            if tc_type in ("auto", "any", "none"):
                if set(raw_tool_choice.keys()) - {"type", "disable_parallel_tool_use"}:
                    raise _HttpRequestError(
                        400, "invalid_request_error", "invalid_tool_choice",
                        "Anthropic 'tool_choice' contains unsupported field(s).",
                    )
            elif tc_type == "tool":
                if (
                    set(raw_tool_choice.keys()) - {"type", "name", "disable_parallel_tool_use"}
                    or not _is_safe_protocol_id(raw_tool_choice.get("name"))
                ):
                    raise _HttpRequestError(
                        400, "invalid_request_error", "invalid_tool_choice",
                        "Anthropic tool 'tool_choice' must specify only 'type', a safe 'name', and optional bool 'disable_parallel_tool_use'.",
                    )
            else:
                raise _HttpRequestError(
                    400, "invalid_request_error", "invalid_tool_choice",
                    "Anthropic 'tool_choice.type' must be one of 'auto', 'any', 'none', or 'tool'.",
                )
            if "disable_parallel_tool_use" in raw_tool_choice and not isinstance(
                raw_tool_choice["disable_parallel_tool_use"], bool
            ):
                raise _HttpRequestError(
                    400, "invalid_request_error", "invalid_tool_choice",
                    "Anthropic 'tool_choice.disable_parallel_tool_use' must be a boolean.",
                )
        tool_choice = copy.deepcopy(raw_tool_choice)

    parallel_tool_calls: bool | None = None
    if protocol == "openai" and "parallel_tool_calls" in payload and payload["parallel_tool_calls"] is not None:
        raw_ptc = payload["parallel_tool_calls"]
        if not isinstance(raw_ptc, bool):
            raise _HttpRequestError(
                400, "invalid_request_error", "invalid_parallel_tool_calls",
                "Field 'parallel_tool_calls' must be a boolean.",
            )
        parallel_tool_calls = raw_ptc

    return tools, tool_choice, parallel_tool_calls


def _validate_images_no_ssrf(
    messages: Sequence[Mapping[str, Any]],
    protocol: Literal["openai", "anthropic"],
    *,
    raw_system: Any = None,
) -> None:
    """Enforce zero-SSRF image URL & base64 validation fail-closed (even on preset=local)."""

    def _walk_anthropic_block(blk: Any, depth: int = 0) -> None:
        if depth > _PROXY_MAX_JSON_DEPTH:
            raise ToolProtocolError(
                f"JSON nesting depth exceeded maximum allowed depth ({_PROXY_MAX_JSON_DEPTH}).",
                error_code="json_depth_exceeded",
                http_status=400,
            )
        if not isinstance(blk, Mapping):
            return
        btype = blk.get("type")
        if btype == "image":
            source = blk.get("source")
            if not isinstance(source, Mapping):
                raise ToolProtocolError(
                    "Anthropic image block missing valid 'source' object.",
                    error_code="invalid_image_data",
                    http_status=400,
                )
            src_type = str(source.get("type") or "").strip().lower()
            if src_type == "url":
                raise ToolProtocolError(
                    "Remote image URLs are blocked for privacy and SSRF protection.",
                    error_code="remote_image_url_blocked",
                    http_status=400,
                )
            if src_type != "base64":
                raise ToolProtocolError(
                    f"Unsupported Anthropic image source type {src_type!r}.",
                    error_code="unsupported_image_source",
                    http_status=400,
                )
            decode_bounded_base64_image(
                source.get("data"),  # type: ignore[arg-type]
                declared_mime_type=source.get("media_type") if isinstance(source.get("media_type"), str) else None,
            )
            return
        if btype == "document":
            source = blk.get("source")
            if isinstance(source, Mapping) and str(source.get("type") or "").strip().lower() == "url":
                raise ToolProtocolError(
                    "Remote document URLs are blocked for privacy and SSRF protection.",
                    error_code="remote_image_url_blocked",
                    http_status=400,
                )
            return
        source_obj = blk.get("source")
        if isinstance(source_obj, Mapping) and str(source_obj.get("type") or "").strip().lower() == "url":
            raise ToolProtocolError(
                "Remote media URLs are blocked for privacy and SSRF protection.",
                error_code="remote_image_url_blocked",
                http_status=400,
            )
        nested = blk.get("content")
        if isinstance(nested, list):
            for sub in nested:
                _walk_anthropic_block(sub, depth + 1)

    if protocol == "anthropic" and isinstance(raw_system, list):
        for sys_blk in raw_system:
            _walk_anthropic_block(sys_blk, 1)

    for msg in messages:
        content = msg.get("content")
        if not isinstance(content, list):
            continue
        if protocol == "openai":
            for part in content:
                if not isinstance(part, Mapping):
                    continue
                if part.get("type") in ("image_url", "input_image"):
                    img_field = part.get("image_url")
                    if isinstance(img_field, Mapping):
                        url_val = img_field.get("url")
                    elif img_field is not None:
                        url_val = img_field
                    else:
                        url_val = part.get("url")
                    parse_image_data_uri(url_val)
        else:
            for part in content:
                _walk_anthropic_block(part, 1)


def _collect_wire_envelope_strings(
    node: Any,
    out: list[str],
    *,
    depth: int = 0,
) -> None:
    """Recursively collect EVERY string key and string value in an outbound wire structure.

    Strictly collects every key/value with ZERO skips (used for ``tool_choice``,
    ``outbound_tools``, ``outbound_system``, ``outbound_raw_system``, OpenAI messages,
    Anthropic non-assistant messages, nested tool inputs/results, and Pass-1 tool schemas).
    """
    if depth > _PROXY_MAX_JSON_DEPTH:
        raise ToolProtocolError(
            f"JSON nesting depth exceeded maximum allowed depth ({_PROXY_MAX_JSON_DEPTH}).",
            error_code="json_depth_exceeded",
            http_status=400,
        )
    if isinstance(node, str):
        if node:
            out.append(node)
        return
    if isinstance(node, (list, tuple)):
        for item in node:
            _collect_wire_envelope_strings(item, out, depth=depth + 1)
        return
    if isinstance(node, Mapping):
        for k, v in node.items():
            if isinstance(k, str) and k:
                out.append(k)
            _collect_wire_envelope_strings(v, out, depth=depth + 1)


def _collect_wire_message_strings(
    messages: Sequence[Any],
    out: list[str],
    *,
    protocol: Literal["openai", "anthropic"],
) -> None:
    """Collect every outbound wire string across ``messages``.

    Strictly collects every key/value with ZERO skips, EXCEPT when walking direct
    top-level ``content`` block dicts of an Anthropic ``assistant`` message where
    opaque ``redacted_thinking.data`` and valid signed ``thinking.signature`` are
    skipped (while ``thinking.thinking``, extra fields, and nested objects remain
    strictly audited).
    """
    for msg in messages:
        if (
            protocol != "anthropic"
            or not isinstance(msg, Mapping)
            or msg.get("role") != "assistant"
        ):
            _collect_wire_envelope_strings(msg, out, depth=1)
            continue
        for k, v in msg.items():
            if isinstance(k, str) and k:
                out.append(k)
            if k == "content" and isinstance(v, list):
                for blk in v:
                    if not isinstance(blk, Mapping):
                        _collect_wire_envelope_strings(blk, out, depth=3)
                        continue
                    btype = blk.get("type")
                    is_valid_redacted = (
                        btype == "redacted_thinking"
                        and isinstance(blk.get("data"), str)
                        and bool(blk["data"].strip())
                    )
                    is_valid_signed_thinking = (
                        btype == "thinking"
                        and isinstance(blk.get("signature"), str)
                        and bool(blk["signature"].strip())
                    )
                    for bk, bv in blk.items():
                        if is_valid_redacted and bk == "data":
                            continue
                        if is_valid_signed_thinking and bk == "signature":
                            continue
                        if isinstance(bk, str) and bk:
                            out.append(bk)
                        _collect_wire_envelope_strings(bv, out, depth=4)
            else:
                _collect_wire_envelope_strings(v, out, depth=2)


def _contains_thinking_block(node: Any, *, depth: int = 0) -> bool:
    if depth > _PROXY_MAX_JSON_DEPTH:
        return False
    if isinstance(node, Mapping):
        if node.get("type") in ("thinking", "redacted_thinking"):
            return True
        for v in node.values():
            if _contains_thinking_block(v, depth=depth + 1):
                return True
    elif isinstance(node, list):
        for item in node:
            if _contains_thinking_block(item, depth=depth + 1):
                return True
    return False


def _has_non_assistant_thinking_block(
    messages: Sequence[Mapping[str, Any]],
    raw_system: Any,
) -> bool:
    if isinstance(raw_system, list) and _contains_thinking_block(raw_system, depth=1):
        return True
    for msg in messages:
        if msg.get("role") == "assistant":
            continue
        content = msg.get("content")
        if isinstance(content, list) and _contains_thinking_block(content, depth=1):
            return True
    return False


def _collect_pass1_segments(
    *,
    system_text: str | None,
    messages: Sequence[Mapping[str, Any]],
    tools: Sequence[Mapping[str, Any]],
    protocol: Literal["openai", "anthropic"] = "openai",
) -> list[str]:
    """Collect text segments across system, messages, and tool schemas for Pass-1 vault pre-seeding."""
    segments: list[str] = []
    if system_text and system_text.strip():
        segments.append(system_text)
    for msg in messages:
        seg = _extract_routing_text_from_message(msg, protocol=protocol)
        if seg.strip():
            segments.append(seg)
    for raw_tool in tools:
        if not isinstance(raw_tool, Mapping):
            continue
        tool_parts: list[str] = []
        _collect_wire_envelope_strings(raw_tool, tool_parts, depth=1)
        if tool_parts:
            plain_parts = [p for p in tool_parts if "`" not in p]
            if plain_parts:
                segments.append("\n".join(plain_parts))
            for p in tool_parts:
                if "`" in p:
                    segments.append(p)
    return segments


def _apply_custom_strip_to_string(
    text: str,
    terms: Sequence[str],
    protected_tokens: tuple[str, ...],
    matched_terms: list[str],
) -> tuple[str, int]:
    new_text, hits = apply_settings_custom_strip(text, terms, protected_tokens=protected_tokens)
    if hits > 0:
        low_before = text.lower()
        for term in terms:
            if term.lower() in low_before and term not in matched_terms:
                matched_terms.append(term)
    return new_text, hits


def _summarize_tool_decisions(
    decisions: Sequence[ToolRestoreDecision],
) -> tuple[int, int, int, dict[str, int], list[dict[str, Any]]]:
    """Return metadata-only counts and safe audit dicts from `ToolRestoreDecision` results."""
    total = len(decisions)
    restored = sum(1 for d in decisions if d.restored_count > 0)
    kept_masked = sum(1 for d in decisions if d.decision.startswith("kept_masked_"))
    raw_sink_counts: dict[str, int] = {}
    for d in decisions:
        raw_sink_counts[d.decision] = raw_sink_counts.get(d.decision, 0) + 1
    sink_counts = sanitize_tool_sink_decisions(raw_sink_counts)
    audit_dicts = sanitize_tool_decisions([d.to_audit_dict() for d in decisions])
    return total, restored, kept_masked, sink_counts, audit_dicts


def _is_structured_openai_sse_chunk(item: Any) -> bool:
    if not isinstance(item, Mapping):
        return False
    if item.get("type") == "error" or ("error" in item and item["error"] is not None):
        return False
    return bool(
        isinstance(item.get("choices"), list)
        or item.get("object") == "chat.completion.chunk"
        or ("usage" in item and "text" not in item)
    )


def _is_structured_anthropic_sse_event(item: Any) -> bool:
    if not isinstance(item, Mapping):
        return False
    return item.get("type") in _ANTHROPIC_SSE_EVENT_TYPES


def _extract_safe_extra_params(payload: Mapping[str, Any]) -> dict[str, Any]:
    extra: dict[str, Any] = {}
    for key in ("temperature", "top_p"):
        if key in payload and payload[key] is not None:
            val = payload[key]
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                raise _HttpRequestError(
                    400, "invalid_request_error", f"invalid_{key}",
                    f"Field {key!r} must be a number.",
                )
            extra[key] = float(val)
    return extra


def _parse_stream_flag(payload: Mapping[str, Any]) -> bool:
    raw = payload.get("stream", False)
    if not isinstance(raw, bool):
        raise _HttpRequestError(
            400, "invalid_request_error", "invalid_stream",
            "Field 'stream' must be a boolean.",
        )
    return raw


def _parse_max_tokens(payload: Mapping[str, Any], *, default: int | None = None) -> int | None:
    raw = payload.get("max_tokens", payload.get("max_completion_tokens", default))
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 1:
        raise _HttpRequestError(
            400, "invalid_request_error", "invalid_max_tokens",
            "Field 'max_tokens' must be a positive integer.",
        )
    return raw


def _normalize_chunk_item(item: str | tuple[int, str] | Mapping[str, Any]) -> tuple[int, str]:
    if isinstance(item, str):
        return 0, item
    if isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], int) and isinstance(item[1], str):
        return max(0, item[0]), item[1]
    if isinstance(item, Mapping):
        if item.get("type") == "error" or ("error" in item and item["error"] is not None):
            raise UpstreamDispatchError("Upstream stream emitted an error event.")
        # Cross-protocol fallback: Anthropic content_block_delta text_delta -> OpenAI text chunk.
        if item.get("type") == "content_block_delta":
            delta = item.get("delta")
            idx = item.get("index", 0)
            if (
                isinstance(idx, int)
                and not isinstance(idx, bool)
                and isinstance(delta, Mapping)
                and delta.get("type") == "text_delta"
                and isinstance(delta.get("text"), str)
            ):
                return max(0, idx), delta["text"]
        # Cross-protocol fallback: OpenAI choices[].delta.content -> Anthropic text chunk.
        choices = item.get("choices")
        if isinstance(choices, list) and choices and isinstance(choices[0], Mapping):
            delta = choices[0].get("delta")
            if isinstance(delta, Mapping) and isinstance(delta.get("content"), str):
                return 0, delta["content"]
        idx = item.get("index", 0)
        text = item.get("text", "")
        if isinstance(idx, int) and not isinstance(idx, bool) and isinstance(text, str):
            return max(0, idx), text
    return 0, ""


def _estimate_outbound_bytes(
    *,
    decision: RoutingDecision,
    model: str,
    messages: Sequence[Mapping[str, Any]],
    system: str | None,
    raw_system: Any = None,
    tools: Sequence[Mapping[str, Any]] = (),
    tool_choice: Any = None,
    parallel_tool_calls: bool | None = None,
) -> int:
    if decision.tier in (Tier.TIER_0_SCHEMA_EXEC, Tier.TIER_1_LOCAL):
        return 0
    envelope: dict[str, Any] = {"model": model, "messages": list(messages)}
    if raw_system is not None:
        envelope["system"] = raw_system
    elif system:
        envelope["system"] = system
    if tools:
        envelope["tools"] = list(tools)
    if tool_choice is not None:
        envelope["tool_choice"] = tool_choice
    if parallel_tool_calls is not None:
        envelope["parallel_tool_calls"] = parallel_tool_calls
    return len(json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


# ---------------------------------------------------------------------------
# Threaded HTTP Server & Request Handler
# ---------------------------------------------------------------------------


class _PrivacyThreadingHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[http.server.BaseHTTPRequestHandler],
        *,
        proxy_state: _ProxyRuntimeState,
    ) -> None:
        ip = ipaddress.ip_address(server_address[0])
        self.address_family = socket.AF_INET6 if isinstance(ip, ipaddress.IPv6Address) else socket.AF_INET
        self.proxy_state = proxy_state
        super().__init__(server_address, handler_cls)


class _MirrorBgJobSkipped(Exception):
    """Internal control-flow signal when a background mirror job guard declines submission."""


@dataclass
class _ProxyRuntimeState:
    config: ProxyConfig
    bind_host: str
    bind_mode: Literal["loopback", "tailscale"]
    bearer_token: str | None
    router: PrivacyRouter
    availability: TierAvailability
    dispatcher: UpstreamDispatcher
    ledger: AuditLedger
    shield_event_log: LocalShieldEventLog
    sessions: _SessionStore
    control_store: ControlCenterStore
    control_token: str
    active_default_preset: Preset
    models_catalog: dict[str, list[str]] = field(default_factory=dict)
    last_model_health: dict[str, Any] = field(default_factory=dict)
    shadow_ab_summary_provider: Callable[[], Mapping[str, Any] | None] | None = None
    strict_excluded_files_provider: Callable[[], Sequence[str]] | None = None
    mirror_status_provider: Callable[[], list[dict[str, Any]] | dict[str, Any]] | None = None
    mirrors_root: Path | None = None
    proposals_dir: Path | None = None
    mirror_keystore_dir: Path | None = None
    mirror_keystore: MirrorKeyStore | None = None
    pseudonym_security_provider: Callable[[], Mapping[str, Any]] | None = None
    mirror_encrypt_fn: Callable[[bool, str | None], Mapping[str, Any]] | None = None
    reconciler_reviewer: LocalReconcilerReviewer | None = None
    browser_driver_available: bool | Callable[[], Any] | None = None
    gliner_status_provider: Callable[[], Mapping[str, Any]] | None = None
    gliner_run_fn: Callable[[], Mapping[str, Any]] | None = None
    learned_entities_path: Path | None = None
    desktop_driver_info_provider: Callable[[], Mapping[str, Any]] | None = None
    desktop_permission_request_fn: Callable[[str], Mapping[str, Any]] | None = None
    desktop_fresh_probe_fn: Callable[[], Mapping[str, Any] | None] | None = None
    desktop_restart_fn: Callable[[], bool] | None = None
    _desktop_restart_lock: threading.Lock = field(default_factory=threading.Lock)
    _desktop_restart_scheduled: bool = False
    gliner_run_lock: threading.Lock = field(default_factory=threading.Lock)
    gliner_running: bool = False
    browser_driver_cache_lock: threading.Lock = field(default_factory=threading.Lock)
    browser_driver_cache_info: LocalBrowserDriverInfo | None = None
    browser_driver_cache_fetched_at: float = 0.0
    browser_driver_cache_expires_at: float = 0.0
    mirrors_lock: threading.Lock = field(default_factory=threading.Lock)
    mirrors_cache_lock: threading.Lock = field(default_factory=threading.Lock)
    mirrors_cache_data: list[dict[str, Any]] | None = None
    mirrors_cache_state_dirs: dict[str, Path] = field(default_factory=dict)
    mirrors_cache_expires_at: float = 0.0
    mirrors_cache_registry_sig: tuple[int, int, int] | None = None
    mirrors_cache_generation: int = 0
    mirror_bg_lock: threading.Lock = field(default_factory=threading.Lock)
    mirror_bg_executor: ThreadPoolExecutor | None = None
    mirror_bg_active: dict[str, Future[Any]] = field(default_factory=dict)
    mirror_bg_progress: dict[str, dict[str, Any]] = field(default_factory=dict)
    mirror_bg_state_dirs: dict[str, Path] = field(default_factory=dict)
    mirror_bg_shutting_down: bool = False
    proposals_lock: threading.Lock = field(default_factory=threading.Lock)
    proposal_reviews: dict[str, dict[str, Any]] = field(default_factory=dict)
    expose_local_shield_originals: bool = False
    settings_modified: bool = False
    vision_reader: Any | None = None
    default_vision_reader: LocalVisionReader | None = None
    tool_sink_policy: ToolSinkPolicy | None = None
    selftest_runner: Callable[[], Any] | None = None
    doctor_runner: Callable[..., Any] | None = None
    bug_report_builder: Callable[..., Mapping[str, Any]] | None = None
    cloud_retention_detector: Callable[..., Mapping[str, Any]] | None = None
    cloud_retention_applier: Callable[..., Mapping[str, Any]] | None = None
    sandbox_chat_handler: Callable[..., Any] | None = None
    diagnostics_lock: threading.Lock = field(default_factory=threading.Lock)
    diagnostics_rate_lock: threading.Lock = field(default_factory=threading.Lock)
    diagnostics_rate_timestamps: list[float] = field(default_factory=list)

    def invalidate_mirrors_cache(self) -> None:
        """Immediately invalidate the in-memory `_list_live_mirrors()` TTL cache."""
        with self.mirrors_cache_lock:
            self.mirrors_cache_generation += 1
            self.mirrors_cache_data = None
            self.mirrors_cache_state_dirs.clear()
            self.mirrors_cache_expires_at = 0.0
            self.mirrors_cache_registry_sig = None

    def is_mirror_bg_active(self, project_id: str) -> bool:
        with self.mirror_bg_lock:
            fut = self.mirror_bg_active.get(project_id)
            return fut is not None and not fut.done()

    def is_mirror_sync_active_locked(self, project_id: str, state_dir: Path | None = None) -> bool:
        """Return True if an in-process or external CLI sync is active. Caller must hold `mirror_bg_lock`."""
        fut = self.mirror_bg_active.get(project_id)
        if fut is not None and not fut.done():
            return True
        if state_dir is not None and _probe_mirror_sync_lock_held(state_dir) is True:
            return True
        return False

    def resolve_mirror_keystore(self, state_dir: Path) -> MirrorKeyStore:
        """Resolve the separated keystore for mirror encryption operations."""
        if self.mirror_keystore is not None:
            if isinstance(self.mirror_keystore, KeyFileKeyStore):
                self.mirror_keystore.validate_separated_from(state_dir)
            return self.mirror_keystore
        return resolve_default_keystore(
            key_file_dir=self.mirror_keystore_dir,
            state_dir=state_dir,
        )

    @staticmethod
    def mirror_store_is_encrypted(state_dir: Path, project_id: str) -> bool:
        """Return True when the mirror's pseudonym store is encrypted (zero Keychain calls)."""
        try:
            manifest = ProjectPseudonymStore.load_manifest(state_dir, project_id)
            return bool(manifest.get("encrypted", False))
        except Exception:
            enc_path = state_dir / ProjectPseudonymStore.ENCRYPTED_FILENAME
            try:
                st = os.lstat(enc_path)
                return (not stat.S_ISLNK(st.st_mode)) and stat.S_ISREG(st.st_mode)
            except OSError:
                return False

    def should_encrypt_mirror_sync(
        self,
        state_dir: Path,
        project_id: str,
        ctrl_settings: ControlCenterSettings,
    ) -> bool:
        """Return True when syncing should encrypt at rest (never downgrading encrypted mirrors)."""
        if self.mirror_store_is_encrypted(state_dir, project_id):
            return True
        if not _is_regular_file_nofollow(
            state_dir / ProjectPseudonymStore.FILENAME
        ) and not _is_regular_file_nofollow(
            state_dir / ProjectPseudonymStore.ENCRYPTED_FILENAME
        ):
            return bool(ctrl_settings.encrypt_pseudonym_maps)
        return False

    @staticmethod
    def build_live_mirror_config_for_entry(
        entry: MirrorProjectEntry,
        ctrl_settings: ControlCenterSettings,
    ) -> ProjectMirrorConfig:
        airlock_cfg = ctrl_settings.to_airlock_config(strict_outbound_leak_check=True)
        return ProjectMirrorConfig(
            project_id=entry.project_id,
            source_root=Path(entry.source_root),
            mirror_root=Path(entry.mirror_root),
            state_dir=Path(entry.state_dir),
            profile=entry.profile,
            mode=entry.mode,
            airlock_mode="typed_token",
            exclude_strict=ctrl_settings.mirror_exclude_strict,
            strict_allowlist=ctrl_settings.mirror_strict_allowlist,
            strict_additions=ctrl_settings.mirror_strict_additions,
            custom_strip_terms=ctrl_settings.custom_strip_terms,
            disabled_mask_labels=airlock_cfg.disabled_mask_labels,
            permanent_strip_labels=airlock_cfg.permanent_strip_labels,
            inherit_workspace_rules=entry.inherit_workspace_rules,
        )

    def load_vault_learned_names(
        self,
        *,
        profile: str,
        ctrl_settings: ControlCenterSettings,
    ) -> tuple[str, ...]:
        """Load learned GLiNER person names strictly for `vault` mirrors when auto-learn is enabled."""
        if profile != "vault" or not bool(ctrl_settings.gliner_auto_learn_enabled):
            return ()
        path = self.learned_entities_path
        if path is None:
            return ()
        try:
            return load_learned_person_names(path)
        except Exception:
            return ()

    def submit_mirror_bg_job(
        self,
        *,
        project_id: str,
        state_dir: Path,
        worker_fn: Callable[[Callable[[dict[str, Any]], None]], None],
        pre_register_fn: Callable[[], None] | None = None,
        guard_fn: Callable[[], bool] | None = None,
    ) -> tuple[bool, dict[str, Any]]:
        """Launch or deduplicate a single-flight background mirror job for `project_id`.

        Enforces strict lock order `mirror_bg_lock -> mirrors_lock -> mirrors_cache_lock`.
        Returns ``(already_running, sync_progress)``.
        Raises ``RuntimeError("server_shutting_down")`` if shutdown has started.
        Raises ``_MirrorBgJobSkipped`` if ``guard_fn`` returns ``False`` under ``mirror_bg_lock``.
        """
        with self.mirror_bg_lock:
            if self.mirror_bg_shutting_down:
                raise RuntimeError("server_shutting_down")
            if guard_fn is not None and not guard_fn():
                raise _MirrorBgJobSkipped()
            existing_fut = self.mirror_bg_active.get(project_id)
            if (existing_fut is not None and not existing_fut.done()) or (
                _probe_mirror_sync_lock_held(state_dir) is True
            ):
                cur_prog = self.mirror_bg_progress.get(project_id)
                if cur_prog is None:
                    try:
                        cur_prog = read_mirror_sync_progress(state_dir)
                    except (MirrorSecurityError, OSError):
                        cur_prog = None
                if cur_prog is None:
                    cur_prog = build_mirror_sync_progress(
                        state="syncing",
                        phase="scanning",
                        processed_files=0,
                        total_files=0,
                    )
                return True, dict(cur_prog)

            if pre_register_fn is not None:
                pre_register_fn()

            _ensure_dir_nofollow(state_dir, mode=0o700, label="state_dir")
            initial_progress = write_mirror_sync_progress(
                state_dir,
                build_mirror_sync_progress(
                    state="syncing",
                    phase="scanning",
                    processed_files=0,
                    total_files=0,
                ),
            )
            self.mirror_bg_progress[project_id] = dict(initial_progress)
            self.mirror_bg_state_dirs[project_id] = state_dir
            self.invalidate_mirrors_cache()

            if self.mirror_bg_executor is None:
                self.mirror_bg_executor = ThreadPoolExecutor(
                    max_workers=2,
                    thread_name_prefix="privacy-mirror-bg",
                )

            fut_holder: list[Future[Any]] = []

            def _on_progress(prog: dict[str, Any]) -> None:
                clean_p = _sanitize_mirror_sync_progress(prog)
                if clean_p is None:
                    return
                if clean_p.get("state") == "idle" or clean_p.get("phase") == "done":
                    clean_p = build_mirror_sync_progress(
                        state="syncing",
                        phase="committing",
                        processed_files=int(clean_p.get("processed_files", 0)),
                        total_files=int(clean_p.get("total_files", 0)),
                        started_at=str(clean_p.get("started_at") or initial_progress["started_at"]),
                        updated_at=str(clean_p.get("updated_at") or ""),
                        elapsed_s=float(clean_p.get("elapsed_s", 0.0)),
                    )
                with self.mirror_bg_lock:
                    self.mirror_bg_progress[project_id] = dict(clean_p)

            def _runner() -> None:
                try:
                    worker_fn(_on_progress)
                except BaseException as exc:
                    err_code = _classify_sync_error_code(exc)
                    try:
                        cur_disk = read_mirror_sync_progress(state_dir)
                    except Exception:
                        cur_disk = None
                    if cur_disk is None or cur_disk.get("state") != "error":
                        try:
                            err_prog = write_mirror_sync_progress(
                                state_dir,
                                build_mirror_sync_progress(
                                    state="error",
                                    phase="error",
                                    processed_files=int((cur_disk or {}).get("processed_files", 0) or 0),
                                    total_files=int((cur_disk or {}).get("total_files", 0) or 0),
                                    started_at=str(
                                        (cur_disk or {}).get("started_at") or initial_progress["started_at"]
                                    ),
                                    error_code=err_code,
                                ),
                            )
                            with self.mirror_bg_lock:
                                self.mirror_bg_progress[project_id] = dict(err_prog)
                        except Exception:
                            pass
                finally:
                    with self.mirror_bg_lock:
                        self.invalidate_mirrors_cache()
                        if fut_holder and self.mirror_bg_active.get(project_id) is fut_holder[0]:
                            self.mirror_bg_active.pop(project_id, None)
                            self.mirror_bg_progress.pop(project_id, None)
                            self.mirror_bg_state_dirs.pop(project_id, None)

            fut = self.mirror_bg_executor.submit(_runner)
            fut_holder.append(fut)
            self.mirror_bg_active[project_id] = fut
            return False, dict(initial_progress)

    def get_mirror_sync_progress(
        self,
        project_id: str,
        state_dir: Path | None,
    ) -> dict[str, Any] | None:
        with self.mirror_bg_lock:
            fut = self.mirror_bg_active.get(project_id)
            if fut is not None and not fut.done():
                live = self.mirror_bg_progress.get(project_id)
                if live is not None:
                    return _sanitize_mirror_sync_progress(live)
        if state_dir is None:
            return None
        try:
            raw_sp = read_mirror_sync_progress(state_dir)
        except (MirrorSecurityError, OSError):
            return None
        return _sanitize_mirror_sync_progress(raw_sp)

    def shutdown_mirror_bg_workers(self) -> None:
        with self.mirror_bg_lock:
            self.mirror_bg_shutting_down = True
            executor = self.mirror_bg_executor
            self.mirror_bg_executor = None
            tracked_jobs = [
                (
                    pid,
                    fut,
                    self.mirror_bg_state_dirs.get(pid),
                    dict(self.mirror_bg_progress[pid]) if pid in self.mirror_bg_progress else None,
                )
                for pid, fut in self.mirror_bg_active.items()
            ]
        if executor is not None:
            executor.shutdown(wait=True, cancel_futures=True)
        for _pid, fut, sdir, prev_prog in tracked_jobs:
            if fut.cancelled() and sdir is not None:
                try:
                    write_mirror_sync_progress(
                        sdir,
                        build_mirror_sync_progress(
                            state="error",
                            phase="error",
                            processed_files=int((prev_prog or {}).get("processed_files", 0) or 0),
                            total_files=int((prev_prog or {}).get("total_files", 0) or 0),
                            started_at=str((prev_prog or {}).get("started_at") or ""),
                            error_code="sync_interrupted",
                        ),
                    )
                except Exception:
                    pass
        with self.mirror_bg_lock:
            self.mirror_bg_active.clear()
            self.mirror_bg_progress.clear()
            self.mirror_bg_state_dirs.clear()


class _PrivacyProxyRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _PrivacyThreadingHTTPServer  # type: ignore[assignment]

    def setup(self) -> None:
        self.timeout = float(self._state.config.request_timeout_s)
        super().setup()

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default stderr logging to prevent leaking headers or request paths.
        return

    @property
    def _state(self) -> _ProxyRuntimeState:
        return self.server.proxy_state

    def _bound_port(self) -> int:
        addr = self.server.server_address
        return int(addr[1]) if len(addr) >= 2 else self._state.config.port

    def _write_security_headers(self) -> None:
        for name, value in SECURITY_HEADERS:
            self.send_header(name, value)

    def _has_request_body_headers(self) -> bool:
        headers = getattr(self, "headers", None)
        if headers is None:
            return False
        if headers.get_all("Transfer-Encoding"):
            return True
        for val in headers.get_all("Content-Length") or ():
            if val.strip() != "0":
                return True
        return False

    def _send_json(
        self,
        status: int,
        payload: Mapping[str, Any],
        *,
        extra_headers: Mapping[str, str] | None = None,
        close_connection: bool = False,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
        if close_connection:
            self.close_connection = True
        self.send_response(status)
        self._write_security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if close_connection:
            self.send_header("Connection", "close")
        cors_origin = getattr(self, "_active_cors_origin", None)
        if cors_origin:
            existing_lower = {k.lower() for k in (extra_headers or ())}
            if "access-control-allow-origin" not in existing_lower:
                self.send_header("Access-Control-Allow-Origin", cors_origin)
            if "vary" not in existing_lower:
                self.send_header("Vary", "Origin")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        method = (getattr(self, "command", None) or "").upper()
        if method == "HEAD" or status in (204, 304) or (100 <= status < 200):
            return
        try:
            self.wfile.write(body)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _send_html(
        self,
        status: int,
        html_text: str,
        *,
        csp: str,
        frame_options: str = "DENY",
        extra_headers: Mapping[str, str] | None = None,
        close_connection: bool = False,
    ) -> None:
        body = html_text.encode("utf-8")
        if close_connection:
            self.close_connection = True
        self.send_response(status)
        self._write_security_headers()
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", csp)
        self.send_header("X-Frame-Options", frame_options)
        self.send_header("Content-Length", str(len(body)))
        if close_connection:
            self.send_header("Connection", "close")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        method = (getattr(self, "command", None) or "").upper()
        if method == "HEAD" or status in (204, 304) or (100 <= status < 200):
            return
        try:
            self.wfile.write(body)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _send_redirect(
        self,
        status: int,
        location: str,
        *,
        close_connection: bool = False,
    ) -> None:
        if close_connection:
            self.close_connection = True
        self.send_response(status)
        self._write_security_headers()
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        if close_connection:
            self.send_header("Connection", "close")
        self.end_headers()

    def _send_error_json(
        self,
        status: int,
        error_type: str,
        code: str,
        message: str,
        *,
        extra_headers: Mapping[str, str] | None = None,
        close_connection: bool = False,
    ) -> None:
        self._send_json(
            status,
            {
                "error": {
                    "type": error_type,
                    "code": sanitize_error_code(code) or "error",
                    "message": sanitize_audit_text(message, max_length=240),
                }
            },
            extra_headers=extra_headers,
            close_connection=close_connection,
        )

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """Override stdlib HTML error handler so every HTTP error carries SECURITY_HEADERS + JSON."""
        if getattr(self, "request_version", None) == "HTTP/0.9":
            self.request_version = "HTTP/1.1"
        status = int(code)
        default_msg = self.responses.get(status, ("Request error",))[0]
        self._send_error_json(
            status,
            "http_error",
            f"http_{status}",
            message or default_msg,
            close_connection=True,
        )

    def _enforce_host_header(self) -> None:
        get_all = getattr(self.headers, "get_all", None)
        if callable(get_all):
            host_headers = get_all("Host") or []
        elif isinstance(self.headers, Mapping) and "Host" in self.headers:
            host_headers = [str(self.headers["Host"])]
        else:
            host_headers = []
        ok = validate_host_header(
            host_headers,
            bind_host=self._state.bind_host,
            bind_port=self._bound_port(),
            allow_tailscale_bind=self._state.config.allow_tailscale_bind,
            extra_allowed_hosts=self._state.config.allowed_host_headers,
        )
        if not ok:
            raise _HttpRequestError(
                403,
                "forbidden",
                "invalid_host",
                "Host header rejected by DNS rebinding policy.",
                close_connection=True,
            )

    def _enforce_bearer_auth(self, method: str, path: str) -> None:
        if method == "GET" and path == "/health":
            return
        expected = self._state.bearer_token
        if expected is None:
            return
        auth_headers = self.headers.get_all("Authorization") or []
        if len(auth_headers) != 1:
            raise _HttpRequestError(
                401,
                "authentication_error",
                "missing_authorization",
                "Valid Bearer token required.",
                extra_headers={"WWW-Authenticate": 'Bearer realm="privacy-gateway"'},
            )
        raw_auth = auth_headers[0].strip()
        parts = raw_auth.split(" ")
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
            raise _HttpRequestError(
                401,
                "authentication_error",
                "invalid_authorization_scheme",
                "Authorization header must use Bearer scheme.",
                extra_headers={"WWW-Authenticate": 'Bearer realm="privacy-gateway"'},
            )
        if not hmac.compare_digest(parts[1].encode("utf-8"), expected.encode("utf-8")):
            raise _HttpRequestError(
                401,
                "authentication_error",
                "invalid_bearer_token",
                "Bearer token authentication failed.",
                extra_headers={"WWW-Authenticate": 'Bearer realm="privacy-gateway"'},
            )

    def _read_bounded_json_body(self) -> dict[str, Any]:
        te_headers = self.headers.get_all("Transfer-Encoding") or []
        cl_headers = self.headers.get_all("Content-Length") or []

        if len(te_headers) > 1:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "duplicate_transfer_encoding",
                "Multiple Transfer-Encoding headers are not permitted.",
                close_connection=True,
            )
        if te_headers and cl_headers:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "ambiguous_framing",
                "Transfer-Encoding and Content-Length headers must not be sent together.",
                close_connection=True,
            )
        if te_headers:
            te_val = te_headers[0].strip().lower()
            if te_val != "identity":
                raise _HttpRequestError(
                    411,
                    "invalid_request_error",
                    "unsupported_transfer_encoding",
                    "Chunked or non-identity transfer encoding is not supported; supply Content-Length.",
                    close_connection=True,
                )

        if not cl_headers:
            raise _HttpRequestError(
                411,
                "invalid_request_error",
                "missing_content_length",
                "Content-Length header is required.",
                close_connection=True,
            )
        if len(cl_headers) != 1:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "duplicate_content_length",
                "Multiple Content-Length headers are not permitted.",
                close_connection=True,
            )
        raw_cl = cl_headers[0].strip()
        content_length = _parse_bounded_ascii_uint(raw_cl, max_digits=MAX_UINT_DIGITS)
        if content_length is None:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "invalid_content_length",
                f"Content-Length must be an ASCII non-negative integer (max {MAX_UINT_DIGITS} digits).",
                close_connection=True,
            )
        max_bytes = self._state.config.max_body_bytes
        if content_length > max_bytes:
            raise _HttpRequestError(
                413,
                "invalid_request_error",
                "payload_too_large",
                f"Request body exceeds maximum allowed size of {max_bytes} bytes.",
                close_connection=True,
            )
        if content_length == 0:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "empty_body",
                "Request body must not be empty.",
            )

        try:
            raw_body = self.rfile.read(content_length)
        except (TimeoutError, socket.timeout) as exc:
            raise _HttpRequestError(
                408,
                "timeout_error",
                "request_timeout",
                "Timed out while reading request body.",
                close_connection=True,
            ) from exc
        except OSError as exc:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "incomplete_body",
                "Connection closed while reading request body.",
                close_connection=True,
            ) from exc
        if len(raw_body) != content_length:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "incomplete_body",
                "Request body ended before Content-Length bytes were received.",
                close_connection=True,
            )
        if len(raw_body) > max_bytes:
            raise _HttpRequestError(
                413,
                "invalid_request_error",
                "payload_too_large",
                f"Request body exceeds maximum allowed size of {max_bytes} bytes.",
                close_connection=True,
            )
        try:
            return parse_strict_json(raw_body)
        except ValueError as exc:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "invalid_json",
                f"Strict JSON parsing failed: {exc}",
            ) from exc

    def _parse_optional_sensitivity(self) -> SensitivityLevel | None:
        raw = self.headers.get("X-Privacy-Sensitivity")
        if raw is None or not raw.strip():
            return None
        try:
            return normalize_sensitivity(raw)
        except ContractValidationError as exc:
            raise _HttpRequestError(
                400, "invalid_request_error", "invalid_sensitivity", str(exc)
            ) from exc

    def _parse_optional_session_id(self) -> str | None:
        raw = self.headers.get("X-Privacy-Session")
        hdr_name = "X-Privacy-Session"
        if raw is None or not raw.strip():
            raw = self.headers.get("X-Privacy-Session-Id")
            hdr_name = "X-Privacy-Session-Id"
        if raw is None or not raw.strip():
            return None
        cleaned = raw.strip()
        if not _SESSION_ID_RE.fullmatch(cleaned) or len(set(cleaned)) < MIN_SESSION_ID_DISTINCT_CHARS:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "invalid_session_id",
                f"{hdr_name} must be 16-128 URL-safe characters ([A-Za-z0-9_-]{{16,128}}) with high entropy.",
            )
        return cleaned

    @staticmethod
    def _allowed_methods_for_path(route_path: str) -> str:
        if route_path == "/v1/control/models/probe":
            return "GET, POST"
        if route_path in (
            "/",
            "/health",
            "/v1/models",
            "/v1/audit/recent",
            "/dashboard",
            "/v1/audit/dashboard",
            "/guide",
            "/architecture",
            "/architecture-guide",
            "/setup",
            "/v1/control/state",
            "/v1/control/activity",
            "/v1/control/capabilities",
            "/v1/control/mirrors",
            "/v1/control/mirrors/preview",
            "/v1/control/mirrors/files",
            "/v1/control/proposals",
            "/v1/control/retention",
        ):
            return "GET"
        if route_path in (
            "/v1/chat/completions",
            "/v1/messages",
            "/v1/control/config",
            "/v1/control/settings",
            "/v1/control/presets",
            "/v1/control/preset",
            "/v1/control/posture",
            "/api/presets",
            "/v1/control/shield-events/clear",
            "/api/shield-events/clear",
            "/v1/control/config/reset",
            "/v1/control/config/rollback",
            "/v1/control/sandbox",
            "/v1/control/ab-test",
            "/v1/control/recommendations/apply",
            "/v1/control/mirrors/onboard",
            "/v1/control/mirrors/sync",
            "/v1/control/mirrors/resync",
            "/v1/control/mirrors/remove",
            "/v1/control/mirrors/encrypt",
            "/v1/control/gliner/run",
            "/v1/control/desktop/check",
            "/v1/control/desktop/request-permission",
            "/v1/control/retention/apply-cli",
            "/v1/diagnostics/selftest",
            "/v1/diagnostics/doctor",
            "/v1/diagnostics/bug-report",
        ) or _PROPOSAL_ACTION_PATH_RE.fullmatch(route_path):
            return "POST"
        return "GET, POST"

    def _match_allowed_cors_origin(self, route_path: str) -> str | None:
        """Return the exact matched allowlisted CORS origin iff route and opt-in config allow it."""
        if route_path not in _CONTROL_CORS_ALLOWED_METHODS:
            return None
        allowed = self._state.config.control_cors_allowed_origins
        if not allowed:
            return None
        origin_headers = self._all_request_headers("Origin")
        if len(origin_headers) != 1:
            return None
        origin = origin_headers[0].strip()
        if not origin:
            return None
        for entry in allowed:
            if origin == entry:
                return entry
        return None

    def _is_same_origin_header(self, origin: str) -> bool:
        """Return True iff ``origin`` is a bare ``http(s)://host[:port]`` matching this server's Host policy."""
        parsed_origin = urllib.parse.urlsplit(origin)
        return (
            parsed_origin.scheme in ("http", "https")
            and bool(parsed_origin.netloc)
            and parsed_origin.path == ""
            and parsed_origin.query == ""
            and parsed_origin.fragment == ""
            and parsed_origin.username is None
            and parsed_origin.password is None
            and validate_host_header(
                [parsed_origin.netloc],
                bind_host=self._state.bind_host,
                bind_port=self._bound_port(),
                allow_tailscale_bind=self._state.config.allow_tailscale_bind,
                extra_allowed_hosts=self._state.config.allowed_host_headers,
            )
        )

    def _enforce_control_origin_and_fetch_metadata(self, route_path: str) -> str | None:
        """Validate ``Origin`` and ``Sec-Fetch-Site`` for Control Center endpoints.

        Returns the exact matched opt-in CORS origin when ``route_path`` is an allowed
        CORS control route and ``Origin`` matches ``control_cors_allowed_origins``;
        returns ``None`` for non-CORS / same-origin requests; raises 403 otherwise.
        """
        origin_headers = self._all_request_headers("Origin")
        if len(origin_headers) > 1:
            raise _HttpRequestError(
                403,
                "forbidden",
                "invalid_origin",
                "Duplicate Origin headers are not permitted.",
                close_connection=True,
            )
        origin = origin_headers[0].strip() if origin_headers else ""
        matched_cors_origin = self._match_allowed_cors_origin(route_path)

        sec_fetch_headers = self._all_request_headers("Sec-Fetch-Site")
        if len(sec_fetch_headers) > 1:
            raise _HttpRequestError(
                403,
                "forbidden",
                "cross_site_blocked",
                "Duplicate Sec-Fetch-Site headers are not permitted.",
                close_connection=True,
            )
        sec_fetch = sec_fetch_headers[0].strip().lower() if sec_fetch_headers else ""

        if matched_cors_origin is not None:
            # Explicit opt-in CORS origin matched on /v1/control/state or /v1/control/settings:
            # permit Fetch Metadata cross-site / none (plus same-origin / same-site / absent).
            if sec_fetch not in ("", "cross-site", "none", "same-origin", "same-site"):
                raise _HttpRequestError(
                    403,
                    "forbidden",
                    "cross_site_blocked",
                    "Invalid Sec-Fetch-Site header for cross-origin Control Center request.",
                    close_connection=True,
                )
            return matched_cors_origin

        if sec_fetch not in ("", "same-origin", "same-site", "none"):
            raise _HttpRequestError(
                403,
                "forbidden",
                "cross_site_blocked",
                "Cross-site or invalid Sec-Fetch-Site requests to Control Center endpoints are forbidden.",
                close_connection=True,
            )

        if origin:
            if not self._is_same_origin_header(origin):
                raise _HttpRequestError(
                    403,
                    "forbidden",
                    "invalid_origin",
                    "Cross-origin requests to Control Center endpoints are forbidden.",
                    close_connection=True,
                )
        elif origin_headers:
            raise _HttpRequestError(
                403,
                "forbidden",
                "invalid_origin",
                "Cross-origin requests to Control Center endpoints are forbidden.",
                close_connection=True,
            )

        return None

    def _handle_control_cors_preflight(self, route_path: str) -> None:
        """Fail-closed ``OPTIONS`` preflight strictly for opted-in ``/v1/control/state`` and ``/v1/control/settings``."""
        allowed_methods = _CONTROL_CORS_ALLOWED_METHODS.get(route_path)
        if allowed_methods is None or not self._state.config.control_cors_allowed_origins:
            raise _HttpRequestError(
                405,
                "method_not_allowed",
                "method_not_allowed",
                "HTTP method OPTIONS is not allowed.",
                extra_headers={"Allow": self._allowed_methods_for_path(route_path)},
                close_connection=True,
            )

        # Invariant checks ALWAYS run before Origin matching (blocks Funnel and untrusted remote IPs).
        if not self._is_trusted_control_request():
            raise _HttpRequestError(
                403,
                "forbidden",
                "loopback_only",
                "This Privacy Shield endpoint is restricted to local loopback or private Tailscale tailnet requests.",
                close_connection=True,
            )

        matched_origin = self._enforce_control_origin_and_fetch_metadata(route_path)
        if matched_origin is None:
            matched_origin = self._match_stripped_origin_desktop_cors(
                route_path,
                is_preflight=True,
            )
        if matched_origin is None:
            raise _HttpRequestError(
                403,
                "forbidden",
                "invalid_origin",
                "Cross-origin preflight requests are forbidden for this Origin.",
                close_connection=True,
            )

        close_conn = self._has_request_body_headers()
        if close_conn:
            self.close_connection = True
        pna_headers = self._all_request_headers("Access-Control-Request-Private-Network")
        allow_pna = (
            len(pna_headers) == 1
            and pna_headers[0].isascii()
            and not any((ord(ch) <= 31 and ch != "\t") or ord(ch) == 127 for ch in pna_headers[0])
            and pna_headers[0].strip(" \t").lower() == "true"
        )
        self.send_response(204)
        self._write_security_headers()
        self.send_header("Access-Control-Allow-Origin", matched_origin)
        self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", allowed_methods)
        self.send_header("Access-Control-Allow-Headers", _CONTROL_CORS_ALLOW_HEADERS)
        self.send_header("Access-Control-Max-Age", _CONTROL_CORS_MAX_AGE)
        if allow_pna:
            self.send_header("Access-Control-Allow-Private-Network", "true")
        if close_conn:
            self.send_header("Connection", "close")
        self.end_headers()

    def _custom_desktop_cors_origins(self) -> tuple[str, ...]:
        """Return allowlisted CORS origins with valid non-HTTP(S) custom desktop schemes."""
        custom: list[str] = []
        for origin in self._state.config.control_cors_allowed_origins:
            if not isinstance(origin, str) or not origin:
                continue
            scheme = urllib.parse.urlsplit(origin).scheme.lower()
            if (
                scheme
                and scheme not in ("http", "https")
                and scheme not in _FORBIDDEN_CORS_SCHEMES
                and _CORS_SCHEME_RE.fullmatch(scheme)
            ):
                custom.append(origin)
        return tuple(custom)

    def _match_stripped_origin_desktop_cors(
        self,
        route_path: str,
        *,
        is_preflight: bool,
    ) -> str | None:
        """Return the exact allowlisted custom desktop origin for stripped-Origin desktop requests.

        Electron and similar desktop wrappers on a custom scheme (e.g., ``desktopapp://app``)
        may strip ``Origin`` and ``Sec-Fetch-*`` via ``webRequest.onBeforeSendHeaders`` on
        outbound fetches and CORS preflights while Chromium's renderer still requires an exact
        ``Access-Control-Allow-Origin`` header.

        Fails closed (returns ``None``) unless ALL invariants hold:
        1. ``control_cors_allow_tokenless_desktop`` is explicitly enabled (default ``False``).
        2. ``route_path`` is strictly in ``_CONTROL_CORS_ALLOWED_METHODS``
           (``/v1/control/state`` or ``/v1/control/settings`` only).
        3. ``self._is_trusted_control_request()`` is True (loopback or trusted private
           Tailscale tailnet only; Funnel and untrusted remote IPs are always rejected).
        4. ``Origin`` header is completely absent (``len == 0``; empty/``null`` fails closed).
        5. ``Sec-Fetch-Site`` header is completely absent (``len == 0``).
        6. When ``is_preflight=True`` (``OPTIONS``):
           - ``Access-Control-Request-Method`` has length 1 and matches an allowed non-OPTIONS
             method for ``route_path`` (``GET`` for ``/v1/control/state``, ``POST`` for
             ``/v1/control/settings``).
           - ``Access-Control-Request-Headers`` is present, every comma-separated entry is a
             valid RFC header token with no control chars, and ``x-privacy-client`` is present.
           - ``self._custom_desktop_cors_origins()`` has exactly one entry (never guesses).
        7. When ``is_preflight=False`` (``GET`` / ``POST``):
           - Request carries no ``X-Privacy-Control-Token`` / ``X-Control-Token`` headers.
           - Request carries exactly one ``X-Privacy-Client`` header whose stripped lowercase
             value matches the scheme of exactly one origin in
             ``self._custom_desktop_cors_origins()``.
        """
        if not bool(self._state.config.control_cors_allow_tokenless_desktop):
            return None
        allowed_methods_str = _CONTROL_CORS_ALLOWED_METHODS.get(route_path)
        if allowed_methods_str is None:
            return None
        if not self._is_trusted_control_request():
            return None
        if len(self._all_request_headers("Origin")) != 0:
            return None
        if len(self._all_request_headers("Sec-Fetch-Site")) != 0:
            return None

        allowed_non_options = {
            part.strip().upper()
            for part in allowed_methods_str.split(",")
            if part.strip() and part.strip().upper() != "OPTIONS"
        }

        if is_preflight:
            acrm_headers = self._all_request_headers("Access-Control-Request-Method")
            if len(acrm_headers) != 1:
                return None
            raw_method = acrm_headers[0]
            if not raw_method.isascii() or any(
                (ord(ch) <= 31 and ch != "\t") or ord(ch) == 127 for ch in raw_method
            ):
                return None
            req_method = raw_method.strip(" \t").upper()
            if not req_method or req_method not in allowed_non_options:
                return None

            acrh_headers = self._all_request_headers("Access-Control-Request-Headers")
            if not acrh_headers:
                return None
            requested_headers: set[str] = set()
            token_count = 0
            for raw_hdr in acrh_headers:
                if not raw_hdr.isascii() or any(
                    (ord(ch) <= 31 and ch != "\t") or ord(ch) == 127 for ch in raw_hdr
                ):
                    return None
                for part in raw_hdr.split(","):
                    token = part.strip(" \t").lower()
                    token_count += 1
                    if token_count > _MAX_CORS_REQUEST_HEADERS:
                        return None
                    if not token or not _CORS_HEADER_TOKEN_RE.fullmatch(token):
                        return None
                    requested_headers.add(token)
            if "x-privacy-client" not in requested_headers:
                return None

            custom_origins = self._custom_desktop_cors_origins()
            if len(custom_origins) != 1:
                return None
            return custom_origins[0]

        if (
            self._all_request_headers("X-Privacy-Control-Token")
            or self._all_request_headers("X-Control-Token")
        ):
            return None
        req_cmd = (getattr(self, "command", None) or "").upper()
        if req_cmd not in allowed_non_options:
            return None

        client_headers = self._all_request_headers("X-Privacy-Client")
        if len(client_headers) != 1:
            return None
        raw_client = client_headers[0]
        if not raw_client.isascii() or any(
            (ord(ch) <= 31 and ch != "\t") or ord(ch) == 127 for ch in raw_client
        ):
            return None
        client_val = raw_client.strip(" \t").lower()
        if not client_val or not _CORS_SCHEME_RE.fullmatch(client_val):
            return None

        matching_origins = [
            origin
            for origin in self._custom_desktop_cors_origins()
            if urllib.parse.urlsplit(origin).scheme.lower() == client_val
        ]
        if len(matching_origins) != 1:
            return None
        return matching_origins[0]

    def _is_tokenless_desktop_cors_allowed(
        self,
        route_path: str,
        matched_cors_origin: str | None,
    ) -> bool:
        """Return True iff ALL 6 fail-closed invariants hold for tokenless desktop-app CORS.

        1. ``control_cors_allow_tokenless_desktop`` is explicitly enabled (default ``False``).
        2. ``route_path`` is strictly in ``_CONTROL_CORS_ALLOWED_METHODS``
           (``/v1/control/state`` or ``/v1/control/settings`` only).
        3. ``matched_cors_origin`` is non-empty and uses a non-HTTP(S) custom desktop scheme
           (web pages on ``http://`` / ``https://`` cannot forge custom-scheme ``Origin`` headers).
        4. ``self._is_trusted_control_request()`` is True (local loopback or trusted private
           Tailscale tailnet only; never Funnel or untrusted remote IP).
        5. Request carries exactly one ``X-Privacy-Client`` header whose stripped lowercase value
           equals the exact custom origin scheme (forces CORS preflight and binds client to origin).
        6. Request carries no ``X-Privacy-Control-Token`` / ``X-Control-Token`` header (if a token
           header is supplied, it must be validated fail-closed rather than silently ignored).
        """
        if not bool(self._state.config.control_cors_allow_tokenless_desktop):
            return False
        if route_path not in _CONTROL_CORS_ALLOWED_METHODS:
            return False
        if not isinstance(matched_cors_origin, str) or not matched_cors_origin:
            return False
        scheme = urllib.parse.urlsplit(matched_cors_origin).scheme.lower()
        if (
            not scheme
            or scheme in ("http", "https")
            or scheme in _FORBIDDEN_CORS_SCHEMES
            or not _CORS_SCHEME_RE.fullmatch(scheme)
        ):
            return False
        if not self._is_trusted_control_request():
            return False
        client_headers = self._all_request_headers("X-Privacy-Client")
        if len(client_headers) != 1:
            return False
        client_value = client_headers[0].strip().lower()
        if not client_value or client_value != scheme:
            return False
        if (
            self._all_request_headers("X-Privacy-Control-Token")
            or self._all_request_headers("X-Control-Token")
        ):
            return False
        return True

    def _enforce_loopback_only(self) -> None:
        if self._is_local_loopback_request():
            route_path = getattr(self, "_current_route_path", "") or urllib.parse.urlsplit(self.path).path
            matched_cors_origin = self._enforce_control_origin_and_fetch_metadata(route_path)
            if matched_cors_origin is not None:
                if self._is_tokenless_desktop_cors_allowed(route_path, matched_cors_origin):
                    self._active_cors_origin = matched_cors_origin
                    return
                # Require control token on cross-origin reads/writes even over loopback.
                self._enforce_control_token_guard()
            else:
                stripped_origin = self._match_stripped_origin_desktop_cors(
                    route_path,
                    is_preflight=False,
                )
                if stripped_origin is not None and self._is_tokenless_desktop_cors_allowed(
                    route_path, stripped_origin
                ):
                    self._active_cors_origin = stripped_origin
                    return
            return
        if self._is_trusted_tailnet_control_request():
            route_path = getattr(self, "_current_route_path", "") or urllib.parse.urlsplit(self.path).path
            matched_cors_origin = self._enforce_control_origin_and_fetch_metadata(route_path)
            if matched_cors_origin is not None and self._is_tokenless_desktop_cors_allowed(
                route_path, matched_cors_origin
            ):
                self._active_cors_origin = matched_cors_origin
                return
            if matched_cors_origin is None:
                stripped_origin = self._match_stripped_origin_desktop_cors(
                    route_path,
                    is_preflight=False,
                )
                if stripped_origin is not None and self._is_tokenless_desktop_cors_allowed(
                    route_path, stripped_origin
                ):
                    self._active_cors_origin = stripped_origin
                    return
            self._enforce_control_token_guard()
            return
        raise _HttpRequestError(
            403,
            "forbidden",
            "loopback_only",
            "This Privacy Shield endpoint is restricted to local loopback or private Tailscale tailnet requests.",
            close_connection=True,
        )

    def _enforce_json_content_type(self) -> None:
        ct_headers = self.headers.get_all("Content-Type") or []
        if len(ct_headers) != 1:
            raise _HttpRequestError(
                415,
                "invalid_request_error",
                "unsupported_media_type",
                "Content-Type header must be application/json.",
                close_connection=True,
            )
        media_type = ct_headers[0].split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            raise _HttpRequestError(
                415,
                "invalid_request_error",
                "unsupported_media_type",
                "Content-Type must be application/json.",
                close_connection=True,
            )

    def _enforce_control_token_guard(self) -> None:
        """Fail-closed CSRF + Same-Origin + Fetch-Metadata + Control-Token guard.

        Enforced on all Control Center mutating endpoints, sensitive local-read
        endpoints (such as `/v1/control/mirrors/preview` and `/v1/control/proposals`),
        and on cross-origin CORS requests to `/v1/control/state` and
        `/v1/control/settings` (unless strictly opted in for a custom-scheme desktop
        app carrying a matching ``X-Privacy-Client`` header and no token header).
        """
        route_path = getattr(self, "_current_route_path", "") or urllib.parse.urlsplit(self.path).path
        matched_cors_origin = self._enforce_control_origin_and_fetch_metadata(route_path)
        if matched_cors_origin is not None:
            # Host + Funnel + loopback/tailnet + exact allowlisted Origin all passed;
            # emit Access-Control-Allow-Origin + Vary: Origin on both 200 and 403/400 JSON errors.
            self._active_cors_origin = matched_cors_origin
            if self._is_tokenless_desktop_cors_allowed(route_path, matched_cors_origin):
                return
        else:
            stripped_origin = self._match_stripped_origin_desktop_cors(
                route_path,
                is_preflight=False,
            )
            if stripped_origin is not None and self._is_tokenless_desktop_cors_allowed(
                route_path, stripped_origin
            ):
                self._active_cors_origin = stripped_origin
                return

        primary_hdrs = self.headers.get_all("X-Privacy-Control-Token") or []
        alias_hdrs = self.headers.get_all("X-Control-Token") or []
        if len(primary_hdrs) > 1 or len(alias_hdrs) > 1:
            raise _HttpRequestError(
                403,
                "forbidden",
                "invalid_control_token",
                "Duplicate control token headers are not permitted.",
                close_connection=True,
            )
        primary_tok = primary_hdrs[0].strip() if primary_hdrs else ""
        alias_tok = alias_hdrs[0].strip() if alias_hdrs else ""
        if (
            primary_tok
            and alias_tok
            and not hmac.compare_digest(primary_tok.encode("utf-8"), alias_tok.encode("utf-8"))
        ):
            raise _HttpRequestError(
                403,
                "forbidden",
                "invalid_control_token",
                "Conflicting control token headers.",
                close_connection=True,
            )
        supplied = primary_tok or alias_tok
        expected = self._state.control_token
        if not supplied or not hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
            raise _HttpRequestError(
                403,
                "forbidden",
                "invalid_control_token",
                "Missing or invalid X-Privacy-Control-Token header.",
                close_connection=True,
            )

    def _enforce_control_write_guard(self) -> None:
        """Enforce trusted control access (loopback or private tailnet) + CSRF/control-token guard."""
        if not self._is_trusted_control_request():
            raise _HttpRequestError(
                403,
                "forbidden",
                "loopback_only",
                "This Privacy Shield endpoint is restricted to local loopback or private Tailscale tailnet requests.",
                close_connection=True,
            )
        self._enforce_control_token_guard()

    def _reject_direct_encrypt_pseudonym_maps_change(self, patch: Mapping[str, Any]) -> None:
        """Reject direct settings patches that toggle `encrypt_pseudonym_maps` without disk migration."""
        if "encrypt_pseudonym_maps" not in patch:
            return
        raw_val = patch["encrypt_pseudonym_maps"]
        if not isinstance(raw_val, bool):
            return
        if raw_val != self._state.control_store.get().encrypt_pseudonym_maps:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "encrypt_pseudonym_maps_requires_migration",
                "Use POST /v1/control/mirrors/encrypt to enable or disable pseudonym map encryption.",
            )

    def _read_guarded_control_json(
        self,
        *,
        allow_empty: bool = False,
        require_content_type_when_empty: bool = True,
    ) -> dict[str, Any]:
        """Enforce loopback + control-token + JSON Content-Type guards and read bounded JSON body."""
        self._enforce_control_write_guard()
        has_body = self._has_request_body_headers()
        if allow_empty and not has_body:
            if require_content_type_when_empty:
                self._enforce_json_content_type()
            return {}
        self._enforce_json_content_type()
        return self._read_bounded_json_body()

    def _scrub_warning(self, raw: Any, *extra_roots: Path | str | None) -> str:
        """Scrub warning/error text using server storage roots plus any caller-supplied roots."""
        return _scrub_mirror_warning(
            raw,
            known_roots=(
                self._state.mirrors_root,
                self._state.proposals_dir,
                *extra_roots,
            ),
        )

    def _scrub_activity_field(self, raw: Any, *, max_length: int = 240) -> str:
        """Scrub host paths/secrets FIRST, then cap length without splitting `[LOCAL_PATH_REDACTED]`."""
        if raw is None:
            return ""
        text = str(raw)
        if not text.strip():
            return ""
        scrubbed = self._scrub_warning(text)
        if not scrubbed:
            return ""
        scrubbed = _LOCAL_PATH_REDACTED_CI_RE.sub(_LOCAL_PATH_REDACTED_MARKER, scrubbed)
        return _truncate_activity_text(scrubbed, max_length=max_length)

    def _sanitize_activity_count_map(
        self,
        raw: Any,
        *,
        max_keys: int = _MAX_ACTIVITY_ENTITY_LABELS,
    ) -> dict[str, int]:
        """Scrub entity-count labels, reject invalid/path-like keys and bad counts, and cap distinct labels."""
        if not isinstance(raw, Mapping) or max_keys <= 0:
            return {}
        out: dict[str, int] = {}
        for raw_k, raw_v in raw.items():
            if not isinstance(raw_k, str):
                continue
            if isinstance(raw_v, bool) or not isinstance(raw_v, int) or raw_v <= 0:
                continue
            scrubbed = self._scrub_warning(raw_k)
            if not scrubbed or "_REDACTED]" in scrubbed:
                continue
            lbl = scrubbed.strip().upper()
            if ".." in lbl or not _SAFE_ACTIVITY_ENTITY_LABEL_RE.fullmatch(lbl):
                continue
            if lbl in out:
                out[lbl] += raw_v
            elif len(out) < max_keys:
                out[lbl] = raw_v
        return out

    def _prepare_activity_entries(
        self,
        raw_entries: Sequence[Mapping[str, Any]],
    ) -> list[dict[str, Any]]:
        """Return shallow copies of audit entries with host paths and count maps scrubbed before analytics."""
        prepared: list[dict[str, Any]] = []
        for raw in raw_entries:
            if not isinstance(raw, Mapping):
                continue
            entry = dict(raw)
            if isinstance(entry.get("selected_model"), str):
                entry["selected_model"] = self._scrub_activity_field(
                    entry["selected_model"], max_length=64
                )
            if isinstance(entry.get("leaves_machine_summary"), str):
                entry["leaves_machine_summary"] = self._scrub_activity_field(
                    entry["leaves_machine_summary"], max_length=240
                )
            if isinstance(entry.get("provider_ids"), list):
                entry["provider_ids"] = [
                    clean
                    for p in entry["provider_ids"]
                    if isinstance(p, str)
                    and (clean := self._scrub_activity_field(p, max_length=48))
                ]
            if isinstance(entry.get("warnings"), list):
                entry["warnings"] = [
                    clean
                    for w in entry["warnings"]
                    if isinstance(w, str)
                    and (clean := self._scrub_activity_field(w, max_length=180))
                ]
            for count_key in (
                "entities_masked_counts",
                "permanently_removed",
                "reversibly_masked",
            ):
                if count_key in entry:
                    entry[count_key] = self._sanitize_activity_count_map(entry.get(count_key))
            if "tool_sink_decisions" in entry:
                entry["tool_sink_decisions"] = sanitize_tool_sink_decisions(
                    entry.get("tool_sink_decisions")
                )
            if "tool_decisions" in entry:
                entry["tool_decisions"] = sanitize_tool_decisions(entry.get("tool_decisions"))
            routing_raw = entry.get("routing")
            if isinstance(routing_raw, Mapping):
                routing_copy = dict(routing_raw)
                bt_raw = routing_copy.get("blocked_tiers")
                if isinstance(bt_raw, Mapping):
                    routing_copy["blocked_tiers"] = {
                        clean_k: self._scrub_activity_field(bt_v, max_length=140)
                        for bt_k, bt_v in bt_raw.items()
                        if (clean_k := self._scrub_activity_field(bt_k, max_length=40))
                    }
                entry["routing"] = routing_copy
            calls_raw = entry.get("provider_calls_metadata")
            if isinstance(calls_raw, Sequence) and not isinstance(calls_raw, (str, bytes)):
                calls_copy: list[Any] = []
                for call in calls_raw:
                    if isinstance(call, Mapping):
                        c_copy = dict(call)
                        if isinstance(c_copy.get("product"), str):
                            c_copy["product"] = self._scrub_activity_field(
                                c_copy["product"], max_length=32
                            )
                        if isinstance(c_copy.get("provider_id"), str):
                            c_copy["provider_id"] = self._scrub_activity_field(
                                c_copy["provider_id"], max_length=48
                            )
                        for call_count_key in (
                            "permanently_removed_counts",
                            "reversibly_masked_counts",
                            "entities_masked_counts",
                        ):
                            if call_count_key in c_copy:
                                c_copy[call_count_key] = self._sanitize_activity_count_map(
                                    c_copy.get(call_count_key)
                                )
                        calls_copy.append(c_copy)
                    else:
                        calls_copy.append(call)
                entry["provider_calls_metadata"] = calls_copy
            prepared.append(entry)
        return prepared

    def _invalidate_mirrors_cache(self) -> None:
        """Immediately invalidate the in-memory `_list_live_mirrors()` TTL cache."""
        self._state.invalidate_mirrors_cache()

    def _sync_runtime_from_control_store(self) -> ControlCenterSettings:
        settings = self._state.control_store.get()
        self._state.active_default_preset = (
            Preset.LOCAL if is_local_only_lockdown(settings) else normalize_preset(settings.default_preset)
        )
        self._state.sessions.update_config(settings.to_airlock_config(strict_outbound_leak_check=True))
        self._state.settings_modified = True
        self._invalidate_mirrors_cache()
        return settings

    def _all_request_headers(self, name: str) -> list[str]:
        get_all = getattr(self.headers, "get_all", None)
        if callable(get_all):
            return list(get_all(name) or [])
        if isinstance(self.headers, Mapping):
            low_name = name.lower()
            return [str(v) for k, v in self.headers.items() if str(k).lower() == low_name]
        return []

    def _has_disallowed_proxy_headers(self) -> bool:
        """Return True if Tailscale Funnel or RFC 7239 Forwarded headers are present."""
        return bool(
            self._all_request_headers("Tailscale-Funnel-Request")
            or self._all_request_headers("Forwarded")
        )

    def _extract_validated_forwarded_ips(
        self,
    ) -> tuple[bool, list[ipaddress.IPv4Address | ipaddress.IPv6Address]]:
        """Parse and validate ALL X-Forwarded-For and X-Real-IP headers and comma-separated entries.

        Returns `(True, ips)` if headers are absent or every entry is a valid IP with zero
        duplicates or empty entries; returns `(False, [])` on any duplicate, empty, or malformed entry.
        """
        ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        for hdr_name in ("X-Forwarded-For", "X-Real-IP"):
            hdr_vals = self._all_request_headers(hdr_name)
            if len(hdr_vals) > 1:
                return False, []
            for raw_val in hdr_vals:
                if not raw_val or not raw_val.strip():
                    return False, []
                entries = raw_val.split(",") if hdr_name == "X-Forwarded-For" else [raw_val]
                for entry in entries:
                    cand = entry.strip()
                    if not cand:
                        return False, []
                    parsed = _parse_client_ip(cand)
                    if parsed is None:
                        return False, []
                    ips.append(parsed)
        return True, ips

    def _is_local_loopback_request(self) -> bool:
        """Return True only for direct local loopback requests without remote proxy/host indicators."""
        if self._has_disallowed_proxy_headers():
            return False

        addr = getattr(self, "client_address", None)
        if not isinstance(addr, (tuple, list)) or not addr:
            return False
        if not _is_loopback_ip(addr[0]):
            return False

        fwd_ok, fwd_ips = self._extract_validated_forwarded_ips()
        if not fwd_ok:
            return False
        if any(not _is_loopback_ip(ip) for ip in fwd_ips):
            return False

        host_headers = self._all_request_headers("Host")
        if len(host_headers) > 1:
            return False
        if host_headers:
            host_hdr = host_headers[0].strip()
            if host_hdr:
                parsed_h = _parse_host_header(host_hdr)
                if parsed_h is None:
                    return False
                h_only = parsed_h[0]
                if h_only not in ("localhost", "127.0.0.1", "::1") and not _is_loopback_ip(h_only):
                    return False
        return True

    def _is_trusted_tailnet_control_request(self) -> bool:
        """Return True ONLY for fail-closed private Tailscale tailnet control requests.

        Requires ALL of the following simultaneously:
        1. Zero Tailscale Funnel (`Tailscale-Funnel-Request`) or RFC 7239 `Forwarded` headers.
        2. Explicit server opt-in (`allow_tailscale_bind=True` or non-empty `allowed_host_headers`).
        3. Single `Host` header passing `validate_host_header(...)` whose host is a valid
           `*.ts.net` hostname or Tailscale IP (`100.64.0.0/10` / `fd7a:115c:a1e0::/48`).
        4. Peer socket IP (`client_address[0]`) is loopback (local `tailscale serve`) or
           a Tailscale IP (direct tailnet bind).
        5. Every IP present in `X-Forwarded-For` or `X-Real-IP` (no duplicates, no empty/unparseable
           segments) is strictly loopback or a Tailscale IP. When peer is loopback (behind
           `tailscale serve`), at least one forwarded IP MUST be a valid Tailscale IP so a local
           reverse proxy/tunnel that strips forwarding headers cannot pass fail-open.
        """
        # 1. Fail closed immediately on Tailscale Funnel or RFC 7239 Forwarded headers.
        if self._has_disallowed_proxy_headers():
            return False

        # 2. Explicit server opt-in required (default ProxyConfig remains strictly loopback-only).
        if not (self._state.config.allow_tailscale_bind or bool(self._state.config.allowed_host_headers)):
            return False

        # 3. Single validated Tailscale Host header (`*.ts.net` or Tailscale IP).
        host_headers = self._all_request_headers("Host")
        if len(host_headers) != 1:
            return False
        if not validate_host_header(
            host_headers,
            bind_host=self._state.bind_host,
            bind_port=self._bound_port(),
            allow_tailscale_bind=self._state.config.allow_tailscale_bind,
            extra_allowed_hosts=self._state.config.allowed_host_headers,
        ):
            return False
        parsed_host = _parse_host_header(host_headers[0])
        if parsed_host is None:
            return False
        host_only = parsed_host[0]
        if not (_TS_NET_HOST_RE.fullmatch(host_only) or _is_tailscale_ip(host_only)):
            return False

        # Optional X-Forwarded-Host must not contradict the validated Host header.
        xfh_headers = self._all_request_headers("X-Forwarded-Host")
        if len(xfh_headers) > 1:
            return False
        if xfh_headers:
            parsed_xfh = _parse_host_header(xfh_headers[0])
            if parsed_xfh is None or parsed_xfh[0] != host_only:
                return False

        # 4. Valid peer socket IP (loopback for local `tailscale serve` or direct Tailscale IP).
        addr = getattr(self, "client_address", None)
        if not isinstance(addr, (tuple, list)) or not addr:
            return False
        peer_raw = str(addr[0] or "").strip()
        peer_is_loopback = _is_loopback_ip(peer_raw)
        peer_is_tailscale = _is_tailscale_ip(peer_raw)
        if not (peer_is_loopback or peer_is_tailscale):
            return False

        # 5. Validate ALL forwarded client IP headers (fail closed on duplicate/malformed/untrusted IP).
        fwd_ok, fwd_ips = self._extract_validated_forwarded_ips()
        if not fwd_ok:
            return False
        if any(not (_is_loopback_ip(ip) or _is_tailscale_ip(ip)) for ip in fwd_ips):
            return False
        if peer_is_loopback and not any(_is_tailscale_ip(ip) for ip in fwd_ips):
            return False

        return True

    def _is_trusted_control_request(self) -> bool:
        """Return True for direct local loopback or fail-closed private Tailscale tailnet requests."""
        return self._is_local_loopback_request() or self._is_trusted_tailnet_control_request()

    def _discover_browser_driver_cached(
        self,
        *,
        force_refresh: bool = False,
    ) -> LocalBrowserDriverInfo:
        """Thread-safe TTL-cached browser driver discovery with debounce on explicit refresh."""
        ttl_s = float(self._state.config.browser_driver_cache_ttl_s)
        debounce_s = min(DEFAULT_BROWSER_DRIVER_REFRESH_DEBOUNCE_S, ttl_s) if ttl_s > 0.0 else 0.0
        with self._state.browser_driver_cache_lock:
            now = time.monotonic()
            cached = self._state.browser_driver_cache_info
            if cached is not None and ttl_s > 0.0:
                if force_refresh:
                    if (now - self._state.browser_driver_cache_fetched_at) < debounce_s:
                        return cached
                elif now < self._state.browser_driver_cache_expires_at:
                    return cached
            try:
                probed = discover_local_browser_driver()
            except Exception:
                probed = LocalBrowserDriverInfo(available=False, driver_kind="none")
            done_now = time.monotonic()
            if ttl_s > 0.0:
                self._state.browser_driver_cache_info = probed
                self._state.browser_driver_cache_fetched_at = done_now
                self._state.browser_driver_cache_expires_at = done_now + ttl_s
            return probed

    def _build_browser_driver_capability(
        self,
        *,
        refresh_browser_driver: bool = False,
    ) -> tuple[bool, dict[str, Any]]:
        """Return ``(available_bool, browser_driver_dict)`` with zero local binary paths."""
        install_cmd = _DEFAULT_BROWSER_INSTALL_COMMAND
        raw_override = self._state.browser_driver_available
        val: Any = raw_override
        if callable(raw_override):
            try:
                val = raw_override()
            except Exception:
                val = False

        avail = False
        name = "None"
        version = ""
        if isinstance(val, LocalBrowserDriverInfo):
            avail = bool(val.available)
            if avail:
                name = _map_browser_driver_name(val.driver_kind)
                version = sanitize_driver_version(val.version)
        elif isinstance(val, Mapping):
            avail = bool(val.get("available", False))
            raw_name = self._scrub_activity_field(val.get("name") or "", max_length=64)
            if raw_name and _LOCAL_PATH_REDACTED_MARKER not in raw_name:
                name = raw_name
            else:
                name = "OpenCode Browse" if avail else "None"
            raw_cmd = self._scrub_activity_field(val.get("install_command") or "", max_length=120)
            if raw_cmd and _LOCAL_PATH_REDACTED_MARKER not in raw_cmd:
                install_cmd = raw_cmd
            if avail:
                version = sanitize_driver_version(val.get("version"))
        elif isinstance(val, bool) or val is not None:
            avail = bool(val)
            if avail:
                info = self._discover_browser_driver_cached(force_refresh=refresh_browser_driver)
                name = _map_browser_driver_name(info.driver_kind) if info.available else "OpenCode Browse"
                version = sanitize_driver_version(info.version) if info.available else ""
        else:
            info = self._discover_browser_driver_cached(force_refresh=refresh_browser_driver)
            avail = bool(info.available)
            if avail:
                name = _map_browser_driver_name(info.driver_kind)
                version = sanitize_driver_version(info.version)

        return avail, {
            "available": avail,
            "name": name if avail else "None",
            "version": version if avail else "",
            "install_command": install_cmd,
        }

    def _build_desktop_driver_capability(self) -> dict[str, Any]:
        can_request = bool(
            self._state.desktop_permission_request_fn is not None or sys.platform == "darwin"
        )
        provider = self._state.desktop_driver_info_provider
        raw: Mapping[str, Any] | None = None
        if provider is not None:
            try:
                candidate = provider()
                if isinstance(candidate, Mapping):
                    raw = candidate
            except Exception:
                raw = None

        need_probe = raw is None or any(
            k not in raw
            for k in ("screen_recording_granted", "accessibility_granted", "grant_target_name")
        )
        probe: dict[str, Any] | None = _probe_macos_desktop_permissions() if need_probe else None

        def _pick_bool_or_none(key: str) -> bool | None:
            if raw is not None and key in raw:
                val = raw.get(key)
                return val if isinstance(val, bool) else None
            if probe is not None:
                pval = probe.get(key)
                return pval if isinstance(pval, bool) else None
            return None

        sr_granted = _pick_bool_or_none("screen_recording_granted")
        ax_granted = _pick_bool_or_none("accessibility_granted")

        target_name = ""
        if raw is not None and "grant_target_name" in raw:
            target_name = _sanitize_grant_target_name(raw.get("grant_target_name"))
        if not target_name and probe is not None:
            target_name = _sanitize_grant_target_name(probe.get("grant_target_name"))
        if not target_name and sys.platform == "darwin":
            target_name = _detect_macos_grant_target_name() or "Python"

        if raw is not None and isinstance(raw.get("available"), bool):
            avail = raw["available"]
        elif isinstance(sr_granted, bool) and isinstance(ax_granted, bool):
            avail = bool(sr_granted and ax_granted)
        else:
            avail = False

        if raw is not None:
            clean_name = self._scrub_activity_field(raw.get("name") or "", max_length=80)
            if not clean_name or _LOCAL_PATH_REDACTED_MARKER in clean_name:
                clean_name = _DEFAULT_DESKTOP_DRIVER_NAME
            clean_hint = self._scrub_activity_field(raw.get("permissions_hint") or "", max_length=200)
            if not clean_hint or _LOCAL_PATH_REDACTED_MARKER in clean_hint:
                clean_hint = _DEFAULT_DESKTOP_PERMISSIONS_HINT
            clean_ver = sanitize_driver_version(raw.get("version"))
        else:
            clean_name = _DEFAULT_DESKTOP_DRIVER_NAME
            clean_hint = _DEFAULT_DESKTOP_PERMISSIONS_HINT
            clean_ver = ""

        out: dict[str, Any] = {
            "available": avail,
            "name": clean_name,
            "permissions_hint": clean_hint,
            "screen_recording_granted": sr_granted,
            "accessibility_granted": ax_granted,
            "grant_target_name": target_name,
            "can_request_permission": can_request,
        }
        if clean_ver:
            out["version"] = clean_ver
        return out

    def _build_gliner_learner_capability(self, *, enabled: bool = True) -> dict[str, Any]:
        is_running = bool(self._state.gliner_running or self._state.gliner_run_lock.locked())
        has_run_fn = self._state.gliner_run_fn is not None
        provider = self._state.gliner_status_provider
        raw: Any = None
        if provider is not None:
            try:
                raw = provider()
            except Exception:
                raw = None
        res = _sanitize_gliner_status(
            raw,
            has_run_fn=has_run_fn,
            is_running=is_running,
            enabled=enabled,
        )
        if res.get("installed") and (
            res.get("scheduled") or float(self._state.config.gliner_nightly_interval_s) > 0.0
        ):
            res["scheduled"] = True
        return res

    def _build_pseudonym_security_capability(self) -> dict[str, Any]:
        """Return compact metadata-only pseudonym encryption capability (never invokes Keychain CLI)."""
        return _resolve_pseudonym_security_capability(
            pseudonym_security_provider=self._state.pseudonym_security_provider,
            mirror_keystore=self._state.mirror_keystore,
            mirror_keystore_dir=self._state.mirror_keystore_dir,
        )

    @staticmethod
    def _build_ner_backends_capability() -> dict[str, bool]:
        """Detect installed optional NER backends lazily without importing heavy weights."""
        def _has_spec(module_name: str) -> bool:
            try:
                return importlib.util.find_spec(module_name) is not None
            except (ImportError, ValueError):
                return False

        return {
            "stdlib": True,
            "newmean_pii": _has_spec("newmean_pii"),
            "gliner": _has_spec("gliner"),
        }

    def _build_tee_provider_payload(self, settings: ControlCenterSettings) -> dict[str, Any]:
        """Assemble scrubbed TEE provider, trust-level, and curated catalog fields once."""
        zdr_model = self._scrub_activity_field(settings.openweight_zdr_model, max_length=128)
        tee_provider = settings.tee_provider
        tee_proxy_url = _scrub_tee_proxy_url(settings.tee_proxy_url)
        tee_trust_level = classify_tee_trust_level(tee_provider, zdr_model)
        tee_verified = tee_trust_level == "verified_e2ee_proxy"
        curated_tee_providers = {
            pid: {**meta, "models": list(meta["models"])}
            for pid, meta in CURATED_TEE_PROVIDERS.items()
        }
        recommended_model = str(
            CURATED_TEE_PROVIDERS.get(tee_provider, {}).get("default_model") or RECOMMENDED_TEE_MODEL
        )
        return {
            "tee_provider": tee_provider,
            "tee_proxy_url": tee_proxy_url,
            "tee_trust_level": tee_trust_level,
            "tee_verified": tee_verified,
            "curated_tee_providers": curated_tee_providers,
            "recommended_tee_model": recommended_model,
            "active_model": zdr_model,
        }

    def _build_capabilities_payload(
        self,
        *,
        refresh_browser_driver: bool = False,
    ) -> dict[str, Any]:
        settings = self._state.control_store.get()
        browser_avail, browser_driver = self._build_browser_driver_capability(
            refresh_browser_driver=refresh_browser_driver,
        )
        desktop_driver = self._build_desktop_driver_capability()
        gliner_learner = self._build_gliner_learner_capability(
            enabled=bool(settings.gliner_auto_learn_enabled),
        )
        pseudonym_security = self._build_pseudonym_security_capability()
        chat_url = _scrub_local_model_url(settings.local_chat_url)
        chat_model = self._scrub_activity_field(settings.local_chat_model, max_length=64)
        vision_url = _scrub_local_model_url(settings.local_vision_url)
        vision_model = self._scrub_activity_field(settings.local_vision_model, max_length=64)
        tee_info = self._build_tee_provider_payload(settings)
        zdr_model = tee_info["active_model"]
        tee_provider = tee_info["tee_provider"]
        tee_proxy_url = tee_info["tee_proxy_url"]
        tee_trust_level = tee_info["tee_trust_level"]
        zdr_tee_verified = tee_info["tee_verified"]
        curated_tee_providers = tee_info["curated_tee_providers"]
        provider_recommended_model = tee_info["recommended_tee_model"]
        cloud_model = self._scrub_activity_field(settings.default_cloud_target, max_length=64)
        model_roles = [
            {
                "id": "local_chat_sensitive",
                "title": "Local Chat & Sensitive Files",
                "scope": "local",
                "enabled": True,
                "active_model": chat_model,
                "endpoint_url": chat_url,
                "tee_verified": False,
                "zero_cloud_egress": True,
                "summary": "Handles local-only chat and STRICT personal, health, and finance files strictly on-device.",
            },
            {
                "id": "private_ai_tee",
                "title": "Private AI Model (TEE)",
                "scope": "zdr_tee",
                "enabled": bool(settings.openweight_zdr_enabled),
                "tee_provider": tee_provider,
                "tee_proxy_url": tee_proxy_url,
                "active_model": zdr_model,
                "recommended_tee_model": provider_recommended_model,
                "tee_trust_level": tee_trust_level,
                "tee_verified": zdr_tee_verified,
                "zero_cloud_egress": False,
                "summary": (
                    "Local attestation-verifying E2EE TEE proxy (prompts encrypted before leaving your device)."
                    if zdr_tee_verified
                    else (
                        "Provider-declared TEE via OpenRouter :tee (OpenRouter terminates HTTPS before forwarding)."
                        if tee_trust_level == "provider_declared_tee"
                        else "Contractual Zero-Data-Retention open-weight inference (Policy ZDR, no hardware enclave)."
                    )
                ),
            },
            {
                "id": "local_vision_ocr",
                "title": "Local Vision / OCR",
                "scope": "local",
                "enabled": bool(settings.enable_ocr_fallback or settings.local_vision_url),
                "active_model": vision_model,
                "endpoint_url": vision_url,
                "tee_verified": False,
                "zero_cloud_egress": True,
                "summary": "Reads screenshots and documents locally with 0 raw pixels sent to cloud.",
            },
            {
                "id": "auto_improve_entity_masker",
                "title": "Auto-improve Entity Masker",
                "scope": "local",
                "enabled": bool(settings.gliner_auto_learn_enabled),
                "active_model": "local-gliner",
                "installed": bool(gliner_learner.get("installed", False)),
                "scheduled": bool(gliner_learner.get("scheduled", False)),
                "learned_count": _safe_nonneg_int(gliner_learner.get("learned_count", 0)),
                "tee_verified": False,
                "zero_cloud_egress": True,
                "summary": "Local GLiNER entity masker learning new private names on-device.",
            },
            {
                "id": "frontier_agents_subagents",
                "title": "Frontier Agents & Subagents",
                "scope": "masked_cloud",
                "enabled": (not is_local_only_lockdown(settings)) and (settings.default_engine != "local_only"),
                "active_model": cloud_model,
                "tee_verified": False,
                "zero_cloud_egress": False,
                "summary": "Airlock-masked frontier reasoning and OS-sandboxed mirror coding agents.",
            },
        ]
        return {
            "live_setup_enabled": True,
            "mirrors_configured": self._state.mirrors_root is not None,
            "proposals_configured": self._state.proposals_dir is not None,
            "browser_driver_available": browser_avail,
            "reconciler_review_mode": settings.reconciler_review_mode,
            "browser_driver": browser_driver,
            "desktop_driver": desktop_driver,
            "web_search": {
                "backend": settings.web_search_backend,
                "backends": ["duckduckgo", "searxng", "brave"],
            },
            "local_models": {
                "chat_url": chat_url,
                "chat_model": chat_model,
                "vision_url": vision_url,
                "vision_model": vision_model,
            },
            "tee_provider": tee_provider,
            "tee_proxy_url": tee_proxy_url,
            "tee_trust_level": tee_trust_level,
            "tee_verified": zdr_tee_verified,
            "curated_tee_providers": curated_tee_providers,
            "recommended_tee_model": provider_recommended_model,
            "tee_models": [dict(m) for m in CURATED_ZDR_TEE_MODELS],
            "model_roles": model_roles,
            "gliner_learner": gliner_learner,
            "mirror_auto_sync_interval_s": float(self._state.config.mirror_auto_sync_interval_s),
            "ner_backends": self._build_ner_backends_capability(),
            "pseudonym_security": pseudonym_security,
        }

    def _pending_diff_counts_by_project_locked(self) -> dict[str, int]:
        if self._state.proposals_dir is None:
            return {}
        counts: dict[str, int] = {}
        try:
            store = StagedProposalStore(self._state.proposals_dir)
            store.gc_expired()
            for prop in store.list_active():
                for sf in prop.files:
                    counts[sf.project_id] = counts.get(sf.project_id, 0) + 1
        except Exception:
            return {}
        return counts

    def _pending_diff_counts_by_project(self) -> dict[str, int]:
        if self._state.proposals_dir is None:
            return {}
        with self._state.proposals_lock:
            return self._pending_diff_counts_by_project_locked()

    def _sanitize_mirror_entry(
        self,
        entry: MirrorProjectEntry,
        *,
        pending_diffs_by_project: Mapping[str, int] | None = None,
    ) -> dict[str, Any] | None:
        clean_pid = _sanitize_mirror_ident(entry.project_id)
        if not clean_pid:
            return None
        strict_files: list[str] = []
        raw_strict_reasons: dict[str, str] = {}
        state_dir = Path(entry.state_dir)
        encrypted = False
        generation = 1
        try:
            manifest = ProjectPseudonymStore.load_manifest(state_dir, entry.project_id)
            if isinstance(manifest, Mapping):
                encrypted = bool(manifest.get("encrypted", False))
                raw_gen = manifest.get("generation", 1)
                if isinstance(raw_gen, int) and not isinstance(raw_gen, bool) and raw_gen >= 1:
                    generation = raw_gen
            else:
                encrypted = self._mirror_store_is_encrypted(state_dir, entry.project_id)
        except Exception:
            encrypted = self._mirror_store_is_encrypted(state_dir, entry.project_id)
            generation = 1
        map_path = state_dir / ProjectPseudonymStore.FILENAME
        try:
            mst = os.lstat(map_path)
            if not stat.S_ISLNK(mst.st_mode) and stat.S_ISREG(mst.st_mode):
                pstore = ProjectPseudonymStore.load(state_dir, entry.project_id)
                strict_files = list(pstore.strict_excluded_files())
                raw_strict_reasons = pstore.strict_excluded_reasons()
        except Exception:
            strict_files = []
            raw_strict_reasons = {}
        strict_groups = _group_strict_paths(strict_files, reasons=raw_strict_reasons)
        flat_strict = sorted(p for items in strict_groups.values() for p in items)
        strict_reasons = {
            p: (
                raw_strict_reasons[p]
                if isinstance(raw_strict_reasons.get(p), str)
                and raw_strict_reasons[p] in VALID_SENSITIVE_REASONS
                else "sensitive_content"
            )
            for p in flat_strict
        }
        last_sync = _sanitize_iso8601_timestamp(entry.last_sync_at)
        pending_count = int((pending_diffs_by_project or {}).get(clean_pid, 0))
        locked_secret_count = max(
            _safe_nonneg_int(int(entry.blocked_files_count)),
            _count_locked_secret_files(Path(entry.source_root)),
        )
        sync_progress = self._state.get_mirror_sync_progress(clean_pid, state_dir)
        eff_status = (
            "syncing"
            if (sync_progress is not None and sync_progress.get("state") == "syncing")
            else ("ready" if last_sync else "onboarded")
        )
        return {
            "project_id": clean_pid,
            "profile": entry.profile if entry.profile in ("vault", "code") else "code",
            "mode": entry.mode if entry.mode in ("persistent", "ephemeral") else "persistent",
            "encrypted": encrypted,
            "generation": generation,
            "tracked_files": _safe_nonneg_int(int(entry.files_synced)),
            "strict_excluded_count": max(_safe_nonneg_int(int(entry.strict_excluded_count)), len(flat_strict)),
            "locked_secret_files_count": locked_secret_count,
            "strict_groups": strict_groups,
            "strict_excluded_files": flat_strict,
            "strict_reasons": strict_reasons,
            "pending_diffs": _safe_nonneg_int(pending_count),
            "last_sync_at": last_sync,
            "status": eff_status,
            "sync_progress": sync_progress,
        }

    def _list_live_mirrors(self, *, force_refresh: bool = False) -> list[dict[str, Any]]:
        if self._state.mirrors_root is None:
            return []
        ttl_s = float(self._state.config.mirrors_cache_ttl_s)
        reg_sig = _mirror_registry_signature(self._state.mirrors_root)
        now = time.monotonic()
        cached_copy: list[dict[str, Any]] | None = None
        cached_state_dirs: dict[str, Path] = {}
        with self._state.mirrors_cache_lock:
            if (
                not force_refresh
                and ttl_s > 0.0
                and reg_sig is not None
                and self._state.mirrors_cache_data is not None
                and now < self._state.mirrors_cache_expires_at
                and self._state.mirrors_cache_registry_sig == reg_sig
            ):
                cached_copy = copy.deepcopy(self._state.mirrors_cache_data)
                cached_state_dirs = dict(self._state.mirrors_cache_state_dirs)
            else:
                gen_before = self._state.mirrors_cache_generation

        if cached_copy is not None:
            for item in cached_copy:
                pid = str(item.get("project_id") or "")
                sp = self._state.get_mirror_sync_progress(pid, cached_state_dirs.get(pid))
                item["sync_progress"] = sp
                if sp is not None and sp.get("state") == "syncing":
                    item["status"] = "syncing"
                elif item.get("status") == "syncing":
                    item["status"] = "ready" if item.get("last_sync_at") else "onboarded"
            return cached_copy

        pending_counts = self._pending_diff_counts_by_project()
        with self._state.mirrors_lock:
            load_sig = _mirror_registry_signature(self._state.mirrors_root)
            reg = MirrorProjectRegistry.load_or_create(self._state.mirrors_root)
            entries = reg.list_entries()
        out: list[dict[str, Any]] = []
        state_dirs_map: dict[str, Path] = {}
        for entry in entries:
            sanitized = self._sanitize_mirror_entry(
                entry,
                pending_diffs_by_project=pending_counts,
            )
            if sanitized is not None:
                out.append(sanitized)
                if entry.state_dir:
                    state_dirs_map[str(sanitized["project_id"])] = Path(entry.state_dir)

        if ttl_s > 0.0 and load_sig is not None:
            after_sig = _mirror_registry_signature(self._state.mirrors_root)
            if after_sig == load_sig:
                with self._state.mirrors_cache_lock:
                    if self._state.mirrors_cache_generation == gen_before:
                        self._state.mirrors_cache_data = copy.deepcopy(out)
                        self._state.mirrors_cache_state_dirs = dict(state_dirs_map)
                        self._state.mirrors_cache_expires_at = time.monotonic() + ttl_s
                        self._state.mirrors_cache_registry_sig = load_sig
        return out

    def _has_live_mounted_mirrors(
        self,
        *,
        mirror_status: Mapping[str, Any] | None = None,
    ) -> bool:
        """Return True if any live Masked Mirror is mounted via status provider or registry (fail-closed)."""
        if isinstance(mirror_status, Mapping):
            if bool(mirror_status.get("project_count")) or bool(mirror_status.get("projects")):
                return True
        elif self._state.mirror_status_provider is not None:
            try:
                raw_ms = self._state.mirror_status_provider()
                sanitized_ms = _sanitize_mirror_status(raw_ms)
                if sanitized_ms and (
                    bool(sanitized_ms.get("project_count")) or bool(sanitized_ms.get("projects"))
                ):
                    return True
            except Exception:
                return True
        if self._state.mirrors_root is not None:
            try:
                if self._list_live_mirrors():
                    return True
            except Exception:
                return True
        return False

    @staticmethod
    def _parse_optional_bool_query(
        qs: Mapping[str, list[str]],
        name: str,
        *,
        error_code: str,
    ) -> bool:
        vals = qs.get(name)
        if not vals:
            return False
        if len(vals) != 1:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                error_code,
                f"Duplicate {name!r} query parameters are not permitted.",
            )
        raw = vals[0].strip().lower()
        if raw in ("1", "true", "yes"):
            return True
        if raw in ("0", "false", "no"):
            return False
        raise _HttpRequestError(
            400,
            "invalid_request_error",
            error_code,
            f"Query parameter {name!r} must be a boolean ('1'/'0' or 'true'/'false').",
        )

    @staticmethod
    def _parse_optional_int_query(
        qs: Mapping[str, list[str]],
        name: str,
        *,
        default: int,
        lo: int,
        hi: int,
        error_code: str,
    ) -> int:
        vals = qs.get(name)
        if not vals:
            return default
        if len(vals) != 1:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                error_code,
                f"Duplicate {name!r} query parameters are not permitted.",
            )
        parsed_val = _parse_bounded_ascii_uint(vals[0].strip(), max_digits=MAX_UINT_DIGITS)
        if parsed_val is None or parsed_val < lo or parsed_val > hi:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                error_code,
                f"Query parameter {name!r} must be an integer between {lo} and {hi}.",
            )
        return parsed_val

    def _build_control_state_payload(
        self,
        *,
        entries: Sequence[Mapping[str, Any]] | None = None,
        analytics: Mapping[str, Any] | None = None,
        slim: bool = False,
        include_analytics: bool = True,
        include_shield_events: bool = True,
    ) -> dict[str, Any]:
        if slim:
            include_analytics = False
            include_shield_events = False
        if analytics is not None:
            eff_analytics: Mapping[str, Any] = analytics
        else:
            eff_entries = (
                list(entries)
                if entries is not None
                else self._state.ledger.recent(limit=MAX_RECENT_LIMIT)
            )
            eff_analytics = compute_dashboard_analytics(
                eff_entries,
                max_events=len(eff_entries) if (include_analytics and eff_entries) else 1,
            )
        settings = self._state.control_store.get()
        shadow_summary: dict[str, Any] | None = None
        if self._state.shadow_ab_summary_provider is not None:
            try:
                raw_sh = self._state.shadow_ab_summary_provider()
                if isinstance(raw_sh, Mapping):
                    shadow_summary = dict(raw_sh)
            except Exception:
                shadow_summary = None
        live_mirrors: list[dict[str, Any]] | None = None
        if self._state.mirrors_root is not None and (
            self._state.strict_excluded_files_provider is None
            or self._state.mirror_status_provider is None
        ):
            try:
                live_mirrors = self._list_live_mirrors()
            except Exception:
                live_mirrors = None

        strict_excluded_files: list[str] = []
        if self._state.strict_excluded_files_provider is not None:
            try:
                raw_strict_files = self._state.strict_excluded_files_provider()
                if isinstance(raw_strict_files, Sequence) and not isinstance(raw_strict_files, (str, bytes, bytearray)):
                    seen_sf: set[str] = set()
                    for raw_item in raw_strict_files:
                        if not isinstance(raw_item, str):
                            continue
                        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_item):
                            continue
                        cleaned_sf = raw_item.strip()
                        if (
                            not cleaned_sf
                            or len(cleaned_sf) > 260
                            or cleaned_sf.startswith(("/", "\\", "~"))
                            or re.match(r"^[A-Za-z]:", cleaned_sf)
                        ):
                            continue
                        parts_sf = [p for p in cleaned_sf.replace("\\", "/").split("/") if p not in ("", ".")]
                        if not parts_sf or any(p == ".." for p in parts_sf) or parts_sf[0].lower() == ".git":
                            continue
                        norm_sf = "/".join(parts_sf)
                        if norm_sf not in seen_sf:
                            seen_sf.add(norm_sf)
                            strict_excluded_files.append(norm_sf)
                            if len(strict_excluded_files) >= 2000:
                                break
                    strict_excluded_files.sort()
            except Exception:
                strict_excluded_files = []
        elif self._state.mirrors_root is not None and live_mirrors is not None:
            seen_live: set[str] = set()
            for m in live_mirrors:
                for rel in m.get("strict_excluded_files") or ():
                    if rel not in seen_live and len(seen_live) < 2000:
                        seen_live.add(rel)
            strict_excluded_files = sorted(seen_live)
        mirror_status: dict[str, Any] | None = None
        if self._state.mirror_status_provider is not None:
            try:
                raw_ms = self._state.mirror_status_provider()
                mirror_status = _sanitize_mirror_status(raw_ms)
                if mirror_status is None:
                    mirror_status = {"projects": [], "last_sync_at": "", "project_count": 0}
            except Exception:
                mirror_status = {"projects": [], "last_sync_at": "", "project_count": 0}
        elif self._state.mirrors_root is not None:
            if live_mirrors is not None:
                mirror_status = _sanitize_mirror_status(
                    [
                        {
                            "name": m["project_id"],
                            "project_id": m["project_id"],
                            "profile": m["profile"],
                            "mode": m["mode"],
                            "status": m["status"],
                            "files": m["tracked_files"],
                            "strict_excluded_count": m["strict_excluded_count"],
                            "blocked_files_count": m["locked_secret_files_count"],
                            "last_sync_at": m["last_sync_at"],
                            "sync_progress": m.get("sync_progress"),
                        }
                        for m in live_mirrors
                    ]
                )
            else:
                mirror_status = {"projects": [], "last_sync_at": "", "project_count": 0}
        if isinstance(mirror_status, dict) and isinstance(mirror_status.get("projects"), list):
            live_bg_progress: dict[str, dict[str, Any]] = {}
            with self._state.mirror_bg_lock:
                for bg_pid, bg_fut in self._state.mirror_bg_active.items():
                    if bg_fut is not None and not bg_fut.done():
                        live_p = self._state.mirror_bg_progress.get(bg_pid)
                        if live_p is not None:
                            clean_live = _sanitize_mirror_sync_progress(live_p)
                            if clean_live is not None:
                                live_bg_progress[bg_pid] = clean_live
            if live_bg_progress:
                for proj in mirror_status["projects"]:
                    if not isinstance(proj, dict):
                        continue
                    proj_pid = str(proj.get("project_id") or proj.get("name") or "")
                    live_sp = live_bg_progress.get(proj_pid)
                    if live_sp is not None:
                        proj["sync_progress"] = live_sp
                        if live_sp.get("state") == "syncing":
                            proj["status"] = "syncing"
        trusted_control = self._is_trusted_control_request()
        if not trusted_control:
            # Never leak project names, filenames, or paths on untrusted / Funnel responses.
            strict_excluded_files = []
            if isinstance(mirror_status, Mapping):
                syncing_count = sum(
                    1
                    for p in (mirror_status.get("projects") or ())
                    if isinstance(p, Mapping)
                    and (
                        p.get("status") == "syncing"
                        or (
                            isinstance(p.get("sync_progress"), Mapping)
                            and p["sync_progress"].get("state") == "syncing"
                        )
                    )
                )
                mirror_status = {
                    "projects": [],
                    "last_sync_at": str(mirror_status.get("last_sync_at") or ""),
                    "project_count": _safe_nonneg_int(mirror_status.get("project_count", 0)),
                    "syncing_count": syncing_count,
                }
        recs = compute_recommendations(
            eff_analytics,
            settings,
            health_status=self._state.last_model_health or None,
            shadow_summary=shadow_summary,
        )
        has_live_mirrors = self._has_live_mounted_mirrors(mirror_status=mirror_status)
        lane_status = validate_execution_lane(
            settings,
            has_mounted_mirror=has_live_mirrors,
        ).to_dict()
        tee_info = self._build_tee_provider_payload(settings)
        model_health_payload = (
            dict(self._state.last_model_health)
            if trusted_control
            else _sanitize_model_health_for_untrusted(self._state.last_model_health)
        )
        payload: dict[str, Any] = {
            "schema_version": CONTROL_CENTER_SCHEMA_VERSION,
            "settings": settings.to_dict(),
            "tee_provider": tee_info["tee_provider"],
            "tee_proxy_url": tee_info["tee_proxy_url"],
            "tee_trust_level": tee_info["tee_trust_level"],
            "tee_verified": tee_info["tee_verified"],
            "curated_tee_providers": tee_info["curated_tee_providers"],
            "hard_locked_entities": list(HARD_LOCKED_STRIP_ENTITIES),
            "tunable_entities": list(TUNABLE_ENTITY_LABELS),
            "locked_invariants": list(LOCKED_SAFETY_INVARIANTS),
            "execution_lanes": list(EXECUTION_LANES),
            "execution_lane_status": lane_status,
            "sensitive_system_apps_blocklist": sorted(SENSITIVE_SYSTEM_APPS_BLOCKLIST),
            "advisor": build_privacy_advisor_payload(settings),
            "recommendations": recs,
            "models_catalog": dict(self._state.models_catalog),
            "model_health": model_health_payload,
            "history_count": self._state.control_store.history_count(),
            "shadow_ab_summary": shadow_summary,
            "strict_excluded_files": strict_excluded_files,
            "mirror_status": mirror_status,
            "capabilities": self._build_capabilities_payload(),
        }
        if not slim:
            payload["cloud_retention"] = self._build_cloud_retention_payload(
                settings,
                trusted=trusted_control,
            )
        if include_analytics:
            payload["analytics"] = eff_analytics
        if include_shield_events:
            include_originals = (
                self._state.expose_local_shield_originals or self._is_local_loopback_request()
            )
            raw_shield_events = self._state.shield_event_log.snapshot(
                limit=DEFAULT_SHIELD_RING_MAX_EVENTS
            )
            if include_originals:
                shield_events_out = raw_shield_events
            else:
                shield_events_out = []
                for ev in raw_shield_events:
                    ev_copy = dict(ev)
                    raw_items = ev.get("hidden_items") or ()
                    ev_copy["hidden_items"] = [
                        {
                            "label": item.get("label", ""),
                            "placeholder": item.get("placeholder", ""),
                            "action": item.get("action", "masked"),
                        }
                        for item in raw_items
                        if isinstance(item, Mapping)
                    ]
                    shield_events_out.append(ev_copy)
            payload["shield_events"] = shield_events_out
        return payload

    def _extract_activity_tool_call(
        self,
        sh: Mapping[str, Any],
    ) -> tuple[dict[str, Any], str, str] | None:
        """Extract and sanitize a Safe Tool call record from a shield event mapping, or return None."""
        raw_prod = str(sh.get("product") or "").strip().lower()
        raw_kind = str(sh.get("kind") or "").strip().lower()
        raw_tool_field = sh.get("tool_name") or sh.get("tool") or ""
        raw_summary = str(sh.get("summary") or "").strip()
        summary_match = _MCP_TOOL_SUMMARY_RE.match(raw_summary)

        explicit_tool_event = raw_prod == "safe_tool" or raw_kind == "tool_call" or bool(str(raw_tool_field).strip())
        summary_tool_name = ""
        summary_body = raw_summary
        if summary_match:
            cand = summary_match.group(1).strip().lower()
            if cand in _SAFE_TOOL_CALL_NAMES:
                summary_tool_name = cand
                summary_body = summary_match.group(2).strip()

        if not explicit_tool_event and not summary_tool_name:
            return None

        raw_tname = str(raw_tool_field or summary_tool_name).strip().lower()
        if raw_tname in _SAFE_TOOL_CALL_NAMES:
            tool_name = raw_tname
        elif explicit_tool_event:
            scrubbed_tn = self._scrub_activity_field(raw_tname, max_length=48).lower()
            tool_name = (
                scrubbed_tn
                if scrubbed_tn and _LOCAL_PATH_REDACTED_MARKER.lower() not in scrubbed_tn
                else "unknown"
            )
        else:
            return None

        raw_status = str(sh.get("status") or "").strip().lower()
        raw_blocked = sh.get("blocked")
        blocked_leak = bool(sh.get("blocked_leak"))
        if raw_status in ("ok", "blocked", "error"):
            status = raw_status
        elif raw_status == "blocked_leak" or blocked_leak or raw_blocked is True:
            status = "blocked"
        elif raw_status == "failed":
            status = "error"
        else:
            sub_m = _SUBAGENT_STATUS_RE.search(raw_summary)
            if sub_m:
                st_tok = sub_m.group(1).lower()
                status = "blocked" if st_tok in ("blocked", "blocked_leak") else ("error" if st_tok in ("error", "failed") else "ok")
            else:
                low_body = summary_body.lower()
                if low_body.startswith("blocked ") or low_body.startswith("paused "):
                    status = "blocked"
                elif low_body.startswith("rejected ") or low_body.startswith("timed out "):
                    status = "error"
                else:
                    status = "ok"

        blocked = raw_blocked if isinstance(raw_blocked, bool) else (blocked_leak or status == "blocked")

        raw_model = sh.get("model_used")
        if not isinstance(raw_model, str) or not raw_model.strip():
            cand_m = str(sh.get("model") or "").strip()
            raw_model = "" if cand_m == "ai-privacy-kit-mcp" else cand_m
        model_used = self._scrub_activity_field(raw_model, max_length=64)
        if _LOCAL_PATH_REDACTED_MARKER in model_used:
            model_used = ""

        raw_kept = sh.get("kept_local_summary")
        if isinstance(raw_kept, str) and raw_kept.strip():
            kept_local_summary = self._scrub_activity_field(raw_kept, max_length=240)
        elif tool_name == "spawn_subagent" and _SUBAGENT_STATUS_RE.search(summary_body):
            sub_model = model_used or "inherit"
            if status == "ok":
                kept_local_summary = f"Ran read-only subagent ({sub_model}) on masked mirror"
            elif blocked_leak:
                kept_local_summary = "Blocked spawn_subagent locally by outbound privacy leak guard"
            elif status == "blocked":
                kept_local_summary = "Blocked spawn_subagent locally by privacy policy"
            else:
                kept_local_summary = "Rejected spawn_subagent locally due to invalid parameters or tool error"
        else:
            kept_local_summary = self._scrub_activity_field(summary_body or raw_summary, max_length=240)

        raw_counts: Mapping[str, Any] | None = None
        if isinstance(sh.get("hidden_counts"), Mapping):
            raw_counts = sh.get("hidden_counts")
        elif isinstance(sh.get("entities_masked_counts"), Mapping):
            raw_counts = sh.get("entities_masked_counts")
        else:
            derived: dict[str, int] = {}
            for hi in sh.get("hidden_items") or ():
                if isinstance(hi, Mapping):
                    lbl = hi.get("label")
                    if isinstance(lbl, str) and lbl.strip():
                        derived[lbl] = derived.get(lbl, 0) + 1
            raw_counts = derived
        hidden_counts = self._sanitize_activity_count_map(raw_counts)

        tc_ts = self._scrub_activity_field(sh.get("timestamp") or "", max_length=40)
        bytes_out = _safe_nonneg_int(sh.get("bytes_outbound", 0))

        ev_id = sanitize_audit_text(str(sh.get("event_id") or ""), max_length=64)
        raw_sid = sanitize_audit_text(str(sh.get("session_id") or ""), max_length=128)
        if not raw_sid and ev_id:
            ev_m = _TC_EVENT_ID_RE.fullmatch(ev_id)
            if ev_m:
                raw_sid = ev_m.group(1)
        clean_sid = self._scrub_warning(raw_sid) if raw_sid else ""
        tc_trace_id = sanitize_audit_text(str(sh.get("trace_id") or ev_id), max_length=64)

        record: dict[str, Any] = {
            "timestamp": tc_ts,
            "tool_name": tool_name,
            "status": status,
            "kept_local_summary": kept_local_summary,
            "hidden_counts": hidden_counts,
            "bytes_outbound": bytes_out,
            "blocked": blocked,
            "model_used": model_used,
        }
        return record, clean_sid, tc_trace_id

    @staticmethod
    def _sanitize_activity_hidden_items(
        raw_items: Any,
        *,
        include_originals: bool,
        max_items: int = MAX_HIDDEN_ITEMS_PER_EVENT,
    ) -> list[dict[str, Any]]:
        """Normalize revealable shield hidden_items with strict bounds and expose_originals gating."""
        if not isinstance(raw_items, Sequence) or isinstance(raw_items, (str, bytes, bytearray)):
            return []
        out: list[dict[str, Any]] = []
        for hi in raw_items:
            if len(out) >= max_items:
                break
            if not isinstance(hi, Mapping):
                continue
            item: dict[str, Any] = {
                "label": str(hi.get("label") or ""),
                "placeholder": str(hi.get("placeholder") or ""),
                "action": "stripped" if str(hi.get("action") or "masked").lower() == "stripped" else "masked",
            }
            if include_originals and isinstance(hi.get("original"), str):
                item["original"] = hi["original"]
            out.append(item)
        return out

    def _build_activity_threads(
        self,
        raw_entries: Sequence[Mapping[str, Any]],
        recent_events: Sequence[Mapping[str, Any]],
        shield_events: Sequence[Mapping[str, Any]],
        *,
        include_originals: bool | None = None,
    ) -> list[dict[str, Any]]:
        """Group audit records and local shield events into newest-first per-thread summaries."""
        expose_originals = (
            include_originals
            if include_originals is not None
            else (self._state.expose_local_shield_originals or self._is_local_loopback_request())
        )
        trace_to_session: dict[str, str] = {}
        for raw_entry in raw_entries:
            if not isinstance(raw_entry, Mapping):
                continue
            tid = sanitize_audit_text(
                str(raw_entry.get("trace_id") or raw_entry.get("request_id") or ""),
                max_length=64,
            )
            sid = _extract_audit_session_id(raw_entry)
            if tid and sid:
                trace_to_session[tid] = sid

        shield_by_event_id: dict[str, list[dict[str, Any]]] = {}
        for sh in shield_events:
            if not isinstance(sh, Mapping):
                continue
            ev_id = sanitize_audit_text(str(sh.get("event_id") or ""), max_length=64)
            shield_by_event_id.setdefault(ev_id, []).append(dict(sh))

        consumed_shield_ids: set[str] = set()
        consumed_tool_call_indices: set[int] = set()
        buckets: dict[str, dict[str, Any]] = {}

        def _ensure_bucket(tkey: str) -> dict[str, Any]:
            b = buckets.get(tkey)
            if b is None:
                b = {
                    "thread_key": tkey,
                    "started_at": "",
                    "last_at": "",
                    "request_count": 0,
                    "total_bytes_outbound": 0,
                    "total_items_protected": 0,
                    "private_messages_filtered": 0,
                    "table_rows_kept_local": 0,
                    "tool_calls_total": 0,
                    "tool_calls_restored": 0,
                    "tool_calls_kept_masked": 0,
                    "tool_sink_decisions": {},
                    "images_processed_local": 0,
                    "tool_decisions": [],
                    "kept_local_turns": 0,
                    "sent_turns": 0,
                    "blocked_turns": 0,
                    "permanently_removed": {},
                    "reversibly_masked": {},
                    "permanently_removed_counts": {},
                    "reversibly_masked_counts": {},
                    "models": [],
                    "products": [],
                    "sensitivities": [],
                    "verdicts": [],
                    "leak_guard_passed": True,
                    "events": [],
                    "tool_calls": [],
                    "_latest_summary": "",
                    "_latest_product": "",
                }
                buckets[tkey] = b
            return b

        def _merge_event_into_bucket(
            tkey: str,
            event_record: dict[str, Any],
            perm_counts: Mapping[str, int],
            rev_counts: Mapping[str, int],
            *,
            items_protected: int,
            bytes_outbound: int,
            private_messages_filtered: int,
            table_rows_kept_local: int,
            model: str,
            verdict: str,
            sensitivity: str,
            leak_ok: bool,
            timestamp: str,
            summary: str,
            product: str,
        ) -> None:
            b = _ensure_bucket(tkey)
            b["request_count"] += 1
            b["total_bytes_outbound"] += bytes_outbound
            b["total_items_protected"] += items_protected
            b["private_messages_filtered"] += private_messages_filtered
            b["table_rows_kept_local"] += table_rows_kept_local
            b["tool_calls_total"] += _safe_nonneg_int(event_record.get("tool_calls_total", 0))
            b["tool_calls_restored"] += _safe_nonneg_int(event_record.get("tool_calls_restored", 0))
            b["tool_calls_kept_masked"] += _safe_nonneg_int(event_record.get("tool_calls_kept_masked", 0))
            b["images_processed_local"] += _safe_nonneg_int(event_record.get("images_processed_local", 0))
            for dec_k, dec_v in sanitize_tool_sink_decisions(event_record.get("tool_sink_decisions")).items():
                b["tool_sink_decisions"][dec_k] = b["tool_sink_decisions"].get(dec_k, 0) + dec_v
            ev_tool_decs = sanitize_tool_decisions(event_record.get("tool_decisions"))
            if ev_tool_decs:
                b["tool_decisions"].extend(ev_tool_decs)
            if verdict == "blocked":
                b["blocked_turns"] += 1
            elif verdict in ("kept_local", "schema_sql"):
                b["kept_local_turns"] += 1
            elif verdict == "airlock_cloud" or (verdict != "error" and bytes_outbound > 0):
                b["sent_turns"] += 1
            for k, v in perm_counts.items():
                if v > 0:
                    if k in b["permanently_removed"]:
                        b["permanently_removed"][k] += v
                    elif len(b["permanently_removed"]) < _MAX_ACTIVITY_ENTITY_LABELS:
                        b["permanently_removed"][k] = v
            for k, v in rev_counts.items():
                if v > 0:
                    if k in b["reversibly_masked"]:
                        b["reversibly_masked"][k] += v
                    elif len(b["reversibly_masked"]) < _MAX_ACTIVITY_ENTITY_LABELS:
                        b["reversibly_masked"][k] = v
            if model and model not in b["models"]:
                b["models"].append(model)
            if product and product not in b["products"]:
                b["products"].append(product)
            if sensitivity and sensitivity != "unknown" and sensitivity not in b["sensitivities"]:
                b["sensitivities"].append(sensitivity)
            if verdict and verdict not in b["verdicts"]:
                b["verdicts"].append(verdict)
            if not leak_ok:
                b["leak_guard_passed"] = False
            if timestamp:
                if not b["started_at"] or timestamp < b["started_at"]:
                    b["started_at"] = timestamp
                if not b["last_at"] or timestamp >= b["last_at"]:
                    b["last_at"] = timestamp
                    if summary:
                        b["_latest_summary"] = summary
                    if product:
                        b["_latest_product"] = product
            elif summary and not b["_latest_summary"]:
                b["_latest_summary"] = summary
            b["events"].append(event_record)

        # Iterate audit events oldest -> newest so per-thread `events` stay chronological.
        for idx, ev in enumerate(reversed(recent_events)):
            if not isinstance(ev, Mapping):
                continue
            tid = sanitize_audit_text(str(ev.get("trace_id") or ""), max_length=64)
            sid = trace_to_session.get(tid, "")
            clean_sid = self._scrub_warning(sid) if sid else ""
            raw_tkey = clean_sid or tid or f"req_{idx}"
            tkey = self._scrub_warning(raw_tkey) or f"req_{idx}"

            matched_shields = shield_by_event_id.get(tid, []) if tid else []
            if matched_shields and tid:
                consumed_shield_ids.add(tid)
            hidden_items: list[dict[str, Any]] = []
            event_tool_decisions: list[dict[str, Any]] = sanitize_tool_decisions(ev.get("tool_decisions"))
            shield_images_local = 0
            for sh in matched_shields:
                if len(hidden_items) < MAX_HIDDEN_ITEMS_PER_EVENT:
                    remaining = MAX_HIDDEN_ITEMS_PER_EVENT - len(hidden_items)
                    hidden_items.extend(
                        self._sanitize_activity_hidden_items(
                            sh.get("hidden_items") or (),
                            include_originals=expose_originals,
                            max_items=remaining,
                        )
                    )
                if not event_tool_decisions:
                    sh_decs = sanitize_tool_decisions(sh.get("tool_decisions"))
                    if sh_decs:
                        event_tool_decisions.extend(sh_decs)
                shield_images_local = max(
                    shield_images_local,
                    _safe_nonneg_int(sh.get("images_processed_local", 0)),
                )

            ts = sanitize_audit_text(str(ev.get("timestamp") or ""), max_length=40)
            model = self._scrub_activity_field(ev.get("selected_model") or "", max_length=64)
            verdict = sanitize_audit_text(str(ev.get("verdict") or "unknown"), max_length=32)
            product = self._scrub_activity_field(ev.get("product") or "", max_length=32)
            sensitivity = _normalize_activity_sensitivity(ev.get("sensitivity"))
            bytes_out = _safe_nonneg_int(ev.get("bytes_outbound", 0))
            private_msgs_filtered = _safe_nonneg_int(ev.get("private_messages_filtered", 0))
            table_rows_local = _safe_nonneg_int(ev.get("table_rows_kept_local", 0))
            tool_calls_total = _safe_nonneg_int(ev.get("tool_calls_total", 0)) or len(event_tool_decisions)
            tool_calls_restored = _safe_nonneg_int(ev.get("tool_calls_restored", 0))
            tool_calls_kept_masked = _safe_nonneg_int(ev.get("tool_calls_kept_masked", 0))
            tool_sink_decisions = sanitize_tool_sink_decisions(ev.get("tool_sink_decisions"))
            images_local = max(_safe_nonneg_int(ev.get("images_processed_local", 0)), shield_images_local)
            perm_map = self._sanitize_activity_count_map(ev.get("permanently_removed"))
            rev_map = self._sanitize_activity_count_map(ev.get("reversibly_masked"))
            items_prot = _safe_nonneg_int(ev.get("items_protected", 0))
            leak_ok = bool(ev.get("leak_guard_passed", True))
            clean_summary = self._scrub_activity_field(ev.get("summary") or "", max_length=240)

            event_record: dict[str, Any] = {
                "trace_id": tid,
                "session_id": clean_sid or None,
                "timestamp": ts,
                "verdict": verdict,
                "status": sanitize_audit_text(str(ev.get("status") or "unknown"), max_length=40),
                "tier": sanitize_audit_text(str(ev.get("tier") or "unknown"), max_length=40),
                "preset": sanitize_audit_text(str(ev.get("preset") or "unknown"), max_length=32),
                "sensitivity": sensitivity,
                "product": product,
                "model": model,
                "selected_model": model,
                "bytes_outbound": bytes_out,
                "private_messages_filtered": private_msgs_filtered,
                "table_rows_kept_local": table_rows_local,
                "tool_calls_total": tool_calls_total,
                "tool_calls_restored": tool_calls_restored,
                "tool_calls_kept_masked": tool_calls_kept_masked,
                "tool_sink_decisions": tool_sink_decisions,
                "images_processed_local": images_local,
                "tool_decisions": event_tool_decisions,
                "items_protected": items_prot,
                "permanently_removed": perm_map,
                "reversibly_masked": rev_map,
                "leak_guard_passed": leak_ok,
                "summary": clean_summary,
                "hidden_items": hidden_items,
            }
            _merge_event_into_bucket(
                tkey,
                event_record,
                perm_map,
                rev_map,
                items_protected=items_prot,
                bytes_outbound=bytes_out,
                private_messages_filtered=private_msgs_filtered,
                table_rows_kept_local=table_rows_local,
                model=model,
                verdict=verdict,
                sensitivity=sensitivity,
                leak_ok=leak_ok,
                timestamp=ts,
                summary=clean_summary,
                product=product,
            )

        # Attach Safe Tool calls to matching audit threads by session_id -> trace_id -> time window.
        chronological_shields = list(reversed(shield_events))
        audit_bucket_windows: list[tuple[str, datetime, datetime]] = []
        for bk, bval in buckets.items():
            s_dt = _parse_activity_iso_dt(bval.get("started_at"))
            e_dt = _parse_activity_iso_dt(bval.get("last_at"))
            if s_dt is not None and e_dt is not None:
                audit_bucket_windows.append((bk, min(s_dt, e_dt), max(s_dt, e_dt)))
            elif s_dt is not None:
                audit_bucket_windows.append((bk, s_dt, s_dt))
            elif e_dt is not None:
                audit_bucket_windows.append((bk, e_dt, e_dt))

        def _match_bucket_by_time_window(ts_raw: str) -> str | None:
            if not audit_bucket_windows:
                return None
            tc_dt = _parse_activity_iso_dt(ts_raw)
            if tc_dt is None:
                return None
            best_key: str | None = None
            best_dist: float | None = None
            for bk, w_start, w_end in audit_bucket_windows:
                if w_start <= tc_dt <= w_end:
                    dist = 0.0
                elif tc_dt < w_start:
                    dist = (w_start - tc_dt).total_seconds()
                else:
                    dist = (tc_dt - w_end).total_seconds()
                if dist <= _TOOL_CALL_TIME_WINDOW_SECONDS:
                    if best_dist is None or dist < best_dist:
                        best_dist = dist
                        best_key = bk
            return best_key

        def _merge_tool_call_into_bucket(
            bucket: dict[str, Any],
            sh: Mapping[str, Any],
            tc_rec: dict[str, Any],
            tc_trace_id: str,
            ev_id: str,
        ) -> None:
            raw_hi = sh.get("hidden_items") or ()
            sanitized_hi = self._sanitize_activity_hidden_items(
                raw_hi,
                include_originals=expose_originals,
                max_items=MAX_HIDDEN_ITEMS_PER_EVENT,
            )
            raw_item_perm: dict[str, int] = {}
            raw_item_rev: dict[str, int] = {}
            for hi in sanitized_hi:
                lbl = hi.get("label")
                if not isinstance(lbl, str) or not lbl.strip():
                    continue
                if hi.get("action") == "stripped":
                    raw_item_perm[lbl] = raw_item_perm.get(lbl, 0) + 1
                else:
                    raw_item_rev[lbl] = raw_item_rev.get(lbl, 0) + 1
            perm_delta = self._sanitize_activity_count_map(raw_item_perm)
            rev_delta = self._sanitize_activity_count_map(raw_item_rev)
            tc_counts = self._sanitize_activity_count_map(tc_rec.get("hidden_counts"))
            for lbl, cnt in tc_counts.items():
                accounted = perm_delta.get(lbl, 0) + rev_delta.get(lbl, 0)
                excess = cnt - accounted
                if excess <= 0:
                    continue
                if lbl in _PERMANENT_EXTRA_ENTITY_LABELS or lbl.endswith("_REDACTED"):
                    perm_delta[lbl] = perm_delta.get(lbl, 0) + excess
                else:
                    rev_delta[lbl] = rev_delta.get(lbl, 0) + excess
            perm_delta = self._sanitize_activity_count_map(perm_delta)
            rev_delta = self._sanitize_activity_count_map(rev_delta)

            for k, v in perm_delta.items():
                if v > 0:
                    if k in bucket["permanently_removed"]:
                        bucket["permanently_removed"][k] += v
                    elif len(bucket["permanently_removed"]) < _MAX_ACTIVITY_ENTITY_LABELS:
                        bucket["permanently_removed"][k] = v
            for k, v in rev_delta.items():
                if v > 0:
                    if k in bucket["reversibly_masked"]:
                        bucket["reversibly_masked"][k] += v
                    elif len(bucket["reversibly_masked"]) < _MAX_ACTIVITY_ENTITY_LABELS:
                        bucket["reversibly_masked"][k] = v
            bucket["total_items_protected"] += sum(perm_delta.values()) + sum(rev_delta.values())

            if sanitized_hi and bucket["events"]:
                target_ev: dict[str, Any] | None = None
                for candidate in bucket["events"]:
                    c_tid = str(candidate.get("trace_id") or "")
                    if c_tid and (c_tid == tc_trace_id or (ev_id and c_tid == ev_id)):
                        target_ev = candidate
                        break
                if target_ev is None:
                    tc_dt = _parse_activity_iso_dt(tc_rec.get("timestamp"))
                    if tc_dt is not None:
                        best_dist: float | None = None
                        for candidate in bucket["events"]:
                            c_dt = _parse_activity_iso_dt(candidate.get("timestamp"))
                            if c_dt is None:
                                continue
                            dist = abs((tc_dt - c_dt).total_seconds())
                            if best_dist is None or dist < best_dist:
                                best_dist = dist
                                target_ev = candidate
                if target_ev is None:
                    target_ev = bucket["events"][-1]
                ev_items = target_ev.setdefault("hidden_items", [])
                seen_items = {
                    (
                        str(it.get("label") or ""),
                        str(it.get("original") or ""),
                        str(it.get("placeholder") or ""),
                        str(it.get("action") or "masked"),
                    )
                    for it in ev_items
                    if isinstance(it, Mapping)
                }
                for hi in sanitized_hi:
                    if len(ev_items) >= MAX_HIDDEN_ITEMS_PER_EVENT:
                        break
                    sig = (
                        str(hi.get("label") or ""),
                        str(hi.get("original") or ""),
                        str(hi.get("placeholder") or ""),
                        str(hi.get("action") or "masked"),
                    )
                    if sig not in seen_items:
                        seen_items.add(sig)
                        ev_items.append(hi)

            if tc_rec.get("blocked") or bool(sh.get("blocked_leak")):
                bucket["leak_guard_passed"] = False

        extracted_tool_calls_by_idx: dict[int, tuple[dict[str, Any], str]] = {}
        for idx, sh in enumerate(chronological_shields):
            if not isinstance(sh, Mapping):
                continue
            extracted = self._extract_activity_tool_call(sh)
            if extracted is None:
                continue
            tc_rec, tc_sid, tc_trace_id = extracted
            ev_id = sanitize_audit_text(str(sh.get("event_id") or ""), max_length=64)
            target_key: str | None = None
            if tc_sid and tc_sid in buckets:
                target_key = tc_sid
            elif tc_trace_id and tc_trace_id in trace_to_session and trace_to_session[tc_trace_id] in buckets:
                target_key = trace_to_session[tc_trace_id]
            elif tc_trace_id and tc_trace_id in buckets:
                target_key = tc_trace_id
            elif ev_id and ev_id in trace_to_session and trace_to_session[ev_id] in buckets:
                target_key = trace_to_session[ev_id]
            elif ev_id and ev_id in buckets:
                target_key = ev_id
            elif not tc_sid or tc_sid.startswith("mcp_"):
                target_key = _match_bucket_by_time_window(tc_rec["timestamp"])

            if target_key is not None and target_key in buckets:
                buckets[target_key]["tool_calls"].append(tc_rec)
                _merge_tool_call_into_bucket(
                    buckets[target_key],
                    sh,
                    tc_rec,
                    tc_trace_id,
                    ev_id,
                )
                consumed_tool_call_indices.add(idx)
            else:
                extracted_tool_calls_by_idx[idx] = (tc_rec, tc_sid)

        # Include standalone shield events that have no corresponding audit ledger entry.
        for idx, sh in enumerate(chronological_shields):
            if not isinstance(sh, Mapping):
                continue
            if idx in consumed_tool_call_indices:
                continue
            ev_id = sanitize_audit_text(str(sh.get("event_id") or ""), max_length=64)
            if ev_id and ev_id in consumed_shield_ids:
                continue
            tc_pair = extracted_tool_calls_by_idx.get(idx)
            sid = sanitize_audit_text(str(sh.get("session_id") or ""), max_length=128)
            if not sid and tc_pair is not None:
                sid = tc_pair[1]
            clean_sid = self._scrub_warning(sid) if sid else ""
            raw_tkey = clean_sid or ev_id or f"shield_{idx}"
            tkey = self._scrub_warning(raw_tkey) or f"shield_{idx}"

            hidden_items = self._sanitize_activity_hidden_items(
                sh.get("hidden_items") or (),
                include_originals=expose_originals,
                max_items=MAX_HIDDEN_ITEMS_PER_EVENT,
            )
            raw_perm_counts: dict[str, int] = {}
            raw_rev_counts: dict[str, int] = {}
            for hi in hidden_items:
                raw_lbl = hi.get("label")
                if not isinstance(raw_lbl, str) or not raw_lbl.strip():
                    continue
                if str(hi.get("action") or "masked").lower() == "stripped":
                    raw_perm_counts[raw_lbl] = raw_perm_counts.get(raw_lbl, 0) + 1
                else:
                    raw_rev_counts[raw_lbl] = raw_rev_counts.get(raw_lbl, 0) + 1
            perm_map = self._sanitize_activity_count_map(raw_perm_counts)
            rev_map = self._sanitize_activity_count_map(raw_rev_counts)
            if tc_pair is not None:
                for lbl, cnt in self._sanitize_activity_count_map(tc_pair[0].get("hidden_counts")).items():
                    accounted = perm_map.get(lbl, 0) + rev_map.get(lbl, 0)
                    excess = cnt - accounted
                    if excess <= 0:
                        continue
                    if lbl in _PERMANENT_EXTRA_ENTITY_LABELS or lbl.endswith("_REDACTED"):
                        perm_map[lbl] = perm_map.get(lbl, 0) + excess
                    else:
                        rev_map[lbl] = rev_map.get(lbl, 0) + excess
                perm_map = self._sanitize_activity_count_map(perm_map)
                rev_map = self._sanitize_activity_count_map(rev_map)
            items_prot = sum(perm_map.values()) + sum(rev_map.values())
            bytes_out = _safe_nonneg_int(sh.get("bytes_outbound", 0))
            ts = sanitize_audit_text(str(sh.get("timestamp") or ""), max_length=40)
            model = self._scrub_activity_field(sh.get("model") or sh.get("model_used") or "", max_length=64)
            product = self._scrub_activity_field(sh.get("product") or "connector", max_length=32)
            is_blocked_standalone = bool(
                sh.get("blocked_leak") or (tc_pair is not None and tc_pair[0].get("blocked"))
            )
            verdict = "blocked" if is_blocked_standalone else ("kept_local" if bytes_out == 0 else "airlock_cloud")
            clean_summary = self._scrub_activity_field(
                sh.get("summary") or sh.get("kept_local_summary") or "", max_length=240
            )

            sh_tool_decisions = sanitize_tool_decisions(sh.get("tool_decisions"))
            sh_tool_total = len(sh_tool_decisions)
            sh_tool_restored = sum(1 for d in sh_tool_decisions if d.get("restored_count", 0) > 0)
            sh_tool_kept = sum(
                1 for d in sh_tool_decisions if str(d.get("decision") or "").startswith("kept_masked_")
            )
            sh_sink_counts: dict[str, int] = {}
            for d in sh_tool_decisions:
                dk = str(d.get("decision") or "unknown")
                sh_sink_counts[dk] = sh_sink_counts.get(dk, 0) + 1
            sh_images_local = _safe_nonneg_int(sh.get("images_processed_local", 0))

            event_record = {
                "trace_id": ev_id,
                "session_id": clean_sid or None,
                "timestamp": ts,
                "verdict": verdict,
                "status": "blocked" if is_blocked_standalone else "ok",
                "tier": "tier1_local" if bytes_out == 0 else "tier3a_airlock",
                "preset": "unknown",
                "sensitivity": "unknown",
                "product": product,
                "model": model,
                "selected_model": model,
                "bytes_outbound": bytes_out,
                "private_messages_filtered": 0,
                "table_rows_kept_local": 0,
                "tool_calls_total": sh_tool_total,
                "tool_calls_restored": sh_tool_restored,
                "tool_calls_kept_masked": sh_tool_kept,
                "tool_sink_decisions": sanitize_tool_sink_decisions(sh_sink_counts),
                "images_processed_local": sh_images_local,
                "tool_decisions": sh_tool_decisions,
                "items_protected": items_prot,
                "permanently_removed": perm_map,
                "reversibly_masked": rev_map,
                "leak_guard_passed": not is_blocked_standalone,
                "summary": clean_summary,
                "hidden_items": hidden_items,
            }
            _merge_event_into_bucket(
                tkey,
                event_record,
                perm_map,
                rev_map,
                items_protected=items_prot,
                bytes_outbound=bytes_out,
                private_messages_filtered=0,
                table_rows_kept_local=0,
                model=model,
                verdict=verdict,
                sensitivity="unknown",
                leak_ok=not is_blocked_standalone,
                timestamp=ts,
                summary=clean_summary,
                product=product,
            )
            if tc_pair is not None:
                buckets[tkey]["tool_calls"].append(tc_pair[0])

        threads: list[dict[str, Any]] = []
        for b in buckets.values():
            raw_label = b.pop("_latest_summary", "")
            latest_prod = b.pop("_latest_product", "")
            if not raw_label:
                head_name = b["models"][0] if b["models"] else (latest_prod or "Activity")
                raw_label = f"{head_name} ({b['request_count']} turn(s))"
            b["label"] = self._scrub_warning(raw_label)
            b["permanently_removed_counts"] = dict(b["permanently_removed"])
            b["reversibly_masked_counts"] = dict(b["reversibly_masked"])
            b["tool_calls"] = b["tool_calls"][-MAX_TOOL_CALLS_PER_THREAD:]
            b["tool_decisions"] = b["tool_decisions"][-MAX_TOOL_CALLS_PER_THREAD:]
            threads.append(b)

        threads.sort(
            key=lambda item: (
                str(item.get("last_at") or ""),
                str(item.get("started_at") or ""),
                str(item.get("thread_key") or ""),
            ),
            reverse=True,
        )
        return threads

    def _handle_get_control_activity(self, query: str) -> None:
        self._enforce_loopback_only()
        self._enforce_control_token_guard()
        qs = urllib.parse.parse_qs(query, keep_blank_values=True)
        limit = self._parse_optional_int_query(
            qs,
            "limit",
            default=DEFAULT_ACTIVITY_LIMIT,
            lo=1,
            hi=MAX_ACTIVITY_LIMIT,
            error_code="invalid_limit",
        )
        offset = self._parse_optional_int_query(
            qs,
            "offset",
            default=0,
            lo=0,
            hi=MAX_ACTIVITY_OFFSET,
            error_code="invalid_offset",
        )

        eff_entries = self._state.ledger.recent(limit=MAX_RECENT_LIMIT)
        prepared_entries = self._prepare_activity_entries(eff_entries)
        full_analytics = compute_dashboard_analytics(
            prepared_entries,
            max_events=len(prepared_entries) if prepared_entries else 1,
        )
        all_recent = list(full_analytics.get("recent_events") or ())
        total_events = len(all_recent)
        analytics_out = dict(full_analytics)
        scrubbed_recent: list[dict[str, Any]] = []
        include_originals = (
            self._state.expose_local_shield_originals or self._is_local_loopback_request()
        )
        all_shield_events = self._state.shield_event_log.snapshot(limit=None)
        shield_decisions_by_id: dict[str, list[dict[str, Any]]] = {}
        shield_images_by_id: dict[str, int] = {}
        for sh in all_shield_events:
            if not isinstance(sh, Mapping):
                continue
            sh_id = sanitize_audit_text(str(sh.get("event_id") or ""), max_length=64)
            if not sh_id:
                continue
            sh_decs = sanitize_tool_decisions(sh.get("tool_decisions"))
            if sh_decs:
                shield_decisions_by_id.setdefault(sh_id, []).extend(sh_decs)
            sh_imgs = _safe_nonneg_int(sh.get("images_processed_local", 0))
            if sh_imgs > 0:
                shield_images_by_id[sh_id] = max(shield_images_by_id.get(sh_id, 0), sh_imgs)

        for ev in all_recent[offset : offset + limit]:
            if isinstance(ev, Mapping):
                ev_copy = dict(ev)
                if "selected_model" in ev_copy:
                    ev_copy["selected_model"] = self._scrub_activity_field(
                        ev_copy.get("selected_model") or "", max_length=64
                    )
                if "product" in ev_copy:
                    ev_copy["product"] = self._scrub_activity_field(
                        ev_copy.get("product") or "", max_length=32
                    )
                if "sensitivity" in ev_copy:
                    ev_copy["sensitivity"] = _normalize_activity_sensitivity(
                        ev_copy.get("sensitivity")
                    )
                if isinstance(ev_copy.get("providers"), list):
                    ev_copy["providers"] = [
                        clean_p
                        for p in ev_copy["providers"]
                        if (clean_p := self._scrub_activity_field(p, max_length=48))
                    ]
                if isinstance(ev_copy.get("blocked_tiers"), Mapping):
                    ev_copy["blocked_tiers"] = {
                        clean_k: self._scrub_activity_field(bt_v, max_length=140)
                        for bt_k, bt_v in ev_copy["blocked_tiers"].items()
                        if (clean_k := self._scrub_activity_field(bt_k, max_length=40))
                    }
                if "summary" in ev_copy:
                    ev_copy["summary"] = self._scrub_activity_field(
                        ev_copy.get("summary") or "", max_length=240
                    )
                if isinstance(ev_copy.get("warnings"), list):
                    ev_copy["warnings"] = [
                        clean_w
                        for w in ev_copy["warnings"]
                        if (clean_w := self._scrub_activity_field(w, max_length=180))
                    ]
                if "permanently_removed" in ev_copy:
                    ev_copy["permanently_removed"] = self._sanitize_activity_count_map(
                        ev_copy.get("permanently_removed")
                    )
                if "reversibly_masked" in ev_copy:
                    ev_copy["reversibly_masked"] = self._sanitize_activity_count_map(
                        ev_copy.get("reversibly_masked")
                    )
                ev_tid = sanitize_audit_text(str(ev_copy.get("trace_id") or ""), max_length=64)
                ev_copy["tool_sink_decisions"] = sanitize_tool_sink_decisions(
                    ev_copy.get("tool_sink_decisions")
                )
                merged_decs = sanitize_tool_decisions(ev_copy.get("tool_decisions"))
                if not merged_decs and ev_tid in shield_decisions_by_id:
                    merged_decs = list(shield_decisions_by_id[ev_tid])
                ev_copy["tool_decisions"] = merged_decs
                if ev_tid in shield_images_by_id:
                    ev_copy["images_processed_local"] = max(
                        _safe_nonneg_int(ev_copy.get("images_processed_local", 0)),
                        shield_images_by_id[ev_tid],
                    )
                scrubbed_recent.append(ev_copy)
        analytics_out["recent_events"] = scrubbed_recent
        for agg_key, max_len in (("by_product", 32), ("by_provider", 48)):
            raw_agg = analytics_out.get(agg_key)
            if isinstance(raw_agg, Mapping):
                reagg: dict[str, int] = {}
                for k, v in raw_agg.items():
                    cnt = _safe_nonneg_int(v)
                    if cnt <= 0:
                        continue
                    clean_k = self._scrub_activity_field(k, max_length=max_len)
                    if clean_k:
                        reagg[clean_k] = reagg.get(clean_k, 0) + cnt
                analytics_out[agg_key] = reagg
        raw_by_sens = analytics_out.get("by_sensitivity")
        if isinstance(raw_by_sens, Mapping):
            reagg_sens: dict[str, int] = {}
            for k, v in raw_by_sens.items():
                cnt = _safe_nonneg_int(v)
                if cnt <= 0:
                    continue
                norm_s = _normalize_activity_sensitivity(k)
                reagg_sens[norm_s] = reagg_sens.get(norm_s, 0) + cnt
            analytics_out["by_sensitivity"] = reagg_sens
        if "permanently_removed_by_type" in analytics_out:
            analytics_out["permanently_removed_by_type"] = self._sanitize_activity_count_map(
                analytics_out.get("permanently_removed_by_type")
            )
        if "reversibly_masked_by_type" in analytics_out:
            analytics_out["reversibly_masked_by_type"] = self._sanitize_activity_count_map(
                analytics_out.get("reversibly_masked_by_type")
            )
        analytics_out["total_events"] = total_events
        analytics_out["limit"] = limit
        analytics_out["offset"] = offset

        if include_originals:
            shield_slice = []
            for ev in all_shield_events[offset : offset + limit]:
                ev_copy = dict(ev)
                ev_copy["tool_decisions"] = sanitize_tool_decisions(ev.get("tool_decisions"))
                shield_slice.append(ev_copy)
        else:
            shield_slice = []
            for ev in all_shield_events[offset : offset + limit]:
                ev_copy = dict(ev)
                ev_copy["hidden_items"] = self._sanitize_activity_hidden_items(
                    ev.get("hidden_items") or (),
                    include_originals=False,
                )
                ev_copy["tool_decisions"] = sanitize_tool_decisions(ev.get("tool_decisions"))
                shield_slice.append(ev_copy)

        all_threads = self._build_activity_threads(
            eff_entries,
            all_recent,
            all_shield_events,
            include_originals=include_originals,
        )
        threads_slice = all_threads[offset : offset + limit]

        self._send_json(
            200,
            {
                "analytics": analytics_out,
                "shield_events": shield_slice,
                "total_shield_events": len(all_shield_events),
                "threads": threads_slice,
                "total_threads": len(all_threads),
                "limit": limit,
                "offset": offset,
            },
        )

    def _handle_get_mirrors(self, query: str = "") -> None:
        self._enforce_loopback_only()
        qs = urllib.parse.parse_qs(query, keep_blank_values=True)
        force_refresh = self._parse_optional_bool_query(
            qs,
            "refresh",
            error_code="invalid_refresh",
        )
        if force_refresh:
            self._enforce_control_token_guard()
        if self._state.mirrors_root is None:
            self._send_json(200, {"configured": False, "mirrors": [], "project_count": 0})
            return
        if force_refresh:
            self._invalidate_mirrors_cache()
        try:
            mirrors = self._list_live_mirrors(force_refresh=force_refresh)
        except (MirrorSecurityError, MirrorConflictError, ContractValidationError, OSError) as exc:
            raise _HttpRequestError(
                500, "internal_error", "mirror_registry_error", self._scrub_warning(exc)
            ) from exc
        self._send_json(
            200,
            {
                "configured": True,
                "mirrors": mirrors,
                "project_count": len(mirrors),
            },
        )

    def _submit_mirror_bg_job(
        self,
        *,
        project_id: str,
        state_dir: Path,
        worker_fn: Callable[[Callable[[dict[str, Any]], None]], None],
        pre_register_fn: Callable[[], None] | None = None,
    ) -> tuple[bool, dict[str, Any]]:
        """Launch or deduplicate a single-flight background mirror job for `project_id`.

        Returns ``(already_running, sync_progress)``.
        """
        try:
            return self._state.submit_mirror_bg_job(
                project_id=project_id,
                state_dir=state_dir,
                worker_fn=worker_fn,
                pre_register_fn=pre_register_fn,
            )
        except RuntimeError as exc:
            if str(exc) == "server_shutting_down":
                raise _HttpRequestError(
                    503,
                    "service_unavailable",
                    "server_shutting_down",
                    "Server is shutting down and cannot accept background mirror jobs.",
                ) from exc
            raise

    def _handle_post_mirrors_onboard(self, payload: Mapping[str, Any]) -> None:
        if self._state.mirrors_root is None:
            raise _HttpRequestError(
                503,
                "service_unavailable",
                "mirrors_not_configured",
                "Mirror management is not configured on this server.",
            )
        background = payload.get("background", False)
        if not isinstance(background, bool):
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "invalid_background_flag",
                "Field 'background' must be a boolean.",
            )
        source_dir = _validate_onboard_source_path(
            payload.get("source_path"),
            mirrors_root=self._state.mirrors_root,
            proposals_dir=self._state.proposals_dir,
        )
        raw_pid = payload.get("project_id")
        project_id: str | None = None
        if raw_pid is not None:
            project_id = _validate_mirror_project_id_strict(raw_pid, field_name="project_id")

        raw_prof = payload.get("profile")
        profile: Literal["auto", "vault", "code"] = "auto"
        if raw_prof is not None:
            if not isinstance(raw_prof, str) or raw_prof.strip().lower() not in ("auto", "vault", "code"):
                raise _HttpRequestError(
                    400,
                    "invalid_request_error",
                    "invalid_profile",
                    "Field 'profile' must be 'vault', 'code', or 'auto'.",
                )
            profile = raw_prof.strip().lower()  # type: ignore[assignment]

        ctrl_settings = self._state.control_store.get()
        raw_mode = payload.get("mode")
        mode: Literal["persistent", "ephemeral"] = (
            ctrl_settings.mirror_mode
            if ctrl_settings.mirror_mode in ("persistent", "ephemeral")
            else "persistent"
        )  # type: ignore[assignment]
        if raw_mode is not None:
            if not isinstance(raw_mode, str) or raw_mode.strip().lower() not in ("persistent", "ephemeral"):
                raise _HttpRequestError(
                    400,
                    "invalid_request_error",
                    "invalid_mode",
                    "Field 'mode' must be 'persistent' or 'ephemeral'.",
                )
            mode = raw_mode.strip().lower()  # type: ignore[assignment]

        want_encrypted = bool(ctrl_settings.encrypt_pseudonym_maps)
        if want_encrypted:
            sec_cap = self._build_pseudonym_security_capability()
            if not sec_cap["encryption_available"]:
                raise _HttpRequestError(
                    503,
                    "service_unavailable",
                    "encryption_unavailable",
                    "Pseudonym map encryption is enabled, but encryption is unavailable on this host. Install the optional 'cryptography' package and ensure a supported OS keystore backend is available.",
                )

        airlock_cfg = ctrl_settings.to_airlock_config(strict_outbound_leak_check=True)
        if background:
            state = self._state
            mirrors_root = state.mirrors_root
            try:
                eff_pid = project_id if project_id is not None else derive_safe_project_id(source_dir)
                eff_profile: Literal["vault", "code"] = (
                    detect_mirror_profile(source_dir) if profile == "auto" else profile
                )
                bg_cfg = ProjectMirrorConfig(
                    project_id=eff_pid,
                    source_root=source_dir,
                    mirror_root=mirrors_root / "worktrees" / eff_pid,
                    state_dir=mirrors_root / "state" / eff_pid,
                    profile=eff_profile,
                    mode=mode,
                    exclude_strict=ctrl_settings.mirror_exclude_strict,
                    strict_allowlist=ctrl_settings.mirror_strict_allowlist,
                    strict_additions=ctrl_settings.mirror_strict_additions,
                    custom_strip_terms=ctrl_settings.custom_strip_terms,
                    disabled_mask_labels=airlock_cfg.disabled_mask_labels,
                    permanent_strip_labels=airlock_cfg.permanent_strip_labels,
                )
                _validate_config_roots(bg_cfg, require_source_exists=True)
                bg_ks = self._resolve_mirror_keystore(bg_cfg.state_dir) if want_encrypted else None

                def _pre_register_onboard() -> None:
                    with state.mirrors_lock:
                        pre_reg = MirrorProjectRegistry.load_or_create(mirrors_root)
                        pre_reg.upsert(bg_cfg, None)
                        pre_reg.save()

                def _bg_onboard_worker(on_progress: Callable[[dict[str, Any]], None]) -> None:
                    if (
                        want_encrypted
                        and bg_ks is not None
                        and _is_regular_file_nofollow(bg_cfg.state_dir / ProjectPseudonymStore.FILENAME)
                    ):
                        migrate_pseudonym_store_encryption(
                            bg_cfg.state_dir,
                            project_id=bg_cfg.project_id,
                            enable=True,
                            keystore=bg_ks,
                        )
                    bg_learned_names = state.load_vault_learned_names(
                        profile=bg_cfg.profile,
                        ctrl_settings=ctrl_settings,
                    )
                    sync_res = sync_project_mirror(
                        bg_cfg,
                        force_full=False,
                        encrypt_at_rest=want_encrypted,
                        keystore=bg_ks,
                        learned_person_names=bg_learned_names,
                        progress_callback=on_progress,
                    )
                    with state.mirrors_lock:
                        post_reg = MirrorProjectRegistry.load_or_create(mirrors_root)
                        post_reg.upsert(bg_cfg, sync_res)
                        post_reg.save()

                already_running, sync_progress = self._submit_mirror_bg_job(
                    project_id=eff_pid,
                    state_dir=bg_cfg.state_dir,
                    worker_fn=_bg_onboard_worker,
                    pre_register_fn=_pre_register_onboard,
                )
            except _HttpRequestError:
                raise
            except OptionalDependencyError as exc:
                raise _HttpRequestError(
                    503,
                    "service_unavailable",
                    "encryption_unavailable",
                    "Optional 'cryptography' package is required to onboard an encrypted mirror.",
                ) from exc
            except KeyStoreError as exc:
                raise _HttpRequestError(
                    503,
                    "service_unavailable",
                    "keystore_unavailable",
                    "Separated OS keystore backend is unavailable or locked; encrypted mirror onboarding failed closed.",
                ) from exc
            except MirrorSecurityError as exc:
                raise _HttpRequestError(
                    403, "forbidden", "mirror_security_error", self._scrub_warning(exc, source_dir)
                ) from exc
            except (ContractValidationError, MirrorConflictError, ValueError) as exc:
                raise _HttpRequestError(
                    400, "invalid_request_error", "mirror_onboard_failed", self._scrub_warning(exc, source_dir)
                ) from exc
            except OSError as exc:
                raise _HttpRequestError(
                    500, "internal_error", "mirror_onboard_io_error", self._scrub_warning(exc, source_dir)
                ) from exc

            resp_202: dict[str, Any] = {
                "ok": True,
                "accepted": True,
                "project_id": eff_pid,
                "sync_progress": sync_progress,
            }
            if already_running:
                resp_202["already_running"] = True
            self._send_json(202, resp_202)
            return
        is_encrypted = False
        generation = 1
        try:
            with self._state.mirrors_lock:
                pre_reg = MirrorProjectRegistry.load_or_create(self._state.mirrors_root)
                existing_pids = {e.project_id for e in pre_reg.list_entries()}
                fg_learned_names = self._state.load_vault_learned_names(
                    profile="vault" if profile in ("auto", "vault") else "code",
                    ctrl_settings=ctrl_settings,
                )
                report = onboard_project_mirror(
                    source_dir,
                    mirrors_root=self._state.mirrors_root,
                    project_id=project_id,
                    profile=profile,
                    mode=mode,
                    exclude_strict=ctrl_settings.mirror_exclude_strict,
                    strict_allowlist=ctrl_settings.mirror_strict_allowlist,
                    strict_additions=ctrl_settings.mirror_strict_additions,
                    custom_strip_terms=ctrl_settings.custom_strip_terms,
                    disabled_mask_labels=airlock_cfg.disabled_mask_labels,
                    permanent_strip_labels=airlock_cfg.permanent_strip_labels,
                    learned_person_names=fg_learned_names,
                )
                if want_encrypted:
                    state_dir = Path(report.entry.state_dir)
                    try:
                        eff_ks = self._resolve_mirror_keystore(state_dir)
                        mig = migrate_pseudonym_store_encryption(
                            state_dir,
                            project_id=report.entry.project_id,
                            enable=True,
                            keystore=eff_ks,
                        )
                        is_encrypted = bool(mig.get("encrypted", True))
                        generation = max(1, _safe_nonneg_int(mig.get("generation", 1)))
                    except Exception:
                        if report.entry.project_id not in existing_pids:
                            try:
                                cleanup_reg = MirrorProjectRegistry.load_or_create(self._state.mirrors_root)
                                if cleanup_reg.remove(report.entry.project_id):
                                    cleanup_reg.save()
                            except Exception:
                                pass
                            for fname in (
                                ProjectPseudonymStore.FILENAME,
                                ProjectPseudonymStore.MANIFEST_FILENAME,
                            ):
                                try:
                                    fpath = state_dir / fname
                                    fst = os.lstat(fpath)
                                    if not stat.S_ISLNK(fst.st_mode) and stat.S_ISREG(fst.st_mode):
                                        os.unlink(fpath)
                                except OSError:
                                    pass
                        self._invalidate_mirrors_cache()
                        raise
        except _HttpRequestError:
            raise
        except OptionalDependencyError as exc:
            raise _HttpRequestError(
                503,
                "service_unavailable",
                "encryption_unavailable",
                "Optional 'cryptography' package is required to onboard an encrypted mirror.",
            ) from exc
        except KeyStoreError as exc:
            raise _HttpRequestError(
                503,
                "service_unavailable",
                "keystore_unavailable",
                "Separated OS keystore backend is unavailable or locked; encrypted mirror onboarding failed closed.",
            ) from exc
        except MirrorSecurityError as exc:
            raise _HttpRequestError(
                403, "forbidden", "mirror_security_error", self._scrub_warning(exc, source_dir)
            ) from exc
        except (ContractValidationError, MirrorConflictError, ValueError) as exc:
            raise _HttpRequestError(
                400, "invalid_request_error", "mirror_onboard_failed", self._scrub_warning(exc, source_dir)
            ) from exc
        except OSError as exc:
            raise _HttpRequestError(
                500, "internal_error", "mirror_onboard_io_error", self._scrub_warning(exc, source_dir)
            ) from exc

        self._invalidate_mirrors_cache()
        pending_counts = self._pending_diff_counts_by_project()
        sanitized_project = self._sanitize_mirror_entry(
            report.entry,
            pending_diffs_by_project=pending_counts,
        ) or {
            "project_id": _sanitize_mirror_ident(report.entry.project_id),
            "profile": report.entry.profile,
            "mode": report.entry.mode,
            "encrypted": is_encrypted,
            "generation": generation,
            "tracked_files": _safe_nonneg_int(report.entry.files_synced),
            "strict_excluded_count": _safe_nonneg_int(report.entry.strict_excluded_count),
            "locked_secret_files_count": _safe_nonneg_int(report.entry.blocked_files_count),
            "strict_groups": {},
            "strict_excluded_files": [],
            "strict_reasons": {},
            "pending_diffs": 0,
            "last_sync_at": _sanitize_iso8601_timestamp(report.entry.last_sync_at),
            "status": "ready",
        }
        s = report.sync_result
        self._send_json(
            200,
            {
                "ok": True,
                "project": sanitized_project,
                "profile_auto_detected": bool(report.profile_auto_detected),
                "sandbox_verified": bool(report.sandbox_verified),
                "strict_groups": sanitized_project["strict_groups"],
                "locked_secret_files_count": sanitized_project["locked_secret_files_count"],
                "sync": {
                    "synced_files": _safe_nonneg_int(s.synced_files),
                    "unchanged_files": _safe_nonneg_int(s.unchanged_files),
                    "strict_excluded_count": _safe_nonneg_int(s.strict_excluded_count),
                    "locked_secret_files_count": len(s.blocked_files),
                    "elapsed_ms": round(float(s.elapsed_ms), 2),
                    "warnings": [self._scrub_warning(w, source_dir) for w in s.warnings if str(w).strip()],
                },
            },
        )

    def _resolve_mirror_keystore(self, state_dir: Path) -> MirrorKeyStore:
        """Resolve the separated keystore for mirror encryption operations."""
        return self._state.resolve_mirror_keystore(state_dir)

    @staticmethod
    def _mirror_store_is_encrypted(state_dir: Path, project_id: str) -> bool:
        """Return True when the mirror's pseudonym store is encrypted (zero Keychain calls)."""
        return _ProxyRuntimeState.mirror_store_is_encrypted(state_dir, project_id)

    def _should_encrypt_mirror_sync(
        self,
        state_dir: Path,
        project_id: str,
        ctrl_settings: ControlCenterSettings,
    ) -> bool:
        """Return True when syncing should encrypt at rest (honoring global default for uninitialized stores)."""
        return self._state.should_encrypt_mirror_sync(state_dir, project_id, ctrl_settings)

    def _is_mirror_sync_active_locked(self, project_id: str, state_dir: Path | None = None) -> bool:
        """Return True if an in-process or external CLI sync is active. Caller must hold `mirror_bg_lock`."""
        return self._state.is_mirror_sync_active_locked(project_id, state_dir)

    def _build_live_mirror_config_for_entry(
        self,
        entry: MirrorProjectEntry,
        ctrl_settings: ControlCenterSettings,
    ) -> ProjectMirrorConfig:
        return self._state.build_live_mirror_config_for_entry(entry, ctrl_settings)

    def _handle_post_mirrors_sync(self, payload: Mapping[str, Any]) -> None:
        if self._state.mirrors_root is None:
            raise _HttpRequestError(
                503,
                "service_unavailable",
                "mirrors_not_configured",
                "Mirror management is not configured on this server.",
            )
        sync_all = payload.get("all", False)
        if not isinstance(sync_all, bool):
            raise _HttpRequestError(
                400, "invalid_request_error", "invalid_all_flag", "Field 'all' must be a boolean."
            )
        force_full = payload.get("force_full", False)
        if not isinstance(force_full, bool):
            raise _HttpRequestError(
                400, "invalid_request_error", "invalid_force_full", "Field 'force_full' must be a boolean."
            )
        background = payload.get("background", False)
        if not isinstance(background, bool):
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "invalid_background_flag",
                "Field 'background' must be a boolean.",
            )
        raw_pid = payload.get("project_id")
        if sync_all and raw_pid is not None:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "conflicting_sync_target",
                "Specify either 'project_id' or 'all': true, not both.",
            )
        if not sync_all and raw_pid is None:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "missing_sync_target",
                "Specify either 'project_id' or 'all': true.",
            )

        target_pid = (
            _validate_mirror_project_id_strict(raw_pid, field_name="project_id")
            if not sync_all
            else None
        )
        ctrl_settings = self._state.control_store.get()

        if background:
            state = self._state
            mirrors_root = state.mirrors_root
            try:
                with state.mirrors_lock:
                    reg = MirrorProjectRegistry.load_or_create(mirrors_root)
                    if target_pid is not None:
                        entry = reg.get(target_pid)
                        if entry is None:
                            raise _HttpRequestError(
                                404, "not_found", "mirror_not_found", "Onboarded mirror project not found."
                            )
                        bg_targets = (entry,)
                    else:
                        bg_targets = reg.list_entries()

                prepared_jobs: list[tuple[ProjectMirrorConfig, bool, MirrorKeyStore | None]] = []
                for item_entry in bg_targets:
                    item_state_dir = Path(item_entry.state_dir)
                    item_encrypted = self._should_encrypt_mirror_sync(
                        item_state_dir, item_entry.project_id, ctrl_settings
                    )
                    item_ks = self._resolve_mirror_keystore(item_state_dir) if item_encrypted else None
                    cfg = self._build_live_mirror_config_for_entry(item_entry, ctrl_settings)
                    _validate_config_roots(cfg, require_source_exists=True)
                    prepared_jobs.append((cfg, item_encrypted, item_ks))

                accepted_items: list[dict[str, Any]] = []
                for cfg, item_encrypted, item_ks in prepared_jobs:
                    def _make_worker(
                        w_cfg: ProjectMirrorConfig = cfg,
                        w_enc: bool = item_encrypted,
                        w_ks: MirrorKeyStore | None = item_ks,
                    ) -> Callable[[Callable[[dict[str, Any]], None]], None]:
                        def _bg_sync_worker(on_progress: Callable[[dict[str, Any]], None]) -> None:
                            w_learned = state.load_vault_learned_names(
                                profile=w_cfg.profile,
                                ctrl_settings=ctrl_settings,
                            )
                            sync_res = sync_project_mirror(
                                w_cfg,
                                force_full=force_full,
                                encrypt_at_rest=w_enc,
                                keystore=w_ks,
                                learned_person_names=w_learned,
                                progress_callback=on_progress,
                            )
                            with state.mirrors_lock:
                                post_reg = MirrorProjectRegistry.load_or_create(mirrors_root)
                                post_reg.upsert(w_cfg, sync_res)
                                post_reg.save()
                        return _bg_sync_worker

                    already_running, sync_progress = self._submit_mirror_bg_job(
                        project_id=cfg.project_id,
                        state_dir=cfg.state_dir,
                        worker_fn=_make_worker(),
                    )
                    item_out: dict[str, Any] = {
                        "project_id": cfg.project_id,
                        "accepted": True,
                        "sync_progress": sync_progress,
                    }
                    if already_running:
                        item_out["already_running"] = True
                    accepted_items.append(item_out)
            except _HttpRequestError:
                raise
            except OptionalDependencyError as exc:
                raise _HttpRequestError(
                    503,
                    "service_unavailable",
                    "encryption_unavailable",
                    "Optional 'cryptography' package is required to sync an encrypted mirror.",
                ) from exc
            except KeyStoreError as exc:
                raise _HttpRequestError(
                    503,
                    "service_unavailable",
                    "keystore_unavailable",
                    "Separated OS keystore backend is unavailable or locked; mirror sync failed closed.",
                ) from exc
            except MirrorSecurityError as exc:
                raise _HttpRequestError(
                    403, "forbidden", "mirror_security_error", self._scrub_warning(exc)
                ) from exc
            except (ContractValidationError, MirrorConflictError, ValueError) as exc:
                raise _HttpRequestError(
                    400, "invalid_request_error", "mirror_sync_failed", self._scrub_warning(exc)
                ) from exc
            except OSError as exc:
                raise _HttpRequestError(
                    500, "internal_error", "mirror_sync_io_error", self._scrub_warning(exc)
                ) from exc

            if target_pid is not None and accepted_items:
                single_bg = dict(accepted_items[0])
                single_bg["ok"] = True
                self._send_json(202, single_bg)
                return
            self._send_json(
                202,
                {
                    "ok": True,
                    "accepted": True,
                    "all": True,
                    "projects": accepted_items,
                },
            )
            return

        pending_counts = self._pending_diff_counts_by_project()
        raw_per_project: list[tuple[MirrorProjectEntry, dict[str, Any]]] = []
        per_project: list[dict[str, Any]] = []

        try:
            # Strict lock ordering: mirror_bg_lock -> mirrors_lock to check active background/external syncs.
            with self._state.mirror_bg_lock:
                with self._state.mirrors_lock:
                    chk_reg = MirrorProjectRegistry.load_or_create(self._state.mirrors_root)
                    if target_pid is not None:
                        chk_entry = chk_reg.get(target_pid)
                        if chk_entry is None:
                            raise _HttpRequestError(
                                404, "not_found", "mirror_not_found", "Onboarded mirror project not found."
                            )
                        chk_targets = (chk_entry,)
                    else:
                        chk_targets = chk_reg.list_entries()
                    for chk_item in chk_targets:
                        if self._is_mirror_sync_active_locked(
                            chk_item.project_id, Path(chk_item.state_dir)
                        ):
                            raise _HttpRequestError(
                                409,
                                "conflict",
                                "mirror_sync_in_progress",
                                "Cannot run foreground mirror sync while a sync is already in progress.",
                            )

            with self._state.mirrors_lock:
                reg = MirrorProjectRegistry.load_or_create(self._state.mirrors_root)
                if target_pid is not None:
                    entry = reg.get(target_pid)
                    if entry is None:
                        raise _HttpRequestError(
                            404, "not_found", "mirror_not_found", "Onboarded mirror project not found."
                        )
                    targets = (entry,)
                else:
                    targets = reg.list_entries()

                total_synced = 0
                total_unchanged = 0
                total_strict = 0
                total_locked = 0
                total_elapsed = 0.0
                all_warnings: list[str] = []

                for item_entry in targets:
                    item_state_dir = Path(item_entry.state_dir)
                    item_encrypted = self._should_encrypt_mirror_sync(
                        item_state_dir, item_entry.project_id, ctrl_settings
                    )
                    item_ks = self._resolve_mirror_keystore(item_state_dir) if item_encrypted else None
                    cfg = self._build_live_mirror_config_for_entry(
                        item_entry,
                        ctrl_settings,
                    )
                    fg_learned = self._state.load_vault_learned_names(
                        profile=cfg.profile,
                        ctrl_settings=ctrl_settings,
                    )
                    sync_res = sync_project_mirror(
                        cfg,
                        force_full=force_full,
                        encrypt_at_rest=item_encrypted,
                        keystore=item_ks,
                        learned_person_names=fg_learned,
                    )
                    updated_entry = reg.upsert(cfg, sync_res)
                    scrubbed_warns = [
                        self._scrub_warning(w, item_entry.source_root) for w in sync_res.warnings if str(w).strip()
                    ]
                    total_synced += _safe_nonneg_int(sync_res.synced_files)
                    total_unchanged += _safe_nonneg_int(sync_res.unchanged_files)
                    total_strict += _safe_nonneg_int(sync_res.strict_excluded_count)
                    total_locked += len(sync_res.blocked_files)
                    total_elapsed += float(sync_res.elapsed_ms)
                    all_warnings.extend(scrubbed_warns)
                    raw_per_project.append(
                        (
                            updated_entry,
                            {
                                "project_id": updated_entry.project_id,
                                "synced_files": _safe_nonneg_int(sync_res.synced_files),
                                "unchanged_files": _safe_nonneg_int(sync_res.unchanged_files),
                                "strict_excluded_count": _safe_nonneg_int(sync_res.strict_excluded_count),
                                "locked_secret_files_count": len(sync_res.blocked_files),
                                "elapsed_ms": round(float(sync_res.elapsed_ms), 2),
                                "warnings": scrubbed_warns,
                            },
                        )
                    )
                if targets:
                    reg.save()
        except _HttpRequestError:
            raise
        except OptionalDependencyError as exc:
            raise _HttpRequestError(
                503,
                "service_unavailable",
                "encryption_unavailable",
                "Optional 'cryptography' package is required to sync an encrypted mirror.",
            ) from exc
        except KeyStoreError as exc:
            raise _HttpRequestError(
                503,
                "service_unavailable",
                "keystore_unavailable",
                "Separated OS keystore backend is unavailable or locked; mirror sync failed closed.",
            ) from exc
        except MirrorSecurityError as exc:
            raise _HttpRequestError(
                403, "forbidden", "mirror_security_error", self._scrub_warning(exc)
            ) from exc
        except (ContractValidationError, MirrorConflictError, ValueError) as exc:
            raise _HttpRequestError(
                400, "invalid_request_error", "mirror_sync_failed", self._scrub_warning(exc)
            ) from exc
        except OSError as exc:
            raise _HttpRequestError(
                500, "internal_error", "mirror_sync_io_error", self._scrub_warning(exc)
            ) from exc
        finally:
            if raw_per_project:
                self._invalidate_mirrors_cache()

        self._invalidate_mirrors_cache()
        # Sanitize outside mirrors_lock so get_mirror_sync_progress (mirror_bg_lock) never nests inside mirrors_lock.
        for updated_entry, item_summary in raw_per_project:
            item_out = dict(item_summary)
            item_out["project"] = self._sanitize_mirror_entry(
                updated_entry,
                pending_diffs_by_project=pending_counts,
            )
            per_project.append(item_out)
        if target_pid is not None and per_project:
            single = dict(per_project[0])
            single["ok"] = True
            self._send_json(200, single)
            return

        self._send_json(
            200,
            {
                "ok": True,
                "all": True,
                "synced_files": total_synced,
                "unchanged_files": total_unchanged,
                "strict_excluded_count": total_strict,
                "locked_secret_files_count": total_locked,
                "elapsed_ms": round(total_elapsed, 2),
                "warnings": all_warnings,
                "results": per_project,
            },
        )

    def _handle_post_mirrors_remove(self, payload: Mapping[str, Any]) -> None:
        if self._state.mirrors_root is None:
            raise _HttpRequestError(
                503,
                "service_unavailable",
                "mirrors_not_configured",
                "Mirror management is not configured on this server.",
            )
        project_id = _validate_mirror_project_id_strict(payload.get("project_id"), field_name="project_id")
        try:
            # Atomic check + registry update under strict lock order: mirror_bg_lock -> mirrors_lock.
            with self._state.mirror_bg_lock:
                with self._state.mirrors_lock:
                    reg = MirrorProjectRegistry.load_or_create(self._state.mirrors_root)
                    entry = reg.get(project_id)
                    entry_state_dir = Path(entry.state_dir) if entry is not None else None
                    if self._is_mirror_sync_active_locked(project_id, entry_state_dir):
                        raise _HttpRequestError(
                            409,
                            "conflict",
                            "mirror_sync_in_progress",
                            "Cannot remove a mirror while a sync is in progress.",
                        )
                    removed = reg.remove(project_id)
                    if removed:
                        reg.save()
        except _HttpRequestError:
            raise
        except (MirrorSecurityError, MirrorConflictError, ContractValidationError, OSError) as exc:
            raise _HttpRequestError(
                500, "internal_error", "mirror_remove_failed", self._scrub_warning(exc)
            ) from exc
        self._invalidate_mirrors_cache()
        self._send_json(200, {"ok": True, "project_id": project_id, "removed": bool(removed)})

    def _handle_post_mirrors_encrypt(self, payload: Mapping[str, Any]) -> None:
        allowed_keys = {"enable", "project_id"}
        unknown_keys = [k for k in payload.keys() if k not in allowed_keys]
        if unknown_keys:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "invalid_encrypt_request",
                "Unexpected field in mirror encryption request.",
            )
        enable = payload.get("enable")
        if not isinstance(enable, bool):
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "invalid_enable",
                "Field 'enable' must be a boolean.",
            )
        raw_pid = payload.get("project_id")
        target_pid: str | None = None
        if raw_pid is not None:
            target_pid = _validate_mirror_project_id_strict(raw_pid, field_name="project_id")

        if self._state.mirror_encrypt_fn is not None:
            cb_all_match_enable = target_pid is None
            try:
                with self._state.mirror_bg_lock:
                    with self._state.mirrors_lock:
                        if target_pid is not None:
                            cb_sdir: Path | None = None
                            if self._state.mirrors_root is not None:
                                chk_reg = MirrorProjectRegistry.load_or_create(self._state.mirrors_root)
                                chk_entry = chk_reg.get(target_pid)
                                if chk_entry is not None:
                                    cb_sdir = Path(chk_entry.state_dir)
                            if self._is_mirror_sync_active_locked(target_pid, cb_sdir):
                                raise _HttpRequestError(
                                    409,
                                    "conflict",
                                    "mirror_sync_in_progress",
                                    "Cannot change pseudonym map encryption while a mirror sync is in progress.",
                                )
                        else:
                            if any(not f.done() for f in self._state.mirror_bg_active.values()):
                                raise _HttpRequestError(
                                    409,
                                    "conflict",
                                    "mirror_sync_in_progress",
                                    "Cannot change pseudonym map encryption while a mirror sync is in progress.",
                                )
                            if self._state.mirrors_root is not None:
                                chk_reg = MirrorProjectRegistry.load_or_create(self._state.mirrors_root)
                                for chk_entry in chk_reg.list_entries():
                                    if _probe_mirror_sync_lock_held(Path(chk_entry.state_dir)) is True:
                                        raise _HttpRequestError(
                                            409,
                                            "conflict",
                                            "mirror_sync_in_progress",
                                            "Cannot change pseudonym map encryption while a mirror sync is in progress.",
                                        )
                        cb_res = self._state.mirror_encrypt_fn(enable, target_pid)
                        if target_pid is not None and self._state.mirrors_root is not None:
                            try:
                                cb_reg = MirrorProjectRegistry.load_or_create(self._state.mirrors_root)
                                cb_entries = cb_reg.list_entries()
                                cb_all_match_enable = bool(cb_entries) and all(
                                    self._mirror_store_is_encrypted(Path(e.state_dir), e.project_id) == enable
                                    for e in cb_entries
                                )
                            except Exception:
                                cb_all_match_enable = False
            except _HttpRequestError:
                raise
            except OptionalDependencyError as exc:
                raise _HttpRequestError(
                    503,
                    "service_unavailable",
                    "encryption_unavailable",
                    "Optional 'cryptography' package is required for AES-256-GCM pseudonym map encryption.",
                ) from exc
            except KeyStoreError as exc:
                raise _HttpRequestError(
                    503,
                    "service_unavailable",
                    "keystore_unavailable",
                    "Separated OS keystore backend is unavailable or locked; encryption migration failed closed.",
                ) from exc
            except MirrorSecurityError as exc:
                raise _HttpRequestError(
                    403,
                    "forbidden",
                    "mirror_security_error",
                    "Mirror security validation refused encryption migration.",
                ) from exc
            except (FileNotFoundError, KeyError) as exc:
                raise _HttpRequestError(
                    404,
                    "not_found",
                    "mirror_not_found",
                    "Onboarded mirror project not found.",
                ) from exc
            except (ContractValidationError, MirrorConflictError, ValueError) as exc:
                raise _HttpRequestError(
                    400,
                    "invalid_request_error",
                    "mirror_encrypt_failed",
                    "Mirror encryption migration could not be completed due to invalid or conflicting mirror state.",
                ) from exc
            except OSError as exc:
                raise _HttpRequestError(
                    500,
                    "internal_error",
                    "mirror_encrypt_io_error",
                    "Mirror encryption migration encountered a local storage error.",
                ) from exc
            finally:
                self._invalidate_mirrors_cache()

            if isinstance(cb_res, Mapping) and cb_res.get("ok") is False:
                raw_status = cb_res.get("status")
                status_code = 503 if raw_status == 503 else 400
                err_code = (
                    "encryption_unavailable" if status_code == 503 else "mirror_encrypt_failed"
                )
                raise _HttpRequestError(
                    status_code,
                    "service_unavailable" if status_code == 503 else "invalid_request_error",
                    err_code,
                    "Pseudonym map encryption migration is unavailable or failed closed.",
                )

            if target_pid is None or cb_all_match_enable:
                self._state.control_store.update({"encrypt_pseudonym_maps": enable})
                self._sync_runtime_from_control_store()
            raw_results = (
                cb_res.get("results")
                if isinstance(cb_res, Mapping) and isinstance(cb_res.get("results"), Sequence)
                and not isinstance(cb_res.get("results"), (str, bytes))
                else ()
            )
            clean_results: list[dict[str, Any]] = []
            for item in raw_results:
                if not isinstance(item, Mapping):
                    continue
                pid_clean = _sanitize_mirror_ident(item.get("project_id"))
                if not pid_clean:
                    continue
                clean_results.append(
                    {
                        "project_id": pid_clean,
                        "encrypted": bool(item.get("encrypted", enable)),
                        "changed": bool(item.get("changed", False)),
                        "generation": max(1, _safe_nonneg_int(item.get("generation", 1))),
                    }
                )
            migrated_cnt = (
                _safe_nonneg_int(cb_res.get("migrated_count"))
                if isinstance(cb_res, Mapping) and cb_res.get("migrated_count") is not None
                else sum(1 for r in clean_results if r["changed"])
            )
            self._send_json(
                200,
                {
                    "ok": True,
                    "enabled": enable,
                    "encrypt_pseudonym_maps": self._state.control_store.get().encrypt_pseudonym_maps,
                    "migrated_count": migrated_cnt,
                    "results": clean_results,
                },
            )
            return

        sec_cap = self._build_pseudonym_security_capability()
        if enable and not sec_cap["encryption_available"]:
            raise _HttpRequestError(
                503,
                "service_unavailable",
                "encryption_unavailable",
                "Pseudonym map encryption is unavailable on this host. Install the optional 'cryptography' package and ensure a supported OS keystore backend is available.",
            )

        if self._state.mirrors_root is None:
            if target_pid is not None:
                raise _HttpRequestError(
                    503,
                    "service_unavailable",
                    "mirrors_not_configured",
                    "Mirror management is not configured on this server.",
                )
            self._state.control_store.update({"encrypt_pseudonym_maps": enable})
            self._sync_runtime_from_control_store()
            self._send_json(
                200,
                {
                    "ok": True,
                    "enabled": enable,
                    "encrypt_pseudonym_maps": self._state.control_store.get().encrypt_pseudonym_maps,
                    "migrated_count": 0,
                    "results": [],
                },
            )
            return

        results: list[dict[str, Any]] = []
        all_mirrors_match_enable = True
        try:
            # Atomic active-sync guard + migration under strict lock order: mirror_bg_lock -> mirrors_lock.
            with self._state.mirror_bg_lock:
                with self._state.mirrors_lock:
                    reg = MirrorProjectRegistry.load_or_create(self._state.mirrors_root)
                    all_entries = reg.list_entries()
                    if target_pid is not None:
                        entry = reg.get(target_pid)
                        if entry is None:
                            raise _HttpRequestError(
                                404,
                                "not_found",
                                "mirror_not_found",
                                "Onboarded mirror project not found.",
                            )
                        targets = (entry,)
                    else:
                        targets = all_entries
                        if any(not f.done() for f in self._state.mirror_bg_active.values()):
                            raise _HttpRequestError(
                                409,
                                "conflict",
                                "mirror_sync_in_progress",
                                "Cannot change pseudonym map encryption while a mirror sync is in progress.",
                            )

                    for item_entry in targets:
                        if self._is_mirror_sync_active_locked(
                            item_entry.project_id, Path(item_entry.state_dir)
                        ):
                            raise _HttpRequestError(
                                409,
                                "conflict",
                                "mirror_sync_in_progress",
                                "Cannot change pseudonym map encryption while a mirror sync is in progress.",
                            )

                    for item_entry in targets:
                        state_dir = Path(item_entry.state_dir)
                        needs_keystore = enable or self._mirror_store_is_encrypted(
                            state_dir, item_entry.project_id
                        )
                        if needs_keystore and not sec_cap["encryption_available"]:
                            raise _HttpRequestError(
                                503,
                                "service_unavailable",
                                "encryption_unavailable",
                                "Pseudonym map encryption backend is unavailable on this host; cannot migrate encrypted mirror store.",
                            )
                        eff_ks = self._resolve_mirror_keystore(state_dir) if needs_keystore else None
                        mig = migrate_pseudonym_store_encryption(
                            state_dir,
                            project_id=item_entry.project_id,
                            enable=enable,
                            keystore=eff_ks,
                        )
                        results.append(
                            {
                                "project_id": _sanitize_mirror_ident(mig.get("project_id")) or item_entry.project_id,
                                "encrypted": bool(mig.get("encrypted", enable)),
                                "changed": bool(mig.get("changed", False)),
                                "generation": max(1, _safe_nonneg_int(mig.get("generation", 1))),
                            }
                        )
                    if target_pid is not None:
                        for other in all_entries:
                            if other.project_id != target_pid and (
                                self._mirror_store_is_encrypted(Path(other.state_dir), other.project_id)
                                != enable
                            ):
                                all_mirrors_match_enable = False
                                break
        except _HttpRequestError:
            raise
        except OptionalDependencyError as exc:
            raise _HttpRequestError(
                503,
                "service_unavailable",
                "encryption_unavailable",
                "Optional 'cryptography' package is required for AES-256-GCM pseudonym map encryption.",
            ) from exc
        except KeyStoreError as exc:
            raise _HttpRequestError(
                503,
                "service_unavailable",
                "keystore_unavailable",
                "Separated OS keystore backend is unavailable or locked; encryption migration failed closed.",
            ) from exc
        except MirrorSecurityError as exc:
            raise _HttpRequestError(
                403,
                "forbidden",
                "mirror_security_error",
                "Mirror security validation refused encryption migration.",
            ) from exc
        except (ContractValidationError, MirrorConflictError, ValueError) as exc:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "mirror_encrypt_failed",
                "Mirror encryption migration could not be completed due to invalid or conflicting mirror state.",
            ) from exc
        except (FileNotFoundError, OSError) as exc:
            raise _HttpRequestError(
                500,
                "internal_error",
                "mirror_encrypt_io_error",
                "Mirror encryption migration encountered a local storage error.",
            ) from exc
        finally:
            if results:
                self._invalidate_mirrors_cache()

        if target_pid is None or all_mirrors_match_enable:
            self._state.control_store.update({"encrypt_pseudonym_maps": enable})
            self._sync_runtime_from_control_store()
        self._send_json(
            200,
            {
                "ok": True,
                "enabled": enable,
                "encrypt_pseudonym_maps": self._state.control_store.get().encrypt_pseudonym_maps,
                "migrated_count": sum(1 for r in results if r["changed"]),
                "results": results,
            },
        )

    def _handle_get_mirrors_preview(self, query: str) -> None:
        # Strictly loopback-only + requires valid Control Center token (NEVER open unauthenticated).
        self._enforce_loopback_only()
        self._enforce_control_token_guard()
        if self._state.mirrors_root is None:
            raise _HttpRequestError(
                503,
                "service_unavailable",
                "mirrors_not_configured",
                "Mirror management is not configured on this server.",
            )

        qs = urllib.parse.parse_qs(query, keep_blank_values=True)
        proj_vals = qs.get("project") or []
        path_vals = qs.get("path") or []
        if len(proj_vals) != 1 or len(path_vals) != 1:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "invalid_preview_query",
                "Query parameters 'project' and 'path' are required (single value each).",
            )
        project_id = _validate_mirror_project_id_strict(proj_vals[0], field_name="project")
        raw_rel = path_vals[0]
        if (
            not isinstance(raw_rel, str)
            or not raw_rel.strip()
            or raw_rel.strip().startswith("~")
        ):
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "invalid_preview_path",
                "Query parameter 'path' must be a valid safe relative path.",
            )
        try:
            norm_rel = _validate_safe_relpath(raw_rel, label="preview path")
        except MirrorSecurityError as exc:
            raise _HttpRequestError(
                400, "invalid_request_error", "invalid_preview_path", self._scrub_warning(exc)
            ) from exc
        if any(part.lower() == ".git" for part in norm_rel.split("/")):
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "invalid_preview_path",
                "Refusing preview of .git internal paths.",
            )

        # Refuse hard-locked secret/credential files and non-text/non-Markdown extensions BEFORE opening.
        if _is_hard_locked_secret_file(norm_rel):
            raise _HttpRequestError(
                403,
                "forbidden",
                "secret_file_blocked",
                "Hard-locked secret or credential files cannot be previewed.",
            )
        if Path(norm_rel).suffix.lower() not in _PREVIEW_ALLOWED_EXTS:
            raise _HttpRequestError(
                403,
                "forbidden",
                "unsupported_preview_file_type",
                "Preview is restricted to regular Markdown and plain-text notes (.md, .markdown, .txt, .rst).",
            )

        try:
            with self._state.mirrors_lock:
                reg = MirrorProjectRegistry.load_or_create(self._state.mirrors_root)
                entry = reg.get(project_id)
        except (MirrorSecurityError, MirrorConflictError, ContractValidationError, OSError) as exc:
            raise _HttpRequestError(
                500, "internal_error", "mirror_registry_error", self._scrub_warning(exc)
            ) from exc
        if entry is None:
            raise _HttpRequestError(
                404, "not_found", "mirror_not_found", "Onboarded mirror project not found."
            )

        source_root = Path(entry.source_root)
        try:
            raw_bytes, truncated = _read_preview_file_nofollow(
                source_root,
                norm_rel,
                max_bytes=DEFAULT_MAX_PREVIEW_BYTES,
            )
        except FileNotFoundError as exc:
            raise _HttpRequestError(
                404, "not_found", "preview_file_not_found", "Requested note was not found."
            ) from exc
        except MirrorSecurityError as exc:
            raise _HttpRequestError(
                403, "forbidden", "preview_path_forbidden", self._scrub_warning(exc, source_root)
            ) from exc
        except OSError as exc:
            raise _HttpRequestError(
                403, "forbidden", "preview_read_forbidden", self._scrub_warning(exc, source_root)
            ) from exc

        if b"\x00" in raw_bytes:
            raise _HttpRequestError(
                403,
                "forbidden",
                "binary_file_blocked",
                "Binary files cannot be previewed.",
            )
        content = raw_bytes.decode("utf-8", errors="replace")

        # Content-level check for hard-locked secret files (PEM keys, secret frontmatter tags).
        if _is_hard_locked_secret_file(norm_rel, content):
            raise _HttpRequestError(
                403,
                "forbidden",
                "secret_file_blocked",
                "File contains hard-locked secret markers and cannot be previewed.",
            )

        ctrl_settings = self._state.control_store.get()
        override = resolve_strict_override(
            norm_rel,
            strict_allowlist=ctrl_settings.mirror_strict_allowlist,
            strict_additions=ctrl_settings.mirror_strict_additions,
        )
        is_allowlisted = override == "normal"
        is_manual_sensitive = override == "sensitive"
        is_strict = (
            classify_note_sensitivity(norm_rel, content) == SensitivityLevel.STRICT
            or is_manual_sensitive
        )
        if not is_strict:
            try:
                preview_state_dir = Path(entry.state_dir)
                preview_ks = (
                    self._resolve_mirror_keystore(preview_state_dir)
                    if self._mirror_store_is_encrypted(preview_state_dir, entry.project_id)
                    else None
                )
                pstore = ProjectPseudonymStore.load(
                    preview_state_dir,
                    entry.project_id,
                    keystore=preview_ks,
                )
                if norm_rel in pstore.strict_excluded_files():
                    is_strict = True
            except Exception:
                pass

        self._send_json(
            200,
            {
                "ok": True,
                "project_id": project_id,
                "relpath": norm_rel,
                "content": content,
                "truncated": truncated,
                "is_strict": is_strict,
                "is_allowlisted": is_allowlisted,
            },
        )

    @staticmethod
    def _parse_single_clean_query_param(
        qs: Mapping[str, list[str]],
        name: str,
        *,
        error_code: str,
        max_chars: int,
    ) -> str:
        vals = qs.get(name) or []
        if len(vals) > 1:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                error_code,
                f"Duplicate '{name}' query parameters are not permitted.",
            )
        raw_val = vals[0] if vals else ""
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_val):
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                error_code,
                f"Control characters are not permitted in '{name}'.",
            )
        cleaned = raw_val.strip()
        if len(cleaned) > max_chars:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                error_code,
                f"Query parameter '{name}' exceeds {max_chars} characters.",
            )
        return cleaned

    def _handle_get_mirrors_files(self, query: str) -> None:
        # Strictly loopback-only or authenticated private Tailscale tailnet (blocks Funnel/untrusted).
        self._enforce_loopback_only()
        if self._state.mirrors_root is None:
            raise _HttpRequestError(
                503,
                "service_unavailable",
                "mirrors_not_configured",
                "Mirror management is not configured on this server.",
            )

        qs = urllib.parse.parse_qs(query, keep_blank_values=True)
        proj_vals = qs.get("project") or []
        if len(proj_vals) != 1:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "invalid_project_id",
                "Query parameter 'project' is required (single value).",
            )
        project_id = _validate_mirror_project_id_strict(proj_vals[0], field_name="project")
        limit = self._parse_optional_int_query(
            qs,
            "limit",
            default=DEFAULT_MIRROR_FILES_LIMIT,
            lo=1,
            hi=MAX_MIRROR_FILES_LIMIT,
            error_code="invalid_limit",
        )

        q_clean = self._parse_single_clean_query_param(
            qs,
            "q",
            error_code="invalid_query",
            max_chars=MAX_MIRROR_FILES_QUERY_CHARS,
        )
        q_lower = q_clean.lower()

        raw_pref = self._parse_single_clean_query_param(
            qs,
            "prefix",
            error_code="invalid_prefix",
            max_chars=260,
        )
        prefix_clean = ""
        if raw_pref:
            if "\\" in raw_pref:
                raise _HttpRequestError(
                    400,
                    "invalid_request_error",
                    "invalid_prefix",
                    "Backslashes are not permitted in 'prefix'.",
                )
            if raw_pref.startswith(("/", "~")) or re.match(r"^[A-Za-z]:", raw_pref):
                raise _HttpRequestError(
                    400,
                    "invalid_request_error",
                    "invalid_prefix",
                    "Absolute paths are not permitted in 'prefix'.",
                )
            if any(part == ".." for part in raw_pref.split("/")):
                raise _HttpRequestError(
                    400,
                    "invalid_request_error",
                    "invalid_prefix",
                    "Parent traversal '..' is not permitted in 'prefix'.",
                )
            norm_pref = raw_pref[:-3] if raw_pref.endswith("/**") else raw_pref
            norm_pref = norm_pref.rstrip("/")
            if not norm_pref:
                raise _HttpRequestError(
                    400,
                    "invalid_request_error",
                    "invalid_prefix",
                    "Query parameter 'prefix' is invalid.",
                )
            try:
                prefix_clean = _validate_safe_relpath(norm_pref, label="prefix")
            except MirrorSecurityError as exc:
                raise _HttpRequestError(
                    400, "invalid_request_error", "invalid_prefix", self._scrub_warning(exc)
                ) from exc
            if any(part.lower() == ".git" for part in prefix_clean.split("/")):
                raise _HttpRequestError(
                    400,
                    "invalid_request_error",
                    "invalid_prefix",
                    "Refusing '.git' prefix.",
                )

        try:
            with self._state.mirrors_lock:
                reg = MirrorProjectRegistry.load_or_create(self._state.mirrors_root)
                entry = reg.get(project_id)
        except (MirrorSecurityError, MirrorConflictError, ContractValidationError, OSError) as exc:
            raise _HttpRequestError(
                500, "internal_error", "mirror_registry_error", self._scrub_warning(exc)
            ) from exc
        if entry is None:
            raise _HttpRequestError(
                404, "not_found", "mirror_not_found", "Onboarded mirror project not found."
            )

        manifest: dict[str, Any] = {}
        state_dir = Path(entry.state_dir)
        is_encrypted = self._mirror_store_is_encrypted(state_dir, entry.project_id)
        store_path = (
            state_dir / ProjectPseudonymStore.ENCRYPTED_FILENAME
            if is_encrypted
            else state_dir / ProjectPseudonymStore.FILENAME
        )
        try:
            mst = os.lstat(store_path)
            if not stat.S_ISLNK(mst.st_mode) and stat.S_ISREG(mst.st_mode):
                files_ks = self._resolve_mirror_keystore(state_dir) if is_encrypted else None
                pstore = ProjectPseudonymStore.load(state_dir, entry.project_id, keystore=files_ks)
                manifest = dict(pstore.file_manifest)
        except FileNotFoundError:
            manifest = {}
        except OptionalDependencyError as exc:
            raise _HttpRequestError(
                503,
                "service_unavailable",
                "encryption_unavailable",
                "Optional 'cryptography' package is required to inspect an encrypted mirror.",
            ) from exc
        except KeyStoreError as exc:
            raise _HttpRequestError(
                500, "internal_error", "keystore_error", self._scrub_warning(exc)
            ) from exc
        except (MirrorSecurityError, MirrorConflictError, ContractValidationError, OSError) as exc:
            raise _HttpRequestError(
                500, "internal_error", "mirror_store_error", self._scrub_warning(exc)
            ) from exc

        ctrl_settings = self._state.control_store.get()
        allowlist = ctrl_settings.mirror_strict_allowlist
        additions = ctrl_settings.mirror_strict_additions

        total_files = 0
        folder_counts: dict[str, list[int]] = {}
        matched_files: list[dict[str, Any]] = []

        for raw_rel in sorted(manifest.keys()):
            meta = manifest.get(raw_rel)
            try:
                norm_rel = _validate_safe_relpath(str(raw_rel), label="manifest relpath")
            except MirrorSecurityError:
                continue
            parts = norm_rel.split("/")
            if any(part.lower() == ".git" for part in parts):
                continue
            raw_reason = meta.get("strict_reason") if isinstance(meta, Mapping) else None
            if _is_hard_locked_secret_file(norm_rel) or raw_reason in ("hard_secret", "hard_floor_secret_blocked"):
                continue

            total_files += 1
            is_sensitive = bool(isinstance(meta, Mapping) and meta.get("excluded_strict", False))
            if is_sensitive:
                reason = (
                    raw_reason
                    if isinstance(raw_reason, str) and raw_reason in VALID_SENSITIVE_REASONS
                    else "sensitive_content"
                )
            else:
                reason = ""

            dir_parts = parts[:-1]
            for depth in range(1, len(dir_parts) + 1):
                folder_prefix = "/".join(dir_parts[:depth])
                if prefix_clean and not (
                    folder_prefix == prefix_clean or folder_prefix.startswith(prefix_clean + "/")
                ):
                    continue
                bucket = folder_counts.get(folder_prefix)
                if bucket is None:
                    folder_counts[folder_prefix] = [1, 1 if is_sensitive else 0]
                else:
                    bucket[0] += 1
                    if is_sensitive:
                        bucket[1] += 1

            if prefix_clean and not (
                norm_rel == prefix_clean or norm_rel.startswith(prefix_clean + "/")
            ):
                continue
            if q_lower and q_lower not in norm_rel.lower():
                continue
            if len(matched_files) < limit:
                override = resolve_strict_override(
                    norm_rel,
                    strict_allowlist=allowlist,
                    strict_additions=additions,
                )
                matched_files.append(
                    {
                        "path": norm_rel,
                        "is_sensitive": is_sensitive,
                        "reason": reason,
                        "manual_sensitive": override == "sensitive",
                        "manual_normal": override == "normal",
                    }
                )

        folders_out = [
            {
                "path": f"{fp}/**",
                "count": counts[0],
                "sensitive_count": counts[1],
            }
            for fp, counts in sorted(
                folder_counts.items(),
                key=lambda item: (-item[1][1], item[0]),
            )[:MAX_MIRROR_FILES_FOLDERS]
        ]

        self._send_json(
            200,
            {
                "ok": True,
                "project_id": project_id,
                "total_files": total_files,
                "folders": folders_out,
                "files": matched_files,
            },
        )

    def _serialize_proposal_for_api(self, proposal: StagedProposal) -> dict[str, Any]:
        created_at = _sanitize_iso8601_timestamp(proposal.created_at)
        expires_at = _compute_proposal_expires_at(created_at)
        files_out: list[dict[str, Any]] = []
        for sf in proposal.files:
            diff_text = sf.diff_preview or ""
            if len(diff_text) > DEFAULT_MAX_PROPOSAL_DIFF_CHARS:
                diff_text = diff_text[:DEFAULT_MAX_PROPOSAL_DIFF_CHARS]
            has_conflict = sf.status in ("conflict", "unresolved_placeholders", "strict_blocked") or bool(
                sf.conflict_reason
            )
            files_out.append(
                {
                    "project_id": sf.project_id,
                    "relpath": sf.real_relpath,
                    "action": sf.action,
                    "status": sf.status,
                    "file_mode": int(sf.file_mode),
                    "file_mode_octal": f"{int(sf.file_mode) & 0o777:04o}",
                    "added_lines": _safe_nonneg_int(sf.added_lines),
                    "removed_lines": _safe_nonneg_int(sf.removed_lines),
                    "has_conflict": has_conflict,
                    "conflict_reason": sf.conflict_reason,
                    "unified_diff": diff_text,
                }
            )
        diff_risk_report = scan_diff_risks(proposal.files)
        review_summary = self._state.proposal_reviews.get(proposal.proposal_id)
        if isinstance(review_summary, Mapping):
            ai_reviewed = bool(
                review_summary.get("ai_reviewed", review_summary.get("status") == "ok")
            )
            review_status = str(
                review_summary.get("status") or ("ok" if ai_reviewed else "not_ai_reviewed")
            )
            spotlight_bullets = list(review_summary.get("spotlight_bullets") or ())
        else:
            ai_reviewed = False
            review_status = "not_ai_reviewed"
            spotlight_bullets = []
        return {
            "proposal_id": proposal.proposal_id,
            "project_id": proposal.project_ids[0] if proposal.project_ids else "",
            "project_ids": list(proposal.project_ids),
            "created_at": created_at,
            "expires_at": expires_at,
            "file_count": len(files_out),
            "files": files_out,
            "diff_risk": diff_risk_report.to_dict(),
            "review_summary": review_summary,
            "review_status": review_status,
            "ai_reviewed": ai_reviewed,
            "not_ai_reviewed": not ai_reviewed,
            "spotlight_bullets": spotlight_bullets,
        }

    def _handle_get_proposals(self) -> None:
        self._enforce_loopback_only()
        self._enforce_control_token_guard()
        if self._state.proposals_dir is None:
            self._send_json(200, {"configured": False, "proposals": [], "proposal_count": 0})
            return
        try:
            with self._state.proposals_lock:
                store = StagedProposalStore(self._state.proposals_dir)
                store.gc_expired()
                active = store.list_active()
                serialized = [self._serialize_proposal_for_api(p) for p in active]
        except (MirrorSecurityError, MirrorConflictError, ContractValidationError, OSError) as exc:
            raise _HttpRequestError(
                500, "internal_error", "proposals_list_error", self._scrub_warning(exc)
            ) from exc
        self._send_json(
            200,
            {
                "configured": True,
                "proposals": serialized,
                "proposal_count": len(serialized),
            },
        )

    def _run_optional_proposal_review(
        self,
        proposal: StagedProposal,
        project_configs: Mapping[str, ProjectMirrorConfig],
        ctrl_settings: ControlCenterSettings,
        selected_paths: Sequence[str] | None,
    ) -> dict[str, Any] | None:
        review_mode = ctrl_settings.reconciler_review_mode
        if review_mode == "off":
            return None

        selected_set: set[str] | None = None
        if selected_paths is not None:
            selected_set = {
                norm
                for p in selected_paths
                if isinstance(p, str) and (norm := _normalize_filter_relpath(p))
            }
        review_inputs: list[ReconcilerFileInput] = []
        for sf in proposal.files:
            if selected_set is not None:
                if (
                    sf.real_relpath not in selected_set
                    and sf.mirror_relpath not in selected_set
                    and f"{sf.project_id}/{sf.real_relpath}" not in selected_set
                    and f"{sf.project_id}/{sf.mirror_relpath}" not in selected_set
                ):
                    continue
            cfg = project_configs.get(sf.project_id)
            real_excerpt = ""
            if cfg is not None:
                try:
                    raw_real, _ = _read_preview_file_nofollow(
                        cfg.source_root, sf.real_relpath, max_bytes=4096
                    )
                    if b"\x00" not in raw_real:
                        real_excerpt = raw_real.decode("utf-8", errors="replace")
                except Exception:
                    real_excerpt = ""
            review_inputs.append(
                ReconcilerFileInput(
                    relpath=sf.real_relpath,
                    action=sf.action,
                    status=sf.status,
                    conflict_reason=sf.conflict_reason or "",
                    real_content_excerpt=real_excerpt,
                    proposed_content_excerpt=(sf.restored_content or "")[:4096],
                    diff_excerpt=(sf.diff_preview or "")[:4096],
                    file_mode=int(sf.file_mode),
                )
            )
        if not review_inputs:
            return None

        def _fail_closed_error_review(summary: str, error_msg: str) -> dict[str, Any]:
            clean_err = self._scrub_warning(error_msg)
            err_dict: dict[str, Any] = {
                "schema_version": "reconciler_review.v1",
                "status": "error",
                "verdict": "skipped",
                "model": ctrl_settings.local_chat_model or "",
                "endpoint_label": "local_chat_url",
                "findings": [],
                "spotlight_bullets": [],
                "ai_reviewed": False,
                "not_ai_reviewed": True,
                "conflict_resolutions": [],
                "summary": summary,
                "elapsed_ms": 0.0,
                "bytes_sent_to_cloud": 0,
                "triggers": [],
                "error": clean_err,
            }
            self._state.proposal_reviews[proposal.proposal_id] = {
                "status": "error",
                "verdict": "skipped",
                "summary": summary,
                "findings_count": 0,
                "spotlight_bullets": [],
                "ai_reviewed": False,
                "not_ai_reviewed": True,
                "bytes_sent_to_cloud": 0,
            }
            return err_dict

        reviewer = self._state.reconciler_reviewer
        if reviewer is None:
            if not ctrl_settings.local_chat_url:
                return None
            try:
                reviewer = LocalReconcilerReviewer(
                    base_url=ctrl_settings.local_chat_url,
                    model=ctrl_settings.local_chat_model or "local-reader",
                    connect_probe_s=1.0,
                    timeout_s=20.0,
                )
            except EgressBlockedError as exc:
                return _fail_closed_error_review(
                    "Local review endpoint blocked by local-only egress policy.",
                    str(exc),
                )
            except (ContractValidationError, ValueError):
                return None

        diff_risk_report = scan_diff_risks(proposal.files)
        try:
            rev_res = reviewer.review(
                review_inputs,
                mode=review_mode,
                diff_risk=diff_risk_report,
            )
        except EgressBlockedError as exc:
            return _fail_closed_error_review(
                "Local review request blocked by local-only egress policy.",
                str(exc),
            )
        rev_dict = rev_res.to_dict()
        # Enforce strict 0-cloud-bytes invariant in returned payload.
        rev_dict["bytes_sent_to_cloud"] = 0
        rev_dict["not_ai_reviewed"] = not bool(rev_res.ai_reviewed)
        rev_dict["diff_risk"] = diff_risk_report.to_dict()
        self._state.proposal_reviews[proposal.proposal_id] = {
            "status": rev_res.status,
            "verdict": rev_res.verdict,
            "summary": rev_res.summary,
            "findings_count": len(rev_res.findings),
            "findings": [f.to_dict() for f in rev_res.findings],
            "spotlight_bullets": list(rev_res.spotlight_bullets),
            "ai_reviewed": bool(rev_res.ai_reviewed),
            "not_ai_reviewed": not bool(rev_res.ai_reviewed),
            "bytes_sent_to_cloud": 0,
        }
        return rev_dict

    def _execute_proposal_apply(
        self,
        raw_proposal_id: str,
        *,
        force: bool = False,
        selected_paths: list[str] | None = None,
        enforce_deterministic_risk_gate: bool = False,
    ) -> tuple[int, dict[str, Any]]:
        try:
            proposal_id = _validate_proposal_id(raw_proposal_id)
        except (MirrorSecurityError, ContractValidationError) as exc:
            raise _HttpRequestError(
                400, "invalid_request_error", "invalid_proposal_id", str(exc)
            ) from exc

        if self._state.proposals_dir is None:
            raise _HttpRequestError(
                503,
                "service_unavailable",
                "proposals_not_configured",
                "Staged proposals are not configured on this server.",
            )
        if self._state.mirrors_root is None:
            raise _HttpRequestError(
                503,
                "service_unavailable",
                "mirrors_not_configured",
                "Mirror management is not configured on this server.",
            )

        ctrl_settings = self._state.control_store.get()

        with self._state.proposals_lock:
            store = StagedProposalStore(self._state.proposals_dir)
            try:
                proposal = store.load(proposal_id)
            except (MirrorSecurityError, MirrorConflictError, ContractValidationError, OSError) as exc:
                raise _HttpRequestError(
                    400, "invalid_request_error", "invalid_proposal", self._scrub_warning(exc)
                ) from exc
            if proposal is None:
                raise _HttpRequestError(
                    404, "not_found", "proposal_not_found", "Staged proposal not found."
                )

            with self._state.mirrors_lock:
                try:
                    reg = MirrorProjectRegistry.load_or_create(self._state.mirrors_root)
                except (MirrorSecurityError, MirrorConflictError, ContractValidationError, OSError) as exc:
                    raise _HttpRequestError(
                        500, "internal_error", "mirror_registry_error", self._scrub_warning(exc)
                    ) from exc
                needed_pids = list(dict.fromkeys([*proposal.project_ids, *(sf.project_id for sf in proposal.files)]))
                project_configs: dict[str, ProjectMirrorConfig] = {}
                for pid in needed_pids:
                    entry = reg.get(pid)
                    if entry is None:
                        raise _HttpRequestError(
                            404,
                            "not_found",
                            "mirror_not_found",
                            f"Mirror project {pid!r} referenced by proposal is not onboarded.",
                        )
                    project_configs[pid] = self._build_live_mirror_config_for_entry(entry, ctrl_settings)
                source_roots = [cfg.source_root for cfg in project_configs.values()]

                review_result = self._run_optional_proposal_review(
                    proposal,
                    project_configs,
                    ctrl_settings,
                    selected_paths,
                )
                if review_result is not None and not force:
                    rev_verdict = str(review_result.get("verdict") or "").strip().lower()
                    if is_review_result_blocked(review_result):
                        block_msg = (
                            "Local reconciler review reported blockers; pass force=true to override."
                            if rev_verdict in ("block", "blockers")
                            else "Local reconciler review failed or returned an unverified result; pass force=true to override."
                        )
                        return 409, {
                            "ok": False,
                            "proposal_id": proposal_id,
                            "project_ids": list(needed_pids),
                            "blocked_by_review": True,
                            "proposal_deleted": False,
                            "applied_files": [],
                            "deleted_files": [],
                            "conflict_files": [],
                            "skipped_files": [],
                            "strict_blocked_files": [],
                            "review_result": review_result,
                            "warnings": [block_msg],
                            "error": {
                                "type": "reconciler_review_blocked",
                                "code": "review_blocked",
                                "message": block_msg,
                            },
                        }

                if not force and enforce_deterministic_risk_gate:
                    if selected_paths is not None:
                        sel_set = {
                            norm
                            for p in selected_paths
                            if isinstance(p, str) and (norm := _normalize_filter_relpath(p))
                        }
                        files_to_scan = tuple(
                            sf
                            for sf in proposal.files
                            if (
                                sf.real_relpath in sel_set
                                or sf.mirror_relpath in sel_set
                                or f"{sf.project_id}/{sf.real_relpath}" in sel_set
                                or f"{sf.project_id}/{sf.mirror_relpath}" in sel_set
                            )
                        )
                    else:
                        files_to_scan = proposal.files
                    diff_risk_report = scan_diff_risks(files_to_scan)
                    has_high_risk = (
                        diff_risk_report.risk_level == "high"
                        or any(f.severity == "high" for f in diff_risk_report.flags)
                    )
                    if has_high_risk:
                        high_flags = [f for f in diff_risk_report.flags if f.severity == "high"]
                        risk_bullets = list(diff_risk_report.spotlight_bullets(max_items=5))
                        det_summary = (
                            f"Deterministic Layer-1 safety scan flagged {len(high_flags)} high-risk diff issue(s)."
                        )
                        if review_result is None:
                            review_result = {
                                "schema_version": "reconciler_review.v1",
                                "status": "ok",
                                "verdict": "blockers",
                                "ai_reviewed": False,
                                "not_ai_reviewed": True,
                                "approved": False,
                                "blocked": True,
                                "model": "",
                                "endpoint_label": "deterministic_layer1",
                                "findings": [
                                    {
                                        "severity": "blocker",
                                        "path": f.path,
                                        "line": f.line,
                                        "summary": f.title,
                                        "suggestion": f.detail,
                                    }
                                    for f in high_flags
                                ],
                                "conflict_resolutions": [],
                                "spotlight_bullets": risk_bullets,
                                "summary": det_summary,
                                "elapsed_ms": 0.0,
                                "bytes_sent_to_cloud": 0,
                                "triggers": ["deterministic_high_risk"],
                                "error": None,
                                "diff_risk": diff_risk_report.to_dict(),
                            }
                        else:
                            merged = dict(review_result)
                            merged["diff_risk"] = diff_risk_report.to_dict()
                            existing_bullets = list(merged.get("spotlight_bullets") or [])
                            for b in risk_bullets:
                                if b not in existing_bullets:
                                    existing_bullets.append(b)
                            merged["spotlight_bullets"] = existing_bullets[:5]
                            merged["blocked"] = True
                            merged["verdict"] = "blockers"
                            existing_summary = str(merged.get("summary") or "").strip()
                            merged["summary"] = (
                                f"{det_summary} {existing_summary}".strip()
                                if existing_summary
                                else det_summary
                            )
                            review_result = merged
                        block_msg = (
                            f"{det_summary} Review the full diff or reply `apply force` to override."
                        )
                        return 409, {
                            "ok": False,
                            "proposal_id": proposal_id,
                            "project_ids": list(needed_pids),
                            "blocked_by_review": True,
                            "proposal_deleted": False,
                            "applied_files": [],
                            "deleted_files": [],
                            "conflict_files": [],
                            "skipped_files": [],
                            "strict_blocked_files": [],
                            "review_result": review_result,
                            "warnings": [block_msg],
                            "error": {
                                "type": "reconciler_review_blocked",
                                "code": "deterministic_risk_blocked",
                                "message": block_msg,
                            },
                        }

                has_vault_project = any(cfg.profile == "vault" for cfg in project_configs.values())
                vault_learned_names = (
                    self._state.load_vault_learned_names(
                        profile="vault",
                        ctrl_settings=ctrl_settings,
                    )
                    if has_vault_project
                    else ()
                )

                apply_keystore: MirrorKeyStore | None = None
                any_encrypted = any(
                    self._state.mirror_store_is_encrypted(cfg.state_dir, cfg.project_id)
                    for cfg in project_configs.values()
                )
                if project_configs and (any_encrypted or self._state.mirror_keystore is not None):
                    first_state_dir = next(iter(project_configs.values())).state_dir
                    try:
                        apply_keystore = self._state.resolve_mirror_keystore(first_state_dir)
                        if isinstance(apply_keystore, KeyFileKeyStore):
                            for cfg in project_configs.values():
                                apply_keystore.validate_separated_from(cfg.state_dir)
                    except KeyStoreError as exc:
                        raise _HttpRequestError(
                            500,
                            "internal_error",
                            "keystore_error",
                            self._scrub_warning(exc, *source_roots),
                        ) from exc

                try:
                    apply_results = apply_staged_proposal(
                        proposal,
                        project_configs,
                        selected_paths=selected_paths,
                        force_conflicts=force,
                        keystore=apply_keystore,
                        learned_person_names=vault_learned_names,
                    )
                except OptionalDependencyError as exc:
                    raise _HttpRequestError(
                        503,
                        "service_unavailable",
                        "encryption_unavailable",
                        "Optional 'cryptography' package is required to apply a proposal on an encrypted mirror.",
                    ) from exc
                except KeyStoreError as exc:
                    raise _HttpRequestError(
                        500,
                        "internal_error",
                        "keystore_error",
                        self._scrub_warning(exc, *source_roots),
                    ) from exc
                except MirrorSecurityError as exc:
                    raise _HttpRequestError(
                        403, "forbidden", "proposal_apply_forbidden", self._scrub_warning(exc, *source_roots)
                    ) from exc
                except (MirrorConflictError, ContractValidationError, ValueError) as exc:
                    raise _HttpRequestError(
                        409, "conflict", "proposal_apply_conflict", self._scrub_warning(exc, *source_roots)
                    ) from exc

                applied_files: list[str] = []
                deleted_files: list[str] = []
                conflict_files: list[str] = []
                skipped_files: list[str] = []
                strict_blocked_files: list[str] = []
                warnings: list[str] = []
                registry_dirty = False

                for pid, res in apply_results.items():
                    applied_files.extend(res.applied_files)
                    deleted_files.extend(res.deleted_files)
                    conflict_files.extend(res.conflict_files)
                    skipped_files.extend(res.skipped_files)
                    strict_blocked_files.extend(res.strict_blocked_files)
                    warnings.extend(
                        self._scrub_warning(w, *source_roots) for w in res.warnings if str(w).strip()
                    )
                    if res.resync_result is not None:
                        reg.upsert(project_configs[pid], res.resync_result)
                        registry_dirty = True

                if registry_dirty:
                    try:
                        reg.save()
                    except (MirrorSecurityError, MirrorConflictError, ContractValidationError, OSError) as exc:
                        raise _HttpRequestError(
                            500, "internal_error", "mirror_registry_error", self._scrub_warning(exc, *source_roots)
                        ) from exc

            has_conflicts = bool(conflict_files or strict_blocked_files)
            proposal_deleted = False
            if not has_conflicts and not skipped_files:
                proposal_deleted = store.delete(proposal_id)
                self._state.proposal_reviews.pop(proposal_id, None)
            self._invalidate_mirrors_cache()

            status_code = 409 if has_conflicts else 200
            resp_payload: dict[str, Any] = {
                "ok": not has_conflicts,
                "proposal_id": proposal_id,
                "project_ids": list(needed_pids),
                "proposal_deleted": proposal_deleted,
                "applied_files": applied_files,
                "deleted_files": deleted_files,
                "conflict_files": conflict_files,
                "skipped_files": skipped_files,
                "strict_blocked_files": strict_blocked_files,
                "review_result": review_result,
                "warnings": warnings,
            }
            if has_conflicts:
                resp_payload["error"] = {
                    "type": "conflict",
                    "code": "proposal_conflicts_remaining",
                    "message": "Proposal has unresolved conflicts or STRICT-blocked files; staged proposal retained.",
                }
            return status_code, resp_payload

    def _execute_proposal_reject(self, raw_proposal_id: str) -> tuple[int, dict[str, Any]]:
        try:
            proposal_id = _validate_proposal_id(raw_proposal_id)
        except (MirrorSecurityError, ContractValidationError) as exc:
            raise _HttpRequestError(
                400, "invalid_request_error", "invalid_proposal_id", str(exc)
            ) from exc

        if self._state.proposals_dir is None:
            raise _HttpRequestError(
                503,
                "service_unavailable",
                "proposals_not_configured",
                "Staged proposals are not configured on this server.",
            )

        try:
            with self._state.proposals_lock:
                store = StagedProposalStore(self._state.proposals_dir)
                deleted = store.delete(proposal_id)
                self._state.proposal_reviews.pop(proposal_id, None)
        except (MirrorSecurityError, MirrorConflictError, ContractValidationError, OSError) as exc:
            raise _HttpRequestError(
                500, "internal_error", "proposal_reject_failed", self._scrub_warning(exc)
            ) from exc

        self._invalidate_mirrors_cache()
        return 200, {
            "ok": True,
            "proposal_id": proposal_id,
            "deleted": bool(deleted),
        }

    def _handle_post_proposal_apply(self, raw_proposal_id: str, payload: Mapping[str, Any]) -> None:
        force = payload.get("force", False)
        if not isinstance(force, bool):
            raise _HttpRequestError(
                400, "invalid_request_error", "invalid_force_flag", "Field 'force' must be a boolean."
            )
        raw_selected = payload.get("selected_paths")
        selected_paths: list[str] | None = None
        if raw_selected is not None:
            if not isinstance(raw_selected, list) or any(
                not isinstance(p, str) or not p.strip() for p in raw_selected
            ):
                raise _HttpRequestError(
                    400,
                    "invalid_request_error",
                    "invalid_selected_paths",
                    "Field 'selected_paths' must be a list of non-empty relative paths.",
                )
            selected_paths = [p.strip() for p in raw_selected]

        status_code, resp_payload = self._execute_proposal_apply(
            raw_proposal_id,
            force=force,
            selected_paths=selected_paths,
            enforce_deterministic_risk_gate=False,
        )
        self._send_json(status_code, resp_payload)

    def _handle_post_proposal_reject(self, raw_proposal_id: str) -> None:
        status_code, resp_payload = self._execute_proposal_reject(raw_proposal_id)
        self._send_json(status_code, resp_payload)

    def _resolve_diagnostics_runner(self, name: str) -> Callable[..., Any] | None:
        if name == "selftest" and self._state.selftest_runner is not None:
            return self._state.selftest_runner
        if name == "doctor" and self._state.doctor_runner is not None:
            return self._state.doctor_runner
        if name == "bug_report" and self._state.bug_report_builder is not None:
            return self._state.bug_report_builder
        if name == "cloud_retention_detector" and self._state.cloud_retention_detector is not None:
            return self._state.cloud_retention_detector
        if name == "cloud_retention_applier" and self._state.cloud_retention_applier is not None:
            return self._state.cloud_retention_applier
        with _DEFAULT_DIAGNOSTICS_LOCK:
            return _DEFAULT_DIAGNOSTICS_RUNNERS.get(name)

    @staticmethod
    def _empty_cloud_retention_payload() -> dict[str, Any]:
        return {
            "schema_version": "cloud_retention.v1",
            "connected_provider_ids": [],
            "providers": [],
            "summary": {
                "connected_total": 0,
                "connected_done": 0,
                "cli_needs_fix_count": 0,
            },
        }

    def _build_cloud_retention_payload(
        self,
        settings: ControlCenterSettings,
        *,
        trusted: bool,
    ) -> dict[str, Any]:
        if not trusted:
            return self._empty_cloud_retention_payload()
        detector = self._resolve_diagnostics_runner("cloud_retention_detector")
        if detector is None:
            return self._empty_cloud_retention_payload()
        try:
            raw = detector(
                checked_providers=settings.cloud_retention_checked_providers,
                zdr_enabled=settings.openrouter_zdr_enabled,
            )
            if isinstance(raw, Mapping):
                return dict(raw)
        except Exception:
            pass
        return self._empty_cloud_retention_payload()

    def _invoke_cloud_retention_detector(
        self,
        detector: Callable[..., Any],
        settings: ControlCenterSettings,
    ) -> dict[str, Any]:
        try:
            status = detector(
                checked_providers=settings.cloud_retention_checked_providers,
                zdr_enabled=settings.openrouter_zdr_enabled,
            )
        except Exception as exc:
            raise _HttpRequestError(
                500,
                "server_error",
                "cloud_retention_failed",
                self._scrub_warning(f"Cloud retention check failed ({type(exc).__name__})."),
            ) from exc
        if not isinstance(status, Mapping):
            raise _HttpRequestError(
                500,
                "server_error",
                "cloud_retention_failed",
                "Invalid cloud retention status payload.",
            )
        return dict(status)

    def _handle_get_control_retention(self) -> None:
        self._enforce_control_write_guard()
        detector = self._resolve_diagnostics_runner("cloud_retention_detector")
        if detector is None:
            self._send_json(503, {"ok": False, "error": "cloud_retention_unavailable"})
            return
        settings = self._state.control_store.get()
        status = self._invoke_cloud_retention_detector(detector, settings)
        self._send_json(200, {"ok": True, **status})

    def _handle_post_control_retention_apply_cli(self, payload: Mapping[str, Any]) -> None:
        allowed_keys = {"provider_id"}
        unknown_keys = [k for k in payload.keys() if k not in allowed_keys]
        if unknown_keys:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "invalid_retention_request",
                "Unexpected field in cloud retention CLI lockdown request.",
            )
        raw_pid = payload.get("provider_id")
        if not isinstance(raw_pid, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_pid):
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "invalid_provider_id",
                "Field 'provider_id' must be 'claude', 'google', or 'all_connected'.",
            )
        pid = raw_pid.strip().lower()
        if pid not in ("claude", "google", "all_connected"):
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "invalid_provider_id",
                "Field 'provider_id' must be 'claude', 'google', or 'all_connected'.",
            )

        detector = self._resolve_diagnostics_runner("cloud_retention_detector")
        applier = self._resolve_diagnostics_runner("cloud_retention_applier")
        if detector is None or applier is None:
            self._send_json(503, {"ok": False, "error": "cloud_retention_unavailable"})
            return

        settings = self._state.control_store.get()
        targets: list[str]
        if pid == "all_connected":
            cur_status = self._invoke_cloud_retention_detector(detector, settings)
            targets = [
                str(p["id"])
                for p in (cur_status.get("providers") or ())
                if isinstance(p, Mapping)
                and p.get("connected") is True
                and isinstance(p.get("cli_check"), Mapping)
                and p["cli_check"].get("can_auto_fix") is True
                and p["cli_check"].get("status") == "needs_fix"
                and str(p.get("id") or "") in ("claude", "google")
            ]
        else:
            targets = [pid]

        applied: list[dict[str, Any]] = []
        for target_pid in targets:
            try:
                res = applier(target_pid)
            except Exception as exc:
                err_code = str(getattr(exc, "code", "") or "").strip()
                scrubbed = self._scrub_warning(str(exc))
                if err_code == "invalid_provider":
                    raise _HttpRequestError(
                        400,
                        "invalid_request_error",
                        "invalid_provider_id",
                        scrubbed or "Invalid provider_id.",
                    ) from exc
                if err_code in ("symlink_refused", "corrupt_config", "file_too_large") or isinstance(
                    exc, TelemetrySecurityError
                ):
                    raise _HttpRequestError(
                        409,
                        "conflict",
                        err_code or "config_conflict",
                        scrubbed or "Refusing unsafe or corrupt local CLI configuration.",
                    ) from exc
                raise _HttpRequestError(
                    500,
                    "server_error",
                    "cloud_retention_apply_failed",
                    scrubbed or f"Unable to update local CLI config ({type(exc).__name__}).",
                ) from exc
            if isinstance(res, Mapping):
                applied.append(dict(res))

        updated_status = self._invoke_cloud_retention_detector(detector, settings)
        self._send_json(
            200,
            {
                "ok": True,
                "applied": applied,
                "updated_status": updated_status,
            },
        )

    def _enforce_diagnostics_rate_limit(self) -> None:
        now = time.monotonic()
        window_s = float(self._state.config.diagnostics_rate_limit_window_s)
        max_calls = int(self._state.config.diagnostics_rate_limit_max)
        with self._state.diagnostics_rate_lock:
            cutoff = now - window_s
            recent = [ts for ts in self._state.diagnostics_rate_timestamps if ts > cutoff]
            if len(recent) >= max_calls:
                self._state.diagnostics_rate_timestamps = recent
                retry_after = max(1, int(math.ceil(window_s - (now - recent[0]))))
                raise _HttpRequestError(
                    429,
                    "rate_limit_error",
                    "rate_limited",
                    "Diagnostics rate limit exceeded; retry shortly.",
                    extra_headers={"Retry-After": str(retry_after)},
                )
            recent.append(now)
            self._state.diagnostics_rate_timestamps = recent

    def _resolve_diagnostics_state_dir(self) -> Path | None:
        if self._state.control_store.path is not None:
            return self._state.control_store.path.parent
        if self._state.mirrors_root is not None:
            return self._state.mirrors_root.parent
        return None

    def _sanitize_diagnostics_result(self, sanitizer_name: str, raw_res: Any) -> dict[str, Any]:
        sanitizer = self._resolve_diagnostics_runner(sanitizer_name)
        if sanitizer is None:
            raise RuntimeError(f"Diagnostics sanitizer {sanitizer_name!r} is unavailable.")
        sanitized = sanitizer(raw_res)
        if not isinstance(sanitized, dict):
            raise ValueError(f"Diagnostics sanitizer {sanitizer_name!r} returned an invalid payload.")
        return sanitized

    def _run_diagnostics_endpoint(
        self,
        *,
        runner_name: str,
        error_code: str,
        execute: Callable[[Callable[..., Any]], dict[str, Any]],
    ) -> None:
        runner = self._resolve_diagnostics_runner(runner_name)
        if runner is None:
            self._send_json(503, {"ok": False, "error": "diagnostics_unavailable"})
            return
        if not self._state.diagnostics_lock.acquire(blocking=False):
            self._send_json(409, {"ok": False, "error": "already_running"})
            return
        try:
            self._enforce_diagnostics_rate_limit()
            payload = execute(runner)
            self._send_json(200, payload)
        except _HttpRequestError:
            raise
        except Exception as exc:
            text_sanitizer = self._resolve_diagnostics_runner("text_sanitizer")
            if text_sanitizer is not None:
                try:
                    scrubbed_msg = self._scrub_warning(str(text_sanitizer(str(exc))))
                except Exception:
                    scrubbed_msg = f"Diagnostics error ({type(exc).__name__})."
            else:
                scrubbed_msg = f"Diagnostics error ({type(exc).__name__})."
            self._send_json(
                500,
                {
                    "ok": False,
                    "error": error_code,
                    "message": scrubbed_msg,
                },
            )
        finally:
            try:
                self._state.diagnostics_lock.release()
            except RuntimeError:
                pass

    def _handle_post_diagnostics_selftest(self) -> None:
        self._run_diagnostics_endpoint(
            runner_name="selftest",
            error_code="selftest_failed",
            execute=lambda runner: self._sanitize_diagnostics_result("selftest_sanitizer", runner()),
        )

    def _handle_post_diagnostics_doctor(self) -> None:
        self._run_diagnostics_endpoint(
            runner_name="doctor",
            error_code="doctor_failed",
            execute=lambda runner: self._sanitize_diagnostics_result(
                "doctor_sanitizer",
                runner(state_dir=self._resolve_diagnostics_state_dir()),
            ),
        )

    def _handle_post_diagnostics_bug_report(self) -> None:
        def _exec_bug_report(builder: Callable[..., Any]) -> dict[str, Any]:
            doc_runner = self._resolve_diagnostics_runner("doctor")
            st_runner = self._resolve_diagnostics_runner("selftest")
            state_dir = self._resolve_diagnostics_state_dir()
            doc_res = doc_runner(state_dir=state_dir) if doc_runner is not None else None
            st_res = st_runner() if st_runner is not None else None
            settings = self._state.control_store.get()
            raw_payload = builder(
                settings=settings,
                doctor_report=doc_res,
                selftest_report=st_res,
            )
            if not isinstance(raw_payload, Mapping) or not isinstance(raw_payload.get("markdown"), str):
                raise ValueError("Invalid bug report payload.")
            return {
                "ok": bool(raw_payload.get("ok", True)),
                "markdown": str(raw_payload["markdown"]),
                "github_issue_url": str(raw_payload.get("github_issue_url") or ""),
            }

        self._run_diagnostics_endpoint(
            runner_name="bug_report",
            error_code="bug_report_failed",
            execute=_exec_bug_report,
        )

    def _handle_post_gliner_run(self) -> None:
        run_fn = self._state.gliner_run_fn
        if run_fn is None:
            self._send_json(501, {"ok": False, "error": "gliner_not_configured"})
            return
        if not self._state.gliner_run_lock.acquire(blocking=False):
            self._send_json(409, {"ok": False, "error": "already_running"})
            return

        self._state.gliner_running = True
        done_evt = threading.Event()
        outcome: dict[str, Any] = {}

        def _worker() -> None:
            try:
                outcome["result"] = run_fn()
            except Exception as exc:
                outcome["error"] = exc
            finally:
                self._state.gliner_running = False
                try:
                    self._state.gliner_run_lock.release()
                except RuntimeError:
                    pass
                done_evt.set()

        thread = threading.Thread(target=_worker, name="privacy-gliner-run", daemon=True)
        try:
            thread.start()
        except Exception:
            self._state.gliner_running = False
            try:
                self._state.gliner_run_lock.release()
            except RuntimeError:
                pass
            self._send_json(
                500,
                {
                    "ok": False,
                    "status": "error",
                    "error": "gliner_run_failed",
                    "learned_count": 0,
                    "new_names_added": 0,
                    "files_scanned": 0,
                    "last_run_at": "",
                },
            )
            return

        timeout_s = float(self._state.config.gliner_run_timeout_s)
        if not done_evt.wait(timeout=timeout_s):
            self._send_json(
                504,
                {
                    "ok": False,
                    "status": "timeout",
                    "error": "gliner_run_timeout",
                },
            )
            return
        if "error" in outcome:
            self._send_json(
                500,
                {
                    "ok": False,
                    "status": "error",
                    "error": "gliner_run_failed",
                    "learned_count": 0,
                    "new_names_added": 0,
                    "files_scanned": 0,
                    "last_run_at": "",
                },
            )
            return
        self._send_json(200, _sanitize_gliner_run_result(outcome.get("result")))

    def _handle_post_desktop_request_permission(self, payload: Mapping[str, Any]) -> None:
        allowed_keys = {"permission"}
        unknown_keys = [k for k in payload.keys() if k not in allowed_keys]
        if unknown_keys:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "invalid_permission",
                "Unexpected field in desktop permission request.",
            )
        permission = payload.get("permission")
        if not isinstance(permission, str) or permission not in _ALLOWED_DESKTOP_PERMISSIONS:
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "invalid_permission",
                "Field 'permission' must be 'screen_recording' or 'accessibility'.",
            )

        req_fn = self._state.desktop_permission_request_fn
        if req_fn is not None:
            try:
                raw_res = req_fn(permission)
            except Exception as exc:
                raise _HttpRequestError(
                    503,
                    "service_unavailable",
                    "desktop_permission_request_failed",
                    "Desktop permission request could not be completed.",
                ) from exc
            if not isinstance(raw_res, Mapping) or raw_res.get("ok") is False:
                raise _HttpRequestError(
                    503,
                    "service_unavailable",
                    "desktop_permission_request_failed",
                    "Desktop permission request could not be completed.",
                )
            self._send_json(
                200,
                _sanitize_desktop_permission_response(raw_res, permission=permission),
            )
            return

        if sys.platform != "darwin":
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "desktop_permission_unsupported",
                "Native desktop permission prompts are only supported on macOS.",
            )

        try:
            raw_res = _request_macos_desktop_permission(permission)
        except Exception as exc:
            raise _HttpRequestError(
                503,
                "service_unavailable",
                "desktop_permission_request_failed",
                "Desktop permission request could not be completed.",
            ) from exc
        if not isinstance(raw_res, Mapping) or raw_res.get("ok") is False:
            if isinstance(raw_res, Mapping) and raw_res.get("unsupported") is True:
                raise _HttpRequestError(
                    400,
                    "invalid_request_error",
                    "desktop_permission_unsupported",
                    "Native desktop permission prompts are only supported on macOS.",
                )
            raise _HttpRequestError(
                503,
                "service_unavailable",
                "desktop_permission_request_failed",
                "Desktop permission request could not be completed.",
            )
        self._send_json(
            200,
            _sanitize_desktop_permission_response(raw_res, permission=permission),
        )

    def _handle_post_desktop_check(self) -> None:
        current_info = self._build_desktop_driver_capability()
        if current_info.get("screen_recording_granted") is False:
            probe_fn = self._state.desktop_fresh_probe_fn
            fresh: Mapping[str, Any] | None = None
            try:
                candidate = (
                    probe_fn()
                    if probe_fn is not None
                    else _probe_macos_desktop_permissions_fresh()
                )
                if isinstance(candidate, Mapping):
                    fresh = candidate
            except Exception:
                fresh = None

            if fresh is not None and fresh.get("screen_recording_granted") is True:
                updated_info = dict(current_info)
                updated_info["screen_recording_granted"] = True
                fresh_ax = fresh.get("accessibility_granted")
                if isinstance(fresh_ax, bool):
                    updated_info["accessibility_granted"] = fresh_ax
                if isinstance(updated_info.get("accessibility_granted"), bool):
                    updated_info["available"] = bool(
                        updated_info["screen_recording_granted"]
                        and updated_info["accessibility_granted"]
                    )

                restart_fn = self._state.desktop_restart_fn
                managed = _is_managed_macos_launchagent() or (restart_fn is not None)
                if managed:
                    with self._state._desktop_restart_lock:
                        should_trigger = not self._state._desktop_restart_scheduled
                        self._state._desktop_restart_scheduled = True
                    try:
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "restarting": True,
                                "restart_required": False,
                                "desktop_driver": updated_info,
                                "detail": (
                                    "Screen Recording permission detected. "
                                    "Restarting Privacy Shield automatically to apply it."
                                ),
                            },
                            close_connection=True,
                        )
                    finally:
                        if should_trigger:
                            triggered = False
                            try:
                                if restart_fn is not None:
                                    triggered = bool(restart_fn())
                                else:
                                    timer = threading.Timer(
                                        _DESKTOP_AUTO_RESTART_DELAY_S,
                                        os._exit,
                                        args=(0,),
                                    )
                                    timer.daemon = True
                                    timer.start()
                                    triggered = True
                            except Exception:
                                triggered = False
                            if not triggered:
                                with self._state._desktop_restart_lock:
                                    self._state._desktop_restart_scheduled = False
                    return

                self._send_json(
                    200,
                    {
                        "ok": True,
                        "restarting": False,
                        "restart_required": True,
                        "desktop_driver": updated_info,
                        "detail": (
                            "Screen Recording permission is granted. "
                            "Restart privacy-kit serve once to activate it."
                        ),
                    },
                )
                return

        if current_info.get("screen_recording_granted") is True:
            if current_info.get("accessibility_granted") is False:
                detail = (
                    "Screen Recording is granted. Grant Accessibility permission in "
                    "System Settings to finish Desktop Control setup."
                )
            else:
                detail = "Desktop Control permissions are granted."
        elif current_info.get("screen_recording_granted") is False:
            detail = (
                "Screen Recording permission is not granted yet. "
                "Toggle it on in System Settings and check again."
            )
        else:
            detail = "Checked desktop permission status."

        self._send_json(
            200,
            {
                "ok": True,
                "restarting": False,
                "restart_required": False,
                "desktop_driver": current_info,
                "detail": detail,
            },
        )

    def _health_payload(self) -> dict[str, Any]:
        """Return metadata-only `/health` JSON payload (subclasses may add mode/capability flags)."""
        return {
            "status": "ok",
            "service": "ai-privacy-kit",
            "bind_mode": self._state.bind_mode,
            "presets": list(VALID_PRESETS),
            "default_preset": self._state.active_default_preset.value,
            "auth_required": self._state.bearer_token is not None,
        }

    def _dispatch_request(self) -> None:
        """Single entry gate enforcing Host, Bearer auth, framing, and security headers for ALL methods."""
        method = (self.command or "").upper()
        body_consumed = False
        self._active_cors_origin: str | None = None
        self._current_route_path: str = ""
        try:
            self._enforce_host_header()
            if not self.path.startswith("/") or self.path.startswith("//"):
                raise _HttpRequestError(
                    400,
                    "invalid_request_error",
                    "invalid_request_target",
                    "Request target must be a single-slash origin-form path.",
                    close_connection=True,
                )
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.scheme or parsed.netloc:
                raise _HttpRequestError(
                    400,
                    "invalid_request_error",
                    "invalid_request_target",
                    "Request target must be a single-slash origin-form path.",
                    close_connection=True,
                )
            route_path = parsed.path
            self._current_route_path = route_path
            self._enforce_bearer_auth(method, route_path)

            if method == "OPTIONS":
                self._handle_control_cors_preflight(route_path)
                return

            if method == "GET":
                if route_path == "/health":
                    self._send_json(200, self._health_payload())
                    return

                if route_path == "/v1/models":
                    self._send_json(200, self._models_list_payload())
                    return

                if route_path == "/v1/audit/recent":
                    self._enforce_loopback_only()
                    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
                    limit = DEFAULT_RECENT_LIMIT
                    if "limit" in qs and qs["limit"]:
                        if len(qs["limit"]) != 1:
                            raise _HttpRequestError(
                                400,
                                "invalid_request_error",
                                "invalid_limit",
                                "Duplicate 'limit' query parameters are not permitted.",
                            )
                        raw_limit = qs["limit"][0].strip()
                        parsed_limit = _parse_bounded_ascii_uint(raw_limit, max_digits=MAX_UINT_DIGITS)
                        if parsed_limit is None or parsed_limit < 1 or parsed_limit > MAX_RECENT_LIMIT:
                            raise _HttpRequestError(
                                400,
                                "invalid_request_error",
                                "invalid_limit",
                                f"Query parameter 'limit' must be an integer between 1 and {MAX_RECENT_LIMIT}.",
                            )
                        limit = parsed_limit
                    entries, stats = self._state.ledger.recent_and_stats(limit=limit)
                    self._send_json(
                        200,
                        {
                            "schema_version": AUDIT_SCHEMA_VERSION,
                            "entries": entries,
                            "stats": stats,
                            "dashboard": compute_dashboard_analytics(entries),
                        },
                    )
                    return

                if route_path in ("/", "/dashboard", "/v1/audit/dashboard"):
                    entries = self._state.ledger.recent(limit=MAX_RECENT_LIMIT)
                    dash_analytics = compute_dashboard_analytics(
                        entries,
                        max_events=DEFAULT_DASHBOARD_INITIAL_EVENTS,
                    )
                    ctrl_state = self._build_control_state_payload(
                        entries=entries,
                        analytics=dash_analytics,
                        include_analytics=False,
                        include_shield_events=True,
                    )
                    live_dash_token = (
                        self._state.control_token
                        if self._is_trusted_control_request() and self._state.control_token
                        else ""
                    )
                    html_doc = render_dashboard_html(
                        entries,
                        live_api_path="/v1/audit/recent",
                        control_api_base="/v1/control",
                        control_token=live_dash_token,
                        control_state=ctrl_state,
                        max_events=DEFAULT_DASHBOARD_INITIAL_EVENTS,
                        analytics=dash_analytics,
                    )
                    html_doc = _inject_architecture_guide_control_token(
                        html_doc,
                        live_dash_token or None,
                    )
                    self._send_html(200, html_doc, csp=dashboard_csp_header())
                    return

                if route_path in ("/setup", "/guide", "/architecture", "/architecture-guide"):
                    self._send_redirect(302, "/#setup")
                    return

                if route_path == "/v1/control/state":
                    self._enforce_loopback_only()
                    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                    slim = self._parse_optional_bool_query(
                        qs,
                        "slim",
                        error_code="invalid_slim",
                    )
                    self._send_json(200, self._build_control_state_payload(slim=slim))
                    return

                if route_path == "/v1/control/activity":
                    self._handle_get_control_activity(parsed.query)
                    return

                if route_path == "/v1/control/capabilities":
                    self._enforce_loopback_only()
                    self._send_json(
                        200,
                        self._build_capabilities_payload(refresh_browser_driver=True),
                    )
                    return

                if route_path == "/v1/control/models/probe":
                    self._enforce_loopback_only()
                    settings = self._state.control_store.get()
                    health = _probe_all_model_health(settings, timeout_s=2.0)
                    self._state.last_model_health = health
                    self._send_json(200, health)
                    return

                if route_path == "/v1/control/mirrors":
                    self._handle_get_mirrors(parsed.query)
                    return

                if route_path == "/v1/control/mirrors/preview":
                    self._handle_get_mirrors_preview(parsed.query)
                    return

                if route_path == "/v1/control/mirrors/files":
                    self._handle_get_mirrors_files(parsed.query)
                    return

                if route_path == "/v1/control/proposals":
                    self._handle_get_proposals()
                    return

                if route_path == "/v1/control/retention":
                    self._handle_get_control_retention()
                    return

                if route_path in (
                    "/v1/chat/completions",
                    "/v1/messages",
                    "/v1/control/config",
                    "/v1/control/settings",
                    "/v1/control/presets",
                    "/v1/control/preset",
                    "/v1/control/posture",
                    "/api/presets",
                    "/v1/control/shield-events/clear",
                    "/api/shield-events/clear",
                    "/v1/control/config/reset",
                    "/v1/control/config/rollback",
                    "/v1/control/sandbox",
                    "/v1/control/ab-test",
                    "/v1/control/recommendations/apply",
                    "/v1/control/mirrors/onboard",
                    "/v1/control/mirrors/sync",
                    "/v1/control/mirrors/resync",
                    "/v1/control/mirrors/remove",
                    "/v1/control/mirrors/encrypt",
                    "/v1/control/gliner/run",
                    "/v1/control/desktop/check",
                    "/v1/control/desktop/request-permission",
                    "/v1/control/retention/apply-cli",
                    "/v1/diagnostics/selftest",
                    "/v1/diagnostics/doctor",
                    "/v1/diagnostics/bug-report",
                ) or _PROPOSAL_ACTION_PATH_RE.fullmatch(route_path):
                    raise _HttpRequestError(
                        405,
                        "method_not_allowed",
                        "method_not_allowed",
                        f"Method {method} is not allowed on {route_path}.",
                        extra_headers={"Allow": "POST"},
                    )

                raise _HttpRequestError(404, "not_found", "not_found", "Endpoint not found.")

            if method == "POST":
                if route_path == "/v1/chat/completions":
                    payload = self._read_bounded_json_body()
                    body_consumed = True
                    self._handle_inference_request("openai", payload)
                    return

                if route_path == "/v1/messages":
                    payload = self._read_bounded_json_body()
                    body_consumed = True
                    self._handle_inference_request("anthropic", payload)
                    return

                if route_path in ("/v1/control/config", "/v1/control/settings"):
                    self._enforce_control_write_guard()
                    payload = self._read_bounded_json_body()
                    body_consumed = True
                    self._reject_direct_encrypt_pseudonym_maps_change(payload)
                    try:
                        self._state.control_store.update(payload, strict=True)
                        self._sync_runtime_from_control_store()
                    except (ControlCenterValidationError, ContractValidationError, ValueError) as exc:
                        raise _HttpRequestError(
                            400, "invalid_request_error", "invalid_control_settings", str(exc)
                        ) from exc
                    self._send_json(200, self._build_control_state_payload())
                    return

                if route_path in (
                    "/v1/control/presets",
                    "/v1/control/preset",
                    "/v1/control/posture",
                    "/api/presets",
                ):
                    self._enforce_control_write_guard()
                    payload = self._read_bounded_json_body()
                    body_consumed = True
                    allowed_preset_keys = {"preset", "normie_preset", "posture", "default_engine"}
                    unknown_keys = [k for k in payload.keys() if k not in allowed_preset_keys]
                    if unknown_keys:
                        raise _HttpRequestError(
                            400,
                            "invalid_request_error",
                            "invalid_control_preset",
                            f"Unexpected field(s) in preset request: {', '.join(unknown_keys)}.",
                        )
                    chosen_values: list[str] = []
                    for key in ("preset", "normie_preset", "posture", "default_engine"):
                        if key in payload and payload[key] is not None:
                            val = payload[key]
                            if not isinstance(val, str) or not val.strip():
                                raise _HttpRequestError(
                                    400,
                                    "invalid_request_error",
                                    "invalid_control_preset",
                                    f"Field {key!r} must be a non-empty string.",
                                )
                            chosen_values.append(val.strip().lower())
                    if not chosen_values:
                        raise _HttpRequestError(
                            400,
                            "invalid_request_error",
                            "invalid_control_preset",
                            "Field 'preset' (or 'posture' / 'default_engine') must be a non-empty string.",
                        )
                    if len(set(chosen_values)) > 1:
                        raise _HttpRequestError(
                            400,
                            "invalid_request_error",
                            "invalid_control_preset",
                            "Conflicting preset/posture selectors in request body.",
                        )
                    choice = chosen_values[0]
                    if choice in ("lockdown", "maximum_privacy"):
                        preset_patch: dict[str, Any] = {"lockdown": True}
                    elif choice == "local_only":
                        preset_patch = {"lockdown": False, "default_engine": "local_only", "private_files_mode": "local_only"}
                    elif choice == "tee_or_zdr":
                        preset_patch = {"lockdown": False, "default_engine": "tee_or_zdr"}
                    elif choice in ("frontier_masked", "balanced"):
                        preset_patch = {
                            "lockdown": False,
                            "default_engine": "frontier_masked",
                            "private_files_mode": "local_only",
                            "mask_third_party_details": True,
                        }
                    else:
                        raise _HttpRequestError(
                            400,
                            "invalid_request_error",
                            "invalid_control_preset",
                            f"Unsupported preset {choice!r}; use lockdown, local_only, tee_or_zdr, frontier_masked, or balanced.",
                        )
                    try:
                        self._state.control_store.update(preset_patch, strict=True)
                        self._sync_runtime_from_control_store()
                    except (ControlCenterValidationError, ContractValidationError, ValueError) as exc:
                        raise _HttpRequestError(
                            400, "invalid_request_error", "invalid_control_preset", str(exc)
                        ) from exc
                    self._send_json(200, self._build_control_state_payload())
                    return

                if route_path == "/v1/control/models/probe":
                    _ = self._read_guarded_control_json(
                        allow_empty=True,
                        require_content_type_when_empty=False,
                    )
                    body_consumed = True
                    settings = self._state.control_store.get()
                    health = _probe_all_model_health(settings, timeout_s=2.0)
                    self._state.last_model_health = health
                    self._send_json(200, health)
                    return

                if route_path in ("/v1/control/shield-events/clear", "/api/shield-events/clear"):
                    self._enforce_control_write_guard()
                    if self._has_request_body_headers():
                        _ = self._read_bounded_json_body()
                    body_consumed = True
                    cleared = self._state.shield_event_log.clear()
                    self._send_json(200, {"ok": True, "cleared": cleared})
                    return

                if route_path == "/v1/control/config/reset":
                    self._enforce_control_write_guard()
                    _ = self._read_bounded_json_body()
                    body_consumed = True
                    self._state.control_store.reset()
                    self._sync_runtime_from_control_store()
                    self._send_json(200, self._build_control_state_payload())
                    return

                if route_path == "/v1/control/config/rollback":
                    self._enforce_control_write_guard()
                    _ = self._read_bounded_json_body()
                    body_consumed = True
                    self._state.control_store.rollback()
                    self._sync_runtime_from_control_store()
                    self._send_json(200, self._build_control_state_payload())
                    return

                if route_path == "/v1/control/sandbox":
                    self._enforce_control_write_guard()
                    payload = self._read_bounded_json_body()
                    body_consumed = True
                    try:
                        base_settings = self._state.control_store.get()
                        draft_raw = payload.get("draft_settings")
                        eff_settings = (
                            base_settings.apply_patch(draft_raw)
                            if isinstance(draft_raw, Mapping)
                            else base_settings
                        )
                        res = run_privacy_sandbox(
                            str(payload.get("text") or ""),
                            eff_settings,
                            preset_override=(
                                str(payload["preset"]) if payload.get("preset") else None
                            ),
                            domain=str(payload["domain"]) if payload.get("domain") else None,
                            local_available=self._state.availability.local_available,
                        )
                    except (ControlCenterValidationError, ContractValidationError, ValueError) as exc:
                        raise _HttpRequestError(
                            400, "invalid_request_error", "invalid_sandbox_request", str(exc)
                        ) from exc
                    self._send_json(200, res)
                    return

                if route_path == "/v1/control/ab-test":
                    self._enforce_control_write_guard()
                    payload = self._read_bounded_json_body()
                    body_consumed = True
                    try:
                        cur_settings = self._state.control_store.get()
                        if isinstance(payload.get("candidate_settings"), Mapping):
                            cand_settings = cur_settings.apply_patch(payload["candidate_settings"])
                            default_label_b = "Candidate (B)"
                        elif isinstance(payload.get("candidate_patch"), Mapping):
                            cand_settings = cur_settings.apply_patch(payload["candidate_patch"])
                            default_label_b = "Candidate Patch (B)"
                        elif isinstance(payload.get("candidate_posture"), str) and payload["candidate_posture"].strip():
                            posture_name = payload["candidate_posture"].strip().lower()
                            if posture_name in ("lockdown", "maximum_privacy", "local_only"):
                                cand_settings = ControlCenterSettings.default_for_lockdown(base=cur_settings)
                                default_label_b = "Local AI (Lockdown) (B)"
                            elif posture_name in ("tee_or_zdr", "private_cloud"):
                                cand_settings = cur_settings.apply_patch(
                                    {"lockdown": False, "default_engine": "tee_or_zdr"}, strict=True
                                )
                                default_label_b = "Private Cloud AI (TEE) (B)"
                            elif posture_name in ("frontier_masked", "balanced", "strict"):
                                cand_settings = cur_settings.apply_patch(
                                    {
                                        "lockdown": False,
                                        "default_engine": "frontier_masked",
                                        "private_files_mode": "local_only",
                                        "mask_third_party_details": True,
                                    },
                                    strict=True,
                                )
                                default_label_b = "Frontier AI (Masked) (B)"
                            else:
                                raise ControlCenterValidationError(
                                    f"Unsupported candidate_posture {posture_name!r}; expected lockdown, local_only, tee_or_zdr, or frontier_masked."
                                )
                        else:
                            cand_settings = ControlCenterSettings.default_for_lockdown(base=cur_settings)
                            default_label_b = "Local AI (Lockdown) (B)"
                        label_b = (
                            str(payload.get("label_b") or default_label_b).strip()
                            or default_label_b
                        )
                        ab_res = run_ab_comparison(
                            cur_settings,
                            cand_settings,
                            label_a=f"Current ({cur_settings.default_engine})",
                            label_b=label_b,
                        )
                    except (ControlCenterValidationError, ContractValidationError, ValueError) as exc:
                        raise _HttpRequestError(
                            400, "invalid_request_error", "invalid_ab_request", str(exc)
                        ) from exc
                    self._send_json(200, ab_res)
                    return

                if route_path == "/v1/control/recommendations/apply":
                    self._enforce_control_write_guard()
                    payload = self._read_bounded_json_body()
                    body_consumed = True
                    patch = payload.get("patch")
                    if not isinstance(patch, Mapping) or not patch:
                        raise _HttpRequestError(
                            400,
                            "invalid_request_error",
                            "missing_recommendation_patch",
                            "Field 'patch' must be a non-empty settings object.",
                        )
                    self._reject_direct_encrypt_pseudonym_maps_change(patch)
                    try:
                        self._state.control_store.update(patch)
                        self._sync_runtime_from_control_store()
                    except (ControlCenterValidationError, ContractValidationError, ValueError) as exc:
                        raise _HttpRequestError(
                            400, "invalid_request_error", "invalid_recommendation_patch", str(exc)
                        ) from exc
                    self._send_json(200, self._build_control_state_payload())
                    return

                if route_path == "/v1/control/mirrors/onboard":
                    payload = self._read_guarded_control_json()
                    body_consumed = True
                    self._handle_post_mirrors_onboard(payload)
                    return

                if route_path in ("/v1/control/mirrors/sync", "/v1/control/mirrors/resync"):
                    payload = self._read_guarded_control_json()
                    body_consumed = True
                    self._handle_post_mirrors_sync(payload)
                    return

                if route_path == "/v1/control/mirrors/remove":
                    payload = self._read_guarded_control_json()
                    body_consumed = True
                    self._handle_post_mirrors_remove(payload)
                    return

                if route_path == "/v1/control/mirrors/encrypt":
                    payload = self._read_guarded_control_json()
                    body_consumed = True
                    self._handle_post_mirrors_encrypt(payload)
                    return

                if route_path == "/v1/control/gliner/run":
                    _ = self._read_guarded_control_json(
                        allow_empty=True,
                        require_content_type_when_empty=False,
                    )
                    body_consumed = True
                    self._handle_post_gliner_run()
                    return

                if route_path == "/v1/control/desktop/check":
                    _ = self._read_guarded_control_json(
                        allow_empty=True,
                        require_content_type_when_empty=False,
                    )
                    body_consumed = True
                    self._handle_post_desktop_check()
                    return

                if route_path == "/v1/control/desktop/request-permission":
                    payload = self._read_guarded_control_json()
                    body_consumed = True
                    self._handle_post_desktop_request_permission(payload)
                    return

                if route_path == "/v1/control/retention/apply-cli":
                    payload = self._read_guarded_control_json()
                    body_consumed = True
                    self._handle_post_control_retention_apply_cli(payload)
                    return

                if route_path == "/v1/diagnostics/selftest":
                    _ = self._read_guarded_control_json(
                        allow_empty=True,
                        require_content_type_when_empty=False,
                    )
                    body_consumed = True
                    self._handle_post_diagnostics_selftest()
                    return

                if route_path == "/v1/diagnostics/doctor":
                    _ = self._read_guarded_control_json(
                        allow_empty=True,
                        require_content_type_when_empty=False,
                    )
                    body_consumed = True
                    self._handle_post_diagnostics_doctor()
                    return

                if route_path == "/v1/diagnostics/bug-report":
                    _ = self._read_guarded_control_json(
                        allow_empty=True,
                        require_content_type_when_empty=False,
                    )
                    body_consumed = True
                    self._handle_post_diagnostics_bug_report()
                    return

                prop_match = _PROPOSAL_ACTION_PATH_RE.fullmatch(route_path)
                if prop_match:
                    payload = self._read_guarded_control_json(allow_empty=True)
                    body_consumed = True
                    raw_pid_seg, prop_action = prop_match.group(1), prop_match.group(2)
                    if prop_action == "apply":
                        self._handle_post_proposal_apply(raw_pid_seg, payload)
                    else:
                        self._handle_post_proposal_reject(raw_pid_seg)
                    return

                if route_path in (
                    "/",
                    "/health",
                    "/v1/models",
                    "/v1/audit/recent",
                    "/dashboard",
                    "/v1/audit/dashboard",
                    "/guide",
                    "/architecture",
                    "/architecture-guide",
                    "/setup",
                    "/v1/control/state",
                    "/v1/control/activity",
                    "/v1/control/capabilities",
                    "/v1/control/mirrors",
                    "/v1/control/mirrors/preview",
                    "/v1/control/mirrors/files",
                    "/v1/control/proposals",
                    "/v1/control/retention",
                ):
                    raise _HttpRequestError(
                        405,
                        "method_not_allowed",
                        "method_not_allowed",
                        f"Method {method} is not allowed on {route_path}.",
                        extra_headers={"Allow": "GET"},
                        close_connection=True,
                    )

                raise _HttpRequestError(
                    404, "not_found", "not_found", "Endpoint not found.", close_connection=True
                )

            raise _HttpRequestError(
                405,
                "method_not_allowed",
                "method_not_allowed",
                f"HTTP method {method} is not allowed.",
                extra_headers={"Allow": self._allowed_methods_for_path(route_path)},
                close_connection=True,
            )
        except _HttpRequestError as exc:
            should_close = exc.close_connection or (
                not body_consumed
                and (method in ("POST", "PUT", "PATCH") or self._has_request_body_headers())
            )
            self._send_error_json(
                exc.status,
                exc.error_type,
                exc.code,
                exc.message,
                extra_headers=exc.extra_headers,
                close_connection=should_close,
            )
        finally:
            self._active_cors_origin = None
            self._current_route_path = ""

    def do_GET(self) -> None:
        self._dispatch_request()

    def do_POST(self) -> None:
        self._dispatch_request()

    def do_HEAD(self) -> None:
        self._dispatch_request()

    def do_OPTIONS(self) -> None:
        self._dispatch_request()

    def do_PUT(self) -> None:
        self._dispatch_request()

    def do_DELETE(self) -> None:
        self._dispatch_request()

    def do_PATCH(self) -> None:
        self._dispatch_request()

    def __getattr__(self, name: str) -> Any:
        if name.startswith("do_"):
            return self._dispatch_request
        raise AttributeError(f"{type(self).__name__!r} object has no attribute {name!r}")

    def _record_audit_safe(
        self,
        *,
        request_id: str,
        trace_id: str,
        decision: RoutingDecision,
        outcome: str,
        bytes_outbound: int,
        actual_cost_usd: float,
        latency_ms: float,
        entities_masked_counts: Mapping[str, int],
        provider_ids: Sequence[str],
        warnings: Sequence[str],
        leak_guard_passed: bool,
        error_code: str | None = None,
        extra_call_meta: Mapping[str, Any] | None = None,
        tool_calls_total: int = 0,
        tool_calls_restored: int = 0,
        tool_calls_kept_masked: int = 0,
        tool_sink_decisions: Mapping[str, int] | None = None,
        images_processed_local: int = 0,
    ) -> None:
        summary = format_leaves_machine_summary(
            decision,
            bytes_outbound=bytes_outbound,
            provider_ids=provider_ids,
            entities_masked_counts=entities_masked_counts,
            status=outcome,
        )
        call_meta: list[dict[str, Any]] = [
            {
                "provider_id": pid,
                "model": decision.selected_model or "",
                "tier": decision.tier.value,
                "bytes_outbound": bytes_outbound,
            }
            for pid in provider_ids
        ]
        if extra_call_meta:
            extra_dict = dict(extra_call_meta)
            if call_meta:
                call_meta[0].update(extra_dict)
            else:
                call_meta.append(extra_dict)
        audit_rec = build_audit_record(
            request_id=request_id,
            trace_id=trace_id,
            routing=decision,
            outcome=outcome,
            pipeline_name="privacy_proxy_v2",
            egress_bytes=bytes_outbound,
            reserved_max_cost_usd=decision.estimated_max_cost_usd,
            settled_cost_usd=actual_cost_usd,
            latency_ms=latency_ms,
            entities_masked_counts=entities_masked_counts,
            provider_calls_metadata=call_meta,
            warnings=warnings,
            leak_guard_passed=leak_guard_passed,
        )
        self._state.ledger.record(
            audit_rec,
            provider_ids=provider_ids,
            error_code=error_code,
            leaves_machine_summary=summary,
            tool_calls_total=tool_calls_total,
            tool_calls_restored=tool_calls_restored,
            tool_calls_kept_masked=tool_calls_kept_masked,
            tool_sink_decisions=tool_sink_decisions,
            images_processed_local=images_processed_local,
        )

    def _record_shield_turn_event(
        self,
        *,
        trace_id: str,
        model: str,
        bytes_outbound: int,
        shield_hidden_items: Sequence[LocalHiddenItem],
        tool_decisions_audit: Sequence[Mapping[str, Any]],
        images_processed_local: int,
        rehydration_oracle_blocked_count: int = 0,
    ) -> None:
        if (
            not shield_hidden_items
            and not tool_decisions_audit
            and images_processed_local <= 0
            and rehydration_oracle_blocked_count <= 0
        ):
            return
        # Defense-in-depth: fingerprint Hard-Floor secrets/IBANs/IDs/cards BEFORE LocalShieldEventLog.record().
        fingerprinted_items: list[LocalHiddenItem] = []
        for item in shield_hidden_items:
            norm_lbl = str(item.label or "").strip().upper()
            if norm_lbl in SENSITIVE_FINGERPRINT_LABELS:
                fp_val = mask_sensitive_fingerprint(norm_lbl, item.original)
                fingerprinted_items.append(
                    LocalHiddenItem(
                        label=item.label,
                        original=fp_val,
                        placeholder=item.placeholder,
                        action=item.action,
                    )
                )
            else:
                fingerprinted_items.append(item)

        if rehydration_oracle_blocked_count > 0:
            oracle_note = (
                f"Blocked {rehydration_oracle_blocked_count} unsafe rehydration sink(s)"
            )
            if fingerprinted_items:
                summary = (
                    f"Protected {len(fingerprinted_items)} private item(s); {oracle_note}"
                )
            else:
                summary = oracle_note
        elif fingerprinted_items:
            summary = f"Protected {len(fingerprinted_items)} private item(s) before cloud send"
        elif images_processed_local > 0 and tool_decisions_audit:
            summary = (
                f"Processed {images_processed_local} image(s) locally and "
                f"evaluated {len(tool_decisions_audit)} tool call(s)"
            )
        elif images_processed_local > 0:
            summary = f"Processed {images_processed_local} image(s) locally before cloud send"
        else:
            summary = f"Evaluated {len(tool_decisions_audit)} tool call(s) safely on return"
        self._state.shield_event_log.record(
            product="connector",
            summary=summary,
            model=model,
            bytes_outbound=bytes_outbound,
            hidden_items=tuple(fingerprinted_items),
            event_id=trace_id,
            tool_decisions=tuple(tool_decisions_audit),
            images_processed_local=images_processed_local,
        )

    def _record_routing_failure(
        self,
        *,
        request_id: str,
        trace_id: str,
        preset: Preset,
        sensitivity: SensitivityLevel,
        outcome: str,
        error_code: str,
        latency_ms: float,
        session_id: str | None = None,
    ) -> None:
        blocked_decision = RoutingDecision(
            tier=Tier.TIER_1_LOCAL,
            preset=preset,
            reason=f"Request failed closed before egress ({error_code}).",
            leaves_machine_summary="Zero bytes left this machine; request failed closed before dispatch.",
            fallback_policy="none",
            estimated_max_cost_usd=0.0,
            detected_sensitivity=sensitivity,
        )
        self._record_audit_safe(
            request_id=request_id,
            trace_id=trace_id,
            decision=blocked_decision,
            outcome=outcome,
            bytes_outbound=0,
            actual_cost_usd=0.0,
            latency_ms=latency_ms,
            entities_masked_counts={},
            provider_ids=(),
            warnings=(),
            leak_guard_passed=True,
            error_code=error_code,
            extra_call_meta={"session_id": session_id} if session_id else None,
        )

    def _models_list_payload(self) -> dict[str, Any]:
        """Return OpenAI-compatible `GET /v1/models` payload including sandbox bridge models when wired."""
        data: list[dict[str, Any]] = []
        seen: set[str] = set()

        def _add(model_id: str, *, owned_by: str = "ai-privacy-kit", extra: Mapping[str, Any] | None = None) -> None:
            mid = str(model_id or "").strip()
            if not mid or mid in seen:
                return
            seen.add(mid)
            entry: dict[str, Any] = {
                "id": mid,
                "object": "model",
                "created": 0,
                "owned_by": owned_by,
            }
            if extra:
                entry.update(extra)
            data.append(entry)

        if self._state.sandbox_chat_handler is not None:
            for item in list_sandbox_bridge_models():
                _add(
                    item["id"],
                    owned_by=str(item.get("owned_by") or "ai-privacy-kit"),
                    extra={"sandbox_cli": item.get("sandbox_cli")},
                )

        ctrl = self._state.control_store.get()
        if ctrl.local_chat_model:
            _add(ctrl.local_chat_model, owned_by="local")
        if self._state.availability.local_model:
            _add(self._state.availability.local_model, owned_by="local")
        if self._state.availability.airlock_model:
            _add(self._state.availability.airlock_model, owned_by="airlock")
        for group_models in self._state.models_catalog.values():
            for mid in group_models:
                _add(mid, owned_by="catalog")

        return {"object": "list", "data": data}

    def _begin_sandbox_sse_response(self, privacy_headers: Mapping[str, str]) -> None:
        self.close_connection = True
        self.send_response(200)
        for name, value in SECURITY_HEADERS:
            if name.lower() == "cache-control":
                continue
            self.send_header(name, value)
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Connection", "close")
        for k, v in privacy_headers.items():
            self.send_header(k, v)
        self.end_headers()

    def _handle_sandbox_bridge_request(
        self,
        payload: Mapping[str, Any],
        *,
        started: float,
        request_id: str,
        trace_id: str,
    ) -> None:
        raw_model = str(payload.get("model") or "").strip()
        norm_model = strip_airlock_model_prefix(raw_model)
        ctrl_settings = self._state.control_store.get()
        if is_local_only_lockdown(ctrl_settings):
            self._record_routing_failure(
                request_id=request_id,
                trace_id=trace_id,
                preset=Preset.SAFE_FRONTIER,
                sensitivity=SensitivityLevel.HIGH,
                outcome="blocked_policy",
                error_code="local_only_lockdown",
                latency_ms=(time.monotonic() - started) * 1000.0,
            )
            raise _HttpRequestError(
                403,
                "privacy_policy_error",
                "local_only_lockdown",
                "Sandbox models are blocked while Local-Only Lockdown is active.",
            )

        handler = self._state.sandbox_chat_handler
        if ctrl_settings.default_engine == "local_only":
            if norm_model != "sandbox-airlock-tee":
                self._record_routing_failure(
                    request_id=request_id,
                    trace_id=trace_id,
                    preset=Preset.SAFE_FRONTIER,
                    sensitivity=SensitivityLevel.HIGH,
                    outcome="blocked_policy",
                    error_code="local_only_lockdown",
                    latency_ms=(time.monotonic() - started) * 1000.0,
                )
                raise _HttpRequestError(
                    403,
                    "privacy_policy_error",
                    "local_only_lockdown",
                    "Cloud sandbox models are blocked while Local-Only Lockdown or default_engine='local_only' is active.",
                )
            if handler is None:
                self._record_routing_failure(
                    request_id=request_id,
                    trace_id=trace_id,
                    preset=Preset.SAFE_FRONTIER,
                    sensitivity=SensitivityLevel.HIGH,
                    outcome="blocked_policy",
                    error_code="tee_disabled_local_only",
                    latency_ms=(time.monotonic() - started) * 1000.0,
                )
                raise _HttpRequestError(
                    403,
                    "privacy_policy_error",
                    "tee_disabled_local_only",
                    "Model 'sandbox-airlock-tee' is disabled while default_engine='local_only' is active.",
                )

        if handler is None:
            self._record_routing_failure(
                request_id=request_id,
                trace_id=trace_id,
                preset=Preset.SAFE_FRONTIER,
                sensitivity=SensitivityLevel.MEDIUM,
                outcome="blocked_policy",
                error_code="sandbox_model_unsupported",
                latency_ms=(time.monotonic() - started) * 1000.0,
            )
            raise _HttpRequestError(
                400,
                "invalid_request_error",
                "sandbox_model_unsupported",
                (
                    f"Sandbox model {raw_model!r} is not enabled on this server instance. "
                    "Start via `privacy-kit serve` or provide `sandbox_chat_handler` on PrivacyProxyServer."
                ),
            )

        sse_started = False

        def _on_sse_start(headers: Mapping[str, str]) -> None:
            nonlocal sse_started
            if not sse_started:
                sse_started = True
                self._begin_sandbox_sse_response(headers)

        def _on_sse_chunk(item: Mapping[str, Any] | str) -> None:
            self._write_sse(item)

        def _fail_or_sse(
            http_status: int,
            error_type: str,
            error_code: str,
            message: str,
            cause: BaseException,
        ) -> None:
            clean_msg = sanitize_audit_text(message, max_length=240)
            if sse_started:
                try:
                    self._emit_sse_error("openai", error_code=error_code, message=clean_msg)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                return
            raise _HttpRequestError(http_status, error_type, error_code, clean_msg) from cause

        def _proposal_apply_cb(
            raw_proposal_id: str,
            *,
            force: bool = False,
            enforce_deterministic_risk_gate: bool = True,
        ) -> dict[str, Any]:
            try:
                _status_code, resp_data = self._execute_proposal_apply(
                    raw_proposal_id,
                    force=force,
                    selected_paths=None,
                    enforce_deterministic_risk_gate=enforce_deterministic_risk_gate,
                )
                return resp_data
            except _HttpRequestError as exc:
                if exc.status_code == 404 and exc.error_code == "proposal_not_found":
                    return {
                        "ok": False,
                        "not_found": True,
                        "proposal_id": raw_proposal_id,
                        "error": {
                            "type": exc.error_type,
                            "code": exc.error_code,
                            "message": exc.message,
                        },
                    }
                return {
                    "ok": False,
                    "http_status": exc.status_code,
                    "proposal_id": raw_proposal_id,
                    "error": {
                        "type": exc.error_type,
                        "code": exc.error_code,
                        "message": exc.message,
                    },
                }

        def _proposal_reject_cb(raw_proposal_id: str) -> dict[str, Any]:
            try:
                _status_code, resp_data = self._execute_proposal_reject(raw_proposal_id)
                return resp_data
            except _HttpRequestError as exc:
                return {
                    "ok": False,
                    "http_status": exc.status_code,
                    "proposal_id": raw_proposal_id,
                    "error": {
                        "type": exc.error_type,
                        "code": exc.error_code,
                        "message": exc.message,
                    },
                }

        try:
            result = handler(
                payload,
                settings=ctrl_settings,
                request_id=request_id,
                trace_id=trace_id,
                mirrors_root=self._state.mirrors_root,
                proposals_dir=self._state.proposals_dir,
                settings_path=self._state.control_store.path,
                audit_ledger=self._state.ledger,
                shield_event_log=self._state.shield_event_log,
                vision_reader=self._state.vision_reader or self._state.default_vision_reader,
                proxy_image_policy_mode=self._state.config.image_policy_mode,
                mirror_keystore=self._state.mirror_keystore,
                mirror_keystore_dir=self._state.mirror_keystore_dir,
                on_sse_start=_on_sse_start,
                on_sse_chunk=_on_sse_chunk,
                proposal_apply_fn=_proposal_apply_cb,
                proposal_reject_fn=_proposal_reject_cb,
            )
        except SandboxBridgeError as exc:
            _fail_or_sse(exc.http_status, exc.error_type, exc.error_code, str(exc), exc)
            return
        except MirrorSecurityError as exc:
            _fail_or_sse(500, "privacy_policy_error", "mirror_security_error", str(exc), exc)
            return
        except KeyStoreError as exc:
            _fail_or_sse(500, "server_error", "keystore_error", str(exc), exc)
            return
        except TelemetrySecurityError as exc:
            _fail_or_sse(500, "privacy_policy_error", "telemetry_security_error", str(exc), exc)
            return
        except OSError as exc:
            _fail_or_sse(500, "server_error", "sandbox_io_error", f"Sandbox I/O error: {exc}", exc)
            return

        if isinstance(result, SandboxBridgeResult):
            if result.streamed:
                return
            if result.response_body is not None:
                self._send_json(200, result.response_body, extra_headers=result.privacy_headers)
                return
        elif isinstance(result, Mapping):
            self._send_json(200, result)
            return

    def _handle_inference_request(
        self,
        protocol: Literal["openai", "anthropic"],
        payload: Mapping[str, Any],
    ) -> None:
        started = time.monotonic()
        request_id = f"req_{uuid.uuid4().hex[:16]}"
        trace_id = generate_trace_id("tr")

        raw_model = payload.get("model")
        if protocol == "openai" and isinstance(raw_model, str) and is_sandbox_bridge_model(raw_model):
            self._handle_sandbox_bridge_request(
                payload,
                started=started,
                request_id=request_id,
                trace_id=trace_id,
            )
            return

        ctrl_settings = self._state.control_store.get()
        header_preset_raw = self.headers.get("X-Privacy-Preset")
        try:
            preset, preferred_model = resolve_preset_and_model(
                raw_model if isinstance(raw_model, str) else "",
                header_preset_raw,
                default_preset=self._state.active_default_preset,
            )
        except ContractValidationError as exc:
            raise _HttpRequestError(400, "invalid_request_error", "invalid_preset_or_model", str(exc)) from exc

        sensitivity_override = self._parse_optional_sensitivity()
        session_id = self._parse_optional_session_id()

        # Enforce Maximum Privacy / local-only policy: NEVER permit per-request cloud preset overrides!
        local_only_locked = is_local_only_lockdown(ctrl_settings) or (
            ctrl_settings.default_engine == "local_only"
        )
        if local_only_locked:
            has_explicit_override = bool(
                (isinstance(header_preset_raw, str) and header_preset_raw.strip())
                or (
                    isinstance(raw_model, str)
                    and (
                        _MODEL_COLON_PREFIX_RE.fullmatch(raw_model.strip())
                        or _MODEL_SLASH_PREFIX_RE.fullmatch(raw_model.strip())
                    )
                )
            )
            if has_explicit_override and preset != Preset.LOCAL:
                self._record_routing_failure(
                    request_id=request_id,
                    trace_id=trace_id,
                    preset=Preset.LOCAL,
                    sensitivity=sensitivity_override or SensitivityLevel.HIGH,
                    outcome="blocked_policy",
                    error_code="local_only_lockdown",
                    latency_ms=(time.monotonic() - started) * 1000.0,
                    session_id=session_id,
                )
                raise _HttpRequestError(
                    403,
                    "privacy_policy_error",
                    "local_only_lockdown",
                    f"Cloud preset override {preset.value!r} is forbidden while local-only lockdown / Maximum Privacy is active.",
                )
            preset = Preset.LOCAL

        try:
            structured_messages = _validate_structured_messages(payload.get("messages"), protocol)
            raw_system_obj: Any = None
            raw_system_text: str | None = None
            preserve_system_list = False
            if protocol == "anthropic" and payload.get("system") is not None:
                raw_system_obj, raw_system_text, preserve_system_list = _validate_structured_system(
                    payload.get("system")
                )
            structured_tools, tool_choice, parallel_tool_calls = _validate_tools_and_choice(
                payload, protocol
            )
            _validate_images_no_ssrf(structured_messages, protocol, raw_system=raw_system_obj)
            envelope_msgs: list[dict[str, str]] = []
            system_text: str | None = raw_system_text
            eff_raw_system: Any = copy.deepcopy(raw_system_obj) if preserve_system_list else None
            if ctrl_settings.extra_system_prompt:
                extra_block = f"User Privacy & Behavior Guidance:\n{ctrl_settings.extra_system_prompt}"
                if system_text:
                    if extra_block not in system_text:
                        system_text = f"{system_text}\n\n{extra_block}"
                        if eff_raw_system is not None and isinstance(eff_raw_system, list):
                            eff_raw_system.append({"type": "text", "text": extra_block})
                else:
                    system_text = extra_block
                    if eff_raw_system is not None and isinstance(eff_raw_system, list):
                        eff_raw_system.append({"type": "text", "text": extra_block})
            if system_text:
                envelope_msgs.append({"role": "system", "content": system_text})
            for msg in structured_messages:
                envelope_msgs.append(
                    {
                        "role": msg["role"],
                        "content": _extract_routing_text_from_message(msg, protocol=protocol),
                    }
                )
        except ToolProtocolError as exc:
            self._record_routing_failure(
                request_id=request_id,
                trace_id=trace_id,
                preset=preset,
                sensitivity=sensitivity_override or SensitivityLevel.MEDIUM,
                outcome="blocked_policy",
                error_code=exc.error_code,
                latency_ms=(time.monotonic() - started) * 1000.0,
                session_id=session_id,
            )
            err_status = exc.http_status if exc.http_status in (400, 413, 422) else 400
            raise _HttpRequestError(
                err_status, "invalid_request_error", exc.error_code, str(exc)
            ) from exc

        stream = _parse_stream_flag(payload)
        max_tokens = _parse_max_tokens(payload, default=1024 if protocol == "anthropic" else None)
        extra_params = _extract_safe_extra_params(payload)

        combined_text = "\n".join(m["content"] for m in envelope_msgs if m["content"])
        has_identifier_hints = bool(_IDENTIFIER_HINT_RE.search(combined_text))

        try:
            envelope = RequestEnvelope(
                request_id=request_id,
                messages=tuple(envelope_msgs),
                preset=preset,
                sensitivity=sensitivity_override,
                identifier_heavy=has_identifier_hints,
                session_id=session_id,
                preferred_model=preferred_model,
            )
        except ContractValidationError as exc:
            raise _HttpRequestError(400, "invalid_request_error", "invalid_request", str(exc)) from exc

        use_reserve = self._state.availability.spend_guard is not None
        try:
            decision = self._state.router.route(
                envelope,
                self._state.availability,
                reserve=use_reserve,
            )
        except LocalUnavailableError as exc:
            self._record_routing_failure(
                request_id=request_id,
                trace_id=trace_id,
                preset=preset,
                sensitivity=sensitivity_override or SensitivityLevel.HIGH,
                outcome="unavailable",
                error_code="local_unavailable",
                latency_ms=(time.monotonic() - started) * 1000.0,
                session_id=session_id,
            )
            raise _HttpRequestError(503, "service_unavailable", "local_unavailable", str(exc)) from exc
        except (BudgetExceededError, UnknownPricingError, SpendError) as exc:
            self._record_routing_failure(
                request_id=request_id,
                trace_id=trace_id,
                preset=preset,
                sensitivity=sensitivity_override or SensitivityLevel.MEDIUM,
                outcome="blocked_budget",
                error_code="spend_blocked",
                latency_ms=(time.monotonic() - started) * 1000.0,
                session_id=session_id,
            )
            raise _HttpRequestError(402, "budget_error", "spend_blocked", str(exc)) from exc
        except (EgressBlockedError, EgressPolicyError) as exc:
            self._record_routing_failure(
                request_id=request_id,
                trace_id=trace_id,
                preset=preset,
                sensitivity=sensitivity_override or SensitivityLevel.HIGH,
                outcome="blocked_policy",
                error_code="egress_blocked",
                latency_ms=(time.monotonic() - started) * 1000.0,
                session_id=session_id,
            )
            raise _HttpRequestError(403, "privacy_policy_error", "egress_blocked", str(exc)) from exc
        except ContractValidationError as exc:
            raise _HttpRequestError(400, "invalid_request_error", "routing_validation_error", str(exc)) from exc

        if local_only_locked and decision.tier != Tier.TIER_1_LOCAL:
            if isinstance(decision.reservation, Reservation) and decision.reservation.status == "reserved":
                decision.reservation.release()
            self._record_routing_failure(
                request_id=request_id,
                trace_id=trace_id,
                preset=Preset.LOCAL,
                sensitivity=decision.detected_sensitivity,
                outcome="blocked_policy",
                error_code="local_only_lockdown",
                latency_ms=(time.monotonic() - started) * 1000.0,
                session_id=session_id,
            )
            raise _HttpRequestError(
                403,
                "privacy_policy_error",
                "local_only_lockdown",
                "Cloud routing is forbidden while Local only / Lockdown policy is active.",
            )

        # Fail-closed Execution Lane validation before outbound dispatch.
        if ctrl_settings.execution_lane == "single_target_cloud" or (
            ctrl_settings.execution_lane == "local_hands" and decision.tier != Tier.TIER_1_LOCAL
        ):
            mounted_hdr = str(self.headers.get("X-Privacy-Mounted-Mirror") or "").strip().lower()
            has_mounted_mirror_req = (
                mounted_hdr in ("1", "true", "yes")
                or self._has_live_mounted_mirrors()
            )
            lane_req = validate_execution_lane(
                ctrl_settings,
                has_mounted_mirror=has_mounted_mirror_req,
                has_filesystem_access=has_mounted_mirror_req,
                is_tee_fallback=(
                    ctrl_settings.execution_lane == "local_hands"
                    and decision.tier != Tier.TIER_1_LOCAL
                ),
                spend_guard=self._state.availability.spend_guard,
            )
            if not lane_req.allowed:
                if isinstance(decision.reservation, Reservation) and decision.reservation.status == "reserved":
                    decision.reservation.release()
                self._record_routing_failure(
                    request_id=request_id,
                    trace_id=trace_id,
                    preset=preset,
                    sensitivity=decision.detected_sensitivity,
                    outcome="blocked_policy",
                    error_code=lane_req.reason_code,
                    latency_ms=(time.monotonic() - started) * 1000.0,
                    session_id=session_id,
                )
                raise _HttpRequestError(
                    403,
                    "privacy_policy_error",
                    lane_req.reason_code,
                    lane_req.message,
                )

        reservation: Reservation | None = (
            decision.reservation if isinstance(decision.reservation, Reservation) else None
        )
        entities_masked_counts: dict[str, int] = {}
        permanently_removed_counts: dict[str, int] = {}
        custom_strip_hits_total = 0
        images_processed_local = 0
        shield_hidden_items: list[LocalHiddenItem] = []
        warnings: list[str] = []
        airlock_session: AirlockSession | None = None
        session_lock: threading.Lock | None = None

        outbound_system: str | None = system_text
        outbound_raw_system: Any = eff_raw_system
        outbound_tools: list[dict[str, Any]] = copy.deepcopy(structured_tools)
        outbound_messages: list[dict[str, Any]] = []
        for orig_msg in structured_messages:
            msg_copy = copy.deepcopy(orig_msg)
            if _is_plain_text_only_message(orig_msg):
                msg_copy["content"] = _extract_plain_text_from_content(msg_copy.get("content"))
            outbound_messages.append(msg_copy)
        effective_model = decision.selected_model or preferred_model or "default"

        with contextlib.ExitStack() as turn_pin_stack:
            try:
                if decision.tier == Tier.TIER_3A_AIRLOCK:
                    airlock_session_key = session_id
                    if airlock_session_key is None:
                        airlock_session_key = self._state.sessions._derive_auto_conversation_session_id(
                            protocol=protocol,
                            preset=decision.preset.value,
                            model=effective_model,
                            headers=self.headers,
                            payload=payload,
                            messages=structured_messages,
                            system_text=raw_system_text,
                        )
                    airlock_session, session_lock = self._state.sessions.get_or_create(airlock_session_key)
                    turn_pin_stack.enter_context(airlock_session.vault.pin_active_turn())

                    effective_image_policy = _stricter_image_policy_mode(
                        self._state.config.image_policy_mode,
                        parse_image_policy_mode(ctrl_settings.image_policy_mode),
                    )
                    active_vision_reader = (
                        self._state.vision_reader
                        if self._state.vision_reader is not None
                        else self._state.default_vision_reader
                    )
                    if active_vision_reader is None:
                        active_vision_reader = LocalVisionReader(
                            VisionReaderConfig(
                                policy_mode=effective_image_policy,
                                endpoints=(),
                                enable_ocr_fallback=True,
                            )
                        )
                    elif hasattr(active_vision_reader, "config") and hasattr(
                        active_vision_reader.config, "policy_mode"
                    ):
                        effective_image_policy = _stricter_image_policy_mode(
                            effective_image_policy,
                            parse_image_policy_mode(active_vision_reader.config.policy_mode),
                        )

                    def _image_handler(
                        data: bytes,
                        media_type: str | None,
                        display_name: str,
                    ) -> ImageReadResult:
                        return active_vision_reader.read_image_bytes(
                            data,
                            declared_mime_type=media_type,
                            display_name=display_name,
                            session=airlock_session,
                            policy_mode=effective_image_policy,
                        )

                    with session_lock:
                        # Pass 1 (multi-segment): detect and register entities across system + messages + tools
                        # into the session vault before final masking so later anchored entities propagate
                        # back to earlier unanchored mentions (e.g., an unanchored name in `system` or tools).
                        pass1_segments = _collect_pass1_segments(
                            system_text=system_text,
                            messages=structured_messages,
                            tools=structured_tools,
                            protocol=protocol,
                        )
                        if (
                            len(pass1_segments) > 1
                            or bool(structured_tools)
                            or (
                                protocol == "anthropic"
                                and _has_non_assistant_thinking_block(
                                    structured_messages, eff_raw_system
                                )
                            )
                        ):
                            for seg in pass1_segments:
                                airlock_session.mask(seg)

                        all_spans: list[EntitySpan] = []
                        seen_warnings: set[str] = set()
                        matched_custom_terms: list[str] = []

                        def _mask_text_for_turn(text: str) -> str:
                            res = airlock_session.mask(text)
                            all_spans.extend(res.spans)
                            for label, count in res.permanent_counts.items():
                                permanently_removed_counts[label] = (
                                    permanently_removed_counts.get(label, 0) + count
                                )
                            for label, count in res.entity_counts.items():
                                rev_cnt = max(0, count - res.permanent_counts.get(label, 0))
                                if rev_cnt > 0:
                                    entities_masked_counts[label] = (
                                        entities_masked_counts.get(label, 0) + rev_cnt
                                    )
                            return res.masked_text

                        outbound_transform_fn: Callable[[str], str] | None = None
                        if ctrl_settings.custom_strip_terms:
                            def _apply_custom_strip_cb(text: str) -> str:
                                nonlocal custom_strip_hits_total
                                protected = tuple(airlock_session.vault.mask_to_real.keys())
                                new_text, hits = _apply_custom_strip_to_string(
                                    text,
                                    ctrl_settings.custom_strip_terms,
                                    protected,
                                    matched_custom_terms,
                                )
                                custom_strip_hits_total += hits
                                return new_text

                            outbound_transform_fn = _apply_custom_strip_cb

                        proto_payload: dict[str, Any] = {
                            "messages": copy.deepcopy(structured_messages),
                        }
                        if structured_tools:
                            proto_payload["tools"] = copy.deepcopy(structured_tools)

                        allow_raw_img = effective_image_policy == "permissive"
                        extra_audit_texts: list[str] = []

                        if protocol == "anthropic":
                            if eff_raw_system is not None:
                                proto_payload["system"] = copy.deepcopy(eff_raw_system)
                            elif system_text is not None:
                                proto_payload["system"] = system_text
                            masked_req: MaskedProtocolRequest = mask_anthropic_request_content(
                                proto_payload,
                                session=airlock_session,
                                mask_fn=_mask_text_for_turn,
                                outbound_transform=outbound_transform_fn,
                                image_handler=_image_handler,
                                allow_raw_passthrough=allow_raw_img,
                                verify_leaks=False,
                            )
                            masked_sys = masked_req.payload.get("system")
                            if preserve_system_list:
                                outbound_raw_system = masked_sys
                                outbound_system = _extract_plain_text_from_content(masked_sys) if masked_sys is not None else None
                            else:
                                outbound_raw_system = None
                                outbound_system = masked_sys if isinstance(masked_sys, str) else (
                                    _extract_plain_text_from_content(masked_sys) if masked_sys is not None else None
                                )
                        else:
                            if system_text is not None:
                                outbound_system = _mask_text_for_turn(system_text)
                                if outbound_transform_fn is not None:
                                    outbound_system = outbound_transform_fn(outbound_system)
                                extra_audit_texts.append(outbound_system)
                            outbound_raw_system = None
                            masked_req = mask_openai_request_content(
                                proto_payload,
                                session=airlock_session,
                                mask_fn=_mask_text_for_turn,
                                outbound_transform=outbound_transform_fn,
                                image_handler=_image_handler,
                                allow_raw_passthrough=allow_raw_img,
                                verify_leaks=False,
                            )

                        masked_raw_msgs = masked_req.payload.get("messages") or []
                        outbound_messages = []
                        for idx, m_out in enumerate(masked_raw_msgs):
                            if not isinstance(m_out, dict):
                                continue
                            m_copy = copy.deepcopy(m_out)
                            if (
                                idx < len(structured_messages)
                                and _is_plain_text_only_message(structured_messages[idx])
                                and isinstance(m_copy.get("content"), list)
                            ):
                                m_copy["content"] = _extract_plain_text_from_content(m_copy.get("content"))
                            outbound_messages.append(m_copy)

                        outbound_tools = (
                            list(masked_req.payload.get("tools") or [])
                            if structured_tools
                            else []
                        )

                        # Merge local image OCR/vision telemetry & warnings.
                        for img_res in masked_req.image_results:
                            if img_res.status in ("local_vision", "local_ocr"):
                                images_processed_local += 1
                            for label, count in img_res.permanently_removed_counts.items():
                                permanently_removed_counts[label] = (
                                    permanently_removed_counts.get(label, 0) + count
                                )
                            for label, count in img_res.masked_entity_counts.items():
                                rev_cnt = max(0, count - img_res.permanently_removed_counts.get(label, 0))
                                if rev_cnt > 0:
                                    entities_masked_counts[label] = (
                                        entities_masked_counts.get(label, 0) + rev_cnt
                                    )
                            for w_img in img_res.warnings:
                                if w_img not in seen_warnings:
                                    seen_warnings.add(w_img)
                                    warnings.append(w_img)
                        for w_proto in masked_req.warnings:
                            if w_proto not in seen_warnings:
                                seen_warnings.add(w_proto)
                                warnings.append(w_proto)

                        combined_audit_texts: list[str] = list(extra_audit_texts) + list(
                            masked_req.audit_texts
                        )

                        # Collect strictly local-only vivid shield items (NEVER sent to audit.jsonl).
                        seen_hidden: set[tuple[str, str, str, str]] = set()
                        r2m = airlock_session.vault.real_to_mask
                        perm_labels = set(airlock_session.config.permanent_strip_labels)
                        for sp in all_spans:
                            if len(shield_hidden_items) >= MAX_HIDDEN_ITEMS_PER_EVENT:
                                break
                            norm_sp_lbl = str(sp.label or "").strip().upper()
                            enc_fp = format_encoded_span_fingerprint(sp)
                            if enc_fp is not None:
                                safe_orig = enc_fp
                                force_fp = True
                            else:
                                safe_orig = (
                                    mask_sensitive_fingerprint(norm_sp_lbl, sp.text)
                                    if norm_sp_lbl in SENSITIVE_FINGERPRINT_LABELS
                                    else sp.text
                                )
                                force_fp = False
                            if sp.label == "SECRET" and airlock_session.config.hard_redact_secrets:
                                item_lbl = "ENCODED_SECRET" if enc_fp is not None else "SECRET"
                                item_key = (item_lbl, safe_orig, "[SECRET_REDACTED]", "stripped")
                            elif sp.label in perm_labels:
                                item_key = (sp.label, safe_orig, f"[{sp.label}_REDACTED]", "stripped")
                            else:
                                mapped_ph = r2m.get(sp.text)
                                if not mapped_ph:
                                    continue
                                item_key = (sp.label, safe_orig, mapped_ph, "masked")
                            if item_key not in seen_hidden:
                                seen_hidden.add(item_key)
                                try:
                                    shield_hidden_items.append(
                                        LocalHiddenItem(
                                            label=item_key[0],
                                            original=item_key[1],
                                            placeholder=item_key[2],
                                            action=item_key[3],  # type: ignore[arg-type]
                                            is_fingerprint=force_fp,
                                        )
                                    )
                                except ContractValidationError:
                                    continue
                        for img_res in masked_req.image_results:
                            if img_res.status not in ("local_vision", "local_ocr"):
                                continue
                            for ph, real_val in airlock_session.vault.mask_to_real.items():
                                if len(shield_hidden_items) >= MAX_HIDDEN_ITEMS_PER_EVENT:
                                    break
                                if ph and ph in img_res.masked_text:
                                    lbl = airlock_session.vault.real_to_label.get(real_val, "ENTITY")
                                    norm_lbl = str(lbl or "").strip().upper()
                                    safe_img_orig = (
                                        mask_sensitive_fingerprint(norm_lbl, real_val)
                                        if norm_lbl in SENSITIVE_FINGERPRINT_LABELS
                                        else real_val
                                    )
                                    item_key = (lbl, safe_img_orig, ph, "masked")
                                    if item_key not in seen_hidden:
                                        seen_hidden.add(item_key)
                                        try:
                                            shield_hidden_items.append(
                                                LocalHiddenItem(
                                                    label=lbl,
                                                    original=safe_img_orig,
                                                    placeholder=ph,
                                                    action="masked",
                                                )
                                            )
                                        except ContractValidationError:
                                            continue
                        for term in matched_custom_terms:
                            if len(shield_hidden_items) >= MAX_HIDDEN_ITEMS_PER_EVENT:
                                break
                            item_key = ("CUSTOM_REDACTED", term, "[CUSTOM_REDACTED]", "stripped")
                            if item_key not in seen_hidden:
                                seen_hidden.add(item_key)
                                try:
                                    shield_hidden_items.append(
                                        LocalHiddenItem(
                                            label="CUSTOM_REDACTED",
                                            original=term,
                                            placeholder="[CUSTOM_REDACTED]",
                                            action="stripped",
                                        )
                                    )
                                except ContractValidationError:
                                    continue

                        # Fail-closed outbound leak verification across BOTH masked audit_texts
                        # AND every string key/value of the FINAL outbound wire envelope
                        # (messages, system, raw_system, tools, tool_choice).
                        wire_envelope_strings: list[str] = []
                        for env_part in (
                            tool_choice,
                            outbound_tools,
                            outbound_system,
                            outbound_raw_system,
                        ):
                            if env_part is not None:
                                _collect_wire_envelope_strings(env_part, wire_envelope_strings)
                        _collect_wire_message_strings(
                            outbound_messages,
                            wire_envelope_strings,
                            protocol=protocol,
                        )

                        all_outbound_texts = [
                            t for t in (*wire_envelope_strings, *combined_audit_texts) if t
                        ]
                        if all_outbound_texts:
                            if airlock_session.config.strict_outbound_leak_check:
                                vault_spans = [
                                    EntitySpan(
                                        start=0,
                                        end=len(real_val),
                                        label=label,
                                        text=real_val,
                                        source="session_vault",
                                        confidence=1.0,
                                    )
                                    for real_val, label in airlock_session.vault.real_to_label.items()
                                    if real_val
                                ]
                                spans_to_check = [*all_spans, *vault_spans]
                                if airlock_session.config.preserve_code_syntax:
                                    plain_outbound = [t for t in all_outbound_texts if "`" not in t]
                                    if plain_outbound:
                                        airlock_session.verify_no_outbound_leaks(
                                            "\n".join(plain_outbound), spans_to_check
                                        )
                                    seen_bt: set[str] = set()
                                    for s in all_outbound_texts:
                                        if "`" in s and s not in seen_bt:
                                            seen_bt.add(s)
                                            airlock_session.verify_no_outbound_leaks(
                                                s, spans_to_check
                                            )
                                else:
                                    airlock_session.verify_no_outbound_leaks(
                                        "\n".join(all_outbound_texts), spans_to_check
                                    )
                            if ctrl_settings.custom_strip_terms:
                                protected = tuple(airlock_session.vault.mask_to_real.keys())
                                _, surviving_custom_hits = apply_settings_custom_strip(
                                    "\n".join(all_outbound_texts),
                                    ctrl_settings.custom_strip_terms,
                                    protected_tokens=protected,
                                )
                                if surviving_custom_hits > 0:
                                    raise AirlockSecurityError(
                                        "Outbound leak check failed: a custom Never-Send term survived in the outbound wire envelope."
                                    )
            except ImagePolicyBlockedError as exc:
                if reservation is not None and reservation.status == "reserved":
                    reservation.release()
                self._record_audit_safe(
                    request_id=request_id,
                    trace_id=trace_id,
                    decision=decision,
                    outcome="blocked_policy",
                    bytes_outbound=0,
                    actual_cost_usd=0.0,
                    latency_ms=(time.monotonic() - started) * 1000.0,
                    entities_masked_counts=entities_masked_counts,
                    provider_ids=(),
                    warnings=[*warnings, exc.error_code] if exc.error_code else warnings,
                    leak_guard_passed=True,
                    error_code="image_policy_blocked",
                    extra_call_meta={"session_id": session_id} if session_id else None,
                )
                raise _HttpRequestError(
                    403, "privacy_policy_error", "image_policy_blocked", str(exc)
                ) from exc
            except ToolProtocolError as exc:
                if reservation is not None and reservation.status == "reserved":
                    reservation.release()
                self._record_audit_safe(
                    request_id=request_id,
                    trace_id=trace_id,
                    decision=decision,
                    outcome="blocked_policy",
                    bytes_outbound=0,
                    actual_cost_usd=0.0,
                    latency_ms=(time.monotonic() - started) * 1000.0,
                    entities_masked_counts=entities_masked_counts,
                    provider_ids=(),
                    warnings=warnings,
                    leak_guard_passed=True,
                    error_code=exc.error_code,
                    extra_call_meta={"session_id": session_id} if session_id else None,
                )
                err_status = exc.http_status if exc.http_status in (400, 413, 422) else 400
                raise _HttpRequestError(
                    err_status, "invalid_request_error", exc.error_code, str(exc)
                ) from exc
            except (AirlockSecurityError, VisionSecurityError) as exc:
                if reservation is not None and reservation.status == "reserved":
                    reservation.release()
                self._record_audit_safe(
                    request_id=request_id,
                    trace_id=trace_id,
                    decision=decision,
                    outcome="blocked_leak",
                    bytes_outbound=0,
                    actual_cost_usd=0.0,
                    latency_ms=(time.monotonic() - started) * 1000.0,
                    entities_masked_counts=entities_masked_counts,
                    provider_ids=(),
                    warnings=warnings,
                    leak_guard_passed=False,
                    error_code="airlock_leak_blocked",
                    extra_call_meta={"session_id": session_id} if session_id else None,
                )
                raise _HttpRequestError(403, "privacy_leak_error", "airlock_leak_blocked", str(exc)) from exc
            except AirlockError as exc:
                if reservation is not None and reservation.status == "reserved":
                    reservation.release()
                self._record_audit_safe(
                    request_id=request_id,
                    trace_id=trace_id,
                    decision=decision,
                    outcome="error",
                    bytes_outbound=0,
                    actual_cost_usd=0.0,
                    latency_ms=(time.monotonic() - started) * 1000.0,
                    entities_masked_counts=entities_masked_counts,
                    provider_ids=(),
                    warnings=warnings,
                    leak_guard_passed=False,
                    error_code="airlock_error",
                    extra_call_meta={"session_id": session_id} if session_id else None,
                )
                raise _HttpRequestError(500, "internal_error", "airlock_error", str(exc)) from exc

            bytes_outbound = _estimate_outbound_bytes(
                decision=decision,
                model=effective_model,
                messages=outbound_messages,
                system=outbound_system,
                raw_system=outbound_raw_system,
                tools=outbound_tools,
                tool_choice=tool_choice,
                parallel_tool_calls=parallel_tool_calls,
            )

            req_tee_trust = classify_tee_trust_level(
                ctrl_settings.tee_provider, ctrl_settings.openweight_zdr_model
            )
            req_meta: dict[str, Any] = {}
            if decision.tier != Tier.TIER_1_LOCAL and (
                ctrl_settings.default_engine == "tee_or_zdr" or ctrl_settings.openweight_zdr_enabled
            ):
                req_meta = {
                    "tee_provider": ctrl_settings.tee_provider,
                    "tee_trust_level": req_tee_trust,
                    "tee_verified": req_tee_trust == "verified_e2ee_proxy",
                    "tee_proxy_url": _scrub_tee_proxy_url(ctrl_settings.tee_proxy_url),
                }

            upstream_req = UpstreamRequest(
                protocol=protocol,
                request_id=request_id,
                model=effective_model,
                messages=tuple(outbound_messages),
                system=outbound_system,
                stream=stream,
                max_tokens=max_tokens,
                decision=decision,
                extra_params=extra_params,
                session_id=session_id,
                tools=tuple(outbound_tools),
                tool_choice=tool_choice,
                parallel_tool_calls=parallel_tool_calls,
                raw_system=outbound_raw_system,
                metadata=req_meta,
            )

            def _settle_and_audit_dispatch_error(
                exc: Exception,
                *,
                outcome: str,
                error_code: str,
            ) -> None:
                dispatched = (
                    (reservation is not None and reservation.dispatched_attempts > 0)
                    or bool(getattr(exc, "_proxy_dispatched", False))
                )
                settled_cost = 0.0
                if reservation is not None and reservation.status == "reserved":
                    if not dispatched:
                        reservation.release()
                    else:
                        settled_cost = _resolve_settled_cost(
                            decision=decision,
                            reservation=reservation,
                            upstream_res=None,
                            pricing_map=self._state.availability.pricing,
                            failed_after_dispatch=True,
                        )
                        settled_cost, _ = _commit_reservation_safe(
                            reservation,
                            settled_cost,
                            include_failed_attempts=False,
                        )
                elif dispatched and getattr(exc, "_proxy_cost_already_committed", False):
                    settled_cost = float(getattr(exc, "_proxy_actual_cost_usd", 0.0))

                override_bytes = getattr(exc, "_proxy_bytes_outbound", None)
                audit_bytes = (
                    override_bytes
                    if (
                        dispatched
                        and not isinstance(override_bytes, bool)
                        and isinstance(override_bytes, int)
                        and override_bytes >= 0
                    )
                    else (bytes_outbound if dispatched else 0)
                )
                self._record_audit_safe(
                    request_id=request_id,
                    trace_id=trace_id,
                    decision=decision,
                    outcome=outcome,
                    bytes_outbound=audit_bytes,
                    actual_cost_usd=settled_cost,
                    latency_ms=(time.monotonic() - started) * 1000.0,
                    entities_masked_counts=entities_masked_counts,
                    provider_ids=(),
                    warnings=warnings,
                    leak_guard_passed=True,
                    error_code=error_code,
                    extra_call_meta={"session_id": session_id} if session_id else None,
                    images_processed_local=images_processed_local,
                )

            use_local_tee_proxy = (
                ctrl_settings.default_engine == "tee_or_zdr"
                and ctrl_settings.tee_provider in LOCAL_TEE_PROXY_PROVIDERS
                and decision.tier != Tier.TIER_1_LOCAL
            )
            try:
                if use_local_tee_proxy:
                    upstream_res = dispatch_local_tee_proxy_chat(
                        upstream_req,
                        tee_provider=ctrl_settings.tee_provider,
                        tee_proxy_url=ctrl_settings.tee_proxy_url,
                        model=ctrl_settings.openweight_zdr_model or effective_model,
                    )
                else:
                    upstream_res = self._state.dispatcher.dispatch(upstream_req)
            except ProxyAuthError as exc:
                _settle_and_audit_dispatch_error(
                    exc, outcome="unavailable", error_code="tee_proxy_auth_error"
                )
                logical_key_path = _logical_tee_api_key_label(ctrl_settings.tee_provider)
                safe_auth_msg = (
                    f"Local E2EE TEE proxy ({ctrl_settings.tee_provider}) API key error "
                    f"({logical_key_path}): {_describe_tee_key_error_reason(exc)}."
                )
                raise _HttpRequestError(
                    503, "service_unavailable", "tee_proxy_auth_error", safe_auth_msg
                ) from exc
            except EgressBlockedError as exc:
                _settle_and_audit_dispatch_error(
                    exc, outcome="blocked_policy", error_code="upstream_egress_blocked"
                )
                raise _HttpRequestError(403, "privacy_policy_error", "upstream_egress_blocked", str(exc)) from exc
            except (
                BudgetExceededError,
                UnknownPricingError,
                SpendError,
            ) as exc:
                _settle_and_audit_dispatch_error(
                    exc, outcome="blocked_budget", error_code="spend_blocked"
                )
                raise _HttpRequestError(402, "budget_error", "spend_blocked", str(exc)) from exc
            except ContractValidationError as exc:
                _settle_and_audit_dispatch_error(
                    exc, outcome="error", error_code="invalid_upstream_request"
                )
                raise _HttpRequestError(400, "invalid_request_error", "invalid_upstream_request", str(exc)) from exc
            except UpstreamUnavailableError as exc:
                _settle_and_audit_dispatch_error(
                    exc, outcome="unavailable", error_code="upstream_unavailable"
                )
                raise _HttpRequestError(503, "service_unavailable", "upstream_unavailable", str(exc)) from exc
            except Exception as exc:
                _settle_and_audit_dispatch_error(
                    exc, outcome="error", error_code="upstream_dispatch_error"
                )
                raise _HttpRequestError(502, "upstream_error", "upstream_dispatch_error", str(exc)) from exc

            if (
                upstream_res.bytes_outbound is not None
                and not isinstance(upstream_res.bytes_outbound, bool)
                and isinstance(upstream_res.bytes_outbound, int)
                and upstream_res.bytes_outbound >= 0
            ):
                bytes_outbound = upstream_res.bytes_outbound

            privacy_headers = {
                "X-Privacy-Tier": decision.tier.value,
                "X-Privacy-Preset": decision.preset.value,
                "X-Privacy-Sensitivity": decision.detected_sensitivity.value,
                "X-Privacy-Request-Id": request_id,
                "X-Privacy-Trace-Id": trace_id,
                "X-Privacy-Egress-Bytes": str(bytes_outbound),
                "X-Privacy-Entities-Masked": str(sum(entities_masked_counts.values())),
            }

            extra_audit_meta: dict[str, Any] = {}
            if session_id:
                extra_audit_meta["session_id"] = session_id
            if permanently_removed_counts:
                extra_audit_meta["permanently_removed_counts"] = dict(permanently_removed_counts)
            if custom_strip_hits_total > 0:
                extra_audit_meta["custom_strip_hits"] = int(custom_strip_hits_total)
            if decision.tier != Tier.TIER_1_LOCAL and (
                ctrl_settings.default_engine == "tee_or_zdr"
                or upstream_res.metadata.get("tee_trust_level")
            ):
                eff_tee_prov = str(
                    upstream_res.metadata.get("tee_provider") or ctrl_settings.tee_provider
                )
                eff_tee_trust = str(
                    upstream_res.metadata.get("tee_trust_level") or req_tee_trust
                )
                extra_audit_meta["tee_provider"] = eff_tee_prov
                extra_audit_meta["tee_trust_level"] = eff_tee_trust
                extra_audit_meta["tee_verified"] = eff_tee_trust == "verified_e2ee_proxy"
                privacy_headers["X-Privacy-Tee-Provider"] = eff_tee_prov
                privacy_headers["X-Privacy-Tee-Trust-Level"] = eff_tee_trust

            oracle_before = (
                airlock_session.rehydration_oracle_blocked_count
                if airlock_session is not None
                else 0
            )
            if stream:
                # Keep `pin_active_turn()` held across the ENTIRE streaming & tool-call
                # restoration lifecycle; `turn_pin_stack` exits cleanly after streaming completes.
                if protocol == "openai":
                    self._stream_openai_response(
                        request_id=request_id,
                        trace_id=trace_id,
                        started=started,
                        decision=decision,
                        upstream_res=upstream_res,
                        airlock_session=airlock_session,
                        session_lock=session_lock,
                        bytes_outbound=bytes_outbound,
                        entities_masked_counts=entities_masked_counts,
                        warnings=warnings,
                        privacy_headers=privacy_headers,
                        reservation=reservation,
                        extra_call_meta=extra_audit_meta or None,
                        shield_hidden_items=tuple(shield_hidden_items),
                        images_processed_local=images_processed_local,
                        on_stream_finally=turn_pin_stack.close,
                        oracle_before=oracle_before,
                    )
                else:
                    self._stream_anthropic_response(
                        request_id=request_id,
                        trace_id=trace_id,
                        started=started,
                        decision=decision,
                        upstream_res=upstream_res,
                        airlock_session=airlock_session,
                        session_lock=session_lock,
                        bytes_outbound=bytes_outbound,
                        entities_masked_counts=entities_masked_counts,
                        warnings=warnings,
                        privacy_headers=privacy_headers,
                        reservation=reservation,
                        extra_call_meta=extra_audit_meta or None,
                        shield_hidden_items=tuple(shield_hidden_items),
                        images_processed_local=images_processed_local,
                        on_stream_finally=turn_pin_stack.close,
                        oracle_before=oracle_before,
                    )
                return

            # Non-streaming response re-hydration + sink-aware tool-call restoration
            # (pin_active_turn() remains held across all text & tool restorations).
            final_text = upstream_res.content
            restored_tool_calls: list[dict[str, Any]] = []
            restored_content_blocks: list[dict[str, Any]] = []
            nonstream_decisions: list[ToolRestoreDecision] = []
            sink_policy = self._state.tool_sink_policy

            def _rehydrate_nonstream_text(text: str) -> str:
                if airlock_session is None or not text:
                    return text
                assert session_lock is not None
                with session_lock:
                    rehydrator = airlock_session.new_stream_rehydrator()
                    return rehydrator.feed(text) + rehydrator.finish()

            try:
                if protocol == "openai":
                    final_text = _rehydrate_nonstream_text(final_text)
                    for raw_tc in upstream_res.tool_calls:
                        tc_copy = copy.deepcopy(raw_tc)
                        if airlock_session is not None and isinstance(tc_copy.get("function"), dict):
                            assert session_lock is not None
                            fn_name = str(tc_copy["function"].get("name") or "")
                            raw_args = tc_copy["function"].get("arguments")
                            if raw_args is None:
                                raw_args = "{}"
                            with session_lock:
                                tc_dec = restore_tool_call_arguments(
                                    fn_name,
                                    raw_args,
                                    session=airlock_session,
                                    policy=sink_policy,
                                )
                            nonstream_decisions.append(tc_dec)
                            tc_copy["function"]["arguments"] = tc_dec.restored_arguments_json
                        restored_tool_calls.append(tc_copy)
                else:
                    if upstream_res.content_blocks:
                        for raw_blk in upstream_res.content_blocks:
                            blk_copy = copy.deepcopy(raw_blk)
                            btype = blk_copy.get("type")
                            if btype in ("thinking", "redacted_thinking"):
                                # Signed thinking blocks pass through byte-for-byte untouched.
                                restored_content_blocks.append(blk_copy)
                            elif btype == "text" and isinstance(blk_copy.get("text"), str):
                                blk_copy["text"] = _rehydrate_nonstream_text(blk_copy["text"])
                                restored_content_blocks.append(blk_copy)
                            elif btype == "tool_use":
                                if airlock_session is not None:
                                    assert session_lock is not None
                                    t_name = str(blk_copy.get("name") or "")
                                    t_input = blk_copy.get("input")
                                    if t_input is None:
                                        t_input = {}
                                    with session_lock:
                                        tu_dec = restore_tool_call_arguments(
                                            t_name,
                                            t_input,
                                            session=airlock_session,
                                            policy=sink_policy,
                                        )
                                    nonstream_decisions.append(tu_dec)
                                    if tu_dec.restored_input_dict is not None:
                                        blk_copy["input"] = tu_dec.restored_input_dict
                                restored_content_blocks.append(blk_copy)
                            else:
                                restored_content_blocks.append(blk_copy)
                    else:
                        final_text = _rehydrate_nonstream_text(final_text)
            except ToolProtocolError as exc:
                settled_cost = 0.0
                if upstream_res.cost_already_committed:
                    if (
                        reservation is not None
                        and reservation.status == "reserved"
                        and reservation.dispatched_attempts == 0
                    ):
                        reservation.release()
                    settled_cost = _resolve_settled_cost(
                        decision=decision,
                        reservation=reservation,
                        upstream_res=upstream_res,
                        pricing_map=self._state.availability.pricing,
                        failed_after_dispatch=True,
                    )
                elif reservation is not None and reservation.status == "reserved":
                    failed_cost = _resolve_settled_cost(
                        decision=decision,
                        reservation=reservation,
                        upstream_res=None,
                        pricing_map=self._state.availability.pricing,
                        failed_after_dispatch=True,
                    )
                    settled_cost, _ = _commit_reservation_safe(
                        reservation,
                        failed_cost,
                        include_failed_attempts=False,
                    )
                self._record_audit_safe(
                    request_id=request_id,
                    trace_id=trace_id,
                    decision=decision,
                    outcome="error",
                    bytes_outbound=bytes_outbound,
                    actual_cost_usd=settled_cost,
                    latency_ms=(time.monotonic() - started) * 1000.0,
                    entities_masked_counts=entities_masked_counts,
                    provider_ids=_resolve_result_provider_ids(upstream_res),
                    warnings=warnings,
                    leak_guard_passed=True,
                    error_code="invalid_upstream_tool_response",
                    extra_call_meta=extra_audit_meta or None,
                    images_processed_local=images_processed_local,
                )
                raise _HttpRequestError(
                    502,
                    "upstream_error",
                    "invalid_upstream_tool_response",
                    "Upstream returned an invalid or deeply nested tool call.",
                ) from exc

        (
            tc_total,
            tc_restored,
            tc_kept_masked,
            tc_sink_counts,
            tc_audit_dicts,
        ) = _summarize_tool_decisions(nonstream_decisions)

        oracle_blocked_delta = (
            max(0, airlock_session.rehydration_oracle_blocked_count - oracle_before)
            if airlock_session is not None
            else 0
        )
        if oracle_blocked_delta > 0:
            extra_audit_meta["rehydration_oracle_blocked_count"] = oracle_blocked_delta
            if "rehydration_oracle_blocked" not in warnings:
                warnings.append("rehydration_oracle_blocked")
            privacy_headers = {
                **privacy_headers,
                "X-Privacy-Rehydration-Oracle-Blocked": str(oracle_blocked_delta),
            }

        self._record_shield_turn_event(
            trace_id=trace_id,
            model=upstream_res.model or effective_model,
            bytes_outbound=bytes_outbound,
            shield_hidden_items=shield_hidden_items,
            tool_decisions_audit=tc_audit_dicts,
            images_processed_local=images_processed_local,
            rehydration_oracle_blocked_count=oracle_blocked_delta,
        )

        actual_cost = _resolve_settled_cost(
            decision=decision,
            reservation=reservation,
            upstream_res=upstream_res,
            pricing_map=self._state.availability.pricing,
            failed_after_dispatch=False,
        )
        commit_err: BudgetExceededError | None = None
        if upstream_res.cost_already_committed:
            if (
                reservation is not None
                and reservation.status == "reserved"
                and reservation.dispatched_attempts == 0
            ):
                reservation.release()
            settled_cost = actual_cost
        else:
            use_include_failed = not upstream_res.exact_cost_settled
            settled_cost, commit_err = _commit_reservation_safe(
                reservation,
                actual_cost,
                include_failed_attempts=use_include_failed,
            )

        if commit_err is not None:
            self._record_audit_safe(
                request_id=request_id,
                trace_id=trace_id,
                decision=decision,
                outcome="blocked_budget",
                bytes_outbound=bytes_outbound,
                actual_cost_usd=max(settled_cost, actual_cost),
                latency_ms=(time.monotonic() - started) * 1000.0,
                entities_masked_counts=entities_masked_counts,
                provider_ids=_resolve_result_provider_ids(upstream_res),
                warnings=warnings,
                leak_guard_passed=True,
                error_code="spend_blocked",
                extra_call_meta=extra_audit_meta or None,
                tool_calls_total=tc_total,
                tool_calls_restored=tc_restored,
                tool_calls_kept_masked=tc_kept_masked,
                tool_sink_decisions=tc_sink_counts,
                images_processed_local=images_processed_local,
            )
            raise _HttpRequestError(402, "budget_error", "spend_blocked", str(commit_err)) from commit_err

        self._record_audit_safe(
            request_id=request_id,
            trace_id=trace_id,
            decision=decision,
            outcome="ok",
            bytes_outbound=bytes_outbound,
            actual_cost_usd=settled_cost,
            latency_ms=(time.monotonic() - started) * 1000.0,
            entities_masked_counts=entities_masked_counts,
            provider_ids=_resolve_result_provider_ids(upstream_res),
            warnings=warnings,
            leak_guard_passed=True,
            extra_call_meta=extra_audit_meta or None,
            tool_calls_total=tc_total,
            tool_calls_restored=tc_restored,
            tool_calls_kept_masked=tc_kept_masked,
            tool_sink_decisions=tc_sink_counts,
            images_processed_local=images_processed_local,
        )

        if protocol == "openai":
            assistant_msg: dict[str, Any] = {
                "role": "assistant",
                "content": (final_text if final_text else None) if restored_tool_calls else final_text,
            }
            if restored_tool_calls:
                assistant_msg["tool_calls"] = restored_tool_calls
            finish_reason = upstream_res.finish_reason or (
                "tool_calls" if restored_tool_calls else "stop"
            )
            resp_body: dict[str, Any] = {
                "id": f"chatcmpl-{request_id}",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": upstream_res.model or effective_model,
                "choices": [
                    {
                        "index": 0,
                        "message": assistant_msg,
                        "finish_reason": finish_reason,
                    }
                ],
                "usage": {
                    "prompt_tokens": upstream_res.input_tokens,
                    "completion_tokens": upstream_res.output_tokens,
                    "total_tokens": upstream_res.input_tokens + upstream_res.output_tokens,
                },
            }
        else:
            out_blocks = (
                restored_content_blocks
                if restored_content_blocks
                else [{"type": "text", "text": final_text}]
            )
            has_tool_use_block = any(
                isinstance(b, Mapping) and b.get("type") == "tool_use" for b in out_blocks
            )
            stop_reason = upstream_res.finish_reason or (
                "tool_use" if has_tool_use_block else "end_turn"
            )
            resp_body = {
                "id": f"msg_{request_id}",
                "type": "message",
                "role": "assistant",
                "model": upstream_res.model or effective_model,
                "content": out_blocks,
                "stop_reason": stop_reason,
                "stop_sequence": None,
                "usage": {
                    "input_tokens": upstream_res.input_tokens,
                    "output_tokens": upstream_res.output_tokens,
                },
            }
        self._send_json(200, resp_body, extra_headers=privacy_headers)

    def _begin_sse_response(self, privacy_headers: Mapping[str, str]) -> None:
        self.close_connection = True
        self.send_response(200)
        self._write_security_headers()
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Connection", "close")
        for k, v in privacy_headers.items():
            self.send_header(k, v)
        self.end_headers()

    def _write_sse(self, data_obj: Mapping[str, Any] | str, *, event: str | None = None) -> None:
        lines: list[str] = []
        if event is not None:
            lines.append(f"event: {event}")
        if isinstance(data_obj, str):
            lines.append(f"data: {data_obj}")
        else:
            lines.append(
                "data: " + json.dumps(data_obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
            )
        frame = ("\n".join(lines) + "\n\n").encode("utf-8")
        self.wfile.write(frame)
        self.wfile.flush()

    def _emit_sse_error(
        self,
        protocol: Literal["openai", "anthropic"],
        *,
        error_code: str,
        message: str,
    ) -> None:
        safe_msg = sanitize_audit_text(message, max_length=200) or "Upstream stream terminated unexpectedly."
        try:
            if protocol == "anthropic":
                self._write_sse(
                    {
                        "type": "error",
                        "error": {
                            "type": "api_error",
                            "code": error_code,
                            "message": safe_msg,
                        },
                    },
                    event="error",
                )
            else:
                self._write_sse(
                    {
                        "error": {
                            "type": "upstream_error",
                            "code": error_code,
                            "message": safe_msg,
                        }
                    },
                    event="error",
                )
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _finalize_stream_audit(
        self,
        *,
        request_id: str,
        trace_id: str,
        started: float,
        decision: RoutingDecision,
        upstream_res: UpstreamResult,
        bytes_outbound: int,
        entities_masked_counts: Mapping[str, int],
        warnings: Sequence[str],
        reservation: Reservation | None,
        outcome: str,
        error_code: str | None,
        extra_call_meta: Mapping[str, Any] | None = None,
        tool_decisions: Sequence[ToolRestoreDecision] = (),
        shield_hidden_items: Sequence[LocalHiddenItem] = (),
        images_processed_local: int = 0,
        airlock_session: AirlockSession | None = None,
        oracle_before: int = 0,
    ) -> None:
        (
            tc_total,
            tc_restored,
            tc_kept_masked,
            tc_sink_counts,
            tc_audit_dicts,
        ) = _summarize_tool_decisions(tool_decisions)
        oracle_blocked_delta = (
            max(0, airlock_session.rehydration_oracle_blocked_count - oracle_before)
            if airlock_session is not None
            else 0
        )
        eff_warnings = list(warnings)
        eff_extra_meta: dict[str, Any] | None = dict(extra_call_meta) if extra_call_meta else None
        if oracle_blocked_delta > 0:
            if eff_extra_meta is None:
                eff_extra_meta = {}
            eff_extra_meta["rehydration_oracle_blocked_count"] = oracle_blocked_delta
            if "rehydration_oracle_blocked" not in eff_warnings:
                eff_warnings.append("rehydration_oracle_blocked")

        self._record_shield_turn_event(
            trace_id=trace_id,
            model=upstream_res.model or decision.selected_model or "default",
            bytes_outbound=bytes_outbound,
            shield_hidden_items=shield_hidden_items,
            tool_decisions_audit=tc_audit_dicts,
            images_processed_local=images_processed_local,
            rehydration_oracle_blocked_count=oracle_blocked_delta,
        )

        failed = outcome != "ok"
        actual_cost = _resolve_settled_cost(
            decision=decision,
            reservation=reservation,
            upstream_res=upstream_res,
            pricing_map=self._state.availability.pricing,
            failed_after_dispatch=failed,
        )
        commit_err: BudgetExceededError | None = None
        if upstream_res.cost_already_committed:
            if (
                reservation is not None
                and reservation.status == "reserved"
                and reservation.dispatched_attempts == 0
            ):
                reservation.release()
            settled_cost = actual_cost
        else:
            use_include_failed = not (
                failed
                or upstream_res.exact_cost_settled
            )
            settled_cost, commit_err = _commit_reservation_safe(
                reservation,
                actual_cost,
                include_failed_attempts=use_include_failed,
            )

        final_outcome = outcome
        final_error_code = error_code
        final_cost = settled_cost
        if commit_err is not None:
            if final_outcome == "ok":
                final_outcome = "blocked_budget"
            final_error_code = final_error_code or "spend_blocked"
            final_cost = max(settled_cost, actual_cost)

        self._record_audit_safe(
            request_id=request_id,
            trace_id=trace_id,
            decision=decision,
            outcome=final_outcome,
            bytes_outbound=bytes_outbound,
            actual_cost_usd=final_cost,
            latency_ms=(time.monotonic() - started) * 1000.0,
            entities_masked_counts=entities_masked_counts,
            provider_ids=_resolve_result_provider_ids(upstream_res),
            warnings=eff_warnings,
            leak_guard_passed=True,
            error_code=final_error_code,
            extra_call_meta=eff_extra_meta,
            tool_calls_total=tc_total,
            tool_calls_restored=tc_restored,
            tool_calls_kept_masked=tc_kept_masked,
            tool_sink_decisions=tc_sink_counts,
            images_processed_local=images_processed_local,
        )

    def _stream_openai_response(
        self,
        *,
        request_id: str,
        trace_id: str,
        started: float,
        decision: RoutingDecision,
        upstream_res: UpstreamResult,
        airlock_session: AirlockSession | None,
        session_lock: threading.Lock | None,
        bytes_outbound: int,
        entities_masked_counts: Mapping[str, int],
        warnings: Sequence[str],
        privacy_headers: Mapping[str, str],
        reservation: Reservation | None,
        extra_call_meta: Mapping[str, Any] | None = None,
        on_rehydrator_ready: Callable[[], None] | None = None,
        shield_hidden_items: Sequence[LocalHiddenItem] = (),
        images_processed_local: int = 0,
        on_stream_finally: Callable[[], None] | None = None,
        oracle_before: int = 0,
    ) -> None:
        created = int(time.time())
        cmpl_id = f"chatcmpl-{request_id}"
        model_name = upstream_res.model or decision.selected_model or "default"
        choice_rehydrators: dict[int, StreamRehydrator] = {}
        tool_buffer: OpenAIToolCallStreamBuffer | None = None
        if airlock_session is not None:
            assert session_lock is not None
            with session_lock:
                choice_rehydrators[0] = airlock_session.new_stream_rehydrator()
            tool_buffer = OpenAIToolCallStreamBuffer(
                session=airlock_session,
                policy=self._state.tool_sink_policy,
            )

        def _get_choice_rehydrator(c_idx: int) -> StreamRehydrator | None:
            if airlock_session is None:
                return None
            reh = choice_rehydrators.get(c_idx)
            if reh is None:
                assert session_lock is not None
                with session_lock:
                    reh = airlock_session.new_stream_rehydrator()
                choice_rehydrators[c_idx] = reh
            return reh

        outcome = "ok"
        error_code: str | None = None
        headers_sent = False
        emitted_role = False
        saw_finish_reason = False
        emitted_any_tool_call = False

        def _ensure_role_frame() -> None:
            nonlocal emitted_role
            if not emitted_role:
                emitted_role = True
                self._write_sse(
                    {
                        "id": cmpl_id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": model_name,
                        "choices": [{"index": 0, "delta": {"role": "assistant"}, "finish_reason": None}],
                    }
                )

        raw_iter: Iterable[Any] = (
            upstream_res.chunks
            if upstream_res.chunks is not None
            else ([upstream_res.content] if upstream_res.content else [])
        )
        try:
            self._begin_sse_response(privacy_headers)
            headers_sent = True

            for raw_item in raw_iter:
                if _is_structured_openai_sse_chunk(raw_item):
                    if tool_buffer is not None:
                        assert session_lock is not None
                        with session_lock:
                            out_chunks = tool_buffer.feed_chunk(raw_item)  # type: ignore[arg-type]
                    else:
                        out_chunks = [copy.deepcopy(dict(raw_item))]  # type: ignore[arg-type]

                    for out_chunk in out_chunks:
                        out_chunk.setdefault("id", cmpl_id)
                        out_chunk.setdefault("object", "chat.completion.chunk")
                        out_chunk.setdefault("created", created)
                        out_chunk.setdefault("model", model_name)

                        choices = out_chunk.get("choices")
                        if isinstance(choices, list):
                            kept_choices: list[dict[str, Any]] = []
                            for ch in choices:
                                if not isinstance(ch, dict):
                                    continue
                                c_idx = ch.get("index", 0)
                                if isinstance(c_idx, bool) or not isinstance(c_idx, int) or c_idx < 0:
                                    c_idx = 0
                                delta = ch.get("delta")
                                has_tc = isinstance(delta, dict) and bool(delta.get("tool_calls"))
                                has_fin = ch.get("finish_reason") is not None

                                if isinstance(delta, dict) and isinstance(delta.get("content"), str):
                                    reh = _get_choice_rehydrator(c_idx)
                                    fed = reh.feed(delta["content"]) if reh is not None else delta["content"]
                                    if fed:
                                        delta["content"] = fed
                                    else:
                                        delta.pop("content", None)

                                if (has_tc or has_fin) and c_idx in choice_rehydrators:
                                    tail = choice_rehydrators.pop(c_idx).finish()
                                    if tail:
                                        _ensure_role_frame()
                                        self._write_sse(
                                            {
                                                "id": out_chunk["id"],
                                                "object": out_chunk["object"],
                                                "created": out_chunk["created"],
                                                "model": out_chunk["model"],
                                                "choices": [
                                                    {
                                                        "index": c_idx,
                                                        "delta": {"content": tail},
                                                        "finish_reason": None,
                                                    }
                                                ],
                                            }
                                        )

                                if has_tc:
                                    emitted_any_tool_call = True
                                if has_fin:
                                    saw_finish_reason = True
                                if has_fin or (isinstance(delta, dict) and bool(delta)):
                                    kept_choices.append(ch)

                            out_chunk["choices"] = kept_choices
                            if kept_choices or out_chunk.get("usage") is not None:
                                if not emitted_role:
                                    if any(
                                        isinstance(c.get("delta"), dict) and "role" in c["delta"]
                                        for c in kept_choices
                                    ):
                                        emitted_role = True
                                    else:
                                        _ensure_role_frame()
                                self._write_sse(out_chunk)
                        elif out_chunk.get("usage") is not None:
                            _ensure_role_frame()
                            self._write_sse(out_chunk)
                    continue

                # Legacy string / tuple / simple dict chunk item.
                _, chunk_text = _normalize_chunk_item(raw_item)
                if not chunk_text:
                    continue
                _ensure_role_frame()
                reh = _get_choice_rehydrator(0)
                emitted = reh.feed(chunk_text) if reh is not None else chunk_text
                if emitted:
                    self._write_sse(
                        {
                            "id": cmpl_id,
                            "object": "chat.completion.chunk",
                            "created": created,
                            "model": model_name,
                            "choices": [
                                {"index": 0, "delta": {"content": emitted}, "finish_reason": None}
                            ],
                        }
                    )

            _ensure_role_frame()
            for c_idx in sorted(list(choice_rehydrators.keys())):
                tail = choice_rehydrators.pop(c_idx).finish()
                if tail:
                    self._write_sse(
                        {
                            "id": cmpl_id,
                            "object": "chat.completion.chunk",
                            "created": created,
                            "model": model_name,
                            "choices": [
                                {"index": c_idx, "delta": {"content": tail}, "finish_reason": None}
                            ],
                        }
                    )

            if tool_buffer is not None:
                assert session_lock is not None
                with session_lock:
                    flushed_chunks = tool_buffer.flush()
                for fc in flushed_chunks:
                    emitted_any_tool_call = True
                    fc.setdefault("id", cmpl_id)
                    fc.setdefault("object", "chat.completion.chunk")
                    fc.setdefault("created", created)
                    fc.setdefault("model", model_name)
                    self._write_sse(fc)

            if not saw_finish_reason:
                final_reason = upstream_res.finish_reason or (
                    "tool_calls" if emitted_any_tool_call else "stop"
                )
                self._write_sse(
                    {
                        "id": cmpl_id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": model_name,
                        "choices": [
                            {
                                "index": 0,
                                "delta": {},
                                "finish_reason": final_reason,
                            }
                        ],
                    }
                )
            self._write_sse("[DONE]")
        except ToolProtocolError as exc:
            outcome = "error"
            error_code = exc.error_code
            for reh in choice_rehydrators.values():
                reh.abort()
            if tool_buffer is not None:
                tool_buffer.abort()
            if headers_sent:
                self._emit_sse_error("openai", error_code=error_code, message=str(exc))
        except Exception as exc:
            outcome = "error"
            error_code = "stream_interrupted"
            for reh in choice_rehydrators.values():
                reh.abort()
            if tool_buffer is not None:
                tool_buffer.abort()
            if headers_sent:
                self._emit_sse_error("openai", error_code=error_code, message=str(exc))
        finally:
            close_iter = getattr(raw_iter, "close", None)
            if callable(close_iter):
                try:
                    close_iter()
                except Exception:
                    pass
            if on_stream_finally is not None:
                on_stream_finally()
            elif on_rehydrator_ready is not None:
                on_rehydrator_ready()
            self._finalize_stream_audit(
                request_id=request_id,
                trace_id=trace_id,
                started=started,
                decision=decision,
                upstream_res=upstream_res,
                bytes_outbound=bytes_outbound,
                entities_masked_counts=entities_masked_counts,
                warnings=warnings,
                reservation=reservation,
                outcome=outcome,
                error_code=error_code,
                extra_call_meta=extra_call_meta,
                tool_decisions=tool_buffer.decisions if tool_buffer is not None else (),
                shield_hidden_items=shield_hidden_items,
                images_processed_local=images_processed_local,
                airlock_session=airlock_session,
                oracle_before=oracle_before,
            )

    def _stream_anthropic_response(
        self,
        *,
        request_id: str,
        trace_id: str,
        started: float,
        decision: RoutingDecision,
        upstream_res: UpstreamResult,
        airlock_session: AirlockSession | None,
        session_lock: threading.Lock | None,
        bytes_outbound: int,
        entities_masked_counts: Mapping[str, int],
        warnings: Sequence[str],
        privacy_headers: Mapping[str, str],
        reservation: Reservation | None,
        extra_call_meta: Mapping[str, Any] | None = None,
        on_rehydrator_ready: Callable[[], None] | None = None,
        shield_hidden_items: Sequence[LocalHiddenItem] = (),
        images_processed_local: int = 0,
        on_stream_finally: Callable[[], None] | None = None,
        oracle_before: int = 0,
    ) -> None:
        msg_id = f"msg_{request_id}"
        model_name = upstream_res.model or decision.selected_model or "default"
        block_rehydrators: dict[int, StreamRehydrator] = {}
        started_blocks: list[int] = []
        block_types: dict[int, str] = {}
        tool_buffer: AnthropicToolCallStreamBuffer | None = (
            AnthropicToolCallStreamBuffer(
                session=airlock_session,
                policy=self._state.tool_sink_policy,
            )
            if airlock_session is not None
            else None
        )
        outcome = "ok"
        error_code: str | None = None
        headers_sent = False
        sent_message_start = False
        saw_message_stop = False

        def _ensure_message_start(evt_override: Mapping[str, Any] | None = None) -> None:
            nonlocal sent_message_start
            if sent_message_start:
                return
            sent_message_start = True
            if evt_override is not None:
                self._write_sse(evt_override, event="message_start")
                return
            self._write_sse(
                {
                    "type": "message_start",
                    "message": {
                        "id": msg_id,
                        "type": "message",
                        "role": "assistant",
                        "content": [],
                        "model": model_name,
                        "stop_reason": None,
                        "stop_sequence": None,
                        "usage": {"input_tokens": upstream_res.input_tokens, "output_tokens": 0},
                    },
                },
                event="message_start",
            )

        def _start_text_block_rehydrator(b_idx: int) -> StreamRehydrator | None:
            if airlock_session is None:
                return None
            reh = block_rehydrators.get(b_idx)
            if reh is None:
                assert session_lock is not None
                with session_lock:
                    reh = airlock_session.new_stream_rehydrator()
                block_rehydrators[b_idx] = reh
            return reh

        raw_iter: Iterable[Any] = (
            upstream_res.chunks
            if upstream_res.chunks is not None
            else ([upstream_res.content] if upstream_res.content else [])
        )
        try:
            self._begin_sse_response(privacy_headers)
            headers_sent = True

            for raw_item in raw_iter:
                if _is_structured_anthropic_sse_event(raw_item):
                    if tool_buffer is not None:
                        assert session_lock is not None
                        with session_lock:
                            out_events = tool_buffer.feed_event(raw_item)  # type: ignore[arg-type]
                    else:
                        out_events = [copy.deepcopy(dict(raw_item))]  # type: ignore[arg-type]

                    for out_evt in out_events:
                        otype = str(out_evt.get("type") or "")
                        if otype == "message_start":
                            _ensure_message_start(out_evt)
                            msg_obj = out_evt.get("message")
                            if isinstance(msg_obj, Mapping):
                                usage_obj = msg_obj.get("usage")
                                if isinstance(usage_obj, Mapping):
                                    in_tok = _safe_nonneg_int(usage_obj.get("input_tokens"))
                                    if in_tok > 0 and upstream_res.input_tokens == 0:
                                        upstream_res.input_tokens = in_tok
                        elif otype == "content_block_start":
                            _ensure_message_start()
                            b_idx = out_evt.get("index", 0)
                            cb = out_evt.get("content_block")
                            btype = str(cb.get("type") or "") if isinstance(cb, Mapping) else ""
                            if isinstance(b_idx, int) and not isinstance(b_idx, bool):
                                block_types[b_idx] = btype
                                if btype == "text":
                                    reh = _start_text_block_rehydrator(b_idx)
                                    init_txt = cb.get("text", "") if isinstance(cb, Mapping) else ""
                                    if isinstance(init_txt, str) and init_txt and reh is not None:
                                        out_evt = copy.deepcopy(out_evt)
                                        out_evt["content_block"]["text"] = reh.feed(init_txt)
                            self._write_sse(out_evt, event="content_block_start")
                        elif otype == "content_block_delta":
                            _ensure_message_start()
                            b_idx = out_evt.get("index", 0)
                            delta = out_evt.get("delta")
                            if (
                                isinstance(b_idx, int)
                                and not isinstance(b_idx, bool)
                                and isinstance(delta, Mapping)
                                and delta.get("type") == "text_delta"
                                and isinstance(delta.get("text"), str)
                            ):
                                if b_idx not in block_types:
                                    block_types[b_idx] = "text"
                                    _start_text_block_rehydrator(b_idx)
                                    self._write_sse(
                                        {
                                            "type": "content_block_start",
                                            "index": b_idx,
                                            "content_block": {"type": "text", "text": ""},
                                        },
                                        event="content_block_start",
                                    )
                                reh = block_rehydrators.get(b_idx)
                                emitted = reh.feed(delta["text"]) if reh is not None else delta["text"]
                                if emitted:
                                    self._write_sse(
                                        {
                                            "type": "content_block_delta",
                                            "index": b_idx,
                                            "delta": {"type": "text_delta", "text": emitted},
                                        },
                                        event="content_block_delta",
                                    )
                            else:
                                # thinking_delta, signature_delta, and restored input_json_delta
                                # pass through byte-for-byte untouched.
                                self._write_sse(out_evt, event="content_block_delta")
                        elif otype == "content_block_stop":
                            _ensure_message_start()
                            b_idx = out_evt.get("index", 0)
                            if isinstance(b_idx, int) and not isinstance(b_idx, bool):
                                reh = block_rehydrators.pop(b_idx, None)
                                if reh is not None:
                                    tail = reh.finish()
                                    if tail:
                                        self._write_sse(
                                            {
                                                "type": "content_block_delta",
                                                "index": b_idx,
                                                "delta": {"type": "text_delta", "text": tail},
                                            },
                                            event="content_block_delta",
                                        )
                                block_types.pop(b_idx, None)
                            self._write_sse(out_evt, event="content_block_stop")
                        elif otype == "message_delta":
                            _ensure_message_start()
                            usage_obj = out_evt.get("usage")
                            if isinstance(usage_obj, Mapping):
                                out_tok = _safe_nonneg_int(usage_obj.get("output_tokens"))
                                if out_tok > 0 and upstream_res.output_tokens == 0:
                                    upstream_res.output_tokens = out_tok
                            self._write_sse(out_evt, event="message_delta")
                        elif otype == "message_stop":
                            _ensure_message_start()
                            for open_idx in sorted(list(block_rehydrators.keys())):
                                tail = block_rehydrators.pop(open_idx).finish()
                                if tail:
                                    self._write_sse(
                                        {
                                            "type": "content_block_delta",
                                            "index": open_idx,
                                            "delta": {"type": "text_delta", "text": tail},
                                        },
                                        event="content_block_delta",
                                    )
                                self._write_sse(
                                    {"type": "content_block_stop", "index": open_idx},
                                    event="content_block_stop",
                                )
                                block_types.pop(open_idx, None)
                            self._write_sse(out_evt, event="message_stop")
                            saw_message_stop = True
                        else:
                            self._write_sse(out_evt, event=otype or None)
                    continue

                # Legacy string / (block_idx, text) / simple dict chunk item.
                block_idx, chunk_text = _normalize_chunk_item(raw_item)
                if not chunk_text:
                    continue
                _ensure_message_start()
                if block_idx not in started_blocks:
                    started_blocks.append(block_idx)
                    block_types[block_idx] = "text"
                    _start_text_block_rehydrator(block_idx)
                    self._write_sse(
                        {
                            "type": "content_block_start",
                            "index": block_idx,
                            "content_block": {"type": "text", "text": ""},
                        },
                        event="content_block_start",
                    )

                rehydrator = block_rehydrators.get(block_idx)
                emitted = rehydrator.feed(chunk_text) if rehydrator is not None else chunk_text
                if emitted:
                    self._write_sse(
                        {
                            "type": "content_block_delta",
                            "index": block_idx,
                            "delta": {"type": "text_delta", "text": emitted},
                        },
                        event="content_block_delta",
                    )

            _ensure_message_start()
            for block_idx in started_blocks:
                rehydrator = block_rehydrators.pop(block_idx, None)
                if rehydrator is not None:
                    tail = rehydrator.finish()
                    if tail:
                        self._write_sse(
                            {
                                "type": "content_block_delta",
                                "index": block_idx,
                                "delta": {"type": "text_delta", "text": tail},
                            },
                            event="content_block_delta",
                        )
                self._write_sse(
                    {"type": "content_block_stop", "index": block_idx},
                    event="content_block_stop",
                )
                block_types.pop(block_idx, None)

            for open_idx in sorted(list(block_rehydrators.keys())):
                tail = block_rehydrators.pop(open_idx).finish()
                if tail:
                    self._write_sse(
                        {
                            "type": "content_block_delta",
                            "index": open_idx,
                            "delta": {"type": "text_delta", "text": tail},
                        },
                        event="content_block_delta",
                    )
                self._write_sse(
                    {"type": "content_block_stop", "index": open_idx},
                    event="content_block_stop",
                )

            if tool_buffer is not None:
                assert session_lock is not None
                with session_lock:
                    tool_buffer.flush()

            if not saw_message_stop:
                self._write_sse(
                    {
                        "type": "message_delta",
                        "delta": {
                            "stop_reason": upstream_res.finish_reason or "end_turn",
                            "stop_sequence": None,
                        },
                        "usage": {"output_tokens": upstream_res.output_tokens},
                    },
                    event="message_delta",
                )
                self._write_sse({"type": "message_stop"}, event="message_stop")
        except ToolProtocolError as exc:
            outcome = "error"
            error_code = exc.error_code
            for reh in block_rehydrators.values():
                reh.abort()
            if tool_buffer is not None:
                tool_buffer.abort()
            if headers_sent:
                self._emit_sse_error("anthropic", error_code=error_code, message=str(exc))
        except Exception as exc:
            outcome = "error"
            error_code = "stream_interrupted"
            for reh in block_rehydrators.values():
                reh.abort()
            if tool_buffer is not None:
                tool_buffer.abort()
            if headers_sent:
                self._emit_sse_error("anthropic", error_code=error_code, message=str(exc))
        finally:
            close_iter = getattr(raw_iter, "close", None)
            if callable(close_iter):
                try:
                    close_iter()
                except Exception:
                    pass
            if on_stream_finally is not None:
                on_stream_finally()
            elif on_rehydrator_ready is not None:
                on_rehydrator_ready()
            self._finalize_stream_audit(
                request_id=request_id,
                trace_id=trace_id,
                started=started,
                decision=decision,
                upstream_res=upstream_res,
                bytes_outbound=bytes_outbound,
                entities_masked_counts=entities_masked_counts,
                warnings=warnings,
                reservation=reservation,
                outcome=outcome,
                error_code=error_code,
                extra_call_meta=extra_call_meta,
                tool_decisions=tool_buffer.decisions if tool_buffer is not None else (),
                shield_hidden_items=shield_hidden_items,
                images_processed_local=images_processed_local,
                airlock_session=airlock_session,
                oracle_before=oracle_before,
            )


# ---------------------------------------------------------------------------
# Public PrivacyProxyServer Wrapper
# ---------------------------------------------------------------------------


def _resolve_pseudonym_security_capability(
    *,
    pseudonym_security_provider: Callable[[], Mapping[str, Any]] | None = None,
    mirror_keystore: MirrorKeyStore | None = None,
    mirror_keystore_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Resolve effective read-only pseudonym encryption capability (provider override or shared helper)."""
    if pseudonym_security_provider is not None:
        try:
            raw = pseudonym_security_provider()
        except Exception:
            raw = None
        if isinstance(raw, Mapping):
            raw_be = str(raw.get("keystore_backend") or "none").strip()
            backend = raw_be if raw_be in _VALID_KEYSTORE_BACKENDS else "none"
            avail = bool(raw.get("encryption_available", False)) and backend != "none"
            cipher = (
                sanitize_audit_text(str(raw.get("cipher") or _DEFAULT_PSEUDONYM_CIPHER), max_length=64)
                or _DEFAULT_PSEUDONYM_CIPHER
            )
            pq_level = (
                sanitize_audit_text(
                    str(raw.get("pq_level") or _DEFAULT_PSEUDONYM_PQ_LEVEL), max_length=96
                )
                or _DEFAULT_PSEUDONYM_PQ_LEVEL
            )
            return {
                "encryption_available": avail,
                "keystore_backend": backend,
                "cipher": cipher,
                "pq_level": pq_level,
            }
        return {
            "encryption_available": False,
            "keystore_backend": "none",
            "cipher": _DEFAULT_PSEUDONYM_CIPHER,
            "pq_level": _DEFAULT_PSEUDONYM_PQ_LEVEL,
        }

    cap = detect_pseudonym_encryption_capability(
        keystore=mirror_keystore,
        key_file_dir=mirror_keystore_dir,
    )
    return {
        "encryption_available": bool(cap["encryption_available"]),
        "keystore_backend": str(cap["keystore_backend"]),
        "cipher": str(cap["cipher"]),
        "pq_level": str(cap["pq_level"]),
    }


class PrivacyProxyServer:
    """Threaded OpenAI & Anthropic compatible local streaming privacy proxy server."""

    def __init__(
        self,
        config: ProxyConfig | None = None,
        *,
        router: PrivacyRouter | None = None,
        availability: TierAvailability | None = None,
        dispatcher: UpstreamDispatcher | None = None,
        ledger: AuditLedger | None = None,
        shield_event_log: LocalShieldEventLog | None = None,
        control_store: ControlCenterStore | None = None,
        models_catalog: Mapping[str, Sequence[str]] | None = None,
        shadow_ab_summary_provider: Callable[[], Mapping[str, Any] | None] | None = None,
        strict_excluded_files_provider: Callable[[], Sequence[str]] | None = None,
        mirror_status_provider: Callable[[], list[dict[str, Any]] | dict[str, Any]] | None = None,
        mirrors_root: Path | str | None = None,
        proposals_dir: Path | str | None = None,
        mirror_keystore_dir: Path | str | None = None,
        mirror_keystore: MirrorKeyStore | None = None,
        pseudonym_security_provider: Callable[[], Mapping[str, Any]] | None = None,
        mirror_encrypt_fn: Callable[[bool, str | None], Mapping[str, Any]] | None = None,
        reconciler_reviewer: LocalReconcilerReviewer | None = None,
        browser_driver_available: bool | Callable[[], Any] | None = None,
        gliner_status_provider: Callable[[], Mapping[str, Any]] | None = None,
        gliner_run_fn: Callable[[], Mapping[str, Any]] | None = None,
        learned_entities_path: Path | str | None = None,
        desktop_driver_info_provider: Callable[[], Mapping[str, Any]] | None = None,
        desktop_permission_request_fn: Callable[[str], Mapping[str, Any]] | None = None,
        desktop_fresh_probe_fn: Callable[[], Mapping[str, Any] | None] | None = None,
        desktop_restart_fn: Callable[[], bool] | None = None,
        expose_local_shield_originals: bool | None = None,
        vision_reader: LocalVisionReader | None = None,
        tool_sink_policy: ToolSinkPolicy | None = None,
        selftest_runner: Callable[[], Any] | None = None,
        doctor_runner: Callable[..., Any] | None = None,
        bug_report_builder: Callable[..., Mapping[str, Any]] | None = None,
        cloud_retention_detector: Callable[..., Mapping[str, Any]] | None = None,
        cloud_retention_applier: Callable[..., Mapping[str, Any]] | None = None,
        sandbox_chat_handler: Callable[..., Any] | None = None,
    ) -> None:
        cfg = config if config is not None else ProxyConfig()
        if not isinstance(cfg, ProxyConfig):
            raise ContractValidationError("config must be a ProxyConfig instance or None.")
        if expose_local_shield_originals is not None and not isinstance(expose_local_shield_originals, bool):
            raise ContractValidationError("expose_local_shield_originals must be a bool or None.")
        if desktop_fresh_probe_fn is not None and not callable(desktop_fresh_probe_fn):
            raise ContractValidationError("desktop_fresh_probe_fn must be callable or None.")
        if desktop_restart_fn is not None and not callable(desktop_restart_fn):
            raise ContractValidationError("desktop_restart_fn must be callable or None.")
        resolved_vision_reader = (
            vision_reader if vision_reader is not None else cfg.vision_reader
        )
        if resolved_vision_reader is not None and not callable(
            getattr(resolved_vision_reader, "read_image_bytes", None)
        ):
            raise ContractValidationError(
                "vision_reader must be a LocalVisionReader (or provide read_image_bytes) or None."
            )
        resolved_tool_sink_policy = (
            tool_sink_policy if tool_sink_policy is not None else cfg.tool_sink_policy
        )
        if resolved_tool_sink_policy is not None and not isinstance(
            resolved_tool_sink_policy, ToolSinkPolicy
        ):
            raise ContractValidationError("tool_sink_policy must be a ToolSinkPolicy instance or None.")
        default_offline_vision_reader = LocalVisionReader(
            VisionReaderConfig(
                policy_mode=cfg.image_policy_mode,
                endpoints=(),
                enable_ocr_fallback=True,
            )
        )
        eff_expose_originals = (
            expose_local_shield_originals
            if expose_local_shield_originals is not None
            else cfg.expose_local_shield_originals
        )
        raw_mirrors_root = mirrors_root if mirrors_root is not None else cfg.mirrors_root
        resolved_mirrors_root = (
            Path(raw_mirrors_root).expanduser() if raw_mirrors_root is not None else None
        )
        raw_proposals_dir = proposals_dir if proposals_dir is not None else cfg.proposals_dir
        resolved_proposals_dir = (
            Path(raw_proposals_dir).expanduser() if raw_proposals_dir is not None else None
        )
        raw_keystore_dir = (
            mirror_keystore_dir if mirror_keystore_dir is not None else cfg.mirror_keystore_dir
        )
        resolved_keystore_dir = (
            Path(raw_keystore_dir).expanduser() if raw_keystore_dir is not None else None
        )
        raw_learned_path = (
            learned_entities_path if learned_entities_path is not None else cfg.learned_entities_path
        )
        resolved_learned_path = (
            Path(raw_learned_path).expanduser() if raw_learned_path is not None else None
        )
        resolved_pseudonym_sec_provider = (
            pseudonym_security_provider
            if pseudonym_security_provider is not None
            else cfg.pseudonym_security_provider
        )
        resolved_mirror_encrypt_fn = (
            mirror_encrypt_fn if mirror_encrypt_fn is not None else cfg.mirror_encrypt_fn
        )
        resolved_desktop_permission_request_fn = (
            desktop_permission_request_fn
            if desktop_permission_request_fn is not None
            else cfg.desktop_permission_request_fn
        )

        bind_host, bind_mode = validate_bind_host(
            cfg.host, allow_tailscale_bind=cfg.allow_tailscale_bind
        )
        token = load_bearer_token(
            token_file=cfg.token_file,
            token_env_var=cfg.token_env_var,
            bearer_token=cfg.bearer_token,
        )
        if (bind_mode == "tailscale" or cfg.allow_tailscale_bind) and token is None:
            raise ProxyAuthError(
                "Tailscale CGNAT bind requires a high-entropy bearer token from a 0600 token file "
                "or explicit secret environment variable."
            )

        self._temp_audit_dir: tempfile.TemporaryDirectory[str] | None = None
        if ledger is not None:
            resolved_ledger = ledger
        elif cfg.audit_ledger_path is not None:
            resolved_ledger = AuditLedger(cfg.audit_ledger_path)
        else:
            self._temp_audit_dir = tempfile.TemporaryDirectory(prefix="privacy_proxy_audit_")
            resolved_ledger = AuditLedger(Path(self._temp_audit_dir.name) / "audit.jsonl")

        resolved_avail = availability or TierAvailability()
        default_engine_from_cfg = (
            "local_only" if cfg.default_preset.value == "local" else "frontier_masked"
        )
        eff_enc_cap = _resolve_pseudonym_security_capability(
            pseudonym_security_provider=resolved_pseudonym_sec_provider,
            mirror_keystore=mirror_keystore,
            mirror_keystore_dir=resolved_keystore_dir,
        )
        default_encrypt_maps = bool(eff_enc_cap["encryption_available"]) and not has_plaintext_pseudonym_maps(
            resolved_mirrors_root
        )
        default_ctrl = ControlCenterSettings(
            default_engine=default_engine_from_cfg,
            local_chat_model=resolved_avail.local_model or "local-reader",
            default_cloud_target=resolved_avail.airlock_model or "frontier-airlock",
            encrypt_pseudonym_maps=default_encrypt_maps,
        )
        if control_store is not None:
            resolved_ctrl_store = control_store
        else:
            resolved_ctrl_store = ControlCenterStore(
                path=cfg.control_settings_path,
                defaults=default_ctrl,
            )

        loaded_ctrl = resolved_ctrl_store.get()
        if cfg.airlock_config is not None and not (
            resolved_ctrl_store.path is not None and resolved_ctrl_store.path.exists()
        ):
            airlock_cfg = cfg.airlock_config
        else:
            airlock_cfg = loaded_ctrl.to_airlock_config(strict_outbound_leak_check=True)

        resolved_shield_log = (
            shield_event_log
            if shield_event_log is not None
            else LocalShieldEventLog(
                max_events=DEFAULT_SHIELD_RING_MAX_EVENTS,
                path=cfg.shield_events_path,
            )
        )
        resolved_catalog = {
            k: list(v) for k, v in (models_catalog or {}).items()
        }
        self._state = _ProxyRuntimeState(
            config=cfg,
            bind_host=bind_host,
            bind_mode=bind_mode,
            bearer_token=token,
            router=router or PrivacyRouter(),
            availability=resolved_avail,
            dispatcher=dispatcher or HttpUpstreamDispatcher(),
            ledger=resolved_ledger,
            shield_event_log=resolved_shield_log,
            sessions=_SessionStore(
                airlock_config=airlock_cfg,
                max_sessions=cfg.max_sessions,
                ttl_s=cfg.session_ttl_s,
                max_vault_entries=cfg.max_vault_entries,
                token_id_mode=cfg.token_id_mode,
            ),
            control_store=resolved_ctrl_store,
            control_token=secrets.token_urlsafe(32),
            active_default_preset=(
                Preset.LOCAL
                if is_local_only_lockdown(loaded_ctrl)
                else normalize_preset(loaded_ctrl.default_preset)
            ),
            models_catalog=resolved_catalog,
            shadow_ab_summary_provider=shadow_ab_summary_provider,
            strict_excluded_files_provider=strict_excluded_files_provider,
            mirror_status_provider=mirror_status_provider,
            mirrors_root=resolved_mirrors_root,
            proposals_dir=resolved_proposals_dir,
            mirror_keystore_dir=resolved_keystore_dir,
            mirror_keystore=mirror_keystore,
            pseudonym_security_provider=resolved_pseudonym_sec_provider,
            mirror_encrypt_fn=resolved_mirror_encrypt_fn,
            reconciler_reviewer=reconciler_reviewer,
            browser_driver_available=browser_driver_available,
            gliner_status_provider=gliner_status_provider,
            gliner_run_fn=gliner_run_fn,
            learned_entities_path=resolved_learned_path,
            desktop_driver_info_provider=desktop_driver_info_provider,
            desktop_permission_request_fn=resolved_desktop_permission_request_fn,
            desktop_fresh_probe_fn=desktop_fresh_probe_fn,
            desktop_restart_fn=desktop_restart_fn,
            expose_local_shield_originals=eff_expose_originals,
            vision_reader=resolved_vision_reader,
            default_vision_reader=default_offline_vision_reader,
            tool_sink_policy=resolved_tool_sink_policy,
            selftest_runner=selftest_runner,
            doctor_runner=doctor_runner,
            bug_report_builder=bug_report_builder,
            cloud_retention_detector=cloud_retention_detector,
            cloud_retention_applier=cloud_retention_applier,
            sandbox_chat_handler=sandbox_chat_handler,
        )
        self._httpd: _PrivacyThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._scheduler_stop: threading.Event | None = None
        self._scheduler_thread: threading.Thread | None = None
        self._last_gliner_attempt_mono: float | None = None
        self._lock = threading.Lock()

    @property
    def control_store(self) -> ControlCenterStore:
        return self._state.control_store

    @property
    def control_token(self) -> str:
        return self._state.control_token

    @property
    def mirrors_root(self) -> Path | None:
        return self._state.mirrors_root

    def invalidate_mirrors_cache(self) -> None:
        """Clear the in-memory `_list_live_mirrors()` TTL cache immediately."""
        self._state.invalidate_mirrors_cache()

    @property
    def proposals_dir(self) -> Path | None:
        return self._state.proposals_dir

    @property
    def host(self) -> str:
        return self._state.bind_host

    @property
    def port(self) -> int:
        if self._httpd is not None:
            return int(self._httpd.server_address[1])
        return self._state.config.port

    @property
    def bind_mode(self) -> Literal["loopback", "tailscale"]:
        return self._state.bind_mode

    @property
    def auth_required(self) -> bool:
        return self._state.bearer_token is not None

    @property
    def ledger(self) -> AuditLedger:
        return self._state.ledger

    @property
    def shield_event_log(self) -> LocalShieldEventLog:
        return self._state.shield_event_log

    @property
    def base_url(self) -> str:
        ip = ipaddress.ip_address(self.host)
        if isinstance(ip, ipaddress.IPv6Address):
            return f"http://[{self.host}]:{self.port}"
        return f"http://{self.host}:{self.port}"

    def _bind_httpd(self) -> _PrivacyThreadingHTTPServer:
        if self._httpd is None:
            self._httpd = _PrivacyThreadingHTTPServer(
                (self._state.bind_host, self._state.config.port),
                _PrivacyProxyRequestHandler,
                proxy_state=self._state,
            )
        return self._httpd

    def _is_scheduler_stopped(self, stop_evt: threading.Event | None = None) -> bool:
        if stop_evt is not None and stop_evt.is_set():
            return True
        cur = self._scheduler_stop
        if cur is not None and cur.is_set():
            return True
        return bool(self._state.mirror_bg_shutting_down)

    def _start_bg_scheduler_locked(self) -> None:
        """Start the lightweight background scheduler thread when any periodic interval is enabled.

        Caller must hold `self._lock`.
        """
        mirror_interval = float(self._state.config.mirror_auto_sync_interval_s)
        gliner_interval = float(self._state.config.gliner_nightly_interval_s)
        if mirror_interval <= 0.0 and gliner_interval <= 0.0:
            return
        if self._scheduler_thread is not None and self._scheduler_thread.is_alive():
            return
        stop_evt = threading.Event()
        self._scheduler_stop = stop_evt
        self._scheduler_thread = threading.Thread(
            target=self._run_bg_scheduler,
            args=(stop_evt,),
            name="privacy-bg-scheduler",
            daemon=True,
        )
        self._scheduler_thread.start()

    def _run_periodic_mirror_sync_tick(
        self,
        *,
        profiles: frozenset[str] | None = None,
        stop_evt: threading.Event | None = None,
    ) -> int:
        """Submit incremental background syncs for idle registered mirrors (preserving encryption)."""
        state = self._state
        if self._is_scheduler_stopped(stop_evt) or state.mirrors_root is None:
            return 0
        ctrl_settings = state.control_store.get()
        if is_local_only_lockdown(ctrl_settings):
            return 0

        mirrors_root = state.mirrors_root
        registry_path = mirrors_root / MirrorProjectRegistry.FILENAME
        try:
            st_reg = os.lstat(registry_path)
        except OSError:
            return 0
        if stat.S_ISLNK(st_reg.st_mode) or not stat.S_ISREG(st_reg.st_mode):
            return 0

        with state.mirrors_lock:
            try:
                reg = MirrorProjectRegistry.load_or_create(mirrors_root)
                entries = reg.list_entries()
            except Exception:
                return 0

        submitted = 0
        for entry in entries:
            if self._is_scheduler_stopped(stop_evt):
                break
            if profiles is not None and entry.profile not in profiles:
                continue
            src_root = Path(entry.source_root)
            try:
                st_src = os.lstat(src_root)
            except OSError:
                continue
            if stat.S_ISLNK(st_src.st_mode) or not stat.S_ISDIR(st_src.st_mode):
                continue

            item_state_dir = Path(entry.state_dir)
            item_encrypted = state.should_encrypt_mirror_sync(
                item_state_dir,
                entry.project_id,
                ctrl_settings,
            )
            try:
                item_ks = state.resolve_mirror_keystore(item_state_dir) if item_encrypted else None
                cfg = state.build_live_mirror_config_for_entry(entry, ctrl_settings)
                _validate_config_roots(cfg, require_source_exists=True)
            except Exception:
                # Fail closed: never downgrade an encrypted mirror or sync an unsafe root.
                continue

            learned_names = state.load_vault_learned_names(
                profile=cfg.profile,
                ctrl_settings=ctrl_settings,
            )

            def _make_guard(
                g_pid: str = entry.project_id,
                g_state_dir: Path = item_state_dir,
                g_src_root: Path = src_root,
                g_profile: str = entry.profile,
                g_enc: bool = item_encrypted,
            ) -> Callable[[], bool]:
                def _guard() -> bool:
                    # Runs atomically under `mirror_bg_lock`; enforce lock order `mirror_bg_lock -> mirrors_lock`.
                    if self._is_scheduler_stopped(stop_evt):
                        return False
                    with state.mirrors_lock:
                        fresh_ctrl = state.control_store.get()
                        if is_local_only_lockdown(fresh_ctrl):
                            return False
                        try:
                            st_cur = os.lstat(registry_path)
                        except OSError:
                            return False
                        if stat.S_ISLNK(st_cur.st_mode) or not stat.S_ISREG(st_cur.st_mode):
                            return False
                        try:
                            fresh_reg = MirrorProjectRegistry.load_or_create(mirrors_root)
                        except Exception:
                            return False
                        fresh_entry = fresh_reg.get(g_pid)
                        if fresh_entry is None:
                            return False
                        if (
                            Path(fresh_entry.state_dir) != g_state_dir
                            or Path(fresh_entry.source_root) != g_src_root
                            or fresh_entry.profile != g_profile
                        ):
                            return False
                        fresh_enc = state.should_encrypt_mirror_sync(
                            g_state_dir,
                            g_pid,
                            fresh_ctrl,
                        )
                        if fresh_enc != g_enc:
                            return False
                    return True

                return _guard

            def _make_worker(
                w_cfg: ProjectMirrorConfig = cfg,
                w_enc: bool = item_encrypted,
                w_ks: MirrorKeyStore | None = item_ks,
                w_learned: tuple[str, ...] = learned_names,
            ) -> Callable[[Callable[[dict[str, Any]], None]], None]:
                def _bg_worker(on_progress: Callable[[dict[str, Any]], None]) -> None:
                    sync_res = sync_project_mirror(
                        w_cfg,
                        force_full=False,
                        encrypt_at_rest=w_enc,
                        keystore=w_ks,
                        learned_person_names=w_learned,
                        progress_callback=on_progress,
                    )
                    with state.mirrors_lock:
                        post_reg = MirrorProjectRegistry.load_or_create(mirrors_root)
                        if post_reg.get(w_cfg.project_id) is None:
                            return
                        post_reg.upsert(w_cfg, sync_res)
                        post_reg.save()

                return _bg_worker

            try:
                already_running, _ = state.submit_mirror_bg_job(
                    project_id=cfg.project_id,
                    state_dir=cfg.state_dir,
                    worker_fn=_make_worker(),
                    guard_fn=_make_guard(),
                )
            except _MirrorBgJobSkipped:
                continue
            except RuntimeError:
                break
            except Exception:
                continue
            if not already_running:
                submitted += 1
        return submitted

    def _has_idle_vault_mirror(self) -> bool:
        """Return True if at least one registered `vault` mirror exists and is currently idle.

        Enforces strict lock order `mirror_bg_lock -> mirrors_lock`.
        """
        state = self._state
        mirrors_root = state.mirrors_root
        if mirrors_root is None:
            return False
        registry_path = mirrors_root / MirrorProjectRegistry.FILENAME
        try:
            st_reg = os.lstat(registry_path)
        except OSError:
            return False
        if stat.S_ISLNK(st_reg.st_mode) or not stat.S_ISREG(st_reg.st_mode):
            return False
        with state.mirror_bg_lock:
            if state.mirror_bg_shutting_down:
                return False
            with state.mirrors_lock:
                try:
                    reg = MirrorProjectRegistry.load_or_create(mirrors_root)
                    entries = reg.list_entries()
                except Exception:
                    return False
            for entry in entries:
                if entry.profile != "vault":
                    continue
                src = Path(entry.source_root)
                try:
                    st_src = os.lstat(src)
                except OSError:
                    continue
                if stat.S_ISLNK(st_src.st_mode) or not stat.S_ISDIR(st_src.st_mode):
                    continue
                if not state.is_mirror_sync_active_locked(entry.project_id, Path(entry.state_dir)):
                    return True
        return False

    def _run_nightly_gliner_tick(self, *, stop_evt: threading.Event | None = None) -> bool:
        """Dispatch local GLiNER learning on a dedicated daemon thread when due."""
        state = self._state
        if self._is_scheduler_stopped(stop_evt):
            return False
        gliner_interval = float(state.config.gliner_nightly_interval_s)
        if gliner_interval <= 0.0:
            return False
        ctrl_settings = state.control_store.get()
        if is_local_only_lockdown(ctrl_settings):
            return False
        if not bool(ctrl_settings.gliner_auto_learn_enabled):
            return False
        run_fn = state.gliner_run_fn
        if run_fn is None:
            return False

        now_mono = time.monotonic()
        if (
            self._last_gliner_attempt_mono is not None
            and (now_mono - self._last_gliner_attempt_mono) < gliner_interval
        ):
            return False

        status_raw: Mapping[str, Any] | None = None
        if state.gliner_status_provider is not None:
            try:
                raw_st = state.gliner_status_provider()
                if isinstance(raw_st, Mapping):
                    status_raw = raw_st
            except Exception:
                status_raw = None

        if status_raw is not None:
            if status_raw.get("installed") is False:
                return False
            if status_raw.get("can_run_now") is False:
                return False

        last_run_str = (
            _sanitize_iso8601_timestamp(status_raw.get("last_run_at"))
            if status_raw is not None
            else ""
        )
        is_due = False
        if last_run_str:
            last_dt = _parse_activity_iso_dt(last_run_str)
            if last_dt is not None:
                age_s = (datetime.now(timezone.utc) - last_dt).total_seconds()
                if age_s >= gliner_interval:
                    is_due = True
        else:
            is_due = True

        if not is_due or not self._has_idle_vault_mirror():
            return False

        if not state.gliner_run_lock.acquire(blocking=False):
            return False
        state.gliner_running = True
        self._last_gliner_attempt_mono = time.monotonic()

        def _nightly_gliner_worker() -> None:
            raw_res: Any = None
            try:
                raw_res = run_fn()
            except Exception:
                raw_res = None
            finally:
                state.gliner_running = False
                try:
                    state.gliner_run_lock.release()
                except RuntimeError:
                    pass

            if self._is_scheduler_stopped(stop_evt):
                return
            sanitized = _sanitize_gliner_run_result(raw_res) if isinstance(raw_res, Mapping) else None
            if sanitized is not None and sanitized.get("ok") and int(sanitized.get("new_names_added", 0)) > 0:
                try:
                    self._run_periodic_mirror_sync_tick(
                        profiles=frozenset({"vault"}),
                        stop_evt=stop_evt,
                    )
                except Exception:
                    pass

        worker_thread = threading.Thread(
            target=_nightly_gliner_worker,
            name="privacy-gliner-nightly",
            daemon=True,
        )
        try:
            worker_thread.start()
        except Exception:
            state.gliner_running = False
            try:
                state.gliner_run_lock.release()
            except RuntimeError:
                pass
            return False
        return True

    def _run_bg_scheduler(self, stop_evt: threading.Event) -> None:
        """Daemon scheduler loop for periodic mirror auto-sync and nightly local GLiNER learning."""
        mirror_interval = float(self._state.config.mirror_auto_sync_interval_s)
        gliner_interval = float(self._state.config.gliner_nightly_interval_s)
        now = time.monotonic()
        next_mirror_tick = (now + mirror_interval) if mirror_interval > 0.0 else math.inf
        # First GLiNER check happens shortly after startup (without stalling startup), then at most every 5 min.
        gliner_poll_interval = min(gliner_interval, 300.0) if gliner_interval > 0.0 else math.inf
        next_gliner_tick = (now + min(gliner_interval, 0.25)) if gliner_interval > 0.0 else math.inf

        while not stop_evt.is_set():
            now_mono = time.monotonic()
            next_due = min(next_mirror_tick, next_gliner_tick)
            if not math.isfinite(next_due):
                break
            wait_s = max(0.0, next_due - now_mono)
            if wait_s > 0.0 and stop_evt.wait(timeout=wait_s):
                break
            if stop_evt.is_set():
                break

            now_mono = time.monotonic()
            if mirror_interval > 0.0 and now_mono >= next_mirror_tick:
                try:
                    self._run_periodic_mirror_sync_tick(stop_evt=stop_evt)
                except Exception:
                    pass
                next_mirror_tick = time.monotonic() + mirror_interval

            if stop_evt.is_set():
                break

            now_mono = time.monotonic()
            if gliner_interval > 0.0 and now_mono >= next_gliner_tick:
                try:
                    self._run_nightly_gliner_tick(stop_evt=stop_evt)
                except Exception:
                    pass
                next_gliner_tick = time.monotonic() + gliner_poll_interval

    def start(self) -> None:
        """Bind the server socket and start serving requests in a background daemon thread."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            with self._state.mirror_bg_lock:
                self._state.mirror_bg_shutting_down = False
            httpd = self._bind_httpd()
            self._thread = threading.Thread(
                target=httpd.serve_forever,
                kwargs={"poll_interval": 0.05},
                name="privacy-proxy-server",
                daemon=True,
            )
            self._thread.start()
            self._start_bg_scheduler_locked()

    def serve_forever(self) -> None:
        """Bind and serve requests synchronously until `shutdown()` or KeyboardInterrupt."""
        with self._lock:
            with self._state.mirror_bg_lock:
                self._state.mirror_bg_shutting_down = False
            httpd = self._bind_httpd()
            self._start_bg_scheduler_locked()
        try:
            httpd.serve_forever(poll_interval=0.2)
        finally:
            self.shutdown()

    def shutdown(self) -> None:
        """Stop the scheduler & server threads, close the listening socket, and clean up temporary state."""
        with self._lock:
            httpd = self._httpd
            thread = self._thread
            sched_thread = self._scheduler_thread
            sched_stop = self._scheduler_stop
            self._httpd = None
            self._thread = None
            self._scheduler_thread = None
            self._scheduler_stop = None
        if sched_stop is not None:
            sched_stop.set()
        if sched_thread is not None and sched_thread.is_alive():
            sched_thread.join(timeout=5.0)
        if httpd is not None:
            try:
                httpd.shutdown()
            finally:
                httpd.server_close()
        if thread is not None and thread.is_alive():
            thread.join(timeout=5.0)
        self._state.shutdown_mirror_bg_workers()
        if self._temp_audit_dir is not None:
            self._temp_audit_dir.cleanup()
            self._temp_audit_dir = None

    def __enter__(self) -> PrivacyProxyServer:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.shutdown()


__all__ = [
    "DEFAULT_MAX_BODY_BYTES",
    "DEFAULT_MAX_SSE_LINE_BYTES",
    "DEFAULT_MAX_SSE_STREAM_BYTES",
    "DEFAULT_PROXY_HOST",
    "DEFAULT_PROXY_PORT",
    "DEFAULT_REQUEST_TIMEOUT_S",
    "DEFAULT_SESSION_TTL_S",
    "HttpUpstreamDispatcher",
    "MAX_ALLOWED_HOST_HEADERS",
    "MAX_CONTROL_CORS_ORIGINS",
    "MIN_BEARER_TOKEN_LEN",
    "MultiTierDispatcher",
    "PrivacyProxyServer",
    "ProxyAuthError",
    "ProxyBindError",
    "ProxyConfig",
    "ProxyError",
    "SECURITY_HEADERS",
    "TEE_PROVIDER_KEY_ENV_VARS",
    "UpstreamDispatchError",
    "UpstreamDispatcher",
    "UpstreamEndpoint",
    "UpstreamRequest",
    "UpstreamResult",
    "UpstreamUnavailableError",
    "default_tee_api_key_path",
    "dispatch_local_tee_proxy_chat",
    "enforce_minimal_retention_payload",
    "load_bearer_token",
    "load_tee_provider_api_key",
    "normalize_allowed_host_headers",
    "normalize_control_cors_origins",
    "parse_strict_json",
    "register_default_diagnostics_runners",
    "resolve_preset_and_model",
    "validate_allowed_host_header",
    "validate_bearer_token_strength",
    "validate_bind_host",
    "validate_cors_origin",
    "validate_host_header",
]
