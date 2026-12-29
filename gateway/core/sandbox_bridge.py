"""Native `sandbox-airlock-*` `/v1/chat/completions` Bridge (Python 3.11+ stdlib only).

Executes single-turn OpenAI-compatible chat completions inside macOS Seatbelt-confined
Claude Code, Codex CLI, or Antigravity CLI sandboxes locked strictly to onboarded
Masked Mirrors (or an empty `0500` ephemeral workspace when no mirrors exist yet).

Security & privacy invariants:
- Fail-closed local-only lockdown & `default_engine == "local_only"` enforcement (HTTP 403, 0 cloud bytes).
- Fail-closed macOS Seatbelt (`/usr/bin/sandbox-exec`) requirement (HTTP 501 on non-macOS; never downgrades).
- Full prompt + conversation history masking via `AirlockSession` seeded from mounted
  `ProjectPseudonymStore`s (including encrypted stores via `keystore`) + `custom_strip_terms`,
  verified by `verify_no_outbound_leaks()` BEFORE spawning any cloud subprocess (HTTP 403 on leak).
- Zero raw image bytes forwarded to cloud CLIs (remote image URLs blocked for SSRF; inline base64
  images processed locally through `LocalVisionReader` and masked before prompt assembly).
- Streaming-safe `StreamingTextRehydrator` restoring reversible tokens and mirror relpaths across
  arbitrary chunk splits while NEVER restoring hard-redacted `[SECRET_REDACTED]`/`[IBAN_REDACTED]`.
- Optional env-only `AI_PRIVACY_KIT_MCP_COMMAND` validated fail-closed (`is_absolute()`, `O_NOFOLLOW`,
  regular file, owned by `os.geteuid()` or root, executable, `mode & 0o022 == 0`, zero control chars).
- Zero pathname `os.chmod` (`O_NOFOLLOW | O_NONBLOCK` + `os.fchmod` only), zero `shell=True`,
  and strict process-group termination (`start_new_session=True`, `os.killpg`) on timeout or disconnect.
"""

from __future__ import annotations

import contextlib
import dataclasses
import errno
import json
import os
import platform
import re
import secrets
import selectors
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Literal, Mapping, Sequence

from .airlock import (
    AirlockConfig,
    AirlockError,
    AirlockSecurityError,
    AirlockSession,
    EntitySpan,
    OptionalDependencyError,
    SessionVault,
    StreamRehydrator,
    VAULT_SCHEMA_VERSION,
    _PATH_POSIX_SEG,
    _PATH_POSIX_SPACED_DIR_TAIL,
    _RehydrationSinkTracker,
    has_local_path,
    redact_local_paths,
    redact_unquoted_local_paths,
)
from .contracts import (
    ContractValidationError,
    CoreGatewayError,
    EgressBlockedError,
    Preset,
    RoutingDecision,
    SensitivityLevel,
    Tier,
)
from .control_center import (
    ControlCenterSettings,
    ControlCenterStore,
    HARD_LOCKED_STRIP_ENTITIES,
    apply_settings_custom_strip,
    is_local_only_lockdown,
)
from .diff_risk import scan_diff_risks
from .egress import (
    AI_PRIVACY_KIT_PUBLIC_URL_ENV,
    normalize_public_dashboard_url,
    resolve_dashboard_base_url,
)
from .keystore import KeyFileKeyStore, KeyStoreError, MirrorKeyStore, resolve_default_keystore
from .masked_mirror import (
    MirrorConflictError,
    MirrorProjectEntry,
    MirrorProjectRegistry,
    MirrorSecurityError,
    ProjectMirrorConfig,
    ProjectPseudonymStore,
    StagedProposal,
    StagedProposalStore,
    _ensure_dir_nofollow as _mirror_ensure_dir_nofollow,
    _mirror_sync_lock,
    _safe_rmtree_nofollow,
    _validate_proposal_id,
    apply_staged_proposal,
    create_cow_mirror_clone,
)
from .privacy_mcp import PRIVACY_MCP_TOOL_NAMES, is_tee_vision_allowed
from .reconciler_review import (
    LocalReconcilerReviewer,
    ReconcilerFileInput,
    is_review_result_blocked,
    merge_deterministic_diff_risk_into_review,
)
from .sandbox_cli import (
    CODEX_DISABLED_FEATURES,
    DEFAULT_DASHBOARD_HOST,
    DEFAULT_DASHBOARD_PORT,
    DEFAULT_SANDBOX_EXEC_PATH,
    SandboxCliSecurityError,
    build_boundary_prompt,
    build_claude_sandbox_artifacts,
    build_codex_config_toml,
    build_mcp_command,
    build_sandbox_child_env,
    claude_tool_policy,
    copy_codex_auth_if_present,
    is_seatbelt_available,
    load_onboarded_mirrors,
    render_antigravity_mirror_guard_script,
    snapshot_cow_tree,
    stage_cow_edits,
    sweep_stale_sandbox_sessions,
    validate_clean_host_home,
)
from .telemetry import (
    AuditLedger,
    LocalHiddenItem,
    LocalShieldEventLog,
    SENSITIVE_FINGERPRINT_LABELS,
    TelemetrySecurityError,
    atomic_write_nofollow,
    build_audit_record,
    format_leaves_machine_summary,
    generate_trace_id,
    mask_sensitive_fingerprint,
    open_dir_nofollow,
    open_parent_dir_nofollow,
    read_regular_file_stat_nofollow,
    reject_symlinks,
    sanitize_audit_text,
    sanitize_error_code,
    scrub_host_paths,
    validate_executable_path_nofollow,
)
from .tee_subagent import (
    AI_PRIVACY_KIT_SEALED_TEE_REQUEST_FILE_ENV,
    LoadedLocalFile,
    SEALED_TEE_REQUEST_FILENAME,
    SealedBackendConfig,
    TeeSubagentError,
    build_enclave_messages,
    clean_sealed_markers_for_enclave,
    dispatch_sealed_private_chat,
    format_sealed_host_review_section,
    format_sealed_tee_section,
    read_local_files_for_tee,
    read_sealed_tee_requests,
    resolve_sealed_private_backend,
    select_matching_strict_files,
    strip_sealed_tee_sections,
    strip_sealed_tee_sections_from_turns,
)
from .tool_restore import ToolProtocolError, parse_image_data_uri
from .vision_reader import (
    ImagePolicyMode,
    LocalVisionReader,
    VisionReaderConfig,
    VisionReaderError,
    VisionSecurityError,
    parse_image_policy_mode,
)


SANDBOX_BRIDGE_SCHEMA_VERSION = "sandbox_bridge.v1"
SandboxBridgeCli = Literal["claude", "codex", "antigravity", "tee", "zdr"]

AI_PRIVACY_KIT_MCP_COMMAND_ENV = "AI_PRIVACY_KIT_MCP_COMMAND"
AI_PRIVACY_KIT_ANTIGRAVITY_BIN_ENV = "AI_PRIVACY_KIT_ANTIGRAVITY_BIN"

SANDBOX_REASONING_EFFORTS: tuple[str, ...] = ("low", "medium", "high", "xhigh")
_SANDBOX_AIRLOCK_PREFIX = "sandbox-airlock-"
_SANDBOX_ZDR_PREFIX = "sandbox-zdr-"
_AIRLOCK_MODEL_PREFIX = "airlock/"

_HARD_REDACTED_TOKEN_RE = re.compile(r"\A\[[A-Z0-9_]*REDACTED[A-Z0-9_]*\]\Z")
_SAFE_RELEASE_ID_RE = re.compile(r"\A[A-Za-z0-9._-]{1,128}\Z")
_OPENAI_ALLOWED_ROLES: frozenset[str] = frozenset({"system", "developer", "user", "assistant", "tool"})
_OPENAI_ALLOWED_MSG_KEYS: frozenset[str] = frozenset(
    {"role", "content", "name", "tool_call_id", "tool_calls", "refusal"}
)
_HARD_FLOOR_LABELS: frozenset[str] = frozenset(HARD_LOCKED_STRIP_ENTITIES) | frozenset(
    {"SECRET", "IBAN", "NATIONAL_ID", "CARD", "API_KEY", "PRIVATE_KEY", "PASSWORD", "AUTH", "BSN", "SSN", "PASSPORT"}
)
_MAX_STDERR_BYTES = 64 * 1024
_MAX_ACTIVE_JSON_BYTES = 64 * 1024
_MAX_AGY_OAUTH_TOKEN_BYTES = 1024 * 1024
_MAX_SSE_EVENT_LINE_BYTES = 2 * 1024 * 1024
_STDIN_FEED_CHUNK_BYTES = 16 * 1024
_SESSION_PID_FILENAME = ".pid"

_SHELL_METACHARS: frozenset[str] = frozenset(";|&$`'\"()<>*?[]\\\n\r")
_IMAGE_POLICY_STRICTNESS: dict[str, int] = {"permissive": 0, "balanced": 1, "strict": 2}
_ALLOWED_AGY_MCP_SERVERS: frozenset[str] = frozenset({"privacy_shield", "privacy-kit_privacy_shield"})
_ALLOWED_PRIVACY_MCP_SHORT_NAMES: frozenset[str] = frozenset(PRIVACY_MCP_TOOL_NAMES)
_ALLOWED_AGY_MCP_TOOL_NAMES: frozenset[str] = frozenset(
    {f"mcp__privacy_shield__{name}" for name in PRIVACY_MCP_TOOL_NAMES}
    | {f"mcp_privacy_shield_{name}" for name in PRIVACY_MCP_TOOL_NAMES}
    | {f"mcp_privacy-kit_privacy_shield_{name}" for name in PRIVACY_MCP_TOOL_NAMES}
    | {f"mcp__privacy-kit_privacy_shield__{name}" for name in PRIVACY_MCP_TOOL_NAMES}
)
_ANTIGRAVITY_READ_TOOLS: frozenset[str] = frozenset({
    "read_file",
    "view_file",
    "view_file_outline",
    "view_code_item",
    "list_dir",
    "grep_search",
    "find_by_name",
})
_ANTIGRAVITY_EDIT_TOOLS: frozenset[str] = frozenset({
    "edit_file",
    "write_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
})
# Built-in tool names advertised by installed Antigravity CLI 1.6.4 `init.tools`.
# Any non-builtin / third-party / inherited global MCP tool not in `_ALLOWED_AGY_MCP_TOOL_NAMES`
# fails closed in `_validate_antigravity_init_event`.
_ANTIGRAVITY_KNOWN_BUILTIN_TOOLS: frozenset[str] = (
    _ANTIGRAVITY_READ_TOOLS
    | _ANTIGRAVITY_EDIT_TOOLS
    | frozenset({
        "ask_custom_permission",
        "ask_permission",
        "ask_question",
        "browser_click_element",
        "browser_drag_pixel_to_pixel",
        "browser_get_dom",
        "browser_get_network_request",
        "browser_input",
        "browser_list_network_requests",
        "browser_mouse_down",
        "browser_mouse_up",
        "browser_move_mouse",
        "browser_press_key",
        "browser_refresh_page",
        "browser_resize_window",
        "browser_scroll",
        "browser_scroll_dom",
        "browser_select_option",
        "browser_subagent",
        "call_mcp_tool",
        "capture_browser_console_logs",
        "capture_browser_screenshot",
        "click_browser_pixel",
        "command_status",
        "define_subagent",
        "delete_knowledge",
        "execute_browser_javascript",
        "finish",
        "generate_image",
        "invoke_subagent",
        "list_browser_pages",
        "list_permissions",
        "list_plugin_accounts",
        "list_resources",
        "manage_inbox",
        "manage_subagents",
        "manage_task",
        "notebook_edit",
        "notebook_execution",
        "open_browser_url",
        "read_browser_page",
        "read_resource",
        "read_url_content",
        "run_command",
        "run_workflow",
        "schedule",
        "search_marketplace",
        "search_web",
        "sed_file",
        "send_command_input",
        "send_message",
        "wait",
        "wait_5_seconds",
    })
)


class _ClientDisconnectedError(Exception):
    """Internal sentinel raised ONLY when an SSE socket write hits BrokenPipe/ConnectionReset."""


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class SandboxBridgeError(CoreGatewayError):
    """Typed fail-closed error for native `sandbox-airlock-*` chat bridge requests."""

    def __init__(
        self,
        message: str,
        *,
        http_status: int = 400,
        error_type: str = "invalid_request_error",
        error_code: str = "sandbox_bridge_error",
    ) -> None:
        super().__init__(message)
        self.http_status = int(http_status)
        self.error_type = str(error_type)
        self.error_code = sanitize_error_code(error_code) or "sandbox_bridge_error"


class SandboxBridgeSecurityError(SandboxBridgeError):
    """Raised when a sandbox boundary, custom MCP command, or leak guard fails closed."""

    def __init__(
        self,
        message: str,
        *,
        http_status: int = 403,
        error_type: str = "privacy_policy_error",
        error_code: str = "sandbox_security_error",
    ) -> None:
        super().__init__(
            message,
            http_status=http_status,
            error_type=error_type,
            error_code=error_code,
        )


# ---------------------------------------------------------------------------
# Model Catalog & Resolution
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SandboxBridgeModelSpec:
    """Canonical routing spec for a `sandbox-airlock-*` or `sandbox-zdr-*` model ID."""

    model_id: str
    cli: SandboxBridgeCli
    cli_model: str | None = None
    default_effort: str | None = None
    description: str = ""


SANDBOX_BRIDGE_MODELS: dict[str, SandboxBridgeModelSpec] = {
    "sandbox-airlock-opus": SandboxBridgeModelSpec(
        model_id="sandbox-airlock-opus",
        cli="claude",
        cli_model="opus",
        description="Sandboxed Claude Code (Opus) with Masked Mirror Seatbelt confinement",
    ),
    "sandbox-airlock-claude": SandboxBridgeModelSpec(
        model_id="sandbox-airlock-claude",
        cli="claude",
        cli_model="opus",
        description="Sandboxed Claude Code with Masked Mirror Seatbelt confinement",
    ),
    "sandbox-airlock-sonnet": SandboxBridgeModelSpec(
        model_id="sandbox-airlock-sonnet",
        cli="claude",
        cli_model="sonnet",
        description="Sandboxed Claude Code (Sonnet) with Masked Mirror Seatbelt confinement",
    ),
    "sandbox-airlock-astra": SandboxBridgeModelSpec(
        model_id="sandbox-airlock-astra",
        cli="codex",
        cli_model=None,
        description="Sandboxed Codex CLI (flagship) with Masked Mirror Seatbelt confinement",
    ),
    "sandbox-airlock-codex": SandboxBridgeModelSpec(
        model_id="sandbox-airlock-codex",
        cli="codex",
        cli_model=None,
        description="Sandboxed Codex CLI with Masked Mirror Seatbelt confinement",
    ),
    "sandbox-airlock-neon": SandboxBridgeModelSpec(
        model_id="sandbox-airlock-neon",
        cli="antigravity",
        cli_model="gemini-4-neon",
        default_effort="high",
        description="Sandboxed Antigravity CLI (Neon) with Masked Mirror confinement",
    ),
    "sandbox-airlock-neon-high": SandboxBridgeModelSpec(
        model_id="sandbox-airlock-neon-high",
        cli="antigravity",
        cli_model="gemini-4-neon",
        default_effort="high",
        description="Sandboxed Antigravity CLI (Neon, high effort) with Masked Mirror confinement",
    ),
    "sandbox-airlock-neon-xhigh": SandboxBridgeModelSpec(
        model_id="sandbox-airlock-neon-xhigh",
        cli="antigravity",
        cli_model="gemini-4-neon",
        default_effort="xhigh",
        description="Sandboxed Antigravity CLI (Neon, extra-high effort) with Masked Mirror confinement",
    ),
    "sandbox-airlock-helium": SandboxBridgeModelSpec(
        model_id="sandbox-airlock-helium",
        cli="antigravity",
        cli_model="gemini-helium",
        default_effort="medium",
        description="Sandboxed Antigravity CLI (Helium) with Masked Mirror confinement",
    ),
    "sandbox-airlock-gemini": SandboxBridgeModelSpec(
        model_id="sandbox-airlock-gemini",
        cli="antigravity",
        cli_model="gemini-helium",
        default_effort="high",
        description="Sandboxed Antigravity CLI (Gemini) with Masked Mirror confinement",
    ),
    "sandbox-airlock-tee": SandboxBridgeModelSpec(
        model_id="sandbox-airlock-tee",
        cli="tee",
        cli_model=None,
        description="Private Cloud AI (Verified E2EE TEE) with local Sensitive file retrieval",
    ),
}

_CLI_RECOMMENDED_MODEL: dict[str, str] = {
    "claude": "sandbox-airlock-opus",
    "codex": "sandbox-airlock-codex",
    "antigravity": "sandbox-airlock-neon",
}


def strip_airlock_model_prefix(raw_model: str) -> str:
    """Safely normalize a model ID and strip a single leading `airlock/` prefix if present."""
    if not isinstance(raw_model, str):
        return ""
    cleaned = raw_model.strip()
    if cleaned.lower().startswith(_AIRLOCK_MODEL_PREFIX):
        cleaned = cleaned[len(_AIRLOCK_MODEL_PREFIX) :].strip()
    return cleaned.lower()


def is_sandbox_bridge_model(raw_model: Any) -> bool:
    """Return True if `raw_model` targets a `sandbox-airlock-*` or `sandbox-zdr-*` model."""
    if not isinstance(raw_model, str):
        return False
    norm = strip_airlock_model_prefix(raw_model)
    return norm.startswith(_SANDBOX_AIRLOCK_PREFIX) or norm.startswith(_SANDBOX_ZDR_PREFIX)


def resolve_sandbox_bridge_model(raw_model: str) -> SandboxBridgeModelSpec:
    """Resolve `raw_model` to its canonical `SandboxBridgeModelSpec` or fail closed."""
    norm = strip_airlock_model_prefix(raw_model)
    if norm in SANDBOX_BRIDGE_MODELS:
        return SANDBOX_BRIDGE_MODELS[norm]
    if norm.startswith(_SANDBOX_ZDR_PREFIX):
        return SandboxBridgeModelSpec(
            model_id=norm,
            cli="zdr",
            cli_model=norm[len(_SANDBOX_ZDR_PREFIX) :] or None,
            description="Zero-Data-Retention / TEE sandbox model",
        )
    supported = ", ".join(SANDBOX_BRIDGE_MODELS.keys())
    raise SandboxBridgeError(
        f"Unsupported sandbox model {raw_model!r}. Supported sandbox models: {supported}.",
        http_status=400,
        error_type="invalid_request_error",
        error_code="unknown_sandbox_model",
    )


def extract_reasoning_effort(
    payload: Mapping[str, Any],
    *,
    default_effort: str | None = None,
) -> str | None:
    """Extract and validate optional `reasoning_effort` from top-level or `extra_body`."""
    top_present = "reasoning_effort" in payload and payload.get("reasoning_effort") is not None
    top_val = payload.get("reasoning_effort") if top_present else None

    extra_raw = payload.get("extra_body")
    extra_present = False
    extra_val: Any = None
    if extra_raw is not None:
        if not isinstance(extra_raw, Mapping):
            raise SandboxBridgeError(
                "Field 'extra_body' must be a JSON object when provided.",
                http_status=400,
                error_type="invalid_request_error",
                error_code="invalid_reasoning_effort",
            )
        if "reasoning_effort" in extra_raw and extra_raw.get("reasoning_effort") is not None:
            extra_present = True
            extra_val = extra_raw.get("reasoning_effort")

    def _validate(val: Any) -> str:
        if not isinstance(val, str):
            raise SandboxBridgeError(
                f"Invalid reasoning_effort {val!r}; expected one of: {', '.join(SANDBOX_REASONING_EFFORTS)}.",
                http_status=400,
                error_type="invalid_request_error",
                error_code="invalid_reasoning_effort",
            )
        norm = val.strip().lower()
        if norm not in SANDBOX_REASONING_EFFORTS:
            raise SandboxBridgeError(
                f"Invalid reasoning_effort {val!r}; expected one of: {', '.join(SANDBOX_REASONING_EFFORTS)}.",
                http_status=400,
                error_type="invalid_request_error",
                error_code="invalid_reasoning_effort",
            )
        return norm

    if top_present and extra_present:
        norm_top = _validate(top_val)
        norm_extra = _validate(extra_val)
        if norm_top != norm_extra:
            raise SandboxBridgeError(
                "Conflicting 'reasoning_effort' values between top-level payload and extra_body.",
                http_status=400,
                error_type="invalid_request_error",
                error_code="invalid_reasoning_effort",
            )
        return norm_top
    if top_present:
        return _validate(top_val)
    if extra_present:
        return _validate(extra_val)
    return default_effort


def list_sandbox_bridge_models() -> list[dict[str, Any]]:
    """Return OpenAI `/v1/models` entries for all supported `sandbox-airlock-*` models."""
    return [
        {
            "id": spec.model_id,
            "object": "model",
            "created": 0,
            "owned_by": "ai-privacy-kit",
            "sandbox_cli": spec.cli,
        }
        for spec in SANDBOX_BRIDGE_MODELS.values()
    ]


# ---------------------------------------------------------------------------
# Streaming-Safe Rehydrator
# ---------------------------------------------------------------------------


class _RehydrationVaultView:
    """Minimal read-only vault view consumed by `StreamRehydrator`."""

    def __init__(self, session_id: str, mask_to_real: Mapping[str, str]) -> None:
        self.session_id = session_id
        self._lock = threading.RLock()
        self._mask_to_real = dict(mask_to_real)


def _is_hard_redacted_token(token: str) -> bool:
    return bool(_HARD_REDACTED_TOKEN_RE.fullmatch(token.strip()))


_PLAIN_PATH_LEFT_BOUNDARY = frozenset(" \t\r\n([{\"<'`=;,")
_SCHEME_DISALLOWED_LEFT_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-."
)
_PATH_ROOT_STOP_CHARS = frozenset(" \t\r\n)]>\"'`#?,;!:|")
_PATH_AFTER_DOT_STOP_CHARS = frozenset(" \t\r\n)]>\"'`,;!?|")
_PATH_TRAILING_PUNCT = frozenset(".,;!?:\"")
_PATH_PLAIN_STOP_CHARS = frozenset("\r\n\"'`<>|,;")
_PATH_LINE_COL_SUFFIX_RE = re.compile(r"(:[0-9]+(?::[0-9]+)?)\Z")


@dataclass(frozen=True)
class _MountRewriteEntry:
    """Normalized ephemeral-root -> real-source-root rewrite entry."""

    ephemeral_prefix: str
    real_root: str
    relpath_map: Mapping[str, str]
    spaced_relpath_keys: tuple[str, ...] = ()
    is_percent_encoded: bool = False


class _StreamingMountPathRewriter:
    """Chunk-boundary-invariant streaming rewriter for ephemeral CoW/mirror paths -> real workspace paths.

    Reuses `airlock._RehydrationSinkTracker` so ZERO Rehydration Oracle vectors bypass:
    - Plain `<ephemeral_root>/...` paths rewrite ONLY when `peek_active_sink() is None`.
    - Local `file://<ephemeral_root>/...` and `file://localhost<ephemeral_root>/...` URIs
      rewrite ONLY when `allows_local_file_uri_rewrite()` is True (outside all sinks or at the
      exact start of a non-image Markdown link / reference definition target).
    - Blocked matches remain completely untouched so the downstream `StreamRehydrator` still
      inspects and records oracle-block telemetry on any masked relpaths/tokens.
    """

    def __init__(
        self,
        mount_path_rewrites: Sequence[tuple[Path | str, Path | str]],
        *,
        mount_relpath_maps: Mapping[str, Mapping[str, str]] | None = None,
        fallback_relpath_map: Mapping[str, str] | None = None,
    ) -> None:
        norm_mount_maps: dict[str, dict[str, str]] = {}
        if mount_relpath_maps:
            for raw_k, raw_v in mount_relpath_maps.items():
                if not isinstance(raw_v, Mapping):
                    continue
                k_clean = str(Path(raw_k)).rstrip("/")
                k_real = os.path.realpath(k_clean).rstrip("/")
                clean_map = {
                    str(mk).lstrip("/"): str(rv).lstrip("/")
                    for mk, rv in raw_v.items()
                    if isinstance(mk, str) and isinstance(rv, str) and mk and rv and mk != rv
                }
                if clean_map:
                    if k_clean:
                        norm_mount_maps[k_clean] = clean_map
                    if k_real:
                        norm_mount_maps[k_real] = clean_map

        fallback_map: dict[str, str] = {}
        if fallback_relpath_map:
            for mk, rv in fallback_relpath_map.items():
                if isinstance(mk, str) and isinstance(rv, str) and mk and rv and mk != rv:
                    fallback_map[mk.lstrip("/")] = rv.lstrip("/")

        plain_by_prefix: dict[str, _MountRewriteEntry] = {}
        file_by_prefix: dict[str, _MountRewriteEntry] = {}

        def _add_entry(
            eph_str: str,
            real_str: str,
            rel_map: Mapping[str, str],
            *,
            include_plain: bool,
            is_pct: bool,
        ) -> None:
            spaced_keys = tuple(k for k in rel_map if " " in k)
            entry = _MountRewriteEntry(
                ephemeral_prefix=eph_str,
                real_root=real_str,
                relpath_map=rel_map,
                spaced_relpath_keys=spaced_keys,
                is_percent_encoded=is_pct,
            )
            if include_plain and eph_str not in plain_by_prefix:
                plain_by_prefix[eph_str] = entry
            if eph_str not in file_by_prefix:
                file_by_prefix[eph_str] = entry

        for raw_eph, raw_real in mount_path_rewrites:
            eph_raw = str(Path(raw_eph)).rstrip("/")
            real_str = str(Path(raw_real)).rstrip("/")
            if not eph_raw or eph_raw == "/" or not eph_raw.startswith("/"):
                continue
            if not real_str or not real_str.startswith("/"):
                continue
            eph_real = os.path.realpath(eph_raw).rstrip("/")
            rel_map = (
                norm_mount_maps.get(eph_raw)
                or norm_mount_maps.get(eph_real)
                or norm_mount_maps.get(real_str)
                or fallback_map
            )
            for cand in dict.fromkeys((eph_raw, eph_real)):
                if not cand or cand == "/" or not cand.startswith("/"):
                    continue
                _add_entry(cand, real_str, rel_map, include_plain=True, is_pct=False)
                quoted_cand = urllib.parse.quote(cand, safe="/")
                if quoted_cand != cand:
                    _add_entry(quoted_cand, real_str, rel_map, include_plain=False, is_pct=True)

        # Longest prefix first ensures nested roots win cleanly.
        self._plain_entries: tuple[_MountRewriteEntry, ...] = tuple(
            sorted(plain_by_prefix.values(), key=lambda e: len(e.ephemeral_prefix), reverse=True)
        )
        # Precompute `file://` trigger table: (trigger_after_file_scheme, host_part, entry)
        file_triggers: list[tuple[str, str, _MountRewriteEntry]] = []
        for entry in sorted(file_by_prefix.values(), key=lambda e: len(e.ephemeral_prefix), reverse=True):
            file_triggers.append((entry.ephemeral_prefix, "", entry))
            file_triggers.append(("localhost" + entry.ephemeral_prefix, "localhost", entry))
        file_triggers.sort(key=lambda item: len(item[0]), reverse=True)
        self._file_triggers: tuple[tuple[str, str, _MountRewriteEntry], ...] = tuple(file_triggers)

        max_eph = max((len(e.ephemeral_prefix) for e in file_by_prefix.values()), default=0)
        max_rel = max(
            (max((len(k) for k in e.relpath_map), default=0) for e in file_by_prefix.values()),
            default=0,
        )
        self._max_path_len: int = max(4096, max_eph + max_rel + 256)
        self._buf: str = ""
        self._tracker = _RehydrationSinkTracker()
        self._finished: bool = False
        self._aborted: bool = False

    @property
    def active(self) -> bool:
        return bool(self._file_triggers or self._plain_entries)

    @staticmethod
    def _match_file_scheme_prefix(s: str) -> Literal["full", "partial", "none"]:
        low = s[:7].lower()
        if len(low) < 7:
            return "partial" if "file://".startswith(low) else "none"
        return "full" if low == "file://" else "none"

    @staticmethod
    def _check_root_boundary(
        tail: str,
        after_len: int,
        *,
        eof: bool,
    ) -> Literal["ok", "hold", "reject"]:
        if after_len >= len(tail):
            return "ok" if eof else "hold"
        ch0 = tail[after_len]
        if ch0 == "/" or ch0 in _PATH_ROOT_STOP_CHARS:
            return "ok"
        if ch0 == ".":
            if after_len + 1 >= len(tail):
                return "ok" if eof else "hold"
            return "ok" if tail[after_len + 1] in _PATH_AFTER_DOT_STOP_CHARS else "reject"
        return "reject"

    def _match_file_trigger(
        self,
        tail: str,
        *,
        eof: bool,
    ) -> tuple[Literal["match", "hold", "none"], int, str, _MountRewriteEntry | None]:
        st = self._match_file_scheme_prefix(tail)
        if st == "none":
            return "none", 0, "", None
        if st == "partial":
            return ("none" if eof else "hold"), 0, "", None

        rest = tail[7:]
        has_partial = False
        for trig, host_part, entry in self._file_triggers:
            if host_part:
                # Match "localhost" case-insensitively, path part case-sensitively.
                if len(rest) < len(trig):
                    if len(rest) <= len(host_part):
                        if host_part.startswith(rest.lower()):
                            has_partial = True
                    elif rest[: len(host_part)].lower() == host_part and entry.ephemeral_prefix.startswith(
                        rest[len(host_part) :]
                    ):
                        has_partial = True
                    continue
                if (
                    rest[: len(host_part)].lower() == host_part
                    and rest[len(host_part) : len(trig)] == entry.ephemeral_prefix
                ):
                    if has_partial and not eof:
                        return "hold", 0, "", None
                    bnd = self._check_root_boundary(tail, 7 + len(trig), eof=eof)
                    if bnd == "hold":
                        return "hold", 0, "", None
                    if bnd == "ok":
                        return "match", 7 + len(trig), host_part, entry
            else:
                if len(rest) < len(trig):
                    if trig.startswith(rest):
                        has_partial = True
                    continue
                if rest.startswith(trig):
                    if has_partial and not eof:
                        return "hold", 0, "", None
                    bnd = self._check_root_boundary(tail, 7 + len(trig), eof=eof)
                    if bnd == "hold":
                        return "hold", 0, "", None
                    if bnd == "ok":
                        return "match", 7 + len(trig), "", entry

        if has_partial and not eof:
            return "hold", 0, "", None
        return "none", 0, "", None

    def _match_plain_trigger(
        self,
        tail: str,
        *,
        eof: bool,
    ) -> tuple[Literal["match", "hold", "none"], int, _MountRewriteEntry | None]:
        has_partial = False
        for entry in self._plain_entries:
            pref = entry.ephemeral_prefix
            if len(tail) < len(pref):
                if pref.startswith(tail):
                    has_partial = True
                continue
            if tail.startswith(pref):
                if has_partial and not eof:
                    return "hold", 0, None
                bnd = self._check_root_boundary(tail, len(pref), eof=eof)
                if bnd == "hold":
                    return "hold", 0, None
                if bnd == "ok":
                    return "match", len(pref), entry
        if has_partial and not eof:
            return "hold", 0, None
        return "none", 0, None

    @staticmethod
    def _matches_known_relpath(raw_remainder: str, entry: _MountRewriteEntry) -> bool:
        split_idx = raw_remainder.find("#")
        path_part = raw_remainder[:split_idx] if split_idx != -1 else raw_remainder
        raw_rel = path_part[1:] if path_part.startswith("/") else path_part
        core_rel = raw_rel.rstrip("/")
        if not core_rel:
            return False
        if core_rel in entry.relpath_map:
            return True
        m_lc = _PATH_LINE_COL_SUFFIX_RE.search(core_rel)
        if m_lc is not None and m_lc.start() > 0:
            return core_rel[: m_lc.start()] in entry.relpath_map
        return False

    def _scan_path_token(
        self,
        buf: str,
        start_idx: int,
        after_root: int,
        *,
        is_file_uri: bool,
        open_delim: str,
        entry: _MountRewriteEntry,
        eof: bool,
    ) -> int | None | Literal[False]:
        """Scan from `after_root` to end of path token.

        Returns:
        - `int`: end index of matched token (excluding trailing prose punctuation)
        - `None`: need more input (hold in streaming buffer)
        - `False`: root boundary rejected (e.g. sibling dir `/tmp/cow/proj-other`)
        """
        n = len(buf)
        if after_root == n:
            return None if not eof else after_root

        ch0 = buf[after_root]
        if ch0 == "/":
            scan_start = after_root
        elif ch0 in _PATH_ROOT_STOP_CHARS:
            if is_file_uri and ch0 in ("#", "?"):
                scan_start = after_root
            elif ch0 == ":":
                if after_root + 1 == n:
                    return None if not eof else after_root
                if buf[after_root + 1].isdigit():
                    scan_start = after_root
                else:
                    return after_root
            else:
                return after_root
        elif ch0 == ".":
            if after_root + 1 == n:
                return None if not eof else after_root
            if buf[after_root + 1] in _PATH_AFTER_DOT_STOP_CHARS:
                return after_root
            return False
        else:
            return False

        in_angle = open_delim == "<"
        paren_depth = 0
        bracket_depth = 0
        crossed_spaces: list[int] = []
        max_end = min(n, start_idx + self._max_path_len)
        j = scan_start

        while j < max_end:
            ch = buf[j]
            if in_angle:
                if ch in (">", "\r", "\n"):
                    break
                j += 1
                continue

            if ch in _PATH_PLAIN_STOP_CHARS:
                break
            if ch in (" ", "\t"):
                if (
                    not is_file_uri
                    and ch == " "
                    and entry.spaced_relpath_keys
                    and j > after_root + 1
                ):
                    cur_rel = buf[after_root + 1 : j]
                    probe = cur_rel + " "
                    if any(k.startswith(probe) for k in entry.spaced_relpath_keys):
                        crossed_spaces.append(j)
                        j += 1
                        continue
                break
            if ch == "(":
                paren_depth += 1
                j += 1
                continue
            if ch == ")":
                if paren_depth > 0:
                    paren_depth -= 1
                    j += 1
                    continue
                break
            if ch == "[":
                bracket_depth += 1
                j += 1
                continue
            if ch == "]":
                if bracket_depth > 0:
                    bracket_depth -= 1
                    j += 1
                    continue
                break
            j += 1
        else:
            if not eof and (n - start_idx) < self._max_path_len:
                return None

        token_end = j
        # Strip trailing prose punctuation (preserving `:digits` line/col suffixes).
        while token_end > after_root and buf[token_end - 1] in _PATH_TRAILING_PUNCT:
            token_end -= 1

        # Roll back partial spaced-relpath extension if the full scanned token did not match
        # a known spaced relpath key (e.g. `notes/my other.md` when only `notes/my file.md` exists).
        if crossed_spaces and not self._matches_known_relpath(buf[after_root:token_end], entry):
            rolled_end = crossed_spaces[0]
            for sp_idx in reversed(crossed_spaces[1:]):
                cand_end = sp_idx
                while cand_end > after_root and buf[cand_end - 1] in _PATH_TRAILING_PUNCT:
                    cand_end -= 1
                if self._matches_known_relpath(buf[after_root:cand_end], entry):
                    rolled_end = cand_end
                    break
            while rolled_end > after_root and buf[rolled_end - 1] in _PATH_TRAILING_PUNCT:
                rolled_end -= 1
            token_end = rolled_end

        return token_end

    @staticmethod
    def _rewrite_matched_path(
        *,
        is_file_uri: bool,
        host_part: str,
        entry: _MountRewriteEntry,
        raw_remainder: str,
    ) -> str:
        split_idx = -1
        for sep in ("#", "?") if is_file_uri else ("#",):
            pos = raw_remainder.find(sep)
            if pos != -1 and (split_idx == -1 or pos < split_idx):
                split_idx = pos
        if split_idx != -1:
            path_part = raw_remainder[:split_idx]
            frag_suffix = raw_remainder[split_idx:]
        else:
            path_part = raw_remainder
            frag_suffix = ""

        if path_part in ("", "/"):
            trailing = "/" if path_part == "/" else ""
            if is_file_uri:
                quoted_root = urllib.parse.quote(entry.real_root, safe="/")
                return f"file://{host_part}{quoted_root}{trailing}{frag_suffix}"
            return f"{entry.real_root}{trailing}{frag_suffix}"

        if path_part.startswith(":"):
            if is_file_uri:
                quoted_root = urllib.parse.quote(entry.real_root, safe="/")
                return f"file://{host_part}{quoted_root}{path_part}{frag_suffix}"
            return f"{entry.real_root}{path_part}{frag_suffix}"

        raw_rel = path_part[1:] if path_part.startswith("/") else path_part
        has_trailing_slash = raw_rel.endswith("/")
        core_rel = raw_rel.rstrip("/")
        decoded_rel = urllib.parse.unquote(core_rel) if is_file_uri else core_rel

        base_rel = decoded_rel
        line_suffix = ""
        if decoded_rel not in entry.relpath_map:
            m_lc = _PATH_LINE_COL_SUFFIX_RE.search(decoded_rel)
            if m_lc is not None and m_lc.start() > 0:
                base_rel = decoded_rel[: m_lc.start()]
                line_suffix = m_lc.group(1)

        restored_rel = entry.relpath_map.get(base_rel, base_rel)
        trailing = "/" if has_trailing_slash else ""
        if is_file_uri:
            quoted_root = urllib.parse.quote(entry.real_root, safe="/")
            quoted_rel = urllib.parse.quote(restored_rel, safe="/")
            return f"file://{host_part}{quoted_root}/{quoted_rel}{trailing}{line_suffix}{frag_suffix}"
        return f"{entry.real_root}/{restored_rel}{trailing}{line_suffix}{frag_suffix}"

    def _scan(self, *, eof: bool) -> str:
        buf = self._buf
        n = len(buf)
        if not buf or not self.active:
            if buf:
                for c in buf:
                    self._tracker.feed_char(c)
            self._buf = ""
            return buf

        out: list[str] = []
        i = 0
        tracker = self._tracker

        while i < n:
            ch = buf[i]
            prev_ch = tracker.prev_ch
            # 1. Local `file://<ephemeral_root>/...` or `file://localhost<ephemeral_root>/...` URI
            if (
                ch in ("f", "F")
                and prev_ch not in _SCHEME_DISALLOWED_LEFT_CHARS
                and tracker.allows_local_file_uri_rewrite()
            ):
                st, matched_len, host_part, entry = self._match_file_trigger(buf[i:], eof=eof)
                if st == "hold":
                    break
                if st == "match" and entry is not None:
                    after_root = i + matched_len
                    open_delim = prev_ch if prev_ch in ('"', "'", "`", "<", "(", "[") else ""
                    token_end = self._scan_path_token(
                        buf,
                        i,
                        after_root,
                        is_file_uri=True,
                        open_delim=open_delim,
                        entry=entry,
                        eof=eof,
                    )
                    if token_end is None:
                        break
                    if token_end is not False:
                        rewritten = self._rewrite_matched_path(
                            is_file_uri=True,
                            host_part=host_part,
                            entry=entry,
                            raw_remainder=buf[after_root:token_end],
                        )
                        out.append(rewritten)
                        tracker.consume_token(rewritten)
                        i = token_end
                        continue

            # 2. Plain local path `<ephemeral_root>/...` ONLY when outside ALL oracle sinks
            if (
                ch == "/"
                and (not prev_ch or prev_ch in _PLAIN_PATH_LEFT_BOUNDARY)
                and tracker.peek_active_sink() is None
            ):
                st_p, matched_len_p, entry_p = self._match_plain_trigger(buf[i:], eof=eof)
                if st_p == "hold":
                    break
                if st_p == "match" and entry_p is not None:
                    after_root = i + matched_len_p
                    open_delim = prev_ch if prev_ch in ('"', "'", "`", "<", "(", "[") else ""
                    token_end = self._scan_path_token(
                        buf,
                        i,
                        after_root,
                        is_file_uri=False,
                        open_delim=open_delim,
                        entry=entry_p,
                        eof=eof,
                    )
                    if token_end is None:
                        break
                    if token_end is not False:
                        rewritten = self._rewrite_matched_path(
                            is_file_uri=False,
                            host_part="",
                            entry=entry_p,
                            raw_remainder=buf[after_root:token_end],
                        )
                        out.append(rewritten)
                        tracker.consume_token(rewritten)
                        i = token_end
                        continue

            out.append(ch)
            tracker.feed_char(ch)
            i += 1

        self._buf = buf[i:]
        return "".join(out)

    def feed(self, chunk: str) -> str:
        if self._aborted or self._finished or not chunk:
            return ""
        self._buf += chunk
        return self._scan(eof=False)

    def finish(self) -> str:
        if self._aborted or self._finished:
            return ""
        emitted = self._scan(eof=True)
        self._buf = ""
        self._finished = True
        return emitted

    def abort(self) -> None:
        self._buf = ""
        self._aborted = True
        self._finished = True


class StreamingTextRehydrator:
    """Streaming-safe rehydrator for Airlock tokens, masked mirror relpaths, and ephemeral mount links.

    Buffers ambiguous prefix tails across arbitrary chunk boundaries (e.g. `"PER"` + `"SON_1"`,
    `"<<PER"` + `"SON_a1b2c3_1>>"`, or `"file:///private/var/..."` CoW links), enforces Rehydration
    Oracle URL/HTML/Markdown-link defenses via `StreamRehydrator` (never rewriting ephemeral mount
    paths inside `http://`/`https://` URLs), and NEVER restores hard-redacted markers such as
    `[SECRET_REDACTED]` or `[IBAN_REDACTED]`.
    """

    def __init__(
        self,
        *,
        airlock_session: AirlockSession | None = None,
        mirror_stores: Sequence[ProjectPseudonymStore] = (),
        mask_to_real: Mapping[str, str] | None = None,
        mirror_relpath_to_real: Mapping[str, str] | None = None,
        mount_path_rewrites: Sequence[tuple[Path | str, Path | str]] = (),
        mount_relpath_maps: Mapping[Path | str, Mapping[str, str]] | None = None,
        on_oracle_block: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        merged: dict[str, str] = {}
        fallback_relpaths: dict[str, str] = {}

        def _register(token: str, real_val: str) -> None:
            if not isinstance(token, str) or not isinstance(real_val, str):
                return
            if not token or not real_val:
                return
            if _is_hard_redacted_token(token):
                return
            if token not in merged:
                merged[token] = real_val

        # Session vault mappings take highest precedence, then mirror pseudonym & unambiguous relpath maps,
        # then explicit overrides.
        if airlock_session is not None:
            for tok, real in airlock_session.vault.mask_to_real.items():
                _register(tok, real)
        mir_rel_targets: dict[str, set[str]] = {}
        for store in mirror_stores:
            for tok, real in store.mask_to_real.items():
                _register(tok, real)
            for mir_rel, real_rel in store.mirror_relpath_to_real_relpath.items():
                if mir_rel and real_rel and mir_rel != real_rel:
                    mir_rel_targets.setdefault(mir_rel, set()).add(real_rel)
        # Skip ambiguous bare relpaths that collide across multiple mounted mirrors.
        for mir_rel, real_rels in mir_rel_targets.items():
            if len(real_rels) == 1:
                resolved_rel = next(iter(real_rels))
                _register(mir_rel, resolved_rel)
                fallback_relpaths[mir_rel] = resolved_rel
        if mask_to_real:
            for tok, real in mask_to_real.items():
                _register(tok, real)
        if mirror_relpath_to_real:
            for mir_rel, real_rel in mirror_relpath_to_real.items():
                _register(mir_rel, real_rel)
                if mir_rel and real_rel and mir_rel != real_rel:
                    fallback_relpaths[mir_rel] = real_rel

        norm_mount_rel_maps: dict[str, Mapping[str, str]] | None = None
        if mount_relpath_maps:
            norm_mount_rel_maps = {
                str(k): v for k, v in mount_relpath_maps.items() if isinstance(v, Mapping)
            }

        self._mount_rewriter: _StreamingMountPathRewriter | None = (
            _StreamingMountPathRewriter(
                mount_path_rewrites,
                mount_relpath_maps=norm_mount_rel_maps,
                fallback_relpath_map=fallback_relpaths,
            )
            if mount_path_rewrites
            else None
        )
        if self._mount_rewriter is not None and not self._mount_rewriter.active:
            self._mount_rewriter = None

        session_id = airlock_session.session_id if airlock_session is not None else "sandbox-bridge"
        self._mask_to_real = merged
        self._inner = StreamRehydrator(
            _RehydrationVaultView(session_id, merged),  # type: ignore[arg-type]
            on_oracle_block=on_oracle_block,
        )

    @property
    def mapping_count(self) -> int:
        return len(self._mask_to_real)

    @property
    def rehydration_oracle_blocked_count(self) -> int:
        return self._inner.rehydration_oracle_blocked_count

    def feed(self, chunk: str) -> str:
        if self._mount_rewriter is not None:
            rewritten = self._mount_rewriter.feed(chunk)
            return self._inner.feed(rewritten) if rewritten else ""
        return self._inner.feed(chunk)

    def finish(self) -> str:
        if self._mount_rewriter is not None:
            tail = self._mount_rewriter.finish()
            mid = self._inner.feed(tail) if tail else ""
            return mid + self._inner.finish()
        return self._inner.finish()

    def abort(self) -> None:
        if self._mount_rewriter is not None:
            self._mount_rewriter.abort()
        self._inner.abort()

    def rehydrate(self, text: str) -> str:
        if not text:
            return ""
        return self.feed(text) + self.finish()


# ---------------------------------------------------------------------------
# Custom MCP Command & Antigravity Binary Discovery (Fail-Closed)
# ---------------------------------------------------------------------------


def validate_custom_mcp_command(raw_command: str) -> Path:
    """Strictly validate env-only `AI_PRIVACY_KIT_MCP_COMMAND` (`O_NOFOLLOW`, owner/root, perms).

    Requirements (fail closed on any violation):
    - Non-empty absolute path string with zero whitespace, control chars, shell metachars, or `..`.
    - Non-symlink regular file (`O_NOFOLLOW | O_NONBLOCK` + `fstat`).
    - Owned by current effective UID (`os.geteuid()`) or root.
    - Executable by owner (`mode & 0o100 != 0` and `os.access(..., os.X_OK)`).
    - NOT group- or world-writable (`mode & 0o022 == 0`).
    """
    try:
        return validate_executable_path_nofollow(
            raw_command,
            error_cls=SandboxBridgeSecurityError,
            label=AI_PRIVACY_KIT_MCP_COMMAND_ENV,
            allow_root=True,
        )
    except SandboxBridgeSecurityError as exc:
        raise SandboxBridgeSecurityError(
            str(exc),
            http_status=500,
            error_type="server_error",
            error_code="invalid_mcp_command",
        ) from exc


def resolve_bridge_mcp_command(
    *,
    env: Mapping[str, str],
    settings_path: Path | None,
    mirrors_root: Path,
    proposals_dir: Path,
    audit_log_path: Path,
    project_ids: Sequence[str],
    allow_edits: bool,
    python_executable: str | None = None,
    host_home: str | Path | None = None,
) -> tuple[tuple[str, ...], dict[str, str]]:
    """Resolve the sandbox MCP server argv and explicit env dict (custom env-only override or default)."""
    explicit_env: dict[str, str] = {
        "AI_PRIVACY_KIT_SETTINGS_PATH": str(settings_path) if settings_path is not None else ":memory:",
        "AI_PRIVACY_KIT_MIRRORS_ROOT": str(mirrors_root),
        "AI_PRIVACY_KIT_PROPOSALS_DIR": str(proposals_dir),
        "AI_PRIVACY_KIT_AUDIT_LOG_PATH": str(audit_log_path),
    }
    raw_home: str | Path | None
    if "HOME" in env:
        raw_home = env.get("HOME")
    elif host_home is not None:
        raw_home = host_home
    else:
        raw_home = os.environ.get("HOME")
    clean_home = validate_clean_host_home(raw_home)
    if clean_home is not None:
        explicit_env["HOME"] = clean_home
    raw_custom = env.get(AI_PRIVACY_KIT_MCP_COMMAND_ENV)
    if raw_custom is not None and raw_custom != "":
        validated = validate_custom_mcp_command(raw_custom)
        argv: list[str] = [str(validated)]
        if allow_edits:
            argv.append("--allow-edits")
        return tuple(argv), explicit_env

    default_cmd = build_mcp_command(
        settings_path=settings_path,
        mirrors_root=mirrors_root,
        proposals_dir=proposals_dir,
        audit_log_path=audit_log_path,
        project_ids=project_ids,
        allow_edits=allow_edits,
        python_executable=python_executable,
        env={},
    )
    return default_cmd, explicit_env


def _antigravity_platform_candidates(platform_name: str | None = None) -> tuple[str, ...]:
    plat = sys.platform if platform_name is None else str(platform_name)
    mach = (platform.machine() or "").lower()
    arch = "arm64" if mach in ("arm64", "aarch64") else "x64"
    preferred = f"{'darwin' if plat == 'darwin' else 'linux'}-{arch}"
    all_plats = ("darwin-arm64", "darwin-x64", "linux-arm64", "linux-x64")
    ordered = [preferred] + [p for p in all_plats if p != preferred]
    return tuple(ordered)


def _validate_antigravity_binary_nofollow(
    path: Path,
    *,
    contained_in: Path | None = None,
    strict_raise: bool = False,
    label: str = "antigravity binary",
) -> str | None:
    """Validate an Antigravity binary path fail-closed (`O_NOFOLLOW`, owner UID, mode & 0o022 == 0)."""
    def _fail(msg: str) -> None:
        if strict_raise:
            raise SandboxBridgeSecurityError(
                msg,
                http_status=500,
                error_type="server_error",
                error_code="invalid_antigravity_bin",
            )

    if not path.is_absolute() or ".." in path.parts:
        _fail(f"{label} must be a clean absolute path.")
        return None
    try:
        reject_symlinks(path, error_cls=SandboxBridgeSecurityError, label=label)
        parent_fd, leaf_name = open_parent_dir_nofollow(
            path,
            create_missing=False,
            error_cls=SandboxBridgeSecurityError,
            label=label,
        )
    except FileNotFoundError:
        return None
    except SandboxBridgeSecurityError:
        if strict_raise:
            raise
        return None
    except OSError as exc:
        _fail(f"Unable to inspect {label}: {exc}")
        return None

    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(leaf_name, flags, dir_fd=parent_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            _fail(f"Refusing {label} (symlink or unreadable): {exc}")
            return None
        try:
            st = os.fstat(fd)
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)

    if not stat.S_ISREG(st.st_mode):
        _fail(f"{label} must point to a regular file.")
        return None
    if hasattr(os, "geteuid") and st.st_uid not in (os.geteuid(), 0):
        _fail(f"{label} must be owned by the current user or root.")
        return None
    mode_bits = stat.S_IMODE(st.st_mode)
    if (mode_bits & 0o022) != 0:
        _fail(f"{label} must not be group- or world-writable.")
        return None
    if (mode_bits & 0o111) == 0 or not os.access(str(path), os.X_OK):
        _fail(f"{label} must be executable.")
        return None
    target_real = os.path.realpath(str(path))
    if contained_in is not None:
        base_real = os.path.realpath(str(contained_in))
        if target_real != base_real and not target_real.startswith(base_real + os.sep):
            _fail(f"{label} escapes allowed base directory.")
            return None
    return target_real


def discover_antigravity_binary(
    *,
    env: Mapping[str, str] | None = None,
    home_dir: Path | str | None = None,
    which_fn: Callable[[str], str | None] | None = None,
    platform_name: str | None = None,
) -> str | None:
    """Discover the installed Antigravity CLI binary safely (env override, PATH, or T3 tools dir)."""
    eff_env = os.environ if env is None else env
    eff_which = which_fn or shutil.which
    eff_home = Path(home_dir).expanduser() if home_dir is not None else Path.home()

    override = eff_env.get(AI_PRIVACY_KIT_ANTIGRAVITY_BIN_ENV)
    if override is not None and override != "":
        if (
            any(ord(ch) < 32 or ord(ch) == 127 for ch in override)
            or any(ch.isspace() for ch in override)
            or any(ch in _SHELL_METACHARS for ch in override)
        ):
            raise SandboxBridgeSecurityError(
                f"{AI_PRIVACY_KIT_ANTIGRAVITY_BIN_ENV} must not contain control characters, whitespace, or shell metacharacters.",
                http_status=500,
                error_type="server_error",
                error_code="invalid_antigravity_bin",
            )
        if override.startswith("~"):
            raise SandboxBridgeSecurityError(
                f"{AI_PRIVACY_KIT_ANTIGRAVITY_BIN_ENV} must be an explicit absolute path (no '~').",
                http_status=500,
                error_type="server_error",
                error_code="invalid_antigravity_bin",
            )
        p = Path(override)
        if not p.is_absolute() or ".." in p.parts:
            raise SandboxBridgeSecurityError(
                f"{AI_PRIVACY_KIT_ANTIGRAVITY_BIN_ENV} must be a clean absolute path.",
                http_status=500,
                error_type="server_error",
                error_code="invalid_antigravity_bin",
            )
        return _validate_antigravity_binary_nofollow(
            p,
            strict_raise=True,
            label=AI_PRIVACY_KIT_ANTIGRAVITY_BIN_ENV,
        )

    for name in ("antigravity", "agy"):
        found = eff_which(name)
        if found:
            validated = _validate_antigravity_binary_nofollow(
                Path(found),
                strict_raise=False,
                label=f"PATH {name}",
            )
            if validated:
                return validated

    t3_root = eff_home / ".t3" / "tools" / "antigravity-acp"
    try:
        reject_symlinks(t3_root, error_cls=SandboxBridgeSecurityError, label="antigravity tools root")
        root_st = os.lstat(t3_root)
    except (OSError, SandboxBridgeSecurityError):
        return None
    if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
        return None

    for plat_dir_name in _antigravity_platform_candidates(platform_name):
        plat_dir = t3_root / plat_dir_name
        try:
            reject_symlinks(plat_dir, error_cls=SandboxBridgeSecurityError, label="antigravity platform dir")
            pst = os.lstat(plat_dir)
        except (OSError, SandboxBridgeSecurityError):
            continue
        if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
            continue
        active_file = plat_dir / "active.json"
        try:
            raw_bytes, _ = read_regular_file_stat_nofollow(
                active_file,
                max_bytes=_MAX_ACTIVE_JSON_BYTES,
                error_cls=SandboxBridgeSecurityError,
                label="antigravity active.json",
            )
            data = json.loads(raw_bytes.decode("utf-8"))
        except (FileNotFoundError, OSError, ValueError, UnicodeDecodeError, SandboxBridgeSecurityError):
            continue
        if not isinstance(data, Mapping):
            continue
        release_id = data.get("releaseId")
        if (
            not isinstance(release_id, str)
            or not _SAFE_RELEASE_ID_RE.fullmatch(release_id)
            or release_id in (".", "..")
            or ".." in release_id
        ):
            continue
        for cand in (
            plat_dir / "versions" / release_id / "antigravity",
            plat_dir / release_id / "antigravity",
        ):
            validated = _validate_antigravity_binary_nofollow(
                cand,
                contained_in=plat_dir,
                strict_raise=False,
                label="antigravity T3 binary",
            )
            if validated:
                return validated
    return None


def _discover_cli_binary(
    cli: Literal["claude", "codex", "antigravity"],
    *,
    env: Mapping[str, str],
    home_dir: Path,
    which_fn: Callable[[str], str | None],
    platform_name: str,
) -> str | None:
    if cli == "antigravity":
        return discover_antigravity_binary(
            env=env,
            home_dir=home_dir,
            which_fn=which_fn,
            platform_name=platform_name,
        )
    return which_fn(cli)


def _missing_cli_error(
    missing_cli: Literal["claude", "codex", "antigravity"],
    *,
    env: Mapping[str, str],
    home_dir: Path,
    which_fn: Callable[[str], str | None],
    platform_name: str,
) -> SandboxBridgeError:
    alternatives: list[str] = []
    for cand in ("claude", "codex", "antigravity"):
        if cand == missing_cli:
            continue
        try:
            if _discover_cli_binary(
                cand,  # type: ignore[arg-type]
                env=env,
                home_dir=home_dir,
                which_fn=which_fn,
                platform_name=platform_name,
            ):
                alternatives.append(_CLI_RECOMMENDED_MODEL[cand])
        except SandboxBridgeError:
            continue
    alt_hint = (
        f" Installed alternatives you can select instead: {', '.join(alternatives)}."
        if alternatives
        else " Install Claude Code (`claude`), Codex CLI (`codex`), or Antigravity CLI (`antigravity`) first."
    )
    return SandboxBridgeError(
        f"Required sandbox CLI {missing_cli!r} is not installed or not found.{alt_hint}",
        http_status=503,
        error_type="service_unavailable",
        error_code="sandbox_cli_not_found",
    )


# ---------------------------------------------------------------------------
# Filesystem Permission Helpers (Zero Pathname os.chmod)
# ---------------------------------------------------------------------------


def _ensure_dir_nofollow(path: Path, *, mode: int = 0o700, label: str = "directory") -> None:
    try:
        _mirror_ensure_dir_nofollow(path, mode=mode, label=label)
    except MirrorSecurityError as exc:
        raise SandboxBridgeSecurityError(str(exc)) from exc


def _fchmod_dir_nofollow(path: Path, mode: int, *, label: str = "directory") -> None:
    fd = open_dir_nofollow(path, error_cls=SandboxBridgeSecurityError, label=label)
    try:
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def _cleanup_session_dir(session_dir: Path, *, base_real: Path) -> None:
    if not session_dir.exists():
        return
    try:
        _safe_rmtree_nofollow(session_dir, allowed_parent=base_real)
    except (OSError, MirrorSecurityError) as exc:
        if not (isinstance(exc, OSError) and exc.errno == errno.ENOENT):
            raise


# ---------------------------------------------------------------------------
# Mirror Loading, Airlock Seeding, Message Validation & Prompt Masking
# ---------------------------------------------------------------------------


def _stricter_image_policy_mode(
    a: ImagePolicyMode,
    b: ImagePolicyMode,
) -> ImagePolicyMode:
    return a if _IMAGE_POLICY_STRICTNESS[a] >= _IMAGE_POLICY_STRICTNESS[b] else b


def _resolve_safe_vision_reader(
    vision_reader: LocalVisionReader | None,
    *,
    settings: ControlCenterSettings,
    proxy_image_policy_mode: ImagePolicyMode | None = None,
) -> tuple[Any, ImagePolicyMode]:
    """Return `(effective_vision_reader, strictest_policy_mode)` with TEE endpoints stripped when disallowed."""
    eff_policy: ImagePolicyMode = parse_image_policy_mode(settings.image_policy_mode)
    if proxy_image_policy_mode is not None:
        eff_policy = _stricter_image_policy_mode(
            eff_policy,
            parse_image_policy_mode(proxy_image_policy_mode),
        )
    if vision_reader is not None:
        cfg = getattr(vision_reader, "config", None)
        cfg_policy = getattr(cfg, "policy_mode", None)
        if isinstance(cfg_policy, str) and cfg_policy.strip():
            eff_policy = _stricter_image_policy_mode(
                eff_policy,
                parse_image_policy_mode(cfg_policy),
            )

    if vision_reader is None:
        return (
            LocalVisionReader(
                VisionReaderConfig(
                    policy_mode=eff_policy,
                    endpoints=(),
                    enable_ocr_fallback=settings.enable_ocr_fallback,
                )
            ),
            eff_policy,
        )

    if not is_tee_vision_allowed(settings):
        cfg = getattr(vision_reader, "config", None)
        vclient = getattr(vision_reader, "vision_client", None)
        raw_cfg_eps = getattr(cfg, "endpoints", None) if cfg is not None else None
        raw_client_eps = getattr(vclient, "endpoints", None) if vclient is not None else None
        cfg_eps = tuple(raw_cfg_eps) if isinstance(raw_cfg_eps, (tuple, list)) else ()
        client_eps = tuple(raw_client_eps) if isinstance(raw_client_eps, (tuple, list)) else ()
        has_tee = any(bool(getattr(ep, "is_tee_proxy", False)) for ep in (*cfg_eps, *client_eps))
        if has_tee:
            source_eps = client_eps if client_eps else cfg_eps
            non_tee_eps = tuple(ep for ep in source_eps if not bool(getattr(ep, "is_tee_proxy", False)))
            base_cfg = cfg if isinstance(cfg, VisionReaderConfig) else VisionReaderConfig(
                policy_mode=eff_policy,
                enable_ocr_fallback=settings.enable_ocr_fallback,
            )
            new_cfg = dataclasses.replace(
                base_cfg,
                policy_mode=eff_policy,
                endpoints=non_tee_eps,
            )
            post_fn = getattr(vclient, "_post_fn", None) if vclient is not None else None
            ocr_fn = getattr(vision_reader, "_ocr_fn", None)
            prompt = getattr(vision_reader, "prompt", None)
            kwargs: dict[str, Any] = {"post_fn": post_fn, "ocr_fn": ocr_fn}
            if isinstance(prompt, str) and prompt.strip():
                kwargs["prompt"] = prompt
            return LocalVisionReader(new_cfg, **kwargs), eff_policy

    return vision_reader, eff_policy


def _load_mirror_pseudonym_stores(
    entries: Sequence[MirrorProjectEntry],
    *,
    keystore: MirrorKeyStore | None = None,
    keystore_dir: Path | None = None,
) -> tuple[ProjectPseudonymStore, ...]:
    stores: list[ProjectPseudonymStore] = []
    for entry in entries:
        state_dir = Path(entry.state_dir)
        enc_path = state_dir / ProjectPseudonymStore.ENCRYPTED_FILENAME
        enc_exists = False
        try:
            st_enc = os.lstat(enc_path)
            enc_exists = (not stat.S_ISLNK(st_enc.st_mode)) and stat.S_ISREG(st_enc.st_mode)
        except OSError:
            enc_exists = False
        eff_ks = keystore
        if enc_exists and eff_ks is None:
            eff_ks = resolve_default_keystore(key_file_dir=keystore_dir, state_dir=state_dir)
        try:
            store = ProjectPseudonymStore.load(
                state_dir,
                entry.project_id,
                keystore=eff_ks if enc_exists else None,
            )
        except FileNotFoundError:
            continue
        stores.append(store)
    return tuple(stores)


def _build_seeded_airlock_session(
    settings: ControlCenterSettings,
    mirror_stores: Sequence[ProjectPseudonymStore],
    *,
    session_id: str,
) -> AirlockSession:
    """Create an `AirlockSession` seeded with all mounted mirrors' pseudonym tables."""
    airlock_cfg = settings.to_airlock_config(strict_outbound_leak_check=True)
    real_to_mask: dict[str, str] = {}
    mask_to_real: dict[str, str] = {}
    real_to_label: dict[str, str] = {}
    counters: dict[str, int] = {}
    chosen_nonce = secrets.token_hex(3)

    for idx, store in enumerate(mirror_stores):
        payload = store._vault.to_payload_dict()
        if idx == 0 and payload.get("session_nonce"):
            chosen_nonce = str(payload["session_nonce"])
        s_r2m = payload.get("real_to_mask", {})
        s_r2l = payload.get("real_to_label", {})
        s_cnt = payload.get("counters", {})
        for real_val, mask_val in s_r2m.items():
            if real_val in real_to_mask or mask_val in mask_to_real:
                continue
            real_to_mask[real_val] = mask_val
            mask_to_real[mask_val] = real_val
            if real_val in s_r2l:
                real_to_label[real_val] = str(s_r2l[real_val])
        for lbl, cnt in s_cnt.items():
            counters[str(lbl)] = max(counters.get(str(lbl), 0), int(cnt))

    seeded_vault = SessionVault.from_payload_dict(
        {
            "schema_version": VAULT_SCHEMA_VERSION,
            "session_id": session_id,
            "mode": "typed_token",
            "session_nonce": chosen_nonce,
            "real_to_mask": real_to_mask,
            "mask_to_real": mask_to_real,
            "real_to_label": real_to_label,
            "counters": counters,
        }
    )
    return AirlockSession(
        session_id,
        mode="typed_token",
        config=airlock_cfg,
        vault=seeded_vault,
    )


def _extract_and_validate_openai_messages(
    raw_messages: Any,
    *,
    settings: ControlCenterSettings,
    airlock_session: AirlockSession,
    vision_reader: LocalVisionReader | None = None,
    proxy_image_policy_mode: ImagePolicyMode | None = None,
) -> tuple[list[tuple[str, str]], int]:
    """Validate OpenAI `messages`, reject SSRF image URLs, and describe inline images locally."""
    if not isinstance(raw_messages, list) or not raw_messages:
        raise SandboxBridgeError(
            "Field 'messages' must be a non-empty array.",
            http_status=400,
            error_type="invalid_request_error",
            error_code="invalid_messages",
        )

    eff_vision: Any = None
    eff_policy_mode: ImagePolicyMode | None = None
    images_processed_local = 0
    turns: list[tuple[str, str]] = []

    for idx, item in enumerate(raw_messages):
        if not isinstance(item, Mapping):
            raise SandboxBridgeError(
                f"messages[{idx}] must be an object.",
                http_status=400,
                error_type="invalid_request_error",
                error_code="invalid_message",
            )
        unknown_keys = set(item.keys()) - _OPENAI_ALLOWED_MSG_KEYS
        if unknown_keys:
            raise SandboxBridgeError(
                f"messages[{idx}] contains unsupported field(s).",
                http_status=400,
                error_type="invalid_request_error",
                error_code="invalid_message_field",
            )
        role = item.get("role")
        if not isinstance(role, str) or role.strip() not in _OPENAI_ALLOWED_ROLES:
            raise SandboxBridgeError(
                f"messages[{idx}].role is invalid.",
                http_status=400,
                error_type="invalid_request_error",
                error_code="invalid_role",
            )
        role_norm = role.strip()
        content = item.get("content")
        if isinstance(content, str):
            text_val = content
        elif content is None and (item.get("tool_calls") is not None or item.get("refusal") is not None):
            text_val = ""
        elif isinstance(content, list):
            parts: list[str] = []
            for b_idx, blk in enumerate(content):
                if not isinstance(blk, Mapping):
                    raise SandboxBridgeError(
                        f"messages[{idx}].content[{b_idx}] must be an object.",
                        http_status=400,
                        error_type="invalid_request_error",
                        error_code="invalid_content_block",
                    )
                btype = str(blk.get("type") or "").strip().lower()
                if btype in ("text", "input_text", "output_text"):
                    txt = blk.get("text")
                    if not isinstance(txt, str):
                        raise SandboxBridgeError(
                            f"messages[{idx}].content[{b_idx}].text must be a string.",
                            http_status=400,
                            error_type="invalid_request_error",
                            error_code="invalid_content_block",
                        )
                    parts.append(txt)
                elif btype in ("image_url", "input_image"):
                    img_field = blk.get("image_url")
                    if isinstance(img_field, Mapping):
                        url_val = img_field.get("url")
                    elif img_field is not None:
                        url_val = img_field
                    else:
                        url_val = blk.get("url")
                    try:
                        img_bytes, mime_type = parse_image_data_uri(url_val)
                    except ToolProtocolError as exc:
                        raise SandboxBridgeError(
                            str(exc),
                            http_status=exc.http_status if exc.http_status in (400, 413, 422) else 400,
                            error_type="invalid_request_error",
                            error_code=exc.error_code,
                        ) from exc

                    if eff_vision is None or eff_policy_mode is None:
                        eff_vision, eff_policy_mode = _resolve_safe_vision_reader(
                            vision_reader,
                            settings=settings,
                            proxy_image_policy_mode=proxy_image_policy_mode,
                        )
                    try:
                        res = eff_vision.read_image_bytes(
                            img_bytes,
                            declared_mime_type=mime_type,
                            session=airlock_session,
                            question="Describe this image accurately, preserving visible text and labels.",
                            policy_mode=eff_policy_mode,
                        )
                    except (VisionSecurityError, VisionReaderError) as exc:
                        raise SandboxBridgeError(
                            f"Local image processing failed closed (raw image bytes are never forwarded): {exc}",
                            http_status=503,
                            error_type="service_unavailable",
                            error_code="local_vision_unavailable",
                        ) from exc
                    if res.status in ("blocked", "error", "needs_confirmation", "raw_passthrough"):
                        raise SandboxBridgeError(
                            f"Local image processing blocked or failed ({res.status}): {res.error or 'raw image passthrough is disabled'}",
                            http_status=403 if res.status in ("blocked", "needs_confirmation", "raw_passthrough") else 503,
                            error_type="privacy_policy_error" if res.status in ("blocked", "needs_confirmation", "raw_passthrough") else "service_unavailable",
                            error_code="image_policy_blocked" if res.status in ("blocked", "needs_confirmation", "raw_passthrough") else "local_vision_unavailable",
                        )
                    images_processed_local += 1
                    desc = (res.masked_text or res.extracted_text or "").strip() or "(no readable text or visual details extracted)"
                    parts.append(f"[Attached image description (read locally): {desc}]")
                else:
                    raise SandboxBridgeError(
                        f"Unsupported content block type {btype!r} in messages[{idx}].content[{b_idx}].",
                        http_status=400,
                        error_type="invalid_request_error",
                        error_code="unsupported_content_block",
                    )
            text_val = "\n".join(p for p in parts if p)
        else:
            raise SandboxBridgeError(
                f"messages[{idx}].content must be a string or list of content blocks.",
                http_status=400,
                error_type="invalid_request_error",
                error_code="invalid_content",
            )
        turns.append((role_norm, text_val))

    return turns, images_processed_local


def _format_and_mask_conversation(
    turns: Sequence[tuple[str, str]],
    *,
    airlock_session: AirlockSession,
    settings: ControlCenterSettings,
    mirror_stores: Sequence[ProjectPseudonymStore] = (),
    source_roots: Sequence[str | Path] = (),
) -> tuple[str, dict[str, int], dict[str, int], list[LocalHiddenItem], int]:
    """Mask every conversation turn (2-pass cross-turn), enforce local-path/custom strip + leak guard."""
    real_rel_targets: dict[str, set[str]] = {}
    for store in mirror_stores:
        for real_rel, mir_rel in store.real_relpath_to_mirror_relpath.items():
            if real_rel and mir_rel and real_rel != mir_rel:
                real_rel_targets.setdefault(real_rel, set()).add(mir_rel)
    # Skip ambiguous bare relpaths when multiple mirrors map the same filename differently.
    relpath_replacements: list[tuple[str, str]] = [
        (real_rel, next(iter(mir_rels)))
        for real_rel, mir_rels in real_rel_targets.items()
        if len(mir_rels) == 1
    ]
    relpath_replacements.sort(key=lambda pair: len(pair[0]), reverse=True)

    source_root_variants: list[str] = []
    seen_src_variants: set[str] = set()
    for raw_sr in source_roots:
        sr_clean = str(Path(raw_sr)).rstrip("/")
        if not sr_clean or sr_clean == "/" or not sr_clean.startswith("/"):
            continue
        sr_real = os.path.realpath(sr_clean).rstrip("/")
        for cand in (sr_clean, sr_real):
            if not cand or cand == "/" or not cand.startswith("/"):
                continue
            for form in (
                cand,
                urllib.parse.quote(cand, safe="/"),
                urllib.parse.quote(cand, safe="/()"),
            ):
                if form and form not in seen_src_variants:
                    seen_src_variants.add(form)
                    source_root_variants.append(form)
    source_root_variants.sort(key=len, reverse=True)
    source_root_alt = "|".join(re.escape(v) for v in source_root_variants)
    source_root_quoted_pat: re.Pattern[str] | None = (
        re.compile(
            rf"(?P<q>[\"'`])((?:file://(?:localhost)?)?(?:{source_root_alt})"
            rf"(?:(?:/(?:(?!(?P=q))[^\r\n<>|])*)|(?:[:#?](?:(?!(?P=q))[^\r\n<>|])*))?)(?P=q)",
            re.IGNORECASE,
        )
        if source_root_variants
        else None
    )
    source_root_unquoted_pat: re.Pattern[str] | None = (
        re.compile(
            rf"(?<![A-Za-z0-9_.:/-])"
            rf"((?:file://(?:localhost)?)?(?:{source_root_alt})"
            rf"(?:(?:/(?:{_PATH_POSIX_SEG}(?:{_PATH_POSIX_SPACED_DIR_TAIL})?(?:/{_PATH_POSIX_SEG}(?:{_PATH_POSIX_SPACED_DIR_TAIL})?)*)?/?)"
            rf"(?:(?::\d+(?::\d+)?)|[#?][^\s\"'`<>()\[\]{{}},;|]*)?"
            rf"|(?:(?::\d+(?::\d+)?)|[#?][^\s\"'`<>()\[\]{{}},;|]*)"
            rf"|(?![A-Za-z0-9_-])))",
            re.IGNORECASE,
        )
        if source_root_variants
        else None
    )

    masked_sections: list[str] = []
    all_spans: list[EntitySpan] = []
    entities_masked_counts: dict[str, int] = {}
    permanently_removed_counts: dict[str, int] = {}
    hidden_items: list[LocalHiddenItem] = []
    custom_strip_hits = 0

    if settings.extra_system_prompt:
        turns_with_extra = [("system", f"User Privacy & Behavior Guidance:\n{settings.extra_system_prompt}")] + list(turns)
    else:
        turns_with_extra = list(turns)

    prepared_turns: list[tuple[str, str]] = []
    for role, raw_text in turns_with_extra:
        if not raw_text:
            continue
        prepared_text = raw_text
        for real_rel, mir_rel in relpath_replacements:
            if real_rel in prepared_text:
                prepared_text = prepared_text.replace(real_rel, mir_rel)
        # Redact mounted source roots FIRST (preserving full spaced/parenthesized roots and
        # non-standard POSIX roots like `/srv/vault/...` before generic `redact_local_paths`
        # could split on stop-words or parentheses), then redact all remaining local paths.
        lp_counts: dict[str, int] = {}
        if source_root_quoted_pat is not None:
            def _repl_quoted_sr(m: re.Match[str]) -> str:
                lp_counts["LOCAL_PATH"] = lp_counts.get("LOCAL_PATH", 0) + 1
                q = m.group("q")
                return f"{q}[LOCAL_PATH_REDACTED]{q}"

            prepared_text = source_root_quoted_pat.sub(_repl_quoted_sr, prepared_text)
        if source_root_unquoted_pat is not None:
            prepared_text = redact_unquoted_local_paths(
                prepared_text,
                source_root_unquoted_pat,
                lp_counts,
                extra_closers=True,
            )
        prepared_text = redact_local_paths(prepared_text, lp_counts, extra_closers=True)
        lp_total = lp_counts.get("LOCAL_PATH", 0)
        if lp_total > 0:
            permanently_removed_counts["LOCAL_PATH"] = (
                permanently_removed_counts.get("LOCAL_PATH", 0) + lp_total
            )
            hidden_items.append(
                LocalHiddenItem(
                    label="LOCAL_PATH",
                    original="[local_path_redacted]",
                    placeholder="[LOCAL_PATH_REDACTED]",
                    action="stripped",
                )
            )
        prepared_turns.append((role, prepared_text))

    # Pass 1 (multi-turn): register anchored entities across all turns into the shared vault
    # so later anchored entities propagate back to earlier unanchored mentions.
    if len(prepared_turns) > 1:
        for _role, prepared_text in prepared_turns:
            try:
                airlock_session.mask(prepared_text)
            except AirlockSecurityError as exc:
                raise SandboxBridgeSecurityError(
                    f"Blocked before cloud launch: {exc}",
                    http_status=403,
                    error_type="privacy_policy_error",
                    error_code="outbound_leak_blocked",
                ) from exc

    single_user_only = len(turns_with_extra) == 1 and turns_with_extra[0][0] == "user"
    for role, prepared_text in prepared_turns:
        try:
            res = airlock_session.mask(prepared_text)
        except AirlockSecurityError as exc:
            raise SandboxBridgeSecurityError(
                f"Blocked before cloud launch: {exc}",
                http_status=403,
                error_type="privacy_policy_error",
                error_code="outbound_leak_blocked",
            ) from exc
        masked_txt = res.masked_text
        if settings.custom_strip_terms:
            masked_txt, hits = apply_settings_custom_strip(
                masked_txt,
                settings.custom_strip_terms,
                protected_tokens=tuple(airlock_session.vault.mask_to_real.keys()),
            )
            custom_strip_hits += hits
            if hits:
                permanently_removed_counts["CUSTOM_STRIP"] = (
                    permanently_removed_counts.get("CUSTOM_STRIP", 0) + hits
                )
        for lbl, cnt in res.entity_counts.items():
            entities_masked_counts[lbl] = entities_masked_counts.get(lbl, 0) + int(cnt)
        for lbl, cnt in res.permanent_counts.items():
            permanently_removed_counts[lbl] = permanently_removed_counts.get(lbl, 0) + int(cnt)
        all_spans.extend(res.spans)

        r2m = airlock_session.vault.real_to_mask
        for sp in res.spans:
            norm_lbl = str(sp.label or "").strip().upper()
            is_perm = norm_lbl in _HARD_FLOOR_LABELS or sp.text not in r2m
            placeholder = r2m.get(sp.text, f"[{norm_lbl}_REDACTED]")
            orig_display = (
                mask_sensitive_fingerprint(norm_lbl, sp.text)
                if norm_lbl in SENSITIVE_FINGERPRINT_LABELS
                else sp.text
            )
            hidden_items.append(
                LocalHiddenItem(
                    label=norm_lbl,
                    original=orig_display,
                    placeholder=placeholder,
                    action="removed" if is_perm else "masked",
                )
            )

        if single_user_only:
            masked_sections.append(masked_txt)
        else:
            masked_sections.append(f"[{role.upper()}]\n{masked_txt}")

    masked_prompt = "\n\n".join(masked_sections).strip()
    if not masked_prompt:
        raise SandboxBridgeError(
            "Conversation contains no prompt text to process.",
            http_status=400,
            error_type="invalid_request_error",
            error_code="empty_prompt",
        )

    # Mandatory fail-closed outbound leak guard BEFORE any cloud subprocess is spawned.
    try:
        airlock_session.verify_no_outbound_leaks(masked_prompt, all_spans)
    except AirlockSecurityError as exc:
        raise SandboxBridgeSecurityError(
            f"Blocked before cloud launch: {exc}",
            http_status=403,
            error_type="privacy_policy_error",
            error_code="outbound_leak_blocked",
        ) from exc

    masked_folded = masked_prompt.casefold()
    if has_local_path(masked_prompt) or any(
        v.casefold() in masked_folded for v in source_root_variants
    ):
        raise SandboxBridgeSecurityError(
            "Blocked before cloud launch: local filesystem path survived masking.",
            http_status=403,
            error_type="privacy_policy_error",
            error_code="outbound_leak_blocked",
        )

    return (
        masked_prompt,
        entities_masked_counts,
        permanently_removed_counts,
        hidden_items,
        custom_strip_hits,
    )


# ---------------------------------------------------------------------------
# Per-CLI Artifact Builders & Argv Construction
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _PreparedCliTurn:
    cli: Literal["claude", "codex", "antigravity"]
    argv: tuple[str, ...]
    cwd: str
    env: dict[str, str]
    stdin_payload: bytes
    allowed_claude_tools: frozenset[str] = frozenset()
    allowed_antigravity_tools: frozenset[str] = frozenset()
    allowed_mirror_roots: tuple[str, ...] = ()
    allowed_agy_roots: tuple[str, ...] = ()


def _prepare_claude_turn(
    *,
    cli_binary: str,
    cli_model: str | None,
    effort: str | None,
    mounted_mirrors: Sequence[str],
    project_ids: Sequence[str],
    settings: ControlCenterSettings,
    settings_path: Path | None,
    mirrors_root: Path,
    proposals_dir: Path,
    audit_log_path: Path,
    session_dir: Path,
    home_dir: Path,
    base_env: Mapping[str, str],
    mcp_command: Sequence[str],
    mcp_env: Mapping[str, str],
    masked_prompt: str,
    python_executable: str,
) -> _PreparedCliTurn:
    resolved_mirrors = tuple(os.path.realpath(m) for m in mounted_mirrors)
    guard_file = session_dir / "mirror_guard.py"
    settings_file = session_dir / "settings.json"
    mcp_file = session_dir / "mcp.json"

    allow_edits = bool(settings.sandbox_allow_edits and project_ids)
    allow_exec = bool(settings.sandbox_allow_exec)
    boundary_prompt = build_boundary_prompt(
        cli="claude",
        projects=project_ids or ("ephemeral-workspace",),
        allow_edits=allow_edits,
        allow_exec=allow_exec,
        prefer_deterministic_tables=settings.sandbox_prefer_deterministic_tables,
    )

    claude_settings, claude_mcp, guard_src = build_claude_sandbox_artifacts(
        mounted_mirrors=resolved_mirrors,
        allow_edits=allow_edits,
        allow_exec=allow_exec,
        prefer_deterministic_tables=settings.sandbox_prefer_deterministic_tables,
        mirrors_root=mirrors_root,
        proposals_dir=proposals_dir,
        audit_log_path=audit_log_path,
        settings_path=settings_path,
        mcp_command=mcp_command,
        guard_script_path=guard_file,
        session_dir=session_dir,
        home_dir=home_dir,
        python_executable=python_executable,
        mcp_env=mcp_env,
    )

    atomic_write_nofollow(
        guard_file,
        guard_src.encode("utf-8"),
        file_mode=0o500,
        dir_mode=0o700,
        error_cls=SandboxBridgeSecurityError,
        label="mirror_guard.py",
    )
    atomic_write_nofollow(
        settings_file,
        (json.dumps(claude_settings, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
        file_mode=0o600,
        dir_mode=0o700,
        error_cls=SandboxBridgeSecurityError,
        label="claude settings.json",
    )
    atomic_write_nofollow(
        mcp_file,
        (json.dumps(claude_mcp, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
        file_mode=0o600,
        dir_mode=0o700,
        error_cls=SandboxBridgeSecurityError,
        label="claude mcp.json",
    )

    builtin_tools, allow_tools, disallowed = claude_tool_policy(
        allow_edits=allow_edits,
        allow_exec=allow_exec,
    )
    argv: list[str] = [
        cli_binary,
        "--print",
        "--output-format",
        "stream-json",
        "--verbose",
        "--include-partial-messages",
        "--strict-mcp-config",
        "--mcp-config",
        str(mcp_file),
        "--settings",
        str(settings_file),
        "--setting-sources",
        "",
        "--no-session-persistence",
        "--no-chrome",
        "--disable-slash-commands",
        "--permission-mode",
        "dontAsk",
        "--permission-prompts",
        "none",
        "--tools",
        ",".join(builtin_tools),
        "--disallowedTools",
        ",".join(disallowed),
    ]
    if len(resolved_mirrors) > 1:
        argv.append("--add-dir")
        argv.extend(resolved_mirrors[1:])
    argv.extend(["--append-system-prompt", boundary_prompt])
    if cli_model:
        argv.extend(["--model", cli_model])
    if effort:
        argv.extend(["--effort", effort])

    return _PreparedCliTurn(
        cli="claude",
        argv=tuple(argv),
        cwd=resolved_mirrors[0],
        env=build_sandbox_child_env(base_env, cli="claude"),
        stdin_payload=masked_prompt.encode("utf-8"),
        allowed_claude_tools=frozenset(allow_tools),
        allowed_mirror_roots=resolved_mirrors,
    )


def _prepare_codex_turn(
    *,
    cli_binary: str,
    cli_model: str | None,
    effort: str | None,
    mounted_mirrors: Sequence[str],
    project_ids: Sequence[str],
    settings: ControlCenterSettings,
    session_dir: Path,
    home_dir: Path,
    base_env: Mapping[str, str],
    mcp_command: Sequence[str],
    mcp_env: Mapping[str, str],
    masked_prompt: str,
) -> _PreparedCliTurn:
    resolved_mirrors = tuple(os.path.realpath(m) for m in mounted_mirrors)
    allow_edits = bool(settings.sandbox_allow_edits and project_ids)
    boundary_prompt = build_boundary_prompt(
        cli="codex",
        projects=project_ids or ("ephemeral-workspace",),
        allow_edits=allow_edits,
        allow_exec=bool(settings.sandbox_allow_exec),
        prefer_deterministic_tables=settings.sandbox_prefer_deterministic_tables,
    )
    codex_toml = build_codex_config_toml(
        mounted_mirrors=resolved_mirrors,
        allow_edits=allow_edits,
        prefer_deterministic_tables=settings.sandbox_prefer_deterministic_tables,
        mcp_command=mcp_command,
        boundary_prompt=boundary_prompt,
        effort=effort,
        mcp_env=mcp_env,
        approval_policy="never",
    )

    codex_home = session_dir / "codex_home"
    _ensure_dir_nofollow(codex_home, mode=0o700, label="codex_home")
    atomic_write_nofollow(
        codex_home / "config.toml",
        codex_toml.encode("utf-8"),
        file_mode=0o400,
        dir_mode=0o700,
        error_cls=SandboxBridgeSecurityError,
        label="codex config.toml",
    )
    try:
        copy_codex_auth_if_present(source_home=home_dir, dest_codex_home=codex_home)
    except SandboxCliSecurityError as exc:
        raise SandboxBridgeSecurityError(str(exc)) from exc

    isolated_home = session_dir / "empty_home"
    _ensure_dir_nofollow(isolated_home, mode=0o500, label="isolated home")

    argv: list[str] = [
        cli_binary,
        "--no-daemon",
        "exec",
        "--json",
        "--ephemeral",
        "--skip-git-repo-check",
        "--color",
        "never",
        "--strict-config",
        "-C",
        resolved_mirrors[0],
    ]
    for feat in CODEX_DISABLED_FEATURES:
        argv.extend(["--disable", feat])
    if cli_model:
        argv.extend(["-m", cli_model])
    argv.append("-")

    return _PreparedCliTurn(
        cli="codex",
        argv=tuple(argv),
        cwd=resolved_mirrors[0],
        env=build_sandbox_child_env(
            base_env,
            cli="codex",
            codex_home=codex_home,
            isolated_home=isolated_home,
        ),
        stdin_payload=masked_prompt.encode("utf-8"),
        allowed_mirror_roots=resolved_mirrors,
    )


def _read_antigravity_oauth_token_bytes(source_home: Path) -> bytes | None:
    """Safely read ONLY the Antigravity OAuth token file (`O_NOFOLLOW`, owner-verified), or None."""
    cur_uid = os.getuid() if hasattr(os, "getuid") else None

    def _try_read(token_path: Path) -> bytes | None:
        try:
            raw, st = read_regular_file_stat_nofollow(
                token_path,
                max_bytes=_MAX_AGY_OAUTH_TOKEN_BYTES,
                error_cls=SandboxBridgeSecurityError,
                label="antigravity-oauth-token",
            )
        except FileNotFoundError:
            return None
        except (OSError, SandboxBridgeSecurityError):
            return None
        if cur_uid is not None and st.st_uid != cur_uid:
            raise SandboxBridgeSecurityError(
                "Refusing to read antigravity-oauth-token not owned by current user.",
                http_status=500,
                error_type="server_error",
                error_code="invalid_antigravity_auth",
            )
        return raw if raw else None

    primary = source_home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"
    found = _try_read(primary)
    if found is not None:
        return found

    t3_providers = source_home / ".t3" / "userdata" / "providers" / "antigravity"
    try:
        reject_symlinks(t3_providers, error_cls=SandboxBridgeSecurityError, label="antigravity providers dir")
        pst = os.lstat(t3_providers)
    except (OSError, SandboxBridgeSecurityError):
        return None
    if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
        return None
    if cur_uid is not None and pst.st_uid != cur_uid:
        return None

    try:
        entries = sorted(os.listdir(t3_providers))
    except OSError:
        return None
    for name in entries:
        sub = t3_providers / name
        try:
            sst = os.lstat(sub)
        except OSError:
            continue
        if stat.S_ISLNK(sst.st_mode) or not stat.S_ISDIR(sst.st_mode):
            continue
        if cur_uid is not None and sst.st_uid != cur_uid:
            continue
        cand = sub / "antigravity-acp" / "antigravity-oauth-token"
        found = _try_read(cand)
        if found is not None:
            return found
    return None


def _copy_antigravity_oauth_token_if_present(
    *,
    source_home: Path,
    dest_agy_cli_dir: Path,
) -> bool:
    raw = _read_antigravity_oauth_token_bytes(source_home)
    if raw is None:
        return False
    atomic_write_nofollow(
        dest_agy_cli_dir / "antigravity-oauth-token",
        raw,
        file_mode=0o600,
        dir_mode=0o700,
        error_cls=SandboxBridgeSecurityError,
        label="antigravity-oauth-token",
    )
    return True


def _prepare_antigravity_turn(
    *,
    cli_binary: str,
    cli_model: str | None,
    effort: str | None,
    mounted_mirrors: Sequence[str],
    project_ids: Sequence[str],
    settings: ControlCenterSettings,
    session_dir: Path,
    home_dir: Path,
    base_env: Mapping[str, str],
    mcp_command: Sequence[str],
    mcp_env: Mapping[str, str],
    masked_prompt: str,
    python_executable: str,
) -> _PreparedCliTurn:
    resolved_mirrors = tuple(os.path.realpath(m) for m in mounted_mirrors)
    allow_edits = bool(settings.sandbox_allow_edits and project_ids)
    # Never allow shell exec on Antigravity read-only turns.
    allow_exec = bool(settings.sandbox_allow_exec and allow_edits)
    boundary_prompt = build_boundary_prompt(
        cli="claude",
        projects=project_ids or ("ephemeral-workspace",),
        allow_edits=allow_edits,
        allow_exec=allow_exec,
        prefer_deterministic_tables=settings.sandbox_prefer_deterministic_tables,
    )

    guard_file = session_dir / "mirror_guard.py"
    guard_src = render_antigravity_mirror_guard_script(
        allowed_roots=resolved_mirrors,
        allow_edits=allow_edits,
        allow_exec=allow_exec,
        prefer_deterministic_tables=settings.sandbox_prefer_deterministic_tables,
    )
    atomic_write_nofollow(
        guard_file,
        guard_src.encode("utf-8"),
        file_mode=0o500,
        dir_mode=0o700,
        error_cls=SandboxBridgeSecurityError,
        label="mirror_guard.py",
    )

    agy_workspace = session_dir / "agy_workspace"
    agents_dir = agy_workspace / ".agents"
    plugin_dir = agents_dir / "plugins" / "privacy-kit"
    rules_dir = plugin_dir / "rules"
    _ensure_dir_nofollow(agy_workspace, mode=0o700, label="agy_workspace")
    _ensure_dir_nofollow(rules_dir, mode=0o700, label="agy plugin rules")
    agy_workspace_real = os.path.realpath(str(agy_workspace))

    # Isolated ephemeral `HOME` (`0700`) inside `session_dir` so Antigravity NEVER inherits
    # global `~/.gemini/config/{mcp_config.json,hooks.json,plugins/}` or `~/.gemini/antigravity-cli/settings.json`.
    agy_home = session_dir / "agy_home"
    agy_cli_dir = agy_home / ".gemini" / "antigravity-cli"
    agy_cfg_dir = agy_home / ".gemini" / "config"
    _ensure_dir_nofollow(agy_home, mode=0o700, label="agy isolated home")
    _ensure_dir_nofollow(agy_cli_dir, mode=0o700, label="agy cli dir")
    _ensure_dir_nofollow(agy_cfg_dir, mode=0o700, label="agy config dir")
    _copy_antigravity_oauth_token_if_present(
        source_home=home_dir,
        dest_agy_cli_dir=agy_cli_dir,
    )

    # Trust ONLY the isolated `agy_workspace_real` — never mirrored repos passed via `--add-dir`,
    # so untrusted `.agents/` plugins/hooks inside mirrored repositories cannot be auto-trusted.
    trusted_workspaces = [agy_workspace_real]
    atomic_write_nofollow(
        agy_cli_dir / "settings.json",
        (json.dumps({"trustedWorkspaces": trusted_workspaces}, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
        file_mode=0o600,
        dir_mode=0o700,
        error_cls=SandboxBridgeSecurityError,
        label="agy isolated settings.json",
    )

    guard_cmd = f"{shlex.quote(python_executable)} {shlex.quote(str(guard_file))}"
    hooks_payload = {
        "privacy-kit-mirror-guard": {
            "PreToolUse": [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": guard_cmd,
                            "timeout": 15,
                        }
                    ],
                }
            ]
        }
    }
    plugin_payload = {"name": "privacy-kit"}
    mcp_server_entry: dict[str, Any] = {
        "command": mcp_command[0],
        "args": list(mcp_command[1:]),
    }
    if mcp_env:
        mcp_server_entry["env"] = {str(k): str(v) for k, v in mcp_env.items()}
    mcp_payload = {"mcpServers": {"privacy_shield": mcp_server_entry}}

    atomic_write_nofollow(
        agents_dir / "hooks.json",
        (json.dumps(hooks_payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
        file_mode=0o400,
        dir_mode=0o700,
        error_cls=SandboxBridgeSecurityError,
        label="agy hooks.json",
    )
    atomic_write_nofollow(
        plugin_dir / "plugin.json",
        (json.dumps(plugin_payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
        file_mode=0o400,
        dir_mode=0o700,
        error_cls=SandboxBridgeSecurityError,
        label="agy plugin.json",
    )
    atomic_write_nofollow(
        plugin_dir / "mcp_config.json",
        (json.dumps(mcp_payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
        file_mode=0o400,
        dir_mode=0o700,
        error_cls=SandboxBridgeSecurityError,
        label="agy mcp_config.json",
    )
    atomic_write_nofollow(
        rules_dir / "AGENTS.md",
        (f"# Privacy Shield Sandbox Rules\n\n{boundary_prompt}\n").encode("utf-8"),
        file_mode=0o400,
        dir_mode=0o700,
        error_cls=SandboxBridgeSecurityError,
        label="agy AGENTS.md",
    )

    # Lock `.agents/` hierarchy read-only (`0500`) after writing `0400` config files.
    for ro_dir in (rules_dir, plugin_dir, agents_dir / "plugins", agents_dir):
        _fchmod_dir_nofollow(ro_dir, 0o500, label="agy .agents dir")

    # Empirically verified against `antigravity 1.6.4` `permission_grant_store.go`:
    # accepted permission grant actions are `read_url`, `execute_url`, `download_url`,
    # `write_file`, `command`, and `mcp(<server>/<tool>)`. Built-in web/browser/subagent/
    # workflow/swarm tools are additionally blocked by BOTH `mirror_guard.py` PreToolUse
    # hook AND the stream-json `step_update` fail-closed monitor.
    agy_allow_grants: list[str] = []
    for tool_name in PRIVACY_MCP_TOOL_NAMES:
        agy_allow_grants.append(f"mcp(privacy-kit_privacy_shield/{tool_name})")
        agy_allow_grants.append(f"mcp(privacy-kit/{tool_name})")
        agy_allow_grants.append(f"mcp(privacy_shield/{tool_name})")

    agy_deny_grants: list[str] = [
        "read_url(*)",
        "execute_url(*)",
        "download_url(*)",
    ]
    if not allow_edits:
        agy_deny_grants.append("write_file(*)")
    if not allow_exec or not allow_edits:
        agy_deny_grants.append("command(*)")

    agy_settings_file = session_dir / "agy_settings.json"
    agy_settings_payload: dict[str, Any] = {
        "agentMode": "auto" if allow_edits else "plan",
        "toolPermission": "proceed-in-sandbox",
        "allowNonWorkspaceAccess": False,
        "enableTerminalSandbox": True,
        "disableSlashCommands": True,
        "trustedWorkspaces": trusted_workspaces,
        "permissions": {
            "allow": agy_allow_grants,
            "ask": [],
            "deny": agy_deny_grants,
        },
    }
    atomic_write_nofollow(
        agy_settings_file,
        (json.dumps(agy_settings_payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
        file_mode=0o400,
        dir_mode=0o700,
        error_cls=SandboxBridgeSecurityError,
        label="agy_settings.json",
    )

    argv: list[str] = [
        cli_binary,
        "--no-server",
        "--sandbox",
        "--disable-slash-commands",
        "--input-format",
        "stream-json",
        "--output-format",
        "stream-json",
    ]
    if cli_model:
        argv.extend(["--model", cli_model])
    if effort:
        argv.extend(["--effort", effort])
    argv.extend([
        "--print-timeout",
        f"{int(settings.sandbox_max_wall_seconds)}s",
        "--settings",
        str(agy_settings_file),
    ])
    for mirror_dir in resolved_mirrors:
        argv.extend(["--add-dir", mirror_dir])

    stdin_obj = {"event": "user", "message": {"content": masked_prompt}}
    stdin_bytes = (json.dumps(stdin_obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")

    allowed_agy_tools = (
        set(_ANTIGRAVITY_READ_TOOLS)
        | (set(_ANTIGRAVITY_EDIT_TOOLS) if allow_edits else set())
        | ({"run_command"} if allow_exec else set())
        | set(_ALLOWED_AGY_MCP_TOOL_NAMES)
    )

    return _PreparedCliTurn(
        cli="antigravity",
        argv=tuple(argv),
        cwd=agy_workspace_real,
        env=build_sandbox_child_env(base_env, cli="antigravity", isolated_home=agy_home),
        stdin_payload=stdin_bytes,
        allowed_antigravity_tools=frozenset(allowed_agy_tools),
        allowed_mirror_roots=resolved_mirrors,
        allowed_agy_roots=(agy_workspace_real, *resolved_mirrors),
    )


# ---------------------------------------------------------------------------
# Streaming NDJSON Event Parsers & Process Group Runner
# ---------------------------------------------------------------------------


def _path_within_roots(candidate: str, allowed_roots: Sequence[str]) -> bool:
    if not isinstance(candidate, str) or not candidate.strip():
        return False
    real_cand = os.path.realpath(candidate)
    for root in allowed_roots:
        real_root = os.path.realpath(root)
        if real_cand == real_root or real_cand.startswith(real_root + os.sep):
            return True
    return False


def _validate_claude_init_event(
    event: Mapping[str, Any],
    *,
    allowed_tools: frozenset[str],
    allowed_roots: Sequence[str],
) -> None:
    """Fail closed if Claude `system/init` violates sandbox, permissionMode, MCP, tool, or dir invariants."""
    if event.get("sandbox_enabled") is not True:
        raise SandboxBridgeSecurityError(
            "Claude sandbox init did not confirm sandbox_enabled=true; aborting fail-closed.",
            http_status=500,
            error_type="privacy_policy_error",
            error_code="sandbox_init_violation",
        )
    if event.get("permissionMode") != "dontAsk":
        raise SandboxBridgeSecurityError(
            "Claude sandbox init reported unexpected permissionMode; aborting fail-closed.",
            http_status=500,
            error_type="privacy_policy_error",
            error_code="sandbox_init_violation",
        )

    raw_tools = event.get("tools")
    if not isinstance(raw_tools, list):
        raise SandboxBridgeSecurityError(
            "Claude sandbox init missing tools list; aborting fail-closed.",
            http_status=500,
            error_type="privacy_policy_error",
            error_code="sandbox_init_violation",
        )
    for tool in raw_tools:
        if not isinstance(tool, str) or not tool.strip():
            raise SandboxBridgeSecurityError(
                "Claude sandbox init advertised invalid tool entry; aborting fail-closed.",
                http_status=500,
                error_type="privacy_policy_error",
                error_code="sandbox_init_violation",
            )
        tname = tool.strip()
        if tname not in allowed_tools:
            raise SandboxBridgeSecurityError(
                f"Claude sandbox init advertised unauthorized tool {tname!r}; aborting fail-closed.",
                http_status=500,
                error_type="privacy_policy_error",
                error_code="sandbox_init_violation",
            )

    if "mcp_servers" in event and event.get("mcp_servers") is not None:
        raw_servers = event.get("mcp_servers")
        if not isinstance(raw_servers, list):
            raise SandboxBridgeSecurityError(
                "Claude sandbox init reported malformed mcp_servers; aborting fail-closed.",
                http_status=500,
                error_type="privacy_policy_error",
                error_code="sandbox_init_violation",
            )
        for srv in raw_servers:
            srv_name = srv.get("name") if isinstance(srv, Mapping) else (srv if isinstance(srv, str) else None)
            if not isinstance(srv_name, str) or srv_name.strip() != "privacy_shield":
                raise SandboxBridgeSecurityError(
                    f"Claude sandbox init loaded unauthorized MCP server {srv_name!r}; aborting fail-closed.",
                    http_status=500,
                    error_type="privacy_policy_error",
                    error_code="sandbox_init_violation",
                )

    cwd_val = event.get("cwd")
    if allowed_roots:
        if not isinstance(cwd_val, str) or not cwd_val.strip() or not _path_within_roots(cwd_val, allowed_roots):
            raise SandboxBridgeSecurityError(
                "Claude sandbox init reported cwd outside mounted masked mirrors; aborting fail-closed.",
                http_status=500,
                error_type="privacy_policy_error",
                error_code="sandbox_init_violation",
            )
        if "original_cwd" in event and event.get("original_cwd") is not None:
            orig_cwd = event.get("original_cwd")
            if not isinstance(orig_cwd, str) or not orig_cwd.strip() or not _path_within_roots(orig_cwd, allowed_roots):
                raise SandboxBridgeSecurityError(
                    "Claude sandbox init reported original_cwd outside mounted masked mirrors; aborting fail-closed.",
                    http_status=500,
                    error_type="privacy_policy_error",
                    error_code="sandbox_init_violation",
                )

    for list_key in ("additional_directories", "additionalDirectories", "directories", "allowedDirectories"):
        if list_key not in event or event.get(list_key) is None:
            continue
        dlist = event.get(list_key)
        if not isinstance(dlist, list):
            raise SandboxBridgeSecurityError(
                f"Claude sandbox init reported malformed {list_key}; aborting fail-closed.",
                http_status=500,
                error_type="privacy_policy_error",
                error_code="sandbox_init_violation",
            )
        if allowed_roots:
            for item in dlist:
                if not isinstance(item, str) or not item.strip() or not _path_within_roots(item, allowed_roots):
                    raise SandboxBridgeSecurityError(
                        f"Claude sandbox init reported {list_key} entry outside mounted masked mirrors; aborting fail-closed.",
                        http_status=500,
                        error_type="privacy_policy_error",
                        error_code="sandbox_init_violation",
                    )


def _validate_antigravity_init_event(
    event: Mapping[str, Any],
    *,
    allowed_roots: Sequence[str],
) -> None:
    """Fail closed if Antigravity `init` violates permission_mode, cwd, or loaded MCP/tool invariants."""
    init_obj = event.get("init")
    if not isinstance(init_obj, Mapping):
        raise SandboxBridgeSecurityError(
            "Antigravity sandbox init payload missing 'init' object; aborting fail-closed.",
            http_status=500,
            error_type="privacy_policy_error",
            error_code="sandbox_init_violation",
        )
    if init_obj.get("permission_mode") != "proceed-in-sandbox":
        raise SandboxBridgeSecurityError(
            "Antigravity sandbox init did not confirm permission_mode='proceed-in-sandbox'; aborting fail-closed.",
            http_status=500,
            error_type="privacy_policy_error",
            error_code="sandbox_init_violation",
        )
    cwd_val = init_obj.get("cwd")
    if allowed_roots:
        if not isinstance(cwd_val, str) or not cwd_val.strip() or not _path_within_roots(cwd_val, allowed_roots):
            raise SandboxBridgeSecurityError(
                "Antigravity sandbox init reported cwd outside confined workspace/mirrors; aborting fail-closed.",
                http_status=500,
                error_type="privacy_policy_error",
                error_code="sandbox_init_violation",
            )
    raw_tools = init_obj.get("tools")
    if not isinstance(raw_tools, list):
        raise SandboxBridgeSecurityError(
            "Antigravity sandbox init missing tools list; aborting fail-closed.",
            http_status=500,
            error_type="privacy_policy_error",
            error_code="sandbox_init_violation",
        )
    for tool in raw_tools:
        if not isinstance(tool, str) or not tool.strip():
            raise SandboxBridgeSecurityError(
                "Antigravity sandbox init advertised invalid tool entry; aborting fail-closed.",
                http_status=500,
                error_type="privacy_policy_error",
                error_code="sandbox_init_violation",
            )
        tname = tool.strip()
        if tname not in _ANTIGRAVITY_KNOWN_BUILTIN_TOOLS and tname not in _ALLOWED_AGY_MCP_TOOL_NAMES:
            raise SandboxBridgeSecurityError(
                f"Antigravity sandbox init advertised unauthorized/global tool {tname!r}; aborting fail-closed.",
                http_status=500,
                error_type="privacy_policy_error",
                error_code="sandbox_init_violation",
            )
    if "mcp_servers" in init_obj and init_obj.get("mcp_servers") is not None:
        raw_servers = init_obj.get("mcp_servers")
        if not isinstance(raw_servers, list):
            raise SandboxBridgeSecurityError(
                "Antigravity sandbox init reported malformed mcp_servers; aborting fail-closed.",
                http_status=500,
                error_type="privacy_policy_error",
                error_code="sandbox_init_violation",
            )
        for srv in raw_servers:
            srv_name = srv.get("name") if isinstance(srv, Mapping) else (srv if isinstance(srv, str) else None)
            if not isinstance(srv_name, str) or srv_name.strip() not in _ALLOWED_AGY_MCP_SERVERS:
                raise SandboxBridgeSecurityError(
                    f"Antigravity sandbox init loaded unauthorized MCP server {srv_name!r}; aborting fail-closed.",
                    http_status=500,
                    error_type="privacy_policy_error",
                    error_code="sandbox_init_violation",
                )


def _validate_antigravity_tool_step(
    step_update: Mapping[str, Any],
    *,
    allowed_tools: frozenset[str],
) -> None:
    tool_info = step_update.get("tool_info")
    info_map = tool_info if isinstance(tool_info, Mapping) else {}
    tool_name = str(step_update.get("tool_name") or info_map.get("name") or "").strip()
    if not tool_name:
        raise SandboxBridgeSecurityError(
            "Antigravity sandbox executed unnamed tool step; aborting fail-closed.",
            http_status=500,
            error_type="privacy_policy_error",
            error_code="sandbox_tool_violation",
        )
    if tool_name == "call_mcp_tool":
        params = info_map.get("parameters")
        if not isinstance(params, Mapping):
            raise SandboxBridgeSecurityError(
                "Antigravity sandbox call_mcp_tool missing parameters; aborting fail-closed.",
                http_status=500,
                error_type="privacy_policy_error",
                error_code="sandbox_tool_violation",
            )
        srv = str(params.get("ServerName") or "").strip()
        mtool = str(params.get("ToolName") or "").strip()
        if srv in _ALLOWED_AGY_MCP_SERVERS and mtool in _ALLOWED_PRIVACY_MCP_SHORT_NAMES:
            return
        raise SandboxBridgeSecurityError(
            f"Antigravity sandbox called unauthorized MCP tool {srv!r}/{mtool!r}; aborting fail-closed.",
            http_status=500,
            error_type="privacy_policy_error",
            error_code="sandbox_tool_violation",
        )
    if tool_name not in allowed_tools:
        raise SandboxBridgeSecurityError(
            f"Antigravity sandbox attempted unauthorized tool {tool_name!r}; aborting fail-closed.",
            http_status=500,
            error_type="privacy_policy_error",
            error_code="sandbox_tool_violation",
        )


@dataclass
class _CliStreamState:
    init_validated: bool = False
    streamed_any_delta: bool = False
    codex_item_lengths: dict[str, int] = field(default_factory=dict)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    error_message: str | None = None
    error_is_transient: bool = False


def _extract_content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for blk in content:
            if isinstance(blk, Mapping):
                btype = str(blk.get("type") or "").strip().lower()
                if btype in ("text", "output_text", "") and isinstance(blk.get("text"), str):
                    parts.append(blk["text"])
            elif isinstance(blk, str):
                parts.append(blk)
        return "".join(parts)
    return ""


def _parse_cli_ndjson_event(
    cli: Literal["claude", "codex", "antigravity"],
    event: Mapping[str, Any],
    state: _CliStreamState,
    *,
    allowed_claude_tools: frozenset[str] = frozenset(),
    allowed_antigravity_tools: frozenset[str] = frozenset(),
    allowed_mirror_roots: Sequence[str] = (),
    allowed_agy_roots: Sequence[str] = (),
) -> str:
    """Parse one NDJSON stdout event and return any newly emitted raw assistant text delta."""
    etype = str(event.get("type") or "").strip().lower()
    ev_name = str(event.get("event") or "").strip().lower()

    if cli == "claude":
        if etype == "system" and str(event.get("subtype") or "").strip().lower() == "init":
            _validate_claude_init_event(
                event,
                allowed_tools=allowed_claude_tools,
                allowed_roots=allowed_mirror_roots,
            )
            state.init_validated = True
            return ""
        if etype == "error":
            err = event.get("error")
            state.error_message = str(err.get("message") if isinstance(err, Mapping) else err or "Claude CLI error")
            return ""
        if etype in ("stream_event", "content_block_delta", "assistant", "result") and not state.init_validated:
            raise SandboxBridgeSecurityError(
                "Claude sandbox emitted output before validated system/init event; aborting fail-closed.",
                http_status=500,
                error_type="privacy_policy_error",
                error_code="sandbox_init_violation",
            )
        if etype == "stream_event":
            inner = event.get("event")
            if isinstance(inner, Mapping):
                return _parse_cli_ndjson_event(
                    "claude",
                    inner,
                    state,
                    allowed_claude_tools=allowed_claude_tools,
                    allowed_mirror_roots=allowed_mirror_roots,
                )
            return ""
        if etype == "content_block_delta":
            delta = event.get("delta")
            if isinstance(delta, Mapping) and delta.get("type") == "text_delta":
                txt = delta.get("text")
                if isinstance(txt, str) and txt:
                    state.streamed_any_delta = True
                    return txt
            return ""
        if etype == "assistant":
            if not state.streamed_any_delta:
                msg = event.get("message")
                if isinstance(msg, Mapping):
                    txt = _extract_content_text(msg.get("content"))
                    if txt:
                        state.streamed_any_delta = True
                        return txt
            return ""
        if etype == "result":
            usage = event.get("usage")
            if isinstance(usage, Mapping):
                state.prompt_tokens = int(usage.get("input_tokens") or usage.get("prompt_tokens") or state.prompt_tokens)
                state.completion_tokens = int(
                    usage.get("output_tokens") or usage.get("completion_tokens") or state.completion_tokens
                )
            if event.get("is_error") and not state.streamed_any_delta:
                state.error_message = str(event.get("result") or event.get("error") or "Claude CLI error")
                return ""
            if not state.streamed_any_delta and isinstance(event.get("result"), str) and event["result"]:
                state.streamed_any_delta = True
                return event["result"]
            return ""
        return ""

    if cli == "codex":
        if etype in ("item.delta", "agent_message.delta"):
            delta = event.get("delta")
            if isinstance(delta, str) and delta:
                state.streamed_any_delta = True
                return delta
            if isinstance(delta, Mapping) and isinstance(delta.get("text"), str) and delta["text"]:
                state.streamed_any_delta = True
                return delta["text"]
            return ""
        if etype in ("item.updated", "item.completed"):
            item = event.get("item")
            if isinstance(item, Mapping):
                itype = str(item.get("type") or "").strip().lower()
                if itype in ("agent_message", "assistant_message", "message"):
                    full_txt = item.get("text")
                    if not isinstance(full_txt, str):
                        full_txt = _extract_content_text(item.get("content"))
                    if isinstance(full_txt, str) and full_txt:
                        item_id = str(item.get("id") or "default")
                        prev_len = state.codex_item_lengths.get(item_id, 0)
                        if len(full_txt) > prev_len:
                            chunk = full_txt[prev_len:]
                            state.codex_item_lengths[item_id] = len(full_txt)
                            state.streamed_any_delta = True
                            return chunk
            return ""
        if etype == "turn.completed":
            usage = event.get("usage")
            if isinstance(usage, Mapping):
                state.prompt_tokens = int(usage.get("input_tokens") or state.prompt_tokens)
                state.completion_tokens = int(usage.get("output_tokens") or state.completion_tokens)
            # Clear transient reconnect notices when the turn recovered and completed cleanly.
            if state.error_is_transient:
                state.error_message = None
                state.error_is_transient = False
            return ""
        if etype in ("turn.failed", "error"):
            err = event.get("error")
            msg = str(
                err.get("message") if isinstance(err, Mapping) else (event.get("message") or err or "Codex CLI error")
            )
            state.error_message = msg
            state.error_is_transient = (etype == "error") and ("reconnecting" in msg.lower())
            return ""
        return ""

    # Real Antigravity 1.6.4 `stream-json` wire format (`init`, `step_update`, `result`, `error`)
    if ev_name == "init":
        _validate_antigravity_init_event(
            event,
            allowed_roots=allowed_agy_roots or allowed_mirror_roots,
        )
        state.init_validated = True
        return ""

    if ev_name == "error" or etype == "error":
        err = event.get("error")
        state.error_message = str(
            err.get("message") if isinstance(err, Mapping) else (event.get("message") or err or "Antigravity CLI error")
        )
        return ""

    if ev_name in ("step_update", "result") and not state.init_validated:
        raise SandboxBridgeSecurityError(
            "Antigravity sandbox emitted output before validated init event; aborting fail-closed.",
            http_status=500,
            error_type="privacy_policy_error",
            error_code="sandbox_init_violation",
        )

    if ev_name == "step_update":
        su = event.get("step_update")
        if not isinstance(su, Mapping):
            return ""
        if su.get("subagent_info"):
            raise SandboxBridgeSecurityError(
                "Antigravity sandbox attempted subagent execution; aborting fail-closed.",
                http_status=500,
                error_type="privacy_policy_error",
                error_code="sandbox_tool_violation",
            )
        step_type = str(su.get("step_type") or "").strip().lower()
        if step_type == "tool":
            _validate_antigravity_tool_step(
                su,
                allowed_tools=allowed_antigravity_tools,
            )
            return ""
        if step_type == "agent_response":
            usage = su.get("usage")
            if isinstance(usage, Mapping):
                state.prompt_tokens = int(usage.get("input_tokens") or usage.get("prompt_tokens") or state.prompt_tokens)
                state.completion_tokens = int(
                    usage.get("output_tokens") or usage.get("completion_tokens") or state.completion_tokens
                )
            td = su.get("text_delta")
            if isinstance(td, str) and td:
                state.streamed_any_delta = True
                return td
        return ""

    if ev_name == "result":
        res_obj = event.get("result")
        if not isinstance(res_obj, Mapping):
            return ""
        usage = res_obj.get("usage")
        if isinstance(usage, Mapping):
            state.prompt_tokens = int(usage.get("input_tokens") or usage.get("prompt_tokens") or state.prompt_tokens)
            state.completion_tokens = int(
                usage.get("output_tokens") or usage.get("completion_tokens") or state.completion_tokens
            )
        status = str(res_obj.get("status") or "").strip().upper()
        err = res_obj.get("error")
        if status == "ERROR" or err:
            state.error_message = str(
                err.get("message") if isinstance(err, Mapping) else (err or "Antigravity CLI returned ERROR status")
            )
            return ""
        if not state.streamed_any_delta:
            fallback_txt = res_obj.get("response")
            if isinstance(fallback_txt, str) and fallback_txt:
                state.streamed_any_delta = True
                return fallback_txt
    return ""


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Terminate and kill a `start_new_session=True` subprocess group safely."""
    if proc.poll() is not None:
        return
    pid = getattr(proc, "pid", None)
    try:
        if isinstance(pid, int) and pid > 0 and hasattr(os, "killpg"):
            os.killpg(pid, signal.SIGTERM)
        else:
            proc.terminate()
    except OSError:
        pass
    try:
        proc.wait(timeout=1.5)
        return
    except (subprocess.TimeoutExpired, OSError):
        pass
    try:
        if isinstance(pid, int) and pid > 0 and hasattr(os, "killpg"):
            os.killpg(pid, signal.SIGKILL)
        else:
            proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=2.0)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _run_streaming_cli_subprocess(
    prepared: _PreparedCliTurn,
    *,
    rehydrator: StreamingTextRehydrator,
    max_wall_seconds: float,
    on_text_delta: Callable[[str], None] | None = None,
    collect_full_text: bool = True,
    popen_fn: Callable[..., Any] | None = None,
) -> tuple[str, int, int]:
    """Run the sandboxed CLI, stream rehydrated assistant text deltas, and enforce wall timeout."""
    launcher = popen_fn or subprocess.Popen
    proc: Any = launcher(
        list(prepared.argv),
        cwd=prepared.cwd,
        env=dict(prepared.env),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        shell=False,
    )

    stderr_chunks: list[bytes] = []
    stderr_total = 0

    def _drain_stderr() -> None:
        nonlocal stderr_total
        pipe = getattr(proc, "stderr", None)
        if pipe is None:
            return
        try:
            while True:
                chunk = pipe.read(4096)
                if not chunk:
                    break
                if stderr_total < _MAX_STDERR_BYTES:
                    keep = chunk[: _MAX_STDERR_BYTES - stderr_total]
                    stderr_chunks.append(keep)
                    stderr_total += len(keep)
        except OSError:
            pass

    def _feed_stdin() -> None:
        pipe = getattr(proc, "stdin", None)
        if pipe is None:
            return
        try:
            view = memoryview(prepared.stdin_payload)
            offset = 0
            total = len(view)
            while offset < total:
                chunk = view[offset : offset + _STDIN_FEED_CHUNK_BYTES]
                pipe.write(chunk)
                offset += len(chunk)
            pipe.flush()
        except (BrokenPipeError, OSError, ValueError):
            pass
        finally:
            try:
                pipe.close()
            except OSError:
                pass

    stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
    stderr_thread.start()
    stdin_thread = threading.Thread(target=_feed_stdin, daemon=True)
    stdin_thread.start()

    state = _CliStreamState()
    marker_defanger = _StreamingProposalMarkerDefanger()
    emitted_parts: list[str] = []
    deadline = time.monotonic() + float(max_wall_seconds)

    def _emit_raw_delta(raw_delta: str) -> None:
        if not raw_delta:
            return
        rehydrated = rehydrator.feed(raw_delta)
        if rehydrated:
            safe_text = marker_defanger.feed(rehydrated)
            if safe_text:
                if collect_full_text:
                    emitted_parts.append(safe_text)
                if on_text_delta is not None:
                    on_text_delta(safe_text)

    def _process_line(raw_line: bytes) -> None:
        line = raw_line.strip()
        if not line:
            return
        try:
            decoded = line.decode("utf-8", errors="replace")
            obj = json.loads(decoded)
        except ValueError:
            return
        if not isinstance(obj, Mapping):
            return
        delta = _parse_cli_ndjson_event(
            prepared.cli,
            obj,
            state,
            allowed_claude_tools=prepared.allowed_claude_tools,
            allowed_antigravity_tools=prepared.allowed_antigravity_tools,
            allowed_mirror_roots=prepared.allowed_mirror_roots,
            allowed_agy_roots=prepared.allowed_agy_roots,
        )
        if delta:
            _emit_raw_delta(delta)

    try:
        stdout_pipe = proc.stdout
        if stdout_pipe is not None:
            has_fileno = False
            try:
                stdout_fd = stdout_pipe.fileno()
                has_fileno = isinstance(stdout_fd, int) and stdout_fd >= 0
            except (AttributeError, OSError, ValueError):
                has_fileno = False

            if has_fileno:
                sel = selectors.DefaultSelector()
                sel.register(stdout_fd, selectors.EVENT_READ)
                buf = bytearray()
                try:
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0.0:
                            raise SandboxBridgeError(
                                f"Sandboxed {prepared.cli} CLI exceeded wall-clock timeout ({int(max_wall_seconds)}s).",
                                http_status=504,
                                error_type="timeout_error",
                                error_code="sandbox_timeout",
                            )
                        events = sel.select(timeout=min(0.25, remaining))
                        if not events:
                            if proc.poll() is not None and not sel.select(timeout=0):
                                break
                            continue
                        chunk = os.read(stdout_fd, 65536)
                        if not chunk:
                            break
                        buf.extend(chunk)
                        if len(buf) > _MAX_SSE_EVENT_LINE_BYTES:
                            raise SandboxBridgeError(
                                "Sandboxed CLI emitted an oversized output line.",
                                http_status=502,
                                error_type="upstream_error",
                                error_code="sandbox_output_too_large",
                            )
                        while True:
                            nl = buf.find(b"\n")
                            if nl == -1:
                                break
                            raw_line = bytes(buf[:nl])
                            del buf[: nl + 1]
                            _process_line(raw_line)
                    if buf:
                        _process_line(bytes(buf))
                finally:
                    sel.close()
            else:
                # Supports in-memory mock pipes (e.g. io.BytesIO) in unit tests with bounded line reads.
                while True:
                    raw_line = stdout_pipe.readline(_MAX_SSE_EVENT_LINE_BYTES + 1)
                    if not raw_line:
                        break
                    if len(raw_line) > _MAX_SSE_EVENT_LINE_BYTES:
                        raise SandboxBridgeError(
                            "Sandboxed CLI emitted an oversized output line.",
                            http_status=502,
                            error_type="upstream_error",
                            error_code="sandbox_output_too_large",
                        )
                    if time.monotonic() >= deadline:
                        raise SandboxBridgeError(
                            f"Sandboxed {prepared.cli} CLI exceeded wall-clock timeout ({int(max_wall_seconds)}s).",
                            http_status=504,
                            error_type="timeout_error",
                            error_code="sandbox_timeout",
                        )
                    _process_line(raw_line)

        remaining_wait = max(0.1, deadline - time.monotonic())
        try:
            rc = int(proc.wait(timeout=remaining_wait))
        except subprocess.TimeoutExpired as exc:
            raise SandboxBridgeError(
                f"Sandboxed {prepared.cli} CLI exceeded wall-clock timeout ({int(max_wall_seconds)}s).",
                http_status=504,
                error_type="timeout_error",
                error_code="sandbox_timeout",
            ) from exc

        stdin_thread.join(timeout=1.0)
        stderr_thread.join(timeout=1.0)

        if state.error_message:
            raise SandboxBridgeError(
                f"Sandboxed {prepared.cli} CLI error: {sanitize_audit_text(state.error_message, max_length=200)}",
                http_status=502,
                error_type="upstream_error",
                error_code="sandbox_cli_error",
            )

        if rc != 0:
            stderr_preview = sanitize_audit_text(
                b"".join(stderr_chunks).decode("utf-8", errors="replace"),
                max_length=200,
            )
            detail = f": {stderr_preview}" if stderr_preview else ""
            raise SandboxBridgeError(
                f"Sandboxed {prepared.cli} CLI exited with code {rc}{detail}",
                http_status=502,
                error_type="upstream_error",
                error_code="sandbox_cli_failed",
            )

        if prepared.cli in ("claude", "antigravity") and not state.init_validated:
            raise SandboxBridgeSecurityError(
                f"Sandboxed {prepared.cli} CLI exited without emitting a validated init event; aborting fail-closed.",
                http_status=500,
                error_type="privacy_policy_error",
                error_code="sandbox_init_violation",
            )

        final_tail = rehydrator.finish()
        safe_tail = (marker_defanger.feed(final_tail) if final_tail else "") + marker_defanger.finish()
        if safe_tail:
            if collect_full_text:
                emitted_parts.append(safe_tail)
            if on_text_delta is not None:
                on_text_delta(safe_tail)

        return ("".join(emitted_parts) if collect_full_text else ""), state.prompt_tokens, state.completion_tokens
    except BaseException:
        rehydrator.abort()
        _kill_process_group(proc)
        raise
    finally:
        if proc.poll() is None:
            _kill_process_group(proc)
        for pipe in (getattr(proc, "stdin", None), getattr(proc, "stdout", None), getattr(proc, "stderr", None)):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass
        stdin_thread.join(timeout=0.5)
        stderr_thread.join(timeout=0.5)


# ---------------------------------------------------------------------------
# Telemetry Helper
# ---------------------------------------------------------------------------


def _record_bridge_telemetry(
    *,
    audit_ledger: AuditLedger | None,
    shield_event_log: LocalShieldEventLog | None,
    request_id: str,
    trace_id: str,
    model_id: str,
    cli: str,
    outcome: str,
    verdict: str,
    bytes_outbound: int,
    latency_ms: float,
    entities_masked_counts: Mapping[str, int],
    permanently_removed_counts: Mapping[str, int],
    hidden_items: Sequence[LocalHiddenItem],
    images_processed_local: int,
    leak_guard_passed: bool,
    error_code: str | None = None,
    proposal_id: str | None = None,
    warnings: Sequence[str] = (),
    tee_subagent_used: bool = False,
    tee_files_count: int = 0,
) -> None:
    reversibly_masked = sum(int(v) for v in entities_masked_counts.values())
    permanently_removed = sum(int(v) for v in permanently_removed_counts.values())
    items_protected = reversibly_masked + permanently_removed

    merged_counts: dict[str, int] = {k: int(v) for k, v in entities_masked_counts.items()}
    for k, v in permanently_removed_counts.items():
        merged_counts[k] = merged_counts.get(k, 0) + int(v)

    tier = (
        Tier.TIER_1_LOCAL
        if (cli == "host_proposal" or outcome != "ok")
        else Tier.TIER_3A_AIRLOCK
    )
    if cli == "host_proposal":
        reason_text = (
            "Host handled staged proposal chat command locally (0 cloud bytes)."
            if outcome == "ok"
            else f"Host staged proposal chat command stopped ({error_code or outcome})."
        )
        leaves_summary = "Zero bytes left this machine; staged proposal command handled locally."
    elif cli == "tee":
        reason_text = (
            "Routed request through Private Cloud AI (TEE) enclave."
            if outcome == "ok"
            else f"Private Cloud AI (TEE) enclave request stopped ({error_code or outcome})."
        )
        leaves_summary = (
            "Zero bytes left this machine; blocked before Private Cloud AI (TEE) dispatch."
            if bytes_outbound <= 0
            else f"Sent {bytes_outbound} byte(s) to Private Cloud AI (TEE) enclave (Tier-0 secrets redacted)."
        )
    else:
        reason_text = (
            f"Sandboxed {cli} CLI turn completed."
            if outcome == "ok"
            else f"Sandboxed {cli} CLI turn stopped ({error_code or outcome})."
        )
        leaves_summary = (
            "Zero bytes left this machine; blocked before sandbox launch."
            if bytes_outbound <= 0
            else f"Sent {bytes_outbound} masked byte(s) to sandboxed {cli} CLI."
        )
    decision = RoutingDecision(
        tier=tier,
        preset=Preset.LOCAL if cli == "host_proposal" else Preset.SAFE_FRONTIER,
        reason=reason_text,
        leaves_machine_summary=leaves_summary,
        fallback_policy="none",
        estimated_max_cost_usd=0.0,
        detected_sensitivity=SensitivityLevel.HIGH if items_protected > 0 else SensitivityLevel.MEDIUM,
        selected_model=model_id,
    )

    if audit_ledger is not None:
        provider_id = f"sandbox-{cli}"
        summary = format_leaves_machine_summary(
            decision,
            bytes_outbound=bytes_outbound,
            provider_ids=(provider_id,),
            entities_masked_counts=merged_counts,
            status=outcome,
        )
        call_meta: dict[str, Any] = {
            "provider_id": provider_id,
            "model": model_id,
            "tier": tier.value,
            "bytes_outbound": bytes_outbound,
            "verdict": verdict,
            "items_protected": items_protected,
            "reversibly_masked": reversibly_masked,
            "permanently_removed": permanently_removed,
        }
        if proposal_id:
            call_meta["staged_proposal_id"] = proposal_id
        if tee_subagent_used:
            call_meta["tee_subagent_used"] = True
            call_meta["tee_files_count"] = max(0, int(tee_files_count))
        elif cli == "tee":
            call_meta["tee_files_count"] = max(0, int(tee_files_count))
        rec = build_audit_record(
            request_id=request_id,
            trace_id=trace_id,
            routing=decision,
            outcome=outcome,
            pipeline_name="sandbox_bridge_v1",
            egress_bytes=bytes_outbound,
            reserved_max_cost_usd=0.0,
            settled_cost_usd=0.0,
            latency_ms=latency_ms,
            entities_masked_counts=merged_counts,
            provider_calls_metadata=(call_meta,),
            warnings=tuple(warnings),
            leak_guard_passed=leak_guard_passed,
        )
        audit_ledger.record(
            rec,
            provider_ids=(provider_id,),
            error_code=error_code,
            leaves_machine_summary=summary,
            images_processed_local=images_processed_local,
        )

    if shield_event_log is not None:
        if cli == "host_proposal":
            ev_summary = (
                "Handled staged proposal command locally (0 cloud bytes)"
                if outcome == "ok"
                else f"Staged proposal command stopped ({error_code or outcome}); 0 cloud bytes"
            )
        elif cli == "tee":
            ev_summary = (
                "Routed request through Private Cloud AI (TEE) enclave"
                if outcome == "ok"
                else f"Private Cloud AI (TEE) enclave request stopped ({error_code or outcome}); 0 bytes sent"
            )
        elif outcome == "ok":
            ev_summary = (
                f"Sandboxed {cli} protected {items_protected} item(s) "
                f"({reversibly_masked} masked, {permanently_removed} removed)"
                if items_protected > 0
                else f"Sandboxed {cli} turn completed cleanly"
            )
        else:
            ev_summary = f"Sandboxed {cli} turn blocked ({error_code or outcome}); 0 bytes sent"
        shield_event_log.record(
            product="sandbox",
            summary=ev_summary,
            model=model_id,
            bytes_outbound=bytes_outbound,
            hidden_items=tuple(hidden_items),
            event_id=trace_id,
            images_processed_local=images_processed_local,
        )


# ---------------------------------------------------------------------------
# Host-Intercepted Chat Proposal Commands (`apply`, `apply force`, `discard`)
# ---------------------------------------------------------------------------

_CHAT_PROPOSAL_ID_RE = re.compile(r"\Aprop_[A-Za-z0-9_-]{1,64}\Z")
_THREAD_PROPOSAL_MARKER_RE = re.compile(
    r"(?m)^Review & Apply(?:: staged \d+ file\(s\) as | (?:blocked|stopped|conflict) for )`(prop_[A-Za-z0-9_-]{1,64})`"
)
_LINE_BREAK_SPLIT_RE = re.compile(r"(\r\n|[\r\n\x0b\x0c\x1c-\x1e\x85\u2028\u2029])")
_LINE_BREAK_CHARS: frozenset[str] = frozenset("\r\n\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029")
_UNTRUSTED_REVIEW_APPLY_LINE_RE = re.compile(
    r"(?i)\A([ \t]*)Review[ \t]*&[ \t]*Apply(?=[ \t]*(?::|\(|(?:blocked|stopped|conflict)\b))"
)
_UNTRUSTED_REVIEW_APPLY_INLINE_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])Review[ \t]*&[ \t]*Apply"
    r"(?=(?:[ \t]*(?::[ \t]*staged\b|\([ \t]*(?:blocked|stopped|conflict)\b)|[ \t]+(?:blocked|stopped|conflict)[ \t]+for\b))"
)
_UNTRUSTED_SEALED_COMMENT_MARKER_RE = re.compile(
    r"(?i)<!--[ \t]*PRIVACY_SHIELD_SEALED_TEE_(START|END)[ \t]*-->"
)
_UNTRUSTED_SEALED_INCOMPLETE_COMMENT_TAIL_RE = re.compile(
    r"(?i)<!--[ \t]*PRIVACY_SHIELD_SEALED_TEE_(?:START|END)[ \t]*(?:--?)?\Z"
)
_UNTRUSTED_SEALED_BARE_MARKER_RE = re.compile(
    r"(?i)PRIVACY_SHIELD_SEALED_TEE_(START|END)"
)
_UNTRUSTED_SEALED_CLOUD_HEADING_RE = re.compile(
    r"(?i)(?<!#)#+[ \t]+(?:🔒[ \t]*)?Private[ \t]+Cloud[ \t]+AI[ \t]+\([ \t]*Sealed\b"
)
_UNTRUSTED_SEALED_HOST_REVIEW_HEADING_RE = re.compile(
    r"(?i)(?<!#)#+[ \t]+(?:🔒[ \t]*)?Private[ \t]+Host[ \t]+Review[ \t]+Details\b"
)
_UNTRUSTED_SEALED_CLOUD_CONT_HASH0_RE = re.compile(
    r"(?i)\A([ \t]+(?:🔒[ \t]*)?)Private[ \t]+Cloud[ \t]+AI[ \t]+\([ \t]*Sealed\b"
)
_UNTRUSTED_SEALED_HOST_CONT_HASH0_RE = re.compile(
    r"(?i)\A([ \t]+(?:🔒[ \t]*)?)Private[ \t]+Host[ \t]+Review[ \t]+Details\b"
)
_UNTRUSTED_SEALED_CLOUD_CONT_HASH_RE = re.compile(
    r"(?i)\A([ \t]*(?:🔒[ \t]*)?)Private[ \t]+Cloud[ \t]+AI[ \t]+\([ \t]*Sealed\b"
)
_UNTRUSTED_SEALED_HOST_CONT_HASH_RE = re.compile(
    r"(?i)\A([ \t]*(?:🔒[ \t]*)?)Private[ \t]+Host[ \t]+Review[ \t]+Details\b"
)
_UNTRUSTED_SEALED_CLOUD_CONT_LOCK_RE = re.compile(
    r"(?i)\A([ \t]*)Private[ \t]+Cloud[ \t]+AI[ \t]+\([ \t]*Sealed\b"
)
_UNTRUSTED_SEALED_HOST_CONT_LOCK_RE = re.compile(
    r"(?i)\A([ \t]*)Private[ \t]+Host[ \t]+Review[ \t]+Details\b"
)
_UNTRUSTED_SEALED_CLOUD_CONT_PCA_RE = re.compile(
    r"(?i)\A([ \t]*)\([ \t]*Sealed\b"
)
_UNTRUSTED_SEALED_LEGACY_OPEN_RE = re.compile(
    r"(?i)\*\*(?:🔒[ \t]*)?Private[ \t]+Cloud[ \t]+AI[ \t]+\("
)
_UNTRUSTED_SEALED_LEGACY_CLOSE_TAIL_RE = re.compile(
    r"\)\*\*(?=[ \t]*·[ \t]*\*)"
)
_UNTRUSTED_SEALED_LEGACY_DOT_CONT_RE = re.compile(
    r"\A([ \t]*)·(?=[ \t]*\*)"
)
_UNTRUSTED_SEALED_LEGACY_STAR_CONT_RE = re.compile(
    r"\A([ \t]*)\*"
)
_DEFANG_REPLACEMENT = "[model-emitted] Review and Apply"
_DEFANG_SEALED_CLOUD_REPLACEMENT = "[model-emitted] Private Cloud AI (untrusted sealed"
_DEFANG_SEALED_HOST_REVIEW_REPLACEMENT = "[model-emitted] Host Review Details"
_MAX_DEFANG_HOLDBACK_CHARS = 256
_SEALED_CLOUD_HEADING_TOKENS: tuple[tuple[str, bool], ...] = (
    ("private", False),
    ("cloud", True),
    ("ai", True),
    ("(", True),
    ("sealed", False),
)
_SEALED_HOST_REVIEW_HEADING_TOKENS: tuple[tuple[str, bool], ...] = (
    ("private", False),
    ("host", True),
    ("review", True),
    ("details", True),
)
_SEALED_PCA_CONT_TOKENS: tuple[tuple[str, bool], ...] = (
    ("(", False),
    ("sealed", False),
)
_SEALED_LEGACY_OPEN_TOKENS: tuple[tuple[str, bool], ...] = (
    ("private", False),
    ("cloud", True),
    ("ai", True),
    ("(", True),
)
_SEALED_MARKER_LOWER_TARGETS: tuple[str, ...] = (
    "privacy_shield_sealed_tee_start",
    "privacy_shield_sealed_tee_end",
)


def _replace_sealed_marker_match(match: re.Match[str]) -> str:
    return f"[SEALED_TEE_{match.group(1).upper()}_ESCAPED]"


def _rfind_line_break(text: str) -> int:
    """Return the index of the last Unicode/ASCII line-break character in `text`, or `-1`."""
    for idx in range(len(text) - 1, -1, -1):
        if text[idx] in _LINE_BREAK_CHARS:
            return idx
    return -1


def _defang_legacy_direct_headers(line: str) -> str:
    """Neutralize spoofed legacy `**Private Cloud AI (...)** · *...*` headers in strictly O(N) time."""
    if "**" not in line or "·" not in line:
        return line
    parts: list[str] = []
    pos = 0
    n = len(line)
    changed = False
    while pos < n:
        m = _UNTRUSTED_SEALED_LEGACY_OPEN_RE.search(line, pos)
        if m is None:
            parts.append(line[pos:])
            break
        close_paren = line.find(")", m.end())
        if close_paren == -1:
            parts.append(line[pos:])
            break
        if close_paren > m.end() and line[close_paren : close_paren + 3] == ")**":
            q = close_paren + 3
            while q < n and line[q] in (" ", "\t"):
                q += 1
            if q < n and line[q] == "·":
                r = q + 1
                while r < n and line[r] in (" ", "\t"):
                    r += 1
                if r < n and line[r] == "*":
                    parts.append(line[pos : m.start()])
                    parts.append("[model-emitted] Private Cloud AI (")
                    parts.append(line[m.end() : close_paren])
                    parts.append(")")
                    pos = close_paren + 3
                    changed = True
                    continue
        parts.append(line[pos : close_paren + 1])
        pos = close_paren + 1
    return "".join(parts) if changed else line


def _defang_untrusted_line(
    line: str,
    *,
    at_line_start: bool = True,
    is_complete_line: bool = True,
    defang_sealed_headings: bool = True,
    heading_state: str = "none",
    legacy_state: str = "none",
) -> str:
    """Neutralize untrusted proposal & sealed-section markers on a single line (no line breaks)."""
    if not line:
        return ""
    out = line

    # 1. Defang untrusted `Review & Apply` markers.
    if "&" in out:
        if at_line_start:
            out = _UNTRUSTED_REVIEW_APPLY_LINE_RE.sub(rf"\1{_DEFANG_REPLACEMENT}", out)
        out = _UNTRUSTED_REVIEW_APPLY_INLINE_RE.sub(_DEFANG_REPLACEMENT, out)

    # 2. Defang untrusted `SEALED_TEE_START_MARKER` / `SEALED_TEE_END_MARKER` (comment and bare forms).
    if "privacy_shield_sealed_tee_" in out.lower():
        out = _UNTRUSTED_SEALED_COMMENT_MARKER_RE.sub(_replace_sealed_marker_match, out)
        if "privacy_shield_sealed_tee_" in out.lower():
            if is_complete_line:
                out = _UNTRUSTED_SEALED_BARE_MARKER_RE.sub(_replace_sealed_marker_match, out)
            else:
                tail_m = (
                    _UNTRUSTED_SEALED_INCOMPLETE_COMMENT_TAIL_RE.search(out)
                    if "<!--" in out
                    else None
                )
                if tail_m is not None and (len(out) - tail_m.start()) <= _MAX_DEFANG_HOLDBACK_CHARS:
                    prefix_defanged = _UNTRUSTED_SEALED_BARE_MARKER_RE.sub(
                        _replace_sealed_marker_match, out[: tail_m.start()]
                    )
                    out = prefix_defanged + out[tail_m.start() :]
                else:
                    out = _UNTRUSTED_SEALED_BARE_MARKER_RE.sub(_replace_sealed_marker_match, out)

    # 3. Defang spoofed visible sealed headings & legacy direct headers (parity with `strip_sealed_tee_sections`).
    if defang_sealed_headings:
        if heading_state == "hash":
            out = _UNTRUSTED_SEALED_CLOUD_CONT_HASH0_RE.sub(
                rf"\1{_DEFANG_SEALED_CLOUD_REPLACEMENT}", out
            )
            out = _UNTRUSTED_SEALED_HOST_CONT_HASH0_RE.sub(
                rf"\1{_DEFANG_SEALED_HOST_REVIEW_REPLACEMENT}", out
            )
        elif heading_state == "hash_ws":
            out = _UNTRUSTED_SEALED_CLOUD_CONT_HASH_RE.sub(
                rf"\1{_DEFANG_SEALED_CLOUD_REPLACEMENT}", out
            )
            out = _UNTRUSTED_SEALED_HOST_CONT_HASH_RE.sub(
                rf"\1{_DEFANG_SEALED_HOST_REVIEW_REPLACEMENT}", out
            )
        elif heading_state in ("hash_lock", "hash_lock_ws"):
            out = _UNTRUSTED_SEALED_CLOUD_CONT_LOCK_RE.sub(
                rf"\1{_DEFANG_SEALED_CLOUD_REPLACEMENT}", out
            )
            out = _UNTRUSTED_SEALED_HOST_CONT_LOCK_RE.sub(
                rf"\1{_DEFANG_SEALED_HOST_REVIEW_REPLACEMENT}", out
            )
        elif heading_state == "hash_pca_ws":
            out = _UNTRUSTED_SEALED_CLOUD_CONT_PCA_RE.sub(r"\1(untrusted sealed", out)

        if "#" in out and "private" in out.lower():
            out = _UNTRUSTED_SEALED_CLOUD_HEADING_RE.sub(_DEFANG_SEALED_CLOUD_REPLACEMENT, out)
            out = _UNTRUSTED_SEALED_HOST_REVIEW_HEADING_RE.sub(_DEFANG_SEALED_HOST_REVIEW_REPLACEMENT, out)

        if legacy_state == "in_paren":
            close_paren = out.find(")")
            if close_paren != -1 and _UNTRUSTED_SEALED_LEGACY_CLOSE_TAIL_RE.match(out, close_paren):
                out = out[:close_paren] + ") [model-emitted]" + out[close_paren + 3 :]
        elif legacy_state == "after_bold":
            out = _UNTRUSTED_SEALED_LEGACY_DOT_CONT_RE.sub(r"\1-", out)
        elif legacy_state == "after_dot":
            out = _UNTRUSTED_SEALED_LEGACY_STAR_CONT_RE.sub(r"\1[model-emitted] ", out)

        out = _defang_legacy_direct_headers(out)

    return out


def _defang_untrusted_proposal_markers(
    text: str,
    *,
    at_line_start: bool = True,
    is_complete_line: bool = True,
    defang_sealed_headings: bool = True,
    heading_state: str = "none",
    legacy_state: str = "none",
) -> str:
    """Neutralize untrusted model-emitted `Review & Apply` and sealed-section markers.

    Handles `\n`, `\r\n`, bare `\r`, `\u2028`, `\u2029`, and other Unicode line breaks
    in strictly linear O(N) time while preserving exact line break delimiters.
    """
    if not text:
        return ""
    parts = _LINE_BREAK_SPLIT_RE.split(text)
    last_idx = len(parts) - 1
    out_parts: list[str] = []
    for idx, seg in enumerate(parts):
        if idx % 2 == 1:
            out_parts.append(seg)
            continue
        is_first = idx == 0
        out_parts.append(
            _defang_untrusted_line(
                seg,
                at_line_start=at_line_start if is_first else True,
                is_complete_line=is_complete_line if idx == last_idx else True,
                defang_sealed_headings=defang_sealed_headings,
                heading_state=heading_state if is_first else "none",
                legacy_state=legacy_state if is_first else "none",
            )
        )
    return "".join(out_parts)


def _is_ws_separated_prefix(
    text_low: str,
    tokens: tuple[tuple[str, bool], ...],
    start: int = 0,
) -> bool:
    """Return True iff `text_low[start:]` (already lowercased) is a prefix of `tokens`."""
    n = len(text_low)
    if start >= n:
        return True
    p = start
    for idx, (lit, req_ws) in enumerate(tokens):
        if idx > 0:
            ws_start = p
            while p < n and text_low[p] in (" ", "\t"):
                p += 1
            if p == n:
                return (p > ws_start) if req_ws else True
            if req_ws and p == ws_start:
                return False
        rem_len = n - p
        if rem_len < len(lit):
            return lit.startswith(text_low[p:])
        if not text_low.startswith(lit, p):
            return False
        p += len(lit)
        if p == n:
            return True
    return False


def _is_prefix_of_sealed_heading_body(text_low: str, start: int = 0) -> bool:
    """Return True iff `text_low[start:]` can still complete a spoofed sealed visible heading."""
    return _is_ws_separated_prefix(
        text_low, _SEALED_CLOUD_HEADING_TOKENS, start
    ) or _is_ws_separated_prefix(text_low, _SEALED_HOST_REVIEW_HEADING_TOKENS, start)


def _heading_body_holdback_pos(
    tail: str,
    tail_low: str,
    p: int,
    *,
    full_hold_from: int,
) -> int | None:
    """Return earliest holdback index for a sealed-heading body starting at `p`, or `None`."""
    n = len(tail)
    if p == n:
        return full_hold_from if (n - full_hold_from) <= _MAX_DEFANG_HOLDBACK_CHARS else None
    if not _is_prefix_of_sealed_heading_body(tail_low, p):
        return None
    if (n - full_hold_from) <= _MAX_DEFANG_HOLDBACK_CHARS:
        return full_hold_from
    if (n - p) <= _MAX_DEFANG_HOLDBACK_CHARS:
        return p
    if tail_low.startswith("private cloud ai", p):
        q = p + len("private cloud ai")
        if q < n and tail[q] in (" ", "\t"):
            while q < n and tail[q] in (" ", "\t"):
                q += 1
            if q < n and (n - q) <= _MAX_DEFANG_HOLDBACK_CHARS and _is_ws_separated_prefix(
                tail_low, _SEALED_PCA_CONT_TOKENS, q
            ):
                return q
    return None


def _is_legacy_close_tail_prefix(rem: str) -> bool:
    """Return True iff `rem` (starting at `)`) can still complete `)** [ws] · [ws] *`."""
    if not rem or rem[0] != ")":
        return False
    if len(rem) < 3:
        return ")**".startswith(rem)
    if not rem.startswith(")**"):
        return False
    p = 3
    n = len(rem)
    while p < n and rem[p] in (" ", "\t"):
        p += 1
    if p == n:
        return True
    if rem[p] != "·":
        return False
    p += 1
    while p < n and rem[p] in (" ", "\t"):
        p += 1
    return p == n


def _advance_heading_state(state: str, text: str) -> str:
    """Update O(1) streaming heading-prefix state across a flushed line fragment."""
    if not text:
        return state
    i = 0
    n = len(text)
    low = text.lower()
    while i < n:
        ch = text[i]
        if ch == "#":
            while i < n and text[i] == "#":
                i += 1
            state = "hash"
            continue
        if ch in (" ", "\t"):
            while i < n and text[i] in (" ", "\t"):
                i += 1
            if state == "hash":
                state = "hash_ws"
            elif state == "hash_lock":
                state = "hash_lock_ws"
            elif state in ("hash_ws", "hash_lock_ws", "hash_pca_ws"):
                pass
            else:
                state = "none"
            continue
        if ch == "🔒":
            state = "hash_lock" if state == "hash_ws" else "none"
            i += 1
            continue
        if state in ("hash_ws", "hash_lock", "hash_lock_ws") and low.startswith("private cloud ai", i):
            j = i + len("private cloud ai")
            if j < n and text[j] in (" ", "\t"):
                while j < n and text[j] in (" ", "\t"):
                    j += 1
                state = "hash_pca_ws"
                i = j
                continue
        state = "none"
        i += 1
    return state


def _advance_legacy_state(state: str, text: str) -> str:
    """Update O(1) streaming legacy direct-header state across a flushed line fragment."""
    if not text:
        return state
    pos = 0
    n = len(text)
    while pos < n:
        if state == "none":
            m = _UNTRUSTED_SEALED_LEGACY_OPEN_RE.search(text, pos)
            if m is None:
                return "none"
            state = "in_paren"
            pos = m.end()
        elif state == "in_paren":
            close_paren = text.find(")", pos)
            if close_paren == -1:
                return "in_paren"
            if text[close_paren : close_paren + 3] == ")**":
                state = "after_bold"
                pos = close_paren + 3
            else:
                state = "none"
                pos = close_paren + 1
        elif state == "after_bold":
            while pos < n and text[pos] in (" ", "\t"):
                pos += 1
            if pos == n:
                return "after_bold"
            if text[pos] == "·":
                state = "after_dot"
                pos += 1
            else:
                state = "none"
        elif state == "after_dot":
            while pos < n and text[pos] in (" ", "\t"):
                pos += 1
            if pos == n:
                return "after_dot"
            state = "none"
    return state


def _potential_marker_prefix_start(
    tail: str,
    *,
    at_line_start: bool,
    heading_state: str = "none",
    legacy_state: str = "none",
) -> int:
    """Return the earliest index in a single incomplete line that could still complete a marker."""
    if not tail:
        return 0
    n = len(tail)
    earliest = n
    first_non_ws = 0
    while first_non_ws < n and tail[first_non_ws] in (" ", "\t"):
        first_non_ws += 1
    if at_line_start and first_non_ws == n:
        earliest = min(earliest, 0 if n <= _MAX_DEFANG_HOLDBACK_CHARS else max(0, n - _MAX_DEFANG_HOLDBACK_CHARS))

    tail_low = tail.lower()
    keywords = ("blocked", "stopped", "conflict")
    tail_win = max(0, n - _MAX_DEFANG_HOLDBACK_CHARS)
    last_early_paren = tail.rfind(")", 0, tail_win)
    first_win_paren = tail.find(")", tail_win)
    first_win_paren_is_legacy_prefix: bool | None = None

    # Continuation holdback when a heading or legacy direct header prefix was already flushed earlier on this line.
    if heading_state != "none":
        p = 0
        if heading_state in ("hash", "hash_ws"):
            while p < n and tail[p] in (" ", "\t"):
                p += 1
            if heading_state == "hash_ws" or p > 0:
                if p < n and tail[p] == "🔒":
                    p += 1
                    while p < n and tail[p] in (" ", "\t"):
                        p += 1
                hb = _heading_body_holdback_pos(tail, tail_low, p, full_hold_from=0)
                if hb is not None:
                    earliest = min(earliest, hb)
        elif heading_state in ("hash_lock", "hash_lock_ws"):
            while p < n and tail[p] in (" ", "\t"):
                p += 1
            hb = _heading_body_holdback_pos(tail, tail_low, p, full_hold_from=0)
            if hb is not None:
                earliest = min(earliest, hb)
        elif heading_state == "hash_pca_ws":
            while p < n and tail[p] in (" ", "\t"):
                p += 1
            if p == n:
                if n <= _MAX_DEFANG_HOLDBACK_CHARS:
                    earliest = 0
            elif _is_ws_separated_prefix(tail_low, _SEALED_PCA_CONT_TOKENS, p):
                if n <= _MAX_DEFANG_HOLDBACK_CHARS:
                    earliest = 0
                elif (n - p) <= _MAX_DEFANG_HOLDBACK_CHARS:
                    earliest = min(earliest, p)

    if legacy_state == "in_paren":
        close_paren = tail.find(")")
        if close_paren != -1 and (n - close_paren) <= _MAX_DEFANG_HOLDBACK_CHARS:
            if _is_legacy_close_tail_prefix(tail[close_paren:]):
                earliest = min(earliest, close_paren)
    elif legacy_state == "after_bold":
        p = 0
        while p < n and tail[p] in (" ", "\t"):
            p += 1
        if p == n:
            if n <= _MAX_DEFANG_HOLDBACK_CHARS:
                earliest = 0
        elif tail[p] == "·":
            q = p + 1
            while q < n and tail[q] in (" ", "\t"):
                q += 1
            if q == n:
                if n <= _MAX_DEFANG_HOLDBACK_CHARS:
                    earliest = 0
                elif (n - p) <= _MAX_DEFANG_HOLDBACK_CHARS:
                    earliest = min(earliest, p)
    elif legacy_state == "after_dot":
        p = 0
        while p < n and tail[p] in (" ", "\t"):
            p += 1
        if p == n and n <= _MAX_DEFANG_HOLDBACK_CHARS:
            earliest = 0

    for idx in range(n):
        if idx >= earliest:
            break
        ch = tail[idx]
        ch_low = tail_low[idx]

        # 1. `Review & Apply` prefix check.
        if ch_low == "r":
            if idx == 0 or not (tail_low[idx - 1].isalnum() or tail_low[idx - 1] == "_"):
                is_line_leading = at_line_start and idx == first_non_ws
                hold_from = 0 if is_line_leading else idx
                if hold_from < earliest and (n - hold_from) <= _MAX_DEFANG_HOLDBACK_CHARS:
                    sub = tail_low[idx:]
                    if len(sub) < 6:
                        if "review".startswith(sub):
                            earliest = min(earliest, hold_from)
                    elif sub.startswith("review"):
                        p = 6
                        while p < len(sub) and sub[p] in (" ", "\t"):
                            p += 1
                        if p == len(sub):
                            earliest = min(earliest, hold_from)
                        elif sub[p] == "&":
                            p += 1
                            while p < len(sub) and sub[p] in (" ", "\t"):
                                p += 1
                            if p == len(sub):
                                earliest = min(earliest, hold_from)
                            else:
                                rem = sub[p:]
                                if len(rem) < 5:
                                    if "apply".startswith(rem):
                                        earliest = min(earliest, hold_from)
                                elif rem.startswith("apply"):
                                    p += 5
                                    ws_after_apply = p
                                    while p < len(sub) and sub[p] in (" ", "\t"):
                                        p += 1
                                    if p == len(sub):
                                        earliest = min(earliest, hold_from)
                                    else:
                                        rest = sub[p:]
                                        if is_line_leading:
                                            if any(kw.startswith(rest) for kw in keywords):
                                                earliest = min(earliest, hold_from)
                                        elif rest.startswith(":"):
                                            after_colon = rest[1:].lstrip(" \t")
                                            if "staged".startswith(after_colon):
                                                earliest = min(earliest, hold_from)
                                        elif rest.startswith("("):
                                            after_paren = rest[1:].lstrip(" \t")
                                            if any(kw.startswith(after_paren) for kw in keywords):
                                                earliest = min(earliest, hold_from)
                                        elif p > ws_after_apply:
                                            if any(kw.startswith(rest) for kw in keywords):
                                                earliest = min(earliest, hold_from)
                                            else:
                                                for kw in keywords:
                                                    if rest.startswith(kw):
                                                        r2 = rest[len(kw) :]
                                                        if r2 and r2[0] in (" ", "\t"):
                                                            if "for".startswith(r2.lstrip(" \t")):
                                                                earliest = min(earliest, hold_from)
                                                                break

        # 2. Sealed TEE HTML comment marker prefix (`<!-- PRIVACY_SHIELD_SEALED_TEE_(START|END) -->`).
        elif ch == "<":
            if (n - idx) <= _MAX_DEFANG_HOLDBACK_CHARS:
                sub = tail_low[idx:]
                if len(sub) < 4:
                    if "<!--".startswith(sub):
                        earliest = min(earliest, idx)
                elif sub.startswith("<!--"):
                    p = 4
                    while p < len(sub) and sub[p] in (" ", "\t"):
                        p += 1
                    if p == len(sub):
                        earliest = min(earliest, idx)
                    else:
                        rem = sub[p:]
                        if any(target.startswith(rem) for target in _SEALED_MARKER_LOWER_TARGETS):
                            earliest = min(earliest, idx)
                        else:
                            for target in _SEALED_MARKER_LOWER_TARGETS:
                                if rem.startswith(target):
                                    after = rem[len(target) :].lstrip(" \t")
                                    if after in ("", "-", "--"):
                                        earliest = min(earliest, idx)
                                    break

        # 3. Bare `PRIVACY_SHIELD_SEALED_TEE_(START|END)` prefix.
        elif ch_low == "p":
            if (n - idx) <= _MAX_DEFANG_HOLDBACK_CHARS:
                sub = tail_low[idx:]
                if any(target.startswith(sub) for target in _SEALED_MARKER_LOWER_TARGETS):
                    earliest = min(earliest, idx)

        # 4. Spoofed visible sealed heading prefix (`#+ [ws] [🔒 [ws]] Private Cloud AI (Sealed / Private Host Review Details`).
        elif ch == "#":
            if idx == 0 or tail[idx - 1] != "#":
                p = idx
                while p < n and tail[p] == "#":
                    p += 1
                if p == n:
                    if (n - idx) <= _MAX_DEFANG_HOLDBACK_CHARS:
                        earliest = min(earliest, idx)
                elif tail[p] in (" ", "\t"):
                    while p < n and tail[p] in (" ", "\t"):
                        p += 1
                    if p < n and tail[p] == "🔒":
                        p += 1
                        while p < n and tail[p] in (" ", "\t"):
                            p += 1
                    hb = _heading_body_holdback_pos(tail, tail_low, p, full_hold_from=idx)
                    if hb is not None:
                        earliest = min(earliest, hb)

        # 5. Spoofed legacy direct header prefix (`**Private Cloud AI (...)** · *`).
        elif ch == "*":
            if idx == 0 or tail[idx - 1] != "*":
                if idx + 1 == n:
                    earliest = min(earliest, idx)
                elif tail[idx + 1] == "*":
                    p = idx + 2
                    if p == n:
                        if (n - idx) <= _MAX_DEFANG_HOLDBACK_CHARS:
                            earliest = min(earliest, idx)
                    else:
                        if tail[p] == "🔒":
                            p += 1
                            while p < n and tail[p] in (" ", "\t"):
                                p += 1
                        if p == n:
                            if (n - idx) <= _MAX_DEFANG_HOLDBACK_CHARS:
                                earliest = min(earliest, idx)
                        else:
                            if idx >= tail_win and _is_ws_separated_prefix(
                                tail_low, _SEALED_LEGACY_OPEN_TOKENS, p
                            ):
                                earliest = min(earliest, idx)
                            elif tail_low[p] == "p":
                                open_m = _UNTRUSTED_SEALED_LEGACY_OPEN_RE.match(tail, idx)
                                if open_m is not None:
                                    if idx >= tail_win:
                                        close_paren = tail.find(")", open_m.end())
                                        if close_paren == -1:
                                            earliest = min(earliest, idx)
                                        elif close_paren > open_m.end() and _is_legacy_close_tail_prefix(
                                            tail[close_paren:]
                                        ):
                                            earliest = min(earliest, idx)
                                    elif open_m.end() > last_early_paren and first_win_paren > open_m.end():
                                        if first_win_paren_is_legacy_prefix is None:
                                            first_win_paren_is_legacy_prefix = _is_legacy_close_tail_prefix(
                                                tail[first_win_paren:]
                                            )
                                        if first_win_paren_is_legacy_prefix:
                                            earliest = min(earliest, first_win_paren)

    return earliest


class _StreamingProposalMarkerDefanger:
    """Streaming-safe O(N) defanger for untrusted `Review & Apply` and sealed-section markers."""

    def __init__(self) -> None:
        self._buf: str = ""
        self._at_line_start: bool = True
        self._heading_state: str = "none"
        self._legacy_state: str = "none"

    def feed(self, chunk: str) -> str:
        if not chunk:
            return ""
        self._buf += chunk
        emitted: list[str] = []

        last_lb = _rfind_line_break(self._buf)
        if last_lb != -1:
            complete = self._buf[: last_lb + 1]
            self._buf = self._buf[last_lb + 1 :]
            emitted.append(
                _defang_untrusted_proposal_markers(
                    complete,
                    at_line_start=self._at_line_start,
                    is_complete_line=True,
                    heading_state=self._heading_state,
                    legacy_state=self._legacy_state,
                )
            )
            self._at_line_start = True
            self._heading_state = "none"
            self._legacy_state = "none"

        if self._buf:
            self._buf = _defang_untrusted_line(
                self._buf,
                at_line_start=self._at_line_start,
                is_complete_line=False,
                heading_state=self._heading_state,
                legacy_state=self._legacy_state,
            )
            cut = _potential_marker_prefix_start(
                self._buf,
                at_line_start=self._at_line_start,
                heading_state=self._heading_state,
                legacy_state=self._legacy_state,
            )
            if cut > 0:
                flushed = self._buf[:cut]
                emitted.append(flushed)
                self._heading_state = _advance_heading_state(self._heading_state, flushed)
                self._legacy_state = _advance_legacy_state(self._legacy_state, flushed)
                self._buf = self._buf[cut:]
                self._at_line_start = False

        return "".join(emitted)

    def finish(self) -> str:
        if not self._buf:
            return ""
        out = _defang_untrusted_line(
            self._buf,
            at_line_start=self._at_line_start,
            is_complete_line=True,
            heading_state=self._heading_state,
            legacy_state=self._legacy_state,
        )
        self._buf = ""
        self._at_line_start = True
        self._heading_state = "none"
        self._legacy_state = "none"
        return out


def _scan_fenced_code_blocks(
    text: str,
    *,
    collect_outside: bool,
) -> tuple[str, tuple[str, int, int] | None]:
    """Scan Markdown fenced code blocks (backticks and tildes) in strictly linear O(N) time.

    Returns `(outside_text, unclosed_fence)` where `unclosed_fence` is
    `(fence_char, fence_len, fence_open_pos)` if `text` ends inside an unclosed fence, else `None`.
    """
    if not text:
        return "", None
    kept: list[str] = []
    in_fence_char: str | None = None
    in_fence_len = 0
    in_fence_open_pos = -1
    offset = 0

    for raw_line in text.splitlines(keepends=True):
        line_start = offset
        offset += len(raw_line)
        if raw_line.endswith("\r\n"):
            line = raw_line[:-2]
        elif raw_line and raw_line[-1] in _LINE_BREAK_CHARS:
            line = raw_line[:-1]
        else:
            line = raw_line

        stripped = line.lstrip(" \t")
        if in_fence_char is None:
            if stripped and stripped[0] in ("`", "~"):
                ch = stripped[0]
                count = 0
                while count < len(stripped) and stripped[count] == ch:
                    count += 1
                if count >= 3:
                    rest = stripped[count:]
                    # Backtick info strings cannot contain backticks (excludes inline ```code```).
                    if ch == "`" and "`" in rest:
                        if collect_outside:
                            kept.append(line)
                    else:
                        in_fence_char = ch
                        in_fence_len = count
                        in_fence_open_pos = line_start + (len(line) - len(stripped))
                    continue
            if collect_outside:
                kept.append(line)
        else:
            if stripped and stripped[0] == in_fence_char:
                count = 0
                while count < len(stripped) and stripped[count] == in_fence_char:
                    count += 1
                if count >= in_fence_len and stripped[count:].strip(" \t") == "":
                    in_fence_char = None
                    in_fence_len = 0
                    in_fence_open_pos = -1
            # Skip opening, body, and closing lines of fenced blocks.

    unclosed = (
        (in_fence_char, in_fence_len, in_fence_open_pos)
        if in_fence_char is not None
        else None
    )
    return ("\n".join(kept) if collect_outside else ""), unclosed


def _find_unclosed_code_fence_with_pos(text: str) -> tuple[str, int, int] | None:
    """Return `(fence_char, fence_len, fence_open_pos)` if `text` ends inside an unclosed fence."""
    _, unclosed = _scan_fenced_code_blocks(text, collect_outside=False)
    return unclosed


def _find_unclosed_code_fence(text: str) -> tuple[str, int] | None:
    """Return `(fence_char, fence_len)` if `text` ends inside an unclosed Markdown code fence."""
    unclosed = _find_unclosed_code_fence_with_pos(text)
    if unclosed is None:
        return None
    return unclosed[0], unclosed[1]


def _strip_html_comments_linear(text: str) -> tuple[str, bool]:
    """Strip closed HTML comments in strictly O(N) time and report any unclosed comment.

    Matches `re.sub(r"<!--[\\s\\S]*?-->", "", text)` semantics with zero O(N^2) backtracking.
    """
    if not text or "<!--" not in text:
        return text, False
    parts: list[str] = []
    pos = 0
    while True:
        open_pos = text.find("<!--", pos)
        if open_pos == -1:
            parts.append(text[pos:])
            return "".join(parts), False
        close_pos = text.find("-->", open_pos + 4)
        if close_pos == -1:
            parts.append(text[pos:])
            return "".join(parts), True
        parts.append(text[pos:open_pos])
        pos = close_pos + 3


def _closing_suffix_for_unclosed_delimiters(text: str) -> str:
    """Return closing delimiters for unclosed HTML comments/fences in both raw and comment-stripped views."""
    suffix_parts: list[str] = []
    stripped_text, has_unclosed_comment = _strip_html_comments_linear(text)
    if has_unclosed_comment:
        suffix_parts.append("\n-->")
        closed_text = text + "\n-->"
        stripped_text, _ = _strip_html_comments_linear(closed_text)
    else:
        closed_text = text

    _, stripped_has_unclosed_comment = _strip_html_comments_linear(stripped_text)
    if stripped_has_unclosed_comment:
        suffix_parts.append("\n-->")
        closed_text = closed_text + "\n-->"
        stripped_text = stripped_text + "\n-->"

    raw_fence = _find_unclosed_code_fence(closed_text)
    stripped_fence = _find_unclosed_code_fence(stripped_text)

    if raw_fence is not None and stripped_fence is not None:
        if raw_fence[0] == stripped_fence[0]:
            suffix_parts.append("\n" + (raw_fence[0] * max(raw_fence[1], stripped_fence[1])))
        else:
            raw_close = raw_fence[0] * raw_fence[1]
            stripped_close = stripped_fence[0] * stripped_fence[1]
            suffix_parts.append(
                f"\n<!--\n{raw_close}\n-->\n{stripped_close}\n<!--\n{stripped_close}\n-->"
            )
    elif raw_fence is not None:
        raw_close = raw_fence[0] * raw_fence[1]
        suffix_parts.append(f"\n<!--\n{raw_close}\n-->")
    elif stripped_fence is not None:
        stripped_close = stripped_fence[0] * stripped_fence[1]
        suffix_parts.append(f"\n{stripped_close}\n<!--\n{stripped_close}\n-->")

    return "".join(suffix_parts)


def _strip_fenced_code_blocks(text: str) -> str:
    """Remove Markdown fenced code blocks (backticks and tildes) in strictly linear O(N) time."""
    outside, _ = _scan_fenced_code_blocks(text, collect_outside=True)
    return outside


@dataclass(frozen=True)
class ChatProposalCommand:
    """Parsed host-intercepted chat command for staged mirror proposals."""

    action: Literal["apply", "discard"]
    proposal_id: str | None = None
    force: bool = False


def _extract_turn_role_and_text(
    turn: Any,
    *,
    reject_non_text_blocks: bool = False,
) -> tuple[str, str] | None:
    """Extract `(role_lower, text)` from an OpenAI message dict or `(role, text)` tuple."""
    if isinstance(turn, Mapping):
        raw_role = turn.get("role")
        if not isinstance(raw_role, str):
            return None
        role = raw_role.strip().lower()
        content = turn.get("content")
        if isinstance(content, str):
            return role, content
        if isinstance(content, Sequence) and not isinstance(content, (bytes, bytearray)):
            parts: list[str] = []
            for blk in content:
                if not isinstance(blk, Mapping):
                    if reject_non_text_blocks:
                        return None
                    continue
                btype = str(blk.get("type") or "").strip().lower()
                if btype in ("image_url", "input_image", "image"):
                    if reject_non_text_blocks:
                        return None
                    continue
                if btype in ("text", "input_text", "output_text"):
                    txt = blk.get("text")
                    if not isinstance(txt, str):
                        if reject_non_text_blocks:
                            return None
                        continue
                    parts.append(txt)
                elif reject_non_text_blocks:
                    return None
            return role, "\n".join(parts)
        return None
    if isinstance(turn, tuple) and len(turn) == 2 and isinstance(turn[0], str) and isinstance(turn[1], str):
        return turn[0].strip().lower(), turn[1]
    return None


def parse_chat_proposal_command(raw_turns: Any) -> ChatProposalCommand | None:
    """Strictly parse a host-intercepted `apply`/`apply force`/`discard` command from the latest turn.

    Inspects ONLY `raw_turns[-1]` (must be `role == "user"` with zero inline images attached).
    Never matches multi-sentence prose or arbitrary requests.
    """
    if (
        not isinstance(raw_turns, Sequence)
        or isinstance(raw_turns, (str, bytes, bytearray))
        or not raw_turns
    ):
        return None
    extracted = _extract_turn_role_and_text(raw_turns[-1], reject_non_text_blocks=True)
    if extracted is None:
        return None
    role, text = extracted
    if role != "user":
        return None

    stripped = text.strip()
    if not stripped or "\n" in stripped or "\r" in stripped:
        return None
    if stripped[-1] in (".", "!"):
        stripped = stripped[:-1]
    stripped = stripped.strip()
    if not stripped:
        return None

    tokens = [tok for tok in re.split(r"[ \t]+", stripped) if tok]
    if not tokens or len(tokens) > 3:
        return None

    cmd = tokens[0].lower()
    if cmd == "apply":
        if len(tokens) == 1:
            return ChatProposalCommand(action="apply", proposal_id=None, force=False)
        if len(tokens) == 2:
            t1 = tokens[1]
            if t1.lower() in ("force", "--force"):
                return ChatProposalCommand(action="apply", proposal_id=None, force=True)
            if _CHAT_PROPOSAL_ID_RE.fullmatch(t1):
                return ChatProposalCommand(action="apply", proposal_id=t1, force=False)
            return None
        # len(tokens) == 3
        t1, t2 = tokens[1], tokens[2]
        if t1.lower() in ("force", "--force") and _CHAT_PROPOSAL_ID_RE.fullmatch(t2):
            return ChatProposalCommand(action="apply", proposal_id=t2, force=True)
        if _CHAT_PROPOSAL_ID_RE.fullmatch(t1) and t2.lower() in ("force", "--force"):
            return ChatProposalCommand(action="apply", proposal_id=t1, force=True)
        return None

    if cmd in ("discard", "reject"):
        if len(tokens) == 1:
            return ChatProposalCommand(action="discard", proposal_id=None, force=False)
        if len(tokens) == 2 and _CHAT_PROPOSAL_ID_RE.fullmatch(tokens[1]):
            return ChatProposalCommand(action="discard", proposal_id=tokens[1], force=False)
        return None

    return None


def find_thread_staged_proposal_id(raw_turns: Any) -> str | None:
    """Resolve the most recent host-emitted staged proposal ID strictly from prior assistant turns."""
    if (
        not isinstance(raw_turns, Sequence)
        or isinstance(raw_turns, (str, bytes, bytearray))
        or len(raw_turns) < 2
    ):
        return None
    for turn in reversed(raw_turns[:-1]):
        extracted = _extract_turn_role_and_text(turn, reject_non_text_blocks=False)
        if extracted is None:
            continue
        role, text = extracted
        if role != "assistant" or not text:
            continue
        unsealed, _ = strip_sealed_tee_sections(text)
        unquoted = _strip_fenced_code_blocks(unsealed)
        matches = _THREAD_PROPOSAL_MARKER_RE.findall(unquoted)
        if matches:
            cand = matches[-1]
            if _CHAT_PROPOSAL_ID_RE.fullmatch(cand):
                return cand
    return None


def _read_excerpt_nofollow(root: Path, relpath: str, *, max_bytes: int = 4096) -> str:
    """Read up to `max_bytes` of a UTF-8 regular file via `O_NOFOLLOW` for local review context."""
    target = root / relpath
    try:
        reject_symlinks(target, error_cls=SandboxBridgeSecurityError, label="review excerpt")
        parent_fd, leaf = open_parent_dir_nofollow(
            target,
            create_missing=False,
            error_cls=SandboxBridgeSecurityError,
            label="review excerpt",
        )
    except Exception:
        return ""
    try:
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_NONBLOCK"):
            flags |= os.O_NONBLOCK
        try:
            fd = os.open(leaf, flags, dir_fd=parent_fd)
        except OSError:
            return ""
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return ""
            raw = os.read(fd, max_bytes)
            if b"\x00" in raw:
                return ""
            return raw.decode("utf-8", errors="replace")
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)


def _apply_proposal_standalone(
    proposal_id: str,
    *,
    force: bool,
    enforce_deterministic_risk_gate: bool,
    mirrors_root: Path,
    proposals_dir: Path,
    ctrl: ControlCenterSettings,
    keystore: MirrorKeyStore | None = None,
    keystore_dir: Path | None = None,
) -> dict[str, Any]:
    """Standalone proposal-apply flow used when `SandboxBridgeHandler` runs without `proxy.py`."""
    try:
        pid_clean = _validate_proposal_id(proposal_id)
    except (MirrorSecurityError, ContractValidationError) as exc:
        return {
            "ok": False,
            "proposal_id": proposal_id,
            "error": {
                "code": "invalid_proposal_id",
                "message": scrub_host_paths(exc, mirrors_root, proposals_dir, max_length=240),
            },
        }

    store = StagedProposalStore(proposals_dir)
    try:
        proposal = store.load(pid_clean)
    except (MirrorSecurityError, MirrorConflictError, ContractValidationError, OSError) as exc:
        return {
            "ok": False,
            "proposal_id": pid_clean,
            "error": {
                "code": "invalid_proposal",
                "message": scrub_host_paths(exc, mirrors_root, proposals_dir, max_length=240),
            },
        }
    if proposal is None:
        return {
            "ok": False,
            "not_found": True,
            "proposal_id": pid_clean,
            "error": {"code": "proposal_not_found", "message": "Staged proposal not found."},
        }

    try:
        reg = MirrorProjectRegistry.load_or_create(mirrors_root)
    except (MirrorSecurityError, MirrorConflictError, ContractValidationError, OSError) as exc:
        return {
            "ok": False,
            "proposal_id": pid_clean,
            "error": {
                "code": "mirror_registry_error",
                "message": scrub_host_paths(exc, mirrors_root, proposals_dir, max_length=240),
            },
        }

    needed_pids = list(dict.fromkeys([*proposal.project_ids, *(sf.project_id for sf in proposal.files)]))
    airlock_cfg = ctrl.to_airlock_config(strict_outbound_leak_check=True)
    project_configs: dict[str, ProjectMirrorConfig] = {}
    for proj_id in needed_pids:
        entry = reg.get(proj_id)
        if entry is None:
            return {
                "ok": False,
                "proposal_id": pid_clean,
                "project_ids": list(needed_pids),
                "error": {
                    "code": "mirror_not_found",
                    "message": f"Mirror project {proj_id!r} referenced by proposal is not onboarded.",
                },
            }
        project_configs[proj_id] = ProjectMirrorConfig(
            project_id=entry.project_id,
            source_root=Path(entry.source_root),
            mirror_root=Path(entry.mirror_root),
            state_dir=Path(entry.state_dir),
            profile=entry.profile,
            mode=entry.mode,
            airlock_mode="typed_token",
            exclude_strict=ctrl.mirror_exclude_strict,
            strict_allowlist=ctrl.mirror_strict_allowlist,
            strict_additions=ctrl.mirror_strict_additions,
            custom_strip_terms=ctrl.custom_strip_terms,
            disabled_mask_labels=airlock_cfg.disabled_mask_labels,
            permanent_strip_labels=airlock_cfg.permanent_strip_labels,
            inherit_workspace_rules=entry.inherit_workspace_rules,
        )

    diff_risk_report = scan_diff_risks(proposal.files)
    review_result: dict[str, Any] | None = None
    review_mode = ctrl.reconciler_review_mode
    if review_mode != "off" and ctrl.local_chat_url:
        review_inputs = [
            ReconcilerFileInput(
                relpath=sf.real_relpath,
                action=sf.action,
                status=sf.status,
                conflict_reason=sf.conflict_reason or "",
                real_content_excerpt=(
                    _read_excerpt_nofollow(project_configs[sf.project_id].source_root, sf.real_relpath)
                    if sf.project_id in project_configs
                    else ""
                ),
                proposed_content_excerpt=(sf.restored_content or "")[:4096],
                diff_excerpt=(sf.diff_preview or "")[:4096],
                file_mode=int(sf.file_mode),
            )
            for sf in proposal.files
        ]
        if review_inputs:
            try:
                reviewer = LocalReconcilerReviewer(
                    base_url=ctrl.local_chat_url,
                    model=ctrl.local_chat_model or "local-reader",
                    connect_probe_s=1.0,
                    timeout_s=20.0,
                )
                rev_res = reviewer.review(
                    review_inputs,
                    mode=review_mode,
                    diff_risk=diff_risk_report,
                )
                review_result = rev_res.to_dict()
                review_result["bytes_sent_to_cloud"] = 0
                review_result["not_ai_reviewed"] = not bool(rev_res.ai_reviewed)
                review_result["diff_risk"] = diff_risk_report.to_dict()
            except EgressBlockedError as exc:
                review_result = {
                    "schema_version": "reconciler_review.v1",
                    "status": "error",
                    "verdict": "skipped",
                    "model": ctrl.local_chat_model or "",
                    "endpoint_label": "local_chat_url",
                    "findings": [],
                    "spotlight_bullets": [],
                    "ai_reviewed": False,
                    "not_ai_reviewed": True,
                    "conflict_resolutions": [],
                    "summary": "Local review endpoint blocked by local-only egress policy.",
                    "elapsed_ms": 0.0,
                    "bytes_sent_to_cloud": 0,
                    "triggers": [],
                    "error": scrub_host_paths(
                        exc,
                        mirrors_root,
                        proposals_dir,
                        *(cfg.source_root for cfg in project_configs.values()),
                        max_length=240,
                    ),
                    "diff_risk": diff_risk_report.to_dict(),
                }
            except (ContractValidationError, ValueError):
                review_result = None

    source_roots = tuple(cfg.source_root for cfg in project_configs.values())

    if not force:
        if review_result is not None and is_review_result_blocked(review_result):
            rev_verdict = str(review_result.get("verdict") or "").strip().lower()
            block_msg = (
                "Local reconciler review reported blockers; pass force=true to override."
                if rev_verdict in ("block", "blockers")
                else "Local reconciler review failed or returned an unverified result; pass force=true to override."
            )
            return {
                "ok": False,
                "proposal_id": pid_clean,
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

        if enforce_deterministic_risk_gate and (
            diff_risk_report.risk_level == "high"
            or any(f.severity == "high" for f in diff_risk_report.flags)
        ):
            review_result, det_summary = merge_deterministic_diff_risk_into_review(
                review_result,
                diff_risk_report,
            )
            block_msg = f"{det_summary} Review the full diff or reply `apply force` to override."
            return {
                "ok": False,
                "proposal_id": pid_clean,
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

    apply_keystore: MirrorKeyStore | None = None
    any_encrypted = any(
        ProjectPseudonymStore.is_store_encrypted(cfg.state_dir, cfg.project_id)
        for cfg in project_configs.values()
    )
    if project_configs and (any_encrypted or keystore is not None):
        first_state_dir = next(iter(project_configs.values())).state_dir
        try:
            apply_keystore = (
                keystore
                if keystore is not None
                else resolve_default_keystore(
                    key_file_dir=keystore_dir,
                    state_dir=first_state_dir,
                )
            )
            if isinstance(apply_keystore, KeyFileKeyStore):
                for cfg in project_configs.values():
                    apply_keystore.validate_separated_from(cfg.state_dir)
        except KeyStoreError as exc:
            return {
                "ok": False,
                "proposal_id": pid_clean,
                "project_ids": list(needed_pids),
                "error": {
                    "code": "keystore_error",
                    "message": scrub_host_paths(exc, mirrors_root, proposals_dir, *source_roots, max_length=240),
                },
            }

    try:
        apply_results = apply_staged_proposal(
            proposal,
            project_configs,
            selected_paths=None,
            force_conflicts=force,
            keystore=apply_keystore,
        )
    except OptionalDependencyError:
        return {
            "ok": False,
            "proposal_id": pid_clean,
            "project_ids": list(needed_pids),
            "error": {
                "code": "encryption_unavailable",
                "message": "Optional 'cryptography' package is required to apply a proposal on an encrypted mirror.",
            },
        }
    except (KeyStoreError, MirrorSecurityError, MirrorConflictError, ContractValidationError, ValueError, OSError) as exc:
        return {
            "ok": False,
            "proposal_id": pid_clean,
            "project_ids": list(needed_pids),
            "error": {
                "code": "proposal_apply_failed",
                "message": scrub_host_paths(exc, mirrors_root, proposals_dir, *source_roots, max_length=240),
            },
        }

    applied_files: list[str] = []
    deleted_files: list[str] = []
    conflict_files: list[str] = []
    skipped_files: list[str] = []
    strict_blocked_files: list[str] = []
    warnings: list[str] = []
    registry_dirty = False

    for proj_id, res in apply_results.items():
        applied_files.extend(res.applied_files)
        deleted_files.extend(res.deleted_files)
        conflict_files.extend(res.conflict_files)
        skipped_files.extend(res.skipped_files)
        strict_blocked_files.extend(res.strict_blocked_files)
        warnings.extend(
            scrub_host_paths(w, mirrors_root, proposals_dir, *source_roots, max_length=240)
            for w in res.warnings
            if str(w).strip()
        )
        if res.resync_result is not None:
            reg.upsert(project_configs[proj_id], res.resync_result)
            registry_dirty = True

    if registry_dirty:
        try:
            reg.save()
        except (MirrorSecurityError, MirrorConflictError, ContractValidationError, OSError) as exc:
            warnings.append(
                scrub_host_paths(
                    f"Mirror registry save warning: {exc}",
                    mirrors_root,
                    proposals_dir,
                    *source_roots,
                    max_length=240,
                )
            )

    has_conflicts = bool(conflict_files or strict_blocked_files)
    proposal_deleted = False
    if not has_conflicts and not skipped_files:
        proposal_deleted = store.delete(pid_clean)

    return {
        "ok": not has_conflicts,
        "proposal_id": pid_clean,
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


def _reject_proposal_standalone(
    proposal_id: str,
    *,
    proposals_dir: Path,
) -> dict[str, Any]:
    """Standalone proposal-discard flow used when `SandboxBridgeHandler` runs without `proxy.py`."""
    try:
        pid_clean = _validate_proposal_id(proposal_id)
    except (MirrorSecurityError, ContractValidationError) as exc:
        return {
            "ok": False,
            "proposal_id": proposal_id,
            "error": {
                "code": "invalid_proposal_id",
                "message": scrub_host_paths(exc, proposals_dir, max_length=240),
            },
        }
    try:
        store = StagedProposalStore(proposals_dir)
        deleted = store.delete(pid_clean)
    except (MirrorSecurityError, MirrorConflictError, ContractValidationError, OSError) as exc:
        return {
            "ok": False,
            "proposal_id": pid_clean,
            "error": {
                "code": "proposal_reject_failed",
                "message": scrub_host_paths(exc, proposals_dir, max_length=240),
            },
        }
    return {
        "ok": True,
        "proposal_id": pid_clean,
        "deleted": bool(deleted),
    }


def _format_chat_proposal_reply(
    *,
    cmd: ChatProposalCommand,
    proposal_id: str | None,
    result: Mapping[str, Any] | None,
    dashboard_base_url: str,
    known_roots: Sequence[Path | str | None] = (),
) -> tuple[str, str, str | None]:
    """Format a privacy-sealed host response for chat `apply` / `apply force` / `discard`.

    Keeps ONLY a minimal non-sensitive status line outside sealed markers so Turn 2+
    Frontier requests never receive Layer-2 Local AI review prose, real unmasked filenames,
    or host filesystem paths.

    Returns `(reply_text, outcome, error_code)`.
    """
    def _scrub(val: Any, *, max_length: int = 240) -> str:
        return scrub_host_paths(val, *known_roots, max_length=max_length)

    def _combine_with_sealed(header_line: str, detail_lines: Sequence[str]) -> str:
        cleaned_details = [ln for ln in detail_lines if isinstance(ln, str) and ln.strip()]
        if not cleaned_details:
            return header_line
        sealed = format_sealed_host_review_section("\n".join(cleaned_details))
        return f"{header_line}\n\n{sealed}" if sealed else header_line

    if proposal_id is None:
        verb = "discard" if cmd.action == "discard" else "apply"
        return (
            f"No staged edit was found in this thread. Reply `{verb} <proposal_id>` "
            f"or open {dashboard_base_url}/#proposals.",
            "ok",
            "no_thread_proposal",
        )

    res = result or {}
    diff_url = f"{dashboard_base_url}/#proposals/{proposal_id}"

    if cmd.action == "discard":
        if res.get("ok") and res.get("deleted"):
            return f"Discarded staged edit `{proposal_id}`.", "ok", None
        if res.get("not_found") or (res.get("ok") and not res.get("deleted")):
            return (
                f"Staged edit `{proposal_id}` was not found (it may already be applied, discarded, or expired).",
                "ok",
                "proposal_not_found",
            )
        err_obj = res.get("error") if isinstance(res.get("error"), Mapping) else {}
        err_code = sanitize_error_code(str(err_obj.get("code") or "proposal_reject_failed")) or "proposal_reject_failed"
        err_msg = _scrub(err_obj.get("message") or "Could not discard staged edit.", max_length=240)
        if err_code == "invalid_proposal_id":
            header = f"Review & Apply stopped for `{proposal_id}`: invalid proposal ID."
        else:
            header = f"Review & Apply stopped for `{proposal_id}`: could not discard staged edit ({err_code})."
        return _combine_with_sealed(header, [err_msg] if err_msg else ()), "error", err_code

    # action == "apply"
    if res.get("not_found"):
        return (
            f"Staged edit `{proposal_id}` was not found (it may already be applied, discarded, or expired).",
            "ok",
            "proposal_not_found",
        )

    if res.get("blocked_by_review"):
        rev = res.get("review_result") if isinstance(res.get("review_result"), Mapping) else {}
        err_obj = res.get("error") if isinstance(res.get("error"), Mapping) else {}
        err_code = sanitize_error_code(str(err_obj.get("code") or "review_blocked")) or "review_blocked"
        summary = _scrub(
            rev.get("summary") or err_obj.get("message") or "Safety scan flagged issues.",
            max_length=240,
        )
        bullets: list[str] = []
        seen_bullets: set[str] = set()

        def _add_bullet(raw_text: str) -> None:
            clean = _scrub(raw_text, max_length=200)
            if not clean:
                return
            key = clean.lower()
            if key not in seen_bullets and len(bullets) < 8:
                seen_bullets.add(key)
                bullets.append(clean)

        for raw_b in rev.get("spotlight_bullets") or ():
            if isinstance(raw_b, str):
                _add_bullet(raw_b)
        for finding in rev.get("findings") or ():
            if not isinstance(finding, Mapping):
                continue
            fpath = _scrub(finding.get("path") or "", max_length=160)
            fline = finding.get("line")
            fsum = _scrub(finding.get("summary") or "", max_length=200)
            if not fsum:
                continue
            anchor = (
                f"{fpath}:{fline}"
                if (fpath and isinstance(fline, int) and not isinstance(fline, bool) and fline >= 1)
                else fpath
            )
            _add_bullet(f"{anchor}: {fsum}" if anchor else fsum)
        diff_risk = rev.get("diff_risk") if isinstance(rev.get("diff_risk"), Mapping) else {}
        for flag in diff_risk.get("flags") or ():
            if not isinstance(flag, Mapping):
                continue
            fpath = _scrub(flag.get("path") or "", max_length=160)
            fline = flag.get("line")
            ftitle = _scrub(flag.get("title") or flag.get("detail") or "", max_length=200)
            if not ftitle:
                continue
            anchor = (
                f"{fpath}:{fline}"
                if (fpath and isinstance(fline, int) and not isinstance(fline, bool) and fline >= 1)
                else fpath
            )
            _add_bullet(f"{anchor}: {ftitle}" if anchor else ftitle)

        header = (
            f"Review & Apply blocked for `{proposal_id}`: safety scan found issues. "
            f"Review the full diff at {diff_url}, or reply `apply force` to apply anyway (or `discard` to drop)."
        )
        detail_lines: list[str] = []
        if summary:
            detail_lines.append(summary)
        for b in bullets:
            detail_lines.append(f"- {b}")
        return _combine_with_sealed(header, detail_lines), "blocked_policy", err_code

    conflict_files = [_scrub(p, max_length=200) for p in (res.get("conflict_files") or ()) if str(p).strip()]
    strict_blocked = [_scrub(p, max_length=200) for p in (res.get("strict_blocked_files") or ()) if str(p).strip()]
    applied_files = [_scrub(p, max_length=200) for p in (res.get("applied_files") or ()) if str(p).strip()]
    deleted_files = [_scrub(p, max_length=200) for p in (res.get("deleted_files") or ()) if str(p).strip()]
    warnings = [_scrub(w, max_length=240) for w in (res.get("warnings") or ()) if str(w).strip()]

    if conflict_files or strict_blocked:
        if conflict_files and not strict_blocked:
            header = (
                f"Review & Apply conflict for `{proposal_id}`: "
                f"{len(conflict_files)} source file(s) changed since staging. "
                f"Review the full diff at {diff_url}, reply `apply force` to override non-strict conflicts, "
                f"or reply `discard` to drop."
            )
        else:
            reasons: list[str] = []
            if conflict_files:
                reasons.append(f"{len(conflict_files)} conflicted file(s)")
            if strict_blocked:
                reasons.append(f"{len(strict_blocked)} Sensitive (STRICT)-protected file(s)")
            action_hint = (
                f"Review the full diff at {diff_url}, reply `apply force` to override non-strict conflicts, or reply `discard` to drop."
                if conflict_files
                else f"Sensitive (STRICT) files stay blocked even with `apply force`. Review at {diff_url} or reply `discard` to drop."
            )
            header = f"Review & Apply stopped for `{proposal_id}`: " + " and ".join(reasons) + f". {action_hint}"

        detail_lines = []
        if applied_files or deleted_files:
            partial_n = len(applied_files) + len(deleted_files)
            detail_lines.append(f"Applied {partial_n} other file(s) before stopping:")
            for rel in applied_files:
                detail_lines.append(f"- {rel}")
            for rel in deleted_files:
                detail_lines.append(f"- {rel} (deleted)")
        if conflict_files:
            detail_lines.append("Conflicted files:")
            for rel in conflict_files:
                detail_lines.append(f"- {rel}")
        if strict_blocked:
            detail_lines.append("Blocked Sensitive (STRICT) files (stay blocked even with `apply force`):")
            for rel in strict_blocked:
                detail_lines.append(f"- {rel}")
        if warnings:
            detail_lines.append("Warnings:")
            for w in warnings:
                detail_lines.append(f"- {w}")
        return _combine_with_sealed(header, detail_lines), "blocked_policy", "proposal_conflicts_remaining"

    if res.get("ok"):
        project_ids = [_scrub(p, max_length=120) for p in (res.get("project_ids") or ()) if str(p).strip()]
        projects_label = ", ".join(project_ids) if project_ids else "workspace"
        total_count = len(applied_files) + len(deleted_files)
        file_word = "file" if total_count == 1 else "files"
        header = f"Applied `{proposal_id}` ({total_count} {file_word})."
        detail_lines = [f"Project: {projects_label}"]
        for rel in applied_files:
            detail_lines.append(f"- {rel}")
        for rel in deleted_files:
            detail_lines.append(f"- {rel} (deleted)")
        if warnings:
            detail_lines.append("Warnings:")
            for w in warnings:
                detail_lines.append(f"- {w}")
        return _combine_with_sealed(header, detail_lines), "ok", None

    err_obj = res.get("error") if isinstance(res.get("error"), Mapping) else {}
    err_code = sanitize_error_code(str(err_obj.get("code") or "proposal_apply_failed")) or "proposal_apply_failed"
    err_msg = _scrub(err_obj.get("message") or "Unable to apply staged edit.", max_length=240)
    if err_code == "invalid_proposal_id":
        header = f"Review & Apply stopped for `{proposal_id}`: invalid proposal ID."
    else:
        header = f"Review & Apply stopped for `{proposal_id}`: unable to apply staged edit ({err_code})."
    return _combine_with_sealed(header, [err_msg] if err_msg else ()), "error", err_code


# ---------------------------------------------------------------------------
# Main SandboxBridgeHandler & Default Builder
# ---------------------------------------------------------------------------


@dataclass
class SandboxBridgeResult:
    """Result returned by `SandboxBridgeHandler.handle_chat_completion`."""

    streamed: bool
    response_body: dict[str, Any] | None
    privacy_headers: dict[str, str]
    staged_proposal_id: str | None = None


class SandboxBridgeHandler:
    """Stateful handler executing `sandbox-airlock-*` `/v1/chat/completions` requests."""

    def __init__(
        self,
        *,
        mirrors_root: Path | str | None = None,
        proposals_dir: Path | str | None = None,
        settings_path: Path | str | None = None,
        audit_log_path: Path | str | None = None,
        keystore: MirrorKeyStore | None = None,
        keystore_dir: Path | str | None = None,
        platform_name: str | None = None,
        sandbox_exec_path: str = DEFAULT_SANDBOX_EXEC_PATH,
        home_dir: Path | str | None = None,
        env: Mapping[str, str] | None = None,
        which_fn: Callable[[str], str | None] | None = None,
        popen_fn: Callable[..., Any] | None = None,
        session_base_dir: Path | str | None = None,
        python_executable: str | None = None,
        vision_reader: LocalVisionReader | None = None,
        image_policy_mode: ImagePolicyMode | None = None,
        dashboard_port: int = DEFAULT_DASHBOARD_PORT,
        dashboard_base_url: str | None = None,
        tee_chat_fn: Callable[..., dict[str, Any]] | None = None,
        proposal_apply_fn: Callable[..., Mapping[str, Any]] | None = None,
        proposal_reject_fn: Callable[[str], Mapping[str, Any]] | None = None,
    ) -> None:
        self.mirrors_root = (
            Path(mirrors_root).expanduser()
            if mirrors_root is not None
            else Path.home() / ".local/state/ai-privacy-kit/mirrors"
        )
        self.proposals_dir = (
            Path(proposals_dir).expanduser()
            if proposals_dir is not None
            else Path.home() / ".local/state/ai-privacy-kit/staged-proposals"
        )
        self.settings_path = (
            Path(settings_path).expanduser() if settings_path is not None else None
        )
        self.audit_log_path = (
            Path(audit_log_path).expanduser()
            if audit_log_path is not None
            else Path.home() / ".local/state/ai-privacy-kit/audit.v2.jsonl"
        )
        self.keystore = keystore
        self.keystore_dir = Path(keystore_dir).expanduser() if keystore_dir is not None else None
        self.platform_name = platform_name
        self.sandbox_exec_path = sandbox_exec_path
        self.home_dir = Path(home_dir).expanduser() if home_dir is not None else None
        self.env = env
        self.which_fn = which_fn
        self.popen_fn = popen_fn
        self.session_base_dir = Path(session_base_dir).expanduser() if session_base_dir is not None else None
        self.python_executable = python_executable
        self.vision_reader = vision_reader
        self.image_policy_mode = (
            parse_image_policy_mode(image_policy_mode) if image_policy_mode is not None else None
        )
        self.dashboard_port = int(dashboard_port)
        self.dashboard_base_url: str | None = (
            normalize_public_dashboard_url(dashboard_base_url)
            if dashboard_base_url is not None
            else None
        )
        if self.dashboard_base_url is None and env is not None:
            env_public_url = env.get(AI_PRIVACY_KIT_PUBLIC_URL_ENV)
            if env_public_url is not None and env_public_url != "":
                normalize_public_dashboard_url(env_public_url)
        self.tee_chat_fn = tee_chat_fn
        self.proposal_apply_fn = proposal_apply_fn
        self.proposal_reject_fn = proposal_reject_fn

    def __call__(
        self,
        payload: Mapping[str, Any],
        *,
        settings: ControlCenterSettings | None = None,
        request_id: str | None = None,
        trace_id: str | None = None,
        mirrors_root: Path | None = None,
        proposals_dir: Path | None = None,
        settings_path: Path | None = None,
        audit_ledger: AuditLedger | None = None,
        shield_event_log: LocalShieldEventLog | None = None,
        vision_reader: LocalVisionReader | None = None,
        proxy_image_policy_mode: ImagePolicyMode | None = None,
        mirror_keystore: MirrorKeyStore | None = None,
        mirror_keystore_dir: Path | None = None,
        on_sse_start: Callable[[Mapping[str, str]], None] | None = None,
        on_sse_chunk: Callable[[Mapping[str, Any] | str], None] | None = None,
        proposal_apply_fn: Callable[..., Mapping[str, Any]] | None = None,
        proposal_reject_fn: Callable[[str], Mapping[str, Any]] | None = None,
    ) -> SandboxBridgeResult:
        return self.handle_chat_completion(
            payload,
            settings=settings,
            request_id=request_id,
            trace_id=trace_id,
            mirrors_root=mirrors_root,
            proposals_dir=proposals_dir,
            settings_path=settings_path,
            audit_ledger=audit_ledger,
            shield_event_log=shield_event_log,
            vision_reader=vision_reader,
            proxy_image_policy_mode=proxy_image_policy_mode,
            mirror_keystore=mirror_keystore,
            mirror_keystore_dir=mirror_keystore_dir,
            on_sse_start=on_sse_start,
            on_sse_chunk=on_sse_chunk,
            proposal_apply_fn=proposal_apply_fn,
            proposal_reject_fn=proposal_reject_fn,
        )

    def handle_chat_completion(
        self,
        payload: Mapping[str, Any],
        *,
        settings: ControlCenterSettings | None = None,
        request_id: str | None = None,
        trace_id: str | None = None,
        mirrors_root: Path | None = None,
        proposals_dir: Path | None = None,
        settings_path: Path | None = None,
        audit_ledger: AuditLedger | None = None,
        shield_event_log: LocalShieldEventLog | None = None,
        vision_reader: LocalVisionReader | None = None,
        proxy_image_policy_mode: ImagePolicyMode | None = None,
        mirror_keystore: MirrorKeyStore | None = None,
        mirror_keystore_dir: Path | None = None,
        on_sse_start: Callable[[Mapping[str, str]], None] | None = None,
        on_sse_chunk: Callable[[Mapping[str, Any] | str], None] | None = None,
        proposal_apply_fn: Callable[..., Mapping[str, Any]] | None = None,
        proposal_reject_fn: Callable[[str], Mapping[str, Any]] | None = None,
    ) -> SandboxBridgeResult:
        started = time.monotonic()
        eff_req_id = request_id or f"req_{uuid.uuid4().hex[:16]}"
        eff_trace_id = trace_id or generate_trace_id("tr")
        raw_model = str(payload.get("model") or "").strip()
        eff_mirrors_root = mirrors_root or self.mirrors_root
        eff_proposals_dir = proposals_dir or self.proposals_dir
        eff_settings_path = settings_path if settings_path is not None else self.settings_path
        eff_audit_path = (
            Path(audit_ledger.path) if (audit_ledger is not None and getattr(audit_ledger, "path", None)) else self.audit_log_path
        )
        eff_keystore = mirror_keystore if mirror_keystore is not None else self.keystore
        eff_keystore_dir = mirror_keystore_dir if mirror_keystore_dir is not None else self.keystore_dir
        eff_vision = vision_reader if vision_reader is not None else self.vision_reader
        eff_env = os.environ if self.env is None else self.env
        eff_home = self.home_dir if self.home_dir is not None else Path.home()
        eff_which = self.which_fn or shutil.which
        eff_platform = sys.platform if self.platform_name is None else str(self.platform_name)
        eff_py = self.python_executable or sys.executable

        # Eager fail-closed validation of dashboard_base_url / AI_PRIVACY_KIT_PUBLIC_URL
        # BEFORE spawning any cloud CLI subprocess (never fail post-turn after staging).
        try:
            resolved_dashboard_base_url = resolve_dashboard_base_url(
                public_url=self.dashboard_base_url,
                dashboard_host=DEFAULT_DASHBOARD_HOST,
                dashboard_port=self.dashboard_port,
                env=eff_env,
            )
        except ContractValidationError as exc:
            raise SandboxBridgeError(
                str(exc),
                http_status=400,
                error_type="invalid_request_error",
                error_code="invalid_public_url",
            ) from exc

        if settings is not None:
            ctrl = settings
        elif eff_settings_path is not None and eff_settings_path.exists():
            reject_symlinks(eff_settings_path, error_cls=TelemetrySecurityError, label="control settings")
            ctrl = ControlCenterStore(path=eff_settings_path).get()
        else:
            ctrl = ControlCenterSettings()

        def _record_blocked(
            *,
            cli_label: str,
            outcome: str,
            verdict: str,
            error_code: str,
            leak_guard_passed: bool = True,
            entities_masked: Mapping[str, int] = (),  # type: ignore[assignment]
            perm_removed: Mapping[str, int] = (),  # type: ignore[assignment]
            hidden: Sequence[LocalHiddenItem] = (),
            imgs: int = 0,
        ) -> None:
            _record_bridge_telemetry(
                audit_ledger=audit_ledger,
                shield_event_log=shield_event_log,
                request_id=eff_req_id,
                trace_id=eff_trace_id,
                model_id=raw_model or "sandbox-airlock",
                cli=cli_label,
                outcome=outcome,
                verdict=verdict,
                bytes_outbound=0,
                latency_ms=(time.monotonic() - started) * 1000.0,
                entities_masked_counts=dict(entities_masked) if entities_masked else {},
                permanently_removed_counts=dict(perm_removed) if perm_removed else {},
                hidden_items=hidden,
                images_processed_local=imgs,
                leak_guard_passed=leak_guard_passed,
                error_code=error_code,
            )

        # 1. Model & reasoning_effort resolution
        spec = resolve_sandbox_bridge_model(raw_model)
        effort = extract_reasoning_effort(payload, default_effort=spec.default_effort)

        raw_stream = payload.get("stream", False)
        if not isinstance(raw_stream, bool):
            raise SandboxBridgeError(
                "Field 'stream' must be a boolean.",
                http_status=400,
                error_type="invalid_request_error",
                error_code="invalid_stream",
            )
        stream = raw_stream

        # 1b. Full Local-Only Lockdown gate (blocks ALL sandbox models & chat commands with 403)
        if is_local_only_lockdown(ctrl):
            _record_blocked(
                cli_label=spec.cli,
                outcome="blocked_policy",
                verdict="blocked",
                error_code="local_only_lockdown",
            )
            raise SandboxBridgeError(
                "Cloud sandbox models are blocked while Local-Only Lockdown or default_engine='local_only' is active.",
                http_status=403,
                error_type="privacy_policy_error",
                error_code="local_only_lockdown",
            )

        # 1c. Host-intercepted chat `apply` / `apply force` / `discard` (0 cloud bytes, cross-platform,
        #     BEFORE `sandbox-airlock-tee` and Seatbelt gates so TEE threads can also apply/discard locally!)
        chat_cmd = parse_chat_proposal_command(payload.get("messages"))
        if chat_cmd is not None:
            return self._handle_chat_proposal_command(
                cmd=chat_cmd,
                raw_messages=payload.get("messages"),
                stream=stream,
                ctrl=ctrl,
                response_model=raw_model or spec.model_id,
                eff_req_id=eff_req_id,
                eff_trace_id=eff_trace_id,
                eff_mirrors_root=eff_mirrors_root,
                eff_proposals_dir=eff_proposals_dir,
                eff_keystore=eff_keystore,
                eff_keystore_dir=eff_keystore_dir,
                resolved_dashboard_base_url=resolved_dashboard_base_url,
                audit_ledger=audit_ledger,
                shield_event_log=shield_event_log,
                on_sse_start=on_sse_start,
                on_sse_chunk=on_sse_chunk,
                started=started,
                proposal_apply_fn=(
                    proposal_apply_fn if proposal_apply_fn is not None else self.proposal_apply_fn
                ),
                proposal_reject_fn=(
                    proposal_reject_fn if proposal_reject_fn is not None else self.proposal_reject_fn
                ),
            )

        # 2. Explicit `sandbox-airlock-tee` branch (cross-platform; no Seatbelt CLI subprocess spawned)
        if spec.cli == "tee":
            return self._handle_explicit_tee_completion(
                payload=payload,
                spec=spec,
                stream=stream,
                ctrl=ctrl,
                raw_model=raw_model,
                eff_req_id=eff_req_id,
                eff_trace_id=eff_trace_id,
                eff_mirrors_root=eff_mirrors_root,
                eff_keystore=eff_keystore,
                eff_keystore_dir=eff_keystore_dir,
                eff_vision=eff_vision,
                eff_env=eff_env,
                eff_home=eff_home,
                proxy_image_policy_mode=proxy_image_policy_mode,
                audit_ledger=audit_ledger,
                shield_event_log=shield_event_log,
                on_sse_start=on_sse_start,
                on_sse_chunk=on_sse_chunk,
                started=started,
                record_blocked=_record_blocked,
            )

        # 2b. Default-engine local-only gate for cloud CLI models (0 cloud bytes)
        if ctrl.default_engine == "local_only":
            _record_blocked(
                cli_label=spec.cli,
                outcome="blocked_policy",
                verdict="blocked",
                error_code="local_only_lockdown",
            )
            raise SandboxBridgeError(
                "Cloud sandbox models are blocked while Local-Only Lockdown or default_engine='local_only' is active.",
                http_status=403,
                error_type="privacy_policy_error",
                error_code="local_only_lockdown",
            )

        # 3. ZDR fail-closed gate (never falls through to pricing errors!)
        if spec.cli == "zdr":
            if not ctrl.openweight_zdr_enabled:
                _record_blocked(
                    cli_label="zdr",
                    outcome="blocked_policy",
                    verdict="blocked",
                    error_code="zdr_disabled",
                )
                raise SandboxBridgeError(
                    f"Model {raw_model!r} requires Zero-Data-Retention / Private Cloud (TEE), which is currently disabled in Privacy Control Center.",
                    http_status=403,
                    error_type="privacy_policy_error",
                    error_code="zdr_disabled",
                )
            _record_blocked(
                cli_label="zdr",
                outcome="blocked_policy",
                verdict="blocked",
                error_code="zdr_unconfigured",
            )
            raise SandboxBridgeError(
                f"Model {raw_model!r} is not configured for sandboxed ZDR execution. Configure a verified local TEE proxy or choose a masked sandbox-airlock-* model.",
                http_status=400,
                error_type="invalid_request_error",
                error_code="zdr_unconfigured",
            )

        # 4. macOS Seatbelt gate (never downgrade to unsandboxed execution)
        if not is_seatbelt_available(
            platform_name=eff_platform,
            sandbox_exec_path=self.sandbox_exec_path,
        ):
            _record_blocked(
                cli_label=spec.cli,
                outcome="unavailable",
                verdict="blocked",
                error_code="sandbox_unavailable",
            )
            raise SandboxBridgeError(
                "macOS Seatbelt (/usr/bin/sandbox-exec) is required for sandbox-airlock-* models; refusing to run unsandboxed.",
                http_status=501,
                error_type="not_implemented",
                error_code="sandbox_unavailable",
            )

        # 5. Load mirrors & pseudonym stores, build shared seeded AirlockSession BEFORE inline image processing
        try:
            entries = load_onboarded_mirrors(eff_mirrors_root, allow_empty=True)
        except SandboxCliSecurityError as exc:
            raise SandboxBridgeSecurityError(str(exc)) from exc
        mirror_stores = _load_mirror_pseudonym_stores(
            entries,
            keystore=eff_keystore,
            keystore_dir=eff_keystore_dir,
        )
        airlock_session = _build_seeded_airlock_session(
            ctrl,
            mirror_stores,
            session_id=f"bridge:{eff_req_id}",
        )

        # 6. Validate messages & process inline base64 images locally using shared AirlockSession
        eff_proxy_img_policy = (
            proxy_image_policy_mode if proxy_image_policy_mode is not None else self.image_policy_mode
        )
        raw_turns, images_processed_local = _extract_and_validate_openai_messages(
            payload.get("messages"),
            settings=ctrl,
            airlock_session=airlock_session,
            vision_reader=eff_vision,
            proxy_image_policy_mode=eff_proxy_img_policy,
        )

        # Turn 2+ Sealed-Section History Stripping:
        # Keep `enclave_turns` (unstripped prose, HTML comments cleaned) strictly in memory for
        # Sealed TEE Subagent continuity, while passing ONLY stripped `frontier_turns` to Frontier.
        frontier_turns, _stripped_sealed_count = strip_sealed_tee_sections_from_turns(raw_turns)
        enclave_turns = clean_sealed_markers_for_enclave(raw_turns)
        latest_user_prompt = ""
        for _role, _content in reversed(raw_turns):
            if _role == "user" and _content.strip():
                latest_user_prompt = _content
                break

        try:
            (
                masked_prompt,
                entities_masked_counts,
                permanently_removed_counts,
                hidden_items,
                _custom_hits,
            ) = _format_and_mask_conversation(
                frontier_turns,
                airlock_session=airlock_session,
                settings=ctrl,
                mirror_stores=mirror_stores,
                source_roots=tuple(e.source_root for e in entries if e.source_root),
            )
        except SandboxBridgeSecurityError as exc:
            _record_blocked(
                cli_label=spec.cli,
                outcome="blocked_leak",
                verdict="blocked",
                error_code=exc.error_code,
                leak_guard_passed=False,
                imgs=images_processed_local,
            )
            raise

        # 7. Discover CLI binary & validate custom MCP command fail-closed
        cli_binary = _discover_cli_binary(
            spec.cli,
            env=eff_env,
            home_dir=eff_home,
            which_fn=eff_which,
            platform_name=eff_platform,
        )
        if not cli_binary:
            err = _missing_cli_error(
                spec.cli,
                env=eff_env,
                home_dir=eff_home,
                which_fn=eff_which,
                platform_name=eff_platform,
            )
            _record_blocked(
                cli_label=spec.cli,
                outcome="unavailable",
                verdict="blocked",
                error_code=err.error_code,
                entities_masked=entities_masked_counts,
                perm_removed=permanently_removed_counts,
                hidden=hidden_items,
                imgs=images_processed_local,
            )
            raise err

        allow_edits = bool(ctrl.sandbox_allow_edits and entries)
        project_ids = tuple(e.project_id for e in entries)
        mcp_command, mcp_env = resolve_bridge_mcp_command(
            env=eff_env,
            settings_path=eff_settings_path,
            mirrors_root=eff_mirrors_root,
            proposals_dir=eff_proposals_dir,
            audit_log_path=eff_audit_path,
            project_ids=project_ids,
            allow_edits=allow_edits,
            python_executable=eff_py,
            host_home=eff_home,
        )

        # 8. Create isolated `0700` session dir, CoW mirrors (or `0500` empty dir), and execute CLI
        if self.session_base_dir is None:
            uid_suffix = f"-{os.getuid()}" if hasattr(os, "getuid") else ""
            base_dir = Path(os.path.realpath(tempfile.gettempdir())) / f"ai-privacy-kit-bridge{uid_suffix}"
        else:
            base_dir = self.session_base_dir

        _ensure_dir_nofollow(base_dir, mode=0o700, label="sandbox bridge base dir")
        base_real = Path(os.path.realpath(str(base_dir)))
        sweep_stale_sandbox_sessions(base_real)

        session_dir = base_real / f"bridge-{spec.cli}-{secrets.token_hex(8)}"
        _ensure_dir_nofollow(session_dir, mode=0o700, label="sandbox bridge session dir")
        atomic_write_nofollow(
            session_dir / _SESSION_PID_FILENAME,
            f"{os.getpid()}\n".encode("ascii"),
            file_mode=0o600,
            dir_mode=0o700,
            error_cls=SandboxBridgeSecurityError,
            label="session pid file",
        )

        # Host-only ephemeral dropbox inside `session_dir` (never mounted into Seatbelt
        # mirror or workspace paths) passed strictly to host-side MCP server env.
        sealed_tee_request_file = session_dir / SEALED_TEE_REQUEST_FILENAME
        mcp_env = {
            **mcp_env,
            AI_PRIVACY_KIT_SEALED_TEE_REQUEST_FILE_ENV: str(sealed_tee_request_file),
        }

        completion_id = f"chatcmpl-{uuid.uuid4().hex[:20]}"
        created_ts = int(time.time())
        response_model = raw_model or spec.model_id
        privacy_headers = {
            "X-Privacy-Tier": Tier.TIER_3A_AIRLOCK.value,
            "X-Privacy-Preset": Preset.SAFE_FRONTIER.value,
            "X-Privacy-Trace-Id": eff_trace_id,
            "X-Privacy-Sandbox-Cli": spec.cli,
        }
        bytes_outbound = len(masked_prompt.encode("utf-8"))
        oracle_warnings: list[str] = []

        def _on_oracle_block(_info: dict[str, Any]) -> None:
            if "rehydration_oracle_blocked" not in oracle_warnings:
                oracle_warnings.append("rehydration_oracle_blocked")

        rehydrator: StreamingTextRehydrator | None = None

        sse_started = False
        first_chunk_sent = False

        def _ensure_sse_started() -> None:
            nonlocal sse_started
            if stream and not sse_started:
                sse_started = True
                if on_sse_start is not None:
                    try:
                        on_sse_start(privacy_headers)
                    except (BrokenPipeError, ConnectionResetError) as exc:
                        raise _ClientDisconnectedError() from exc

        def _write_sse_item(item: Mapping[str, Any] | str) -> None:
            if on_sse_chunk is None:
                return
            try:
                on_sse_chunk(item)
            except (BrokenPipeError, ConnectionResetError) as exc:
                raise _ClientDisconnectedError() from exc

        def _emit_sse_text(text_chunk: str) -> None:
            nonlocal first_chunk_sent
            if not stream or not text_chunk:
                return
            _ensure_sse_started()
            delta_obj: dict[str, Any] = {"content": text_chunk}
            if not first_chunk_sent:
                delta_obj["role"] = "assistant"
                first_chunk_sent = True
            _write_sse_item(
                {
                    "id": completion_id,
                    "object": "chat.completion.chunk",
                    "created": created_ts,
                    "model": response_model,
                    "choices": [{"index": 0, "delta": delta_obj, "finish_reason": None}],
                }
            )

        def _collect_warnings() -> tuple[str, ...]:
            warns = list(oracle_warnings)
            if rehydrator is not None and rehydrator.rehydration_oracle_blocked_count > 0:
                if "rehydration_oracle_blocked" not in warns:
                    warns.append("rehydration_oracle_blocked")
                warns.append(f"rehydration_oracle_blocked_count={rehydrator.rehydration_oracle_blocked_count}")
            return tuple(warns)

        staged: StagedProposal | None = None
        final_text = ""
        prompt_tokens = 0
        completion_tokens = 0
        tee_subagent_used = False
        tee_files_count = 0

        try:
            with contextlib.ExitStack() as stack:
                cow_paths: dict[str, Path] = {}
                pre_snapshots: dict[str, dict[str, tuple[int, bytes]]] = {}
                mounted_mirrors: list[str] = []
                mount_path_rewrites: list[tuple[Path, Path]] = []
                mount_relpath_maps: dict[Path, Mapping[str, str]] = {}
                stores_by_project_id = {st.project_id: st for st in mirror_stores}
                # Always mount APFS CoW clones for editable turns AND all Antigravity turns
                # so canonical read-only mirrors are never exposed to writable Seatbelt mounts.
                use_cow_mounts = bool(entries) and (allow_edits or spec.cli == "antigravity")

                def _register_mount_rewrite(mount_p: Path | str, entry_obj: MirrorProjectEntry) -> None:
                    if not entry_obj.source_root:
                        return
                    src_p = Path(entry_obj.source_root)
                    mp = Path(mount_p)
                    mp_real = Path(os.path.realpath(str(mp)))
                    st_obj = stores_by_project_id.get(entry_obj.project_id)
                    rel_map = st_obj.mirror_relpath_to_real_relpath if st_obj is not None else None
                    for cand in dict.fromkeys((mp, mp_real)):
                        mount_path_rewrites.append((cand, src_p))
                        if rel_map:
                            mount_relpath_maps[cand] = rel_map

                if not entries:
                    empty_ws = session_dir / "empty_workspace"
                    _ensure_dir_nofollow(empty_ws, mode=0o500, label="empty workspace")
                    mounted_mirrors.append(str(empty_ws))
                elif use_cow_mounts:
                    cow_base = session_dir / "cow"
                    _ensure_dir_nofollow(cow_base, mode=0o700, label="cow base dir")
                    for entry in entries:
                        with _mirror_sync_lock(Path(entry.state_dir)):
                            cow_clone = stack.enter_context(
                                create_cow_mirror_clone(
                                    entry.mirror_root,
                                    clone_base_dir=cow_base,
                                    prefix=f"{entry.project_id}-",
                                )
                            )
                            if allow_edits:
                                pre_snapshots[entry.project_id] = snapshot_cow_tree(cow_clone)
                        cow_paths[entry.project_id] = cow_clone
                        mounted_mirrors.append(str(cow_clone))
                        _register_mount_rewrite(cow_clone, entry)
                        _register_mount_rewrite(entry.mirror_root, entry)
                else:
                    for entry in entries:
                        mounted_mirrors.append(entry.mirror_root)
                        _register_mount_rewrite(entry.mirror_root, entry)

                rehydrator = StreamingTextRehydrator(
                    airlock_session=airlock_session,
                    mirror_stores=mirror_stores,
                    mount_path_rewrites=mount_path_rewrites,
                    mount_relpath_maps=mount_relpath_maps,
                    on_oracle_block=_on_oracle_block,
                )

                if spec.cli == "claude":
                    prepared = _prepare_claude_turn(
                        cli_binary=cli_binary,
                        cli_model=spec.cli_model,
                        effort=effort,
                        mounted_mirrors=mounted_mirrors,
                        project_ids=project_ids,
                        settings=ctrl,
                        settings_path=eff_settings_path,
                        mirrors_root=eff_mirrors_root,
                        proposals_dir=eff_proposals_dir,
                        audit_log_path=eff_audit_path,
                        session_dir=session_dir,
                        home_dir=eff_home,
                        base_env=eff_env,
                        mcp_command=mcp_command,
                        mcp_env=mcp_env,
                        masked_prompt=masked_prompt,
                        python_executable=eff_py,
                    )
                elif spec.cli == "codex":
                    prepared = _prepare_codex_turn(
                        cli_binary=cli_binary,
                        cli_model=spec.cli_model,
                        effort=effort,
                        mounted_mirrors=mounted_mirrors,
                        project_ids=project_ids,
                        settings=ctrl,
                        session_dir=session_dir,
                        home_dir=eff_home,
                        base_env=eff_env,
                        mcp_command=mcp_command,
                        mcp_env=mcp_env,
                        masked_prompt=masked_prompt,
                    )
                else:
                    prepared = _prepare_antigravity_turn(
                        cli_binary=cli_binary,
                        cli_model=spec.cli_model,
                        effort=effort,
                        mounted_mirrors=mounted_mirrors,
                        project_ids=project_ids,
                        settings=ctrl,
                        session_dir=session_dir,
                        home_dir=eff_home,
                        base_env=eff_env,
                        mcp_command=mcp_command,
                        mcp_env=mcp_env,
                        masked_prompt=masked_prompt,
                        python_executable=eff_py,
                    )

                final_text, prompt_tokens, completion_tokens = _run_streaming_cli_subprocess(
                    prepared,
                    rehydrator=rehydrator,
                    max_wall_seconds=float(ctrl.sandbox_max_wall_seconds),
                    on_text_delta=_emit_sse_text if stream else None,
                    collect_full_text=True,
                    popen_fn=self.popen_fn,
                )

                if allow_edits and cow_paths:
                    staged = stage_cow_edits(
                        entries,
                        cow_paths,
                        pre_snapshots,
                        proposals_dir=eff_proposals_dir,
                        keystore=eff_keystore,
                        keystore_dir=eff_keystore_dir,
                    )

            # One-Way Sealed Private Cloud AI (TEE) / Local AI Subagent post-Frontier step:
            # Compute sealed_block using pure Frontier findings BEFORE emitting host sections.
            sealed_block = ""
            queued_requests = read_sealed_tee_requests(sealed_tee_request_file)
            matched_strict = select_matching_strict_files(
                entries=entries,
                mirror_stores=mirror_stores,
                user_prompt=latest_user_prompt,
                frontier_output=final_text,
                explicit_requests=queued_requests,
                include_normal_files=False,
            )
            if queued_requests or matched_strict:
                sealed_block, used_subagent, read_count = self._run_sealed_subagent(
                    ctrl=ctrl,
                    enclave_turns=enclave_turns,
                    frontier_findings=final_text,
                    queued_requests=queued_requests,
                    matched_strict=matched_strict,
                    eff_env=eff_env,
                    eff_home=eff_home,
                )
                if sealed_block:
                    tee_subagent_used = used_subagent
                    tee_files_count = read_count
                    if used_subagent:
                        privacy_headers["X-Privacy-TEE-Subagent"] = "1"
                        privacy_headers["X-Privacy-TEE-Files"] = str(read_count)

            # Before appending any host section (Review & Apply footer or Sealed TEE block),
            # close any unclosed HTML comment and/or Markdown code fence left open by untrusted
            # Frontier output in both raw and comment-stripped views so neither comment-stripping
            # chat clients nor `_strip_fenced_code_blocks` can ever swallow authentic host sections.
            if staged is not None or sealed_block:
                delimiter_close = _closing_suffix_for_unclosed_delimiters(final_text)
                if delimiter_close:
                    final_text += delimiter_close
                    if stream:
                        _emit_sse_text(delimiter_close)

            # Emit the authentic host Review & Apply footer strictly BEFORE any Sealed TEE section
            # so HTML-comment-stripping chat clients never lose the host footer when
            # `strip_sealed_tee_sections` strips from `### 🔒 Private Cloud AI ...` through `\Z`.
            if staged is not None:
                footer = (
                    f"\n\nReview & Apply: staged {len(staged.files)} file(s) as "
                    f"`{staged.proposal_id}` — reply `apply` to save, `discard` to drop, "
                    f"or review at {resolved_dashboard_base_url}/#proposals/{staged.proposal_id} "
                    f"(`privacy-kit proposals review {staged.proposal_id}`)."
                )
                final_text += footer
                if stream:
                    _emit_sse_text(footer)

            if sealed_block:
                appended_chunk = ("\n\n" if final_text.strip() else "") + sealed_block
                final_text += appended_chunk
                if stream:
                    _emit_sse_text(appended_chunk)

            if stream:
                _ensure_sse_started()
                if not first_chunk_sent:
                    _write_sse_item(
                        {
                            "id": completion_id,
                            "object": "chat.completion.chunk",
                            "created": created_ts,
                            "model": response_model,
                            "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}],
                        }
                    )
                _write_sse_item(
                    {
                        "id": completion_id,
                        "object": "chat.completion.chunk",
                        "created": created_ts,
                        "model": response_model,
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    }
                )
                _write_sse_item("[DONE]")

            _record_bridge_telemetry(
                audit_ledger=audit_ledger,
                shield_event_log=shield_event_log,
                request_id=eff_req_id,
                trace_id=eff_trace_id,
                model_id=response_model,
                cli=spec.cli,
                outcome="ok",
                verdict="protected" if (entities_masked_counts or permanently_removed_counts) else "pass",
                bytes_outbound=bytes_outbound,
                latency_ms=(time.monotonic() - started) * 1000.0,
                entities_masked_counts=entities_masked_counts,
                permanently_removed_counts=permanently_removed_counts,
                hidden_items=hidden_items,
                images_processed_local=images_processed_local,
                leak_guard_passed=True,
                proposal_id=staged.proposal_id if staged is not None else None,
                warnings=_collect_warnings(),
                tee_subagent_used=tee_subagent_used,
                tee_files_count=tee_files_count,
            )

            if stream:
                return SandboxBridgeResult(
                    streamed=True,
                    response_body=None,
                    privacy_headers=privacy_headers,
                    staged_proposal_id=staged.proposal_id if staged is not None else None,
                )

            resp_body = {
                "id": completion_id,
                "object": "chat.completion",
                "created": created_ts,
                "model": response_model,
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": final_text},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "total_tokens": prompt_tokens + completion_tokens,
                },
            }
            return SandboxBridgeResult(
                streamed=False,
                response_body=resp_body,
                privacy_headers=privacy_headers,
                staged_proposal_id=staged.proposal_id if staged is not None else None,
            )
        except SandboxBridgeError as exc:
            _record_bridge_telemetry(
                audit_ledger=audit_ledger,
                shield_event_log=shield_event_log,
                request_id=eff_req_id,
                trace_id=eff_trace_id,
                model_id=response_model,
                cli=spec.cli,
                outcome="error" if exc.http_status >= 500 else "blocked_policy",
                verdict="error" if exc.http_status >= 500 else "blocked",
                bytes_outbound=bytes_outbound if exc.http_status >= 500 else 0,
                latency_ms=(time.monotonic() - started) * 1000.0,
                entities_masked_counts=entities_masked_counts,
                permanently_removed_counts=permanently_removed_counts,
                hidden_items=hidden_items,
                images_processed_local=images_processed_local,
                leak_guard_passed=(exc.error_code != "outbound_leak_blocked"),
                error_code=exc.error_code,
                warnings=_collect_warnings(),
            )
            if stream and sse_started and on_sse_chunk is not None:
                try:
                    on_sse_chunk(
                        {
                            "error": {
                                "type": exc.error_type,
                                "code": exc.error_code,
                                "message": sanitize_audit_text(str(exc), max_length=240),
                            }
                        }
                    )
                    on_sse_chunk("[DONE]")
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                return SandboxBridgeResult(
                    streamed=True,
                    response_body=None,
                    privacy_headers=privacy_headers,
                )
            raise
        except _ClientDisconnectedError:
            _record_bridge_telemetry(
                audit_ledger=audit_ledger,
                shield_event_log=shield_event_log,
                request_id=eff_req_id,
                trace_id=eff_trace_id,
                model_id=response_model,
                cli=spec.cli,
                outcome="error",
                verdict="error",
                bytes_outbound=bytes_outbound,
                latency_ms=(time.monotonic() - started) * 1000.0,
                entities_masked_counts=entities_masked_counts,
                permanently_removed_counts=permanently_removed_counts,
                hidden_items=hidden_items,
                images_processed_local=images_processed_local,
                leak_guard_passed=True,
                error_code="client_disconnected",
                warnings=_collect_warnings(),
            )
            return SandboxBridgeResult(
                streamed=True,
                response_body=None,
                privacy_headers=privacy_headers,
            )
        finally:
            _cleanup_session_dir(session_dir, base_real=base_real)

    def _handle_chat_proposal_command(
        self,
        *,
        cmd: ChatProposalCommand,
        raw_messages: Any,
        stream: bool,
        ctrl: ControlCenterSettings,
        response_model: str,
        eff_req_id: str,
        eff_trace_id: str,
        eff_mirrors_root: Path,
        eff_proposals_dir: Path,
        eff_keystore: MirrorKeyStore | None,
        eff_keystore_dir: Path | None,
        resolved_dashboard_base_url: str,
        audit_ledger: AuditLedger | None,
        shield_event_log: LocalShieldEventLog | None,
        on_sse_start: Callable[[Mapping[str, str]], None] | None,
        on_sse_chunk: Callable[[Mapping[str, Any] | str], None] | None,
        started: float,
        proposal_apply_fn: Callable[..., Mapping[str, Any]] | None,
        proposal_reject_fn: Callable[[str], Mapping[str, Any]] | None,
    ) -> SandboxBridgeResult:
        """Execute a host-intercepted `apply` / `apply force` / `discard` command with 0 cloud bytes."""
        resolved_pid = cmd.proposal_id or find_thread_staged_proposal_id(raw_messages)
        action_result: Mapping[str, Any] | None = None

        if resolved_pid is not None:
            if cmd.action == "apply":
                if proposal_apply_fn is not None:
                    action_result = proposal_apply_fn(
                        resolved_pid,
                        force=cmd.force,
                        enforce_deterministic_risk_gate=True,
                    )
                else:
                    action_result = _apply_proposal_standalone(
                        resolved_pid,
                        force=cmd.force,
                        enforce_deterministic_risk_gate=True,
                        mirrors_root=eff_mirrors_root,
                        proposals_dir=eff_proposals_dir,
                        ctrl=ctrl,
                        keystore=eff_keystore,
                        keystore_dir=eff_keystore_dir,
                    )
            else:
                if proposal_reject_fn is not None:
                    action_result = proposal_reject_fn(resolved_pid)
                else:
                    action_result = _reject_proposal_standalone(
                        resolved_pid,
                        proposals_dir=eff_proposals_dir,
                    )

        known_roots: list[Path | str | None] = [eff_mirrors_root, eff_proposals_dir]
        try:
            for entry in load_onboarded_mirrors(eff_mirrors_root, allow_empty=True):
                if entry.source_root:
                    known_roots.append(entry.source_root)
                if entry.mirror_root:
                    known_roots.append(entry.mirror_root)
                if entry.state_dir:
                    known_roots.append(entry.state_dir)
        except Exception:
            pass

        reply_text, outcome, error_code = _format_chat_proposal_reply(
            cmd=cmd,
            proposal_id=resolved_pid,
            result=action_result,
            dashboard_base_url=resolved_dashboard_base_url,
            known_roots=known_roots,
        )

        completion_id = f"chatcmpl-{uuid.uuid4().hex[:20]}"
        created_ts = int(time.time())
        privacy_headers = {
            "X-Privacy-Tier": Tier.TIER_1_LOCAL.value,
            "X-Privacy-Preset": Preset.LOCAL.value,
            "X-Privacy-Trace-Id": eff_trace_id,
            "X-Privacy-Sandbox-Cli": "host_proposal",
        }

        if stream:
            try:
                if on_sse_start is not None:
                    on_sse_start(privacy_headers)
                if on_sse_chunk is not None:
                    on_sse_chunk(
                        {
                            "id": completion_id,
                            "object": "chat.completion.chunk",
                            "created": created_ts,
                            "model": response_model,
                            "choices": [{"index": 0, "delta": {"role": "assistant"}, "finish_reason": None}],
                        }
                    )
                    on_sse_chunk(
                        {
                            "id": completion_id,
                            "object": "chat.completion.chunk",
                            "created": created_ts,
                            "model": response_model,
                            "choices": [{"index": 0, "delta": {"content": reply_text}, "finish_reason": None}],
                        }
                    )
                    on_sse_chunk(
                        {
                            "id": completion_id,
                            "object": "chat.completion.chunk",
                            "created": created_ts,
                            "model": response_model,
                            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                        }
                    )
                    on_sse_chunk("[DONE]")
            except OSError:
                pass

        verdict = "pass" if outcome == "ok" else ("blocked" if outcome == "blocked_policy" else "error")
        _record_bridge_telemetry(
            audit_ledger=audit_ledger,
            shield_event_log=shield_event_log,
            request_id=eff_req_id,
            trace_id=eff_trace_id,
            model_id=response_model,
            cli="host_proposal",
            outcome=outcome,
            verdict=verdict,
            bytes_outbound=0,
            latency_ms=(time.monotonic() - started) * 1000.0,
            entities_masked_counts={},
            permanently_removed_counts={},
            hidden_items=(),
            images_processed_local=0,
            leak_guard_passed=True,
            error_code=error_code,
            proposal_id=resolved_pid,
        )

        if stream:
            return SandboxBridgeResult(
                streamed=True,
                response_body=None,
                privacy_headers=privacy_headers,
            )

        resp_body = {
            "id": completion_id,
            "object": "chat.completion",
            "created": created_ts,
            "model": response_model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": reply_text},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
            },
        }
        return SandboxBridgeResult(
            streamed=False,
            response_body=resp_body,
            privacy_headers=privacy_headers,
        )

    def _invoke_tee_chat(
        self,
        *,
        backend: SealedBackendConfig,
        messages: Sequence[Mapping[str, Any]],
        loaded_files: Sequence[LoadedLocalFile],
        mode: Literal["subagent", "direct_tee"],
    ) -> dict[str, Any]:
        if self.tee_chat_fn is not None:
            raw_res = self.tee_chat_fn(
                backend=backend,
                messages=messages,
                loaded_files=tuple(loaded_files),
                mode=mode,
            )
            if isinstance(raw_res, str):
                return {"content": raw_res, "prompt_tokens": 0, "completion_tokens": 0, "bytes_sent": 0}
            if isinstance(raw_res, Mapping):
                return dict(raw_res)
            raise TeeSubagentError(
                "Invalid response from sealed private chat backend.",
                http_status=502,
                error_type="upstream_error",
                error_code="tee_invalid_response",
            )
        return dispatch_sealed_private_chat(backend=backend, messages=messages)

    def _run_sealed_subagent(
        self,
        *,
        ctrl: ControlCenterSettings,
        enclave_turns: Sequence[tuple[str, str]],
        frontier_findings: str,
        queued_requests: Sequence[Any],
        matched_strict: Sequence[Any],
        eff_env: Mapping[str, str],
        eff_home: Path,
    ) -> tuple[str, bool, int]:
        """Execute the one-way sealed TEE/Local subagent and return `(markdown_block, used_backend, files_count)`."""
        try:
            backend = resolve_sealed_private_backend(
                ctrl,
                env=eff_env,
                home_dir=eff_home,
                require_tee=False,
            )
        except TeeSubagentError as exc:
            if exc.error_code == "tee_strict_policy_blocked":
                block = format_sealed_tee_section(
                    engine_label="Privacy Shield",
                    status_note="Sensitive files blocked by policy (0 bytes sent)",
                    answer_text=(
                        "Sensitive file handling is set to Block. "
                        "No sensitive files were read or sent to Private Cloud AI or Local AI."
                    ),
                )
                return block, False, 0
            block = format_sealed_tee_section(
                engine_label="Private Cloud AI",
                status_note="Unavailable (0 bytes sent to regular cloud AI)",
                answer_text=sanitize_audit_text(str(exc), max_length=240),
            )
            return block, False, 0

        loaded_files = read_local_files_for_tee(matched_strict)
        if not loaded_files and not queued_requests:
            return "", False, 0

        enclave_messages = build_enclave_messages(
            enclave_turns=enclave_turns,
            loaded_files=loaded_files,
            frontier_findings=frontier_findings,
            explicit_requests=queued_requests,
            mode="subagent",
            extra_system_prompt=ctrl.extra_system_prompt,
        )

        try:
            resp = self._invoke_tee_chat(
                backend=backend,
                messages=enclave_messages,
                loaded_files=loaded_files,
                mode="subagent",
            )
        except TeeSubagentError as exc:
            err_block = format_sealed_tee_section(
                engine_label=backend.engine_label,
                status_note="Unavailable (fail-closed; 0 bytes sent to regular cloud AI)",
                answer_text=sanitize_audit_text(str(exc), max_length=320),
            )
            return err_block, False, 0

        answer_text = _defang_untrusted_proposal_markers(
            str(resp.get("content") or "").strip(),
            defang_sealed_headings=False,
        ) or (
            "No additional details found in the matched sensitive local files."
        )
        sealed_block = format_sealed_tee_section(
            engine_label=backend.engine_label,
            answer_text=answer_text,
            file_paths=[f.real_relpath for f in loaded_files],
        )
        return sealed_block, True, len(loaded_files)

    def _handle_explicit_tee_completion(
        self,
        *,
        payload: Mapping[str, Any],
        spec: SandboxBridgeModelSpec,
        stream: bool,
        ctrl: ControlCenterSettings,
        raw_model: str,
        eff_req_id: str,
        eff_trace_id: str,
        eff_mirrors_root: Path,
        eff_keystore: MirrorKeyStore | None,
        eff_keystore_dir: Path | None,
        eff_vision: LocalVisionReader | None,
        eff_env: Mapping[str, str],
        eff_home: Path,
        proxy_image_policy_mode: ImagePolicyMode | None,
        audit_ledger: AuditLedger | None,
        shield_event_log: LocalShieldEventLog | None,
        on_sse_start: Callable[[Mapping[str, str]], None] | None,
        on_sse_chunk: Callable[[Mapping[str, Any] | str], None] | None,
        started: float,
        record_blocked: Callable[..., None],
    ) -> SandboxBridgeResult:
        """Handle explicit `sandbox-airlock-tee` requests directly via verified loopback E2EE TEE."""
        response_model = raw_model or spec.model_id
        try:
            backend = resolve_sealed_private_backend(
                ctrl,
                env=eff_env,
                home_dir=eff_home,
                require_tee=True,
            )
        except TeeSubagentError as exc:
            record_blocked(
                cli_label="tee",
                outcome="blocked_policy" if exc.http_status == 403 else "unavailable",
                verdict="blocked",
                error_code=exc.error_code,
            )
            raise SandboxBridgeError(
                str(exc),
                http_status=exc.http_status,
                error_type=exc.error_type,
                error_code=exc.error_code,
            ) from exc

        try:
            entries = load_onboarded_mirrors(eff_mirrors_root, allow_empty=True)
        except SandboxCliSecurityError as exc:
            raise SandboxBridgeSecurityError(str(exc)) from exc
        mirror_stores = _load_mirror_pseudonym_stores(
            entries,
            keystore=eff_keystore,
            keystore_dir=eff_keystore_dir,
        )
        airlock_session = _build_seeded_airlock_session(
            ctrl,
            mirror_stores,
            session_id=f"bridge-tee:{eff_req_id}",
        )

        eff_proxy_img_policy = (
            proxy_image_policy_mode if proxy_image_policy_mode is not None else self.image_policy_mode
        )
        raw_turns, images_processed_local = _extract_and_validate_openai_messages(
            payload.get("messages"),
            settings=ctrl,
            airlock_session=airlock_session,
            vision_reader=eff_vision,
            proxy_image_policy_mode=eff_proxy_img_policy,
        )
        enclave_turns = clean_sealed_markers_for_enclave(raw_turns)
        latest_user_prompt = ""
        for _role, _content in reversed(raw_turns):
            if _role == "user" and _content.strip():
                latest_user_prompt = _content
                break
        if not latest_user_prompt:
            for _role, _content in reversed(raw_turns):
                if _content.strip():
                    latest_user_prompt = _content
                    break
        if not latest_user_prompt:
            raise SandboxBridgeError(
                "Conversation contains no prompt text to process.",
                http_status=400,
                error_type="invalid_request_error",
                error_code="empty_prompt",
            )

        matched_files = select_matching_strict_files(
            entries=entries,
            mirror_stores=mirror_stores,
            user_prompt=latest_user_prompt,
            include_normal_files=True,
        )
        loaded_files = read_local_files_for_tee(matched_files)
        enclave_messages = build_enclave_messages(
            enclave_turns=enclave_turns,
            loaded_files=loaded_files,
            mode="direct_tee",
            extra_system_prompt=ctrl.extra_system_prompt,
        )

        try:
            resp = self._invoke_tee_chat(
                backend=backend,
                messages=enclave_messages,
                loaded_files=loaded_files,
                mode="direct_tee",
            )
        except TeeSubagentError as exc:
            record_blocked(
                cli_label="tee",
                outcome="unavailable" if exc.http_status >= 500 else "blocked_policy",
                verdict="error" if exc.http_status >= 500 else "blocked",
                error_code=exc.error_code,
                imgs=images_processed_local,
            )
            raise SandboxBridgeError(
                str(exc),
                http_status=exc.http_status,
                error_type=exc.error_type,
                error_code=exc.error_code,
            ) from exc

        def _safe_nonneg_int(raw_val: Any, default: int = 0) -> int:
            if isinstance(raw_val, bool) or raw_val is None:
                return default
            try:
                return max(0, int(raw_val))
            except (TypeError, ValueError):
                return default

        answer = _defang_untrusted_proposal_markers(
            str(resp.get("content") or "").strip(),
            defang_sealed_headings=False,
        )
        prompt_tokens = _safe_nonneg_int(resp.get("prompt_tokens"), 0)
        completion_tokens = _safe_nonneg_int(resp.get("completion_tokens"), 0)
        default_bytes_sent = len(json.dumps(enclave_messages, ensure_ascii=False).encode("utf-8"))
        bytes_sent = _safe_nonneg_int(resp.get("bytes_sent"), default_bytes_sent) or default_bytes_sent

        final_text = format_sealed_tee_section(
            engine_label=backend.engine_label,
            answer_text=answer,
            file_paths=[f.real_relpath for f in loaded_files],
            status_note="" if loaded_files else "No matching local files read",
            include_divider=False,
        )

        completion_id = f"chatcmpl-{uuid.uuid4().hex[:20]}"
        created_ts = int(time.time())
        privacy_headers = {
            "X-Privacy-Tier": "tee_enclave",
            "X-Privacy-Preset": Preset.SAFE_FRONTIER.value,
            "X-Privacy-Trace-Id": eff_trace_id,
            "X-Privacy-Sandbox-Cli": "tee",
            "X-Privacy-TEE-Files": str(len(loaded_files)),
        }

        if stream:
            try:
                if on_sse_start is not None:
                    on_sse_start(privacy_headers)
                if on_sse_chunk is not None:
                    on_sse_chunk(
                        {
                            "id": completion_id,
                            "object": "chat.completion.chunk",
                            "created": created_ts,
                            "model": response_model,
                            "choices": [
                                {"index": 0, "delta": {"role": "assistant", "content": final_text}, "finish_reason": None}
                            ],
                        }
                    )
                    on_sse_chunk(
                        {
                            "id": completion_id,
                            "object": "chat.completion.chunk",
                            "created": created_ts,
                            "model": response_model,
                            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                        }
                    )
                    on_sse_chunk("[DONE]")
            except (BrokenPipeError, ConnectionResetError):
                pass

        _record_bridge_telemetry(
            audit_ledger=audit_ledger,
            shield_event_log=shield_event_log,
            request_id=eff_req_id,
            trace_id=eff_trace_id,
            model_id=response_model,
            cli="tee",
            outcome="ok",
            verdict="protected",
            bytes_outbound=bytes_sent,
            latency_ms=(time.monotonic() - started) * 1000.0,
            entities_masked_counts={},
            permanently_removed_counts={},
            hidden_items=(),
            images_processed_local=images_processed_local,
            leak_guard_passed=True,
            tee_subagent_used=False,
            tee_files_count=len(loaded_files),
        )

        if stream:
            return SandboxBridgeResult(
                streamed=True,
                response_body=None,
                privacy_headers=privacy_headers,
            )

        resp_body = {
            "id": completion_id,
            "object": "chat.completion",
            "created": created_ts,
            "model": response_model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": final_text},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": prompt_tokens + completion_tokens,
            },
        }
        return SandboxBridgeResult(
            streamed=False,
            response_body=resp_body,
            privacy_headers=privacy_headers,
        )


def build_default_sandbox_chat_handler(
    *,
    mirrors_root: Path | str | None = None,
    proposals_dir: Path | str | None = None,
    settings_path: Path | str | None = None,
    audit_log_path: Path | str | None = None,
    keystore: MirrorKeyStore | None = None,
    keystore_dir: Path | str | None = None,
    dashboard_port: int = DEFAULT_DASHBOARD_PORT,
    dashboard_base_url: str | None = None,
    **kwargs: Any,
) -> SandboxBridgeHandler:
    """Build the default `SandboxBridgeHandler` wired into `privacy-kit serve`."""
    return SandboxBridgeHandler(
        mirrors_root=mirrors_root,
        proposals_dir=proposals_dir,
        settings_path=settings_path,
        audit_log_path=audit_log_path,
        keystore=keystore,
        keystore_dir=keystore_dir,
        dashboard_port=dashboard_port,
        dashboard_base_url=dashboard_base_url,
        **kwargs,
    )


__all__ = [
    "AI_PRIVACY_KIT_ANTIGRAVITY_BIN_ENV",
    "AI_PRIVACY_KIT_MCP_COMMAND_ENV",
    "AI_PRIVACY_KIT_PUBLIC_URL_ENV",
    "ChatProposalCommand",
    "SANDBOX_BRIDGE_MODELS",
    "SANDBOX_BRIDGE_SCHEMA_VERSION",
    "SANDBOX_REASONING_EFFORTS",
    "SandboxBridgeCli",
    "SandboxBridgeError",
    "SandboxBridgeHandler",
    "SandboxBridgeModelSpec",
    "SandboxBridgeResult",
    "SandboxBridgeSecurityError",
    "StreamingTextRehydrator",
    "build_default_sandbox_chat_handler",
    "discover_antigravity_binary",
    "extract_reasoning_effort",
    "find_thread_staged_proposal_id",
    "is_sandbox_bridge_model",
    "list_sandbox_bridge_models",
    "normalize_public_dashboard_url",
    "parse_chat_proposal_command",
    "resolve_bridge_mcp_command",
    "resolve_dashboard_base_url",
    "resolve_sandbox_bridge_model",
    "strip_airlock_model_prefix",
    "validate_custom_mcp_command",
]
