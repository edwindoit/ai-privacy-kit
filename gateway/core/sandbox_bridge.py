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
  regular file, owned by `os.geteuid()`, executable, `mode & 0o022 == 0`, zero control chars).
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
    SessionVault,
    StreamRehydrator,
    VAULT_SCHEMA_VERSION,
)
from .contracts import (
    ContractValidationError,
    CoreGatewayError,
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
from .keystore import MirrorKeyStore, resolve_default_keystore
from .masked_mirror import (
    MirrorProjectEntry,
    MirrorProjectRegistry,
    MirrorSecurityError,
    ProjectPseudonymStore,
    StagedProposal,
    _ensure_dir_nofollow as _mirror_ensure_dir_nofollow,
    _mirror_sync_lock,
    _safe_rmtree_nofollow,
    create_cow_mirror_clone,
)
from .privacy_mcp import PRIVACY_MCP_TOOL_NAMES, is_tee_vision_allowed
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
    render_antigravity_mirror_guard_script,
    snapshot_cow_tree,
    stage_cow_edits,
    sweep_stale_sandbox_sessions,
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
)
from .tool_restore import ToolProtocolError, parse_image_data_uri
from .vision_reader import (
    LocalVisionReader,
    VisionReaderConfig,
    VisionReaderError,
    VisionSecurityError,
    parse_image_policy_mode,
)


SANDBOX_BRIDGE_SCHEMA_VERSION = "sandbox_bridge.v1"
SandboxBridgeCli = Literal["claude", "codex", "antigravity", "zdr"]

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
_MAX_SSE_EVENT_LINE_BYTES = 2 * 1024 * 1024
_SESSION_PID_FILENAME = ".pid"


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
        cli_model="neon",
        default_effort="high",
        description="Sandboxed Antigravity CLI (Neon) with Masked Mirror confinement",
    ),
    "sandbox-airlock-neon-high": SandboxBridgeModelSpec(
        model_id="sandbox-airlock-neon-high",
        cli="antigravity",
        cli_model="neon",
        default_effort="high",
        description="Sandboxed Antigravity CLI (Neon, high effort) with Masked Mirror confinement",
    ),
    "sandbox-airlock-neon-xhigh": SandboxBridgeModelSpec(
        model_id="sandbox-airlock-neon-xhigh",
        cli="antigravity",
        cli_model="neon",
        default_effort="xhigh",
        description="Sandboxed Antigravity CLI (Neon, extra-high effort) with Masked Mirror confinement",
    ),
    "sandbox-airlock-helium": SandboxBridgeModelSpec(
        model_id="sandbox-airlock-helium",
        cli="antigravity",
        cli_model="helium",
        default_effort="medium",
        description="Sandboxed Antigravity CLI (Helium) with Masked Mirror confinement",
    ),
    "sandbox-airlock-gemini": SandboxBridgeModelSpec(
        model_id="sandbox-airlock-gemini",
        cli="antigravity",
        cli_model="neon",
        default_effort="high",
        description="Sandboxed Antigravity CLI (Gemini) with Masked Mirror confinement",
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


class StreamingTextRehydrator:
    """Streaming-safe rehydrator for Airlock tokens and masked mirror relpaths.

    Buffers ambiguous prefix tails across arbitrary chunk boundaries (e.g. `"PER"` + `"SON_1"`
    or `"<<PER"` + `"SON_a1b2c3_1>>"`), enforces Rehydration Oracle URL/HTML/Markdown-link
    defenses via `StreamRehydrator`, and NEVER restores hard-redacted markers such as
    `[SECRET_REDACTED]` or `[IBAN_REDACTED]`.
    """

    def __init__(
        self,
        *,
        airlock_session: AirlockSession | None = None,
        mirror_stores: Sequence[ProjectPseudonymStore] = (),
        mask_to_real: Mapping[str, str] | None = None,
        mirror_relpath_to_real: Mapping[str, str] | None = None,
        on_oracle_block: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        merged: dict[str, str] = {}

        def _register(token: str, real_val: str) -> None:
            if not isinstance(token, str) or not isinstance(real_val, str):
                return
            if not token or not real_val:
                return
            if _is_hard_redacted_token(token):
                return
            if token not in merged:
                merged[token] = real_val

        # Session vault mappings take highest precedence, then mirror pseudonym & relpath maps,
        # then explicit overrides.
        if airlock_session is not None:
            for tok, real in airlock_session.vault.mask_to_real.items():
                _register(tok, real)
        for store in mirror_stores:
            for tok, real in store.mask_to_real.items():
                _register(tok, real)
            for mir_rel, real_rel in store.mirror_relpath_to_real_relpath.items():
                _register(mir_rel, real_rel)
        if mask_to_real:
            for tok, real in mask_to_real.items():
                _register(tok, real)
        if mirror_relpath_to_real:
            for mir_rel, real_rel in mirror_relpath_to_real.items():
                _register(mir_rel, real_rel)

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
        return self._inner.feed(chunk)

    def finish(self) -> str:
        return self._inner.finish()

    def abort(self) -> None:
        self._inner.abort()

    def rehydrate(self, text: str) -> str:
        if not text:
            return ""
        return self.feed(text) + self.finish()


# ---------------------------------------------------------------------------
# Custom MCP Command & Antigravity Binary Discovery (Fail-Closed)
# ---------------------------------------------------------------------------


def validate_custom_mcp_command(raw_command: str) -> Path:
    """Strictly validate env-only `AI_PRIVACY_KIT_MCP_COMMAND` (`O_NOFOLLOW`, owner, perms).

    Requirements (fail closed on any violation):
    - Non-empty absolute path string with zero control characters and no `..` traversal.
    - Non-symlink regular file (`O_NOFOLLOW | O_NONBLOCK` + `fstat`).
    - Owned by current effective UID (`os.geteuid()`).
    - Executable by owner (`mode & 0o100 != 0` and `os.access(..., os.X_OK)`).
    - NOT group- or world-writable (`mode & 0o022 == 0`).
    """
    if not isinstance(raw_command, str) or not raw_command.strip():
        raise SandboxBridgeSecurityError(
            f"{AI_PRIVACY_KIT_MCP_COMMAND_ENV} must be a non-empty absolute executable path.",
            http_status=500,
            error_type="server_error",
            error_code="invalid_mcp_command",
        )
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_command):
        raise SandboxBridgeSecurityError(
            f"{AI_PRIVACY_KIT_MCP_COMMAND_ENV} must not contain control characters.",
            http_status=500,
            error_type="server_error",
            error_code="invalid_mcp_command",
        )
    cleaned = raw_command.strip()
    if cleaned.startswith("~"):
        raise SandboxBridgeSecurityError(
            f"{AI_PRIVACY_KIT_MCP_COMMAND_ENV} must be an explicit absolute path (no '~').",
            http_status=500,
            error_type="server_error",
            error_code="invalid_mcp_command",
        )
    path = Path(cleaned)
    if not path.is_absolute():
        raise SandboxBridgeSecurityError(
            f"{AI_PRIVACY_KIT_MCP_COMMAND_ENV} must be an absolute path.",
            http_status=500,
            error_type="server_error",
            error_code="invalid_mcp_command",
        )
    if ".." in path.parts:
        raise SandboxBridgeSecurityError(
            f"{AI_PRIVACY_KIT_MCP_COMMAND_ENV} must not contain '..' path segments.",
            http_status=500,
            error_type="server_error",
            error_code="invalid_mcp_command",
        )
    try:
        reject_symlinks(path, error_cls=SandboxBridgeSecurityError, label=AI_PRIVACY_KIT_MCP_COMMAND_ENV)
        parent_fd, leaf_name = open_parent_dir_nofollow(
            path,
            create_missing=False,
            error_cls=SandboxBridgeSecurityError,
            label=AI_PRIVACY_KIT_MCP_COMMAND_ENV,
        )
    except (SandboxBridgeSecurityError, FileNotFoundError, OSError) as exc:
        raise SandboxBridgeSecurityError(
            f"Invalid {AI_PRIVACY_KIT_MCP_COMMAND_ENV}: {exc}",
            http_status=500,
            error_type="server_error",
            error_code="invalid_mcp_command",
        ) from exc

    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(leaf_name, flags, dir_fd=parent_fd)
        except OSError as exc:
            raise SandboxBridgeSecurityError(
                f"Refusing {AI_PRIVACY_KIT_MCP_COMMAND_ENV} (symlink or unreadable): {exc}",
                http_status=500,
                error_type="server_error",
                error_code="invalid_mcp_command",
            ) from exc
        try:
            st = os.fstat(fd)
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)

    if not stat.S_ISREG(st.st_mode):
        raise SandboxBridgeSecurityError(
            f"{AI_PRIVACY_KIT_MCP_COMMAND_ENV} must point to a regular file.",
            http_status=500,
            error_type="server_error",
            error_code="invalid_mcp_command",
        )
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        raise SandboxBridgeSecurityError(
            f"{AI_PRIVACY_KIT_MCP_COMMAND_ENV} must be owned by the current user.",
            http_status=500,
            error_type="server_error",
            error_code="invalid_mcp_command",
        )
    mode_bits = stat.S_IMODE(st.st_mode)
    if (mode_bits & 0o022) != 0:
        raise SandboxBridgeSecurityError(
            f"{AI_PRIVACY_KIT_MCP_COMMAND_ENV} must not be group- or world-writable.",
            http_status=500,
            error_type="server_error",
            error_code="invalid_mcp_command",
        )
    if (mode_bits & 0o100) == 0 or not os.access(str(path), os.X_OK):
        raise SandboxBridgeSecurityError(
            f"{AI_PRIVACY_KIT_MCP_COMMAND_ENV} must be executable by the current user.",
            http_status=500,
            error_type="server_error",
            error_code="invalid_mcp_command",
        )
    return Path(os.path.realpath(str(path)))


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
) -> tuple[tuple[str, ...], dict[str, str]]:
    """Resolve the sandbox MCP server argv and explicit env dict (custom env-only override or default)."""
    explicit_env: dict[str, str] = {
        "AI_PRIVACY_KIT_SETTINGS_PATH": str(settings_path) if settings_path is not None else ":memory:",
        "AI_PRIVACY_KIT_MIRRORS_ROOT": str(mirrors_root),
        "AI_PRIVACY_KIT_PROPOSALS_DIR": str(proposals_dir),
        "AI_PRIVACY_KIT_AUDIT_LOG_PATH": str(audit_log_path),
    }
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


def _is_safe_executable_regular_file(path: Path, *, contained_in: Path | None = None) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return False
    if not os.access(str(path), os.X_OK):
        return False
    if contained_in is not None:
        base_real = os.path.realpath(str(contained_in))
        target_real = os.path.realpath(str(path))
        if target_real != base_real and not target_real.startswith(base_real + os.sep):
            return False
    return True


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
    if override is not None and override.strip():
        raw = override.strip()
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
            raise SandboxBridgeSecurityError(
                f"{AI_PRIVACY_KIT_ANTIGRAVITY_BIN_ENV} must not contain control characters.",
                http_status=500,
                error_type="server_error",
                error_code="invalid_antigravity_bin",
            )
        p = Path(raw)
        if not p.is_absolute() or ".." in p.parts:
            raise SandboxBridgeSecurityError(
                f"{AI_PRIVACY_KIT_ANTIGRAVITY_BIN_ENV} must be a clean absolute path.",
                http_status=500,
                error_type="server_error",
                error_code="invalid_antigravity_bin",
            )
        if not os.path.isfile(str(p)) or not os.access(str(p), os.X_OK):
            return None
        return str(p)

    for name in ("antigravity", "agy"):
        found = eff_which(name)
        if found:
            return found

    t3_root = eff_home / ".t3" / "tools" / "antigravity-acp"
    try:
        root_st = os.lstat(t3_root)
    except OSError:
        return None
    if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
        return None

    for plat_dir_name in _antigravity_platform_candidates(platform_name):
        plat_dir = t3_root / plat_dir_name
        try:
            pst = os.lstat(plat_dir)
        except OSError:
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
            if _is_safe_executable_regular_file(cand, contained_in=plat_dir):
                return str(cand)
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


def _restore_writable_dirs_nofollow(root: Path, *, allowed_parent: Path) -> None:
    """Restore `0700` permissions on `0500` subdirs via `O_NOFOLLOW` + `fchmod` prior to cleanup."""
    parent_real = os.path.realpath(str(allowed_parent))
    root_real = os.path.realpath(str(root))
    if root_real == parent_real or not root_real.startswith(parent_real + os.sep):
        return

    def _walk_fd(dir_fd: int) -> None:
        try:
            os.fchmod(dir_fd, 0o700)
        except OSError:
            pass
        try:
            names = os.listdir(dir_fd)
        except OSError:
            return
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        for name in names:
            try:
                st = os.lstat(name, dir_fd=dir_fd)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                continue
            try:
                child_fd = os.open(name, flags, dir_fd=dir_fd)
            except OSError:
                continue
            try:
                _walk_fd(child_fd)
            finally:
                os.close(child_fd)

    try:
        root_fd = open_dir_nofollow(root, error_cls=SandboxBridgeSecurityError, label="session dir")
    except (FileNotFoundError, SandboxBridgeSecurityError, OSError):
        return
    try:
        _walk_fd(root_fd)
    finally:
        os.close(root_fd)


def _cleanup_session_dir(session_dir: Path, *, base_real: Path) -> None:
    if not session_dir.exists():
        return
    _restore_writable_dirs_nofollow(session_dir, allowed_parent=base_real)
    try:
        _safe_rmtree_nofollow(session_dir, allowed_parent=base_real)
    except (OSError, MirrorSecurityError) as exc:
        if not (isinstance(exc, OSError) and exc.errno == errno.ENOENT):
            raise


# ---------------------------------------------------------------------------
# Mirror Loading, Airlock Seeding, Message Validation & Prompt Masking
# ---------------------------------------------------------------------------


def _load_onboarded_mirrors_optional(
    mirrors_root: Path | None,
) -> tuple[MirrorProjectEntry, ...]:
    """Load onboarded mirrors if present; return empty tuple when no mirrors are onboarded yet."""
    if mirrors_root is None:
        return ()
    reject_symlinks(mirrors_root, error_cls=SandboxBridgeSecurityError, label="mirrors_root")
    registry_path = mirrors_root / MirrorProjectRegistry.FILENAME
    reject_symlinks(registry_path, error_cls=SandboxBridgeSecurityError, label="mirror registry")
    try:
        st = os.lstat(registry_path)
    except FileNotFoundError:
        return ()
    except OSError as exc:
        raise SandboxBridgeSecurityError(f"Unable to inspect mirror registry: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SandboxBridgeSecurityError("Refusing symlink or non-regular mirror registry.")

    reg = MirrorProjectRegistry.load_or_create(mirrors_root)
    valid: list[MirrorProjectEntry] = []
    for entry in reg.list_entries():
        mpath = Path(entry.mirror_root).expanduser()
        reject_symlinks(mpath, error_cls=SandboxBridgeSecurityError, label=f"mirror {entry.project_id}")
        try:
            mst = os.lstat(mpath)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise SandboxBridgeSecurityError(
                f"Unable to inspect mirror {entry.project_id!r}: {exc}"
            ) from exc
        if stat.S_ISLNK(mst.st_mode) or not stat.S_ISDIR(mst.st_mode):
            raise SandboxBridgeSecurityError(
                f"Masked mirror for project {entry.project_id!r} is not a real directory."
            )
        if entry.source_root and os.path.realpath(entry.source_root) == os.path.realpath(str(mpath)):
            raise SandboxBridgeSecurityError(
                f"Refusing to mount raw source folder for project {entry.project_id!r}."
            )
        valid.append(entry)
    return tuple(valid)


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
    vision_reader: LocalVisionReader | None = None,
) -> tuple[list[tuple[str, str]], int]:
    """Validate OpenAI `messages`, reject SSRF image URLs, and describe inline images locally."""
    if not isinstance(raw_messages, list) or not raw_messages:
        raise SandboxBridgeError(
            "Field 'messages' must be a non-empty array.",
            http_status=400,
            error_type="invalid_request_error",
            error_code="invalid_messages",
        )

    eff_vision = vision_reader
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
                        mime_type, img_bytes = parse_image_data_uri(url_val)
                    except ToolProtocolError as exc:
                        raise SandboxBridgeError(
                            str(exc),
                            http_status=exc.http_status if exc.http_status in (400, 413, 422) else 400,
                            error_type="invalid_request_error",
                            error_code=exc.error_code,
                        ) from exc

                    policy_mode = parse_image_policy_mode(settings.image_policy_mode)
                    if policy_mode == "block":
                        raise SandboxBridgeError(
                            "Inline images are blocked by image_policy_mode='block'.",
                            http_status=403,
                            error_type="privacy_policy_error",
                            error_code="image_policy_blocked",
                        )
                    if eff_vision is None:
                        eff_vision = LocalVisionReader(
                            VisionReaderConfig(
                                policy_mode=policy_mode,
                                endpoints=(),
                                enable_ocr_fallback=settings.enable_ocr_fallback,
                            )
                        )
                    try:
                        res = eff_vision.read_image_bytes(
                            img_bytes,
                            declared_mime_type=mime_type,
                            question="Describe this image accurately, preserving visible text and labels.",
                            policy_mode=policy_mode,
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
) -> tuple[str, dict[str, int], dict[str, int], list[LocalHiddenItem], int]:
    """Mask every conversation turn, enforce custom strip terms + leak guard, and assemble prompt."""
    relpath_replacements: list[tuple[str, str]] = []
    seen_real_rel: set[str] = set()
    for store in mirror_stores:
        for real_rel, mir_rel in store.real_relpath_to_mirror_relpath.items():
            if real_rel and mir_rel and real_rel != mir_rel and real_rel not in seen_real_rel:
                seen_real_rel.add(real_rel)
                relpath_replacements.append((real_rel, mir_rel))
    relpath_replacements.sort(key=lambda pair: len(pair[0]), reverse=True)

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

    single_user_only = len(turns_with_extra) == 1 and turns_with_extra[0][0] == "user"
    for role, raw_text in turns_with_extra:
        if not raw_text:
            continue
        prepared_text = raw_text
        for real_rel, mir_rel in relpath_replacements:
            if real_rel in prepared_text:
                prepared_text = prepared_text.replace(real_rel, mir_rel)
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
    allowed_mirror_roots: tuple[str, ...] = ()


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


def _prepare_antigravity_turn(
    *,
    cli_binary: str,
    cli_model: str | None,
    effort: str | None,
    mounted_mirrors: Sequence[str],
    project_ids: Sequence[str],
    settings: ControlCenterSettings,
    session_dir: Path,
    base_env: Mapping[str, str],
    mcp_command: Sequence[str],
    mcp_env: Mapping[str, str],
    masked_prompt: str,
    python_executable: str,
) -> _PreparedCliTurn:
    resolved_mirrors = tuple(os.path.realpath(m) for m in mounted_mirrors)
    allow_edits = bool(settings.sandbox_allow_edits and project_ids)
    allow_exec = bool(settings.sandbox_allow_exec)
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

    agy_settings_file = session_dir / "agy_settings.json"
    agy_settings_payload = {
        "enableTerminalSandbox": True,
        "allowNonWorkspaceAccess": False,
        "disableSlashCommands": True,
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

    return _PreparedCliTurn(
        cli="antigravity",
        argv=tuple(argv),
        cwd=str(agy_workspace),
        env=build_sandbox_child_env(base_env, cli="claude"),
        stdin_payload=stdin_bytes,
        allowed_mirror_roots=resolved_mirrors,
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
    """Fail closed if Claude `system/init` advertises any unauthorized tool or directory."""
    raw_tools = event.get("tools")
    if isinstance(raw_tools, list):
        for tool in raw_tools:
            if not isinstance(tool, str) or not tool.strip():
                continue
            tname = tool.strip()
            if tname.startswith("mcp__privacy_shield__"):
                continue
            if tname not in allowed_tools:
                raise SandboxBridgeSecurityError(
                    f"Claude sandbox init advertised unauthorized tool {tname!r}; aborting fail-closed.",
                    http_status=500,
                    error_type="privacy_policy_error",
                    error_code="sandbox_init_violation",
                )

    for dir_key in ("cwd",):
        dval = event.get(dir_key)
        if isinstance(dval, str) and dval.strip() and allowed_roots:
            if not _path_within_roots(dval, allowed_roots):
                raise SandboxBridgeSecurityError(
                    "Claude sandbox init reported cwd outside mounted masked mirrors; aborting fail-closed.",
                    http_status=500,
                    error_type="privacy_policy_error",
                    error_code="sandbox_init_violation",
                )

    for list_key in ("directories", "additionalDirectories", "allowedDirectories"):
        dlist = event.get(list_key)
        if isinstance(dlist, list) and allowed_roots:
            for item in dlist:
                if isinstance(item, str) and item.strip() and not _path_within_roots(item, allowed_roots):
                    raise SandboxBridgeSecurityError(
                        "Claude sandbox init reported directory outside mounted masked mirrors; aborting fail-closed.",
                        http_status=500,
                        error_type="privacy_policy_error",
                        error_code="sandbox_init_violation",
                    )


@dataclass
class _CliStreamState:
    streamed_any_delta: bool = False
    codex_item_lengths: dict[str, int] = field(default_factory=dict)
    agy_emitted_len: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    error_message: str | None = None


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
    allowed_mirror_roots: Sequence[str] = (),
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
            return ""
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
        if etype == "error":
            err = event.get("error")
            state.error_message = str(err.get("message") if isinstance(err, Mapping) else err or "Claude CLI error")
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
            return ""
        if etype in ("turn.failed", "error"):
            err = event.get("error")
            state.error_message = str(
                err.get("message") if isinstance(err, Mapping) else (event.get("message") or err or "Codex CLI error")
            )
            return ""
        return ""

    # Antigravity `stream-json` events
    if ev_name == "error" or etype == "error":
        err = event.get("error")
        state.error_message = str(
            err.get("message") if isinstance(err, Mapping) else (event.get("message") or err or "Antigravity CLI error")
        )
        return ""

    td = event.get("text_delta")
    if isinstance(td, str) and td:
        state.streamed_any_delta = True
        state.agy_emitted_len += len(td)
        return td

    if etype == "content_block_delta":
        delta = event.get("delta")
        if isinstance(delta, Mapping) and isinstance(delta.get("text"), str) and delta["text"]:
            state.streamed_any_delta = True
            state.agy_emitted_len += len(delta["text"])
            return delta["text"]

    if ev_name in ("assistant", "text_delta", "message_delta") or etype in ("assistant", "text_delta", "message_delta"):
        delta = event.get("delta")
        if isinstance(delta, str) and delta:
            state.streamed_any_delta = True
            state.agy_emitted_len += len(delta)
            return delta
        if isinstance(delta, Mapping) and isinstance(delta.get("text"), str) and delta["text"]:
            state.streamed_any_delta = True
            state.agy_emitted_len += len(delta["text"])
            return delta["text"]
        msg = event.get("message")
        if isinstance(msg, Mapping):
            full_txt = _extract_content_text(msg.get("content"))
            if full_txt and len(full_txt) > state.agy_emitted_len:
                chunk = full_txt[state.agy_emitted_len :]
                state.agy_emitted_len = len(full_txt)
                state.streamed_any_delta = True
                return chunk
        if isinstance(event.get("text"), str) and event["text"] and not state.streamed_any_delta:
            state.streamed_any_delta = True
            state.agy_emitted_len += len(event["text"])
            return event["text"]

    if ev_name == "result" or etype == "result":
        usage = event.get("usage")
        if isinstance(usage, Mapping):
            state.prompt_tokens = int(usage.get("input_tokens") or usage.get("prompt_tokens") or state.prompt_tokens)
            state.completion_tokens = int(
                usage.get("output_tokens") or usage.get("completion_tokens") or state.completion_tokens
            )
        err = event.get("error")
        if err and not state.streamed_any_delta:
            state.error_message = str(err.get("message") if isinstance(err, Mapping) else err)
            return ""
        if not state.streamed_any_delta:
            fallback_txt = event.get("result") or event.get("text")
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

    stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
    stderr_thread.start()

    state = _CliStreamState()
    emitted_parts: list[str] = []
    deadline = time.monotonic() + float(max_wall_seconds)

    def _emit_raw_delta(raw_delta: str) -> None:
        if not raw_delta:
            return
        rehydrated = rehydrator.feed(raw_delta)
        if rehydrated:
            emitted_parts.append(rehydrated)
            if on_text_delta is not None:
                on_text_delta(rehydrated)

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
            allowed_mirror_roots=prepared.allowed_mirror_roots,
        )
        if delta:
            _emit_raw_delta(delta)

    try:
        # Write masked prompt on stdin and close stdin immediately.
        if proc.stdin is not None:
            try:
                proc.stdin.write(prepared.stdin_payload)
                proc.stdin.flush()
            except BrokenPipeError:
                pass
            finally:
                try:
                    proc.stdin.close()
                except OSError:
                    pass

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
                            if proc.poll() is not None:
                                # Drain any final buffered bytes before exiting loop.
                                tail = os.read(stdout_fd, 65536)
                                if tail:
                                    buf.extend(tail)
                                else:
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
                # Supports in-memory mock pipes (e.g. io.BytesIO) in unit tests.
                for raw_line in iter(stdout_pipe.readline, b""):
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

        final_tail = rehydrator.finish()
        if final_tail:
            emitted_parts.append(final_tail)
            if on_text_delta is not None:
                on_text_delta(final_tail)

        return "".join(emitted_parts), state.prompt_tokens, state.completion_tokens
    except (BrokenPipeError, ConnectionResetError, OSError):
        rehydrator.abort()
        _kill_process_group(proc)
        raise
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
) -> None:
    reversibly_masked = sum(int(v) for v in entities_masked_counts.values())
    permanently_removed = sum(int(v) for v in permanently_removed_counts.values())
    items_protected = reversibly_masked + permanently_removed

    merged_counts: dict[str, int] = {k: int(v) for k, v in entities_masked_counts.items()}
    for k, v in permanently_removed_counts.items():
        merged_counts[k] = merged_counts.get(k, 0) + int(v)

    tier = Tier.TIER_3A_AIRLOCK if outcome == "ok" else Tier.TIER_1_LOCAL
    decision = RoutingDecision(
        tier=tier,
        preset=Preset.SAFE_FRONTIER,
        reason=(
            f"Sandboxed {cli} CLI turn completed."
            if outcome == "ok"
            else f"Sandboxed {cli} CLI turn stopped ({error_code or outcome})."
        ),
        leaves_machine_summary=(
            "Zero bytes left this machine; blocked before sandbox launch."
            if bytes_outbound <= 0
            else f"Sent {bytes_outbound} masked byte(s) to sandboxed {cli} CLI."
        ),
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
            warnings=(),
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
        if outcome == "ok":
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
        dashboard_port: int = DEFAULT_DASHBOARD_PORT,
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
        self.dashboard_port = int(dashboard_port)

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
        mirror_keystore: MirrorKeyStore | None = None,
        mirror_keystore_dir: Path | None = None,
        on_sse_start: Callable[[Mapping[str, str]], None] | None = None,
        on_sse_chunk: Callable[[Mapping[str, Any] | str], None] | None = None,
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
            mirror_keystore=mirror_keystore,
            mirror_keystore_dir=mirror_keystore_dir,
            on_sse_start=on_sse_start,
            on_sse_chunk=on_sse_chunk,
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
        mirror_keystore: MirrorKeyStore | None = None,
        mirror_keystore_dir: Path | None = None,
        on_sse_start: Callable[[Mapping[str, str]], None] | None = None,
        on_sse_chunk: Callable[[Mapping[str, Any] | str], None] | None = None,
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

        # 2. Local-only lockdown gate (0 cloud bytes)
        if is_local_only_lockdown(ctrl) or ctrl.default_engine == "local_only":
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

        # 5. Validate messages & process inline base64 images locally (no SSRF, no raw image egress)
        turns, images_processed_local = _extract_and_validate_openai_messages(
            payload.get("messages"),
            settings=ctrl,
            vision_reader=eff_vision,
        )

        # 6. Load mirrors & pseudonym stores, build seeded AirlockSession, mask + leak guard BEFORE CLI discovery/spawn
        entries = _load_onboarded_mirrors_optional(eff_mirrors_root)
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
        try:
            (
                masked_prompt,
                entities_masked_counts,
                permanently_removed_counts,
                hidden_items,
                _custom_hits,
            ) = _format_and_mask_conversation(
                turns,
                airlock_session=airlock_session,
                settings=ctrl,
                mirror_stores=mirror_stores,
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
        rehydrator = StreamingTextRehydrator(
            airlock_session=airlock_session,
            mirror_stores=mirror_stores,
        )

        sse_started = False
        first_chunk_sent = False

        def _ensure_sse_started() -> None:
            nonlocal sse_started
            if stream and not sse_started:
                sse_started = True
                if on_sse_start is not None:
                    on_sse_start(privacy_headers)

        def _emit_sse_text(text_chunk: str) -> None:
            nonlocal first_chunk_sent
            if not stream or not text_chunk:
                return
            _ensure_sse_started()
            delta_obj: dict[str, Any] = {"content": text_chunk}
            if not first_chunk_sent:
                delta_obj["role"] = "assistant"
                first_chunk_sent = True
            if on_sse_chunk is not None:
                on_sse_chunk(
                    {
                        "id": completion_id,
                        "object": "chat.completion.chunk",
                        "created": created_ts,
                        "model": response_model,
                        "choices": [{"index": 0, "delta": delta_obj, "finish_reason": None}],
                    }
                )

        staged: StagedProposal | None = None
        final_text = ""
        prompt_tokens = 0
        completion_tokens = 0

        try:
            with contextlib.ExitStack() as stack:
                cow_paths: dict[str, Path] = {}
                pre_snapshots: dict[str, dict[str, tuple[int, bytes]]] = {}
                mounted_mirrors: list[str] = []

                if not entries:
                    empty_ws = session_dir / "empty_workspace"
                    _ensure_dir_nofollow(empty_ws, mode=0o500, label="empty workspace")
                    mounted_mirrors.append(str(empty_ws))
                elif allow_edits:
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
                            pre_snapshots[entry.project_id] = snapshot_cow_tree(cow_clone)
                        cow_paths[entry.project_id] = cow_clone
                        mounted_mirrors.append(str(cow_clone))
                else:
                    for entry in entries:
                        mounted_mirrors.append(entry.mirror_root)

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
                    popen_fn=self.popen_fn,
                )

                if allow_edits and cow_paths:
                    staged = stage_cow_edits(
                        entries,
                        cow_paths,
                        pre_snapshots,
                        proposals_dir=eff_proposals_dir,
                        keystore=eff_keystore,
                    )
                    if staged is not None:
                        footer = (
                            f"\n\nReview & Apply: staged {len(staged.files)} file(s) as "
                            f"`{staged.proposal_id}` (`privacy-kit proposals review {staged.proposal_id}` "
                            f"or http://{DEFAULT_DASHBOARD_HOST}:{self.dashboard_port}/#proposals)."
                        )
                        final_text += footer
                        if stream:
                            _emit_sse_text(footer)

            if stream:
                _ensure_sse_started()
                if not first_chunk_sent:
                    # Emit empty assistant role delta if model produced no visible text.
                    if on_sse_chunk is not None:
                        on_sse_chunk(
                            {
                                "id": completion_id,
                                "object": "chat.completion.chunk",
                                "created": created_ts,
                                "model": response_model,
                                "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}],
                            }
                        )
                if on_sse_chunk is not None:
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
        except (BrokenPipeError, ConnectionResetError, OSError):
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
            )
            return SandboxBridgeResult(
                streamed=True,
                response_body=None,
                privacy_headers=privacy_headers,
            )
        finally:
            _cleanup_session_dir(session_dir, base_real=base_real)


def build_default_sandbox_chat_handler(
    *,
    mirrors_root: Path | str | None = None,
    proposals_dir: Path | str | None = None,
    settings_path: Path | str | None = None,
    audit_log_path: Path | str | None = None,
    keystore: MirrorKeyStore | None = None,
    keystore_dir: Path | str | None = None,
    dashboard_port: int = DEFAULT_DASHBOARD_PORT,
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
        **kwargs,
    )


__all__ = [
    "AI_PRIVACY_KIT_ANTIGRAVITY_BIN_ENV",
    "AI_PRIVACY_KIT_MCP_COMMAND_ENV",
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
    "is_sandbox_bridge_model",
    "list_sandbox_bridge_models",
    "resolve_bridge_mcp_command",
    "resolve_sandbox_bridge_model",
    "strip_airlock_model_prefix",
    "validate_custom_mcp_command",
]
