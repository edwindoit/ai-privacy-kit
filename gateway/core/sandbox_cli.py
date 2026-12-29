"""1-Command Full-Seatbelt CLI Sandbox Launcher (`privacy-kit claude` / `privacy-kit codex`).

Pure Python 3.11+ stdlib + sibling `gateway.core` modules only.

Provides fail-closed macOS Seatbelt confinement for interactive Claude Code and
Codex CLI sessions locked strictly to onboarded Masked Mirror roots:
- Refuses to run unsandboxed on non-macOS or when `/usr/bin/sandbox-exec` is unavailable
  (dry-run reports `seatbelt_available` without launching).
- Refuses to launch cloud CLIs under local-only lockdown or `default_engine == "local_only"`.
- Refuses to launch with zero onboarded mirrors or any missing `--project` ID, and NEVER
  mounts raw source folders.
- Default read-only mount; `--allow-edits` mounts APFS Copy-on-Write clones (`cp -cRp` with
  safe non-symlink fallback) under `sync.lock`, stages only files edited during the session
  via `StagedProposalStore` on exit, and securely removes the isolated temp session directory
  (`O_NOFOLLOW` + `dir_fd`).
- Zero pathname `os.chmod` (`O_NOFOLLOW | O_NONBLOCK` + `os.fchmod` only) and zero `shell=True`.
"""

from __future__ import annotations

import contextlib
import dataclasses
import errno
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Literal, Mapping, Sequence

from .contracts import ContractValidationError, CoreGatewayError
from .control_center import (
    ControlCenterSettings,
    ControlCenterStore,
    is_local_only_lockdown,
)
from .document_reader import ARCHIVE_EXTENSIONS, SUPPORTED_DOCUMENT_EXTENSIONS
from .keystore import MirrorKeyStore, resolve_default_keystore
from .masked_mirror import (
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
    create_cow_mirror_clone,
    stage_mirror_diff_as_proposal,
)
from .privacy_mcp import PRIVACY_MCP_TOOL_NAMES
from .telemetry import (
    TelemetrySecurityError,
    atomic_write_nofollow,
    open_dir_nofollow,
    read_regular_file_stat_nofollow,
    reject_symlinks,
    validate_executable_path_nofollow,
)

SANDBOX_CLI_SCHEMA_VERSION = "sandbox_cli.v1"
AI_PRIVACY_KIT_MCP_COMMAND_ENV = "AI_PRIVACY_KIT_MCP_COMMAND"
SandboxCliName = Literal["claude", "codex"]
VALID_SANDBOX_CLIS: tuple[str, ...] = ("claude", "codex")

DEFAULT_SANDBOX_EXEC_PATH = "/usr/bin/sandbox-exec"
DEFAULT_DASHBOARD_HOST = "127.0.0.1"
DEFAULT_DASHBOARD_PORT = 8787
MAX_CODEX_AUTH_BYTES = 1024 * 1024  # 1 MiB
DEFAULT_STALE_SESSION_MAX_AGE_SECONDS = 3600.0
_SESSION_PID_FILENAME = ".pid"

CLAUDE_EFFORT_LEVELS: tuple[str, ...] = ("low", "medium", "high", "xhigh", "max")
CODEX_EFFORT_LEVELS: tuple[str, ...] = ("minimal", "low", "medium", "high", "xhigh")

_SAFE_MODEL_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}\Z")

PROTECTED_MIRROR_SEGMENTS: tuple[str, ...] = (".git", "_live", ".agents")

IMAGE_MEDIA_EXTENSIONS: tuple[str, ...] = (
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".gif",
    ".heic",
    ".heif",
    ".bmp",
    ".tif",
    ".tiff",
    ".svg",
    ".ico",
    ".mp3",
    ".wav",
    ".m4a",
    ".ogg",
    ".flac",
    ".mp4",
    ".mov",
    ".avi",
    ".mkv",
    ".webm",
)

DOCUMENT_ARCHIVE_EXTENSIONS: tuple[str, ...] = tuple(
    sorted(
        set(SUPPORTED_DOCUMENT_EXTENSIONS)
        | set(ARCHIVE_EXTENSIONS)
        | {".doc", ".ppt", ".msg", ".gz", ".bz2", ".xz", ".7z", ".rar"}
    )
)

BINARY_TABULAR_EXTENSIONS: tuple[str, ...] = (
    ".xlsx",
    ".xls",
    ".ods",
    ".sqlite",
    ".sqlite3",
    ".db",
    ".parquet",
)
TEXT_TABULAR_EXTENSIONS: tuple[str, ...] = (".csv", ".tsv")
ALL_TABULAR_EXTENSIONS: tuple[str, ...] = TEXT_TABULAR_EXTENSIONS + BINARY_TABULAR_EXTENSIONS

# Strict allowlists for `-- <extra-args>` (all other flags & subcommands are refused fail-closed).
CLAUDE_ALLOWED_BOOL_EXTRA_FLAGS: frozenset[str] = frozenset({
    "--verbose",
    "--ax-screen-reader",
})
CLAUDE_ALLOWED_VALUE_EXTRA_FLAGS: frozenset[str] = frozenset({
    "-n",
    "--name",
})
CLAUDE_ALLOWED_EXTRA_FLAGS: frozenset[str] = (
    CLAUDE_ALLOWED_BOOL_EXTRA_FLAGS | CLAUDE_ALLOWED_VALUE_EXTRA_FLAGS
)
CLAUDE_SUBCOMMANDS: frozenset[str] = frozenset({
    "accept-program",
    "agents",
    "attach",
    "auth",
    "auto-mode",
    "doctor",
    "gateway",
    "help",
    "import",
    "install",
    "kill",
    "logs",
    "mcp",
    "plugin",
    "plugins",
    "purge",
    "respawn",
    "rm",
    "setup-token",
    "stop",
    "ultrareview",
    "update",
    "upgrade",
})

CODEX_ALLOWED_EXTRA_FLAGS: frozenset[str] = frozenset({
    "--no-alt-screen",
})
CODEX_SUBCOMMANDS: frozenset[str] = frozenset({
    "agents",
    "app",
    "app-server",
    "apply",
    "archive",
    "cloud",
    "completion",
    "debug",
    "delete",
    "doctor",
    "e",
    "exec",
    "exec-server",
    "features",
    "fork",
    "help",
    "login",
    "logout",
    "mcp",
    "migrate-nfs-db",
    "migrate-rollouts",
    "plugin",
    "queue",
    "remote-control",
    "resume",
    "review",
    "sandbox",
    "unarchive",
    "update",
})

# Legacy reference sets preserved for introspection/backwards compatibility;
# `validate_extra_args` enforces the strict allowlists above.
CLAUDE_FORBIDDEN_EXTRA_FLAGS: frozenset[str] = frozenset({
    "--settings",
    "--mcp-config",
    "--strict-mcp-config",
    "--setting-sources",
    "--dangerously-skip-permissions",
    "--allow-dangerously-skip-permissions",
    "--permission-mode",
    "--tools",
    "--disallowedtools",
    "--disallowed-tools",
    "--allowedtools",
    "--allowed-tools",
    "--add-dir",
    "--chrome",
    "--bare",
    "--safe-mode",
    "--restricted",
    "--plugin-dir",
    "--plugin-url",
    "--system-prompt",
    "--system-prompt-file",
    "--append-system-prompt",
    "--append-system-prompt-file",
    "--cloud",
    "--remote-control",
    "--worktree",
    "-w",
    "--file",
    "--ide",
    "--desktop",
    "--bg",
    "--background",
    "-r",
    "--resume",
    "-c",
    "--continue",
    "-p",
    "--print",
    "--fork-session",
    "--from-pr",
    "--teleport",
    "--session-id",
    "--system-prompt-snapshot",
    "--debug-file",
    "--agent",
    "--agents",
    "--environment",
    "--brief",
    "--tmux",
    "--permission-prompts",
})

CODEX_FORBIDDEN_EXTRA_FLAGS: frozenset[str] = frozenset({
    "-c",
    "--config",
    "-s",
    "--sandbox",
    "--dangerously-bypass-approvals-and-sandbox",
    "--dangerously-bypass-hook-trust",
    "--approve-for-me",
    "-a",
    "--ask-for-approval",
    "--add-dir",
    "-C",
    "--cd",
    "--search",
    "--enable",
    "--disable",
    "-p",
    "--profile",
    "--cloud",
    "--env",
    "--remote",
    "--remote-auth-token-env",
    "--oss",
    "--local-provider",
    "--worktree",
    "-i",
    "--image",
    "--strict-config",
    "--no-daemon",
})

SCRUBBED_ENV_VARS: frozenset[str] = frozenset({
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "NODE_OPTIONS",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "CDPATH",
    "PYTHONSTARTUP",
    "CLAUDE_CODE_DISABLE_SANDBOX",
    "CODEX_UNSAFE_ALLOW_NO_SANDBOX",
    "AGY_LLM_GATEWAY_API_KEY",
    "AGY_LLM_GATEWAY_HEADERS",
    "AI_PRIVACY_KIT_PUBLIC_URL",
    "AI_PRIVACY_KIT_ALLOWED_HOST_HEADERS",
    "AI_PRIVACY_KIT_SEALED_TEE_REQUEST_FILE",
    "JETSKI_ALLOW_SANDBOX",
})

CODEX_APPROVAL_POLICIES: tuple[str, ...] = ("never", "on-request", "on-failure", "untrusted")

CLAUDE_ALWAYS_DENY_TOOLS: tuple[str, ...] = (
    "WebSearch",
    "WebFetch",
    "Agent",
    "Task",
    "NotebookEdit",
    "mcp__claude_ai_*",
    "mcp__plugin_*",
)

CODEX_DISABLED_FEATURES: tuple[str, ...] = (
    "view_image",
    "memories",
    "browser_use",
    "computer_use",
    "apps",
    "multi_agent",
    "goals",
    "plugins",
    "remote_plugin",
    "browser_use_external",
    "browser_use_full_cdp_access",
    "in_app_browser",
    "in_app_local_automation",
    "image_generation",
)

_SNAPSHOT_SKIP_DIRS: frozenset[str] = frozenset({
    ".git",
    "_live",
    ".agents",
    "__pycache__",
})


class SandboxCliError(CoreGatewayError):
    """Base error for fail-closed CLI sandbox launcher preconditions and runtime errors."""


class SandboxCliSecurityError(SandboxCliError):
    """Raised on flag injection, symlink violations, or unsafe mirror/auth paths."""


class _SandboxSignalTermination(BaseException):
    """Internal control-flow exception raised by scoped SIGTERM/SIGHUP handlers."""

    def __init__(self, signum: int) -> None:
        super().__init__(f"Terminated by signal {signum}")
        self.signum = signum


@dataclass(frozen=True)
class SandboxCliConfig:
    """Validated request options for `privacy-kit claude` or `privacy-kit codex`."""

    cli: SandboxCliName
    projects: tuple[str, ...] = ()
    allow_edits: bool = False
    allow_exec: bool = False
    model: str | None = None
    effort: str | None = None
    extra_args: tuple[str, ...] = ()
    dry_run: bool = False
    settings_path: Path | None = None
    mirrors_root: Path = field(default_factory=lambda: Path.home() / ".local/state/ai-privacy-kit/mirrors")
    proposals_dir: Path = field(default_factory=lambda: Path.home() / ".local/state/ai-privacy-kit/staged-proposals")
    audit_log_path: Path = field(default_factory=lambda: Path.home() / ".local/state/ai-privacy-kit/audit.v2.jsonl")
    dashboard_port: int = DEFAULT_DASHBOARD_PORT

    def __post_init__(self) -> None:
        cli_norm = str(self.cli or "").strip().lower()
        if cli_norm not in VALID_SANDBOX_CLIS:
            raise ContractValidationError(
                f"Unsupported CLI {self.cli!r}; expected one of: {', '.join(VALID_SANDBOX_CLIS)}."
            )
        object.__setattr__(self, "cli", cli_norm)
        if not isinstance(self.allow_edits, bool):
            raise ContractValidationError("allow_edits must be a bool.")
        if not isinstance(self.allow_exec, bool):
            raise ContractValidationError("allow_exec must be a bool.")
        if not isinstance(self.dry_run, bool):
            raise ContractValidationError("dry_run must be a bool.")
        clean_projects: list[str] = []
        seen: set[str] = set()
        for raw_pid in self.projects:
            pid = str(raw_pid or "").strip()
            if pid and pid not in seen:
                seen.add(pid)
                clean_projects.append(pid)
        object.__setattr__(self, "projects", tuple(clean_projects))
        object.__setattr__(self, "model", validate_cli_model(self.model))
        object.__setattr__(self, "effort", validate_cli_effort(cli_norm, self.effort))
        object.__setattr__(self, "extra_args", validate_extra_args(cli_norm, self.extra_args))
        if self.settings_path is not None and not isinstance(self.settings_path, Path):
            object.__setattr__(self, "settings_path", Path(self.settings_path).expanduser())
        if not isinstance(self.mirrors_root, Path):
            object.__setattr__(self, "mirrors_root", Path(self.mirrors_root).expanduser())
        if not isinstance(self.proposals_dir, Path):
            object.__setattr__(self, "proposals_dir", Path(self.proposals_dir).expanduser())
        if not isinstance(self.audit_log_path, Path):
            object.__setattr__(self, "audit_log_path", Path(self.audit_log_path).expanduser())


@dataclass(frozen=True)
class SandboxCliPlan:
    """Generated confinement plan, CLI command, and sandbox config artifacts."""

    cli: SandboxCliName
    platform: str
    seatbelt_available: bool
    cli_binary: str
    cli_available: bool
    allow_edits: bool
    allow_exec: bool
    prefer_deterministic_tables: bool
    projects: tuple[str, ...]
    mounted_mirrors: tuple[str, ...]
    cwd: str
    argv: tuple[str, ...]
    mcp_command: tuple[str, ...]
    boundary_prompt: str
    claude_settings: dict[str, Any] | None = None
    claude_mcp_config: dict[str, Any] | None = None
    claude_guard_source: str | None = None
    codex_config_toml: str | None = None
    codex_auth_present: bool = False

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": SANDBOX_CLI_SCHEMA_VERSION,
            "cli": self.cli,
            "platform": self.platform,
            "seatbelt_available": self.seatbelt_available,
            "cli_binary": self.cli_binary,
            "cli_available": self.cli_available,
            "allow_edits": self.allow_edits,
            "allow_exec": self.allow_exec,
            "prefer_deterministic_tables": self.prefer_deterministic_tables,
            "projects": list(self.projects),
            "mounted_mirrors": list(self.mounted_mirrors),
            "cwd": self.cwd,
            "argv": list(self.argv),
            "mcp_command": list(self.mcp_command),
            "boundary_prompt": self.boundary_prompt,
        }
        if self.cli == "claude":
            payload["claude_settings"] = self.claude_settings
            payload["claude_mcp_config"] = self.claude_mcp_config
            payload["claude_guard_lines"] = (
                len(self.claude_guard_source.splitlines()) if self.claude_guard_source else 0
            )
        else:
            payload["codex_config_toml"] = self.codex_config_toml
            payload["codex_auth_present"] = self.codex_auth_present
        return payload


@dataclass(frozen=True)
class SandboxCliRunResult:
    """Outcome of a dry-run or live Full-Seatbelt sandbox CLI session."""

    ok: bool
    returncode: int
    dry_run: bool
    plan: SandboxCliPlan
    staged_proposal_id: str | None = None
    staged_files_count: int = 0
    staged_projects: tuple[str, ...] = ()
    review_command: str | None = None
    apply_command: str | None = None
    dashboard_url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "ok": self.ok,
            "returncode": self.returncode,
            "dry_run": self.dry_run,
            "plan": self.plan.to_dict(),
        }
        if self.staged_proposal_id is not None:
            out["staged_proposal"] = {
                "proposal_id": self.staged_proposal_id,
                "files_count": self.staged_files_count,
                "projects": list(self.staged_projects),
                "review_command": self.review_command,
                "apply_command": self.apply_command,
                "dashboard_url": self.dashboard_url,
            }
        return out


# ---------------------------------------------------------------------------
# Validation & Environment Helpers
# ---------------------------------------------------------------------------


def validate_cli_model(model: str | None) -> str | None:
    """Validate optional `--model` against safe characters and reject leading dashes."""
    if model is None:
        return None
    if not isinstance(model, str):
        raise SandboxCliSecurityError("model must be a string.")
    cleaned = model.strip()
    if not cleaned:
        return None
    if cleaned.startswith("-") or not _SAFE_MODEL_RE.fullmatch(cleaned):
        raise SandboxCliSecurityError(
            f"Invalid --model value {model!r}; only safe model characters are permitted."
        )
    return cleaned


def validate_cli_effort(cli: str, effort: str | None) -> str | None:
    """Validate optional `--effort` against the CLI's supported effort levels."""
    if effort is None:
        return None
    if not isinstance(effort, str):
        raise SandboxCliSecurityError("effort must be a string.")
    cleaned = effort.strip().lower()
    if not cleaned:
        return None
    allowed = CLAUDE_EFFORT_LEVELS if cli == "claude" else CODEX_EFFORT_LEVELS
    if cleaned not in allowed:
        raise SandboxCliSecurityError(
            f"Invalid --effort value {effort!r} for {cli}; expected one of: {', '.join(allowed)}."
        )
    return cleaned


def _validate_session_name_value(value: Any, *, flag_label: str) -> str:
    if not isinstance(value, str):
        raise SandboxCliSecurityError(f"Expected string value after {flag_label!r}.")
    if "\x00" in value or "\r" in value or "\n" in value:
        raise SandboxCliSecurityError("Control characters in extra_args are not permitted.")
    if not value.strip() or value.startswith("-") or len(value) > 128:
        raise SandboxCliSecurityError(
            f"Invalid value {value!r} for {flag_label!r}; must be a non-empty non-flag name (<=128 chars)."
        )
    return value


def _parse_and_validate_extra_args(
    cli: str,
    extra_args: Sequence[str],
) -> tuple[tuple[str, ...], str | None]:
    """Validate `-- <extra-args>` and split into `(allowed_flags, optional_single_prompt)`."""
    if isinstance(extra_args, (str, bytes, bytearray)):
        raise SandboxCliSecurityError("extra_args must be a sequence of strings.")
    raw_list = list(extra_args)
    if raw_list and raw_list[0] == "--":
        raw_list = raw_list[1:]

    flags: list[str] = []
    prompt: str | None = None
    idx = 0
    total = len(raw_list)
    subcommands = CLAUDE_SUBCOMMANDS if cli == "claude" else CODEX_SUBCOMMANDS

    while idx < total:
        item = raw_list[idx]
        if not isinstance(item, str):
            raise SandboxCliSecurityError("All extra_args entries must be strings.")
        if "\x00" in item or "\r" in item or "\n" in item:
            raise SandboxCliSecurityError("Control characters in extra_args are not permitted.")

        if item.startswith("-"):
            if cli == "claude":
                if item in CLAUDE_ALLOWED_BOOL_EXTRA_FLAGS:
                    flags.append(item)
                    idx += 1
                    continue
                if item in CLAUDE_ALLOWED_VALUE_EXTRA_FLAGS:
                    if idx + 1 >= total:
                        raise SandboxCliSecurityError(
                            f"Missing required value after {item!r} in `privacy-kit claude` extra args."
                        )
                    val = _validate_session_name_value(raw_list[idx + 1], flag_label=item)
                    flags.extend([item, val])
                    idx += 2
                    continue
                if item.startswith("--name="):
                    val = item.split("=", 1)[1]
                    _validate_session_name_value(val, flag_label="--name")
                    flags.append(item)
                    idx += 1
                    continue
                raise SandboxCliSecurityError(
                    f"Refusing security-flag override or non-allowlisted flag {item!r} "
                    "in `privacy-kit claude` extra args."
                )
            if item in CODEX_ALLOWED_EXTRA_FLAGS:
                flags.append(item)
                idx += 1
                continue
            raise SandboxCliSecurityError(
                f"Refusing security-flag override or non-allowlisted flag {item!r} "
                "in `privacy-kit codex` extra args."
            )

        stripped = item.strip()
        if not stripped:
            raise SandboxCliSecurityError(
                f"Refusing empty or whitespace-only positional argument in `privacy-kit {cli}` extra args."
            )
        if stripped.lower() in subcommands:
            cli_label = "Claude" if cli == "claude" else "Codex"
            raise SandboxCliSecurityError(
                f"Refusing {cli_label} subcommand {item!r} in `privacy-kit {cli}` extra args."
            )
        if prompt is not None:
            raise SandboxCliSecurityError(
                f"Refusing multiple positional arguments in `privacy-kit {cli}` extra args "
                "(pass at most one prompt string)."
            )
        prompt = item
        idx += 1

    return tuple(flags), prompt


def validate_extra_args(cli: str, extra_args: Sequence[str]) -> tuple[str, ...]:
    """Validate `-- <extra-args>` against a strict allowlist of safe flags and at most one prompt."""
    flags, prompt = _parse_and_validate_extra_args(cli, extra_args)
    if prompt is not None:
        return (*flags, prompt)
    return flags


def is_seatbelt_available(
    *,
    platform_name: str | None = None,
    sandbox_exec_path: str = DEFAULT_SANDBOX_EXEC_PATH,
) -> bool:
    """Return True only on macOS when `/usr/bin/sandbox-exec` exists and is executable."""
    plat = sys.platform if platform_name is None else str(platform_name)
    if plat != "darwin":
        return False
    return os.path.isfile(sandbox_exec_path) and os.access(sandbox_exec_path, os.X_OK)


def _ensure_dir_nofollow(path: Path, *, mode: int = 0o700, label: str = "directory") -> None:
    """Reuse `masked_mirror._ensure_dir_nofollow` and map security errors cleanly."""
    try:
        _mirror_ensure_dir_nofollow(path, mode=mode, label=label)
    except MirrorSecurityError as exc:
        raise SandboxCliSecurityError(str(exc)) from exc


def _dedupe_preserve_order(items: Sequence[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _toml_quote(value: str) -> str:
    """Encode a string as a safe basic TOML string literal."""
    if "\x00" in value:
        raise SandboxCliSecurityError("NUL byte is not allowed in TOML configuration.")
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\b", "\\b")
        .replace("\t", "\\t")
        .replace("\n", "\\n")
        .replace("\f", "\\f")
        .replace("\r", "\\r")
    )
    return f'"{escaped}"'


def _load_settings_nofollow(settings_path: Path | None) -> ControlCenterSettings:
    """Load ControlCenterSettings fail-closed on symlinks or non-regular files."""
    if settings_path is None:
        return ControlCenterSettings()
    reject_symlinks(settings_path, error_cls=TelemetrySecurityError, label="control center settings")
    try:
        st = os.lstat(settings_path)
    except FileNotFoundError:
        return ControlCenterSettings()
    except OSError as exc:
        raise TelemetrySecurityError(
            f"Refusing to inspect control center settings {settings_path}: {exc}"
        ) from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise TelemetrySecurityError(
            f"Refusing symlink or non-regular control center settings path: {settings_path}"
        )
    return ControlCenterStore(path=settings_path).get()


def _load_selected_mirrors(
    mirrors_root: Path | None,
    requested_projects: Sequence[str] = (),
    *,
    allow_empty: bool = False,
) -> tuple[MirrorProjectEntry, ...]:
    """Load onboarded masked mirrors fail-closed; never allow raw source folders."""
    if mirrors_root is None:
        if allow_empty and not requested_projects:
            return ()
        raise SandboxCliError(
            "Zero onboarded masked mirrors found. Run `privacy-kit mirror onboard <dir>` first."
        )
    reject_symlinks(mirrors_root, error_cls=SandboxCliSecurityError, label="mirrors_root")
    registry_path = mirrors_root / MirrorProjectRegistry.FILENAME
    reject_symlinks(registry_path, error_cls=SandboxCliSecurityError, label="mirror registry")
    try:
        reg_st = os.lstat(registry_path)
    except FileNotFoundError as exc:
        if allow_empty and not requested_projects:
            return ()
        raise SandboxCliError(
            f"No onboarded masked mirrors found at {registry_path}. "
            "Run `privacy-kit mirror onboard <dir>` first."
        ) from exc
    except OSError as exc:
        raise SandboxCliSecurityError(
            f"Unable to inspect mirror registry {registry_path}: {exc}"
        ) from exc
    if stat.S_ISLNK(reg_st.st_mode) or not stat.S_ISREG(reg_st.st_mode):
        raise SandboxCliSecurityError(f"Refusing symlink or non-regular mirror registry: {registry_path}")

    reg = MirrorProjectRegistry.load_or_create(mirrors_root)
    selected: list[MirrorProjectEntry] = []
    if requested_projects:
        for pid in requested_projects:
            entry = reg.get(pid)
            if entry is None:
                raise SandboxCliError(
                    f"Requested project {pid!r} is not onboarded in {registry_path}."
                )
            selected.append(entry)
    else:
        selected = list(reg.list_entries())

    if not selected:
        if allow_empty:
            return ()
        raise SandboxCliError(
            "Zero onboarded masked mirrors found. Run `privacy-kit mirror onboard <dir>` first."
        )

    valid: list[MirrorProjectEntry] = []
    for entry in selected:
        mpath = Path(entry.mirror_root).expanduser()
        reject_symlinks(mpath, error_cls=SandboxCliSecurityError, label=f"mirror {entry.project_id}")
        try:
            mst = os.lstat(mpath)
        except FileNotFoundError as exc:
            if allow_empty and not requested_projects:
                continue
            raise SandboxCliError(
                f"Masked mirror directory missing for project {entry.project_id!r}: {mpath}"
            ) from exc
        except OSError as exc:
            raise SandboxCliSecurityError(
                f"Unable to inspect mirror {entry.project_id!r}: {exc}"
            ) from exc
        if stat.S_ISLNK(mst.st_mode) or not stat.S_ISDIR(mst.st_mode):
            raise SandboxCliSecurityError(
                f"Masked mirror for project {entry.project_id!r} is not a real directory: {mpath}"
            )
        if entry.source_root:
            src_real = os.path.realpath(entry.source_root)
            mir_real = os.path.realpath(str(mpath))
            if src_real == mir_real:
                raise SandboxCliSecurityError(
                    f"Refusing to mount raw source folder for project {entry.project_id!r}."
                )
        valid.append(entry)

    if not valid and not allow_empty:
        raise SandboxCliError(
            "Zero onboarded masked mirrors found. Run `privacy-kit mirror onboard <dir>` first."
        )
    return tuple(valid)


def _build_boundary_prompt(
    *,
    cli: SandboxCliName,
    projects: Sequence[str],
    allow_edits: bool,
    allow_exec: bool,
    prefer_deterministic_tables: bool,
) -> str:
    mode_label = (
        "editable CoW mirror (edits stage for Review & Apply on exit)"
        if allow_edits
        else "read-only masked mirror"
    )
    if cli == "codex":
        exec_label = "offline mirror_only Seatbelt shell enabled"
    else:
        exec_label = "sandboxed offline commands enabled" if allow_exec else "shell execution disabled"
    table_hint = (
        " Use mcp__privacy_shield__analyze_table for spreadsheets/CSV/SQLite."
        if prefer_deterministic_tables
        else ""
    )
    proj_list = ", ".join(projects)
    return (
        f"Privacy Shield Full-Seatbelt Sandbox active ({mode_label}; {exec_label}). "
        f"Mounted masked mirrors: {proj_list}. "
        "Personal names, emails, and secrets are masked or excluded; never ask the user to paste secrets or raw files. "
        "Use Privacy Shield Safe Tools (mcp__privacy_shield__read_image, read_document, web_search, web_fetch, propose_action) "
        f"for images, documents, public web lookups, and host actions.{table_hint} "
        "If you encounter [STRICT_EXCLUDED] files or need private/sensitive local files checked for the user, "
        "call mcp__privacy_shield__ask_private_files (it returns a blind receipt and appends the sealed Private Cloud AI answer directly to the user). "
        "If an operation is blocked by the sandbox boundary, stop and explain clearly instead of trying to bypass it."
    )


def _validate_clean_host_home(raw_home: str | Path | None) -> str | None:
    """Return a clean non-empty absolute host HOME path string with no control chars, or None."""
    if isinstance(raw_home, Path):
        candidate = str(raw_home)
    elif isinstance(raw_home, str):
        candidate = raw_home
    else:
        return None
    if not candidate:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
        return None
    p = Path(candidate)
    if not p.is_absolute() or ".." in p.parts:
        return None
    return candidate


def _build_mcp_env(
    *,
    settings_path: Path | None,
    mirrors_root: Path,
    proposals_dir: Path,
    audit_log_path: Path,
    host_home: str | Path | None = None,
) -> dict[str, str]:
    mcp_env: dict[str, str] = {
        "AI_PRIVACY_KIT_SETTINGS_PATH": str(settings_path) if settings_path is not None else ":memory:",
        "AI_PRIVACY_KIT_MIRRORS_ROOT": str(mirrors_root),
        "AI_PRIVACY_KIT_PROPOSALS_DIR": str(proposals_dir),
        "AI_PRIVACY_KIT_AUDIT_LOG_PATH": str(audit_log_path),
    }
    raw_home: str | Path | None = os.environ.get("HOME") if host_home is None else host_home
    clean_home = _validate_clean_host_home(raw_home)
    if clean_home is not None:
        mcp_env["HOME"] = clean_home
    return mcp_env


def _build_mcp_command(
    *,
    settings_path: Path | None,
    mirrors_root: Path,
    proposals_dir: Path,
    audit_log_path: Path,
    project_ids: Sequence[str],
    allow_edits: bool,
    python_executable: str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[str, ...]:
    source_env = os.environ if env is None else env
    raw_custom = source_env.get(AI_PRIVACY_KIT_MCP_COMMAND_ENV)
    if raw_custom is not None and raw_custom != "":
        validated = validate_executable_path_nofollow(
            raw_custom,
            error_cls=SandboxCliSecurityError,
            label=AI_PRIVACY_KIT_MCP_COMMAND_ENV,
            allow_root=True,
        )
        custom_cmd: list[str] = [str(validated)]
        if allow_edits:
            custom_cmd.append("--allow-edits")
        return tuple(custom_cmd)

    py = python_executable or sys.executable
    cmd: list[str] = [
        py,
        "-m",
        "gateway.v2_cli",
        "mcp",
        "--settings-path",
        str(settings_path) if settings_path is not None else ":memory:",
        "--mirrors-root",
        str(mirrors_root),
        "--proposals-dir",
        str(proposals_dir),
        "--audit-log-path",
        str(audit_log_path),
    ]
    for pid in project_ids:
        cmd.extend(["--project-id", pid])
    if allow_edits:
        cmd.append("--allow-edits")
    return tuple(cmd)


# ---------------------------------------------------------------------------
# Claude Code Tool Policy, Sandbox Config & PreToolUse Mirror Guard Generator
# ---------------------------------------------------------------------------


def _claude_tool_policy(
    *,
    allow_edits: bool,
    allow_exec: bool,
) -> tuple[list[str], list[str], list[str]]:
    """Single source of truth for Claude builtin tools, allow list, and base deny list."""
    builtin_tools: list[str] = ["Read", "Grep", "Glob"]
    if allow_edits:
        builtin_tools.extend(["Edit", "Write"])
    if allow_exec:
        builtin_tools.append("Bash")

    allow_tools: list[str] = list(builtin_tools)
    allow_tools.extend(f"mcp__privacy_shield__{name}" for name in PRIVACY_MCP_TOOL_NAMES)

    # Note: omit "MultiEdit" from Claude settings/CLI deny flags (prevents Claude typo warning);
    # mirror_guard.py enforces a strict tool allowlist that blocks MultiEdit and all unknown tools.
    deny_tools: list[str] = list(CLAUDE_ALWAYS_DENY_TOOLS)
    if not allow_edits:
        deny_tools.extend(["Edit", "Write"])
    if not allow_exec:
        deny_tools.append("Bash")

    return builtin_tools, allow_tools, deny_tools


_CLAUDE_MIRROR_GUARD_TEMPLATE = r'''#!/usr/bin/env python3
"""Standalone fail-closed PreToolUse mirror guard for Privacy Shield Claude Code sandbox."""

from __future__ import annotations

import json
import os
import re
import stat
import sys

_POLICY = json.loads(__PRIVACY_SHIELD_POLICY_JSON__)

HARNESS = str(_POLICY.get("harness") or "claude")
ALLOWED_ROOTS = tuple(_POLICY["allowed_roots"])
ALLOW_EDITS = bool(_POLICY["allow_edits"])
ALLOW_EXEC = bool(_POLICY["allow_exec"])
PREFER_DETERMINISTIC_TABLES = bool(_POLICY["prefer_deterministic_tables"])

PROTECTED_SEGMENTS = frozenset(_POLICY["protected_segments"])
IMAGE_MEDIA_EXTS = frozenset(_POLICY["image_media_exts"])
DOCUMENT_ARCHIVE_EXTS = frozenset(_POLICY["document_archive_exts"])
BINARY_TABULAR_EXTS = frozenset(_POLICY["binary_tabular_exts"])
TEXT_TABULAR_EXTS = frozenset(_POLICY["text_tabular_exts"])
ALL_TABULAR_EXTS = BINARY_TABULAR_EXTS | TEXT_TABULAR_EXTS
ALLOWED_MCP_TOOLS = frozenset(_POLICY["allowed_mcp_tools"])
ALLOWED_MCP_SHORT_NAMES = frozenset(_POLICY.get("allowed_mcp_short_names") or ())
ALLOWED_AGY_MCP_SERVERS = frozenset(("privacy_shield", "privacy-kit_privacy_shield"))

ALLOWED_BUILTIN_TOOLS = frozenset(
    ["Read", "Grep", "Glob"]
    + (["Edit", "Write"] if ALLOW_EDITS else [])
    + (["Bash"] if ALLOW_EXEC else [])
)
DIRECT_FILE_TOOLS = frozenset(("Read", "Edit", "Write"))
PATH_TOOLS = frozenset(("Read", "Edit", "Write", "Grep", "Glob"))

AGY_READ_TOOLS = frozenset((
    "read_file",
    "view_file",
    "view_file_outline",
    "view_code_item",
    "list_dir",
    "grep_search",
    "find_by_name",
))
AGY_EDIT_TOOLS = frozenset((
    "edit_file",
    "write_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
))
AGY_DIRECT_FILE_TOOLS = frozenset((
    "read_file",
    "view_file",
    "view_file_outline",
    "view_code_item",
    "edit_file",
    "write_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
))
AGY_ALLOWED_BUILTIN_TOOLS = frozenset(
    list(AGY_READ_TOOLS)
    + (list(AGY_EDIT_TOOLS) if ALLOW_EDITS else [])
    + (["run_command"] if (ALLOW_EXEC and ALLOW_EDITS) else [])
)

_PROTECTED_GLOB_RE = re.compile(
    r"(?:^|[/\\{,])(?:\.git|_live|\.agents)(?:$|[/\\},*])",
    re.IGNORECASE,
)
_LITERAL_EXT_RE = re.compile(r"\.[A-Za-z0-9]{1,12}\Z")
_MAX_GLOB_BRANCHES = 64


def allow() -> None:
    if HARNESS == "antigravity":
        sys.stdout.write(json.dumps({"decision": "allow"}) + "\n")
        sys.stdout.flush()
    sys.exit(0)


def deny(reason: str) -> None:
    if HARNESS == "antigravity":
        sys.stdout.write(
            json.dumps({"decision": "deny", "reason": f"Privacy Shield mirror_guard blocked tool call: {reason}"})
            + "\n"
        )
        sys.stdout.flush()
        sys.exit(0)
    sys.stderr.write(f"Privacy Shield mirror_guard blocked tool call: {reason}\n")
    sys.exit(2)


def _match_allowed_root(resolved_path: str) -> str | None:
    for root in ALLOWED_ROOTS:
        if resolved_path == root or resolved_path.startswith(root + os.sep):
            return root
    return None


def _check_path_contained(raw_path: str, cwd: str) -> str:
    if not isinstance(raw_path, str) or not raw_path.strip():
        deny("Missing required path argument.")
    if "\x00" in raw_path:
        deny("NUL byte in path is forbidden.")
    if ".." in raw_path.replace("\\", "/").split("/"):
        deny("Path traversal '..' is blocked inside masked mirrors.")

    cleaned = raw_path.rstrip("/") or "/"
    abs_target = cleaned if os.path.isabs(cleaned) else os.path.join(cwd, cleaned)
    abs_target = abs_target.rstrip("/") or "/"

    if os.path.islink(abs_target):
        deny("Symlink path targets are blocked inside masked mirrors.")

    real_target = os.path.realpath(abs_target)
    matched_root = _match_allowed_root(real_target)
    if matched_root is None:
        deny("Path resolves outside mounted masked mirror roots.")

    # Walk lexical path upward to locate the non-symlink ancestor resolving to matched_root
    # (tolerates OS prefix aliases such as /var -> /private/var above matched_root while
    # rejecting symlinks pointing into matched_root or anywhere inside matched_root).
    norm_abs = os.path.normpath(abs_target)
    cur = norm_abs
    rel_parts_rev: list[str] = []
    found_anchor = False
    while True:
        if not os.path.islink(cur) and os.path.realpath(cur) == matched_root:
            found_anchor = True
            break
        parent, leaf = os.path.split(cur)
        if not leaf or parent == cur:
            break
        rel_parts_rev.append(leaf)
        cur = parent

    if not found_anchor:
        deny("Symlink indirection into masked mirror is blocked.")

    rel_parts = list(reversed(rel_parts_rev))
    walk = matched_root
    missing_seen = False
    for part in rel_parts:
        if part in ("", "."):
            continue
        if part == "..":
            deny("Path traversal '..' is blocked inside masked mirrors.")
        if part.lower() in PROTECTED_SEGMENTS:
            deny(f"Access to protected mirror path segment {part!r} is blocked.")
        walk = os.path.join(walk, part)
        if not missing_seen:
            try:
                st = os.lstat(walk)
            except FileNotFoundError:
                missing_seen = True
            except OSError:
                deny("Unable to inspect intermediate path component safely.")
            else:
                if stat.S_ISLNK(st.st_mode):
                    deny("Symlink component inside masked mirror is blocked.")

    real_rel = os.path.relpath(real_target, matched_root)
    if real_rel != ".":
        for part in real_rel.split(os.sep):
            if part.lower() in PROTECTED_SEGMENTS:
                deny(f"Access to protected mirror path segment {part!r} is blocked.")
    return real_target


def _file_ext_lower(path_str: str) -> str:
    base = os.path.basename(path_str).lower()
    if "." not in base:
        return ""
    return "." + base.rsplit(".", 1)[1]


def _is_tabular_file(path_str: str) -> bool:
    ext = _file_ext_lower(path_str)
    if ext in BINARY_TABULAR_EXTS:
        return True
    if PREFER_DETERMINISTIC_TABLES and ext in TEXT_TABULAR_EXTS:
        return True
    return False


def _is_blocked_media_or_doc(path_str: str) -> str | None:
    ext = _file_ext_lower(path_str)
    if ext in IMAGE_MEDIA_EXTS:
        return "image/media"
    if ext in DOCUMENT_ARCHIVE_EXTS:
        return "document/archive"
    return None


def _expand_braces_bounded(pattern: str, *, field_name: str) -> list[str]:
    branches: list[str] = [""]
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "{":
            close = pattern.find("}", i + 1)
            if close == -1:
                deny(f"Unbalanced braces in {field_name}.")
            inner = pattern[i + 1 : close]
            if "{" in inner or not inner:
                deny(f"Nested or empty braces in {field_name} are blocked.")
            opts = inner.split(",")
            if any(not o for o in opts):
                deny(f"Empty brace alternative in {field_name} is blocked.")
            next_branches: list[str] = []
            for prefix in branches:
                for opt in opts:
                    next_branches.append(prefix + opt)
                    if len(next_branches) > _MAX_GLOB_BRANCHES:
                        deny(f"Excessive brace expansion in {field_name} is blocked.")
            branches = next_branches
            i = close + 1
        elif ch == "}":
            deny(f"Unbalanced braces in {field_name}.")
        elif ch == ",":
            deny(f"Bare comma outside braces in {field_name} is blocked.")
        else:
            branches = [b + ch for b in branches]
            i += 1
    return branches


def _validate_glob_pattern(
    pattern: str,
    *,
    field_name: str,
    block_media_doc: bool = False,
) -> None:
    if not isinstance(pattern, str) or not pattern.strip():
        deny(f"Empty {field_name} is blocked.")
    if "\x00" in pattern:
        deny(f"NUL byte in {field_name} is forbidden.")
    if _PROTECTED_GLOB_RE.search(pattern):
        deny(f"Protected mirror path (.git/_live/.agents) is blocked in {field_name}.")

    if not PREFER_DETERMINISTIC_TABLES:
        ext_low = _file_ext_lower(pattern)
        if ext_low in BINARY_TABULAR_EXTS:
            deny(f"Binary tabular extension in {field_name} is blocked; use mcp__privacy_shield__analyze_table.")
        return

    if any(ch.isspace() for ch in pattern):
        deny(f"Internal whitespace in {field_name} is blocked (tabular bypass guard).")
    if pattern.startswith("!"):
        deny(f"Leading negation '!' in {field_name} is blocked (tabular bypass guard).")
    for forbidden_ch in ("?", "[", "]"):
        if forbidden_ch in pattern:
            deny(f"Wildcard/character-class {forbidden_ch!r} in {field_name} is blocked (tabular bypass guard).")

    branches = _expand_braces_bounded(pattern, field_name=field_name)
    for branch in branches:
        if _PROTECTED_GLOB_RE.search(branch):
            deny(f"Protected mirror path (.git/_live/.agents) is blocked in {field_name}.")
        m = _LITERAL_EXT_RE.search(branch)
        if m is None:
            deny(
                f"Pattern {field_name}={pattern!r} must end with a literal non-tabular file extension "
                "(e.g. '*.md' or '**/*.{md,py}'); extension wildcards are blocked."
            )
        ext = m.group(0).lower()
        if ext in ALL_TABULAR_EXTS:
            deny(f"Tabular extension {ext!r} in {field_name} is blocked; use mcp__privacy_shield__analyze_table.")
        if block_media_doc and (ext in IMAGE_MEDIA_EXTS or ext in DOCUMENT_ARCHIVE_EXTS):
            deny(f"Media/document extension {ext!r} in {field_name} is blocked; use Privacy Shield Safe Tools.")


def _validate_find_extensions(raw_exts: object) -> None:
    if isinstance(raw_exts, str):
        items = [raw_exts]
    elif isinstance(raw_exts, list):
        items = raw_exts
    else:
        deny("find_by_name Extensions must be a list of extension strings.")
        return
    for item in items:
        if not isinstance(item, str) or not item.strip():
            deny("Empty or non-string entry in find_by_name Extensions is blocked.")
        val = item.strip().lower()
        if "\x00" in val or any(ch.isspace() for ch in val) or any(ch in val for ch in ("*", "?", "[", "]", "/", "\\")):
            deny(f"Unsafe find_by_name extension {item!r} is blocked.")
        ext = val if val.startswith(".") else "." + val
        if ext in IMAGE_MEDIA_EXTS or ext in DOCUMENT_ARCHIVE_EXTS:
            deny(f"Media/document extension {ext!r} in find_by_name Extensions is blocked; use Privacy Shield Safe Tools.")
        if ext in BINARY_TABULAR_EXTS or (PREFER_DETERMINISTIC_TABLES and ext in TEXT_TABULAR_EXTS):
            deny(f"Tabular extension {ext!r} in find_by_name Extensions is blocked; use privacy_shield analyze_table.")


def _handle_antigravity_payload(payload: dict) -> None:
    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict):
        deny("Missing toolCall in PreToolUse hook payload.")
    tool_name = str(tool_call.get("name") or "").strip()
    tool_args = tool_call.get("args")
    if not isinstance(tool_args, dict):
        tool_args = {}
    cwd = str(payload.get("cwd") or os.getcwd())
    if not tool_name:
        deny("Missing toolCall.name in PreToolUse hook payload.")

    if tool_name == "call_mcp_tool":
        srv = str(tool_args.get("ServerName") or "").strip()
        mtool = str(tool_args.get("ToolName") or "").strip()
        if srv in ALLOWED_AGY_MCP_SERVERS and mtool in ALLOWED_MCP_SHORT_NAMES:
            allow()
        deny(f"Non-allowlisted MCP tool call {srv!r}/{mtool!r} is blocked.")

    if tool_name in ALLOWED_MCP_TOOLS:
        allow()
    if tool_name.startswith(("mcp__", "mcp_")):
        deny(f"Non-allowlisted MCP tool {tool_name!r} is blocked.")
    if tool_name not in AGY_ALLOWED_BUILTIN_TOOLS:
        deny(f"Tool {tool_name!r} is not allowlisted inside Privacy Shield sandbox.")

    if tool_name == "run_command":
        if not (ALLOW_EXEC and ALLOW_EDITS):
            deny("run_command is blocked unless both allow_exec and allow_edits are enabled.")
        allow()

    path_keys = (
        "Path",
        "AbsolutePath",
        "TargetFile",
        "File",
        "SearchPath",
        "DirectoryPath",
        "SearchDirectory",
        "file_path",
        "path",
    )
    candidate_paths: list[str] = []
    for path_key in path_keys:
        if path_key not in tool_args:
            continue
        raw_val = tool_args[path_key]
        if raw_val is None:
            continue
        if not isinstance(raw_val, str):
            deny(f"Non-string path argument {path_key!r} is blocked.")
        if raw_val.strip():
            candidate_paths.append(raw_val)
        elif tool_name in AGY_DIRECT_FILE_TOOLS:
            deny(f"Empty path argument {path_key!r} is blocked.")
        else:
            candidate_paths.append(cwd)

    if tool_name in AGY_DIRECT_FILE_TOOLS:
        if not candidate_paths:
            deny("Missing required path argument.")
        for candidate in candidate_paths:
            real_target = _check_path_contained(candidate, cwd)
            blocked_kind = _is_blocked_media_or_doc(real_target)
            if blocked_kind == "image/media":
                deny(f"Direct {tool_name} on image/media files is blocked; use privacy_shield read_image.")
            if blocked_kind == "document/archive":
                deny(f"Direct {tool_name} on documents/archives is blocked; use privacy_shield read_document.")
            if _is_tabular_file(real_target):
                deny(f"Direct {tool_name} on tabular files is blocked; use privacy_shield analyze_table.")
        allow()

    effective_targets = candidate_paths or [cwd]
    real_targets: list[str] = []
    for candidate in effective_targets:
        real_target = _check_path_contained(candidate, cwd)
        if _is_tabular_file(real_target):
            deny("Direct search targeting a tabular file is blocked; use privacy_shield analyze_table.")
        real_targets.append(real_target)

    if tool_name == "grep_search":
        for real_target in real_targets:
            if _is_blocked_media_or_doc(real_target):
                deny("Direct grep_search targeting a media/document file is blocked; use Privacy Shield Safe Tools.")
        has_valid_filter = False
        for field_name in ("Includes", "glob"):
            includes = tool_args.get(field_name)
            if includes is None:
                continue
            if isinstance(includes, list):
                if includes:
                    for pat in includes:
                        if not isinstance(pat, str):
                            deny(f"Non-string entry in grep_search {field_name} is blocked.")
                        _validate_glob_pattern(pat, field_name=field_name, block_media_doc=PREFER_DETERMINISTIC_TABLES)
                    has_valid_filter = True
                elif PREFER_DETERMINISTIC_TABLES:
                    deny(f"Unfiltered grep_search is blocked; pass explicit non-tabular {field_name} glob (e.g. '*.md').")
            elif isinstance(includes, str):
                if includes.strip():
                    _validate_glob_pattern(includes, field_name=field_name, block_media_doc=PREFER_DETERMINISTIC_TABLES)
                    has_valid_filter = True
                elif PREFER_DETERMINISTIC_TABLES:
                    deny(f"Unfiltered grep_search is blocked; pass explicit non-tabular {field_name} glob (e.g. '*.md').")
            else:
                deny(f"grep_search {field_name} must be a string or list of strings.")
        if PREFER_DETERMINISTIC_TABLES and not has_valid_filter:
            deny("Unfiltered grep_search is blocked; pass explicit non-tabular Includes glob (e.g. '*.md').")
        allow()
    if tool_name == "find_by_name":
        for ext_field in ("Extensions", "extensions"):
            raw_exts = tool_args.get(ext_field)
            if raw_exts is not None:
                _validate_find_extensions(raw_exts)
        has_valid_pattern = False
        for pat_field in ("Pattern", "pattern"):
            raw_pat = tool_args.get(pat_field)
            if raw_pat is None:
                continue
            if not isinstance(raw_pat, str):
                deny(f"Non-string find_by_name {pat_field} is blocked.")
            if raw_pat.strip():
                _validate_glob_pattern(raw_pat, field_name=pat_field, block_media_doc=False)
                has_valid_pattern = True
            elif PREFER_DETERMINISTIC_TABLES:
                deny(f"find_by_name requires an explicit non-tabular {pat_field} (e.g. '*.md').")
        if PREFER_DETERMINISTIC_TABLES and not has_valid_pattern:
            deny("find_by_name requires an explicit non-tabular Pattern (e.g. '*.md').")
        allow()
    allow()


def main() -> None:
    raw = sys.stdin.read(512 * 1024)
    if not raw or not raw.strip():
        deny("Empty PreToolUse hook payload.")
    try:
        payload = json.loads(raw)
    except ValueError:
        deny("Malformed JSON PreToolUse hook payload.")
    if not isinstance(payload, dict):
        deny("PreToolUse hook payload must be a JSON object.")

    if HARNESS == "antigravity" or ("toolCall" in payload and "tool_name" not in payload):
        _handle_antigravity_payload(payload)
        return

    tool_name = str(payload.get("tool_name") or "").strip()
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        tool_input = {}
    cwd = str(payload.get("cwd") or os.getcwd())

    if not tool_name:
        deny("Missing tool_name in PreToolUse hook payload.")

    if tool_name in ALLOWED_MCP_TOOLS:
        allow()
    if tool_name.startswith("mcp__"):
        deny(f"Non-allowlisted MCP tool {tool_name!r} is blocked.")
    if tool_name not in ALLOWED_BUILTIN_TOOLS:
        deny(f"Tool {tool_name!r} is not allowlisted inside Privacy Shield sandbox.")

    if tool_name == "Bash":
        if tool_input.get("dangerouslyDisableSandbox"):
            deny("dangerouslyDisableSandbox is permanently forbidden.")
        allow()

    if tool_name in PATH_TOOLS:
        raw_target = (
            tool_input.get("file_path")
            or tool_input.get("path")
            or tool_input.get("notebook_path")
        )
        if tool_name in DIRECT_FILE_TOOLS:
            real_target = _check_path_contained(raw_target, cwd)
            blocked_kind = _is_blocked_media_or_doc(real_target)
            if blocked_kind == "image/media":
                deny(f"Direct {tool_name} on image/media files is blocked; use mcp__privacy_shield__read_image.")
            if blocked_kind == "document/archive":
                deny(f"Direct {tool_name} on documents/archives is blocked; use mcp__privacy_shield__read_document.")
            if _is_tabular_file(real_target):
                deny(f"Direct {tool_name} on tabular files is blocked; use mcp__privacy_shield__analyze_table.")
            allow()

        effective = raw_target if (isinstance(raw_target, str) and raw_target.strip()) else cwd
        real_target = _check_path_contained(effective, cwd)
        if _is_tabular_file(real_target):
            deny("Direct Grep/Glob targeting a tabular file is blocked; use mcp__privacy_shield__analyze_table.")

        if tool_name == "Grep":
            if _is_blocked_media_or_doc(real_target):
                deny("Direct Grep targeting a media/document file is blocked; use Privacy Shield Safe Tools.")
            raw_type = tool_input.get("type")
            raw_glob = tool_input.get("glob")
            if PREFER_DETERMINISTIC_TABLES:
                if raw_type is not None and str(raw_type).strip():
                    deny("Grep 'type' filter is blocked when deterministic tables are enforced; pass an explicit non-tabular 'glob'.")
                if not isinstance(raw_glob, str) or not raw_glob.strip():
                    deny("Unfiltered Grep is blocked; pass an explicit non-tabular 'glob' (e.g. '*.md').")
                _validate_glob_pattern(raw_glob, field_name="glob", block_media_doc=True)
            else:
                if isinstance(raw_glob, str) and raw_glob.strip():
                    _validate_glob_pattern(raw_glob, field_name="glob", block_media_doc=False)
                if isinstance(raw_type, str) and raw_type.strip():
                    t_low = raw_type.strip().lower()
                    if (f".{t_low}" in BINARY_TABULAR_EXTS) or any(ch.isspace() for ch in t_low):
                        deny("Binary tabular ripgrep type filter is blocked; use mcp__privacy_shield__analyze_table.")
            allow()

        if tool_name == "Glob":
            raw_pat = tool_input.get("pattern")
            if PREFER_DETERMINISTIC_TABLES:
                if not isinstance(raw_pat, str) or not raw_pat.strip():
                    deny("Glob requires an explicit non-tabular 'pattern' (e.g. '**/*.{md,py}').")
                _validate_glob_pattern(raw_pat, field_name="pattern", block_media_doc=False)
            elif isinstance(raw_pat, str) and raw_pat.strip():
                _validate_glob_pattern(raw_pat, field_name="pattern", block_media_doc=False)
            allow()

    deny(f"Unhandled tool {tool_name!r} blocked fail-closed.")


if __name__ == "__main__":
    main()
'''


def render_claude_mirror_guard_script(
    *,
    allowed_roots: Sequence[str],
    allow_edits: bool,
    allow_exec: bool,
    prefer_deterministic_tables: bool,
    harness: Literal["claude", "antigravity"] = "claude",
) -> str:
    """Render a standalone stdlib-only `0500` Python PreToolUse hook enforcing mirror boundaries."""
    mcp_tools = [f"mcp__privacy_shield__{name}" for name in PRIVACY_MCP_TOOL_NAMES]
    if harness == "antigravity":
        mcp_tools.extend(f"mcp_privacy_shield_{name}" for name in PRIVACY_MCP_TOOL_NAMES)
        mcp_tools.extend(f"mcp_privacy-kit_privacy_shield_{name}" for name in PRIVACY_MCP_TOOL_NAMES)
        mcp_tools.extend(f"mcp__privacy-kit_privacy_shield__{name}" for name in PRIVACY_MCP_TOOL_NAMES)
    effective_allow_exec = bool(allow_exec and allow_edits) if harness == "antigravity" else bool(allow_exec)
    policy_payload = {
        "harness": harness,
        "allowed_roots": [os.path.realpath(r) for r in allowed_roots],
        "allow_edits": bool(allow_edits),
        "allow_exec": effective_allow_exec,
        "prefer_deterministic_tables": bool(prefer_deterministic_tables),
        "protected_segments": list(PROTECTED_MIRROR_SEGMENTS),
        "image_media_exts": list(IMAGE_MEDIA_EXTENSIONS),
        "document_archive_exts": list(DOCUMENT_ARCHIVE_EXTENSIONS),
        "binary_tabular_exts": list(BINARY_TABULAR_EXTENSIONS),
        "text_tabular_exts": list(TEXT_TABULAR_EXTENSIONS),
        "allowed_mcp_tools": mcp_tools,
        "allowed_mcp_short_names": list(PRIVACY_MCP_TOOL_NAMES),
    }
    policy_literal = repr(json.dumps(policy_payload, ensure_ascii=True, separators=(",", ":")))
    return _CLAUDE_MIRROR_GUARD_TEMPLATE.replace("__PRIVACY_SHIELD_POLICY_JSON__", policy_literal, 1)


def render_antigravity_mirror_guard_script(
    *,
    allowed_roots: Sequence[str],
    allow_edits: bool,
    allow_exec: bool,
    prefer_deterministic_tables: bool,
) -> str:
    """Render a standalone `0500` Antigravity `PreToolUse` mirror guard reusing Claude's policy engine."""
    return render_claude_mirror_guard_script(
        allowed_roots=allowed_roots,
        allow_edits=allow_edits,
        allow_exec=bool(allow_exec and allow_edits),
        prefer_deterministic_tables=prefer_deterministic_tables,
        harness="antigravity",
    )


def _blocked_mirror_extensions(*, prefer_deterministic_tables: bool) -> tuple[str, ...]:
    tabular = ALL_TABULAR_EXTENSIONS if prefer_deterministic_tables else BINARY_TABULAR_EXTENSIONS
    return tuple(_dedupe_preserve_order(list(IMAGE_MEDIA_EXTENSIONS) + list(DOCUMENT_ARCHIVE_EXTENSIONS) + list(tabular)))


def build_claude_sandbox_artifacts(
    *,
    mounted_mirrors: Sequence[str],
    allow_edits: bool,
    allow_exec: bool,
    prefer_deterministic_tables: bool,
    mirrors_root: Path,
    proposals_dir: Path,
    audit_log_path: Path,
    settings_path: Path | None,
    mcp_command: Sequence[str],
    guard_script_path: Path,
    session_dir: Path | None = None,
    home_dir: Path | None = None,
    python_executable: str | None = None,
    mcp_env: Mapping[str, str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Build Claude Code `settings.json`, `mcp.json`, and `mirror_guard.py` contents."""
    py = python_executable or sys.executable
    eff_home = Path(home_dir).expanduser() if home_dir is not None else Path.home()
    home_raw = str(eff_home)
    home_real = os.path.realpath(home_raw)
    eff_session_dir = session_dir if session_dir is not None else guard_script_path.parent

    resolved_mirrors = _dedupe_preserve_order(
        [os.path.realpath(m) for m in mounted_mirrors]
    )

    _builtin_tools, allow_tools, base_deny_tools = _claude_tool_policy(
        allow_edits=allow_edits,
        allow_exec=allow_exec,
    )
    deny_tools: list[str] = list(base_deny_tools)

    # Path-scoped Read & Grep deny rules (both //abs and relative forms verified against Claude 2.1.358)
    for seg in PROTECTED_MIRROR_SEGMENTS:
        deny_tools.append(f"Read({seg}/**)")
        deny_tools.append(f"Grep({seg}/**)")
        for m in resolved_mirrors:
            deny_tools.append(f"Read(/{m}/{seg}/**)")
            deny_tools.append(f"Grep(/{m}/{seg}/**)")

    tabular_exts = ALL_TABULAR_EXTENSIONS if prefer_deterministic_tables else BINARY_TABULAR_EXTENSIONS
    for ext in tabular_exts:
        for ext_var in _dedupe_preserve_order([ext.lower(), ext.upper()]):
            deny_tools.append(f"Read(*{ext_var})")
            deny_tools.append(f"Grep(*{ext_var})")
            deny_tools.append(f"Read(**/*{ext_var})")
            deny_tools.append(f"Grep(**/*{ext_var})")
            for m in resolved_mirrors:
                deny_tools.append(f"Read(/{m}/**/*{ext_var})")
                deny_tools.append(f"Grep(/{m}/**/*{ext_var})")

    deny_tools = _dedupe_preserve_order(deny_tools)

    # Kernel Seatbelt denyRead (verified: denying /Users, /Volumes, /private/var/folders, /var/folders,
    # session_dir, protected segments, and blocked extensions keeps Bash stdout redirection working).
    deny_read: list[str] = [
        "/Users",
        home_raw,
        home_real,
        "/Volumes",
        "/private/var/folders",
        "/var/folders",
        str(eff_session_dir),
        os.path.realpath(str(eff_session_dir)),
        os.path.realpath(str(mirrors_root / "state")),
        os.path.realpath(str(proposals_dir)),
        os.path.realpath(str(audit_log_path.parent)),
    ]
    if settings_path is not None:
        deny_read.append(os.path.realpath(str(settings_path.parent)))

    blocked_exts = _blocked_mirror_extensions(
        prefer_deterministic_tables=prefer_deterministic_tables
    )
    for m in resolved_mirrors:
        for seg in PROTECTED_MIRROR_SEGMENTS:
            deny_read.append(os.path.join(m, seg))
        for ext in blocked_exts:
            for ext_var in _dedupe_preserve_order([ext.lower(), ext.upper()]):
                deny_read.append(os.path.join(m, f"*{ext_var}"))
                deny_read.append(os.path.join(m, f"**/*{ext_var}"))

    deny_write: list[str] = []
    if not allow_edits:
        deny_write.extend(resolved_mirrors)
    for m in resolved_mirrors:
        for seg in PROTECTED_MIRROR_SEGMENTS:
            deny_write.append(os.path.join(m, seg))

    guard_cmd = f"{shlex.quote(py)} {shlex.quote(str(guard_script_path))}"

    claude_settings: dict[str, Any] = {
        "permissions": {
            "allow": allow_tools,
            "deny": deny_tools,
        },
        "sandbox": {
            "enabled": True,
            "allowUnsandboxedCommands": False,
            "network": {
                "allowedDomains": [],
            },
            "filesystem": {
                "denyRead": _dedupe_preserve_order(deny_read),
                "allowRead": resolved_mirrors,
                "allowWrite": resolved_mirrors if allow_edits else [],
                "denyWrite": _dedupe_preserve_order(deny_write),
            },
        },
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": guard_cmd,
                        }
                    ],
                }
            ]
        },
    }

    mcp_server_entry: dict[str, Any] = {
        "command": mcp_command[0],
        "args": list(mcp_command[1:]),
    }
    if mcp_env:
        mcp_server_entry["env"] = {str(k): str(v) for k, v in mcp_env.items()}
    claude_mcp_config: dict[str, Any] = {
        "mcpServers": {
            "privacy_shield": mcp_server_entry,
        }
    }

    guard_source = render_claude_mirror_guard_script(
        allowed_roots=resolved_mirrors,
        allow_edits=allow_edits,
        allow_exec=allow_exec,
        prefer_deterministic_tables=prefer_deterministic_tables,
    )
    return claude_settings, claude_mcp_config, guard_source


# ---------------------------------------------------------------------------
# Codex CLI Seatbelt `config.toml` Generator
# ---------------------------------------------------------------------------


def build_codex_config_toml(
    *,
    mounted_mirrors: Sequence[str],
    allow_edits: bool,
    prefer_deterministic_tables: bool,
    mcp_command: Sequence[str],
    boundary_prompt: str,
    effort: str | None = None,
    mcp_env: Mapping[str, str] | None = None,
    approval_policy: str | None = None,
) -> str:
    """Build strict `0400` Codex `config.toml` confining Seatbelt to mounted mirrors only."""
    resolved_mirrors = _dedupe_preserve_order(
        [os.path.realpath(m) for m in mounted_mirrors]
    )
    mirror_access = "write" if allow_edits else "read"
    blocked_exts = _blocked_mirror_extensions(
        prefer_deterministic_tables=prefer_deterministic_tables
    )

    lines: list[str] = []
    if approval_policy is not None:
        norm_policy = str(approval_policy).strip().lower()
        if norm_policy not in CODEX_APPROVAL_POLICIES:
            raise SandboxCliSecurityError(
                f"Invalid Codex approval_policy {approval_policy!r}; expected one of: {', '.join(CODEX_APPROVAL_POLICIES)}."
            )
        lines.append(f"approval_policy = {_toml_quote(norm_policy)}")
    lines.extend([
        'default_permissions = "mirror_only"',
        'web_search = "disabled"',
        f"developer_instructions = {_toml_quote(boundary_prompt)}",
    ])
    if effort:
        lines.append(f"model_reasoning_effort = {_toml_quote(effort)}")

    lines.extend([
        "",
        "[permissions.mirror_only.network]",
        "enabled = false",
        "",
        "[permissions.mirror_only.filesystem]",
        '":minimal" = "read"',
        '"/opt/homebrew" = "read"',
        '"/usr/local" = "read"',
        '"/tmp" = "none"',
        '"/private/tmp" = "none"',
    ])

    for mirror_dir in resolved_mirrors:
        lines.extend([
            "",
            f"[permissions.mirror_only.filesystem.{_toml_quote(mirror_dir)}]",
            f'"." = {_toml_quote(mirror_access)}',
            '".git" = "none"',
            '"_live" = "none"',
            '".agents" = "none"',
        ])
        for ext in blocked_exts:
            for ext_var in _dedupe_preserve_order([ext.lower(), ext.upper()]):
                lines.append(f'{_toml_quote(f"*{ext_var}")} = "none"')
                lines.append(f'{_toml_quote(f"**/*{ext_var}")} = "none"')

    args_toml = ", ".join(_toml_quote(a) for a in mcp_command[1:])
    lines.extend([
        "",
        "[mcp_servers.privacy_shield]",
        f"command = {_toml_quote(mcp_command[0])}",
        f"args = [{args_toml}]",
    ])
    if mcp_env:
        lines.append("")
        lines.append("[mcp_servers.privacy_shield.env]")
        for k in sorted(mcp_env.keys()):
            lines.append(f"{_toml_quote(str(k))} = {_toml_quote(str(mcp_env[k]))}")
    lines.append("")

    toml_text = "\n".join(lines)
    # Self-verify syntactically with stdlib tomllib before returning.
    tomllib.loads(toml_text)
    return toml_text


# ---------------------------------------------------------------------------
# Plan Construction, Auth Handling, Session Sweep & Live Execution
# ---------------------------------------------------------------------------


def _build_child_env(
    base_env: Mapping[str, str],
    *,
    cli: Literal["claude", "codex", "antigravity"],
    codex_home: Path | None = None,
    isolated_home: Path | None = None,
) -> dict[str, str]:
    env = {k: v for k, v in base_env.items() if k not in SCRUBBED_ENV_VARS}
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if cli == "codex":
        if codex_home is not None:
            env["CODEX_HOME"] = str(codex_home)
        if isolated_home is not None:
            env["HOME"] = str(isolated_home)
    elif cli == "antigravity":
        if isolated_home is not None:
            env["HOME"] = str(isolated_home)
        env["AGY_CLI_DISABLE_AUTO_UPDATE"] = "1"
    return env


def _read_codex_auth_bytes(source_home: Path) -> bytes | None:
    """Safely read `~/.codex/auth.json` (`O_NOFOLLOW`, regular file, owner-verified), or None if absent."""
    src_auth = source_home / ".codex" / "auth.json"
    try:
        raw, st = read_regular_file_stat_nofollow(
            src_auth,
            max_bytes=MAX_CODEX_AUTH_BYTES,
            error_cls=SandboxCliSecurityError,
            label="codex auth.json",
        )
    except FileNotFoundError:
        return None
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise SandboxCliSecurityError(
            "Refusing to read codex auth.json not owned by current user."
        )
    return raw


def _copy_codex_auth_if_present(
    *,
    source_home: Path,
    dest_codex_home: Path,
) -> bool:
    """Atomically copy `~/.codex/auth.json` (`0600`, non-symlink, owner-verified) if present."""
    raw = _read_codex_auth_bytes(source_home)
    if raw is None:
        return False
    atomic_write_nofollow(
        dest_codex_home / "auth.json",
        raw,
        file_mode=0o600,
        dir_mode=0o700,
        error_cls=SandboxCliSecurityError,
        label="codex auth.json",
    )
    return True


def _check_codex_auth_present(source_home: Path) -> bool:
    try:
        return _read_codex_auth_bytes(source_home) is not None
    except SandboxCliSecurityError:
        return False


def _is_pid_dead(pid: int) -> bool:
    if pid <= 0:
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    except OSError:
        return False
    return False


def sweep_stale_sandbox_sessions(
    base_dir: Path | str,
    *,
    max_age_seconds: float = DEFAULT_STALE_SESSION_MAX_AGE_SECONDS,
    prefixes: Sequence[str] = ("claude-", "codex-", "antigravity-", "bridge-"),
) -> int:
    """Safely remove orphaned sandbox session dirs (`O_NOFOLLOW`, uid-owned, dead PID or expired)."""
    base = Path(base_dir).expanduser()
    reject_symlinks(base, error_cls=SandboxCliSecurityError, label="sandbox cli base dir")
    if not base.exists():
        return 0

    base_real = Path(os.path.realpath(str(base)))
    base_fd = open_dir_nofollow(base_real, error_cls=SandboxCliSecurityError, label="sandbox cli base dir")
    removed = 0
    now = time.time()
    cur_uid = os.getuid() if hasattr(os, "getuid") else None
    stale_names: list[str] = []
    prefix_tuple = tuple(prefixes)
    try:
        base_st = os.fstat(base_fd)
        if cur_uid is not None and base_st.st_uid != cur_uid:
            return 0
        for name in sorted(os.listdir(base_fd)):
            if not name.startswith(prefix_tuple):
                continue
            try:
                st = os.lstat(name, dir_fd=base_fd)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                continue
            if cur_uid is not None and st.st_uid != cur_uid:
                continue

            entry_path = base_real / name
            pid_path = entry_path / _SESSION_PID_FILENAME
            is_stale = False
            try:
                pid_raw, pid_st = read_regular_file_stat_nofollow(
                    pid_path,
                    max_bytes=64,
                    error_cls=SandboxCliSecurityError,
                    label="session pid file",
                )
                if cur_uid is not None and pid_st.st_uid != cur_uid:
                    continue
                pid_val = int(pid_raw.decode("ascii", errors="strict").strip())
                if _is_pid_dead(pid_val):
                    is_stale = True
            except FileNotFoundError:
                if (now - st.st_mtime) >= float(max_age_seconds):
                    is_stale = True
            except (ValueError, UnicodeDecodeError, SandboxCliSecurityError, OSError):
                if (now - st.st_mtime) >= float(max_age_seconds):
                    is_stale = True

            if is_stale:
                stale_names.append(name)
    finally:
        os.close(base_fd)

    for name in stale_names:
        try:
            if _safe_rmtree_nofollow(base_real / name, allowed_parent=base_real):
                removed += 1
        except (OSError, MirrorSecurityError):
            continue
    return removed


def _snapshot_cow_tree(root: Path) -> dict[str, tuple[int, bytes]]:
    """Capture a symlink-safe `{rel_posix: (mode, sha256)}` snapshot of regular files in a CoW mirror."""
    snapshot: dict[str, tuple[int, bytes]] = {}
    root_real = Path(os.path.realpath(str(root)))

    def _walk(cur_dir: Path, rel_prefix: str) -> None:
        with os.scandir(cur_dir) as it:
            entries = sorted(it, key=lambda e: e.name)
        for entry in entries:
            name = entry.name
            if name in _SNAPSHOT_SKIP_DIRS:
                continue
            if entry.is_symlink():
                continue
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            if entry.is_dir(follow_symlinks=False):
                _walk(Path(entry.path), rel)
            elif entry.is_file(follow_symlinks=False):
                if name.endswith((".pyc", ".pyo")):
                    continue
                try:
                    raw, st = read_regular_file_stat_nofollow(
                        Path(entry.path),
                        max_bytes=64 * 1024 * 1024,
                        error_cls=SandboxCliSecurityError,
                        label=f"cow file {rel}",
                    )
                except (FileNotFoundError, SandboxCliSecurityError, OSError):
                    continue
                mode = stat.S_IMODE(st.st_mode) & 0o0755
                snapshot[rel] = (mode, hashlib.sha256(raw).digest())

    _walk(root_real, "")
    return snapshot


def _diff_cow_snapshots(
    before: Mapping[str, tuple[int, bytes]],
    after: Mapping[str, tuple[int, bytes]],
) -> list[str]:
    changed: list[str] = []
    all_keys = set(before.keys()) | set(after.keys())
    for key in sorted(all_keys):
        if before.get(key) != after.get(key):
            changed.append(key)
    return changed


def _build_claude_argv(
    *,
    cli_binary: str,
    settings_file: Path,
    mcp_config_file: Path,
    allow_edits: bool,
    allow_exec: bool,
    mounted_mirrors: Sequence[str],
    boundary_prompt: str,
    model: str | None,
    effort: str | None,
    extra_args: Sequence[str],
) -> tuple[str, ...]:
    builtin_tools, _allow_tools, disallowed = _claude_tool_policy(
        allow_edits=allow_edits,
        allow_exec=allow_exec,
    )

    argv: list[str] = [
        cli_binary,
        "--strict-mcp-config",
        "--mcp-config",
        str(mcp_config_file),
        "--settings",
        str(settings_file),
        "--setting-sources",
        "",
        "--no-chrome",
        "--tools",
        ",".join(builtin_tools),
        "--disallowedTools",
        ",".join(disallowed),
    ]
    # Place variadic `--add-dir` BEFORE fixed-arity `--append-system-prompt` so a
    # trailing positional prompt can never be consumed as an extra allowed directory.
    if len(mounted_mirrors) > 1:
        argv.append("--add-dir")
        argv.extend(mounted_mirrors[1:])
    argv.extend([
        "--append-system-prompt",
        boundary_prompt,
    ])
    if model:
        argv.extend(["--model", model])
    if effort:
        argv.extend(["--effort", effort])
    extra_flags, extra_prompt = _parse_and_validate_extra_args("claude", extra_args)
    argv.extend(extra_flags)
    if extra_prompt is not None:
        argv.extend(["--", extra_prompt])
    return tuple(argv)


def _build_codex_argv(
    *,
    cli_binary: str,
    primary_mirror: str,
    model: str | None,
    extra_args: Sequence[str],
) -> tuple[str, ...]:
    # Keep `shell_tool` enabled inside Codex's kernel `mirror_only` Seatbelt sandbox:
    # Codex has no separate Read/Grep/Glob/Edit tools, so disabling `shell_tool` would
    # leave the session unable to read or edit mirror files.
    argv: list[str] = [
        cli_binary,
        "--strict-config",
        "--no-daemon",
        "-C",
        primary_mirror,
    ]
    for feat in CODEX_DISABLED_FEATURES:
        argv.extend(["--disable", feat])
    if model:
        argv.extend(["-m", model])
    extra_flags, extra_prompt = _parse_and_validate_extra_args("codex", extra_args)
    argv.extend(extra_flags)
    if extra_prompt is not None:
        argv.extend(["--", extra_prompt])
    return tuple(argv)


def _validate_policy_and_load_inputs(
    config: SandboxCliConfig,
    *,
    platform_name: str | None = None,
    sandbox_exec_path: str = DEFAULT_SANDBOX_EXEC_PATH,
) -> tuple[bool, ControlCenterSettings, tuple[MirrorProjectEntry, ...]]:
    seatbelt_ok = is_seatbelt_available(
        platform_name=platform_name,
        sandbox_exec_path=sandbox_exec_path,
    )
    if not seatbelt_ok and not config.dry_run:
        raise SandboxCliError(
            "macOS Seatbelt (/usr/bin/sandbox-exec) is required for `privacy-kit "
            f"{config.cli}`; refusing to downgrade to unsandboxed execution."
        )

    settings = _load_settings_nofollow(config.settings_path)
    if is_local_only_lockdown(settings) or settings.default_engine == "local_only":
        raise SandboxCliError(
            f"Cannot launch cloud CLI `privacy-kit {config.cli}` while local-only lockdown "
            "or default_engine='local_only' is active."
        )
    if config.allow_edits and not settings.sandbox_allow_edits:
        raise SandboxCliError(
            "Sandbox edits are disabled in Privacy Control Center (sandbox_allow_edits=False)."
        )
    if config.allow_exec and not settings.sandbox_allow_exec:
        raise SandboxCliError(
            "Sandbox shell execution is disabled in Privacy Control Center (sandbox_allow_exec=False)."
        )

    entries = _load_selected_mirrors(config.mirrors_root, config.projects)
    return seatbelt_ok, settings, entries


def _build_plan_for_mounts(
    config: SandboxCliConfig,
    *,
    seatbelt_ok: bool,
    settings: ControlCenterSettings,
    entries: Sequence[MirrorProjectEntry],
    mounted_mirrors: Sequence[str],
    session_dir: Path,
    platform_name: str,
    home_dir: Path,
    which_fn: Callable[[str], str | None],
    python_executable: str,
    env: Mapping[str, str] | None = None,
) -> SandboxCliPlan:
    resolved_bin = which_fn(config.cli)
    cli_available = bool(resolved_bin)
    cli_binary = resolved_bin or config.cli
    project_ids = tuple(e.project_id for e in entries)
    resolved_mounts = tuple(os.path.realpath(m) for m in mounted_mirrors)
    primary_mirror = resolved_mounts[0]

    boundary_prompt = _build_boundary_prompt(
        cli=config.cli,
        projects=project_ids,
        allow_edits=config.allow_edits,
        allow_exec=config.allow_exec,
        prefer_deterministic_tables=settings.sandbox_prefer_deterministic_tables,
    )
    mcp_cmd = _build_mcp_command(
        settings_path=config.settings_path,
        mirrors_root=config.mirrors_root,
        proposals_dir=config.proposals_dir,
        audit_log_path=config.audit_log_path,
        project_ids=project_ids,
        allow_edits=config.allow_edits,
        python_executable=python_executable,
        env=env,
    )
    mcp_env = _build_mcp_env(
        settings_path=config.settings_path,
        mirrors_root=config.mirrors_root,
        proposals_dir=config.proposals_dir,
        audit_log_path=config.audit_log_path,
        host_home=home_dir,
    )

    if config.cli == "claude":
        settings_file = session_dir / "settings.json"
        mcp_file = session_dir / "mcp.json"
        guard_file = session_dir / "mirror_guard.py"
        claude_settings, claude_mcp, guard_src = build_claude_sandbox_artifacts(
            mounted_mirrors=resolved_mounts,
            allow_edits=config.allow_edits,
            allow_exec=config.allow_exec,
            prefer_deterministic_tables=settings.sandbox_prefer_deterministic_tables,
            mirrors_root=config.mirrors_root,
            proposals_dir=config.proposals_dir,
            audit_log_path=config.audit_log_path,
            settings_path=config.settings_path,
            mcp_command=mcp_cmd,
            guard_script_path=guard_file,
            session_dir=session_dir,
            home_dir=home_dir,
            python_executable=python_executable,
            mcp_env=mcp_env,
        )
        argv = _build_claude_argv(
            cli_binary=cli_binary,
            settings_file=settings_file,
            mcp_config_file=mcp_file,
            allow_edits=config.allow_edits,
            allow_exec=config.allow_exec,
            mounted_mirrors=resolved_mounts,
            boundary_prompt=boundary_prompt,
            model=config.model,
            effort=config.effort,
            extra_args=config.extra_args,
        )
        return SandboxCliPlan(
            cli="claude",
            platform=platform_name,
            seatbelt_available=seatbelt_ok,
            cli_binary=cli_binary,
            cli_available=cli_available,
            allow_edits=config.allow_edits,
            allow_exec=config.allow_exec,
            prefer_deterministic_tables=settings.sandbox_prefer_deterministic_tables,
            projects=project_ids,
            mounted_mirrors=resolved_mounts,
            cwd=primary_mirror,
            argv=argv,
            mcp_command=mcp_cmd,
            boundary_prompt=boundary_prompt,
            claude_settings=claude_settings,
            claude_mcp_config=claude_mcp,
            claude_guard_source=guard_src,
        )

    codex_toml = build_codex_config_toml(
        mounted_mirrors=resolved_mounts,
        allow_edits=config.allow_edits,
        prefer_deterministic_tables=settings.sandbox_prefer_deterministic_tables,
        mcp_command=mcp_cmd,
        boundary_prompt=boundary_prompt,
        effort=config.effort,
        mcp_env=mcp_env,
    )
    argv = _build_codex_argv(
        cli_binary=cli_binary,
        primary_mirror=primary_mirror,
        model=config.model,
        extra_args=config.extra_args,
    )
    return SandboxCliPlan(
        cli="codex",
        platform=platform_name,
        seatbelt_available=seatbelt_ok,
        cli_binary=cli_binary,
        cli_available=cli_available,
        allow_edits=config.allow_edits,
        allow_exec=config.allow_exec,
        prefer_deterministic_tables=settings.sandbox_prefer_deterministic_tables,
        projects=project_ids,
        mounted_mirrors=resolved_mounts,
        cwd=primary_mirror,
        argv=argv,
        mcp_command=mcp_cmd,
        boundary_prompt=boundary_prompt,
        codex_config_toml=codex_toml,
        codex_auth_present=_check_codex_auth_present(home_dir),
    )


def build_sandbox_cli_plan(
    config: SandboxCliConfig,
    *,
    platform_name: str | None = None,
    sandbox_exec_path: str = DEFAULT_SANDBOX_EXEC_PATH,
    home_dir: Path | str | None = None,
    env: Mapping[str, str] | None = None,
    which_fn: Callable[[str], str | None] | None = None,
    python_executable: str | None = None,
) -> SandboxCliPlan:
    """Validate preconditions and build a dry-run Full-Seatbelt confinement plan (zero disk writes)."""
    eff_platform = sys.platform if platform_name is None else str(platform_name)
    eff_home = Path(home_dir).expanduser() if home_dir is not None else Path.home()
    eff_which = which_fn or shutil.which
    eff_py = python_executable or sys.executable

    seatbelt_ok, settings, entries = _validate_policy_and_load_inputs(
        config,
        platform_name=eff_platform,
        sandbox_exec_path=sandbox_exec_path,
    )
    preview_session = Path(tempfile.gettempdir()) / f"privacy-kit-{config.cli}-preview"
    mounts = (
        tuple(str(preview_session / "cow" / e.project_id) for e in entries)
        if config.allow_edits
        else tuple(e.mirror_root for e in entries)
    )
    return _build_plan_for_mounts(
        config,
        seatbelt_ok=seatbelt_ok,
        settings=settings,
        entries=entries,
        mounted_mirrors=mounts,
        session_dir=preview_session,
        platform_name=eff_platform,
        home_dir=eff_home,
        which_fn=eff_which,
        python_executable=eff_py,
        env=env,
    )


def _stage_cow_edits(
    entries: Sequence[MirrorProjectEntry],
    cow_paths: Mapping[str, Path],
    pre_snapshots: Mapping[str, Mapping[str, tuple[int, bytes]]],
    *,
    proposals_dir: Path,
    keystore: MirrorKeyStore | None = None,
    keystore_dir: Path | str | None = None,
) -> StagedProposal | None:
    session_edited_files: dict[str, list[str]] = {}
    for entry in entries:
        cow_root = cow_paths[entry.project_id]
        post_snap = _snapshot_cow_tree(cow_root)
        edited = _diff_cow_snapshots(pre_snapshots.get(entry.project_id, {}), post_snap)
        if edited:
            session_edited_files[entry.project_id] = edited

    if not session_edited_files:
        return None

    sorted_entries = sorted(entries, key=lambda e: e.project_id)
    cow_configs: dict[str, ProjectMirrorConfig] = {}
    encrypted_state_dir: Path | None = None
    for entry in sorted_entries:
        if entry.project_id not in session_edited_files:
            continue
        cow_root = cow_paths[entry.project_id]
        base_cfg = entry.to_config()
        cow_configs[entry.project_id] = dataclasses.replace(base_cfg, mirror_root=cow_root)
        if encrypted_state_dir is None:
            enc_file = base_cfg.state_dir / ProjectPseudonymStore.ENCRYPTED_FILENAME
            try:
                st = os.lstat(enc_file)
                if not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode):
                    encrypted_state_dir = base_cfg.state_dir
            except OSError:
                pass

    eff_keystore = keystore
    if eff_keystore is None and encrypted_state_dir is not None:
        eff_ks_dir = Path(keystore_dir).expanduser() if keystore_dir is not None else None
        eff_keystore = resolve_default_keystore(key_file_dir=eff_ks_dir, state_dir=encrypted_state_dir)

    store = StagedProposalStore(proposals_dir)
    with contextlib.ExitStack() as lock_stack:
        for entry in sorted_entries:
            if entry.project_id in cow_configs:
                lock_stack.enter_context(_mirror_sync_lock(Path(entry.state_dir)))
        return stage_mirror_diff_as_proposal(
            cow_configs,
            store=store,
            session_edited_files=session_edited_files,
            keystore=eff_keystore,
        )


def _run_child_with_signal_cleanup(
    argv: Sequence[str],
    *,
    cwd: str,
    env: Mapping[str, str],
    runner: Callable[..., Any] | None = None,
) -> int:
    """Execute child CLI while trapping SIGTERM/SIGHUP cleanly so caller `finally` always cleans up."""
    active_proc: list[subprocess.Popen[Any] | None] = [None]
    prev_handlers: dict[int, Any] = {}
    can_install_signals = threading.current_thread() is threading.main_thread()
    terminating = False
    sigint_num = getattr(signal, "SIGINT", None)

    def _handle_term(signum: int, _frame: Any) -> None:
        nonlocal terminating
        if terminating:
            return
        terminating = True
        # Ignore subsequent SIGTERM/SIGHUP while draining/killing the child so a
        # second signal cannot interrupt proc.wait(timeout=2.0) before proc.kill().
        for sig_num in list(prev_handlers):
            if sig_num != sigint_num:
                try:
                    signal.signal(sig_num, signal.SIG_IGN)
                except (OSError, ValueError):
                    pass
        proc = active_proc[0]
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
        raise _SandboxSignalTermination(signum)

    if can_install_signals:
        for sig_name in ("SIGTERM", "SIGHUP"):
            sig_num = getattr(signal, sig_name, None)
            if sig_num is None:
                continue
            try:
                prev_handlers[sig_num] = signal.getsignal(sig_num)
                signal.signal(sig_num, _handle_term)
            except (OSError, ValueError):
                continue

    try:
        if runner is not None:
            proc_res = runner(
                list(argv),
                cwd=cwd,
                env=dict(env),
                check=False,
                shell=False,
            )
            return int(getattr(proc_res, "returncode", 0))

        # Spawn BEFORE ignoring SIGINT in the parent so the interactive child inherits
        # the terminal's normal SIGINT disposition instead of SIG_IGN.
        proc = subprocess.Popen(
            list(argv),
            cwd=cwd,
            env=dict(env),
            shell=False,
        )
        active_proc[0] = proc
        if can_install_signals and sigint_num is not None:
            try:
                prev_handlers[sigint_num] = signal.getsignal(sigint_num)
                signal.signal(sigint_num, signal.SIG_IGN)
            except (OSError, ValueError):
                pass
        while True:
            try:
                return int(proc.wait())
            except KeyboardInterrupt:
                if proc.poll() is not None:
                    return int(proc.returncode or 0)
                continue
    except _SandboxSignalTermination as exc:
        proc = active_proc[0]
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                deadline = time.monotonic() + 2.0
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0.0:
                        raise subprocess.TimeoutExpired(list(argv), 2.0)
                    try:
                        proc.wait(timeout=remaining)
                        break
                    except KeyboardInterrupt:
                        if proc.poll() is not None:
                            break
                        continue
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                    proc.wait(timeout=2.0)
                except (OSError, KeyboardInterrupt):
                    pass
            except OSError:
                pass
        return 128 + int(exc.signum)
    finally:
        for sig_num, old_handler in prev_handlers.items():
            try:
                signal.signal(sig_num, old_handler)
            except (OSError, ValueError):
                pass


def launch_sandbox_cli(
    config: SandboxCliConfig,
    *,
    platform_name: str | None = None,
    sandbox_exec_path: str = DEFAULT_SANDBOX_EXEC_PATH,
    home_dir: Path | str | None = None,
    env: Mapping[str, str] | None = None,
    which_fn: Callable[[str], str | None] | None = None,
    runner: Callable[..., Any] | None = None,
    session_base_dir: Path | str | None = None,
    keystore: MirrorKeyStore | None = None,
    python_executable: str | None = None,
) -> SandboxCliRunResult:
    """Launch an interactive Full-Seatbelt Claude Code or Codex CLI session (or dry-run preview)."""
    if config.dry_run:
        plan = build_sandbox_cli_plan(
            config,
            platform_name=platform_name,
            sandbox_exec_path=sandbox_exec_path,
            home_dir=home_dir,
            env=env,
            which_fn=which_fn,
            python_executable=python_executable,
        )
        return SandboxCliRunResult(ok=True, returncode=0, dry_run=True, plan=plan)

    eff_platform = sys.platform if platform_name is None else str(platform_name)
    eff_home = Path(home_dir).expanduser() if home_dir is not None else Path.home()
    eff_which = which_fn or shutil.which
    eff_py = python_executable or sys.executable
    eff_env = os.environ if env is None else env

    seatbelt_ok, settings, entries = _validate_policy_and_load_inputs(
        config,
        platform_name=eff_platform,
        sandbox_exec_path=sandbox_exec_path,
    )
    if not eff_which(config.cli):
        raise SandboxCliError(
            f"CLI binary {config.cli!r} was not found on PATH. Install {config.cli} first."
        )

    if session_base_dir is None:
        uid_suffix = f"-{os.getuid()}" if hasattr(os, "getuid") else ""
        base_dir = Path(os.path.realpath(tempfile.gettempdir())) / f"ai-privacy-kit-cli{uid_suffix}"
    else:
        base_dir = Path(session_base_dir).expanduser()

    _ensure_dir_nofollow(base_dir, mode=0o700, label="sandbox cli base dir")
    base_real = Path(os.path.realpath(str(base_dir)))
    sweep_stale_sandbox_sessions(base_real)

    session_dir = base_real / f"{config.cli}-{secrets.token_hex(8)}"
    _ensure_dir_nofollow(session_dir, mode=0o700, label="sandbox cli session dir")
    atomic_write_nofollow(
        session_dir / _SESSION_PID_FILENAME,
        f"{os.getpid()}\n".encode("ascii"),
        file_mode=0o600,
        dir_mode=0o700,
        error_cls=SandboxCliSecurityError,
        label="session pid file",
    )

    staged: StagedProposal | None = None
    returncode = 1
    plan: SandboxCliPlan | None = None

    try:
        with contextlib.ExitStack() as stack:
            cow_paths: dict[str, Path] = {}
            pre_snapshots: dict[str, dict[str, tuple[int, bytes]]] = {}
            mounted_mirrors: list[str] = []

            if config.allow_edits:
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
                        pre_snapshots[entry.project_id] = _snapshot_cow_tree(cow_clone)
                    cow_paths[entry.project_id] = cow_clone
                    mounted_mirrors.append(str(cow_clone))
            else:
                for entry in entries:
                    mounted_mirrors.append(entry.mirror_root)

            plan = _build_plan_for_mounts(
                config,
                seatbelt_ok=seatbelt_ok,
                settings=settings,
                entries=entries,
                mounted_mirrors=mounted_mirrors,
                session_dir=session_dir,
                platform_name=eff_platform,
                home_dir=eff_home,
                which_fn=eff_which,
                python_executable=eff_py,
                env=eff_env,
            )

            if config.cli == "claude":
                assert plan.claude_settings is not None
                assert plan.claude_mcp_config is not None
                assert plan.claude_guard_source is not None

                atomic_write_nofollow(
                    session_dir / "mirror_guard.py",
                    plan.claude_guard_source.encode("utf-8"),
                    file_mode=0o500,
                    dir_mode=0o700,
                    error_cls=SandboxCliSecurityError,
                    label="mirror_guard.py",
                )
                atomic_write_nofollow(
                    session_dir / "settings.json",
                    (json.dumps(plan.claude_settings, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
                    file_mode=0o600,
                    dir_mode=0o700,
                    error_cls=SandboxCliSecurityError,
                    label="claude settings.json",
                )
                atomic_write_nofollow(
                    session_dir / "mcp.json",
                    (json.dumps(plan.claude_mcp_config, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
                    file_mode=0o600,
                    dir_mode=0o700,
                    error_cls=SandboxCliSecurityError,
                    label="claude mcp.json",
                )
                child_env = _build_child_env(eff_env, cli="claude")
            else:
                assert plan.codex_config_toml is not None
                codex_home = session_dir / "codex_home"
                _ensure_dir_nofollow(codex_home, mode=0o700, label="codex_home")
                atomic_write_nofollow(
                    codex_home / "config.toml",
                    plan.codex_config_toml.encode("utf-8"),
                    file_mode=0o400,
                    dir_mode=0o700,
                    error_cls=SandboxCliSecurityError,
                    label="codex config.toml",
                )
                _copy_codex_auth_if_present(source_home=eff_home, dest_codex_home=codex_home)
                isolated_home = session_dir / "empty_home"
                _ensure_dir_nofollow(isolated_home, mode=0o500, label="isolated home")
                child_env = _build_child_env(
                    eff_env,
                    cli="codex",
                    codex_home=codex_home,
                    isolated_home=isolated_home,
                )

            returncode = _run_child_with_signal_cleanup(
                plan.argv,
                cwd=plan.cwd,
                env=child_env,
                runner=runner,
            )

            if config.allow_edits and cow_paths:
                staged = _stage_cow_edits(
                    entries,
                    cow_paths,
                    pre_snapshots,
                    proposals_dir=config.proposals_dir,
                    keystore=keystore,
                )
    finally:
        try:
            _safe_rmtree_nofollow(session_dir, allowed_parent=base_real)
        except (OSError, MirrorSecurityError) as exc:
            if not (isinstance(exc, OSError) and exc.errno == errno.ENOENT):
                raise

    assert plan is not None
    proposal_id = staged.proposal_id if staged is not None else None
    dashboard_url = f"http://{DEFAULT_DASHBOARD_HOST}:{config.dashboard_port}/#proposals"
    return SandboxCliRunResult(
        ok=(returncode == 0),
        returncode=returncode,
        dry_run=False,
        plan=plan,
        staged_proposal_id=proposal_id,
        staged_files_count=len(staged.files) if staged is not None else 0,
        staged_projects=staged.project_ids if staged is not None else (),
        review_command=f"privacy-kit proposals review {proposal_id}" if proposal_id else None,
        apply_command=f"privacy-kit proposals apply {proposal_id}" if proposal_id else None,
        dashboard_url=dashboard_url if proposal_id else None,
    )


def format_sandbox_cli_summary(result: SandboxCliRunResult) -> str:
    """Format a concise plain-text summary for dry-run preview or post-session staged edits."""
    plan = result.plan
    if result.dry_run:
        exec_summary = (
            "offline mirror_only Seatbelt shell"
            if plan.cli == "codex"
            else ("enabled (offline)" if plan.allow_exec else "disabled")
        )
        lines = [
            f"Privacy Shield Full-Seatbelt Sandbox Dry-Run ({plan.cli})",
            f"  Seatbelt:  {'available' if plan.seatbelt_available else 'unavailable (non-macOS — live launch will fail closed)'}",
            f"  CLI:       {plan.cli_binary} ({'found' if plan.cli_available else 'not found on PATH'})",
            f"  Mode:      {'editable CoW -> Review & Apply' if plan.allow_edits else 'read-only masked mirror'}"
            f" | exec={exec_summary}",
            f"  Projects:  {', '.join(plan.projects)}",
            f"  CWD:       {plan.cwd}",
            f"  Command:   {' '.join(shlex.quote(a) for a in plan.argv)}",
        ]
        return "\n".join(lines)

    if result.staged_proposal_id:
        return "\n".join([
            f"Staged masked-mirror edits from sandboxed {plan.cli} session:",
            f"  Proposal ID: {result.staged_proposal_id} ({result.staged_files_count} file(s) across {', '.join(result.staged_projects)})",
            f"  Review:      {result.review_command}",
            f"  Apply:       {result.apply_command}",
            f"  Dashboard:   {result.dashboard_url}",
        ])
    return ""


# Public shared helper exports reused by `gateway.core.sandbox_bridge`.
build_boundary_prompt = _build_boundary_prompt
build_mcp_command = _build_mcp_command
build_sandbox_child_env = _build_child_env
claude_tool_policy = _claude_tool_policy
copy_codex_auth_if_present = _copy_codex_auth_if_present
diff_cow_snapshots = _diff_cow_snapshots
load_onboarded_mirrors = _load_selected_mirrors
snapshot_cow_tree = _snapshot_cow_tree
stage_cow_edits = _stage_cow_edits
validate_clean_host_home = _validate_clean_host_home


__all__ = [
    "ALL_TABULAR_EXTENSIONS",
    "BINARY_TABULAR_EXTENSIONS",
    "CLAUDE_ALLOWED_BOOL_EXTRA_FLAGS",
    "CLAUDE_ALLOWED_EXTRA_FLAGS",
    "CLAUDE_ALLOWED_VALUE_EXTRA_FLAGS",
    "CLAUDE_ALWAYS_DENY_TOOLS",
    "CLAUDE_EFFORT_LEVELS",
    "CLAUDE_FORBIDDEN_EXTRA_FLAGS",
    "CLAUDE_SUBCOMMANDS",
    "CODEX_ALLOWED_EXTRA_FLAGS",
    "CODEX_APPROVAL_POLICIES",
    "CODEX_DISABLED_FEATURES",
    "CODEX_EFFORT_LEVELS",
    "CODEX_FORBIDDEN_EXTRA_FLAGS",
    "CODEX_SUBCOMMANDS",
    "DEFAULT_DASHBOARD_HOST",
    "DEFAULT_DASHBOARD_PORT",
    "DEFAULT_SANDBOX_EXEC_PATH",
    "DEFAULT_STALE_SESSION_MAX_AGE_SECONDS",
    "DOCUMENT_ARCHIVE_EXTENSIONS",
    "IMAGE_MEDIA_EXTENSIONS",
    "PROTECTED_MIRROR_SEGMENTS",
    "SANDBOX_CLI_SCHEMA_VERSION",
    "SCRUBBED_ENV_VARS",
    "SandboxCliConfig",
    "SandboxCliError",
    "SandboxCliName",
    "SandboxCliPlan",
    "SandboxCliRunResult",
    "SandboxCliSecurityError",
    "TEXT_TABULAR_EXTENSIONS",
    "VALID_SANDBOX_CLIS",
    "build_boundary_prompt",
    "build_claude_sandbox_artifacts",
    "build_codex_config_toml",
    "build_mcp_command",
    "build_sandbox_child_env",
    "build_sandbox_cli_plan",
    "claude_tool_policy",
    "copy_codex_auth_if_present",
    "diff_cow_snapshots",
    "format_sandbox_cli_summary",
    "is_seatbelt_available",
    "launch_sandbox_cli",
    "load_onboarded_mirrors",
    "render_antigravity_mirror_guard_script",
    "render_claude_mirror_guard_script",
    "snapshot_cow_tree",
    "stage_cow_edits",
    "sweep_stale_sandbox_sessions",
    "validate_clean_host_home",
    "validate_cli_effort",
    "validate_cli_model",
    "validate_extra_args",
]
