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
  safe non-symlink fallback), stages non-empty diffs via `StagedProposalStore` on exit, and
  securely removes the isolated temp session directory (`O_NOFOLLOW` + `dir_fd`).
- Zero pathname `os.chmod` (`O_NOFOLLOW | O_NONBLOCK` + `os.fchmod` only) and zero `shell=True`.
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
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
)

SANDBOX_CLI_SCHEMA_VERSION = "sandbox_cli.v1"
SandboxCliName = Literal["claude", "codex"]
VALID_SANDBOX_CLIS: tuple[str, ...] = ("claude", "codex")

DEFAULT_SANDBOX_EXEC_PATH = "/usr/bin/sandbox-exec"
DEFAULT_DASHBOARD_HOST = "127.0.0.1"
DEFAULT_DASHBOARD_PORT = 8787
MAX_CODEX_AUTH_BYTES = 1024 * 1024  # 1 MiB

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
    "-c",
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
_CODEX_FORBIDDEN_SHORT_PREFIXES: tuple[str, ...] = ("-c", "-s", "-a", "-C", "-p", "-i")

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
    "CLAUDE_CODE_DISABLE_SANDBOX",
    "CODEX_UNSAFE_ALLOW_NO_SANDBOX",
})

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
)


class SandboxCliError(CoreGatewayError):
    """Base error for fail-closed CLI sandbox launcher preconditions and runtime errors."""


class SandboxCliSecurityError(SandboxCliError):
    """Raised on flag injection, symlink violations, or unsafe mirror/auth paths."""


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


def validate_extra_args(cli: str, extra_args: Sequence[str]) -> tuple[str, ...]:
    """Validate `-- <extra-args>` and refuse any security-flag override (fail-closed)."""
    if isinstance(extra_args, (str, bytes, bytearray)):
        raise SandboxCliSecurityError("extra_args must be a sequence of strings.")
    raw_list = list(extra_args)
    if raw_list and raw_list[0] == "--":
        raw_list = raw_list[1:]

    cleaned: list[str] = []
    for item in raw_list:
        if not isinstance(item, str):
            raise SandboxCliSecurityError("All extra_args entries must be strings.")
        if "\x00" in item or "\r" in item or "\n" in item:
            raise SandboxCliSecurityError("Control characters in extra_args are not permitted.")
        if cli == "claude":
            low = item.lower()
            flag_head = low.split("=", 1)[0]
            if flag_head in CLAUDE_FORBIDDEN_EXTRA_FLAGS:
                raise SandboxCliSecurityError(
                    f"Refusing security-flag override {item!r} in `privacy-kit claude` extra args."
                )
        else:
            flag_head_raw = item.split("=", 1)[0]
            flag_head_low = flag_head_raw.lower()
            if (
                flag_head_raw in CODEX_FORBIDDEN_EXTRA_FLAGS
                or flag_head_low in CODEX_FORBIDDEN_EXTRA_FLAGS
            ):
                raise SandboxCliSecurityError(
                    f"Refusing security-flag override {item!r} in `privacy-kit codex` extra args."
                )
            if len(flag_head_raw) >= 2 and flag_head_raw.startswith("-") and not flag_head_raw.startswith("--"):
                if flag_head_raw[:2] in _CODEX_FORBIDDEN_SHORT_PREFIXES:
                    raise SandboxCliSecurityError(
                        f"Refusing security-flag override {item!r} in `privacy-kit codex` extra args."
                    )
        cleaned.append(item)
    return tuple(cleaned)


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
    """Create `path` without following symlinks and set permissions via `os.fchmod` only."""
    reject_symlinks(path, error_cls=SandboxCliSecurityError, label=label)
    parts_to_create: list[Path] = []
    cur = path
    while not cur.exists():
        parts_to_create.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    for d in reversed(parts_to_create):
        try:
            os.mkdir(d, mode)
        except FileExistsError:
            pass
        fd = open_dir_nofollow(d, error_cls=SandboxCliSecurityError, label=label)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, mode)
        finally:
            os.close(fd)
    fd = open_dir_nofollow(path, error_cls=SandboxCliSecurityError, label=label)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
    finally:
        os.close(fd)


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
    mirrors_root: Path,
    requested_projects: Sequence[str],
) -> tuple[MirrorProjectEntry, ...]:
    """Load onboarded masked mirrors fail-closed; never allow raw source folders or empty set."""
    reject_symlinks(mirrors_root, error_cls=SandboxCliSecurityError, label="mirrors_root")
    registry_path = mirrors_root / MirrorProjectRegistry.FILENAME
    reject_symlinks(registry_path, error_cls=SandboxCliSecurityError, label="mirror registry")
    try:
        reg_st = os.lstat(registry_path)
    except FileNotFoundError as exc:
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
        raise SandboxCliError(
            "Zero onboarded masked mirrors found. Run `privacy-kit mirror onboard <dir>` first."
        )

    for entry in selected:
        mpath = Path(entry.mirror_root).expanduser()
        reject_symlinks(mpath, error_cls=SandboxCliSecurityError, label=f"mirror {entry.project_id}")
        try:
            mst = os.lstat(mpath)
        except OSError as exc:
            raise SandboxCliError(
                f"Masked mirror directory missing for project {entry.project_id!r}: {mpath}"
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

    return tuple(selected)


def _build_boundary_prompt(
    *,
    projects: Sequence[str],
    allow_edits: bool,
    allow_exec: bool,
    prefer_deterministic_tables: bool,
) -> str:
    mode_label = "editable CoW mirror (edits stage for Review & Apply on exit)" if allow_edits else "read-only masked mirror"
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
        "If an operation is blocked by the sandbox boundary, stop and explain clearly instead of trying to bypass it."
    )


def _build_mcp_command(
    *,
    settings_path: Path | None,
    mirrors_root: Path,
    proposals_dir: Path,
    audit_log_path: Path,
    project_ids: Sequence[str],
    allow_edits: bool,
    python_executable: str | None = None,
) -> tuple[str, ...]:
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
# Claude Code Sandbox Config & PreToolUse Mirror Guard Generator
# ---------------------------------------------------------------------------


def render_claude_mirror_guard_script(
    *,
    allowed_roots: Sequence[str],
    allow_edits: bool,
    allow_exec: bool,
    prefer_deterministic_tables: bool,
) -> str:
    """Render a standalone stdlib-only `0500` Python PreToolUse hook enforcing mirror boundaries."""
    resolved_roots = tuple(os.path.realpath(r) for r in allowed_roots)
    return f"""#!/usr/bin/env python3
\"\"\"Standalone fail-closed PreToolUse mirror guard for Privacy Shield Claude Code sandbox.\"\"\"

from __future__ import annotations

import json
import os
import re
import sys

ALLOWED_ROOTS = {resolved_roots!r}
ALLOW_EDITS = {bool(allow_edits)!r}
ALLOW_EXEC = {bool(allow_exec)!r}
PREFER_DETERMINISTIC_TABLES = {bool(prefer_deterministic_tables)!r}

PROTECTED_SEGMENTS = frozenset({PROTECTED_MIRROR_SEGMENTS!r})
IMAGE_MEDIA_EXTS = {IMAGE_MEDIA_EXTENSIONS!r}
DOCUMENT_ARCHIVE_EXTS = {DOCUMENT_ARCHIVE_EXTENSIONS!r}
BINARY_TABULAR_EXTS = {BINARY_TABULAR_EXTENSIONS!r}
TEXT_TABULAR_EXTS = {TEXT_TABULAR_EXTENSIONS!r}
TABULAR_TYPES = frozenset(("csv", "tsv", "xlsx", "xls", "ods", "sqlite", "sqlite3", "db", "parquet"))

ALWAYS_DENIED_TOOLS = frozenset(("WebSearch", "WebFetch", "Agent", "Task", "NotebookEdit"))
EDIT_TOOLS = frozenset(("Edit", "Write", "MultiEdit"))
PATH_TOOLS = frozenset(("Read", "Edit", "Write", "MultiEdit", "Grep", "Glob"))

_PROTECTED_GLOB_RE = re.compile(
    r"(?:^|[/\\\\{{,])(?:\\.git|_live|\\.agents)(?:$|[/\\\\}},*])",
    re.IGNORECASE,
)
_TABULAR_GLOB_RE = re.compile(
    r"(?:\\.|[{{,])(?:csv|tsv|xlsx|xls|ods|sqlite3?|db|parquet)(?:$|[,}}])",
    re.IGNORECASE,
)


def deny(reason: str) -> None:
    sys.stderr.write(f"Privacy Shield mirror_guard blocked tool call: {{reason}}\\n")
    sys.exit(2)


def _match_allowed_root(resolved_path: str) -> str | None:
    for root in ALLOWED_ROOTS:
        if resolved_path == root or resolved_path.startswith(root + os.sep):
            return root
    return None


def _check_path_contained(raw_path: str, cwd: str) -> str:
    if not isinstance(raw_path, str) or not raw_path.strip():
        deny("Missing required path argument.")
    if "\\x00" in raw_path:
        deny("NUL byte in path is forbidden.")
    abs_target = raw_path if os.path.isabs(raw_path) else os.path.join(cwd, raw_path)
    if os.path.islink(abs_target):
        deny("Symlink path targets are blocked inside masked mirrors.")
    real_target = os.path.realpath(abs_target)
    matched_root = _match_allowed_root(real_target)
    if matched_root is None:
        deny("Path resolves outside mounted masked mirror roots.")
    # Reject any symlink component inside the matched mirror root.
    rel = os.path.relpath(real_target, matched_root)
    if rel != ".":
        parts = rel.split(os.sep)
        for part in parts:
            if part.lower() in PROTECTED_SEGMENTS:
                deny(f"Access to protected mirror path segment {{part!r}} is blocked.")
    return real_target


def _is_tabular_file(path_str: str) -> bool:
    low = os.path.basename(path_str).lower()
    if low.endswith(BINARY_TABULAR_EXTS):
        return True
    if PREFER_DETERMINISTIC_TABLES and low.endswith(TEXT_TABULAR_EXTS):
        return True
    return False


def _validate_glob_pattern(pattern: str, *, field_name: str) -> None:
    if not isinstance(pattern, str) or not pattern:
        return
    if "\\x00" in pattern:
        deny(f"NUL byte in {{field_name}} is forbidden.")
    if _PROTECTED_GLOB_RE.search(pattern):
        deny(f"Protected mirror path (.git/_live/.agents) is blocked in {{field_name}}.")
    if not PREFER_DETERMINISTIC_TABLES:
        return
    if any(ch.isspace() for ch in pattern):
        deny(f"Internal whitespace in {{field_name}} is blocked (tabular bypass guard).")
    if pattern.startswith("!"):
        deny(f"Leading negation '!' in {{field_name}} is blocked (tabular bypass guard).")
    if "[:" in pattern or ":]" in pattern:
        deny(f"POSIX character class '[[:...]]' in {{field_name}} is blocked (tabular bypass guard).")
    if "[^" in pattern or "[!" in pattern:
        deny(f"Negated character class in {{field_name}} is blocked (tabular bypass guard).")
    depth = 0
    for ch in pattern:
        if ch == "{{":
            depth += 1
        elif ch == "}}":
            depth -= 1
            if depth < 0:
                deny(f"Unbalanced braces in {{field_name}}.")
        elif ch == "," and depth == 0:
            deny(f"Bare comma outside braces in {{field_name}} is blocked (tabular bypass guard).")
    if depth != 0:
        deny(f"Unbalanced braces in {{field_name}}.")
    if _TABULAR_GLOB_RE.search(pattern):
        deny(f"Tabular extension in {{field_name}} is blocked; use mcp__privacy_shield__analyze_table.")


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

    tool_name = str(payload.get("tool_name") or "").strip()
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        tool_input = {{}}
    cwd = str(payload.get("cwd") or os.getcwd())

    if not tool_name:
        deny("Missing tool_name in PreToolUse hook payload.")

    if tool_name.startswith("mcp__privacy_shield__"):
        sys.exit(0)
    if tool_name.startswith("mcp__"):
        deny(f"Non-allowlisted MCP tool {{tool_name!r}} is blocked.")
    if tool_name in ALWAYS_DENIED_TOOLS:
        deny(f"Tool {{tool_name!r}} is disabled inside Privacy Shield sandbox.")
    if tool_name in EDIT_TOOLS and not ALLOW_EDITS:
        deny(f"Tool {{tool_name!r}} is blocked in read-only sandbox mode (re-run with --allow-edits).")
    if tool_name == "Bash":
        if not ALLOW_EXEC:
            deny("Bash is disabled inside Privacy Shield sandbox (re-run with --allow-exec).")
        if tool_input.get("dangerouslyDisableSandbox"):
            deny("dangerouslyDisableSandbox is permanently forbidden.")
        sys.exit(0)

    if tool_name in PATH_TOOLS:
        raw_target = (
            tool_input.get("file_path")
            or tool_input.get("path")
            or tool_input.get("notebook_path")
        )
        if tool_name in ("Read", "Edit", "Write", "MultiEdit"):
            real_target = _check_path_contained(raw_target, cwd)
        else:
            effective = raw_target if (isinstance(raw_target, str) and raw_target.strip()) else cwd
            real_target = _check_path_contained(effective, cwd)

        if tool_name == "Read":
            low = os.path.basename(real_target).lower()
            if low.endswith(IMAGE_MEDIA_EXTS):
                deny("Direct Read on image/media files is blocked; use mcp__privacy_shield__read_image.")
            if low.endswith(DOCUMENT_ARCHIVE_EXTS):
                deny("Direct Read on documents/archives is blocked; use mcp__privacy_shield__read_document.")
            if _is_tabular_file(real_target):
                deny("Direct Read on tabular files is blocked; use mcp__privacy_shield__analyze_table.")

        if tool_name in ("Grep", "Glob"):
            if _is_tabular_file(real_target):
                deny("Direct Grep/Glob targeting a tabular file is blocked; use mcp__privacy_shield__analyze_table.")
            if tool_name == "Grep":
                raw_glob = tool_input.get("glob")
                if isinstance(raw_glob, str) and raw_glob:
                    _validate_glob_pattern(raw_glob, field_name="glob")
                raw_type = tool_input.get("type")
                if isinstance(raw_type, str) and raw_type.strip():
                    t_low = raw_type.strip().lower()
                    if PREFER_DETERMINISTIC_TABLES and (t_low in TABULAR_TYPES or any(ch.isspace() for ch in t_low)):
                        deny("Tabular ripgrep type filter is blocked; use mcp__privacy_shield__analyze_table.")
            else:
                raw_pat = tool_input.get("pattern")
                if isinstance(raw_pat, str) and raw_pat:
                    _validate_glob_pattern(raw_pat, field_name="pattern")

    sys.exit(0)


if __name__ == "__main__":
    main()
"""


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
    home_dir: Path | None = None,
    python_executable: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Build Claude Code `settings.json`, `mcp.json`, and `mirror_guard.py` contents."""
    py = python_executable or sys.executable
    eff_home = Path(home_dir).expanduser() if home_dir is not None else Path.home()
    home_raw = str(eff_home)
    home_real = os.path.realpath(home_raw)

    resolved_mirrors = _dedupe_preserve_order(
        [os.path.realpath(m) for m in mounted_mirrors]
    )

    allow_tools: list[str] = ["Read", "Grep", "Glob"]
    if allow_edits:
        allow_tools.extend(["Edit", "Write"])
    if allow_exec:
        allow_tools.append("Bash")
    allow_tools.extend(f"mcp__privacy_shield__{name}" for name in PRIVACY_MCP_TOOL_NAMES)

    deny_tools: list[str] = list(CLAUDE_ALWAYS_DENY_TOOLS)
    if not allow_edits:
        deny_tools.extend(["Edit", "Write", "MultiEdit"])
    if not allow_exec:
        deny_tools.append("Bash")

    deny_read: list[str] = [
        home_raw,
        home_real,
        "/Volumes",
        os.path.realpath(str(mirrors_root / "state")),
        os.path.realpath(str(proposals_dir)),
        os.path.realpath(str(audit_log_path.parent)),
    ]
    if settings_path is not None:
        deny_read.append(os.path.realpath(str(settings_path.parent)))
    for m in resolved_mirrors:
        deny_read.append(os.path.join(m, ".git"))
        deny_read.append(os.path.join(m, ".agents"))

    deny_write: list[str] = []
    if not allow_edits:
        deny_write.extend(resolved_mirrors)
    for m in resolved_mirrors:
        deny_write.append(os.path.join(m, ".git"))
        deny_write.append(os.path.join(m, "_live"))
        deny_write.append(os.path.join(m, ".agents"))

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

    claude_mcp_config: dict[str, Any] = {
        "mcpServers": {
            "privacy_shield": {
                "command": mcp_command[0],
                "args": list(mcp_command[1:]),
            }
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
) -> str:
    """Build strict `0400` Codex `config.toml` confining Seatbelt to mounted mirrors only."""
    resolved_mirrors = _dedupe_preserve_order(
        [os.path.realpath(m) for m in mounted_mirrors]
    )
    mirror_access = "write" if allow_edits else "read"

    lines: list[str] = [
        'default_permissions = "mirror_only"',
        'web_search = "disabled"',
        f"developer_instructions = {_toml_quote(boundary_prompt)}",
    ]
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
        if prefer_deterministic_tables:
            for ext in ALL_TABULAR_EXTENSIONS:
                low_glob = f"**/*{ext.lower()}"
                up_glob = f"**/*{ext.upper()}"
                lines.append(f"{_toml_quote(low_glob)} = \"none\"")
                if up_glob != low_glob:
                    lines.append(f"{_toml_quote(up_glob)} = \"none\"")

    args_toml = ", ".join(_toml_quote(a) for a in mcp_command[1:])
    lines.extend([
        "",
        "[mcp_servers.privacy_shield]",
        f"command = {_toml_quote(mcp_command[0])}",
        f"args = [{args_toml}]",
        "",
    ])

    toml_text = "\n".join(lines)
    # Self-verify syntactically with stdlib tomllib before returning.
    tomllib.loads(toml_text)
    return toml_text


# ---------------------------------------------------------------------------
# Plan Construction, Auth Handling & Live Execution
# ---------------------------------------------------------------------------


def _build_child_env(
    base_env: Mapping[str, str],
    *,
    cli: SandboxCliName,
    codex_home: Path | None = None,
    isolated_home: Path | None = None,
) -> dict[str, str]:
    env = {k: v for k, v in base_env.items() if k not in SCRUBBED_ENV_VARS}
    if cli == "codex":
        if codex_home is not None:
            env["CODEX_HOME"] = str(codex_home)
        if isolated_home is not None:
            env["HOME"] = str(isolated_home)
    return env


def _copy_codex_auth_if_present(
    *,
    source_home: Path,
    dest_codex_home: Path,
) -> bool:
    """Atomically copy `~/.codex/auth.json` (`0600`, non-symlink, owner-verified) if present."""
    src_auth = source_home / ".codex" / "auth.json"
    try:
        raw, st = read_regular_file_stat_nofollow(
            src_auth,
            max_bytes=MAX_CODEX_AUTH_BYTES,
            error_cls=SandboxCliSecurityError,
            label="codex auth.json",
        )
    except FileNotFoundError:
        return False
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise SandboxCliSecurityError(
            "Refusing to copy codex auth.json not owned by current user."
        )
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
    src_auth = source_home / ".codex" / "auth.json"
    try:
        reject_symlinks(src_auth, error_cls=SandboxCliSecurityError, label="codex auth.json")
        st = os.lstat(src_auth)
    except (FileNotFoundError, SandboxCliSecurityError, OSError):
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return False
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        return False
    return True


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
    builtin_tools: list[str] = ["Read", "Grep", "Glob"]
    if allow_edits:
        builtin_tools.extend(["Edit", "Write"])
    if allow_exec:
        builtin_tools.append("Bash")

    disallowed: list[str] = list(CLAUDE_ALWAYS_DENY_TOOLS)
    if not allow_edits:
        disallowed.extend(["Edit", "Write", "MultiEdit"])
    if not allow_exec:
        disallowed.append("Bash")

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
        "--append-system-prompt",
        boundary_prompt,
    ]
    if len(mounted_mirrors) > 1:
        argv.append("--add-dir")
        argv.extend(mounted_mirrors[1:])
    if model:
        argv.extend(["--model", model])
    if effort:
        argv.extend(["--effort", effort])
    argv.extend(extra_args)
    return tuple(argv)


def _build_codex_argv(
    *,
    cli_binary: str,
    primary_mirror: str,
    allow_exec: bool,
    model: str | None,
    extra_args: Sequence[str],
) -> tuple[str, ...]:
    argv: list[str] = [
        cli_binary,
        "--strict-config",
        "--no-daemon",
        "-C",
        primary_mirror,
    ]
    for feat in CODEX_DISABLED_FEATURES:
        argv.extend(["--disable", feat])
    if not allow_exec:
        argv.extend(["--disable", "shell_tool"])
    if model:
        argv.extend(["-m", model])
    argv.extend(extra_args)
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
) -> SandboxCliPlan:
    resolved_bin = which_fn(config.cli)
    cli_available = bool(resolved_bin)
    cli_binary = resolved_bin or config.cli
    project_ids = tuple(e.project_id for e in entries)
    resolved_mounts = tuple(os.path.realpath(m) for m in mounted_mirrors)
    primary_mirror = resolved_mounts[0]

    boundary_prompt = _build_boundary_prompt(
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
            home_dir=home_dir,
            python_executable=python_executable,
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
    )
    argv = _build_codex_argv(
        cli_binary=cli_binary,
        primary_mirror=primary_mirror,
        allow_exec=config.allow_exec,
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
    )


def _stage_cow_edits(
    entries: Sequence[MirrorProjectEntry],
    cow_paths: Mapping[str, Path],
    *,
    proposals_dir: Path,
    keystore: MirrorKeyStore | None = None,
) -> StagedProposal | None:
    cow_configs: dict[str, ProjectMirrorConfig] = {}
    encrypted_state_dir: Path | None = None
    for entry in entries:
        cow_root = cow_paths[entry.project_id]
        base_cfg = entry.to_config()
        cow_configs[entry.project_id] = ProjectMirrorConfig(
            project_id=base_cfg.project_id,
            source_root=base_cfg.source_root,
            mirror_root=cow_root,
            state_dir=base_cfg.state_dir,
            profile=base_cfg.profile,
            mode=base_cfg.mode,
            exclude_strict=base_cfg.exclude_strict,
            custom_strip_terms=base_cfg.custom_strip_terms,
            inherit_workspace_rules=base_cfg.inherit_workspace_rules,
            seed_entities=base_cfg.seed_entities,
        )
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
        eff_keystore = resolve_default_keystore(state_dir=encrypted_state_dir)

    store = StagedProposalStore(proposals_dir)
    return stage_mirror_diff_as_proposal(cow_configs, store=store, keystore=eff_keystore)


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
            which_fn=which_fn,
            python_executable=python_executable,
        )
        return SandboxCliRunResult(ok=True, returncode=0, dry_run=True, plan=plan)

    eff_platform = sys.platform if platform_name is None else str(platform_name)
    eff_home = Path(home_dir).expanduser() if home_dir is not None else Path.home()
    eff_which = which_fn or shutil.which
    eff_py = python_executable or sys.executable
    eff_env = os.environ if env is None else env
    eff_runner = runner or subprocess.run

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
    session_dir = base_real / f"{config.cli}-{secrets.token_hex(8)}"
    _ensure_dir_nofollow(session_dir, mode=0o700, label="sandbox cli session dir")

    staged: StagedProposal | None = None
    returncode = 1
    plan: SandboxCliPlan | None = None

    try:
        with contextlib.ExitStack() as stack:
            cow_paths: dict[str, Path] = {}
            mounted_mirrors: list[str] = []

            if config.allow_edits:
                cow_base = session_dir / "cow"
                _ensure_dir_nofollow(cow_base, mode=0o700, label="cow base dir")
                for entry in entries:
                    cow_clone = stack.enter_context(
                        create_cow_mirror_clone(
                            entry.mirror_root,
                            clone_base_dir=cow_base,
                            prefix=f"{entry.project_id}-",
                        )
                    )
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

            proc = eff_runner(
                list(plan.argv),
                cwd=plan.cwd,
                env=child_env,
                check=False,
                shell=False,
            )
            returncode = int(getattr(proc, "returncode", 0))

            if config.allow_edits and cow_paths:
                staged = _stage_cow_edits(
                    entries,
                    cow_paths,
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
        lines = [
            f"Privacy Shield Full-Seatbelt Sandbox Dry-Run ({plan.cli})",
            f"  Seatbelt:  {'available' if plan.seatbelt_available else 'unavailable (non-macOS — live launch will fail closed)'}",
            f"  CLI:       {plan.cli_binary} ({'found' if plan.cli_available else 'not found on PATH'})",
            f"  Mode:      {'editable CoW -> Review & Apply' if plan.allow_edits else 'read-only masked mirror'}"
            f" | exec={'enabled (offline)' if plan.allow_exec else 'disabled'}",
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


__all__ = [
    "ALL_TABULAR_EXTENSIONS",
    "BINARY_TABULAR_EXTENSIONS",
    "CLAUDE_ALWAYS_DENY_TOOLS",
    "CLAUDE_EFFORT_LEVELS",
    "CLAUDE_FORBIDDEN_EXTRA_FLAGS",
    "CODEX_DISABLED_FEATURES",
    "CODEX_EFFORT_LEVELS",
    "CODEX_FORBIDDEN_EXTRA_FLAGS",
    "DEFAULT_DASHBOARD_HOST",
    "DEFAULT_DASHBOARD_PORT",
    "DEFAULT_SANDBOX_EXEC_PATH",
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
    "build_claude_sandbox_artifacts",
    "build_codex_config_toml",
    "build_sandbox_cli_plan",
    "format_sandbox_cli_summary",
    "is_seatbelt_available",
    "launch_sandbox_cli",
    "render_claude_mirror_guard_script",
    "validate_cli_effort",
    "validate_cli_model",
    "validate_extra_args",
]
