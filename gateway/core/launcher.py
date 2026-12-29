"""Background service lifecycle and loopback proxy health verification (stdlib only).

Security & hygiene invariants:
- Pure Python 3.11+ standard library; zero third-party runtime dependencies; strictly acyclic.
- **Proxy identity verification:** Every `/health` probe enforces strict loopback hosts
  (`127.0.0.1`, `localhost`, `::1`) via `build_safe_opener()` (proxies disabled, redirects
  blocked) and requires HTTP 200 with JSON `"status": "ok"` AND
  `"service": "ai-privacy-kit"` so another local listener can never impersonate the proxy.
- **Filesystem & OS hygiene:** Uses `plistlib.dumps`, `O_NOFOLLOW` + descriptor
  `os.fchmod` (`0700` log dirs, `0600` plist/unit/log files), zero pathname `os.chmod`,
  zero `sudo`, zero `launchctl setenv`, zero Apple Events, and `shell=False` everywhere.
"""

from __future__ import annotations

from dataclasses import dataclass
import http.client
import json
import math
import os
from pathlib import Path
import plistlib
import re
import secrets
import stat
import subprocess
import sys
import time
from typing import Any, Callable, Literal, Mapping, Sequence
import urllib.error
import urllib.request

from .contracts import ContractValidationError, CoreGatewayError
from .egress import build_safe_opener
from .proxy import normalize_allowed_host_headers, normalize_control_cors_origins
from .sandbox_bridge import normalize_public_dashboard_url
from .telemetry import (
    TelemetrySecurityError,
    open_parent_dir_nofollow,
    reject_symlinks,
    sanitize_audit_text,
    validate_executable_path_nofollow,
)

SERVICE_SCHEMA_VERSION = "privacy_service.v1"
PROXY_SERVICE_IDENTITY = "ai-privacy-kit"
AI_PRIVACY_KIT_MCP_COMMAND_ENV = "AI_PRIVACY_KIT_MCP_COMMAND"

DEFAULT_PROXY_HOST = "127.0.0.1"
DEFAULT_PROXY_PORT = 8787
MIN_SERVICE_PORT = 1024
MAX_SERVICE_PORT = 65535
DEFAULT_HEALTH_TIMEOUT_S = 1.5
DEFAULT_INSTALL_HEALTH_WAIT_S = 3.0
DEFAULT_INSTALL_HEALTH_POLL_INTERVAL_S = 0.15
MAX_HEALTH_RESPONSE_BYTES = 64 * 1024

DEFAULT_LAUNCHAGENT_LABEL = "com.ai-privacy-kit.gateway"
DEFAULT_LAUNCHAGENT_RELPATH = Path("Library/LaunchAgents/com.ai-privacy-kit.gateway.plist")
DEFAULT_SYSTEMD_UNIT_NAME = "ai-privacy-kit.service"
DEFAULT_SYSTEMD_UNIT_RELPATH = Path(".config/systemd/user/ai-privacy-kit.service")
DEFAULT_SERVICE_LOGS_RELPATH = Path(".local/state/ai-privacy-kit/logs")
DEFAULT_SERVICE_PATH_TAIL: tuple[str, ...] = (
    "/opt/homebrew/bin",
    "/opt/homebrew/sbin",
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
)

ALLOWED_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})

_SAFE_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class LauncherError(CoreGatewayError):
    """Base error for background service lifecycle and health-probe failures."""


class LauncherSecurityError(LauncherError):
    """Raised when loopback, symlink, permission, or service-identity invariants fail."""


@dataclass(frozen=True)
class ProxyHealthResult:
    """Result of probing `GET http://<loopback>:<port>/health` for `ai-privacy-kit`."""

    reachable: bool
    verified: bool
    status_code: int | None
    service: str | None
    url: str
    reason: str
    payload: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "reachable": self.reachable,
            "verified": self.verified,
            "status_code": self.status_code,
            "service": self.service,
            "url": self.url,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class ServiceInstallResult:
    """Result of installing (or dry-running) the background proxy service."""

    ok: bool
    dry_run: bool
    platform: str
    service_file: str
    log_dir: str
    host: str
    port: int
    content: str
    commands: tuple[tuple[str, ...], ...]
    label: str = DEFAULT_LAUNCHAGENT_LABEL
    detail: str = ""
    schema_version: str = SERVICE_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "ok": self.ok,
            "dry_run": self.dry_run,
            "platform": self.platform,
            "label": self.label,
            "service_file": self.service_file,
            "log_dir": self.log_dir,
            "host": self.host,
            "port": self.port,
            "content": self.content,
            "commands": [list(cmd) for cmd in self.commands],
            "detail": self.detail,
        }


@dataclass(frozen=True)
class ServiceStatusResult:
    """Read-only status report for the background service and verified `/health` probe."""

    ok: bool
    platform: str
    label: str
    service_file: str
    file_exists: bool
    file_is_symlink: bool
    file_mode: str | None
    permissions_ok: bool
    service_loaded: bool
    health: ProxyHealthResult
    warnings: tuple[str, ...] = ()
    schema_version: str = SERVICE_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "ok": self.ok,
            "platform": self.platform,
            "label": self.label,
            "service_file": self.service_file,
            "file_exists": self.file_exists,
            "file_is_symlink": self.file_is_symlink,
            "file_mode": self.file_mode,
            "permissions_ok": self.permissions_ok,
            "service_loaded": self.service_loaded,
            "health": self.health.to_dict(),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class ServiceUninstallResult:
    """Result of uninstalling (or dry-running uninstall of) the background proxy service."""

    ok: bool
    dry_run: bool
    platform: str
    label: str
    service_file: str
    unloaded: bool
    removed: bool
    commands: tuple[tuple[str, ...], ...]
    detail: str = ""
    schema_version: str = SERVICE_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "ok": self.ok,
            "dry_run": self.dry_run,
            "platform": self.platform,
            "label": self.label,
            "service_file": self.service_file,
            "unloaded": self.unloaded,
            "removed": self.removed,
            "commands": [list(cmd) for cmd in self.commands],
            "detail": self.detail,
        }


def _reject_control_chars(value: str, *, field_name: str) -> str:
    if not isinstance(value, str):
        raise ContractValidationError(f"{field_name} must be a string.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ContractValidationError(f"{field_name} must not contain control characters.")
    return value


def validate_loopback_host(host: str) -> str:
    """Enforce strict loopback-only host (`127.0.0.1`, `localhost`, or `::1`)."""
    if not isinstance(host, str) or not host.strip():
        raise LauncherSecurityError("Host must be a non-empty loopback address.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in host):
        raise LauncherSecurityError(f"Refusing host with whitespace or control characters: {host!r}")
    norm = host.lower()
    if norm not in ALLOWED_LOOPBACK_HOSTS:
        raise LauncherSecurityError(
            f"Refusing non-loopback host {host!r}; only 127.0.0.1, localhost, or ::1 are permitted."
        )
    return norm


def validate_service_port(port: int, *, min_port: int = MIN_SERVICE_PORT) -> int:
    """Validate an integer TCP port (defaults to unprivileged `1024..65535`)."""
    if isinstance(port, bool) or not isinstance(port, int):
        raise ContractValidationError(f"Port must be an integer, got {port!r}.")
    if port < min_port or port > MAX_SERVICE_PORT:
        raise ContractValidationError(
            f"Port must be between {min_port} and {MAX_SERVICE_PORT}, got {port}."
        )
    return port


def validate_service_mcp_command(raw_path: str) -> str:
    """Strictly validate `--mcp-command` fail-closed (`O_NOFOLLOW | O_NONBLOCK`, owner/root, perms)."""
    validated = validate_executable_path_nofollow(
        raw_path,
        error_cls=LauncherSecurityError,
        label=AI_PRIVACY_KIT_MCP_COMMAND_ENV,
        allow_root=True,
    )
    return str(validated)


def format_loopback_base_url(host: str, port: int) -> str:
    """Format a validated loopback `http://host:port` base URL (bracketing IPv6 `::1`)."""
    clean_host = validate_loopback_host(host)
    clean_port = validate_service_port(port, min_port=1)
    if clean_host == "::1":
        return f"http://[::1]:{clean_port}"
    return f"http://{clean_host}:{clean_port}"


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Invalid non-standard JSON constant: {token!r}")


def _validate_positive_finite(value: float, *, field_name: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ContractValidationError(
            f"{field_name} must be a positive finite number, got {value!r}."
        )
    return float(value)


def _validate_non_negative_finite(value: float, *, field_name: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < 0
    ):
        raise ContractValidationError(
            f"{field_name} must be a non-negative finite number, got {value!r}."
        )
    return float(value)


def _probe_proxy_health_impl(
    host: str = DEFAULT_PROXY_HOST,
    port: int = DEFAULT_PROXY_PORT,
    *,
    timeout_s: float = DEFAULT_HEALTH_TIMEOUT_S,
    opener: urllib.request.OpenerDirector | None = None,
) -> ProxyHealthResult:
    """Core loopback `/health` probe shared by `probe_proxy_health` and conflict checks."""
    clean_host = validate_loopback_host(host)
    clean_port = validate_service_port(port, min_port=1)
    clean_timeout = _validate_positive_finite(timeout_s, field_name="timeout_s")

    url = f"{format_loopback_base_url(clean_host, clean_port)}/health"
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"Accept": "application/json"},
    )
    eff_opener = opener if opener is not None else build_safe_opener()

    try:
        with eff_opener.open(req, timeout=clean_timeout) as resp:
            status_code = int(getattr(resp, "status", None) or resp.getcode() or 0)
            raw = resp.read(MAX_HEALTH_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        code = int(getattr(exc, "code", 0) or 0)
        try:
            exc.close()
        except Exception:
            pass
        return ProxyHealthResult(
            reachable=True,
            verified=False,
            status_code=code,
            service=None,
            url=url,
            reason=f"Listener on {clean_host}:{clean_port} returned HTTP {code} instead of verified ai-privacy-kit /health.",
        )
    except (http.client.HTTPException, ConnectionResetError, BrokenPipeError) as exc:
        return ProxyHealthResult(
            reachable=True,
            verified=False,
            status_code=None,
            service=None,
            url=url,
            reason=(
                f"Listener on {clean_host}:{clean_port} returned a non-HTTP or malformed "
                f"response ({type(exc).__name__}) instead of verified ai-privacy-kit /health."
            ),
        )
    except urllib.error.URLError as exc:
        if isinstance(
            exc.reason,
            (http.client.HTTPException, ConnectionResetError, BrokenPipeError),
        ):
            return ProxyHealthResult(
                reachable=True,
                verified=False,
                status_code=None,
                service=None,
                url=url,
                reason=(
                    f"Listener on {clean_host}:{clean_port} returned a non-HTTP or malformed "
                    f"response ({type(exc.reason).__name__}) instead of verified ai-privacy-kit /health."
                ),
            )
        return ProxyHealthResult(
            reachable=False,
            verified=False,
            status_code=None,
            service=None,
            url=url,
            reason=f"No proxy listening on {clean_host}:{clean_port} ({type(exc).__name__}).",
        )
    except (TimeoutError, OSError) as exc:
        return ProxyHealthResult(
            reachable=False,
            verified=False,
            status_code=None,
            service=None,
            url=url,
            reason=f"No proxy listening on {clean_host}:{clean_port} ({type(exc).__name__}).",
        )
    except CoreGatewayError as exc:
        return ProxyHealthResult(
            reachable=True,
            verified=False,
            status_code=None,
            service=None,
            url=url,
            reason=f"Blocked unsafe /health response on {clean_host}:{clean_port}: {exc}",
        )

    if status_code != 200:
        return ProxyHealthResult(
            reachable=True,
            verified=False,
            status_code=status_code,
            service=None,
            url=url,
            reason=f"Listener on {clean_host}:{clean_port} returned HTTP {status_code}; expected HTTP 200.",
        )

    if len(raw) > MAX_HEALTH_RESPONSE_BYTES:
        return ProxyHealthResult(
            reachable=True,
            verified=False,
            status_code=status_code,
            service=None,
            url=url,
            reason=f"Listener on {clean_host}:{clean_port} returned oversized /health payload (> {MAX_HEALTH_RESPONSE_BYTES} bytes).",
        )

    try:
        parsed = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, ValueError):
        return ProxyHealthResult(
            reachable=True,
            verified=False,
            status_code=status_code,
            service=None,
            url=url,
            reason=f"Listener on {clean_host}:{clean_port} did not return valid JSON on /health.",
        )

    if not isinstance(parsed, dict):
        return ProxyHealthResult(
            reachable=True,
            verified=False,
            status_code=status_code,
            service=None,
            url=url,
            reason=f"Listener on {clean_host}:{clean_port} returned non-object JSON on /health.",
        )

    status_val = parsed.get("status")
    service_val = parsed.get("service")
    service_str = service_val if isinstance(service_val, str) else None

    if status_val == "ok" and service_str == PROXY_SERVICE_IDENTITY:
        return ProxyHealthResult(
            reachable=True,
            verified=True,
            status_code=status_code,
            service=service_str,
            url=url,
            reason="Verified ai-privacy-kit proxy.",
            payload=parsed,
        )

    return ProxyHealthResult(
        reachable=True,
        verified=False,
        status_code=status_code,
        service=service_str,
        url=url,
        reason=(
            f"Port {clean_host}:{clean_port} responded HTTP 200, but /health identity mismatch "
            f"(status={status_val!r}, service={service_str!r}; expected status='ok', "
            f"service={PROXY_SERVICE_IDENTITY!r})."
        ),
        payload=parsed,
    )


def probe_proxy_health(
    host: str = DEFAULT_PROXY_HOST,
    port: int = DEFAULT_PROXY_PORT,
    *,
    timeout_s: float = DEFAULT_HEALTH_TIMEOUT_S,
    opener: urllib.request.OpenerDirector | None = None,
) -> ProxyHealthResult:
    """Probe `GET http://<loopback>:<port>/health` and verify `service == 'ai-privacy-kit'`.

    Uses `build_safe_opener()` so ambient HTTP_PROXY/HTTPS_PROXY variables are ignored and
    HTTP 3xx redirects are blocked fail-closed.
    """
    return _probe_proxy_health_impl(host, port, timeout_s=timeout_s, opener=opener)


# ---------------------------------------------------------------------------
# Background Service Lifecycle (`service install | status | uninstall`)
# ---------------------------------------------------------------------------


def _normalize_service_platform(platform_name: str | None = None) -> Literal["darwin", "linux"]:
    raw = (sys.platform if platform_name is None else str(platform_name)).strip().lower()
    if raw == "darwin":
        return "darwin"
    if raw.startswith("linux"):
        return "linux"
    raise LauncherError(
        f"Unsupported OS platform {raw!r} for background service management; "
        "supported platforms: macOS (launchd) and Linux (systemd --user)."
    )


def _validate_service_label(label: str) -> str:
    _reject_control_chars(label, field_name="service label")
    cleaned = label.strip()
    if not _SAFE_LABEL_RE.fullmatch(cleaned):
        raise ContractValidationError(
            f"Invalid service label {label!r}; expected 1-128 characters matching "
            "[A-Za-z0-9][A-Za-z0-9._-]* (must not start with '-')."
        )
    return cleaned


def _resolve_uid(uid: int | None = None) -> int:
    if uid is not None:
        if isinstance(uid, bool) or not isinstance(uid, int) or uid < 0:
            raise ContractValidationError(f"uid must be a non-negative integer, got {uid!r}.")
        return uid
    if not hasattr(os, "getuid"):
        raise LauncherError("os.getuid() is unavailable on this platform.")
    return int(os.getuid())


def default_service_file_path(platform_name: str | None = None) -> Path:
    """Return the default LaunchAgent plist (macOS) or systemd user unit path (Linux)."""
    plat = _normalize_service_platform(platform_name)
    if plat == "darwin":
        return Path.home() / DEFAULT_LAUNCHAGENT_RELPATH
    return Path.home() / DEFAULT_SYSTEMD_UNIT_RELPATH


def default_service_log_dir() -> Path:
    """Return the default `0700` service logs directory (`~/.local/state/ai-privacy-kit/logs`)."""
    return Path.home() / DEFAULT_SERVICE_LOGS_RELPATH


def default_service_path_entries() -> tuple[str, ...]:
    """Return deterministic, safe absolute PATH directories for background services (no ambient `$PATH`)."""
    return (
        str(Path.home() / ".local" / "bin"),
        *DEFAULT_SERVICE_PATH_TAIL,
    )


def _validate_service_path_entry(entry: str) -> str:
    if not isinstance(entry, str) or not entry:
        raise ContractValidationError("Service PATH entry must be a non-empty string.")
    _reject_control_chars(entry, field_name="service PATH entry")
    if entry.strip() != entry:
        raise ContractValidationError(
            f"Service PATH entry must not have leading or trailing whitespace: {entry!r}."
        )
    if ":" in entry:
        raise ContractValidationError(
            f"Service PATH entry must not contain ':': {entry!r}."
        )
    if not entry.startswith("/"):
        raise ContractValidationError(
            f"Service PATH entry must be an absolute path (relative entries like '.' are forbidden): {entry!r}."
        )
    parts = entry.split("/")
    if "." in parts or ".." in parts:
        raise ContractValidationError(
            f"Service PATH entry must not contain '.' or '..' segments: {entry!r}."
        )
    return entry


def build_safe_service_path(path_entries: Sequence[str] | None = None) -> str:
    """Validate, deduplicate, and join deterministic absolute PATH segments for LaunchAgent/systemd."""
    if path_entries is None:
        raw_entries: Sequence[str] = default_service_path_entries()
    else:
        if isinstance(path_entries, (str, bytes)) or not isinstance(path_entries, (tuple, list)):
            raise ContractValidationError("path_entries must be a tuple or list of absolute path strings.")
        if not path_entries:
            raise ContractValidationError("path_entries must not be empty.")
        raw_entries = path_entries

    deduped: list[str] = []
    seen: set[str] = set()
    for seg in raw_entries:
        clean = _validate_service_path_entry(seg)
        if clean not in seen:
            seen.add(clean)
            deduped.append(clean)
    return ":".join(deduped)


def _normalize_abs_log_dir(log_dir: Path | str | None) -> Path:
    if log_dir is not None:
        _reject_control_chars(str(log_dir), field_name="log_dir")
        raw = Path(log_dir).expanduser()
    else:
        raw = default_service_log_dir()
    return Path(os.path.abspath(raw))


def _append_serve_opt_in_args(
    args: list[str],
    *,
    allowed_host_headers: Sequence[str] = (),
    control_cors_allowed_origins: Sequence[str] = (),
    control_cors_allow_tokenless_desktop: bool = False,
    public_url: str | None = None,
) -> list[str]:
    clean_allowed_hosts = normalize_allowed_host_headers(allowed_host_headers)
    clean_cors_origins = normalize_control_cors_origins(control_cors_allowed_origins)
    if not isinstance(control_cors_allow_tokenless_desktop, bool):
        raise ContractValidationError("control_cors_allow_tokenless_desktop must be a bool.")
    clean_public_url = (
        normalize_public_dashboard_url(public_url) if public_url is not None else None
    )

    out = list(args)
    for allowed_host in clean_allowed_hosts:
        out.extend(["--allowed-host", allowed_host])
    if clean_public_url is not None:
        out.extend(["--public-url", clean_public_url])
    for cors_origin in clean_cors_origins:
        out.extend(["--control-cors-origin", cors_origin])
    if control_cors_allow_tokenless_desktop:
        out.append("--control-cors-allow-tokenless-desktop")
    return out


def build_launchagent_plist_bytes(
    *,
    host: str = DEFAULT_PROXY_HOST,
    port: int = DEFAULT_PROXY_PORT,
    python_executable: str | None = None,
    program_arguments: Sequence[str] | None = None,
    label: str = DEFAULT_LAUNCHAGENT_LABEL,
    log_dir: Path | str | None = None,
    allowed_host_headers: Sequence[str] = (),
    control_cors_allowed_origins: Sequence[str] = (),
    control_cors_allow_tokenless_desktop: bool = False,
    public_url: str | None = None,
    path_entries: Sequence[str] | None = None,
    mcp_command: str | None = None,
) -> bytes:
    """Generate a macOS LaunchAgent XML plist using stdlib `plistlib.dumps(...)`."""
    clean_label = _validate_service_label(label)
    service_path = build_safe_service_path(path_entries)
    validated_mcp_command = (
        validate_service_mcp_command(mcp_command) if mcp_command is not None else None
    )
    clean_allowed_hosts = normalize_allowed_host_headers(allowed_host_headers)
    clean_cors_origins = normalize_control_cors_origins(control_cors_allowed_origins)
    if not isinstance(control_cors_allow_tokenless_desktop, bool):
        raise ContractValidationError("control_cors_allow_tokenless_desktop must be a bool.")
    clean_public_url = (
        normalize_public_dashboard_url(public_url) if public_url is not None else None
    )

    if program_arguments is not None:
        if (
            clean_allowed_hosts
            or clean_cors_origins
            or control_cors_allow_tokenless_desktop
            or clean_public_url is not None
        ):
            raise ContractValidationError(
                "Cannot combine explicit program_arguments with serve opt-in flags."
            )
        if not program_arguments or any(
            not isinstance(a, str) or not a.strip() for a in program_arguments
        ):
            raise ContractValidationError(
                "LaunchAgent program_arguments must be non-empty strings."
            )
        clean_args = [
            _reject_control_chars(a, field_name="program_arguments")
            for a in program_arguments
        ]
    else:
        clean_host = validate_loopback_host(host)
        clean_port = validate_service_port(port)
        raw_py = python_executable if python_executable is not None else sys.executable
        _reject_control_chars(raw_py, field_name="python_executable")
        if not raw_py.strip():
            raise ContractValidationError("python_executable must be non-empty.")
        abs_py = os.path.abspath(raw_py)
        clean_args = _append_serve_opt_in_args(
            [
                abs_py,
                "-m",
                "gateway.v2_cli",
                "serve",
                "--host",
                clean_host,
                "--port",
                str(clean_port),
            ],
            allowed_host_headers=clean_allowed_hosts,
            control_cors_allowed_origins=clean_cors_origins,
            control_cors_allow_tokenless_desktop=control_cors_allow_tokenless_desktop,
            public_url=clean_public_url,
        )

    eff_log_dir = _normalize_abs_log_dir(log_dir)
    stdout_log = _reject_control_chars(
        str(eff_log_dir / "gateway.stdout.log"), field_name="stdout_log"
    )
    stderr_log = _reject_control_chars(
        str(eff_log_dir / "gateway.stderr.log"), field_name="stderr_log"
    )

    env_vars: dict[str, str] = {"PATH": service_path}
    if validated_mcp_command is not None:
        env_vars[AI_PRIVACY_KIT_MCP_COMMAND_ENV] = validated_mcp_command

    plist_obj: dict[str, Any] = {
        "Label": clean_label,
        "ProgramArguments": clean_args,
        "EnvironmentVariables": env_vars,
        "RunAtLoad": True,
        "KeepAlive": True,
        "StandardOutPath": stdout_log,
        "StandardErrorPath": stderr_log,
    }
    return plistlib.dumps(plist_obj, fmt=plistlib.FMT_XML, sort_keys=False)


def _systemd_quote(arg: str) -> str:
    _reject_control_chars(arg, field_name="systemd argument")
    if not arg or any(ch in arg for ch in (' ', '\t', '"', "'", '\\', '%', '$', ';')):
        escaped = (
            arg.replace("\\", "\\\\")
            .replace('"', '\\"')
            .replace("%", "%%")
            .replace("$", "$$")
        )
        return f'"{escaped}"'
    return arg


def _systemd_env_assignment(key: str, value: str) -> str:
    _reject_control_chars(key, field_name="systemd env key")
    _reject_control_chars(value, field_name="systemd env value")
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("%", "%%")
    )
    return f'Environment="{key}={escaped}"'


def build_systemd_unit_text(
    *,
    host: str = DEFAULT_PROXY_HOST,
    port: int = DEFAULT_PROXY_PORT,
    python_executable: str | None = None,
    log_dir: Path | str | None = None,
    allowed_host_headers: Sequence[str] = (),
    control_cors_allowed_origins: Sequence[str] = (),
    control_cors_allow_tokenless_desktop: bool = False,
    public_url: str | None = None,
    path_entries: Sequence[str] | None = None,
    mcp_command: str | None = None,
) -> str:
    """Generate a Linux `systemd --user` service unit for the local privacy proxy."""
    clean_host = validate_loopback_host(host)
    clean_port = validate_service_port(port)
    service_path = build_safe_service_path(path_entries)
    validated_mcp_command = (
        validate_service_mcp_command(mcp_command) if mcp_command is not None else None
    )
    clean_public_url = (
        normalize_public_dashboard_url(public_url) if public_url is not None else None
    )

    raw_py = python_executable if python_executable is not None else sys.executable
    _reject_control_chars(raw_py, field_name="python_executable")
    if not raw_py.strip():
        raise ContractValidationError("python_executable must be non-empty.")
    abs_py = os.path.abspath(raw_py)

    eff_log_dir = _normalize_abs_log_dir(log_dir)
    stdout_log = _reject_control_chars(
        str(eff_log_dir / "gateway.stdout.log"), field_name="stdout_log"
    )
    stderr_log = _reject_control_chars(
        str(eff_log_dir / "gateway.stderr.log"), field_name="stderr_log"
    )
    if "%" in stdout_log or "%" in stderr_log:
        stdout_log = stdout_log.replace("%", "%%")
        stderr_log = stderr_log.replace("%", "%%")

    exec_args = _append_serve_opt_in_args(
        [
            abs_py,
            "-m",
            "gateway.v2_cli",
            "serve",
            "--host",
            clean_host,
            "--port",
            str(clean_port),
        ],
        allowed_host_headers=allowed_host_headers,
        control_cors_allowed_origins=control_cors_allowed_origins,
        control_cors_allow_tokenless_desktop=control_cors_allow_tokenless_desktop,
        public_url=clean_public_url,
    )
    exec_start = " ".join(_systemd_quote(a) for a in exec_args)
    env_lines = [_systemd_env_assignment("PATH", service_path)]
    if validated_mcp_command is not None:
        env_lines.append(_systemd_env_assignment(AI_PRIVACY_KIT_MCP_COMMAND_ENV, validated_mcp_command))
    env_block = "\n".join(env_lines)
    return (
        "[Unit]\n"
        "Description=AI Privacy Kit Local Privacy Gateway\n"
        "After=network.target\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        f"{env_block}\n"
        f"ExecStart={exec_start}\n"
        "Restart=on-failure\n"
        "RestartSec=3\n"
        f"StandardOutput=append:{stdout_log}\n"
        f"StandardError=append:{stderr_log}\n"
        "\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def _ensure_secure_log_files(log_dir: Path) -> None:
    """Create `log_dir` (`0700`) and stdout/stderr log files (`0600`) via `O_NOFOLLOW` + `fchmod`."""
    probe_target = log_dir / "gateway.stdout.log"
    parent_fd, _ = open_parent_dir_nofollow(
        probe_target,
        create_missing=True,
        error_cls=LauncherSecurityError,
        label="service log directory",
    )
    try:
        os.fchmod(parent_fd, 0o700)
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        for leaf in ("gateway.stdout.log", "gateway.stderr.log"):
            try:
                fd = os.open(leaf, flags, 0o600, dir_fd=parent_fd)
            except OSError as exc:
                raise LauncherSecurityError(
                    f"Refusing to open service log file {log_dir / leaf}: {exc}"
                ) from exc
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise LauncherSecurityError(
                        f"Service log path is not a regular file: {log_dir / leaf}"
                    )
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
    finally:
        os.close(parent_fd)


def _write_secure_file_atomic(
    target: Path,
    blob: bytes,
    *,
    mode: int = 0o600,
    label: str = "service file",
) -> None:
    """Atomically write a `0600` regular file via `O_NOFOLLOW` + descriptor `fchmod` + `os.replace`."""
    parent_fd, leaf_name = open_parent_dir_nofollow(
        target,
        create_missing=True,
        error_cls=LauncherSecurityError,
        label=label,
    )
    try:
        try:
            st = os.lstat(leaf_name, dir_fd=parent_fd)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise LauncherSecurityError(
                    f"Refusing symlink or non-regular {label}: {target}"
                )
        except FileNotFoundError:
            pass

        tmp_name = f".{leaf_name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(tmp_name, flags, mode, dir_fd=parent_fd)
        try:
            os.fchmod(fd, mode)
            view = memoryview(blob)
            written = 0
            while written < len(blob):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError(f"short write while persisting {label}")
                written += n
            os.fsync(fd)
        except BaseException:
            try:
                os.close(fd)
            finally:
                try:
                    os.unlink(tmp_name, dir_fd=parent_fd)
                except OSError:
                    pass
            raise
        os.close(fd)
        os.replace(tmp_name, leaf_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
    finally:
        os.close(parent_fd)


def write_launchagent_plist(
    plist_path: Path | str,
    *,
    program_arguments: Sequence[str],
    label: str = DEFAULT_LAUNCHAGENT_LABEL,
    log_dir: Path | str | None = None,
    path_entries: Sequence[str] | None = None,
    mcp_command: str | None = None,
) -> Path:
    """Atomically write a `0600` macOS LaunchAgent plist via `plistlib.dumps` and secure `0700`/`0600` log files (never runs launchctl)."""
    target = Path(plist_path).expanduser()
    eff_log_dir = _normalize_abs_log_dir(log_dir)
    blob = build_launchagent_plist_bytes(
        program_arguments=program_arguments,
        label=label,
        log_dir=eff_log_dir,
        path_entries=path_entries,
        mcp_command=mcp_command,
    )
    _ensure_secure_log_files(eff_log_dir)
    _write_secure_file_atomic(target, blob, mode=0o600, label="LaunchAgent plist")
    return target


def _run_service_cmd(
    cmd: Sequence[str],
    *,
    run_fn: Callable[..., Any] | None = None,
    timeout: float = 10.0,
    check: bool = False,
) -> Any:
    """Invoke a `launchctl`/`systemctl` command with `shell=False` and uniform error handling."""
    eff_run = run_fn if run_fn is not None else subprocess.run
    argv = list(cmd)
    try:
        proc = eff_run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise LauncherError(f"Failed to invoke `{' '.join(argv)}`: {exc}") from exc

    if check and int(getattr(proc, "returncode", 1)) != 0:
        err_detail = sanitize_audit_text(
            str(getattr(proc, "stderr", "") or ""), max_length=240
        )
        raise LauncherError(
            f"`{' '.join(argv)}` failed (exit {getattr(proc, 'returncode', 1)})"
            + (f": {err_detail}" if err_detail else ".")
        )
    return proc


def _parse_port_token(raw: str) -> int | None:
    if not raw or not raw.isascii() or not raw.isdigit():
        return None
    try:
        value = int(raw)
    except ValueError:
        return None
    return value if 1 <= value <= MAX_SERVICE_PORT else None


def _plist_claimed_port(plist_data: Mapping[str, Any]) -> int | None:
    """Extract an explicit `--port <N>` (or default 8787 for airlock_bridge) from a LaunchAgent plist."""
    argv = plist_data.get("ProgramArguments")
    if not isinstance(argv, list):
        return None
    str_args = [str(a) for a in argv]
    for idx, arg in enumerate(str_args):
        if arg == "--port" and idx + 1 < len(str_args):
            parsed_port = _parse_port_token(str_args[idx + 1])
            if parsed_port is not None:
                return parsed_port
        if arg.startswith("--port="):
            parsed_port = _parse_port_token(arg.split("=", 1)[1])
            if parsed_port is not None:
                return parsed_port
    joined = " ".join(str_args)
    if "airlock_bridge" in joined or "--airlock-bridge" in joined:
        return DEFAULT_PROXY_PORT
    return None


def _read_plist_bounded_nofollow(path: Path, *, max_bytes: int = 65_536) -> dict[str, Any] | None:
    """Safely open a regular plist via `O_NOFOLLOW`, verify via `fstat`, and read at most `max_bytes`."""
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            os.close(fd)
            return None
        with os.fdopen(fd, "rb") as handle:
            raw = handle.read(max_bytes + 1)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        return None
    if len(raw) > max_bytes:
        return None
    try:
        parsed = plistlib.loads(raw)
    except Exception:
        return None
    return parsed if isinstance(parsed, dict) else None


def _find_conflicting_macos_launchagent(
    launch_agents_dir: Path,
    *,
    own_label: str,
    port: int,
    uid: int,
    run_fn: Callable[..., Any] | None = None,
) -> tuple[str, str] | None:
    """Return `(label, filename)` if another loaded LaunchAgent in `launch_agents_dir` already claims `port`."""
    try:
        if not launch_agents_dir.is_dir():
            return None
        entries = sorted(launch_agents_dir.glob("*.plist"))
    except OSError:
        return None
    for candidate in entries:
        parsed = _read_plist_bounded_nofollow(candidate)
        if parsed is None:
            continue
        other_label = str(parsed.get("Label") or "").strip()
        if not other_label or other_label == own_label:
            continue
        if _plist_claimed_port(parsed) == port:
            probe = _run_service_cmd(
                ("launchctl", "print", f"gui/{uid}/{other_label}"),
                run_fn=run_fn,
                timeout=5.0,
                check=False,
            )
            if int(getattr(probe, "returncode", 1)) == 0:
                return other_label, candidate.name
    return None


def _probe_existing_airlock_bridge(
    host: str,
    port: int,
    *,
    conflict_probe_fn: Callable[[str, int], ProxyHealthResult] | None = None,
) -> bool:
    """Return True if a live Airlock bridge (`airlock_bridge: true`) already answers on `host:port`."""
    res = (
        conflict_probe_fn(host, port)
        if conflict_probe_fn is not None
        else _probe_proxy_health_impl(host, port, timeout_s=0.5)
    )
    payload = res.payload if isinstance(res.payload, dict) else {}
    return bool(res.reachable and res.verified and payload.get("airlock_bridge") is True)


def install_background_service(
    *,
    host: str = DEFAULT_PROXY_HOST,
    port: int = DEFAULT_PROXY_PORT,
    dry_run: bool = False,
    platform_name: str | None = None,
    service_file: Path | str | None = None,
    log_dir: Path | str | None = None,
    python_executable: str | None = None,
    label: str = DEFAULT_LAUNCHAGENT_LABEL,
    uid: int | None = None,
    run_fn: Callable[..., Any] | None = None,
    allowed_host_headers: Sequence[str] = (),
    control_cors_allowed_origins: Sequence[str] = (),
    control_cors_allow_tokenless_desktop: bool = False,
    public_url: str | None = None,
    path_entries: Sequence[str] | None = None,
    mcp_command: str | None = None,
    wait_for_health_s: float | None = None,
    health_probe_fn: Callable[[str, int], ProxyHealthResult] | None = None,
    conflict_probe_fn: Callable[[str, int], ProxyHealthResult] | None = None,
) -> ServiceInstallResult:
    """Install and bootstrap the loopback-only background proxy service (macOS LaunchAgent / Linux systemd)."""
    plat = _normalize_service_platform(platform_name)
    clean_host = validate_loopback_host(host)
    clean_port = validate_service_port(port)
    clean_label = _validate_service_label(label)
    validated_mcp_command = (
        validate_service_mcp_command(mcp_command) if mcp_command is not None else None
    )
    clean_allowed_hosts = normalize_allowed_host_headers(allowed_host_headers)
    clean_cors_origins = normalize_control_cors_origins(control_cors_allowed_origins)
    if not isinstance(control_cors_allow_tokenless_desktop, bool):
        raise ContractValidationError("control_cors_allow_tokenless_desktop must be a bool.")
    clean_public_url = (
        normalize_public_dashboard_url(public_url) if public_url is not None else None
    )
    if health_probe_fn is not None and not callable(health_probe_fn):
        raise ContractValidationError("health_probe_fn must be callable or None.")
    if conflict_probe_fn is not None and not callable(conflict_probe_fn):
        raise ContractValidationError("conflict_probe_fn must be callable or None.")
    if wait_for_health_s is None:
        eff_wait_s = DEFAULT_INSTALL_HEALTH_WAIT_S if run_fn is None else 0.0
    else:
        eff_wait_s = _validate_non_negative_finite(
            wait_for_health_s, field_name="wait_for_health_s"
        )

    target = (
        Path(service_file).expanduser()
        if service_file is not None
        else default_service_file_path(plat)
    )
    eff_log_dir = _normalize_abs_log_dir(log_dir)

    if plat == "darwin":
        eff_uid = _resolve_uid(uid)
        blob = build_launchagent_plist_bytes(
            host=clean_host,
            port=clean_port,
            python_executable=python_executable,
            label=clean_label,
            log_dir=eff_log_dir,
            allowed_host_headers=clean_allowed_hosts,
            control_cors_allowed_origins=clean_cors_origins,
            control_cors_allow_tokenless_desktop=control_cors_allow_tokenless_desktop,
            public_url=clean_public_url,
            path_entries=path_entries,
            mcp_command=validated_mcp_command,
        )
        content = blob.decode("utf-8")
        bootout_cmd = ("launchctl", "bootout", f"gui/{eff_uid}/{clean_label}")
        enable_cmd = ("launchctl", "enable", f"gui/{eff_uid}/{clean_label}")
        bootstrap_cmd = ("launchctl", "bootstrap", f"gui/{eff_uid}", str(target))
        planned_commands: tuple[tuple[str, ...], ...] = (enable_cmd, bootstrap_cmd)
        eff_label = clean_label
    else:
        content = build_systemd_unit_text(
            host=clean_host,
            port=clean_port,
            python_executable=python_executable,
            log_dir=eff_log_dir,
            allowed_host_headers=clean_allowed_hosts,
            control_cors_allowed_origins=clean_cors_origins,
            control_cors_allow_tokenless_desktop=control_cors_allow_tokenless_desktop,
            public_url=clean_public_url,
            path_entries=path_entries,
            mcp_command=validated_mcp_command,
        )
        blob = content.encode("utf-8")
        eff_label = _validate_service_label(target.name or DEFAULT_SYSTEMD_UNIT_NAME)
        reload_cmd = ("systemctl", "--user", "daemon-reload")
        enable_cmd = ("systemctl", "--user", "enable", "--now", "--", eff_label)
        planned_commands = (reload_cmd, enable_cmd)

    if dry_run:
        return ServiceInstallResult(
            ok=True,
            dry_run=True,
            platform=plat,
            label=eff_label,
            service_file=str(target),
            log_dir=str(eff_log_dir),
            host=clean_host,
            port=clean_port,
            content=content,
            commands=planned_commands,
            detail="Dry run only: no files written and no service manager commands executed.",
        )

    # Guard against displacing a live Airlock bridge or another loaded LaunchAgent claiming the same port.
    if plat == "darwin":
        conflict = _find_conflicting_macos_launchagent(
            target.parent,
            own_label=eff_label,
            port=clean_port,
            uid=eff_uid,
            run_fn=run_fn,
        )
        if conflict is not None:
            other_label, other_name = conflict
            raise LauncherError(
                f"Refusing to install {eff_label} on {clean_host}:{clean_port}: "
                f"LaunchAgent {other_label} ({other_name}) is currently loaded on port {clean_port}. "
                f"Unload it first or pass a different --port (for example --port 8789)."
            )
    if conflict_probe_fn is not None or run_fn is None:
        if _probe_existing_airlock_bridge(clean_host, clean_port, conflict_probe_fn=conflict_probe_fn):
            raise LauncherError(
                f"Refusing to install {eff_label} on {clean_host}:{clean_port}: "
                f"an Airlock bridge is already serving {clean_host}:{clean_port}. "
                f"Pass a different --port (for example --port 8789) instead."
            )

    _ensure_secure_log_files(eff_log_dir)
    _write_secure_file_atomic(target, blob, mode=0o600, label="service definition file")

    if plat == "darwin":
        # Cleanly boot out any prior instance first; ignore non-zero when not yet loaded.
        _run_service_cmd(bootout_cmd, run_fn=run_fn, timeout=10.0, check=False)
        # Clear any macOS Login Items or `launchctl disable` override so bootstrap does not fail with exit 5.
        _run_service_cmd(enable_cmd, run_fn=run_fn, timeout=10.0, check=False)
        _run_service_cmd(bootstrap_cmd, run_fn=run_fn, timeout=10.0, check=True)
        detail = f"Installed 0600 LaunchAgent and bootstrapped gui/{eff_uid}/{clean_label}."
    else:
        for cmd in planned_commands:
            _run_service_cmd(cmd, run_fn=run_fn, timeout=10.0, check=True)
        detail = f"Installed 0600 systemd user unit and enabled {eff_label}."

    if eff_wait_s > 0.0:
        eff_probe = health_probe_fn if health_probe_fn is not None else probe_proxy_health
        deadline = time.monotonic() + eff_wait_s
        last_health: ProxyHealthResult | None = None
        verified = False
        while True:
            last_health = eff_probe(clean_host, clean_port)
            if last_health.verified:
                verified = True
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                break
            time.sleep(min(DEFAULT_INSTALL_HEALTH_POLL_INTERVAL_S, remaining))
        if verified and last_health is not None:
            detail = f"{detail} Proxy /health verified ({last_health.url})."
        else:
            reason = last_health.reason if last_health is not None else "not yet verified"
            detail = (
                f"{detail} Proxy /health still starting after {eff_wait_s:.1f}s "
                f"({reason}); check 'privacy-kit service status'."
            )

    return ServiceInstallResult(
        ok=True,
        dry_run=False,
        platform=plat,
        label=eff_label,
        service_file=str(target),
        log_dir=str(eff_log_dir),
        host=clean_host,
        port=clean_port,
        content=content,
        commands=planned_commands,
        detail=detail,
    )


def get_background_service_status(
    *,
    host: str = DEFAULT_PROXY_HOST,
    port: int = DEFAULT_PROXY_PORT,
    platform_name: str | None = None,
    service_file: Path | str | None = None,
    label: str = DEFAULT_LAUNCHAGENT_LABEL,
    uid: int | None = None,
    health_timeout_s: float = DEFAULT_HEALTH_TIMEOUT_S,
    run_fn: Callable[..., Any] | None = None,
    probe_fn: Callable[[str, int, float], ProxyHealthResult] | None = None,
) -> ServiceStatusResult:
    """Strictly read-only status check: file/mode/symlink + launchd/systemd + verified `/health`."""
    plat = _normalize_service_platform(platform_name)
    clean_host = validate_loopback_host(host)
    clean_port = validate_service_port(port, min_port=1)
    clean_label = _validate_service_label(label)

    target = (
        Path(service_file).expanduser()
        if service_file is not None
        else default_service_file_path(plat)
    )
    eff_label = (
        clean_label
        if plat == "darwin"
        else _validate_service_label(target.name or DEFAULT_SYSTEMD_UNIT_NAME)
    )

    warnings: list[str] = []
    file_exists = False
    file_is_symlink = False
    file_mode_str: str | None = None
    permissions_ok = False

    ancestor_symlink = False
    try:
        reject_symlinks(target.parent, error_cls=TelemetrySecurityError, label="service directory")
    except TelemetrySecurityError as exc:
        ancestor_symlink = True
        file_is_symlink = True
        warnings.append(str(exc))

    if not ancestor_symlink:
        try:
            st = os.lstat(target)
        except FileNotFoundError:
            file_exists = False
        except OSError as exc:
            warnings.append(f"Unable to inspect service file: {exc}")
        else:
            file_exists = True
            if stat.S_ISLNK(st.st_mode):
                file_is_symlink = True
                warnings.append("Service file is a symlink; refusing to trust its permissions.")
            elif not stat.S_ISREG(st.st_mode):
                warnings.append("Service file is not a regular file.")
            else:
                mode_bits = stat.S_IMODE(st.st_mode)
                file_mode_str = f"0{mode_bits:03o}"
                if mode_bits == 0o600:
                    permissions_ok = True
                else:
                    warnings.append(
                        f"Service file mode is {file_mode_str}; expected strict 0600."
                    )

    service_loaded = False
    if plat == "darwin":
        eff_uid = _resolve_uid(uid)
        status_cmd: tuple[str, ...] = ("launchctl", "print", f"gui/{eff_uid}/{clean_label}")
        try:
            proc = _run_service_cmd(status_cmd, run_fn=run_fn, timeout=5.0, check=False)
            service_loaded = int(getattr(proc, "returncode", 1)) == 0
        except LauncherError as exc:
            warnings.append(f"Unable to query launchctl: {exc}")
    else:
        status_cmd = ("systemctl", "--user", "is-active", "--", eff_label)
        try:
            proc = _run_service_cmd(status_cmd, run_fn=run_fn, timeout=5.0, check=False)
            stdout_txt = str(getattr(proc, "stdout", "") or "").strip()
            service_loaded = int(getattr(proc, "returncode", 1)) == 0 and stdout_txt == "active"
        except LauncherError as exc:
            warnings.append(f"Unable to query systemctl: {exc}")

    eff_probe = (
        probe_fn
        if probe_fn is not None
        else (lambda h, p, t: probe_proxy_health(h, p, timeout_s=t))
    )
    health = eff_probe(clean_host, clean_port, health_timeout_s)
    if health.reachable and not health.verified:
        warnings.append(health.reason)

    ok = (
        file_exists
        and not file_is_symlink
        and permissions_ok
        and service_loaded
        and health.verified
    )
    return ServiceStatusResult(
        ok=ok,
        platform=plat,
        label=eff_label,
        service_file=str(target),
        file_exists=file_exists,
        file_is_symlink=file_is_symlink,
        file_mode=file_mode_str,
        permissions_ok=permissions_ok,
        service_loaded=service_loaded,
        health=health,
        warnings=tuple(warnings),
    )


def uninstall_background_service(
    *,
    dry_run: bool = False,
    platform_name: str | None = None,
    service_file: Path | str | None = None,
    label: str = DEFAULT_LAUNCHAGENT_LABEL,
    uid: int | None = None,
    run_fn: Callable[..., Any] | None = None,
) -> ServiceUninstallResult:
    """Unload and remove ONLY the service plist/unit file (never deletes settings, mirrors, keys, or logs)."""
    plat = _normalize_service_platform(platform_name)
    clean_label = _validate_service_label(label)
    target = (
        Path(service_file).expanduser()
        if service_file is not None
        else default_service_file_path(plat)
    )

    if plat == "darwin":
        eff_uid = _resolve_uid(uid)
        unload_cmd: tuple[str, ...] = ("launchctl", "bootout", f"gui/{eff_uid}/{clean_label}")
        reload_cmd: tuple[str, ...] = ()
        planned_commands: tuple[tuple[str, ...], ...] = (unload_cmd,)
        eff_label = clean_label
    else:
        eff_label = _validate_service_label(target.name or DEFAULT_SYSTEMD_UNIT_NAME)
        unload_cmd = ("systemctl", "--user", "disable", "--now", "--", eff_label)
        reload_cmd = ("systemctl", "--user", "daemon-reload")
        planned_commands = (unload_cmd, reload_cmd)

    if dry_run:
        return ServiceUninstallResult(
            ok=True,
            dry_run=True,
            platform=plat,
            label=eff_label,
            service_file=str(target),
            unloaded=False,
            removed=False,
            commands=planned_commands,
            detail=(
                "Dry run only: would unload service and remove only the service file "
                "(settings, mirrors, keys, and audit logs are preserved)."
            ),
        )

    proc = _run_service_cmd(unload_cmd, run_fn=run_fn, timeout=10.0, check=False)
    unloaded = int(getattr(proc, "returncode", 1)) == 0

    removed = False
    try:
        parent_fd, leaf_name = open_parent_dir_nofollow(
            target,
            create_missing=False,
            error_cls=LauncherSecurityError,
            label="service file",
            allow_leaf_symlink=True,
        )
    except FileNotFoundError:
        parent_fd = -1
        leaf_name = ""

    if parent_fd >= 0:
        try:
            try:
                st = os.lstat(leaf_name, dir_fd=parent_fd)
            except FileNotFoundError:
                st = None
            if st is not None:
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    raise LauncherSecurityError(
                        f"Refusing to remove symlink or non-regular service file: {target}"
                    )
                os.unlink(leaf_name, dir_fd=parent_fd)
                removed = True
        finally:
            os.close(parent_fd)

    if plat == "linux" and removed:
        try:
            _run_service_cmd(reload_cmd, run_fn=run_fn, timeout=10.0, check=False)
        except LauncherError:
            pass

    detail = (
        f"Unloaded={unloaded}, removed={removed} ({target}). "
        "User settings, mirrors, keys, and audit logs were preserved."
    )
    return ServiceUninstallResult(
        ok=True,
        dry_run=False,
        platform=plat,
        label=eff_label,
        service_file=str(target),
        unloaded=unloaded,
        removed=removed,
        commands=planned_commands,
        detail=detail,
    )


def format_service_install_result(result: ServiceInstallResult) -> str:
    """Format a human-readable summary for `privacy-kit service install`."""
    lines: list[str] = []
    if result.dry_run:
        lines.append(f"Dry run ({result.platform}): no files written, no commands executed.")
    else:
        lines.append(f"Background service installed ({result.platform}): {result.label}")
    lines.append(f"  Service file: {result.service_file}")
    lines.append(f"  Log dir:      {result.log_dir} (0700 dir, 0600 logs)")
    lines.append(f"  Endpoint:     {format_loopback_base_url(result.host, result.port)}")
    lines.append("  Commands:")
    for cmd in result.commands:
        lines.append(f"    {' '.join(cmd)}")
    if not result.dry_run and result.detail:
        lines.append(f"  Status:       {result.detail}")
    if result.dry_run:
        lines.append("")
        lines.append("--- Generated Service Definition ---")
        lines.append(result.content.rstrip("\n"))
    return "\n".join(lines)


def format_service_status_result(result: ServiceStatusResult) -> str:
    """Format a human-readable summary for `privacy-kit service status`."""
    state = "OK (installed, loaded, verified)" if result.ok else "NOT READY"
    lines = [
        f"AI Privacy Kit background service status: {state}",
        f"  Platform:       {result.platform} ({result.label})",
        f"  Service file:   {result.service_file} "
        f"({'present' if result.file_exists else 'missing'}, "
        f"mode={result.file_mode or 'n/a'}, "
        f"permissions_ok={result.permissions_ok})",
        f"  Service loaded: {result.service_loaded}",
        f"  Proxy /health:  verified={result.health.verified} ({result.health.url})",
        f"                  {result.health.reason}",
    ]
    if result.warnings:
        lines.append("  Warnings:")
        for w in result.warnings:
            lines.append(f"    - {w}")
    return "\n".join(lines)


def format_service_uninstall_result(result: ServiceUninstallResult) -> str:
    """Format a human-readable summary for `privacy-kit service uninstall`."""
    lines: list[str] = []
    if result.dry_run:
        lines.append(f"Dry run ({result.platform}): no service unloaded, no files deleted.")
    else:
        lines.append(f"Background service uninstall complete ({result.platform}): {result.label}")
    lines.append(f"  Service file: {result.service_file}")
    lines.append(f"  Unloaded:     {result.unloaded}")
    lines.append(f"  Removed file: {result.removed}")
    lines.append("  Commands:")
    for cmd in result.commands:
        lines.append(f"    {' '.join(cmd)}")
    lines.append("  Preserved:    settings, mirrors, keys, and audit logs were NOT deleted.")
    return "\n".join(lines)


__all__ = [
    "AI_PRIVACY_KIT_MCP_COMMAND_ENV",
    "ALLOWED_LOOPBACK_HOSTS",
    "DEFAULT_HEALTH_TIMEOUT_S",
    "DEFAULT_INSTALL_HEALTH_POLL_INTERVAL_S",
    "DEFAULT_INSTALL_HEALTH_WAIT_S",
    "DEFAULT_LAUNCHAGENT_LABEL",
    "DEFAULT_LAUNCHAGENT_RELPATH",
    "DEFAULT_PROXY_HOST",
    "DEFAULT_PROXY_PORT",
    "DEFAULT_SERVICE_LOGS_RELPATH",
    "DEFAULT_SERVICE_PATH_TAIL",
    "DEFAULT_SYSTEMD_UNIT_NAME",
    "DEFAULT_SYSTEMD_UNIT_RELPATH",
    "LauncherError",
    "LauncherSecurityError",
    "MAX_HEALTH_RESPONSE_BYTES",
    "MAX_SERVICE_PORT",
    "MIN_SERVICE_PORT",
    "PROXY_SERVICE_IDENTITY",
    "ProxyHealthResult",
    "SERVICE_SCHEMA_VERSION",
    "ServiceInstallResult",
    "ServiceStatusResult",
    "ServiceUninstallResult",
    "build_launchagent_plist_bytes",
    "build_safe_service_path",
    "build_systemd_unit_text",
    "default_service_file_path",
    "default_service_log_dir",
    "default_service_path_entries",
    "format_loopback_base_url",
    "format_service_install_result",
    "format_service_status_result",
    "format_service_uninstall_result",
    "get_background_service_status",
    "install_background_service",
    "probe_proxy_health",
    "uninstall_background_service",
    "validate_loopback_host",
    "validate_service_mcp_command",
    "validate_service_port",
    "write_launchagent_plist",
]
