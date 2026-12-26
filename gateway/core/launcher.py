"""Fail-closed terminal agent launchers and background service lifecycle (stdlib only).

Security & honesty invariants:
- Pure Python 3.11+ standard library; zero third-party runtime dependencies; strictly acyclic.
- **Proxy identity verification:** Every `/health` probe enforces strict loopback hosts
  (`127.0.0.1`, `localhost`, `::1`) via `build_safe_opener()` (proxies disabled, redirects
  blocked) and requires HTTP 200 with JSON `"status": "ok"` AND
  `"service": "ai-privacy-kit"` so another local listener can never impersonate the proxy.
- **Fail-closed launching:** If a verified `ai-privacy-kit` proxy is not running on
  `host:port`, either starts an ephemeral foreground-scoped child proxy cleaned up in
  `finally:`, or aborts non-zero under `--no-autostart` / startup failure — never spawns
  the coding agent directly against cloud endpoints.
- **Bypass env var scrubbing:** Strips all cloud-provider override and proxy bypass
  variables case-insensitively (`CLAUDE_CODE_USE_BEDROCK`/`VERTEX`/`FOUNDRY`,
  `ANTHROPIC_BEDROCK_BASE_URL`, `ANTHROPIC_VERTEX_BASE_URL`,
  `ANTHROPIC_FOUNDRY_BASE_URL`, `ANTHROPIC_FOUNDRY_RESOURCE`,
  `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`, `ANTHROPIC_API_URL`,
  `OPENAI_API_BASE`) before injecting the loopback proxy URL.
  Never reads, logs, or prints API keys or auth tokens.
- **Honest mode labeling:** Explicitly labels `privacy-kit claude|codex|opencode|agy` as
  **Proxy Hygiene Mode (Wall 2 only)** — masks API traffic, does NOT sandbox local files
  or block direct shell/Bash network egress. Full 3-Wall protection requires Masked Mirror
  + Sandbox (`privacy-kit mirror onboard` + `privacy-kit mcp`).
- **OAuth bypass fail-loud guard:** Fails closed when a CLI is known or likely to bypass
  `BASE_URL` under proprietary OAuth/subscription login (`agy`, `claude` when
  `CLAUDE_CODE_OAUTH_TOKEN` is set or `ANTHROPIC_API_KEY` is missing, or `codex` without
  `OPENAI_API_KEY`) unless `--allow-oauth-unproxied` is passed (still printing a
  prominent warning).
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
import shutil
import stat
import subprocess
import sys
import time
from typing import Any, Callable, Literal, Mapping, Sequence
import urllib.error
import urllib.request

from .contracts import ContractValidationError, CoreGatewayError
from .egress import build_safe_opener
from .telemetry import (
    TelemetrySecurityError,
    open_parent_dir_nofollow,
    reject_symlinks,
    sanitize_audit_text,
)

LAUNCHER_SCHEMA_VERSION = "privacy_launcher.v1"
SERVICE_SCHEMA_VERSION = "privacy_service.v1"
PROXY_SERVICE_IDENTITY = "ai-privacy-kit"

DEFAULT_PROXY_HOST = "127.0.0.1"
DEFAULT_PROXY_PORT = 8787
MIN_SERVICE_PORT = 1024
MAX_SERVICE_PORT = 65535
DEFAULT_HEALTH_TIMEOUT_S = 1.5
DEFAULT_AUTOSTART_TIMEOUT_S = 10.0
DEFAULT_AUTOSTART_POLL_INTERVAL_S = 0.1
MAX_HEALTH_RESPONSE_BYTES = 64 * 1024

DEFAULT_LAUNCHAGENT_LABEL = "com.ai-privacy-kit.gateway"
DEFAULT_LAUNCHAGENT_RELPATH = Path("Library/LaunchAgents/com.ai-privacy-kit.gateway.plist")
DEFAULT_SYSTEMD_UNIT_NAME = "ai-privacy-kit.service"
DEFAULT_SYSTEMD_UNIT_RELPATH = Path(".config/systemd/user/ai-privacy-kit.service")
DEFAULT_SERVICE_LOGS_RELPATH = Path(".local/state/ai-privacy-kit/logs")

ALLOWED_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})

AgentName = Literal["claude", "codex", "opencode", "agy"]
SUPPORTED_AGENTS: tuple[AgentName, ...] = ("claude", "codex", "opencode", "agy")

BYPASS_ENV_VARS: tuple[str, ...] = (
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_USE_FOUNDRY",
    "ANTHROPIC_BEDROCK_BASE_URL",
    "ANTHROPIC_VERTEX_BASE_URL",
    "ANTHROPIC_FOUNDRY_BASE_URL",
    "ANTHROPIC_FOUNDRY_RESOURCE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "ANTHROPIC_API_URL",
    "OPENAI_API_BASE",
)

_BYPASS_ENV_VARS_LOWER: frozenset[str] = frozenset(v.lower() for v in BYPASS_ENV_VARS)
_MANAGED_BASE_URL_VARS_LOWER: frozenset[str] = frozenset(
    {"anthropic_base_url", "openai_base_url"}
)

_AGENT_BINARIES: dict[AgentName, str] = {
    "claude": "claude",
    "codex": "codex",
    "opencode": "opencode",
    "agy": "agy",
}

_SAFE_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

PROXY_HYGIENE_HELP_NOTE = (
    "Runs in Proxy Hygiene Mode (Wall 2 only): masks API traffic through the local "
    "ai-privacy-kit proxy, but does NOT sandbox local files or block direct Bash/shell "
    "network egress. For Full 3-Wall protection (Wall 1 + 2 + 3), use Masked Mirror + "
    "Sandbox (`privacy-kit mirror onboard` + `privacy-kit mcp`)."
)


class LauncherError(CoreGatewayError):
    """Base error for agent launcher and background service lifecycle failures."""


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
class OAuthBypassCheck:
    """Result of checking whether an agent CLI may bypass `BASE_URL` via OAuth/subscription login."""

    agent: AgentName
    blocked: bool
    warning: str
    reason: str


@dataclass(frozen=True)
class AgentRunResult:
    """Metadata-only result of launching (or refusing to launch) a terminal coding agent."""

    exit_code: int
    agent: AgentName
    proxy_url: str
    autostarted_proxy: bool = False
    blocked_reason: str = ""
    warning: str = ""
    binary_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": LAUNCHER_SCHEMA_VERSION,
            "exit_code": self.exit_code,
            "agent": self.agent,
            "proxy_url": self.proxy_url,
            "mode": "proxy_hygiene_wall_2_only",
            "autostarted_proxy": self.autostarted_proxy,
            "blocked_reason": self.blocked_reason,
            "warning": self.warning,
            "binary_path": self.binary_path,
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


def validate_agent_name(agent: str) -> AgentName:
    """Validate and normalize a supported terminal coding agent name."""
    if not isinstance(agent, str):
        raise ContractValidationError("Agent name must be a string.")
    cleaned = agent.strip().lower()
    if cleaned not in SUPPORTED_AGENTS:
        raise ContractValidationError(
            f"Unsupported agent {agent!r}; expected one of: {', '.join(SUPPORTED_AGENTS)}."
        )
    return cleaned  # type: ignore[return-value]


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


def _has_nonempty_env(env: Mapping[str, str], key: str) -> bool:
    """Return True if `key` exists and is non-empty without ever copying or logging its value."""
    val = env.get(key)
    return isinstance(val, str) and bool(val.strip())


def _has_nonempty_env_ci(env: Mapping[str, str], key: str) -> bool:
    """Case-insensitive presence check for blocking/fail-closed env vars without exposing values."""
    target = key.lower()
    for k, v in env.items():
        if str(k).lower() == target and isinstance(v, str) and bool(v.strip()):
            return True
    return False


def check_oauth_bypass_guard(
    agent: str,
    *,
    env: Mapping[str, str] | None = None,
    allow_oauth_unproxied: bool = False,
) -> OAuthBypassCheck:
    """Fail loud when an agent CLI is known or likely to bypass `BASE_URL` via OAuth login."""
    clean_agent = validate_agent_name(agent)
    source: Mapping[str, str] = os.environ if env is None else env

    if clean_agent == "agy":
        action_hint = (
            "Proceeding ONLY because --allow-oauth-unproxied was explicitly passed; "
            "proprietary OAuth traffic will bypass the local privacy proxy!"
            if allow_oauth_unproxied
            else (
                "Refusing to launch fail-closed. Use Masked Mirror + Safe Tools MCP "
                "(`privacy-kit mcp`) for Full 3-Wall protection, or pass "
                "--allow-oauth-unproxied if you explicitly accept unproxied OAuth traffic."
            )
        )
        warning = (
            "WARNING [OAuth bypass risk]: Antigravity CLI (`agy`) uses proprietary OAuth/web "
            "login that ignores OPENAI_BASE_URL and ANTHROPIC_BASE_URL. "
            "Proxy Hygiene Mode cannot mask its proprietary OAuth requests.\n"
            f"  -> {action_hint}"
        )
        return OAuthBypassCheck(
            agent=clean_agent,
            blocked=not bool(allow_oauth_unproxied),
            warning=warning,
            reason="agy_oauth_ignores_base_url",
        )

    if clean_agent == "claude" and _has_nonempty_env_ci(source, "CLAUDE_CODE_OAUTH_TOKEN"):
        action_hint = (
            "Proceeding ONLY because --allow-oauth-unproxied was explicitly passed; "
            "Claude Code OAuth token traffic may bypass ANTHROPIC_BASE_URL!"
            if allow_oauth_unproxied
            else (
                "Refusing to launch fail-closed. Unset CLAUDE_CODE_OAUTH_TOKEN and use "
                "ANTHROPIC_API_KEY for proxied API-key mode, use Masked Mirror + Safe Tools MCP "
                "(`privacy-kit mcp`) for Full 3-Wall protection, or pass "
                "--allow-oauth-unproxied to proceed anyway."
            )
        )
        warning = (
            "WARNING [OAuth bypass risk]: CLAUDE_CODE_OAUTH_TOKEN is set in the environment "
            "(even if ANTHROPIC_API_KEY is also present). Claude Code OAuth login can bypass "
            "ANTHROPIC_BASE_URL and send prompts directly to cloud endpoints unmasked.\n"
            f"  -> {action_hint}"
        )
        return OAuthBypassCheck(
            agent=clean_agent,
            blocked=not bool(allow_oauth_unproxied),
            warning=warning,
            reason="claude_oauth_token_set_oauth_risk",
        )

    if clean_agent == "claude" and not _has_nonempty_env(source, "ANTHROPIC_API_KEY"):
        action_hint = (
            "Proceeding ONLY because --allow-oauth-unproxied was explicitly passed; "
            "subscription/OAuth traffic may bypass ANTHROPIC_BASE_URL!"
            if allow_oauth_unproxied
            else (
                "Refusing to launch fail-closed. Set ANTHROPIC_API_KEY to use API-key mode "
                "through the proxy, use Masked Mirror + Safe Tools MCP (`privacy-kit mcp`) "
                "for Full 3-Wall protection, or pass --allow-oauth-unproxied to proceed anyway."
            )
        )
        warning = (
            "WARNING [OAuth bypass risk]: ANTHROPIC_API_KEY is not set in the environment. "
            "Claude Code subscription/OAuth login can bypass ANTHROPIC_BASE_URL and send "
            "prompts directly to cloud endpoints unmasked.\n"
            f"  -> {action_hint}"
        )
        return OAuthBypassCheck(
            agent=clean_agent,
            blocked=not bool(allow_oauth_unproxied),
            warning=warning,
            reason="claude_missing_api_key_oauth_risk",
        )

    if clean_agent == "codex" and not _has_nonempty_env(source, "OPENAI_API_KEY"):
        action_hint = (
            "Proceeding ONLY because --allow-oauth-unproxied was explicitly passed; "
            "subscription/OAuth traffic may bypass OPENAI_BASE_URL!"
            if allow_oauth_unproxied
            else (
                "Refusing to launch fail-closed. Set OPENAI_API_KEY to use API-key mode "
                "through the proxy, use Masked Mirror + Safe Tools MCP (`privacy-kit mcp`) "
                "for Full 3-Wall protection, or pass --allow-oauth-unproxied to proceed anyway."
            )
        )
        warning = (
            "WARNING [OAuth bypass risk]: OPENAI_API_KEY is not set in the environment. "
            "Codex subscription/OAuth login can bypass OPENAI_BASE_URL and send prompts "
            "directly to cloud endpoints unmasked.\n"
            f"  -> {action_hint}"
        )
        return OAuthBypassCheck(
            agent=clean_agent,
            blocked=not bool(allow_oauth_unproxied),
            warning=warning,
            reason="codex_missing_api_key_oauth_risk",
        )

    return OAuthBypassCheck(
        agent=clean_agent,
        blocked=False,
        warning="",
        reason="",
    )


def build_agent_env(
    agent: str,
    *,
    host: str = DEFAULT_PROXY_HOST,
    port: int = DEFAULT_PROXY_PORT,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build a scrubbed child environment pointing `agent` strictly at the local privacy proxy.

    Strips every variable in `BYPASS_ENV_VARS` plus any stale `ANTHROPIC_BASE_URL` and
    `OPENAI_BASE_URL`, then sets the loopback proxy base URL(s) for `agent`.
    Never reads, logs, or prints any API key or token value.
    """
    clean_agent = validate_agent_name(agent)
    base_url = format_loopback_base_url(host, port)
    source: Mapping[str, str] = os.environ if base_env is None else base_env
    scrub_lower = _BYPASS_ENV_VARS_LOWER | _MANAGED_BASE_URL_VARS_LOWER
    child_env = {
        str(k): str(v)
        for k, v in source.items()
        if str(k).lower() not in scrub_lower
    }

    if clean_agent == "claude":
        child_env["ANTHROPIC_BASE_URL"] = base_url
    elif clean_agent == "codex":
        child_env["OPENAI_BASE_URL"] = f"{base_url}/v1"
    elif clean_agent == "opencode":
        child_env["OPENAI_BASE_URL"] = f"{base_url}/v1"
        child_env["ANTHROPIC_BASE_URL"] = base_url
    elif clean_agent == "agy":
        child_env["OPENAI_BASE_URL"] = f"{base_url}/v1"

    return child_env


def _extra_agent_search_dirs() -> tuple[str, ...]:
    home = Path.home()
    return (
        str(home / ".local" / "bin"),
        "/opt/homebrew/bin",
        "/usr/local/bin",
        str(home / ".npm-global" / "bin"),
    )


def _agent_search_path(env: Mapping[str, str]) -> str:
    existing = [
        p for p in str(env.get("PATH", "")).split(os.pathsep) if p and os.path.isabs(p)
    ]
    seen: set[str] = set()
    ordered: list[str] = []
    for entry in (*existing, *_extra_agent_search_dirs()):
        if os.path.isabs(entry) and entry not in seen:
            seen.add(entry)
            ordered.append(entry)
    return os.pathsep.join(ordered)


def _is_valid_executable_file(path: str) -> bool:
    return os.path.isabs(path) and os.path.isfile(path) and os.access(path, os.X_OK)


def resolve_agent_binary(
    agent: str,
    *,
    env: Mapping[str, str] | None = None,
    which_fn: Callable[[str, str | None], str | None] | None = None,
) -> str | None:
    """Safely locate an agent CLI on absolute `PATH` entries and standard install directories."""
    clean_agent = validate_agent_name(agent)
    source: Mapping[str, str] = os.environ if env is None else env
    search_path = _agent_search_path(source)
    binary_name = _AGENT_BINARIES[clean_agent]
    if which_fn is not None:
        found = which_fn(binary_name, search_path)
        return found if (isinstance(found, str) and os.path.isabs(found)) else None
    for directory in search_path.split(os.pathsep):
        if not directory or not os.path.isabs(directory):
            continue
        found = shutil.which(binary_name, path=directory)
        if found and _is_valid_executable_file(found):
            return found
    return None


def format_proxy_hygiene_banner(
    agent: str,
    *,
    base_url: str,
    autostarted: bool,
) -> str:
    """Format an honest, concise Proxy Hygiene Mode banner (printed to stderr)."""
    clean_agent = validate_agent_name(agent)
    origin = "ephemeral local proxy" if autostarted else "running local proxy"
    return (
        f"[ai-privacy-kit] Launching `{clean_agent}` via verified {origin} ({base_url})\n"
        "  Mode: Proxy Hygiene Mode (Wall 2 only — masks API traffic; does NOT sandbox "
        "local files or block direct Bash/shell network egress).\n"
        "  Full 3-Wall protection (Wall 1 + 2 + 3): use Masked Mirror + Sandbox "
        "(`privacy-kit mirror onboard <dir>` + `privacy-kit mcp`)."
    )


def _reap_child_process(proc: Any, *, timeout: float, max_interrupts: int = 3) -> None:
    """Reap `proc` even if interrupted by repeated KeyboardInterrupt."""
    deadline = time.monotonic() + timeout
    for _ in range(max_interrupts + 1):
        remaining = max(0.05, deadline - time.monotonic())
        try:
            proc.wait(timeout=remaining)
            return
        except KeyboardInterrupt:
            if time.monotonic() >= deadline:
                return
            continue
        except (subprocess.TimeoutExpired, OSError):
            return


def _terminate_child_process(proc: Any) -> None:
    """Cleanly terminate and reap an ephemeral child proxy process, even on double Ctrl-C."""
    if proc is None:
        return
    try:
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=5.0)
            except (subprocess.TimeoutExpired, KeyboardInterrupt):
                try:
                    proc.kill()
                except OSError:
                    pass
                _reap_child_process(proc, timeout=2.0)
        else:
            _reap_child_process(proc, timeout=1.0)
    except OSError:
        pass


def _run_foreground_agent(
    argv: Sequence[str],
    *,
    env: Mapping[str, str],
    shell: bool = False,
    popen_fn: Callable[..., Any] | None = None,
) -> subprocess.CompletedProcess[Any]:
    """Run an interactive foreground agent child, letting it handle SIGINT cleanly.

    Unlike `subprocess.run()`, this does NOT `SIGKILL` the child on a single
    `KeyboardInterrupt` (`Ctrl-C`); instead, it continues waiting until the child handles
    `SIGINT` and exits on its own, preserving its returncode.
    """
    eff_popen = popen_fn if popen_fn is not None else subprocess.Popen
    cmd = list(argv)
    proc = eff_popen(cmd, env=dict(env), shell=shell)
    while True:
        try:
            raw_rc = int(proc.wait())
            break
        except KeyboardInterrupt:
            continue
    rc = (128 + (-raw_rc)) if raw_rc < 0 else raw_rc
    return subprocess.CompletedProcess(cmd, rc)


def run_agent(
    agent: str,
    agent_args: Sequence[str] = (),
    *,
    host: str = DEFAULT_PROXY_HOST,
    port: int = DEFAULT_PROXY_PORT,
    no_autostart: bool = False,
    allow_oauth_unproxied: bool = False,
    env: Mapping[str, str] | None = None,
    health_timeout_s: float = DEFAULT_HEALTH_TIMEOUT_S,
    autostart_timeout_s: float = DEFAULT_AUTOSTART_TIMEOUT_S,
    autostart_poll_interval_s: float = DEFAULT_AUTOSTART_POLL_INTERVAL_S,
    stderr_stream: Any = None,
    probe_fn: Callable[[str, int, float], ProxyHealthResult] | None = None,
    popen_fn: Callable[..., Any] | None = None,
    run_fn: Callable[..., Any] | None = None,
    which_fn: Callable[[str, str | None], str | None] | None = None,
    python_executable: str | None = None,
) -> AgentRunResult:
    """Fail-closed launcher that routes `agent` through a verified local `ai-privacy-kit` proxy."""
    clean_agent = validate_agent_name(agent)
    clean_host = validate_loopback_host(host)
    clean_port = validate_service_port(port, min_port=1)
    clean_health_timeout = _validate_positive_finite(
        health_timeout_s, field_name="health_timeout_s"
    )
    clean_autostart_timeout = _validate_positive_finite(
        autostart_timeout_s, field_name="autostart_timeout_s"
    )
    clean_poll_interval = _validate_positive_finite(
        autostart_poll_interval_s, field_name="autostart_poll_interval_s"
    )
    base_url = format_loopback_base_url(clean_host, clean_port)
    err_out = sys.stderr if stderr_stream is None else stderr_stream
    source_env: Mapping[str, str] = os.environ if env is None else env

    # 1. Fail loud on OAuth bypass BEFORE starting any proxy or spawning any process.
    oauth_check = check_oauth_bypass_guard(
        clean_agent,
        env=source_env,
        allow_oauth_unproxied=allow_oauth_unproxied,
    )
    if oauth_check.warning:
        print(oauth_check.warning, file=err_out)
    if oauth_check.blocked:
        return AgentRunResult(
            exit_code=2,
            agent=clean_agent,
            proxy_url=base_url,
            autostarted_proxy=False,
            blocked_reason=oauth_check.reason,
            warning=oauth_check.warning,
        )

    # 2. Resolve target agent CLI safely BEFORE probing or autostarting an ephemeral proxy.
    binary_path = resolve_agent_binary(clean_agent, env=source_env, which_fn=which_fn)
    if not binary_path:
        msg = (
            f"[ai-privacy-kit] ERROR: Could not find `{_AGENT_BINARIES[clean_agent]}` on PATH "
            "or standard install directories (~/.local/bin, /opt/homebrew/bin, "
            "/usr/local/bin, ~/.npm-global/bin)."
        )
        print(msg, file=err_out)
        return AgentRunResult(
            exit_code=127,
            agent=clean_agent,
            proxy_url=base_url,
            autostarted_proxy=False,
            blocked_reason="agent_binary_not_found",
            warning=oauth_check.warning,
        )

    eff_probe = (
        probe_fn
        if probe_fn is not None
        else (lambda h, p, t: probe_proxy_health(h, p, timeout_s=t))
    )
    eff_popen = popen_fn if popen_fn is not None else subprocess.Popen
    eff_run = run_fn if run_fn is not None else _run_foreground_agent

    # 3. Verify `/health` identity on `host:port` (Addendum #1).
    health = eff_probe(clean_host, clean_port, clean_health_timeout)
    child_proxy: Any = None
    autostarted = False

    try:
        if not health.verified:
            if health.reachable:
                msg = (
                    f"[ai-privacy-kit] ERROR: {health.reason}\n"
                    f"  Refusing to launch `{clean_agent}` fail-closed. Stop the other service "
                    f"on {clean_host}:{clean_port} or choose a different --port."
                )
                print(msg, file=err_out)
                return AgentRunResult(
                    exit_code=2,
                    agent=clean_agent,
                    proxy_url=base_url,
                    autostarted_proxy=False,
                    blocked_reason="proxy_identity_mismatch",
                    warning=oauth_check.warning,
                )

            if no_autostart:
                msg = (
                    f"[ai-privacy-kit] ERROR: Verified ai-privacy-kit proxy is not running on "
                    f"{base_url} and --no-autostart was set.\n"
                    f"  Refusing to launch `{clean_agent}` directly against cloud.\n"
                    f"  Start the proxy with `privacy-kit serve --host {clean_host} --port {clean_port}` "
                    f"or `privacy-kit service install`."
                )
                print(msg, file=err_out)
                return AgentRunResult(
                    exit_code=2,
                    agent=clean_agent,
                    proxy_url=base_url,
                    autostarted_proxy=False,
                    blocked_reason="proxy_not_running_no_autostart",
                    warning=oauth_check.warning,
                )

            py_exe = os.path.abspath(python_executable or sys.executable)
            proxy_cmd = [
                py_exe,
                "-m",
                "gateway.v2_cli",
                "serve",
                "--host",
                clean_host,
                "--port",
                str(clean_port),
            ]
            popen_kwargs: dict[str, Any] = {
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
                "shell": False,
            }
            if os.name == "posix":
                popen_kwargs["start_new_session"] = True
            try:
                child_proxy = eff_popen(proxy_cmd, **popen_kwargs)
            except OSError as exc:
                msg = (
                    f"[ai-privacy-kit] ERROR: Failed to start ephemeral local proxy: {exc}\n"
                    f"  Refusing to launch `{clean_agent}` directly against cloud."
                )
                print(msg, file=err_out)
                return AgentRunResult(
                    exit_code=2,
                    agent=clean_agent,
                    proxy_url=base_url,
                    autostarted_proxy=False,
                    blocked_reason="proxy_autostart_spawn_failed",
                    warning=oauth_check.warning,
                )
            autostarted = True

            deadline = time.monotonic() + clean_autostart_timeout
            verified = False
            last_reason = "Timed out waiting for ephemeral local proxy /health."
            try:
                while True:
                    if child_proxy.poll() is not None:
                        last_reason = (
                            f"Ephemeral local proxy exited early with code {child_proxy.returncode}."
                        )
                        break
                    probe_res = eff_probe(
                        clean_host, clean_port, min(clean_health_timeout, 0.5)
                    )
                    if probe_res.verified:
                        verified = True
                        break
                    if probe_res.reachable and not probe_res.verified:
                        last_reason = probe_res.reason
                    if time.monotonic() >= deadline:
                        break
                    time.sleep(max(0.01, clean_poll_interval))
            except KeyboardInterrupt:
                return AgentRunResult(
                    exit_code=130,
                    agent=clean_agent,
                    proxy_url=base_url,
                    autostarted_proxy=True,
                    blocked_reason="interrupted",
                    warning=oauth_check.warning,
                    binary_path=binary_path,
                )

            if not verified:
                msg = (
                    f"[ai-privacy-kit] ERROR: Ephemeral proxy failed verification on {base_url}: "
                    f"{last_reason}\n"
                    f"  Refusing to launch `{clean_agent}` directly against cloud."
                )
                print(msg, file=err_out)
                return AgentRunResult(
                    exit_code=2,
                    agent=clean_agent,
                    proxy_url=base_url,
                    autostarted_proxy=True,
                    blocked_reason="proxy_autostart_failed",
                    warning=oauth_check.warning,
                )

        # 4. Scrub bypass env vars and inject loopback proxy base URL (Addendum #2).
        child_env = build_agent_env(
            clean_agent,
            host=clean_host,
            port=clean_port,
            base_env=source_env,
        )

        # 5. Print honest Proxy Hygiene Mode banner to stderr (Addendum #3).
        print(
            format_proxy_hygiene_banner(
                clean_agent,
                base_url=base_url,
                autostarted=autostarted,
            ),
            file=err_out,
        )

        # 6. Execute coding agent directly with shell=False and untouched args.
        argv = [binary_path, *(str(a) for a in agent_args)]
        try:
            proc = eff_run(argv, env=child_env, shell=False)
            rc = int(getattr(proc, "returncode", 0))
        except KeyboardInterrupt:
            rc = 130
        except OSError as exc:
            print(
                f"[ai-privacy-kit] ERROR: Failed to execute `{clean_agent}` ({binary_path}): {exc}",
                file=err_out,
            )
            return AgentRunResult(
                exit_code=126,
                agent=clean_agent,
                proxy_url=base_url,
                autostarted_proxy=autostarted,
                blocked_reason="agent_exec_failed",
                warning=oauth_check.warning,
                binary_path=binary_path,
            )

        return AgentRunResult(
            exit_code=rc,
            agent=clean_agent,
            proxy_url=base_url,
            autostarted_proxy=autostarted,
            warning=oauth_check.warning,
            binary_path=binary_path,
        )
    finally:
        _terminate_child_process(child_proxy)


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


def _normalize_abs_log_dir(log_dir: Path | str | None) -> Path:
    if log_dir is not None:
        _reject_control_chars(str(log_dir), field_name="log_dir")
        raw = Path(log_dir).expanduser()
    else:
        raw = default_service_log_dir()
    return Path(os.path.abspath(raw))


def build_launchagent_plist_bytes(
    *,
    host: str = DEFAULT_PROXY_HOST,
    port: int = DEFAULT_PROXY_PORT,
    python_executable: str | None = None,
    program_arguments: Sequence[str] | None = None,
    label: str = DEFAULT_LAUNCHAGENT_LABEL,
    log_dir: Path | str | None = None,
) -> bytes:
    """Generate a macOS LaunchAgent XML plist using stdlib `plistlib.dumps(...)`."""
    clean_label = _validate_service_label(label)

    if program_arguments is not None:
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
        clean_args = [
            abs_py,
            "-m",
            "gateway.v2_cli",
            "serve",
            "--host",
            clean_host,
            "--port",
            str(clean_port),
        ]

    eff_log_dir = _normalize_abs_log_dir(log_dir)
    stdout_log = _reject_control_chars(
        str(eff_log_dir / "gateway.stdout.log"), field_name="stdout_log"
    )
    stderr_log = _reject_control_chars(
        str(eff_log_dir / "gateway.stderr.log"), field_name="stderr_log"
    )

    plist_obj: dict[str, Any] = {
        "Label": clean_label,
        "ProgramArguments": clean_args,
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


def build_systemd_unit_text(
    *,
    host: str = DEFAULT_PROXY_HOST,
    port: int = DEFAULT_PROXY_PORT,
    python_executable: str | None = None,
    log_dir: Path | str | None = None,
) -> str:
    """Generate a Linux `systemd --user` service unit for the local privacy proxy."""
    clean_host = validate_loopback_host(host)
    clean_port = validate_service_port(port)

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

    exec_args = [
        abs_py,
        "-m",
        "gateway.v2_cli",
        "serve",
        "--host",
        clean_host,
        "--port",
        str(clean_port),
    ]
    exec_start = " ".join(_systemd_quote(a) for a in exec_args)
    return (
        "[Unit]\n"
        "Description=AI Privacy Kit Local Privacy Gateway\n"
        "After=network.target\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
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
) -> Path:
    """Atomically write a `0600` macOS LaunchAgent plist via `plistlib.dumps` and secure `0700`/`0600` log files (never runs launchctl)."""
    target = Path(plist_path).expanduser()
    eff_log_dir = _normalize_abs_log_dir(log_dir)
    blob = build_launchagent_plist_bytes(
        program_arguments=program_arguments,
        label=label,
        log_dir=eff_log_dir,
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
) -> ServiceInstallResult:
    """Install and bootstrap the loopback-only background proxy service (macOS LaunchAgent / Linux systemd)."""
    plat = _normalize_service_platform(platform_name)
    clean_host = validate_loopback_host(host)
    clean_port = validate_service_port(port)
    clean_label = _validate_service_label(label)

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
        )
        content = blob.decode("utf-8")
        bootout_cmd = ("launchctl", "bootout", f"gui/{eff_uid}/{clean_label}")
        bootstrap_cmd = ("launchctl", "bootstrap", f"gui/{eff_uid}", str(target))
        planned_commands: tuple[tuple[str, ...], ...] = (bootstrap_cmd,)
        eff_label = clean_label
    else:
        content = build_systemd_unit_text(
            host=clean_host,
            port=clean_port,
            python_executable=python_executable,
            log_dir=eff_log_dir,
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

    _ensure_secure_log_files(eff_log_dir)
    _write_secure_file_atomic(target, blob, mode=0o600, label="service definition file")

    if plat == "darwin":
        # Cleanly boot out any prior instance first; ignore non-zero when not yet loaded.
        _run_service_cmd(bootout_cmd, run_fn=run_fn, timeout=10.0, check=False)
        _run_service_cmd(bootstrap_cmd, run_fn=run_fn, timeout=10.0, check=True)
        detail = f"Installed 0600 LaunchAgent and bootstrapped gui/{eff_uid}/{clean_label}."
    else:
        for cmd in planned_commands:
            _run_service_cmd(cmd, run_fn=run_fn, timeout=10.0, check=True)
        detail = f"Installed 0600 systemd user unit and enabled {eff_label}."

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
    "ALLOWED_LOOPBACK_HOSTS",
    "AgentName",
    "AgentRunResult",
    "BYPASS_ENV_VARS",
    "DEFAULT_AUTOSTART_POLL_INTERVAL_S",
    "DEFAULT_AUTOSTART_TIMEOUT_S",
    "DEFAULT_HEALTH_TIMEOUT_S",
    "DEFAULT_LAUNCHAGENT_LABEL",
    "DEFAULT_LAUNCHAGENT_RELPATH",
    "DEFAULT_PROXY_HOST",
    "DEFAULT_PROXY_PORT",
    "DEFAULT_SERVICE_LOGS_RELPATH",
    "DEFAULT_SYSTEMD_UNIT_NAME",
    "DEFAULT_SYSTEMD_UNIT_RELPATH",
    "LAUNCHER_SCHEMA_VERSION",
    "LauncherError",
    "LauncherSecurityError",
    "MAX_HEALTH_RESPONSE_BYTES",
    "MAX_SERVICE_PORT",
    "MIN_SERVICE_PORT",
    "OAuthBypassCheck",
    "PROXY_HYGIENE_HELP_NOTE",
    "PROXY_SERVICE_IDENTITY",
    "ProxyHealthResult",
    "SERVICE_SCHEMA_VERSION",
    "SUPPORTED_AGENTS",
    "ServiceInstallResult",
    "ServiceStatusResult",
    "ServiceUninstallResult",
    "build_agent_env",
    "build_launchagent_plist_bytes",
    "build_systemd_unit_text",
    "check_oauth_bypass_guard",
    "default_service_file_path",
    "default_service_log_dir",
    "format_loopback_base_url",
    "format_proxy_hygiene_banner",
    "format_service_install_result",
    "format_service_status_result",
    "format_service_uninstall_result",
    "get_background_service_status",
    "install_background_service",
    "probe_proxy_health",
    "resolve_agent_binary",
    "run_agent",
    "uninstall_background_service",
    "validate_agent_name",
    "validate_loopback_host",
    "validate_service_port",
    "write_launchagent_plist",
]
