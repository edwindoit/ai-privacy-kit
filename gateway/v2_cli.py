"""Unified v2 privacy, vault, and proxy CLI subcommands for `ai-privacy-kit` (stdlib only).

Runnable either via `python3 -m gateway.cli <cmd>` (via `register_v2_subparsers`)
or directly via `python3 -m gateway.v2_cli <cmd>`:
  - `route`: pure local dry-run via `PrivacyRouter.route` (0 network calls)
  - `airlock`: pure local Airlock mask + optional 0600 vault export & round-trip check (0 network calls)
  - `restore`: locally restore Airlock typed tokens using a 0600 `airlock_vault.v1` JSON map (0 network calls)
  - `schema-exec`: Tier 0 local schema extraction (`.csv`, `.json`, `.xlsx`) + restricted read-only SQLite (0 network calls)
  - `serve`: local OpenAI/Anthropic compatible privacy proxy server (`--check-only` for non-blocking validation)
  - `audit`: inspect metadata-only `gateway_audit.v2` ledger entries and summary stats
  - `dashboard`: build or inspect the Privacy Shield Analytics & Blocked-Egress HTML dashboard
  - `bench`: forward arguments to `gateway.privacy_bench.cli.main`
  - `atlas`: forward arguments to `gateway.atlas.cli.main`
  - `vault-index`: incrementally sync and inspect metadata-only stats for a local Markdown/file vault index
  - `vault-search`: run tiered local hybrid vault retrieval (`FTS5 + graph -> embeddings -> reranker`)
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import math
import os
import re
import secrets
import shutil
import socket
import sqlite3
import stat
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from xml.sax.saxutils import escape as xml_escape

from .atlas import cli as atlas_cli
from .core.airlock import AirlockConfig, AirlockError, AirlockMode, AirlockSession, VAULT_SCHEMA_VERSION
from .core.contracts import (
    AUDIT_SCHEMA_VERSION,
    ContractValidationError,
    CoreGatewayError,
    EgressBlockedError,
    FORCED_LOCAL_FALLBACK,
    ModelPricing,
    Preset,
    RequestEnvelope,
    SensitivityLevel,
    SpendBudget,
    VALID_PRESETS,
    normalize_preset,
    normalize_sensitivity,
)
from .core.control_center import (
    ALL_ENTITY_LABELS,
    CONTROL_CENTER_SCHEMA_VERSION,
    ControlCenterSettings,
    ControlCenterStore,
    ControlCenterValidationError,
    EXECUTION_LANES,
    HARD_LOCKED_STRIP_ENTITIES,
    MAX_CUSTOM_STRIP_TERMS,
    MAX_DESKTOP_ALLOWED_APPS,
    MAX_EXTRA_SYSTEM_PROMPT_CHARS,
    MAX_MIRROR_STRICT_ALLOWLIST,
    MAX_SANDBOX_MAX_WALL_SECONDS,
    MAX_SANDBOX_SUBAGENT_MAX_PARALLEL,
    MIN_SANDBOX_MAX_WALL_SECONDS,
    MIN_SANDBOX_SUBAGENT_MAX_PARALLEL,
    TUNABLE_ENTITY_LABELS,
    VALID_BROWSER_INTERACTION_MODES,
    VALID_COMMS_PERSONAL_MODES,
    VALID_DEFAULT_ENGINES,
    VALID_DESKTOP_CONTROL_MODES,
    VALID_ENTITY_ACTIONS,
    VALID_EXECUTION_LANES,
    VALID_IMAGE_POLICY_MODES,
    VALID_MIRROR_MODES,
    VALID_PRIVATE_FILES_MODES,
    VALID_RECONCILER_REVIEW_MODES,
    VALID_SANDBOX_ACTION_APPROVALS,
    VALID_SANDBOX_EDIT_APPROVALS,
    VALID_SANDBOX_GIT_MODES,
    VALID_SANDBOX_HARNESS_MODES,
    VALID_WEB_SEARCH_BACKENDS,
    VALID_WEB_SEARCH_POLICY_MODES,
    is_pseudonym_encryption_available,
)
from .core.egress import (
    SpendGuard,
    build_safe_opener,
    enforce_local_fallback_policy,
    validate_egress_url,
)
from .core.dashboard import (
    DASHBOARD_SCHEMA_VERSION,
    build_synthetic_demo_entries,
    compute_dashboard_analytics,
    export_dashboard_html,
    load_ledger_dashboard_entries,
)
from .core.diagnostics import (
    format_doctor_report,
    format_selftest_report,
    run_environment_doctor,
    run_proxy_selftest,
)
from .core.launcher import (
    PROXY_HYGIENE_HELP_NOTE,
    SUPPORTED_AGENTS,
    format_service_install_result,
    format_service_status_result,
    format_service_uninstall_result,
    get_background_service_status,
    install_background_service,
    run_agent,
    uninstall_background_service,
)
from .core.proxy import (
    DEFAULT_PROXY_HOST,
    DEFAULT_PROXY_PORT,
    MultiTierDispatcher,
    PrivacyProxyServer,
    ProxyConfig,
    UpstreamDispatcher,
    UpstreamEndpoint,
    UpstreamRequest,
    UpstreamResult,
)
from .core.router import PrivacyRouter, TierAvailability
from .core.schema_exec import execute_restricted_sqlite, extract_sanitized_schema, load_tabular_bytes
from .core.telemetry import AuditLedger, TelemetrySecurityError, open_parent_dir_nofollow, reject_symlinks
from .core.vault_index import (
    LocalEmbeddingClient,
    LocalRerankerClient,
    TieredVaultRetriever,
    VaultIndexError,
    VaultIndexer,
    VaultSecurityError,
    ensure_safe_db_path,
)
from .privacy_bench import cli as bench_cli

MAX_CLI_INPUT_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_VAULT_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_VAULT_ENTRIES = 50_000
MAX_TABULAR_FILE_BYTES = 5 * 1024 * 1024  # 5 MiB
MAX_TABULAR_ROWS = 10_000

DEFAULT_LOCAL_LLM_URL = "http://127.0.0.1:8080/v1/chat/completions"
DEFAULT_LOCAL_MODEL = "local-reader"
DEFAULT_EMBED_URL = "http://127.0.0.1:8081"
DEFAULT_EMBED_MODEL = "local-embedding"
DEFAULT_EMBED_DIM = 256
DEFAULT_RERANK_URL = "http://127.0.0.1:8082"
DEFAULT_RERANK_MODEL = "local-reranker"
DEFAULT_AIRLOCK_MODEL = "frontier-airlock"
DEFAULT_AUDIT_LEDGER_RELPATH = Path(".local/state/ai-privacy-kit/audit.v2.jsonl")
DEFAULT_CONTROL_SETTINGS_RELPATH = Path(".local/state/ai-privacy-kit/control-center.json")
DEFAULT_VAULT_DB_RELPATH = Path(".local/state/ai-privacy-kit/vault.sqlite3")
DEFAULT_MIRRORS_RELPATH = Path(".local/state/ai-privacy-kit/mirrors")
DEFAULT_PROPOSALS_RELPATH = Path(".local/state/ai-privacy-kit/staged-proposals")
DEFAULT_LAUNCHAGENT_LABEL = "com.ai-privacy-kit.gateway"
DEFAULT_LAUNCHAGENT_RELPATH = Path("Library/LaunchAgents/com.ai-privacy-kit.gateway.plist")
DEFAULT_LOCAL_LLM_PROBE_TARGETS: tuple[tuple[str, str], ...] = (
    ("llama-server / MLX", "http://127.0.0.1:8080"),
    ("Ollama", "http://127.0.0.1:11434"),
    ("LM Studio", "http://127.0.0.1:1234"),
)
DEFAULT_LLM_PROBE_TIMEOUT_S = 0.4
MAX_PROBE_RESPONSE_BYTES = 64 * 1024

DEFAULT_MAX_COST_USD = 0.50
DEFAULT_MAX_ATTEMPTS = 2
DEFAULT_MAX_PARALLEL_CALLS = 4

_HARD_REDACTED_MARKER_RE = re.compile(r"^\[[A-Z_]+_REDACTED\]$")

V2_COMMANDS: frozenset[str] = frozenset({
    "agy",
    "claude",
    "codex",
    "config",
    "doctor",
    "init",
    "mcp",
    "opencode",
    "proposals",
    "route",
    "run",
    "airlock",
    "restore",
    "schema-exec",
    "selftest",
    "serve",
    "service",
    "audit",
    "dashboard",
    "bench",
    "atlas",
    "vault-index",
    "vault-search",
    "mirror",
    "seed",
    "vision",
    "search",
})

VAULT_SHARING_WARNING = (
    "WARNING: The local Airlock vault map holds original PII/secrets; "
    "NEVER share vault maps externally."
)


def _parse_bool_env(raw: str | None, *, default: bool) -> bool:
    if raw is None:
        return default
    cleaned = raw.strip().lower()
    if cleaned in ("1", "true", "yes", "on"):
        return True
    if cleaned in ("0", "false", "no", "off", ""):
        return False
    raise ContractValidationError(f"Invalid boolean environment value: {raw!r}.")


def _parse_float_env(raw: str | None, *, default: float, name: str) -> float:
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except ValueError as exc:
        raise ContractValidationError(f"Invalid float for {name}: {raw!r}.") from exc


def _parse_int_env(raw: str | None, *, default: int, name: str) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError as exc:
        raise ContractValidationError(f"Invalid integer for {name}: {raw!r}.") from exc


def _normalize_chat_completions_url(raw_url: str) -> str:
    cleaned = raw_url.strip().rstrip("/")
    if not cleaned:
        return DEFAULT_LOCAL_LLM_URL
    if cleaned.endswith("/chat/completions"):
        return cleaned
    if cleaned.endswith("/v1"):
        return f"{cleaned}/chat/completions"
    return f"{cleaned}/v1/chat/completions"


def default_audit_ledger_path() -> Path:
    return Path.home() / DEFAULT_AUDIT_LEDGER_RELPATH


def default_control_settings_path() -> Path:
    return Path.home() / DEFAULT_CONTROL_SETTINGS_RELPATH


def default_mirrors_root() -> Path:
    return Path.home() / DEFAULT_MIRRORS_RELPATH


def default_proposals_dir() -> Path:
    return Path.home() / DEFAULT_PROPOSALS_RELPATH


def resolve_proposals_dir(
    raw: str | Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Resolve staged proposals directory via flag, `AI_PRIVACY_KIT_PROPOSALS_DIR`, or default."""
    if raw is not None:
        if isinstance(raw, Path):
            return raw.expanduser()
        cleaned = str(raw).strip()
        if cleaned:
            return Path(cleaned).expanduser()
    source: Mapping[str, str] = os.environ if env is None else env
    env_raw = (source.get("AI_PRIVACY_KIT_PROPOSALS_DIR") or "").strip()
    if env_raw:
        return Path(env_raw).expanduser()
    return default_proposals_dir()


def _resolve_mirrors_root(
    raw: str | Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> Path:
    if raw is not None:
        if isinstance(raw, Path):
            return raw.expanduser()
        cleaned = str(raw).strip()
        if cleaned:
            return Path(cleaned).expanduser()
    source: Mapping[str, str] = os.environ if env is None else env
    env_raw = (source.get("AI_PRIVACY_KIT_MIRRORS_ROOT") or "").strip()
    if env_raw:
        return Path(env_raw).expanduser()
    return default_mirrors_root()


def default_vault_db_path() -> Path:
    return Path.home() / DEFAULT_VAULT_DB_RELPATH


def resolve_control_settings_path(
    raw: str | Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> Path | None:
    """Resolve Control Center settings path with `:memory:` ephemeral support."""
    if raw is not None:
        cleaned = str(raw).strip()
        if cleaned == ":memory:":
            return None
        if isinstance(raw, Path):
            return raw.expanduser()
        if cleaned:
            return Path(cleaned).expanduser()
    source: Mapping[str, str] = os.environ if env is None else env
    env_raw = source.get("AI_PRIVACY_KIT_CONTROL_SETTINGS_PATH")
    if env_raw is not None:
        cleaned_env = env_raw.strip()
        if cleaned_env == ":memory:":
            return None
        if cleaned_env:
            return Path(cleaned_env).expanduser()
    return default_control_settings_path()


def _load_persisted_control_settings(settings_path: Path | None) -> ControlCenterSettings | None:
    """Load persisted Control Center settings if a regular file exists at `settings_path`."""
    if settings_path is None:
        return None
    reject_symlinks(
        settings_path,
        error_cls=TelemetrySecurityError,
        label="control center settings path",
    )
    try:
        st = os.lstat(settings_path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise TelemetrySecurityError(
            f"Refusing to inspect control center settings {settings_path}: {exc}"
        ) from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise TelemetrySecurityError(
            f"Refusing symlink or non-regular control center settings path: {settings_path}"
        )
    return ControlCenterStore(path=settings_path).get()


def _build_live_control_settings_provider(
    settings_path: Path | None,
) -> Callable[[], ControlCenterSettings]:
    """Return a thread-safe live-reloading `ControlCenterSettings` provider that fails closed on symlinks."""
    if settings_path is None:
        default_settings = ControlCenterSettings()
        return lambda: default_settings

    lock = threading.Lock()
    cache: dict[str, Any] = {"sig": None, "settings": ControlCenterSettings()}

    def _provider() -> ControlCenterSettings:
        with lock:
            try:
                st = os.lstat(settings_path)
            except FileNotFoundError:
                cache["sig"] = None
                cache["settings"] = ControlCenterSettings()
                return cache["settings"]
            except OSError as exc:
                raise TelemetrySecurityError(
                    f"Refusing to inspect control center settings {settings_path}: {exc}"
                ) from exc
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise TelemetrySecurityError(
                    f"Refusing symlink or non-regular control center settings path: {settings_path}"
                )
            sig = (st.st_mtime_ns, st.st_size, st.st_ino)
            if cache["sig"] != sig:
                cache["settings"] = ControlCenterStore(path=settings_path).get()
                cache["sig"] = sig
            return cache["settings"]

    return _provider


def build_mirror_strict_excluded_provider(
    mirrors_root: Path | str | None = None,
    *,
    keystore: Any | None = None,
    key_file_dir: Path | str | None = None,
) -> Callable[[], list[str]]:
    """Build a read-only provider listing STRICT-excluded relative paths across onboarded mirrors.

    Resolves paths authoritatively from `ProjectPseudonymStore.load(...)` (never expecting
    paths inside path-free `mirror_manifest.json`), lazily opening the keystore only for
    encrypted stores with strict-excluded files and failing cleanly if locked/unavailable.
    """
    root = Path(mirrors_root).expanduser() if mirrors_root is not None else default_mirrors_root()

    def _provider() -> list[str]:
        from .core.keystore import resolve_default_keystore  # noqa: PLC0415
        from .core.masked_mirror import MirrorProjectRegistry, ProjectPseudonymStore  # noqa: PLC0415

        registry_path = root / MirrorProjectRegistry.FILENAME
        try:
            st = os.lstat(registry_path)
        except OSError:
            return []
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return []
        try:
            reg = MirrorProjectRegistry.load_or_create(root)
        except Exception:
            return []
        found: set[str] = set()
        for entry in reg.list_entries():
            state_dir = Path(entry.state_dir)
            try:
                manifest = ProjectPseudonymStore.load_manifest(state_dir, entry.project_id)
            except Exception:
                manifest = None
            if manifest is not None and int(manifest.get("strict_excluded_count", 0)) == 0:
                continue
            try:
                enc_path = state_dir / ProjectPseudonymStore.ENCRYPTED_FILENAME
                enc_exists = False
                try:
                    st_enc = os.lstat(enc_path)
                    enc_exists = (not stat.S_ISLNK(st_enc.st_mode)) and stat.S_ISREG(st_enc.st_mode)
                except OSError:
                    enc_exists = False
                if enc_exists:
                    eff_ks = (
                        keystore
                        if keystore is not None
                        else resolve_default_keystore(key_file_dir=key_file_dir, state_dir=state_dir)
                    )
                    store = ProjectPseudonymStore.load(state_dir, entry.project_id, keystore=eff_ks)
                else:
                    store = ProjectPseudonymStore.load(state_dir, entry.project_id)
                found.update(store.strict_excluded_files())
            except Exception:
                continue
        return sorted(found)

    return _provider


def build_mirror_status_provider(
    mirrors_root: Path | str | None = None,
) -> Callable[[], dict[str, Any]]:
    """Build a read-only metadata provider summarizing onboarded mirrors (zero file content/paths)."""
    root = Path(mirrors_root).expanduser() if mirrors_root is not None else default_mirrors_root()

    def _provider() -> dict[str, Any]:
        from .core.masked_mirror import MirrorProjectRegistry  # noqa: PLC0415

        empty: dict[str, Any] = {"projects": [], "last_sync_at": "", "project_count": 0}
        registry_path = root / MirrorProjectRegistry.FILENAME
        try:
            st = os.lstat(registry_path)
        except OSError:
            return empty
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return empty
        try:
            reg = MirrorProjectRegistry.load_or_create(root)
        except Exception:
            return empty
        projects: list[dict[str, Any]] = []
        for entry in reg.list_entries():
            projects.append(
                {
                    "name": entry.project_id,
                    "project_id": entry.project_id,
                    "profile": entry.profile,
                    "mode": entry.mode,
                    "status": "ready" if entry.last_sync_at else "onboarded",
                    "files": int(entry.files_synced),
                    "strict_excluded_count": int(entry.strict_excluded_count),
                    "blocked_files_count": int(entry.blocked_files_count),
                    "last_sync_at": entry.last_sync_at,
                }
            )
        last_sync_at = max((str(p["last_sync_at"]) for p in projects if p["last_sync_at"]), default="")
        return {
            "projects": projects,
            "last_sync_at": last_sync_at,
            "project_count": len(projects),
        }

    return _provider


def _default_spend_budget() -> SpendBudget:
    return SpendBudget(
        max_cost_usd=DEFAULT_MAX_COST_USD,
        max_attempts=DEFAULT_MAX_ATTEMPTS,
        max_parallel_calls=DEFAULT_MAX_PARALLEL_CALLS,
        max_turns=1,
    )


@dataclasses.dataclass(frozen=True)
class V2RuntimeConfig:
    """Generic public runtime configuration for the swappable Local Engine, Vault, and Proxy."""

    local_url: str = DEFAULT_LOCAL_LLM_URL
    local_model: str = DEFAULT_LOCAL_MODEL
    local_available: bool = True
    local_fast: bool = True
    embed_url: str = DEFAULT_EMBED_URL
    embed_model: str = DEFAULT_EMBED_MODEL
    embed_dim: int = DEFAULT_EMBED_DIM
    rerank_url: str = DEFAULT_RERANK_URL
    rerank_model: str = DEFAULT_RERANK_MODEL
    vault_db_path: Path = dataclasses.field(default_factory=default_vault_db_path)
    frontier_available: bool = True
    frontier_url: str | None = None
    frontier_model: str = DEFAULT_AIRLOCK_MODEL
    frontier_api_key_env: str | None = None
    frontier_allowed_hosts: tuple[str, ...] = ()
    fallback_policy: str = FORCED_LOCAL_FALLBACK
    audit_ledger_path: Path = dataclasses.field(default_factory=default_audit_ledger_path)
    control_settings_path: Path | None = dataclasses.field(
        default_factory=default_control_settings_path
    )
    mirrors_root: Path = dataclasses.field(default_factory=default_mirrors_root)
    spend_budget: SpendBudget = dataclasses.field(default_factory=_default_spend_budget)
    proxy_host: str = DEFAULT_PROXY_HOST
    proxy_port: int = DEFAULT_PROXY_PORT
    allow_tailscale_bind: bool = False
    token_file: Path | None = None
    token_env_var: str | None = None
    default_preset: Preset = Preset.AUTO
    airlock_mode: AirlockMode = "typed_token"

    def __post_init__(self) -> None:
        enforced = enforce_local_fallback_policy(
            self.fallback_policy,
            is_local_only=True,
            strict_reject=True,
        )
        object.__setattr__(self, "fallback_policy", enforced)
        object.__setattr__(self, "default_preset", normalize_preset(self.default_preset))
        if self.airlock_mode != "typed_token":
            raise ContractValidationError(
                f"Unsupported airlock_mode: {self.airlock_mode!r}; only 'typed_token' is supported."
            )
        if not isinstance(self.audit_ledger_path, Path):
            object.__setattr__(self, "audit_ledger_path", Path(self.audit_ledger_path))
        if self.control_settings_path is not None:
            object.__setattr__(
                self,
                "control_settings_path",
                resolve_control_settings_path(self.control_settings_path, env={}),
            )
        if not isinstance(self.mirrors_root, Path):
            object.__setattr__(self, "mirrors_root", Path(self.mirrors_root))
        if not isinstance(self.vault_db_path, Path):
            object.__setattr__(self, "vault_db_path", Path(self.vault_db_path))
        if self.token_file is not None and not isinstance(self.token_file, Path):
            object.__setattr__(self, "token_file", Path(self.token_file))


def load_runtime_config(
    env: Mapping[str, str] | None = None,
    *,
    control_settings_path: Path | str | None = None,
) -> V2RuntimeConfig:
    """Load generic v2 gateway settings from environment variables with fail-closed defaults."""
    source: Mapping[str, str] = os.environ if env is None else env

    resolved_settings_path = resolve_control_settings_path(control_settings_path, env=source)

    env_local_url = (
        source.get("AI_PRIVACY_KIT_LOCAL_URL")
        or source.get("LOCAL_LLM_BASE_URL")
        or source.get("LLAMA_SERVER_URL")
        or ""
    ).strip()
    env_local_model = (source.get("AI_PRIVACY_KIT_LOCAL_MODEL") or "").strip()

    persisted_ctrl: ControlCenterSettings | None = None
    if not env_local_url or not env_local_model:
        persisted_ctrl = _load_persisted_control_settings(resolved_settings_path)

    if env_local_url:
        local_url = _normalize_chat_completions_url(env_local_url)
    elif persisted_ctrl is not None and (persisted_ctrl.local_chat_url or "").strip():
        candidate_local_url = _normalize_chat_completions_url(persisted_ctrl.local_chat_url)
        local_url = validate_egress_url(candidate_local_url, allowed_hosts=())
    else:
        local_url = DEFAULT_LOCAL_LLM_URL

    if env_local_model:
        local_model = env_local_model
    elif persisted_ctrl is not None and (persisted_ctrl.local_chat_model or "").strip():
        local_model = persisted_ctrl.local_chat_model.strip()
    else:
        local_model = DEFAULT_LOCAL_MODEL

    local_available = _parse_bool_env(source.get("AI_PRIVACY_KIT_LOCAL_AVAILABLE"), default=True)
    local_fast = _parse_bool_env(source.get("AI_PRIVACY_KIT_LOCAL_FAST"), default=True)

    embed_url = (source.get("AI_PRIVACY_KIT_EMBED_URL") or DEFAULT_EMBED_URL).strip()
    embed_model = (source.get("AI_PRIVACY_KIT_EMBED_MODEL") or DEFAULT_EMBED_MODEL).strip()
    embed_dim = _parse_int_env(
        source.get("AI_PRIVACY_KIT_EMBED_DIM"),
        default=DEFAULT_EMBED_DIM,
        name="AI_PRIVACY_KIT_EMBED_DIM",
    )
    rerank_url = (source.get("AI_PRIVACY_KIT_RERANK_URL") or DEFAULT_RERANK_URL).strip()
    rerank_model = (source.get("AI_PRIVACY_KIT_RERANK_MODEL") or DEFAULT_RERANK_MODEL).strip()

    vault_db_raw = (source.get("AI_PRIVACY_KIT_VAULT_DB") or "").strip()
    vault_db_path = Path(vault_db_raw).expanduser() if vault_db_raw else default_vault_db_path()

    frontier_url_raw = (source.get("AI_PRIVACY_KIT_FRONTIER_URL") or "").strip()
    frontier_url = frontier_url_raw or None
    frontier_model = (source.get("AI_PRIVACY_KIT_FRONTIER_MODEL") or DEFAULT_AIRLOCK_MODEL).strip()
    frontier_api_key_env = (source.get("AI_PRIVACY_KIT_FRONTIER_API_KEY_ENV") or "").strip() or None
    frontier_hosts_raw = (source.get("AI_PRIVACY_KIT_FRONTIER_ALLOWED_HOSTS") or "").strip()
    frontier_allowed_hosts = tuple(h.strip() for h in frontier_hosts_raw.split(",") if h.strip())
    frontier_available = _parse_bool_env(
        source.get("AI_PRIVACY_KIT_FRONTIER_AVAILABLE"), default=True
    )

    audit_raw = (source.get("AI_PRIVACY_KIT_AUDIT_LEDGER") or "").strip()
    audit_path = Path(audit_raw).expanduser() if audit_raw else default_audit_ledger_path()

    control_settings_path = resolved_settings_path
    mirrors_raw = (source.get("AI_PRIVACY_KIT_MIRRORS_ROOT") or "").strip()
    mirrors_root = Path(mirrors_raw).expanduser() if mirrors_raw else default_mirrors_root()

    max_cost_usd = _parse_float_env(
        source.get("AI_PRIVACY_KIT_MAX_COST_USD"),
        default=DEFAULT_MAX_COST_USD,
        name="AI_PRIVACY_KIT_MAX_COST_USD",
    )
    max_attempts = _parse_int_env(
        source.get("AI_PRIVACY_KIT_MAX_ATTEMPTS"),
        default=DEFAULT_MAX_ATTEMPTS,
        name="AI_PRIVACY_KIT_MAX_ATTEMPTS",
    )
    max_parallel_calls = _parse_int_env(
        source.get("AI_PRIVACY_KIT_MAX_PARALLEL_CALLS"),
        default=DEFAULT_MAX_PARALLEL_CALLS,
        name="AI_PRIVACY_KIT_MAX_PARALLEL_CALLS",
    )
    budget = SpendBudget(
        max_cost_usd=max_cost_usd,
        max_attempts=max_attempts,
        max_parallel_calls=max_parallel_calls,
        max_turns=1,
    )

    proxy_host = (source.get("AI_PRIVACY_KIT_PROXY_HOST") or DEFAULT_PROXY_HOST).strip()
    proxy_port = _parse_int_env(
        source.get("AI_PRIVACY_KIT_PROXY_PORT"),
        default=DEFAULT_PROXY_PORT,
        name="AI_PRIVACY_KIT_PROXY_PORT",
    )
    allow_tailscale = _parse_bool_env(source.get("AI_PRIVACY_KIT_ALLOW_TAILSCALE"), default=False)
    token_file_raw = (source.get("AI_PRIVACY_KIT_TOKEN_FILE") or "").strip()
    token_file = Path(token_file_raw).expanduser() if token_file_raw else None
    token_env_var = (source.get("AI_PRIVACY_KIT_TOKEN_ENV") or "").strip() or None

    default_preset = normalize_preset(
        source.get("AI_PRIVACY_KIT_DEFAULT_PRESET") or Preset.AUTO.value
    )
    airlock_mode_raw = (source.get("AI_PRIVACY_KIT_AIRLOCK_MODE") or "typed_token").strip()
    if airlock_mode_raw != "typed_token":
        raise ContractValidationError(
            f"Invalid AI_PRIVACY_KIT_AIRLOCK_MODE: {airlock_mode_raw!r}; only 'typed_token' is supported."
        )
    airlock_mode: AirlockMode = airlock_mode_raw  # type: ignore[assignment]

    return V2RuntimeConfig(
        local_url=local_url,
        local_model=local_model,
        local_available=local_available,
        local_fast=local_fast,
        embed_url=embed_url,
        embed_model=embed_model,
        embed_dim=embed_dim,
        rerank_url=rerank_url,
        rerank_model=rerank_model,
        vault_db_path=vault_db_path,
        frontier_available=frontier_available,
        frontier_url=frontier_url,
        frontier_model=frontier_model,
        frontier_api_key_env=frontier_api_key_env,
        frontier_allowed_hosts=frontier_allowed_hosts,
        fallback_policy=FORCED_LOCAL_FALLBACK,
        audit_ledger_path=audit_path,
        control_settings_path=control_settings_path,
        mirrors_root=mirrors_root,
        spend_budget=budget,
        proxy_host=proxy_host,
        proxy_port=proxy_port,
        allow_tailscale_bind=allow_tailscale,
        token_file=token_file,
        token_env_var=token_env_var,
        default_preset=default_preset,
        airlock_mode=airlock_mode,
    )


def build_default_pricing(config: V2RuntimeConfig | None = None) -> dict[str, ModelPricing]:
    """Build conservative worst-case `ModelPricing` map for Airlock frontier models."""
    cfg = config or load_runtime_config()
    return {
        cfg.frontier_model: ModelPricing(
            model=cfg.frontier_model,
            input_usd_per_1m=3.00,
            output_usd_per_1m=15.00,
            provider="frontier-airlock",
        ),
    }


def build_default_spend_guard(
    config: V2RuntimeConfig | None = None,
    *,
    pricing: Mapping[str, ModelPricing] | None = None,
) -> SpendGuard:
    cfg = config or load_runtime_config()
    eff_pricing = dict(build_default_pricing(cfg))
    if pricing:
        eff_pricing.update(pricing)
    return SpendGuard(cfg.spend_budget, pricing=eff_pricing)


def build_default_availability(
    config: V2RuntimeConfig | None = None,
    *,
    spend_guard: SpendGuard | None = None,
    pricing: Mapping[str, ModelPricing] | None = None,
    local_available: bool | None = None,
    local_fast: bool | None = None,
    frontier_available: bool | None = None,
) -> TierAvailability:
    cfg = config or load_runtime_config()
    eff_pricing = dict(build_default_pricing(cfg))
    if pricing:
        eff_pricing.update(pricing)
    guard = (
        spend_guard
        if spend_guard is not None
        else build_default_spend_guard(cfg, pricing=eff_pricing)
    )
    return TierAvailability(
        local_available=cfg.local_available if local_available is None else bool(local_available),
        local_fast=cfg.local_fast if local_fast is None else bool(local_fast),
        local_model=cfg.local_model,
        frontier_available=(
            cfg.frontier_available if frontier_available is None else bool(frontier_available)
        ),
        airlock_model=cfg.frontier_model,
        schema_exec_available=True,
        pricing=eff_pricing,
        spend_guard=guard,
    )


def build_default_router(
    config: V2RuntimeConfig | None = None,
    *,
    spend_guard: SpendGuard | None = None,
) -> PrivacyRouter:
    cfg = config or load_runtime_config()
    guard = spend_guard if spend_guard is not None else build_default_spend_guard(cfg)
    return PrivacyRouter(spend_guard=guard)


def build_default_audit_ledger(
    config: V2RuntimeConfig | None = None,
    *,
    path: Path | str | None = None,
) -> AuditLedger:
    cfg = config or load_runtime_config()
    target = Path(path).expanduser() if path is not None else cfg.audit_ledger_path
    return AuditLedger(target)


def build_default_dispatcher(
    config: V2RuntimeConfig | None = None,
    *,
    local_dispatcher: UpstreamDispatcher | None = None,
    local_callback: Callable[[UpstreamRequest], UpstreamResult] | None = None,
    airlock_dispatcher: UpstreamDispatcher | None = None,
) -> MultiTierDispatcher:
    cfg = config or load_runtime_config()
    local_endpoint = (
        UpstreamEndpoint(
            url=cfg.local_url,
            provider_id="local-engine",
            protocol="openai",
            allowed_hosts=(),
            default_model=cfg.local_model,
        )
        if local_dispatcher is None and local_callback is None
        else None
    )

    airlock_endpoint: UpstreamEndpoint | None = None
    if airlock_dispatcher is None and cfg.frontier_url:
        api_key = os.environ.get(cfg.frontier_api_key_env) if cfg.frontier_api_key_env else None
        airlock_endpoint = UpstreamEndpoint(
            url=cfg.frontier_url,
            provider_id="frontier-airlock",
            protocol="openai",
            api_key=api_key,
            allowed_hosts=cfg.frontier_allowed_hosts,
            default_model=cfg.frontier_model,
        )

    return MultiTierDispatcher(
        local_endpoint=local_endpoint,
        local_dispatcher=local_dispatcher,
        local_callback=local_callback,
        airlock_endpoint=airlock_endpoint,
        airlock_dispatcher=airlock_dispatcher,
    )


def build_default_proxy_server(
    config: V2RuntimeConfig | None = None,
    *,
    proxy_config: ProxyConfig | None = None,
    router: PrivacyRouter | None = None,
    availability: TierAvailability | None = None,
    dispatcher: UpstreamDispatcher | None = None,
    ledger: AuditLedger | None = None,
    strict_excluded_files_provider: Callable[[], Sequence[str]] | None = None,
    mirror_status_provider: Callable[[], list[dict[str, Any]] | dict[str, Any]] | None = None,
) -> PrivacyProxyServer:
    cfg = config or load_runtime_config()
    resolved_proxy_cfg = proxy_config or ProxyConfig(
        host=cfg.proxy_host,
        port=cfg.proxy_port,
        allow_tailscale_bind=cfg.allow_tailscale_bind,
        token_file=cfg.token_file,
        token_env_var=cfg.token_env_var,
        default_preset=cfg.default_preset,
        audit_ledger_path=cfg.audit_ledger_path,
        control_settings_path=cfg.control_settings_path,
        mirrors_root=cfg.mirrors_root,
        proposals_dir=resolve_proposals_dir(),
        airlock_mode=cfg.airlock_mode,
    )
    resolved_ledger = ledger or build_default_audit_ledger(
        cfg, path=resolved_proxy_cfg.audit_ledger_path
    )
    existing_guard = (
        availability.spend_guard
        if (availability is not None and availability.spend_guard is not None)
        else (
            getattr(router, "_default_spend_guard", None)
            if router is not None
            else None
        )
    )
    guard = existing_guard if existing_guard is not None else build_default_spend_guard(cfg)
    resolved_router = router or build_default_router(cfg, spend_guard=guard)
    resolved_availability = availability or build_default_availability(cfg, spend_guard=guard)
    resolved_dispatcher = dispatcher or build_default_dispatcher(cfg)
    resolved_strict_provider = (
        strict_excluded_files_provider
        if strict_excluded_files_provider is not None
        else build_mirror_strict_excluded_provider(cfg.mirrors_root)
    )
    resolved_mirror_provider = (
        mirror_status_provider
        if mirror_status_provider is not None
        else build_mirror_status_provider(cfg.mirrors_root)
    )
    return PrivacyProxyServer(
        resolved_proxy_cfg,
        router=resolved_router,
        availability=resolved_availability,
        dispatcher=resolved_dispatcher,
        ledger=resolved_ledger,
        strict_excluded_files_provider=resolved_strict_provider,
        mirror_status_provider=resolved_mirror_provider,
        mirrors_root=resolved_proxy_cfg.mirrors_root or cfg.mirrors_root,
        proposals_dir=resolved_proxy_cfg.proposals_dir or resolve_proposals_dir(),
        browser_driver_available=lambda: discover_local_browser_driver().available,
    )


def _read_bounded_regular_file(
    path: Path,
    *,
    max_bytes: int = MAX_TABULAR_FILE_BYTES,
    label: str = "data file",
) -> bytes:
    """Safely open and read a regular non-symlink file with a hard byte ceiling."""
    try:
        parent_fd, leaf_name = open_parent_dir_nofollow(
            path,
            create_missing=False,
            error_cls=ContractValidationError,
            label=label,
        )
    except FileNotFoundError as exc:
        raise ContractValidationError(f"Data file not found: {path}") from exc
    try:
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(leaf_name, flags, dir_fd=parent_fd)
        except FileNotFoundError as exc:
            raise ContractValidationError(f"Data file not found: {path}") from exc
        except OSError as exc:
            raise ContractValidationError(f"Refusing to open {label} {path}: {exc}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ContractValidationError(f"Data path is not a regular file: {path}")
            if st.st_size > max_bytes:
                raise ContractValidationError(
                    f"Data file {path} exceeds maximum allowed size of {max_bytes} bytes."
                )
            chunks: list[bytes] = []
            total = 0
            limit = max_bytes + 1
            while total < limit:
                chunk = os.read(fd, min(65536, limit - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total > max_bytes:
                raise ContractValidationError(
                    f"Data file {path} exceeds maximum allowed size of {max_bytes} bytes."
                )
            return b"".join(chunks)
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)


def _load_tabular_data(
    path: Path,
    *,
    max_bytes: int = MAX_TABULAR_FILE_BYTES,
    max_rows: int = MAX_TABULAR_ROWS,
) -> dict[str, list[dict[str, Any]]]:
    """Load local `.csv`, `.json`, or `.xlsx` rows via hardened `load_tabular_bytes`."""
    raw_bytes = _read_bounded_regular_file(path, max_bytes=max_bytes, label="tabular data file")
    return load_tabular_bytes(
        raw_bytes,
        path.name,
        max_bytes=max_bytes,
        max_rows=max_rows,
    )


def _write_airlock_vault_json(
    path: Path,
    *,
    mode: AirlockMode,
    mask_to_real: Mapping[str, str],
) -> Path:
    """Atomically write a strict `0600` local `airlock_vault.v1` JSON map, refusing symlinks."""
    target = path.expanduser()
    parent_fd, target_name = open_parent_dir_nofollow(
        target,
        create_missing=True,
        error_cls=ContractValidationError,
        label="airlock vault file",
    )
    try:
        try:
            existing_st = os.lstat(target_name, dir_fd=parent_fd)
        except FileNotFoundError:
            existing_st = None
        if existing_st is not None:
            if stat.S_ISLNK(existing_st.st_mode):
                raise ContractValidationError(f"Refusing symlink airlock vault target: {target}")
            if not stat.S_ISREG(existing_st.st_mode):
                raise ContractValidationError(f"Airlock vault target is not a regular file: {target}")

        payload = {
            "schema": VAULT_SCHEMA_VERSION,
            "mode": mode,
            "mask_to_real": dict(mask_to_real),
        }
        blob = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

        tmp_name = f".{target_name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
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
                    raise OSError("short write while persisting airlock vault")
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
        os.replace(tmp_name, target_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        return target
    finally:
        os.close(parent_fd)


def _load_airlock_vault_json(
    path: Path,
    *,
    max_bytes: int = MAX_VAULT_FILE_BYTES,
) -> dict[str, Any]:
    """Safely open and validate a strict `0600` local `airlock_vault.v1` JSON map."""
    try:
        parent_fd, leaf_name = open_parent_dir_nofollow(
            path,
            create_missing=False,
            error_cls=ContractValidationError,
            label="airlock vault file",
        )
    except FileNotFoundError as exc:
        raise ContractValidationError(f"Airlock vault file not found: {path}") from exc
    try:
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(leaf_name, flags, dir_fd=parent_fd)
        except FileNotFoundError as exc:
            raise ContractValidationError(f"Airlock vault file not found: {path}") from exc
        except OSError as exc:
            raise ContractValidationError(f"Refusing to open airlock vault file {path}: {exc}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ContractValidationError(f"Airlock vault path is not a regular file: {path}")
            mode = stat.S_IMODE(st.st_mode)
            if (mode & 0o077) != 0:
                raise ContractValidationError(
                    f"Refusing insecure airlock vault permissions ({oct(mode)}); "
                    f"must be 0600 with zero group/world access."
                )
            if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
                raise ContractValidationError(
                    f"Refusing airlock vault file not owned by current user: {path}"
                )
            if st.st_size > max_bytes:
                raise ContractValidationError(
                    f"Airlock vault file {path} exceeds maximum allowed size of {max_bytes} bytes."
                )
            chunks: list[bytes] = []
            total = 0
            limit = max_bytes + 1
            while total < limit:
                chunk = os.read(fd, min(65536, limit - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total > max_bytes:
                raise ContractValidationError(
                    f"Airlock vault file {path} exceeds maximum allowed size of {max_bytes} bytes."
                )
            raw_bytes = b"".join(chunks)
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)

    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ContractValidationError(f"Invalid airlock vault JSON in {path}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ContractValidationError("Airlock vault file must contain a JSON object.")
    schema = parsed.get("schema")
    if schema != VAULT_SCHEMA_VERSION:
        raise ContractValidationError(
            f"Unsupported airlock vault schema {schema!r} (expected {VAULT_SCHEMA_VERSION!r})."
        )
    vault_mode = parsed.get("mode")
    if vault_mode != "typed_token":
        raise ContractValidationError(
            f"Unsupported airlock vault mode {vault_mode!r}; only 'typed_token' is supported."
        )
    raw_map = parsed.get("mask_to_real")
    if not isinstance(raw_map, dict):
        raise ContractValidationError("Airlock vault field 'mask_to_real' must be a JSON object.")
    if len(raw_map) > MAX_VAULT_ENTRIES:
        raise ContractValidationError(
            f"Airlock vault exceeds maximum entry limit ({MAX_VAULT_ENTRIES})."
        )
    clean_map: dict[str, str] = {}
    for k, v in raw_map.items():
        if not isinstance(k, str) or not k or not isinstance(v, str) or not v:
            raise ContractValidationError("Airlock vault 'mask_to_real' entries must be non-empty strings.")
        if _HARD_REDACTED_MARKER_RE.fullmatch(k.strip()):
            raise ContractValidationError(
                f"Refusing tampered airlock vault containing hard-redacted marker key {k!r}."
            )
        clean_map[k] = v
    return {
        "schema": schema,
        "mode": vault_mode,
        "mask_to_real": clean_map,
    }


def restore_airlock_text(text: str, mask_to_real: Mapping[str, str]) -> tuple[str, int]:
    """Restore Airlock typed tokens in a single longest-token-first pass (no cascade replace)."""
    if not text or not mask_to_real:
        return text, 0
    sorted_keys = sorted(
        (k for k in mask_to_real.keys() if k and not _HARD_REDACTED_MARKER_RE.fullmatch(k.strip())),
        key=len,
        reverse=True,
    )
    if not sorted_keys:
        return text, 0
    parts: list[str] = []
    for k in sorted_keys:
        esc = re.escape(k)
        if not (k.startswith("<<") and k.endswith(">>")):
            left = r"(?<!\w)" if (k[0].isalnum() or k[0] == "_") else ""
            right = r"(?!\w)" if (k[-1].isalnum() or k[-1] == "_") else ""
            esc = f"{left}{esc}{right}"
        parts.append(esc)
    pattern = re.compile("|".join(parts))
    replaced_count = 0

    def _repl(match: re.Match[str]) -> str:
        nonlocal replaced_count
        replaced_count += 1
        return mask_to_real[match.group(0)]

    return pattern.sub(_repl, text), replaced_count


def _read_bounded_stdin(*, max_bytes: int = MAX_CLI_INPUT_BYTES) -> str:
    chunks: list[str] = []
    total_bytes = 0
    while True:
        remaining = (max_bytes + 1) - total_bytes
        if remaining <= 0:
            break
        piece = sys.stdin.read(min(65536, remaining))
        if not piece:
            break
        total_bytes += len(piece.encode("utf-8"))
        if total_bytes > max_bytes:
            raise ContractValidationError(
                f"Standard input exceeds maximum allowed size of {max_bytes} bytes."
            )
        chunks.append(piece)
    return "".join(chunks)


def _read_text_input(
    inline: str | None,
    use_stdin: bool,
    *,
    flag_name: str,
    max_bytes: int = MAX_CLI_INPUT_BYTES,
) -> str:
    if inline is not None and use_stdin:
        raise ContractValidationError(f"Pass either {flag_name} or --stdin, not both.")
    if use_stdin:
        raw = _read_bounded_stdin(max_bytes=max_bytes)
    elif inline is not None:
        if len(inline.encode("utf-8")) > max_bytes:
            raise ContractValidationError(
                f"Input for {flag_name} exceeds maximum allowed size of {max_bytes} bytes."
            )
        raw = inline
    else:
        raise ContractValidationError(f"Missing required input: pass {flag_name} or --stdin.")
    if not raw.strip():
        raise ContractValidationError("Input text must be non-empty.")
    return raw


def get_vault_index_stats(db_path: Path, *, embed_dim: int = DEFAULT_EMBED_DIM) -> dict[str, Any]:
    """Return metadata-only statistics for a local SQLite vault index (zero raw text/filenames)."""
    ensure_safe_db_path(db_path, must_exist=False)

    breakdown: dict[str, int] = {
        SensitivityLevel.LOW.value: 0,
        SensitivityLevel.MEDIUM.value: 0,
        SensitivityLevel.HIGH.value: 0,
        SensitivityLevel.STRICT.value: 0,
    }
    if not db_path.exists():
        return {
            "exists": False,
            "db_path": str(db_path),
            "db_size_bytes": 0,
            "schema_version": "",
            "index_version": 0,
            "documents": 0,
            "chunks": 0,
            "chunks_embedded": 0,
            "links": 0,
            "sensitivity_breakdown": breakdown,
        }

    st = os.lstat(db_path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise VaultSecurityError(f"Vault index DB is not a regular non-symlink file: {db_path}")

    db_size_bytes = int(st.st_size)
    wal_path = Path(f"{db_path}-wal")
    try:
        wal_st = os.lstat(wal_path)
        if not stat.S_ISLNK(wal_st.st_mode) and stat.S_ISREG(wal_st.st_mode):
            db_size_bytes += int(wal_st.st_size)
    except FileNotFoundError:
        pass

    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA query_only=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        tables = {
            str(r[0])
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        schema_version = ""
        index_version = 0
        if "meta" in tables:
            meta_rows = dict(conn.execute("SELECT key, value FROM meta").fetchall())
            schema_version = str(meta_rows.get("schema_version", ""))
            raw_ver = str(meta_rows.get("index_version", "0"))
            index_version = int(raw_ver) if raw_ver.isdigit() else 0

        documents = (
            int(conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0])
            if "documents" in tables
            else 0
        )
        chunks = (
            int(conn.execute("SELECT COUNT(*) FROM chunks").fetchone()[0])
            if "chunks" in tables
            else 0
        )
        chunks_embedded = (
            int(
                conn.execute(
                    "SELECT COUNT(*) FROM chunks WHERE embedding_blob IS NOT NULL AND embed_dim = ?",
                    (embed_dim,),
                ).fetchone()[0]
            )
            if "chunks" in tables
            else 0
        )
        links = (
            int(conn.execute("SELECT COUNT(*) FROM links").fetchone()[0])
            if "links" in tables
            else 0
        )
        if "documents" in tables:
            for level, cnt in conn.execute(
                "SELECT sensitivity, COUNT(*) FROM documents GROUP BY sensitivity"
            ).fetchall():
                key = str(level).strip().lower()
                breakdown[key] = int(cnt)
    finally:
        conn.close()

    return {
        "exists": True,
        "db_path": str(db_path),
        "db_size_bytes": db_size_bytes,
        "schema_version": schema_version,
        "index_version": index_version,
        "documents": documents,
        "chunks": chunks,
        "chunks_embedded": chunks_embedded,
        "links": links,
        "sensitivity_breakdown": breakdown,
    }


def register_v2_subparsers(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    """Attach v2 privacy gateway subcommands to a parent `argparse` subparsers group."""
    r = sub.add_parser(
        "route",
        help="Dry-run local privacy tier routing with zero network calls.",
    )
    r.add_argument("--q", default=None, help="Question or prompt text to classify and route.")
    r.add_argument("--stdin", action="store_true", help="Read prompt text from stdin.")
    r.add_argument(
        "--preset",
        default=Preset.AUTO.value,
        choices=VALID_PRESETS,
        help="Routing preset (default: auto).",
    )
    r.add_argument(
        "--sensitivity",
        default=None,
        choices=("low", "medium", "high", "strict"),
        help="Optional explicit sensitivity hint (strict secrets cannot be downgraded).",
    )
    r.add_argument(
        "--structured",
        action="store_true",
        help="Indicate structured tabular/declarative task shape (eligible for Tier 0).",
    )
    r.add_argument("--json", action="store_true", help="Output JSON instead of plain text.")

    a = sub.add_parser(
        "airlock",
        help="Run local Airlock masking (with optional 0600 vault export and round-trip check; 0 network calls).",
    )
    a.add_argument("--text", default=None, help="Input text to mask locally.")
    a.add_argument("--stdin", action="store_true", help="Read input text from stdin.")
    a.add_argument(
        "--mode",
        default=None,
        choices=("typed_token",),
        help="Airlock masking mode (typed_token only).",
    )
    a.add_argument("--domain", default=None, help="Optional domain hint (e.g. clinical, legal).")
    a.add_argument(
        "--vault-out",
        default=None,
        help="Optional local path to save the 0600 airlock_vault.v1 JSON map for later `restore`.",
    )
    a.add_argument(
        "--show-roundtrip",
        action="store_true",
        help="Locally verify and display round-trip re-hydration output.",
    )
    a.add_argument("--json", action="store_true", help="Output JSON instead of plain text.")

    rs = sub.add_parser(
        "restore",
        help="Locally restore Airlock typed tokens using a 0600 local vault JSON (0 network calls).",
    )
    rs.add_argument("--vault", required=True, help="Path to local 0600 airlock_vault.v1 JSON file.")
    rs.add_argument(
        "--text",
        default=None,
        help="Text containing Airlock tokens to restore locally (pass '-' to read from stdin).",
    )
    rs.add_argument(
        "--file",
        dest="input_file",
        default=None,
        help="Path to a local regular text file whose Airlock tokens should be restored.",
    )
    rs.add_argument("--json", action="store_true", help="Output JSON instead of plain restored text.")

    se = sub.add_parser(
        "schema-exec",
        help="Run Tier 0 local schema extraction (.csv/.json/.xlsx) and optional restricted read-only SQLite query.",
    )
    se.add_argument("--data", required=True, help="Path to local CSV, JSON, or XLSX data file.")
    se.add_argument(
        "--task",
        default="Analyze structured table data locally",
        help="Natural-language task description to scrub alongside schema.",
    )
    se.add_argument("--sql", default=None, help="Optional read-only SQLite SELECT query to run locally.")
    se.add_argument("--max-rows", type=int, default=100, help="Maximum result rows (default: 100).")
    se.add_argument(
        "--no-alias-columns",
        action="store_true",
        help="Disable col_M column name aliasing (overrides schema_exec_alias_columns).",
    )
    se.add_argument(
        "--settings-path",
        default=None,
        help="Optional Control Center JSON path to read schema_exec_alias_columns from.",
    )
    se.add_argument("--json", action="store_true", help="Output JSON instead of plain text.")

    sv = sub.add_parser(
        "serve",
        help="Run (or validate with --check-only) the local OpenAI/Anthropic privacy proxy server.",
    )
    sv.add_argument("--host", default=None, help="Bind host (defaults to AI_PRIVACY_KIT_PROXY_HOST or 127.0.0.1).")
    sv.add_argument("--port", type=int, default=None, help="Bind port (defaults to AI_PRIVACY_KIT_PROXY_PORT or 8787).")
    sv.add_argument(
        "--preset",
        default=None,
        choices=VALID_PRESETS,
        help="Default privacy preset (defaults to AI_PRIVACY_KIT_DEFAULT_PRESET or auto).",
    )
    sv.add_argument(
        "--allow-tailscale",
        action="store_true",
        help="Opt in to Tailscale CGNAT bind (requires 0600 --token-file or --token-env).",
    )
    sv.add_argument("--token-file", default=None, help="Path to 0600 bearer token file.")
    sv.add_argument("--token-env", default=None, help="Environment variable holding bearer token.")
    sv.add_argument("--audit-log", default=None, help="Path to 0600 JSONL audit ledger.")
    sv.add_argument(
        "--settings-path",
        default=None,
        help=(
            "Path to 0600 Control Center JSON (pass ':memory:' for ephemeral in-memory settings; "
            "defaults to AI_PRIVACY_KIT_CONTROL_SETTINGS_PATH or ~/.local/state/ai-privacy-kit/control-center.json)."
        ),
    )
    sv.add_argument(
        "--mirrors-root",
        default=None,
        help="Base directory for onboarded masked mirrors (defaults to AI_PRIVACY_KIT_MIRRORS_ROOT or ~/.local/state/ai-privacy-kit/mirrors).",
    )
    sv.add_argument(
        "--airlock-mode",
        default=None,
        choices=("typed_token",),
        help="Airlock masking mode for Tier 3A (typed_token only).",
    )
    sv.add_argument(
        "--check-only",
        action="store_true",
        help="Validate bind/auth/config and print startup summary without starting the server.",
    )
    sv.add_argument("--json", action="store_true", help="Output startup summary as JSON.")

    au = sub.add_parser(
        "audit",
        help="Inspect recent metadata-only gateway_audit.v2 ledger records and summary stats.",
    )
    au.add_argument("--limit", type=int, default=20, help="Maximum recent entries (default: 20).")
    au.add_argument("--ledger", default=None, help="Optional explicit audit JSONL ledger path.")
    au.add_argument("--json", action="store_true", help="Output JSON instead of plain text.")

    db = sub.add_parser(
        "dashboard",
        help="Export or inspect the Privacy Shield Analytics & Blocked-Egress HTML dashboard.",
    )
    db.add_argument("--ledger", default=None, help="Optional explicit audit JSONL ledger path.")
    db.add_argument("--limit", type=int, default=2000, help="Maximum audit entries to include (default: 2000).")
    db.add_argument("--out", "--html", dest="out", default=None, help="Write self-contained HTML dashboard to PATH.")
    db.add_argument("--demo", action="store_true", help="Render with 100%% synthetic demo data instead of local ledger.")
    db.add_argument("--json", action="store_true", help="Output dashboard analytics JSON.")

    b = sub.add_parser(
        "bench",
        help="Run the synthetic Adversarial Privacy & Utility Benchmark harness.",
    )
    b.add_argument("--mock", action="store_true", help="Run fully offline deterministic mock mode.")
    b.add_argument(
        "--pipelines",
        action="append",
        default=None,
        help="Comma-separated or repeatable pipeline names (or 'all').",
    )
    b.add_argument("--domains", action="append", default=None, help="Optional domain filter.")
    b.add_argument("--scenarios", action="append", default=None, help="Optional scenario ID filter.")
    b.add_argument("--live-base-url", default=None, help="Optional live OpenAI-compatible base URL.")
    b.add_argument("--live-model", default=None, help="Optional live model ID.")
    b.add_argument("--json-out", default=None, help="Path to write JSON scorecard.")
    b.add_argument("--md-out", default=None, help="Path to write Markdown scorecard.")
    b.add_argument("--json", action="store_true", help="Print JSON scorecard to stdout.")
    b.add_argument("--list-pipelines", action="store_true", help="List available pipelines.")
    b.add_argument("--list-scenarios", action="store_true", help="List available scenarios.")

    at = sub.add_parser(
        "atlas",
        help="Verify or export the interactive Architecture & Component Atlas.",
    )
    at.add_argument("--check", action="store_true", help="Verify 100%% live module catalog coverage.")
    at.add_argument("--export", "--out", dest="export", default=None, help="Export self-contained HTML Atlas to PATH.")
    at.add_argument("--json", dest="json_out", default=None, help="Export Atlas JSON snapshot to PATH.")

    vi = sub.add_parser(
        "vault-index",
        help="Incrementally sync or inspect metadata-only stats for a local Markdown/file vault index.",
    )
    vi.add_argument(
        "--root",
        action="append",
        default=None,
        help="Local vault directory to index (repeatable; required for sync).",
    )
    vi.add_argument(
        "--db",
        default=None,
        help="SQLite index DB path (defaults to AI_PRIVACY_KIT_VAULT_DB or ~/.local/state/ai-privacy-kit/vault.sqlite3).",
    )
    vi.add_argument("--sync", action="store_true", help="Incrementally sync vault files.")
    vi.add_argument("--stats", action="store_true", help="Print metadata-only index statistics.")
    vi.add_argument("--no-embed", action="store_true", help="Skip local embeddings during sync.")
    vi.add_argument("--embed-url", default=None, help="Optional local OpenAI-compatible embedding base URL.")
    vi.add_argument("--embed-model", default=None, help="Optional local embedding model ID.")
    vi.add_argument("--embed-dim", type=int, default=None, help="Optional Matryoshka embedding dimension (default: 256).")
    vi.add_argument("--json", action="store_true", help="Output JSON instead of plain text.")

    vs = sub.add_parser(
        "vault-search",
        help="Run tiered local hybrid retrieval (FTS5 + graph -> embeddings -> reranker) over a local vault index.",
    )
    vs.add_argument("query", help="Search query text.")
    vs.add_argument(
        "--db",
        default=None,
        help="SQLite index DB path (defaults to AI_PRIVACY_KIT_VAULT_DB or ~/.local/state/ai-privacy-kit/vault.sqlite3).",
    )
    vs.add_argument("--top-k", type=int, default=6, help="Maximum ranked chunks to return (default: 6).")
    vs.add_argument("--folder", default=None, help="Optional relative folder prefix filter.")
    vs.add_argument("--no-embed", action="store_true", help="Disable Tier 1 dense vector recall.")
    vs.add_argument("--no-rerank", action="store_true", help="Disable Tier 2 cross-encoder reranking.")
    vs.add_argument("--embed-url", default=None, help="Optional local OpenAI-compatible embedding base URL.")
    vs.add_argument("--embed-model", default=None, help="Optional local embedding model ID.")
    vs.add_argument("--embed-dim", type=int, default=None, help="Optional embedding dimension (default: 256).")
    vs.add_argument("--rerank-url", default=None, help="Optional local cross-encoder reranker base URL.")
    vs.add_argument("--rerank-model", default=None, help="Optional local cross-encoder reranker model ID.")
    vs.add_argument("--json", action="store_true", help="Output JSON instead of plain text.")

    mir = sub.add_parser(
        "mirror",
        help="Persistent per-project Masked Sandbox Mirror (onboard, list, sync, status, diff, apply, encrypt, sandbox).",
    )
    mir_sub = mir.add_subparsers(dest="mirror_action", required=True)
    for act_name, act_help in (
        ("onboard", "Standard one-step onboarding for any local repo or Obsidian vault (auto-profile + sync + Seatbelt check)."),
        ("list", "List all onboarded masked mirrors in the local project registry."),
        ("sync", "Incrementally sync real workspace into its masked mirror."),
        ("status", "Show metadata-only masked mirror health and pending diffs."),
        ("diff", "Inspect un-masked Mirror -> Real diffs and conflict checks."),
        ("apply", "Un-mask, reconcile, and apply approved mirror edits back to real files."),
        ("encrypt", "Enable, disable, or inspect AES-256-GCM encryption at rest for project pseudonym maps."),
        ("sandbox", "Run a command inside macOS Seatbelt locked strictly to the masked mirror."),
        ("ask", "Run the multi-turn OS-sandboxed MaskedSandboxAgent against an onboarded mirror."),
    ):
        mp = mir_sub.add_parser(act_name, help=act_help)
        mp.add_argument(
            "--mirrors-root",
            default=None,
            help="Base directory for masked mirrors (default: ~/.local/state/ai-privacy-kit/mirrors).",
        )
        mp.add_argument(
            "--settings-path",
            default=None,
            help=(
                "Path to 0600 Control Center JSON (pass ':memory:' for ephemeral defaults; "
                "defaults to AI_PRIVACY_KIT_CONTROL_SETTINGS_PATH or ~/.local/state/ai-privacy-kit/control-center.json)."
            ),
        )
        if act_name == "onboard":
            mp.add_argument("target_path", help="Path to local repo or Obsidian vault to onboard.")
            mp.add_argument("--project-id", "--project", dest="project_id", default=None, help="Optional project ID.")
            mp.add_argument("--profile", choices=("auto", "vault", "code"), default="auto", help="Mirror profile (default: auto-detect).")
            mp.add_argument("--strip", action="append", default=[], help="Custom never-send term to permanently strip (repeatable).")
            mp.add_argument("--include-strict", action="store_true", help="Include strict notes (default: excluded).")
            mp.add_argument("--no-verify-sandbox", action="store_true", help="Skip live OS Seatbelt verification probe.")
            mp.add_argument("--no-seed", action="store_true", help="Disable automatic local entity seeding from git history and markdown files.")
            mp.add_argument(
                "--key-dir",
                default=None,
                help="Optional separated 0700 directory for KeyFileKeyStore on headless servers.",
            )
        elif act_name != "list":
            mp.add_argument("--project-id", "--project", dest="project_id", default=None, help="Registered project ID.")
            mp.add_argument("--source-root", "--source", dest="source_root", default=None, help="Source workspace folder (optional if already onboarded).")
            mp.add_argument("--profile", choices=("vault", "code"), default="code", help="Mirror profile (default: code).")
            mp.add_argument("--include-strict", action="store_true", help="Include strict notes (default: excluded).")
            if act_name == "sync":
                mp.add_argument("--all", action="store_true", help="Incrementally sync all onboarded projects.")
                mp.add_argument("--force", action="store_true", help="Force full re-mask of every file.")
                mp.add_argument("--no-seed", action="store_true", help="Disable automatic local entity seeding from git history and markdown files.")
            if act_name in ("sync", "diff", "apply", "encrypt"):
                mp.add_argument(
                    "--key-dir",
                    default=None,
                    help="Optional separated 0700 directory for KeyFileKeyStore on headless servers.",
                )
            if act_name == "encrypt":
                mp.add_argument("--all", action="store_true", help="Operate on all onboarded projects.")
                enc_mode = mp.add_mutually_exclusive_group()
                enc_mode.add_argument("--enable", action="store_true", help="Atomically encrypt pseudonym_map.json -> pseudonym_map.enc.")
                enc_mode.add_argument("--disable", action="store_true", help="Atomically decrypt pseudonym_map.enc -> pseudonym_map.json.")
                enc_mode.add_argument("--status", action="store_true", help="Inspect encryption status via mirror_manifest.json without decrypting.")
                mp.add_argument("--delete-key", action="store_true", help="When used with --disable, also delete the wrapping key from the keystore.")
            if act_name == "apply":
                mp.add_argument("--dry-run", action="store_true", help="Preview changes without modifying real files.")
                mp.add_argument("--force-conflicts", action="store_true", help="Overwrite 3-way conflicting files.")
            if act_name == "sandbox":
                mp.add_argument("--no-network", action="store_true", help="Deny network inside Seatbelt sandbox.")
                mp.add_argument("cmd", nargs=argparse.REMAINDER, help="Command to execute inside masked sandbox.")
            if act_name == "ask":
                mp.add_argument("prompt", help="Question or task for MaskedSandboxAgent.")
                mp.add_argument("--allow-edits", action="store_true", help="Allow proposed edits inside the masked mirror (staged as a reviewable proposal).")
                mp.add_argument("--max-turns", type=int, default=None, help="Max multi-turn tool steps (defaults to persisted Control Center setting or 8).")
                mp.add_argument("--no-web-search", action="store_true", help="Disable privacy-stripped public web search.")
                mp.add_argument("--preset", choices=("auto", "local", "safe-frontier"), default=None)
                mp.add_argument(
                    "--proposals-dir",
                    default=None,
                    help="Directory for staged proposals (defaults to AI_PRIVACY_KIT_PROPOSALS_DIR or ~/.local/state/ai-privacy-kit/staged-proposals).",
                )
        mp.add_argument("--json", action="store_true", help="Output JSON.")

    ini = sub.add_parser(
        "init",
        help="Interactive (or --non-interactive) friend onboarding wizard: detects local LLM/browser, writes 0600 settings, prints MCP configs.",
    )
    ini.add_argument("--non-interactive", action="store_true", help="Skip interactive TTY prompts and use flags/defaults.")
    ini.add_argument("--yes", "-y", action="store_true", help="Accept detected defaults without interactive prompts.")
    ini.add_argument(
        "--engine",
        choices=VALID_DEFAULT_ENGINES,
        default=None,
        help="Default AI engine (frontier_masked, tee_or_zdr, local_only; default: frontier_masked).",
    )
    ini.add_argument(
        "--private-files-mode",
        choices=VALID_PRIVATE_FILES_MODES,
        default=None,
        help="Where private/sensitive files run (local_only or tee_or_zdr; default: local_only).",
    )
    mask_grp = ini.add_mutually_exclusive_group()
    mask_grp.add_argument(
        "--mask-third-party-details",
        dest="mask_third_party_details",
        action="store_true",
        default=None,
        help="Mask third-party names, orgs, emails, phones, and locations (default: true).",
    )
    mask_grp.add_argument(
        "--no-mask-third-party-details",
        dest="mask_third_party_details",
        action="store_false",
        help="Leave third-party names/orgs/emails/phones/locations plain (Hard Safety Floor still strips secrets/IDs).",
    )
    ini.add_argument(
        "--preset",
        choices=("balanced", "maximum_privacy", "lockdown"),
        default=None,
        help="Legacy shortcut (balanced or maximum_privacy/lockdown); prefer --engine / --private-files-mode.",
    )
    ini.add_argument("--local-llm-url", default=None, help="Explicit loopback/Tailscale local OpenAI-compatible LLM base URL.")
    ini.add_argument("--local-model", default=None, help="Explicit local chat model ID.")
    ini.add_argument(
        "--settings-path",
        default=None,
        help="Path to 0600 Control Center JSON (defaults to ~/.local/state/ai-privacy-kit/control-center.json).",
    )
    ini.add_argument(
        "--mirrors-root",
        default=None,
        help="Base directory for onboarded masked mirrors (defaults to ~/.local/state/ai-privacy-kit/mirrors).",
    )
    ini.add_argument(
        "--proposals-dir",
        default=None,
        help="Directory for staged edit proposals (defaults to ~/.local/state/ai-privacy-kit/staged-proposals).",
    )
    ini.add_argument(
        "--onboard",
        action="append",
        default=[],
        metavar="DIR",
        help="Local repository or vault directory to onboard into a masked mirror (repeatable).",
    )
    ini.add_argument(
        "--no-verify-sandbox",
        action="store_true",
        help="Skip live OS Seatbelt verification probe when onboarding mirrors.",
    )
    ini.add_argument(
        "--key-dir",
        default=None,
        help="Optional separated 0700 directory for KeyFileKeyStore on headless servers.",
    )
    ini.add_argument(
        "--write-launchagent",
        nargs="?",
        const="",
        default=None,
        metavar="PATH",
        help=(
            "Write a 0600 macOS LaunchAgent plist for `serve --port 8787` "
            "(defaults to ~/Library/LaunchAgents/com.ai-privacy-kit.gateway.plist; never runs launchctl)."
        ),
    )
    ini.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing control-center.json settings instead of preserving them.",
    )
    ini.add_argument("--json", action="store_true", help="Output onboarding summary as JSON.")

    mcp_p = sub.add_parser(
        "mcp",
        help="Run the portable stdlib-only Privacy MCP JSON-RPC 2.0 server over stdio.",
    )
    mcp_p.add_argument(
        "--settings-path",
        default=None,
        help="Path to 0600 Control Center JSON (or ':memory:' for ephemeral defaults).",
    )
    mcp_p.add_argument(
        "--mirrors-root",
        default=None,
        help="Base directory for onboarded masked mirrors.",
    )
    mcp_p.add_argument(
        "--proposals-dir",
        default=None,
        help="Directory for staged edit proposals.",
    )
    mcp_p.add_argument(
        "--audit-log-path",
        "--audit-log",
        dest="audit_log_path",
        default=None,
        help="Path to 0600 audit ledger JSONL (its parent directory is added to sandbox deny paths).",
    )
    mcp_p.add_argument(
        "--allow-edits",
        action="store_true",
        help="Enable non-read-only sandbox execution tools when also permitted by Control Center settings.",
    )
    mcp_p.add_argument(
        "--project-id",
        "--project",
        dest="project_id",
        action="append",
        default=None,
        help="Mount only the specified onboarded mirror project ID(s) (repeatable; defaults to all onboarded projects).",
    )

    prop = sub.add_parser(
        "proposals",
        help="Inspect, review, apply, or reject staged masked-mirror edit proposals.",
    )
    prop_sub = prop.add_subparsers(dest="proposals_action", required=True)
    for pact_name, pact_help in (
        ("list", "List active staged edit proposals."),
        ("show", "Show unmasked diffs, file modes, and conflict status for a staged proposal."),
        ("apply", "Run optional local reconciler review and apply a staged proposal back to real files."),
        ("reject", "Delete a staged proposal without modifying real files."),
    ):
        pp = prop_sub.add_parser(pact_name, help=pact_help)
        pp.add_argument(
            "--proposals-dir",
            default=None,
            help="Directory for staged proposals (defaults to AI_PRIVACY_KIT_PROPOSALS_DIR or ~/.local/state/ai-privacy-kit/staged-proposals).",
        )
        pp.add_argument(
            "--mirrors-root",
            default=None,
            help="Base directory for onboarded masked mirrors.",
        )
        pp.add_argument(
            "--settings-path",
            default=None,
            help="Path to 0600 Control Center JSON (or ':memory:' for ephemeral defaults).",
        )
        if pact_name in ("show", "apply", "reject"):
            pp.add_argument("proposal_id", help="Staged proposal ID (e.g. prop_xxxxxxxx).")
        if pact_name == "apply":
            pp.add_argument(
                "--force",
                action="store_true",
                help="Override local reconciler blockers and 3-way file conflicts (never overrides STRICT exclusions).",
            )
            pp.add_argument(
                "--no-review",
                action="store_true",
                help="Skip the local LLM reconciler review step.",
            )
        pp.add_argument("--json", action="store_true", help="Output JSON.")

    vis = sub.add_parser(
        "vision",
        help="Read a local image via local Vision LLM or offline OCR and Airlock-mask extracted text.",
    )
    vis.add_argument("image_path", help="Local image path (.png/.jpg/.webp/.gif/.heic).")
    vis.add_argument("--policy", choices=("local_only", "ask", "strict", "balanced", "permissive"), default="ask")
    vis.add_argument("--vision-url", default=None, help="Optional local OpenAI-compatible vision base URL.")
    vis.add_argument("--vision-model", default="local-vision", help="Local vision model ID.")
    vis.add_argument("--no-ocr", action="store_true", help="Disable offline tesseract OCR fallback.")
    vis.add_argument("--prompt", default=None, help="Optional extraction prompt.")
    vis.add_argument("--json", action="store_true", help="Output metadata-only JSON.")

    srch = sub.add_parser(
        "search",
        help="Strip private context from a prompt into a minimal public web search query and optionally execute.",
    )
    srch.add_argument("query", help="Raw question or search prompt.")
    srch.add_argument("--policy", choices=("off", "confirm_first", "auto_minimize"), default="auto_minimize")
    srch.add_argument("--backend", choices=("duckduckgo", "brave", "searxng"), default="duckduckgo")
    srch.add_argument("--searxng-url", default=None, help="Optional self-hosted SearXNG base URL.")
    srch.add_argument("--minimize-only", action="store_true", help="Only preview minimized query (0 network calls).")
    srch.add_argument("--approved", action="store_true", help="Approve execution under confirm_first.")
    srch.add_argument("--json", action="store_true", help="Output JSON.")

    sd = sub.add_parser(
        "seed",
        help="Deterministically seed local person and organization names from git, markdown, SQLite, or contacts.",
    )
    sd.add_argument(
        "--source",
        action="append",
        default=None,
        help="Local repository or Markdown/Obsidian directory to auto-detect and seed (repeatable).",
    )
    sd.add_argument(
        "--sqlite",
        action="append",
        default=None,
        help="Read-only local SQLite database file to seed (repeatable).",
    )
    sd.add_argument(
        "--contacts",
        action="append",
        default=None,
        help="Local contacts file (.vcf, .vcard, or .csv) to seed (repeatable).",
    )
    sd.add_argument(
        "--state-dir",
        default=None,
        help="Optional 0700 directory to load/persist 0600 seeded_entities.json state.",
    )
    sd.add_argument(
        "--stats",
        action="store_true",
        help="Include metadata-only per-source extraction stats and fingerprints.",
    )
    sd.add_argument("--json", action="store_true", help="Output JSON.")
    sd.add_argument(
        "--show-local",
        action="store_true",
        help="Explicitly print local seeded person/org names (never printed by default).",
    )

    cfg_p = sub.add_parser(
        "config",
        help="Inspect, validate, and update persisted Control Center privacy settings from the CLI.",
    )
    cfg_p.add_argument(
        "--settings-path",
        default=None,
        help="Path to 0600 Control Center JSON (defaults to AI_PRIVACY_KIT_CONTROL_SETTINGS_PATH or ~/.local/state/ai-privacy-kit/control-center.json).",
    )
    cfg_p.add_argument("--json", action="store_true", default=False, help="Output machine-readable JSON.")
    cfg_sub = cfg_p.add_subparsers(dest="config_action", required=True)

    def _add_cfg_common_flags(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--settings-path",
            default=argparse.SUPPRESS,
            help="Path to 0600 Control Center JSON (overrides AI_PRIVACY_KIT_CONTROL_SETTINGS_PATH).",
        )
        p.add_argument(
            "--json",
            action="store_true",
            default=argparse.SUPPRESS,
            help="Output machine-readable JSON.",
        )

    cfg_show = cfg_sub.add_parser("show", help="Show current persisted Control Center settings.")
    _add_cfg_common_flags(cfg_show)

    cfg_schema = cfg_sub.add_parser(
        "schema",
        help="Show every valid setting key, type, allowed enum/range, default, and current value.",
    )
    _add_cfg_common_flags(cfg_schema)

    cfg_set = cfg_sub.add_parser(
        "set",
        help="Atomically update one or more settings via KEY=VALUE (e.g. default_engine=local_only, private_files_mode=tee_or_zdr, mask_third_party_details=true, execution_lane=masked_mirror).",
    )
    cfg_set.add_argument(
        "assignments",
        nargs="+",
        metavar="KEY=VALUE",
        help="One or more KEY=VALUE assignments to apply atomically.",
    )
    _add_cfg_common_flags(cfg_set)

    cfg_strip = cfg_sub.add_parser(
        "strip",
        help="Inspect, add, or remove custom_strip_terms (Never-Send words).",
    )
    _add_cfg_common_flags(cfg_strip)
    cfg_strip_sub = cfg_strip.add_subparsers(dest="strip_action", required=True)
    cfg_strip_list = cfg_strip_sub.add_parser("list", help="List configured custom strip terms.")
    _add_cfg_common_flags(cfg_strip_list)
    cfg_strip_add = cfg_strip_sub.add_parser("add", help="Add one or more Never-Send strip terms.")
    cfg_strip_add.add_argument("terms", nargs="+", metavar="TERM", help="Term(s) to strip before cloud send.")
    _add_cfg_common_flags(cfg_strip_add)
    cfg_strip_rm = cfg_strip_sub.add_parser("remove", help="Remove one or more Never-Send strip terms.")
    cfg_strip_rm.add_argument("terms", nargs="+", metavar="TERM", help="Term(s) to remove.")
    _add_cfg_common_flags(cfg_strip_rm)

    cfg_strict = cfg_sub.add_parser(
        "strict",
        help="Inspect, allow, or deny mirror_strict_allowlist relative path patterns.",
    )
    _add_cfg_common_flags(cfg_strict)
    cfg_strict_sub = cfg_strict.add_subparsers(dest="strict_action", required=True)
    cfg_strict_list = cfg_strict_sub.add_parser("list", help="List mirror_strict_allowlist patterns.")
    _add_cfg_common_flags(cfg_strict_list)
    cfg_strict_allow = cfg_strict_sub.add_parser("allow", help="Add relative path pattern(s) to mirror_strict_allowlist.")
    cfg_strict_allow.add_argument("patterns", nargs="+", metavar="PATTERN", help="Relative path or fnmatch pattern(s).")
    _add_cfg_common_flags(cfg_strict_allow)
    cfg_strict_deny = cfg_strict_sub.add_parser("deny", help="Remove pattern(s) from mirror_strict_allowlist.")
    cfg_strict_deny.add_argument("patterns", nargs="+", metavar="PATTERN", help="Relative path or fnmatch pattern(s) to remove.")
    _add_cfg_common_flags(cfg_strict_deny)

    cfg_reset = cfg_sub.add_parser(
        "reset",
        help="Reset Control Center settings back to defaults (requires --confirm).",
    )
    cfg_reset.add_argument(
        "--confirm",
        action="store_true",
        default=False,
        help="Required confirmation flag to reset settings to defaults.",
    )
    _add_cfg_common_flags(cfg_reset)

    st_p = sub.add_parser(
        "selftest",
        help="Run Wall 2 live canary self-test against an in-process PrivacyProxyServer (0 external calls).",
    )
    st_p.add_argument("--json", action="store_true", help="Output strict JSON report.")

    doc_p = sub.add_parser(
        "doctor",
        help="Run read-only host readiness checks and live Wall 3 OS sandbox escape probes.",
    )
    doc_p.add_argument("--json", action="store_true", help="Output strict JSON report.")
    doc_p.add_argument(
        "--skip-sandbox",
        action="store_true",
        help="Skip live OS sandbox escape probes (host/config/encryption checks still run).",
    )
    doc_p.add_argument(
        "--state-dir",
        default=None,
        help="Optional state directory to inspect read-only (default: ~/.local/state/ai-privacy-kit).",
    )

    def _add_launcher_flags(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--port",
            type=int,
            default=DEFAULT_PROXY_PORT,
            help=f"Local ai-privacy-kit proxy port (default: {DEFAULT_PROXY_PORT}).",
        )
        p.add_argument(
            "--host",
            default=DEFAULT_PROXY_HOST,
            help=f"Strict loopback proxy host (127.0.0.1, localhost, or ::1; default: {DEFAULT_PROXY_HOST}).",
        )
        p.add_argument(
            "--no-autostart",
            action="store_true",
            help="Fail closed instead of starting an ephemeral local proxy if none is running.",
        )
        p.add_argument(
            "--allow-oauth-unproxied",
            action="store_true",
            help=(
                "Explicitly allow launching even when OAuth/subscription login may bypass BASE_URL "
                "(still prints a loud warning)."
            ),
        )
        p.add_argument(
            "agent_args",
            nargs="*",
            help="Arguments passed untouched to the agent CLI (prefix flags with `--`).",
        )

    run_p = sub.add_parser(
        "run",
        help="Launch a terminal coding agent fail-closed through the local privacy proxy (Proxy Hygiene Mode — Wall 2 only).",
        description=f"Launch a terminal coding agent through the verified local ai-privacy-kit proxy.\n\n{PROXY_HYGIENE_HELP_NOTE}",
    )
    run_p.add_argument(
        "agent",
        choices=SUPPORTED_AGENTS,
        help="Terminal coding agent CLI to launch.",
    )
    _add_launcher_flags(run_p)

    for _agent_name in SUPPORTED_AGENTS:
        ap = sub.add_parser(
            _agent_name,
            help=f"One-word alias for `run {_agent_name}` (Proxy Hygiene Mode — Wall 2 only).",
            description=f"Launch `{_agent_name}` fail-closed through the verified local ai-privacy-kit proxy.\n\n{PROXY_HYGIENE_HELP_NOTE}",
        )
        _add_launcher_flags(ap)

    svc_p = sub.add_parser(
        "service",
        help="Manage the loopback-only background privacy proxy service (install, status, uninstall).",
    )
    svc_sub = svc_p.add_subparsers(dest="service_action", required=True)

    svc_install = svc_sub.add_parser(
        "install",
        help="Install and start the background LaunchAgent (macOS) or systemd --user unit (Linux).",
    )
    svc_install.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PROXY_PORT,
        help=f"Loopback proxy port (1024-65535; default: {DEFAULT_PROXY_PORT}).",
    )
    svc_install.add_argument(
        "--host",
        default=DEFAULT_PROXY_HOST,
        help=f"Strict loopback host (127.0.0.1, localhost, or ::1; default: {DEFAULT_PROXY_HOST}).",
    )
    svc_install.add_argument(
        "--dry-run",
        action="store_true",
        help="Print generated service definition and commands without writing files or invoking launchctl/systemctl.",
    )
    svc_install.add_argument("--json", action="store_true", help="Output JSON.")

    svc_status = svc_sub.add_parser(
        "status",
        help="Read-only check of service definition permissions, launchd/systemd state, and verified /health.",
    )
    svc_status.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PROXY_PORT,
        help=f"Loopback proxy port to probe (default: {DEFAULT_PROXY_PORT}).",
    )
    svc_status.add_argument(
        "--host",
        default=DEFAULT_PROXY_HOST,
        help=f"Strict loopback host to probe (default: {DEFAULT_PROXY_HOST}).",
    )
    svc_status.add_argument("--json", action="store_true", help="Output JSON.")

    svc_uninstall = svc_sub.add_parser(
        "uninstall",
        help="Unload and remove ONLY the service plist/unit file (preserves settings, mirrors, keys, and logs).",
    )
    svc_uninstall.add_argument(
        "--dry-run",
        action="store_true",
        help="Print planned unload command and file path without modifying anything.",
    )
    svc_uninstall.add_argument("--json", action="store_true", help="Output JSON.")


def _run_route(args: argparse.Namespace) -> int:
    text = _read_text_input(args.q, args.stdin, flag_name="--q")
    preset = normalize_preset(args.preset)
    sensitivity = normalize_sensitivity(args.sensitivity) if args.sensitivity else None

    cfg = load_runtime_config()
    router = build_default_router(cfg)
    avail = build_default_availability(cfg)

    envelope = RequestEnvelope(
        request_id="cli-route-dryrun",
        messages=({"role": "user", "content": text},),
        preset=preset,
        sensitivity=sensitivity,
        has_structured_data=bool(args.structured),
        is_declarative_task=bool(args.structured),
        task_shape="structured_data" if args.structured else "general",
    )
    decision = router.route(envelope, avail, reserve=False)

    payload = {
        "dry_run": True,
        "tier": decision.tier.value,
        "preset": decision.preset.value,
        "detected_sensitivity": decision.detected_sensitivity.value,
        "trust_guarantee": decision.trust_guarantee.value,
        "selected_model": decision.selected_model,
        "fallback_policy": decision.fallback_policy,
        "estimated_max_cost_usd": decision.estimated_max_cost_usd,
        "reason": decision.reason,
        "leaves_machine_summary": decision.leaves_machine_summary,
        "blocked_tiers": dict(decision.blocked_tiers),
    }
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"Selected tier: {decision.tier.value}")
        print(f"Preset: {decision.preset.value}")
        print(f"Sensitivity: {decision.detected_sensitivity.value}")
        print(f"Trust guarantee: {decision.trust_guarantee.value}")
        print(f"Fallback policy: {decision.fallback_policy}")
        print(f"Estimated max cost: ${decision.estimated_max_cost_usd:.6f}")
        print(f"Rationale: {decision.reason}")
        print(f"What leaves this machine: {decision.leaves_machine_summary}")
    return 0


def _run_airlock(args: argparse.Namespace) -> int:
    text = _read_text_input(args.text, args.stdin, flag_name="--text")
    cfg = load_runtime_config()
    mode: AirlockMode = args.mode if args.mode is not None else cfg.airlock_mode
    session = AirlockSession("cli-airlock-local", config=AirlockConfig(mode=mode))
    res = session.mask(text, domain=args.domain)

    saved_vault: str | None = None
    if args.vault_out:
        written = _write_airlock_vault_json(
            Path(args.vault_out),
            mode=mode,
            mask_to_real=session.vault.mask_to_real,
        )
        saved_vault = str(written)

    payload: dict[str, Any] = {
        "mode": mode,
        "domain": args.domain,
        "masked_text": res.masked_text,
        "entity_counts": dict(res.entity_counts),
        "vault_warning": VAULT_SHARING_WARNING,
    }
    if saved_vault is not None:
        payload["vault_path"] = saved_vault
    if args.show_roundtrip:
        rehydrated = session.rehydrate(res.masked_text)
        payload["roundtrip_text"] = rehydrated
        payload["roundtrip_exact"] = rehydrated == text

    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(VAULT_SHARING_WARNING)
        print()
        print("Masked text:")
        print(res.masked_text)
        print()
        print(f"Entities masked: {json.dumps(dict(res.entity_counts), sort_keys=True)}")
        if saved_vault is not None:
            print(f"Saved 0600 local vault: {saved_vault}")
        if args.show_roundtrip:
            print()
            print(f"Round-trip exact: {payload['roundtrip_exact']}")
            print("Round-trip text:")
            print(payload["roundtrip_text"])
    return 0


def _run_restore(args: argparse.Namespace) -> int:
    has_text = args.text is not None
    has_file = args.input_file is not None
    if has_text and has_file:
        raise ContractValidationError("Pass either --text or --file, not both.")
    if not has_text and not has_file:
        raise ContractValidationError(
            "Missing required input: pass --text (or '--text -' for stdin) or --file."
        )

    vault_path = Path(args.vault).expanduser()
    vault_data = _load_airlock_vault_json(vault_path)

    if has_file:
        raw_bytes = _read_bounded_regular_file(
            Path(args.input_file).expanduser(),
            max_bytes=MAX_CLI_INPUT_BYTES,
            label="restore input file",
        )
        try:
            source_text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ContractValidationError(f"Restore input file is not valid UTF-8: {exc}") from exc
    elif args.text == "-":
        source_text = _read_bounded_stdin(max_bytes=MAX_CLI_INPUT_BYTES)
    else:
        if len(args.text.encode("utf-8")) > MAX_CLI_INPUT_BYTES:
            raise ContractValidationError(
                f"Input for --text exceeds maximum allowed size of {MAX_CLI_INPUT_BYTES} bytes."
            )
        source_text = args.text

    restored_text, replaced_count = restore_airlock_text(source_text, vault_data["mask_to_real"])

    if args.json:
        payload = {
            "local_only": True,
            "schema": vault_data["schema"],
            "mode": vault_data["mode"],
            "replacements": replaced_count,
            "restored_text": restored_text,
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        if restored_text.endswith("\n"):
            sys.stdout.write(restored_text)
        else:
            print(restored_text)
    return 0


def _run_schema_exec(args: argparse.Namespace) -> int:
    tables = _load_tabular_data(Path(args.data))
    alias_columns = True
    settings_arg = getattr(args, "settings_path", None)
    if settings_arg is not None:
        settings_p = resolve_control_settings_path(settings_arg)
        persisted = _load_persisted_control_settings(settings_p)
        if persisted is not None:
            alias_columns = bool(persisted.schema_exec_alias_columns)
    if bool(getattr(args, "no_alias_columns", False)):
        alias_columns = False
    sanitized = extract_sanitized_schema(tables, args.task, alias_columns=alias_columns)
    outbound = sanitized.outbound_payload()

    exec_payload: dict[str, Any] | None = None
    if args.sql:
        res = execute_restricted_sqlite(tables, args.sql, max_rows=args.max_rows)
        exec_payload = {
            "mode": res.mode,
            "local_only": res.local_only,
            "row_count": res.row_count,
            "truncated": res.truncated,
            "columns": list(res.columns),
            "rows": [dict(r) for r in res.rows],
            "elapsed_ms": res.elapsed_ms,
        }

    payload: dict[str, Any] = {
        "local_only": True,
        "sanitized_schema": outbound,
        "execution": exec_payload,
    }
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print("Sanitized Tier 0 Schema (zero real rows):")
        print(json.dumps(outbound, ensure_ascii=False, indent=2))
        if exec_payload is not None:
            print()
            print(
                f"Local SQLite Result (rows={exec_payload['row_count']}, "
                f"truncated={exec_payload['truncated']}, local_only={exec_payload['local_only']}):"
            )
            print(json.dumps(exec_payload["rows"], ensure_ascii=False, indent=2))
        else:
            print()
            print("No --sql query supplied; schema extracted locally (0 network calls).")
    return 0


def _run_serve(args: argparse.Namespace) -> int:
    settings_arg = getattr(args, "settings_path", None)
    base_cfg = load_runtime_config(control_settings_path=settings_arg)
    host = args.host if args.host is not None else base_cfg.proxy_host
    port = args.port if args.port is not None else base_cfg.proxy_port
    allow_tailscale = bool(args.allow_tailscale) or base_cfg.allow_tailscale_bind
    preset = normalize_preset(args.preset) if args.preset is not None else base_cfg.default_preset
    airlock_mode = args.airlock_mode if args.airlock_mode is not None else base_cfg.airlock_mode
    audit_path = Path(args.audit_log).expanduser() if args.audit_log else base_cfg.audit_ledger_path
    settings_path = base_cfg.control_settings_path
    mirrors_root = (
        Path(args.mirrors_root).expanduser()
        if getattr(args, "mirrors_root", None)
        else base_cfg.mirrors_root
    )
    token_file = Path(args.token_file).expanduser() if args.token_file else base_cfg.token_file
    token_env = args.token_env if args.token_env is not None else base_cfg.token_env_var

    proxy_cfg = ProxyConfig(
        host=host,
        port=port,
        allow_tailscale_bind=allow_tailscale,
        token_file=token_file,
        token_env_var=token_env,
        default_preset=preset,
        audit_ledger_path=audit_path,
        control_settings_path=settings_path,
        mirrors_root=mirrors_root,
        proposals_dir=resolve_proposals_dir(getattr(args, "proposals_dir", None)),
        airlock_mode=airlock_mode,
    )
    runtime_cfg = dataclasses.replace(
        base_cfg,
        audit_ledger_path=audit_path,
        control_settings_path=settings_path,
        mirrors_root=mirrors_root,
        proxy_host=host,
        proxy_port=port,
        allow_tailscale_bind=allow_tailscale,
        token_file=token_file,
        token_env_var=token_env,
        default_preset=preset,
        airlock_mode=airlock_mode,
    )
    server = build_default_proxy_server(
        runtime_cfg,
        proxy_config=proxy_cfg,
    )
    summary = {
        "status": "ok",
        "check_only": bool(args.check_only),
        "host": server.host,
        "port": server.port,
        "bind_mode": server.bind_mode,
        "auth_required": server.auth_required,
        "local_available": server._state.availability.local_available,
        "local_fast": server._state.availability.local_fast,
        "local_url": runtime_cfg.local_url,
        "local_model": runtime_cfg.local_model,
        "default_preset": proxy_cfg.default_preset.value,
        "airlock_mode": proxy_cfg.airlock_mode,
        "audit_ledger": str(server.ledger.path),
        "control_settings_path": str(settings_path) if settings_path is not None else None,
        "base_url": server.base_url,
    }
    if args.check_only:
        server.shutdown()
        if args.json:
            print(json.dumps(summary, ensure_ascii=False, indent=2))
        else:
            print(
                f"privacy-gateway serve check: OK ({summary['base_url']}, "
                f"bind_mode={summary['bind_mode']}, auth_required={summary['auth_required']}, "
                f"preset={summary['default_preset']}, airlock_mode={summary['airlock_mode']})"
            )
        return 0

    print(
        f"privacy-gateway serve: listening on {summary['base_url']} "
        f"(bind_mode={summary['bind_mode']}, auth_required={summary['auth_required']}, "
        f"preset={summary['default_preset']})",
        file=sys.stderr,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
    return 0


def _run_audit(args: argparse.Namespace) -> int:
    ledger = build_default_audit_ledger(path=args.ledger)
    entries, stats = ledger.recent_and_stats(limit=args.limit)
    payload = {
        "schema_version": AUDIT_SCHEMA_VERSION,
        "ledger_path": str(ledger.path),
        "entries": entries,
        "stats": stats,
    }
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"Audit ledger ({AUDIT_SCHEMA_VERSION}): {ledger.path}")
        print(
            f"Summary: total={stats['total_requests']} zero_egress={stats['zero_egress_requests']} "
            f"blocked={stats['blocked_requests']} bytes_outbound={stats['total_bytes_outbound']} "
            f"entities_masked={stats['total_entities_masked']} "
            f"actual_cost_usd=${stats['total_actual_cost_usd']:.6f}"
        )
        if not entries:
            print("No audit entries recorded yet.")
        else:
            for item in entries:
                ts = item.get("timestamp", "")
                tier = item.get("selected_tier", "unknown")
                status = item.get("status", item.get("outcome", "unknown"))
                egress = item.get("bytes_outbound", item.get("egress_bytes", 0))
                summary = item.get("leaves_machine_summary", "")
                print(f"- {ts} [{tier}] status={status} egress_bytes={egress} | {summary}")
    return 0


def _run_dashboard(args: argparse.Namespace) -> int:
    is_demo = bool(args.demo)
    if is_demo:
        entries = build_synthetic_demo_entries()
        source_label = "synthetic_demo"
    else:
        ledger = build_default_audit_ledger(path=args.ledger)
        entries = load_ledger_dashboard_entries(ledger, limit=args.limit)
        source_label = str(ledger.path)

    analytics = compute_dashboard_analytics(entries)
    out_written: str | None = None
    if args.out:
        out_path, analytics = export_dashboard_html(
            entries,
            args.out,
            is_demo=is_demo,
            file_mode=0o644 if is_demo else 0o600,
        )
        out_written = str(out_path)

    kpis = analytics["kpis"]
    payload = {
        "schema_version": DASHBOARD_SCHEMA_VERSION,
        "source": source_label,
        "is_demo": is_demo,
        "html_out": out_written,
        "analytics": analytics,
    }
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"Privacy Shield Dashboard ({DASHBOARD_SCHEMA_VERSION}) — source: {source_label}")
        print(
            f"  Requests: total={kpis['total_requests']} | hard_blocked={kpis['hard_blocked_requests']} | "
            f"kept_local_0B={kpis['zero_egress_requests']} ({kpis['local_protection_pct']}%) | "
            f"airlock_cloud={kpis['cloud_protected_requests']} | schema_sql={kpis['schema_sql_requests']}"
        )
        print(
            f"  Prevented from frontier: {kpis['total_items_protected']} items "
            f"({kpis['permanently_removed_total']} hard-stripped, {kpis['reversibly_masked_total']} Airlock-masked) | "
            f"rows_local={kpis['table_rows_kept_local']} | msgs_filtered={kpis['private_messages_filtered']}"
        )
        if out_written:
            print(f"  Saved HTML dashboard -> {out_written}")
    return 0


def _run_bench(args: argparse.Namespace) -> int:
    fwd: list[str] = []
    if args.mock:
        fwd.append("--mock")
    for val in args.pipelines or ():
        fwd.extend(["--pipelines", val])
    for val in args.domains or ():
        fwd.extend(["--domains", val])
    for val in args.scenarios or ():
        fwd.extend(["--scenarios", val])
    if getattr(args, "live_base_url", None):
        fwd.extend(["--live-base-url", args.live_base_url])
    if getattr(args, "live_model", None):
        fwd.extend(["--live-model", args.live_model])
    if args.json_out:
        fwd.extend(["--json-out", args.json_out])
    if args.md_out:
        fwd.extend(["--md-out", args.md_out])
    if args.json:
        fwd.append("--json")
    if args.list_pipelines:
        fwd.append("--list-pipelines")
    if args.list_scenarios:
        fwd.append("--list-scenarios")
    return bench_cli.main(fwd)


def _run_atlas(args: argparse.Namespace) -> int:
    fwd: list[str] = []
    if args.check:
        fwd.append("--check")
    if args.export:
        fwd.extend(["--export", args.export])
    if args.json_out:
        fwd.extend(["--json", args.json_out])
    return atlas_cli.main(fwd)


def _run_vault_index(args: argparse.Namespace) -> int:
    cfg = load_runtime_config()
    db_path = Path(args.db).expanduser() if args.db else cfg.vault_db_path
    embed_url = args.embed_url or cfg.embed_url
    embed_model = args.embed_model or cfg.embed_model
    embed_dim = args.embed_dim if args.embed_dim is not None else cfg.embed_dim

    do_sync = bool(args.sync) or not bool(args.stats)
    do_stats = bool(args.stats)

    sync_stats = None
    if do_sync:
        if not args.root:
            raise ContractValidationError(
                "Pass at least one --root <dir> directory to sync (or pass --stats to inspect an existing --db)."
            )
        roots = tuple(Path(r).expanduser() for r in args.root)
        embedder = (
            None
            if args.no_embed
            else LocalEmbeddingClient(
                embed_url,
                model=embed_model,
                embed_dim=embed_dim,
            )
        )
        indexer = VaultIndexer(
            db_path,
            roots,
            embedder=embedder,
            embed_dim=embed_dim,
        )
        sync_stats = indexer.sync(ignore_embed_errors=True)

    index_stats = get_vault_index_stats(db_path, embed_dim=embed_dim) if do_stats else None

    if args.json:
        payload: dict[str, Any] = {"db_path": str(db_path)}
        if sync_stats is not None:
            payload["sync"] = sync_stats.to_dict()
        if index_stats is not None:
            payload["stats"] = index_stats
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    if sync_stats is not None:
        print(
            f"Vault sync complete ({db_path}): scanned={sync_stats.scanned} "
            f"added={sync_stats.added} updated={sync_stats.updated} "
            f"unchanged={sync_stats.unchanged} removed={sync_stats.removed} "
            f"skipped={sync_stats.skipped} chunks={sync_stats.chunks_total} "
            f"embedded={sync_stats.chunks_embedded} elapsed={sync_stats.elapsed_ms:.1f}ms"
        )
        if sync_stats.embed_error:
            print(f"Embedding fallback note: {sync_stats.embed_error}")

    if index_stats is not None:
        sens_str = ", ".join(
            f"{k}={v}" for k, v in sorted(index_stats["sensitivity_breakdown"].items())
        )
        print(
            f"Vault index stats ({index_stats['db_path']}): exists={index_stats['exists']} "
            f"documents={index_stats['documents']} chunks={index_stats['chunks']} "
            f"embedded={index_stats['chunks_embedded']} links={index_stats['links']} "
            f"size_bytes={index_stats['db_size_bytes']} sensitivity=({sens_str})"
        )
    return 0


def _run_vault_search(args: argparse.Namespace) -> int:
    cfg = load_runtime_config()
    db_path = Path(args.db).expanduser() if args.db else cfg.vault_db_path
    embed_url = args.embed_url or cfg.embed_url
    embed_model = args.embed_model or cfg.embed_model
    embed_dim = args.embed_dim if args.embed_dim is not None else cfg.embed_dim
    rerank_url = args.rerank_url or cfg.rerank_url
    rerank_model = args.rerank_model or cfg.rerank_model

    embedder = (
        None
        if args.no_embed
        else LocalEmbeddingClient(
            embed_url,
            model=embed_model,
            embed_dim=embed_dim,
        )
    )
    reranker = (
        None
        if args.no_rerank
        else LocalRerankerClient(
            rerank_url,
            model=rerank_model,
        )
    )
    retriever = TieredVaultRetriever(
        db_path,
        embedder=embedder,
        reranker=reranker,
        embed_dim=embed_dim,
    )
    result = retriever.search(
        args.query,
        top_k=args.top_k,
        folder_filter=args.folder,
    )

    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
        return 0

    trace = result.trace
    timings = ", ".join(f"{k}={v:.1f}ms" for k, v in trace.timings_ms.items())
    print(f"Vault search: {result.query!r}")
    print(
        f"Index: {trace.docs_indexed} docs / {trace.chunks_indexed} chunks "
        f"({trace.chunks_embedded} embedded) | Tiers used: {', '.join(trace.tiers_used) or 'none'}"
    )
    print(f"Timings: {timings}")
    if trace.fallbacks:
        print(f"Fallbacks: {', '.join(trace.fallbacks)}")
    if not result.final_chunks:
        print("No matching chunks found.")
        return 0

    print()
    for idx, chunk in enumerate(result.final_chunks, start=1):
        heading = chunk.heading_path or chunk.title or "-"
        score_val = (
            f"{chunk.calibrated_score:.3f}"
            if chunk.calibrated_score is not None
            else f"{chunk.score:.4f}"
        )
        preview = re.sub(r"\s+", " ", chunk.text).strip()
        if len(preview) > 160:
            preview = preview[:157].rstrip() + "..."
        print(
            f"{idx}. {chunk.display_name} — {heading} "
            f"[score={score_val} sensitivity={chunk.sensitivity.value}]"
        )
        print(f"   {preview}")
    return 0


def _run_mirror(args: argparse.Namespace) -> int:
    from .core.keystore import resolve_default_keystore  # noqa: PLC0415
    from .core.masked_mirror import (  # noqa: PLC0415
        MirrorProjectRegistry,
        ProjectMirrorConfig,
        ProjectPseudonymStore,
        apply_mirror_diff,
        count_mirror_git_pending_changes,
        has_plaintext_pseudonym_maps,
        inspect_mirror_diff,
        migrate_pseudonym_store_encryption,
        onboard_project_mirror,
        run_in_masked_sandbox,
        sync_project_mirror,
    )

    def _is_reg_nosym(p: Path) -> bool:
        try:
            st_p = os.lstat(p)
        except OSError:
            return False
        return (not stat.S_ISLNK(st_p.st_mode)) and stat.S_ISREG(st_p.st_mode)

    key_dir_arg_raw = getattr(args, "key_dir", None)
    key_dir_arg = Path(key_dir_arg_raw).expanduser() if key_dir_arg_raw else None

    def _lazy_keystore_for(state_dir: Path) -> Any | None:
        """Lazily resolve a MirrorKeyStore ONLY when `pseudonym_map.enc` exists."""
        if not _is_reg_nosym(state_dir / ProjectPseudonymStore.ENCRYPTED_FILENAME):
            return None
        return resolve_default_keystore(key_file_dir=key_dir_arg, state_dir=state_dir)

    env_mirrors_raw = (os.environ.get("AI_PRIVACY_KIT_MIRRORS_ROOT") or "").strip()
    mirrors_root = (
        Path(args.mirrors_root).expanduser()
        if getattr(args, "mirrors_root", None)
        else (Path(env_mirrors_raw).expanduser() if env_mirrors_raw else default_mirrors_root())
    )
    settings_path = resolve_control_settings_path(getattr(args, "settings_path", None))
    cc_settings = _load_persisted_control_settings(settings_path)

    def _apply_control_settings_to_mirror(
        m_cfg: ProjectMirrorConfig,
        *,
        include_strict_flag: bool,
    ) -> ProjectMirrorConfig:
        if cc_settings is None:
            return m_cfg
        merged_terms = tuple(dict.fromkeys([*m_cfg.custom_strip_terms, *cc_settings.custom_strip_terms]))
        merged_allow = tuple(dict.fromkeys([*m_cfg.strict_allowlist, *cc_settings.mirror_strict_allowlist]))
        merged_additions = tuple(dict.fromkeys([*m_cfg.strict_additions, *cc_settings.mirror_strict_additions]))
        eff_exclude_strict = False if include_strict_flag else bool(cc_settings.mirror_exclude_strict)
        return dataclasses.replace(
            m_cfg,
            exclude_strict=eff_exclude_strict,
            custom_strip_terms=merged_terms,
            strict_allowlist=merged_allow,
            strict_additions=merged_additions,
            inherit_workspace_rules=bool(cc_settings.sandbox_inherit_workspace_rules),
        )

    action = args.mirror_action
    if action == "onboard":
        merged_strip = tuple(
            dict.fromkeys(
                [
                    *(args.strip or ()),
                    *(cc_settings.custom_strip_terms if cc_settings is not None else ()),
                ]
            )
        )
        strict_allowlist = (
            tuple(cc_settings.mirror_strict_allowlist)
            if cc_settings is not None
            else ()
        )
        strict_additions = (
            tuple(cc_settings.mirror_strict_additions)
            if cc_settings is not None
            else ()
        )
        exclude_strict = (
            False
            if bool(args.include_strict)
            else (
                bool(cc_settings.mirror_exclude_strict)
                if cc_settings is not None
                else True
            )
        )
        if cc_settings is not None:
            want_encrypt = bool(cc_settings.encrypt_pseudonym_maps)
        elif key_dir_arg is not None:
            want_encrypt = bool(
                is_pseudonym_encryption_available(key_file_dir=key_dir_arg)
            ) and not has_plaintext_pseudonym_maps(mirrors_root)
        else:
            want_encrypt = bool(
                ControlCenterSettings().encrypt_pseudonym_maps
            ) and not has_plaintext_pseudonym_maps(mirrors_root)
        onboard_ks = (
            resolve_default_keystore(key_file_dir=key_dir_arg)
            if want_encrypt
            else None
        )
        rep = onboard_project_mirror(
            args.target_path,
            mirrors_root=mirrors_root,
            project_id=args.project_id,
            profile=args.profile,
            exclude_strict=exclude_strict,
            strict_allowlist=strict_allowlist,
            strict_additions=strict_additions,
            custom_strip_terms=merged_strip,
            verify_sandbox=not bool(args.no_verify_sandbox),
            encrypt_at_rest=want_encrypt,
            keystore=onboard_ks,
            seed_entities=not bool(getattr(args, "no_seed", False)),
        )
        print(json.dumps(rep.to_dict(), ensure_ascii=False, indent=2) if args.json else rep.format_markdown())
        return 0

    reg = MirrorProjectRegistry.load_or_create(mirrors_root)
    if action == "list":
        entries = [e.to_dict() for e in reg.list_entries()]
        if args.json:
            print(json.dumps({"projects": entries}, ensure_ascii=False, indent=2))
        elif not entries:
            print("No onboarded mirrors yet. Run `mirror onboard <path>` to add a repo or vault.")
        else:
            for e in entries:
                print(
                    f"- {e['project_id']} ({e['profile']}) | files={e['files_synced']} "
                    f"strict_excluded={e['strict_excluded_count']} blocked={e['blocked_files_count']} "
                    f"| mirror={e['mirror_root']}"
                )
        return 0

    if action == "sync" and getattr(args, "all", False):
        results: list[dict[str, Any]] = []
        no_seed_flag = bool(getattr(args, "no_seed", False))
        for entry in reg.list_entries():
            cfg = _apply_control_settings_to_mirror(
                entry.to_config(),
                include_strict_flag=bool(args.include_strict),
            )
            ks = _lazy_keystore_for(cfg.state_dir)
            res = sync_project_mirror(
                cfg,
                force_full=bool(args.force),
                keystore=ks,
                seed_entities=False if no_seed_flag else cfg.seed_entities,
            )
            reg.upsert(cfg, res)
            results.append(res.to_dict())
        if results:
            reg.save()
        if args.json:
            print(json.dumps({"synced": results}, ensure_ascii=False, indent=2))
        else:
            for r in results:
                print(
                    f"- {r['project_id']}: synced={r['synced_files']} unchanged={r['unchanged_files']} "
                    f"strict_excluded={r['strict_excluded_count']} blocked={r['blocked_files_count']} ({r['elapsed_ms']:.0f} ms)"
                )
        return 0

    if action == "encrypt":
        enable_flag = bool(getattr(args, "enable", False))
        disable_flag = bool(getattr(args, "disable", False))
        status_flag = bool(getattr(args, "status", False)) or not (enable_flag or disable_flag)
        delete_key_flag = bool(getattr(args, "delete_key", False))
        if delete_key_flag and not disable_flag:
            raise ContractValidationError("`--delete-key` may only be passed together with `--disable`.")

        key_dir_raw = getattr(args, "key_dir", None)
        key_dir = Path(key_dir_raw).expanduser() if key_dir_raw else None

        target_cfgs: list[ProjectMirrorConfig] = []
        if getattr(args, "all", False):
            target_cfgs = [entry.to_config() for entry in reg.list_entries()]
        else:
            pid_enc = getattr(args, "project_id", None)
            if not pid_enc:
                entries = reg.list_entries()
                if len(entries) == 1:
                    pid_enc = entries[0].project_id
                else:
                    raise ContractValidationError(
                        "Specify --project <id> or --all for `mirror encrypt`."
                    )
            if getattr(args, "source_root", None):
                target_cfgs = [
                    ProjectMirrorConfig(
                        project_id=pid_enc,
                        source_root=Path(args.source_root).expanduser().resolve(),
                        mirror_root=mirrors_root / "worktrees" / pid_enc,
                        state_dir=mirrors_root / "state" / pid_enc,
                        profile=args.profile,
                        exclude_strict=not bool(args.include_strict),
                    )
                ]
            else:
                entry = reg.get(pid_enc)
                if entry is None:
                    raise ContractValidationError(
                        f"Project {pid_enc!r} is not in {reg.registry_path}; pass --source-root or onboard first."
                    )
                target_cfgs = [entry.to_config()]

        if status_flag:
            statuses: list[dict[str, Any]] = []
            for t_cfg in target_cfgs:
                enc_exists = _is_reg_nosym(t_cfg.state_dir / ProjectPseudonymStore.ENCRYPTED_FILENAME)
                json_exists = _is_reg_nosym(t_cfg.state_dir / ProjectPseudonymStore.FILENAME)
                manifest_exists = _is_reg_nosym(t_cfg.state_dir / ProjectPseudonymStore.MANIFEST_FILENAME)
                try:
                    manifest = ProjectPseudonymStore.load_manifest(t_cfg.state_dir, t_cfg.project_id)
                    statuses.append(
                        {
                            "project_id": t_cfg.project_id,
                            "initialized": True,
                            "encrypted": bool(manifest["encrypted"]),
                            "generation": int(manifest["generation"]),
                            "updated_at": manifest["updated_at"],
                            "manifest_exists": manifest_exists,
                            "enc_exists": enc_exists,
                            "json_exists": json_exists,
                        }
                    )
                except FileNotFoundError:
                    statuses.append(
                        {
                            "project_id": t_cfg.project_id,
                            "initialized": False,
                            "encrypted": False,
                            "manifest_exists": manifest_exists,
                            "enc_exists": enc_exists,
                            "json_exists": json_exists,
                        }
                    )
            if args.json:
                out_obj: Any = {"projects": statuses} if getattr(args, "all", False) else (statuses[0] if statuses else {"projects": []})
                print(json.dumps(out_obj, ensure_ascii=False, indent=2))
            elif not statuses:
                print("No onboarded mirrors found.")
            else:
                for st_row in statuses:
                    state_lbl = "encrypted" if st_row["encrypted"] else ("plaintext" if st_row["initialized"] else "uninitialized")
                    print(f"- {st_row['project_id']}: {state_lbl} (gen={st_row.get('generation', 0)})")
            return 0

        ks = resolve_default_keystore(key_file_dir=key_dir)
        mig_results: list[dict[str, Any]] = []
        for t_cfg in target_cfgs:
            res_mig = migrate_pseudonym_store_encryption(
                t_cfg.state_dir,
                project_id=t_cfg.project_id,
                enable=enable_flag,
                keystore=ks,
                delete_key_on_disable=delete_key_flag,
            )
            mig_results.append(res_mig)
        if args.json:
            out_mig: Any = {"projects": mig_results} if getattr(args, "all", False) else (mig_results[0] if mig_results else {"projects": []})
            print(json.dumps(out_mig, ensure_ascii=False, indent=2))
        elif not mig_results:
            print("No onboarded mirrors found.")
        else:
            for r in mig_results:
                mode_lbl = "encrypted" if r["encrypted"] else "plaintext"
                chg_lbl = "migrated" if r["changed"] else "unchanged"
                print(f"- {r['project_id']}: {mode_lbl} ({chg_lbl}, backend={r['backend'] or 'none'})")
        return 0

    pid = getattr(args, "project_id", None)
    if not pid:
        entries = reg.list_entries()
        if len(entries) == 1:
            pid = entries[0].project_id
        else:
            raise ContractValidationError("Specify --project-id (or run `mirror onboard <path>` first).")

    if getattr(args, "source_root", None):
        cfg = ProjectMirrorConfig(
            project_id=pid,
            source_root=Path(args.source_root).expanduser().resolve(),
            mirror_root=mirrors_root / "worktrees" / pid,
            state_dir=mirrors_root / "state" / pid,
            profile=args.profile,
            exclude_strict=not bool(args.include_strict),
        )
    else:
        entry = reg.get(pid)
        if entry is None:
            raise ContractValidationError(
                f"Project {pid!r} is not in {reg.registry_path}; pass --source-root or run `mirror onboard <path>`."
            )
        cfg = entry.to_config()

    if action == "sync":
        sync_cfg = _apply_control_settings_to_mirror(
            cfg,
            include_strict_flag=bool(args.include_strict),
        )
        ks = _lazy_keystore_for(sync_cfg.state_dir)
        no_seed_flag = bool(getattr(args, "no_seed", False))
        res = sync_project_mirror(
            sync_cfg,
            force_full=bool(args.force),
            keystore=ks,
            seed_entities=False if no_seed_flag else sync_cfg.seed_entities,
        )
        reg.upsert(sync_cfg, res)
        reg.save()
        print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2) if args.json else f"Mirror synced ({res.project_id}): synced={res.synced_files} unchanged={res.unchanged_files} strict_excluded={res.strict_excluded_count} ({res.elapsed_ms:.0f} ms)")
        return 0
    if action == "status":
        try:
            manifest = ProjectPseudonymStore.load_manifest(cfg.state_dir, cfg.project_id)
        except FileNotFoundError:
            data: dict[str, Any] = {"project_id": cfg.project_id, "initialized": False}
        else:
            is_encrypted = bool(manifest.get("encrypted", False))
            pending_diffs: int | None
            if not is_encrypted and (cfg.mirror_root / ".git").is_dir():
                diff_rep = inspect_mirror_diff(cfg)
                pending_diffs = len(diff_rep.files)
            else:
                pending_diffs = count_mirror_git_pending_changes(cfg.mirror_root)
            data = {
                "project_id": cfg.project_id,
                "initialized": True,
                "encrypted": is_encrypted,
                "profile": cfg.profile,
                "generation": int(manifest["generation"]),
                "tracked_files": int(manifest["tracked_files_count"]),
                "strict_excluded_files": int(manifest["strict_excluded_count"]),
                "pending_diff_files": pending_diffs,
                "mirror_root": str(cfg.mirror_root),
            }
        print(json.dumps(data, ensure_ascii=False, indent=2) if args.json else f"Mirror {data['project_id']}: initialized={data['initialized']} encrypted={data.get('encrypted', False)} tracked={data.get('tracked_files', 0)} pending_diffs={data.get('pending_diff_files', 'unknown')}")
        return 0
    if action == "diff":
        ks = _lazy_keystore_for(cfg.state_dir)
        rep = inspect_mirror_diff(cfg, keystore=ks)
        if args.json:
            print(json.dumps(rep.to_dict(), ensure_ascii=False, indent=2))
        else:
            print(f"Mirror diff ({rep.project_id}): {len(rep.files)} file(s), conflicts={rep.conflict_count}")
            for fd in rep.files:
                print(f"\n--- {fd.status.upper()} {fd.real_relpath} (conflict={fd.conflict}) ---")
                if fd.unified_diff:
                    print(fd.unified_diff)
        return 0
    if action == "apply":
        ks = _lazy_keystore_for(cfg.state_dir)
        res = apply_mirror_diff(
            cfg,
            dry_run=bool(args.dry_run),
            force_overwrite_conflicts=bool(args.force_conflicts),
            keystore=ks,
        )
        print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2) if args.json else f"Mirror apply (dry_run={res.dry_run}): applied={len(res.applied_files)} conflicts={len(res.conflict_files)}")
        return 0
    if action == "sandbox":
        cmd = [c for c in (args.cmd or []) if c != "--"]
        if not cmd:
            raise ContractValidationError("Provide a command after `mirror sandbox -- <cmd...>`.")
        res = run_in_masked_sandbox(cmd, config=cfg, allow_network=not bool(args.no_network))
        if args.json:
            print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2))
        else:
            if res.stdout:
                print(res.stdout, end="")
            if res.stderr:
                print(res.stderr, end="", file=sys.stderr)
        return int(res.returncode)
    if action == "ask":
        from .core.masked_mirror import (  # noqa: PLC0415
            StagedProposal,
            StagedProposalStore,
            apply_staged_proposal,
            create_cow_mirror_clone,
            stage_mirror_diff_as_proposal,
        )
        from .core.reconciler_review import format_local_review_markdown  # noqa: PLC0415
        from .core.sandbox_agent import (  # noqa: PLC0415
            MaskedSandboxAgent,
            SandboxAgentConfig,
            SandboxWorkspace,
        )
        from .core.web_search import PrivacyWebSearchClient, WebSearchConfig  # noqa: PLC0415

        rt_cfg = load_runtime_config()
        proposals_dir = resolve_proposals_dir(getattr(args, "proposals_dir", None))
        if cc_settings is not None:
            overrides: dict[str, Any] = {}
            if args.max_turns is not None:
                overrides["max_turns"] = max(1, min(16, int(args.max_turns)))
            if args.allow_edits:
                overrides["edit_approval_mode"] = (
                    cc_settings.sandbox_edit_approval
                    if cc_settings.sandbox_edit_approval != "read_only"
                    else "ask"
                )
            if args.preset is not None:
                overrides["preset"] = normalize_preset(args.preset)
            if args.no_web_search:
                overrides["allow_web_search"] = False
            agent_cfg = SandboxAgentConfig.from_control_center(cc_settings, **overrides)
            preset = agent_cfg.preset
            local_url = (
                _normalize_chat_completions_url(cc_settings.local_chat_url)
                if cc_settings.local_chat_url
                else rt_cfg.local_url
            )
            local_model = cc_settings.local_chat_model or rt_cfg.local_model
            ws_policy = cc_settings.web_search_policy_mode
            ws_backend = cc_settings.web_search_backend
            ws_searxng = cc_settings.searxng_url or None
            eff_settings = cc_settings
        else:
            preset = normalize_preset(args.preset or "safe-frontier")
            max_turns_val = max(1, min(16, int(args.max_turns if args.max_turns is not None else 8)))
            edit_mode = "ask" if bool(args.allow_edits) else "read_only"
            agent_cfg = SandboxAgentConfig(
                max_turns=max_turns_val,
                allow_edits=bool(args.allow_edits),
                edit_approval_mode=edit_mode,
                allow_web_search=bool(not args.no_web_search and preset != Preset.LOCAL),
                preset=preset,
            )
            local_url = rt_cfg.local_url
            local_model = rt_cfg.local_model
            ws_policy = "auto_minimize"
            ws_backend = "duckduckgo"
            ws_searxng = None
            eff_settings = ControlCenterSettings()

        use_frontier = bool(rt_cfg.frontier_url and preset != Preset.LOCAL)
        endpoint_url = _normalize_chat_completions_url(rt_cfg.frontier_url) if use_frontier and rt_cfg.frontier_url else local_url
        model_id = rt_cfg.frontier_model if use_frontier else local_model
        api_key = os.environ.get(rt_cfg.frontier_api_key_env, "").strip() if (use_frontier and rt_cfg.frontier_api_key_env) else ""

        def _cli_llm_turn(sys_prompt: str, messages: Sequence[Mapping[str, str]]) -> str:
            body = json.dumps(
                {
                    "model": model_id,
                    "messages": [{"role": "system", "content": sys_prompt}, *messages],
                    "temperature": 0.1,
                    "stream": False,
                },
                ensure_ascii=False,
            ).encode("utf-8")
            hdrs = {"Content-Type": "application/json"}
            if api_key:
                hdrs["Authorization"] = f"Bearer {api_key}"
            req = urllib.request.Request(endpoint_url, data=body, headers=hdrs, method="POST")
            with urllib.request.urlopen(req, timeout=120.0) as resp:
                parsed = json.loads(resp.read().decode("utf-8", errors="replace"))
            choices = parsed.get("choices") or []
            if choices and isinstance(choices[0], Mapping):
                msg = choices[0].get("message") or {}
                if isinstance(msg, Mapping):
                    return str(msg.get("content") or "")
            return ""

        ws_client = None
        if agent_cfg.allow_web_search and not args.no_web_search and preset != Preset.LOCAL and ws_policy != "off":
            ws_client = PrivacyWebSearchClient(
                WebSearchConfig(
                    policy_mode=ws_policy,
                    backend=ws_backend,
                    searxng_base_url=ws_searxng,
                )
            )

        staged_proposal: StagedProposal | None = None
        review_res: Any = None
        eff_edit_approval = agent_cfg.edit_approval_mode or ("ask" if agent_cfg.allow_edits else "read_only")

        with create_cow_mirror_clone(cfg.mirror_root) as clone_dir:
            clone_cfg = dataclasses.replace(cfg, mirror_root=clone_dir)
            agent = MaskedSandboxAgent(
                [SandboxWorkspace(clone_cfg.project_id, clone_cfg)],
                llm_fn=_cli_llm_turn,
                config=agent_cfg,
                web_search_client=ws_client,
            )
            res = agent.run(args.prompt)
            if res.status == "ok" and agent_cfg.allow_edits and eff_edit_approval == "ask":
                pstore = StagedProposalStore(proposals_dir)
                staged_proposal = stage_mirror_diff_as_proposal(
                    {clone_cfg.project_id: clone_cfg},
                    store=pstore,
                    session_edited_files=res.edited_files or None,
                )
                if staged_proposal is not None:
                    review_res = _run_reconciler_review_for_proposal(
                        staged_proposal,
                        settings=eff_settings,
                        rt_cfg=rt_cfg,
                    )

        if args.json:
            payload = dict(res.to_audit_dict())
            payload["final_answer"] = res.final_answer
            payload["cow_isolated"] = True
            if staged_proposal is not None:
                payload["proposal_id"] = staged_proposal.proposal_id
                payload["proposal"] = staged_proposal.to_dict()
                payload["proposals_dir"] = str(proposals_dir)
                payload["apply_command"] = f"privacy-gateway-v2 proposals apply {staged_proposal.proposal_id}"
            if review_res is not None:
                payload["review"] = review_res.to_dict()
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(res.final_answer or f"[status={res.status}] {res.error}")
            if review_res is not None and getattr(review_res, "status", "") in ("ok", "error"):
                try:
                    md = format_local_review_markdown(review_res)
                except ContractValidationError:
                    md = ""
                if md:
                    print()
                    print(md)
            if staged_proposal is not None:
                print(
                    f"\n---\nStaged {len(staged_proposal.files)} file edit(s) cleanly from an isolated CoW clone.\n"
                    f"Proposal ID: {staged_proposal.proposal_id}\n"
                    f"Inspect: privacy-gateway-v2 proposals show {staged_proposal.proposal_id}\n"
                    f"Apply:   privacy-gateway-v2 proposals apply {staged_proposal.proposal_id}"
                )
            elif auto_applied_results is not None:
                print("\n---\nAuto-applied verified edits from isolated CoW clone back to source workspace.")
        return 0 if res.status == "ok" else 1
    raise ContractValidationError(f"Unsupported mirror action: {action!r}.")


# ---------------------------------------------------------------------------
# Phase 2: Local LLM Discovery, MCP Configs, LaunchAgent, Init, MCP & Proposals
# ---------------------------------------------------------------------------


def _probe_loopback_llm_url(base_url: str, *, timeout_s: float = DEFAULT_LLM_PROBE_TIMEOUT_S) -> list[str] | None:
    """Probe a strictly loopback OpenAI-compatible or Ollama server with short timeout."""
    validated = validate_egress_url(base_url, allowed_hosts=())
    parsed = urllib.parse.urlsplit(validated)
    host = (parsed.hostname or "").lower()
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise EgressBlockedError(f"Auto-detection only probes loopback hosts, refusing {host!r}.")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    try:
        with socket.create_connection((host, port), timeout=timeout_s):
            pass
    except OSError:
        return None

    opener = build_safe_opener()
    read_timeout = max(timeout_s, min(1.5, timeout_s * 3.0))
    root = validated.rstrip("/")
    models: list[str] = []

    try:
        req = urllib.request.Request(f"{root}/v1/models", method="GET", headers={"Accept": "application/json"})
        with opener.open(req, timeout=read_timeout) as resp:
            raw = resp.read(MAX_PROBE_RESPONSE_BYTES + 1)
            if len(raw) <= MAX_PROBE_RESPONSE_BYTES:
                parsed_json = json.loads(raw.decode("utf-8", errors="replace"))
                if isinstance(parsed_json, Mapping) and isinstance(parsed_json.get("data"), list):
                    for item in parsed_json["data"][:32]:
                        if isinstance(item, Mapping) and isinstance(item.get("id"), str):
                            mid = item["id"].strip()
                            if mid and mid not in models:
                                models.append(mid)
    except Exception:
        pass

    if not models:
        try:
            req_ol = urllib.request.Request(f"{root}/api/tags", method="GET", headers={"Accept": "application/json"})
            with opener.open(req_ol, timeout=read_timeout) as resp_ol:
                raw_ol = resp_ol.read(MAX_PROBE_RESPONSE_BYTES + 1)
                if len(raw_ol) <= MAX_PROBE_RESPONSE_BYTES:
                    parsed_ol = json.loads(raw_ol.decode("utf-8", errors="replace"))
                    if isinstance(parsed_ol, Mapping) and isinstance(parsed_ol.get("models"), list):
                        for item in parsed_ol["models"][:32]:
                            if isinstance(item, Mapping) and isinstance(item.get("name"), str):
                                mname = item["name"].strip()
                                if mname and mname not in models:
                                    models.append(mname)
        except Exception:
            pass

    return models


def detect_local_llm_servers(
    *,
    timeout_s: float = DEFAULT_LLM_PROBE_TIMEOUT_S,
    targets: Sequence[tuple[str, str]] | None = None,
) -> list[dict[str, Any]]:
    """Safely probe loopback local LLM servers (llama-server/MLX, Ollama, LM Studio)."""
    probe_targets = DEFAULT_LOCAL_LLM_PROBE_TARGETS if targets is None else targets
    detected: list[dict[str, Any]] = []
    for name, base_url in probe_targets:
        models = _probe_loopback_llm_url(base_url, timeout_s=timeout_s)
        if models is not None:
            detected.append(
                {
                    "name": name,
                    "base_url": base_url,
                    "reachable": True,
                    "models": list(models),
                    "selected_model": models[0] if models else DEFAULT_LOCAL_MODEL,
                }
            )
    return detected


def build_mcp_client_configs(
    *,
    settings_path: Path | None = None,
    mirrors_root: Path | None = None,
    proposals_dir: Path | None = None,
    command: str | None = None,
) -> dict[str, Any]:
    """Generate ready-to-paste MCP client config snippets for Claude Code, Codex, OpenCode, and T3 Code."""
    if command is not None and command.strip():
        cmd = command.strip()
        args: list[str] = ["mcp"]
    else:
        cli_bin = shutil.which("privacy-kit")
        if cli_bin:
            cmd = "privacy-kit"
            args = ["mcp"]
        else:
            cmd = sys.executable
            args = ["-m", "gateway.v2_cli", "mcp"]

    if settings_path is not None and settings_path != default_control_settings_path():
        args.extend(["--settings-path", str(settings_path)])
    if mirrors_root is not None and mirrors_root != default_mirrors_root():
        args.extend(["--mirrors-root", str(mirrors_root)])
    if proposals_dir is not None and proposals_dir != default_proposals_dir():
        args.extend(["--proposals-dir", str(proposals_dir)])

    std_entry = {"command": cmd, "args": list(args)}
    std_mcp_servers = {"mcpServers": {"ai-privacy-kit": std_entry}}
    codex_args_toml = ", ".join(json.dumps(a) for a in args)
    codex_toml = (
        "[mcp_servers.ai-privacy-kit]\n"
        f"command = {json.dumps(cmd)}\n"
        f"args = [{codex_args_toml}]\n"
    )
    return {
        "claude_code": std_mcp_servers,
        "codex": {
            "mcpServers": {"ai-privacy-kit": std_entry},
            "toml": codex_toml,
        },
        "opencode": {
            "mcp": {
                "ai-privacy-kit": {
                    "type": "local",
                    "command": [cmd, *args],
                    "enabled": True,
                }
            }
        },
        "t3_code_antigravity": std_mcp_servers,
    }


def write_launchagent_plist(
    plist_path: Path | str,
    *,
    program_arguments: Sequence[str],
    label: str = DEFAULT_LAUNCHAGENT_LABEL,
    log_dir: Path | None = None,
) -> Path:
    """Atomically write an XML-escaped `0600` macOS LaunchAgent plist (never runs launchctl)."""
    if not isinstance(label, str) or not label.strip():
        raise ContractValidationError("LaunchAgent label must be a non-empty string.")
    if not program_arguments or any(not isinstance(a, str) or not a.strip() for a in program_arguments):
        raise ContractValidationError("LaunchAgent program_arguments must be non-empty strings.")
    for item in (label, *program_arguments):
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in item):
            raise ContractValidationError("LaunchAgent values must not contain control characters.")

    target = Path(plist_path).expanduser()
    eff_log_dir = log_dir if log_dir is not None else (Path.home() / ".local/state/ai-privacy-kit/logs")
    stdout_log = str(eff_log_dir / "gateway.stdout.log")
    stderr_log = str(eff_log_dir / "gateway.stderr.log")

    args_xml = "\n".join(f"    <string>{xml_escape(a)}</string>" for a in program_arguments)
    plist_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0">\n'
        "<dict>\n"
        "  <key>Label</key>\n"
        f"  <string>{xml_escape(label.strip())}</string>\n"
        "  <key>ProgramArguments</key>\n"
        "  <array>\n"
        f"{args_xml}\n"
        "  </array>\n"
        "  <key>RunAtLoad</key>\n"
        "  <true/>\n"
        "  <key>KeepAlive</key>\n"
        "  <true/>\n"
        "  <key>StandardOutPath</key>\n"
        f"  <string>{xml_escape(stdout_log)}</string>\n"
        "  <key>StandardErrorPath</key>\n"
        f"  <string>{xml_escape(stderr_log)}</string>\n"
        "</dict>\n"
        "</plist>\n"
    )
    blob = plist_xml.encode("utf-8")

    parent_fd, leaf_name = open_parent_dir_nofollow(
        target,
        create_missing=True,
        error_cls=TelemetrySecurityError,
        label="LaunchAgent plist",
    )
    try:
        try:
            st = os.lstat(leaf_name, dir_fd=parent_fd)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise TelemetrySecurityError(
                    f"Refusing symlink or non-regular LaunchAgent target: {target}"
                )
        except FileNotFoundError:
            pass

        tmp_name = f".{leaf_name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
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
                    raise OSError("short write persisting LaunchAgent plist")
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
        return target
    finally:
        os.close(parent_fd)


def build_default_mcp_server(
    *,
    settings_path: Path | str | None = None,
    mirrors_root: Path | str | None = None,
    proposals_dir: Path | str | None = None,
    audit_log_path: Path | str | None = None,
    allow_edits: bool = False,
    project_ids: Sequence[str] | None = None,
    browser_driver_info: Any = None,
    web_browse_fn: Callable[..., Any] | None = None,
) -> Any:
    """Build a ready-to-run portable `PrivacyMcpServer` backed by persisted settings & mirrors.

    Note: `audit_log_path` is not written to directly by this MCP server; its parent
    directory is added to `extra_deny_paths` (alongside mirror state, proposals, and
    Control Center settings directories) so sandboxed tools cannot read or modify local
    audit ledgers or gateway state.
    """
    from .core.browser_agent import (  # noqa: PLC0415
        BrowserSafetyPolicy,
        build_generic_web_browse_fn,
        discover_local_browser_driver,
    )
    from .core.masked_mirror import MirrorProjectRegistry  # noqa: PLC0415
    from .core.privacy_mcp import PrivacyMcpHandlers, PrivacyMcpServer  # noqa: PLC0415

    resolved_settings = resolve_control_settings_path(settings_path)
    resolved_mirrors = _resolve_mirrors_root(mirrors_root)
    resolved_proposals = resolve_proposals_dir(proposals_dir)
    resolved_audit = (
        Path(audit_log_path).expanduser()
        if audit_log_path is not None
        else default_audit_ledger_path()
    )

    # Validate settings path eagerly if it already exists so symlinks fail closed at startup.
    settings_provider = _build_live_control_settings_provider(resolved_settings)
    _ = settings_provider()

    workspaces: list[Any] = []
    registry_path = resolved_mirrors / MirrorProjectRegistry.FILENAME
    requested_pids = [p.strip() for p in (project_ids or ()) if isinstance(p, str) and p.strip()]
    try:
        reg_st = os.lstat(registry_path)
    except FileNotFoundError:
        reg_st = None
    except OSError as exc:
        raise TelemetrySecurityError(f"Refusing to inspect mirror registry {registry_path}: {exc}") from exc

    if reg_st is not None:
        if stat.S_ISLNK(reg_st.st_mode) or not stat.S_ISREG(reg_st.st_mode):
            raise TelemetrySecurityError(
                f"Refusing symlink or non-regular mirror registry: {registry_path}"
            )
        reg = MirrorProjectRegistry.load_or_create(resolved_mirrors)
        if requested_pids:
            for pid in requested_pids:
                entry = reg.get(pid)
                if entry is None:
                    raise ContractValidationError(
                        f"Project {pid!r} is not onboarded in {registry_path}."
                    )
                workspaces.append(entry.to_config())
        else:
            for entry in reg.list_entries():
                workspaces.append(entry.to_config())
    elif requested_pids:
        raise ContractValidationError(
            f"Requested project(s) {requested_pids} not found; no mirror registry at {registry_path}."
        )

    eff_browse_fn = web_browse_fn
    if eff_browse_fn is None:
        drv = browser_driver_info if browser_driver_info is not None else discover_local_browser_driver()
        eff_browse_fn = build_generic_web_browse_fn(
            drv,
            policy_provider=lambda: BrowserSafetyPolicy(
                read_only=True,
                allowed_domains=tuple(settings_provider().browser_allowed_domains),
            ),
        )

    deny_paths: list[Path] = [
        resolved_mirrors / "state",
        resolved_proposals,
        resolved_audit.parent,
    ]
    if resolved_settings is not None:
        deny_paths.append(resolved_settings.parent)

    read_only = not bool(allow_edits)
    handlers = PrivacyMcpHandlers(
        settings_provider=settings_provider,
        workspaces=workspaces,
        web_browse_fn=eff_browse_fn,
        extra_deny_paths=deny_paths,
        read_only=read_only,
        hide_unconfigured_tools=True,
    )
    return PrivacyMcpServer(
        handlers,
        extra_deny_paths=deny_paths,
        read_only=read_only,
    )


def _run_mcp(args: argparse.Namespace) -> int:
    server = build_default_mcp_server(
        settings_path=args.settings_path,
        mirrors_root=args.mirrors_root,
        proposals_dir=args.proposals_dir,
        audit_log_path=args.audit_log_path,
        allow_edits=bool(args.allow_edits),
        project_ids=args.project_id,
    )
    in_stream = getattr(sys.stdin, "buffer", sys.stdin)
    out_stream = getattr(sys.stdout, "buffer", sys.stdout)
    return int(server.serve_stdio(stdin=in_stream, stdout=out_stream))


def _build_reconciler_reviewer(
    settings: ControlCenterSettings,
    rt_cfg: V2RuntimeConfig,
) -> Any:
    """Build a strictly local `LocalReconcilerReviewer` if enabled and configured."""
    from .core.reconciler_review import LocalReconcilerReviewer  # noqa: PLC0415

    if settings.reconciler_review_mode == "off":
        return None
    raw_url = (settings.local_chat_url or "").strip()
    if not raw_url:
        env_override = (
            os.environ.get("AI_PRIVACY_KIT_LOCAL_URL")
            or os.environ.get("LOCAL_LLM_BASE_URL")
            or os.environ.get("LLAMA_SERVER_URL")
            or ""
        ).strip()
        raw_url = env_override
    if not raw_url:
        return None
    parsed = urllib.parse.urlsplit(raw_url)
    host = (parsed.hostname or "").lower()
    allow_ts = host not in ("127.0.0.1", "localhost", "::1")
    model = (settings.local_chat_model or "").strip() or rt_cfg.local_model
    return LocalReconcilerReviewer(
        base_url=raw_url,
        model=model,
        allow_tailscale=allow_ts,
    )


def _is_review_blocked(review_res: Any) -> bool:
    """Return True if a local reconciler review result must block apply (fail-closed)."""
    from .core.reconciler_review import is_review_result_blocked  # noqa: PLC0415

    return is_review_result_blocked(review_res)


def _is_clean_apply(results: Mapping[str, Any]) -> bool:
    """Return True only when at least one file applied/deleted with zero conflicts, blocks, or skips."""
    if not results:
        return False
    any_changed = any(
        bool(getattr(r, "applied_files", ()) or getattr(r, "deleted_files", ()))
        for r in results.values()
    )
    has_issues = any(
        bool(
            getattr(r, "conflict_files", ())
            or getattr(r, "strict_blocked_files", ())
            or getattr(r, "skipped_files", ())
        )
        for r in results.values()
    )
    return any_changed and not has_issues


def _run_reconciler_review_for_proposal(
    proposal: Any,
    *,
    settings: ControlCenterSettings,
    rt_cfg: V2RuntimeConfig,
    reviewer: Any = None,
) -> Any:
    """Run local reconciler review over all files in `proposal` when enabled."""
    from .core.reconciler_review import ReconcilerFileInput  # noqa: PLC0415

    if settings.reconciler_review_mode == "off":
        return None
    eff_reviewer = reviewer if reviewer is not None else _build_reconciler_reviewer(settings, rt_cfg)
    if eff_reviewer is None:
        return None
    file_inputs = [
        ReconcilerFileInput(
            relpath=sf.real_relpath,
            action=sf.action,
            status=sf.status,
            conflict_reason=sf.conflict_reason or "",
            proposed_content_excerpt=(sf.restored_content or "")[:4000],
            diff_excerpt=(sf.diff_preview or "")[:4000],
            file_mode=sf.file_mode,
        )
        for sf in proposal.files
    ]
    return eff_reviewer.review(file_inputs, mode=settings.reconciler_review_mode)


def _run_init(args: argparse.Namespace) -> int:
    from .core.browser_agent import discover_local_browser_driver  # noqa: PLC0415
    from .core.keystore import resolve_default_keystore  # noqa: PLC0415
    from .core.masked_mirror import has_plaintext_pseudonym_maps, onboard_project_mirror  # noqa: PLC0415

    interactive = not bool(args.non_interactive) and not bool(args.yes) and sys.stdin.isatty()
    detected_llms = detect_local_llm_servers()
    browser_info = discover_local_browser_driver()

    chosen_preset = args.preset
    chosen_engine = getattr(args, "engine", None)
    if chosen_engine is None:
        chosen_engine = "local_only" if chosen_preset in ("maximum_privacy", "lockdown") else "frontier_masked"
    chosen_private_files_mode = getattr(args, "private_files_mode", None) or "local_only"
    chosen_mask_third_party = getattr(args, "mask_third_party_details", None)
    if chosen_mask_third_party is None:
        chosen_mask_third_party = True
    chosen_llm_url = (args.local_llm_url or "").strip()
    chosen_model = (args.local_model or "").strip()
    onboard_dirs: list[str] = list(args.onboard or ())

    if not chosen_llm_url and detected_llms:
        chosen_llm_url = str(detected_llms[0]["base_url"])
        if not chosen_model:
            chosen_model = str(detected_llms[0]["selected_model"])

    if interactive:
        prompt_out = sys.stderr if args.json else sys.stdout
        print("AI Privacy Kit — Interactive Setup", file=prompt_out)
        print("Detected local LLM servers:", file=prompt_out)
        if detected_llms:
            for srv in detected_llms:
                print(
                    f"  - {srv['name']}: {srv['base_url']} (models: {', '.join(srv['models']) or 'none listed'})",
                    file=prompt_out,
                )
        else:
            print("  - None detected on 127.0.0.1:8080, :11434, or :1234.", file=prompt_out)
        print(f"Local browser driver: {browser_info.driver_kind} ({browser_info.summary})", file=prompt_out)
        try:
            raw_e = input(f"Default engine [{'/'.join(VALID_DEFAULT_ENGINES)}] (default: {chosen_engine}): ").strip().lower()
            if raw_e:
                if raw_e not in VALID_DEFAULT_ENGINES:
                    raise ContractValidationError(
                        f"Unsupported default_engine {raw_e!r}; choose from {', '.join(VALID_DEFAULT_ENGINES)}."
                    )
                chosen_engine = raw_e
            url_default = chosen_llm_url or "http://127.0.0.1:8080"
            raw_u = input(f"Local LLM base URL (default: {url_default}): ").strip()
            chosen_llm_url = raw_u or url_default
            model_default = chosen_model or DEFAULT_LOCAL_MODEL
            raw_m = input(f"Local chat model ID (default: {model_default}): ").strip()
            chosen_model = raw_m or model_default
            if not onboard_dirs:
                raw_dir = input("Optional repository or vault directory to onboard now (Enter to skip): ").strip()
                if raw_dir:
                    onboard_dirs.append(raw_dir)
        except EOFError:
            pass

    if chosen_engine not in VALID_DEFAULT_ENGINES:
        raise ContractValidationError(
            f"Unsupported default_engine {chosen_engine!r}; choose from {', '.join(VALID_DEFAULT_ENGINES)}."
        )

    settings_path = resolve_control_settings_path(args.settings_path)
    if settings_path is None:
        raise ContractValidationError("`init` requires a persistent --settings-path (not ':memory:').")
    mirrors_root = _resolve_mirrors_root(args.mirrors_root)
    proposals_dir = resolve_proposals_dir(args.proposals_dir)
    key_dir_raw = getattr(args, "key_dir", None)
    key_dir_arg = Path(key_dir_raw).expanduser() if key_dir_raw else None

    settings_existed = False
    try:
        st = os.lstat(settings_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise TelemetrySecurityError(
                f"Refusing symlink or non-regular control center settings path: {settings_path}"
            )
        settings_existed = True
    except FileNotFoundError:
        settings_existed = False
    except OSError as exc:
        raise TelemetrySecurityError(f"Refusing to inspect settings path {settings_path}: {exc}") from exc

    if settings_existed and not bool(args.force):
        store = ControlCenterStore(path=settings_path)
        effective_settings = store.get()
        settings_action = "kept_existing"
    else:
        is_lock = chosen_preset in ("maximum_privacy", "lockdown")
        patch: dict[str, Any] = {
            "default_engine": "local_only" if is_lock else chosen_engine,
            "private_files_mode": "local_only" if is_lock else chosen_private_files_mode,
            "mask_third_party_details": True if is_lock else bool(chosen_mask_third_party),
            "lockdown": is_lock,
        }
        if chosen_llm_url:
            patch["local_chat_url"] = chosen_llm_url
        if chosen_model:
            patch["local_chat_model"] = chosen_model
        init_encrypt_default = bool(
            is_pseudonym_encryption_available(key_file_dir=key_dir_arg)
        ) and not has_plaintext_pseudonym_maps(mirrors_root)
        init_defaults = ControlCenterSettings(encrypt_pseudonym_maps=init_encrypt_default)
        if settings_existed and bool(args.force):
            try:
                store = ControlCenterStore(path=settings_path, defaults=init_defaults)
            except (ValueError, ControlCenterValidationError):
                store = ControlCenterStore(path=settings_path, defaults=init_defaults, load_existing=False)
        else:
            store = ControlCenterStore(path=settings_path, defaults=init_defaults)
        effective_settings = store.update(patch)
        settings_action = "overwritten" if settings_existed else "created"

    want_encrypt = bool(effective_settings.encrypt_pseudonym_maps)
    init_ks = (
        resolve_default_keystore(key_file_dir=key_dir_arg)
        if (want_encrypt and onboard_dirs)
        else None
    )
    onboarded_reports: list[dict[str, Any]] = []
    for raw_dir in onboard_dirs:
        rep = onboard_project_mirror(
            raw_dir,
            mirrors_root=mirrors_root,
            profile="auto",
            exclude_strict=bool(effective_settings.mirror_exclude_strict),
            strict_allowlist=tuple(effective_settings.mirror_strict_allowlist),
            strict_additions=tuple(effective_settings.mirror_strict_additions),
            custom_strip_terms=tuple(effective_settings.custom_strip_terms),
            verify_sandbox=not bool(args.no_verify_sandbox),
            encrypt_at_rest=want_encrypt,
            keystore=init_ks,
        )
        onboarded_reports.append(rep.to_dict())

    launchagent_written: str | None = None
    if args.write_launchagent is not None:
        plist_target = (
            Path(args.write_launchagent).expanduser()
            if str(args.write_launchagent).strip()
            else (Path.home() / DEFAULT_LAUNCHAGENT_RELPATH)
        )
        cli_bin = shutil.which("privacy-kit") or shutil.which("privacy-gateway-v2")
        if cli_bin:
            prog_args = [cli_bin, "serve", "--host", DEFAULT_PROXY_HOST, "--port", str(DEFAULT_PROXY_PORT)]
        else:
            prog_args = [
                sys.executable,
                "-m",
                "gateway.v2_cli",
                "serve",
                "--host",
                DEFAULT_PROXY_HOST,
                "--port",
                str(DEFAULT_PROXY_PORT),
            ]
        if settings_path != default_control_settings_path():
            prog_args.extend(["--settings-path", str(settings_path)])
        if mirrors_root != default_mirrors_root():
            prog_args.extend(["--mirrors-root", str(mirrors_root)])
        written_plist = write_launchagent_plist(
            plist_target,
            program_arguments=prog_args,
        )
        launchagent_written = str(written_plist)

    mcp_configs = build_mcp_client_configs(
        settings_path=settings_path,
        mirrors_root=mirrors_root,
        proposals_dir=proposals_dir,
    )
    setup_url = f"http://{DEFAULT_PROXY_HOST}:{DEFAULT_PROXY_PORT}/setup"
    dashboard_url = f"http://{DEFAULT_PROXY_HOST}:{DEFAULT_PROXY_PORT}/dashboard"
    anthropic_proxy_url = f"http://{DEFAULT_PROXY_HOST}:{DEFAULT_PROXY_PORT}"
    openai_proxy_url = f"http://{DEFAULT_PROXY_HOST}:{DEFAULT_PROXY_PORT}/v1"
    t3_code_provider_env_hint: dict[str, Any] = {
        "anthropic_base_url": anthropic_proxy_url,
        "openai_base_url": openai_proxy_url,
        "env": {
            "ANTHROPIC_BASE_URL": anthropic_proxy_url,
            "OPENAI_BASE_URL": openai_proxy_url,
        },
        "mode": "proxy_hygiene_wall_2_only",
        "mcp_registration_tool": "t3_mcp_server_update",
        "note": (
            f"For API-key T3 Code providers, set ANTHROPIC_BASE_URL={anthropic_proxy_url} "
            f"or OPENAI_BASE_URL={openai_proxy_url} (Proxy Hygiene Mode — Wall 2 only: masks "
            "API traffic, does not sandbox local files or block direct shell egress). "
            "Proprietary OAuth/web-login providers ignore BASE_URL and should use Masked Mirror "
            "+ Safe Tools MCP (`privacy-kit mcp`) registered via `t3_mcp_server_update` "
            "(never hand-edit T3 settings.json) for Full 3-Wall protection (Wall 1 + 2 + 3)."
        ),
    }

    payload: dict[str, Any] = {
        "status": "ok",
        "preset": chosen_preset or ("lockdown" if effective_settings.default_engine == "local_only" else "balanced"),
        "default_engine": effective_settings.default_engine,
        "private_files_mode": effective_settings.private_files_mode,
        "mask_third_party_details": effective_settings.mask_third_party_details,
        "encrypt_pseudonym_maps": effective_settings.encrypt_pseudonym_maps,
        "settings_path": str(settings_path),
        "settings_action": settings_action,
        "mirrors_root": str(mirrors_root),
        "proposals_dir": str(proposals_dir),
        "detected_local_llms": detected_llms,
        "local_llm_url": effective_settings.local_chat_url,
        "local_model": effective_settings.local_chat_model,
        "browser_driver": browser_info.to_dict(),
        "desktop_driver": {
            "available": False,
            "status": "optional_driver",
            "summary": "Optional driver: desktop_act is un-bundled and stays disabled until configured.",
        },
        "onboarded_projects": onboarded_reports,
        "launchagent_path": launchagent_written,
        "mcp_configs": mcp_configs,
        "t3_code_provider_env_hint": t3_code_provider_env_hint,
        "urls": {
            "setup": setup_url,
            "dashboard": dashboard_url,
        },
    }

    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print("AI Privacy Kit initialization complete.")
        print(
            f"  Settings ({settings_action}): {settings_path} "
            f"(default_engine={effective_settings.default_engine}, "
            f"private_files_mode={effective_settings.private_files_mode}, "
            f"mask_third_party_details={effective_settings.mask_third_party_details})"
        )
        if settings_action == "kept_existing":
            print("  Note: existing settings were preserved; pass --force to overwrite.")
        print(f"  Local LLM: {effective_settings.local_chat_url} (model={effective_settings.local_chat_model})")
        print(f"  Browser driver: {browser_info.driver_kind} — {browser_info.summary}")
        print("  Desktop driver: Optional driver (not bundled).")
        if onboarded_reports:
            print(f"  Onboarded mirrors: {len(onboarded_reports)}")
        if launchagent_written:
            print(f"  LaunchAgent plist written (0600): {launchagent_written}")
            print(f"  To load manually: launchctl bootstrap gui/$(id -u) {launchagent_written}")
        print()
        print("MCP client snippets:")
        for client_label, key in (
            ("Claude Code", "claude_code"),
            ("Codex", "codex"),
            ("OpenCode", "opencode"),
            ("T3 Code / Antigravity", "t3_code_antigravity"),
        ):
            print(f"\n[{client_label}]")
            print(json.dumps(mcp_configs[key], ensure_ascii=False, indent=2))
        print("\n[T3 Code Provider Env Hint (API-key providers — Proxy Hygiene Mode / Wall 2 only)]")
        print(f"  ANTHROPIC_BASE_URL={anthropic_proxy_url}")
        print(f"  OPENAI_BASE_URL={openai_proxy_url}")
        print(f"  Note: {t3_code_provider_env_hint['note']}")
        print()
        print("Next steps:")
        print("  1. Verify Wall 2 + Wall 3:  privacy-kit doctor && privacy-kit selftest")
        print(f"  2. Start background proxy:  privacy-kit service install (or `privacy-kit serve --port {DEFAULT_PROXY_PORT}`)")
        print(f"  3. Open Setup / Dashboard:  {setup_url}  |  {dashboard_url}")
        print("  4. Proxy Hygiene launcher:  privacy-kit claude  (Wall 2 only — API traffic)")
        if not onboarded_reports:
            print("  5. Full 3-Wall Mirror:      privacy-kit mirror onboard <dir>")
    return 0


def _summarize_proposal_modes(files: Sequence[Any]) -> str:
    exec_count = sum(1 for sf in files if (int(sf.file_mode) & 0o111) != 0)
    reg_count = len(files) - exec_count
    parts: list[str] = []
    if reg_count:
        parts.append(f"{reg_count}x0644")
    if exec_count:
        parts.append(f"{exec_count}x0755(+x)")
    return ", ".join(parts) or "none"


def _run_proposals(args: argparse.Namespace) -> int:
    from .core.masked_mirror import (  # noqa: PLC0415
        MirrorProjectRegistry,
        StagedProposalStore,
        apply_staged_proposal,
    )
    from .core.reconciler_review import format_local_review_markdown  # noqa: PLC0415

    proposals_dir = resolve_proposals_dir(getattr(args, "proposals_dir", None))
    mirrors_root = _resolve_mirrors_root(getattr(args, "mirrors_root", None))
    settings_path = resolve_control_settings_path(getattr(args, "settings_path", None))
    cc_settings = _load_persisted_control_settings(settings_path) or ControlCenterSettings()
    store = StagedProposalStore(proposals_dir)
    action = args.proposals_action

    if action == "list":
        active = store.list_active()
        items: list[dict[str, Any]] = []
        for prop in active:
            conflict_cnt = sum(
                1 for sf in prop.files if sf.status in ("conflict", "unresolved_placeholders", "strict_blocked")
            )
            items.append(
                {
                    "proposal_id": prop.proposal_id,
                    "created_at": prop.created_at,
                    "project_ids": list(prop.project_ids),
                    "files_count": len(prop.files),
                    "mode_summary": _summarize_proposal_modes(prop.files),
                    "conflict_count": conflict_cnt,
                }
            )
        if args.json:
            print(json.dumps({"proposals_dir": str(proposals_dir), "proposals": items}, ensure_ascii=False, indent=2))
        elif not items:
            print("No active staged proposals.")
        else:
            for item in items:
                projs = ",".join(item["project_ids"])
                print(
                    f"- {item['proposal_id']} | projects={projs} | files={item['files_count']} "
                    f"| modes={item['mode_summary']} | conflicts={item['conflict_count']} "
                    f"| created={item['created_at']}"
                )
        return 0

    prop_id = str(args.proposal_id).strip()
    if action == "reject":
        deleted = store.delete(prop_id)
        if not deleted:
            raise ContractValidationError(f"Proposal not found: {prop_id!r}.")
        if args.json:
            print(json.dumps({"proposal_id": prop_id, "deleted": True}, ensure_ascii=False, indent=2))
        else:
            print(f"Rejected and deleted staged proposal {prop_id}.")
        return 0

    proposal = store.load(prop_id)
    if proposal is None:
        raise ContractValidationError(f"Proposal not found: {prop_id!r}.")

    if action == "show":
        files_out: list[dict[str, Any]] = []
        for sf in proposal.files:
            files_out.append(
                {
                    "project_id": sf.project_id,
                    "real_relpath": sf.real_relpath,
                    "mirror_relpath": sf.mirror_relpath,
                    "action": sf.action,
                    "status": sf.status,
                    "conflict_reason": sf.conflict_reason,
                    "file_mode": oct(sf.file_mode),
                    "file_mode_int": sf.file_mode,
                    "added_lines": sf.added_lines,
                    "removed_lines": sf.removed_lines,
                    "diff_preview": sf.diff_preview,
                }
            )
        payload = {
            "proposal_id": proposal.proposal_id,
            "created_at": proposal.created_at,
            "project_ids": list(proposal.project_ids),
            "files_count": len(proposal.files),
            "mode_summary": _summarize_proposal_modes(proposal.files),
            "files": files_out,
        }
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(
                f"Proposal {proposal.proposal_id} (created={proposal.created_at}, "
                f"projects={','.join(proposal.project_ids)}, files={len(proposal.files)}, "
                f"modes={payload['mode_summary']})"
            )
            for f in files_out:
                conflict_note = f" conflict={f['conflict_reason']}" if f["conflict_reason"] else ""
                print(
                    f"\n--- [{f['project_id']}] {f['action'].upper()} {f['real_relpath']} "
                    f"(mode={f['file_mode']} status={f['status']}{conflict_note}) ---"
                )
                if f["diff_preview"]:
                    print(f["diff_preview"])
        return 0

    if action == "apply":
        reg = MirrorProjectRegistry.load_or_create(mirrors_root)
        project_configs: dict[str, Any] = {}
        for pid in proposal.project_ids:
            entry = reg.get(pid)
            if entry is None:
                raise ContractValidationError(
                    f"Project {pid!r} referenced by {proposal.proposal_id} is not registered in {reg.registry_path}."
                )
            project_configs[pid] = entry.to_config()

        rt_cfg = load_runtime_config()
        review_res = None
        if not bool(args.no_review):
            review_res = _run_reconciler_review_for_proposal(
                proposal,
                settings=cc_settings,
                rt_cfg=rt_cfg,
            )
            if _is_review_blocked(review_res) and not bool(args.force):
                out_block = {
                    "proposal_id": proposal.proposal_id,
                    "applied": False,
                    "deleted": False,
                    "blocked_by_review": True,
                    "review": review_res.to_dict(),
                }
                if args.json:
                    print(json.dumps(out_block, ensure_ascii=False, indent=2))
                else:
                    try:
                        md = format_local_review_markdown(review_res)
                    except ContractValidationError:
                        md = ""
                    if md:
                        print(md)
                    summary_txt = str(getattr(review_res, "summary", "") or "").strip()
                    error_txt = str(getattr(review_res, "error", "") or "").strip()
                    if summary_txt and summary_txt not in md:
                        print(f"Review summary: {summary_txt}")
                    if error_txt and error_txt not in md:
                        print(f"Review error: {error_txt}")
                    print(
                        f"\nBlocked applying {proposal.proposal_id} due to local reconciler review. "
                        f"Inspect with `proposals show {proposal.proposal_id}` or re-run with `--force`."
                    )
                return 2

        results = apply_staged_proposal(
            proposal,
            project_configs,
            force_conflicts=bool(args.force),
        )
        clean_apply = _is_clean_apply(results)
        deleted = store.delete(proposal.proposal_id) if clean_apply else False

        out_apply: dict[str, Any] = {
            "proposal_id": proposal.proposal_id,
            "applied": clean_apply,
            "deleted": deleted,
            "blocked_by_review": False,
            "results": {pid: res.to_dict() for pid, res in results.items()},
        }
        if review_res is not None:
            out_apply["review"] = review_res.to_dict()

        if args.json:
            print(json.dumps(out_apply, ensure_ascii=False, indent=2))
        else:
            if review_res is not None and getattr(review_res, "status", "") in ("ok", "error"):
                try:
                    md = format_local_review_markdown(review_res)
                except ContractValidationError:
                    md = ""
                if md:
                    print(md)
                    print()
            for pid, res in results.items():
                print(
                    f"Applied [{pid}]: applied={len(res.applied_files)} deleted={len(res.deleted_files)} "
                    f"skipped={len(res.skipped_files)} conflicts={len(res.conflict_files)} "
                    f"strict_blocked={len(res.strict_blocked_files)}"
                )
            if deleted:
                print(f"Cleaned up applied proposal {proposal.proposal_id}.")
            else:
                print(
                    f"Proposal {proposal.proposal_id} retained due to unresolved conflicts, "
                    f"STRICT exclusions, skipped files, or no applied changes."
                )
        return 0 if clean_apply else 2

    raise ContractValidationError(f"Unsupported proposals action: {action!r}.")


def _run_vision(args: argparse.Namespace) -> int:
    from .core.vision_reader import (  # noqa: PLC0415
        LocalVisionReader,
        VisionEndpointConfig,
        VisionReaderConfig,
        parse_image_policy_mode,
    )

    endpoints = ()
    if args.vision_url:
        url = str(args.vision_url).strip()
        allow_ts = not (url.startswith("http://127.0.0.1") or url.startswith("http://localhost"))
        endpoints = (
            VisionEndpointConfig(
                name="local-vision",
                base_url=url,
                model=str(args.vision_model or "local-vision").strip(),
                allow_tailscale=allow_ts,
            ),
        )
    reader = LocalVisionReader(
        VisionReaderConfig(
            policy_mode=parse_image_policy_mode(args.policy),
            endpoints=endpoints,
            enable_ocr_fallback=not bool(args.no_ocr),
        )
    )
    res = reader.read_image_file(Path(args.image_path), prompt=args.prompt)
    if args.json:
        print(json.dumps(res.to_audit_dict(), ensure_ascii=False, indent=2))
    else:
        print(f"Vision status={res.status} backend={res.backend_used} ({res.elapsed_ms:.0f} ms)")
        if res.masked_text:
            print(res.masked_text)
    return 0 if res.status in ("local_vision", "local_ocr") else 1


def _run_seed(args: argparse.Namespace) -> int:
    from .core.entity_seeder import (  # noqa: PLC0415
        EntitySeedManager,
        EntitySeederSecurityError,
        SeedSnapshot,
        SeedSourceSpec,
        fingerprint_markdown_vault,
    )

    raw_sources = list(getattr(args, "source", None) or ())
    raw_sqlites = list(getattr(args, "sqlite", None) or ())
    raw_contacts = list(getattr(args, "contacts", None) or ())
    state_dir_raw = getattr(args, "state_dir", None)
    state_dir = Path(state_dir_raw).expanduser() if state_dir_raw else None
    if state_dir is not None:
        reject_symlinks(state_dir, error_cls=EntitySeederSecurityError, label="seed state_dir")

    has_input_flags = bool(raw_sources or raw_sqlites or raw_contacts)
    if not has_input_flags and state_dir is None:
        raise ContractValidationError(
            "Specify at least one --source, --sqlite, --contacts, or existing --state-dir."
        )

    specs: list[SeedSourceSpec] = []
    for raw_src in raw_sources:
        src_path = Path(raw_src).expanduser()
        reject_symlinks(src_path, error_cls=EntitySeederSecurityError, label="seed source")
        if not src_path.is_dir():
            raise ContractValidationError(f"Seed --source must be an existing directory: {src_path}")
        git_entry = src_path / ".git"
        try:
            st_git = os.lstat(git_entry)
        except OSError:
            st_git = None
        if (
            st_git is not None
            and not stat.S_ISLNK(st_git.st_mode)
            and (stat.S_ISDIR(st_git.st_mode) or stat.S_ISREG(st_git.st_mode))
        ):
            specs.append(SeedSourceSpec(kind="git", path=src_path))
        has_md = False
        obs_entry = src_path / ".obsidian"
        try:
            st_obs = os.lstat(obs_entry)
        except OSError:
            st_obs = None
        if st_obs is not None and not stat.S_ISLNK(st_obs.st_mode) and stat.S_ISDIR(st_obs.st_mode):
            has_md = True
        else:
            md_fp = fingerprint_markdown_vault(src_path)
            has_md = not md_fp.startswith("md:0:")
        if has_md:
            specs.append(SeedSourceSpec(kind="markdown_vault", path=src_path))

    for raw_db in raw_sqlites:
        db_path = Path(raw_db).expanduser()
        reject_symlinks(db_path, error_cls=EntitySeederSecurityError, label="seed sqlite")
        specs.append(SeedSourceSpec(kind="sqlite", path=db_path))

    for raw_c in raw_contacts:
        c_path = Path(raw_c).expanduser()
        reject_symlinks(c_path, error_cls=EntitySeederSecurityError, label="seed contacts")
        specs.append(SeedSourceSpec(kind="contacts", path=c_path))

    mgr = EntitySeedManager(specs, state_dir=state_dir)

    state_saved = False
    if specs:
        if state_dir is not None:
            mgr.load_state()
        summary = mgr.refresh(force=False, strict=False, save=False)
        if state_dir is not None and summary.refreshed:
            mgr.save_state()
            state_saved = True
        snap = summary.snapshot
        refreshed = summary.refreshed
        skipped_unchanged = summary.skipped_unchanged
        sources_scanned = summary.sources_scanned
        sources_skipped = summary.sources_skipped
        sources_failed = summary.sources_failed
        errors = dict(summary.errors)
    elif has_input_flags:
        snap = SeedSnapshot()
        refreshed = False
        skipped_unchanged = False
        sources_scanned = 0
        sources_skipped = 0
        sources_failed = 0
        errors = {}
    else:
        loaded_snap = mgr.load_state() if state_dir is not None else None
        if loaded_snap is None:
            raise ContractValidationError("No persisted seed state found in --state-dir.")
        snap = loaded_snap
        refreshed = False
        skipped_unchanged = True
        sources_scanned = 0
        sources_skipped = len(snap.source_fingerprints)
        sources_failed = 0
        errors = {}

    show_local = bool(getattr(args, "show_local", False))
    include_stats = bool(getattr(args, "stats", False))
    payload: dict[str, Any] = {
        "schema_version": snap.schema_version,
        "refreshed": refreshed,
        "skipped_unchanged": skipped_unchanged,
        "sources_configured": len(specs),
        "sources_scanned": sources_scanned,
        "sources_skipped": sources_skipped,
        "sources_failed": sources_failed,
        "name_count": len(snap.names),
        "org_count": len(snap.orgs),
        "source_fingerprints": dict(snap.source_fingerprints),
        "state_saved": state_saved,
        "errors": errors,
    }
    if include_stats:
        payload["source_stats"] = {k: dict(v) for k, v in sorted(snap.source_stats.items())}
        payload["snapshot_audit"] = snap.to_audit_dict()
    if show_local:
        payload["names"] = list(snap.names)
        payload["orgs"] = list(snap.orgs)

    if getattr(args, "json", False):
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(
            f"Entity seed: names={payload['name_count']} orgs={payload['org_count']} "
            f"scanned={sources_scanned} skipped={sources_skipped} failed={sources_failed} "
            f"skipped_unchanged={skipped_unchanged}"
        )
        for sid, fp in sorted(snap.source_fingerprints.items()):
            print(f"  fingerprint {sid}: {fp}")
        if include_stats and snap.source_stats:
            for sid, st_dict in sorted(snap.source_stats.items()):
                print(
                    f"  stats {sid}: items={st_dict.get('items_scanned', 0)} "
                    f"names={st_dict.get('names_accepted', 0)} orgs={st_dict.get('orgs_accepted', 0)} "
                    f"rejected={st_dict.get('candidates_rejected', 0)}"
                )
        if errors:
            for sid, reason in sorted(errors.items()):
                print(f"  warning {sid}: {reason}")
        if show_local:
            print(f"Local names ({len(snap.names)}): {', '.join(snap.names) if snap.names else '(none)'}")
            print(f"Local orgs ({len(snap.orgs)}): {', '.join(snap.orgs) if snap.orgs else '(none)'}")
    return 0


def _run_search(args: argparse.Namespace) -> int:
    from .core.web_search import (  # noqa: PLC0415
        PrivacyWebSearchClient,
        WebSearchConfig,
        minimize_search_query,
    )

    if args.minimize_only:
        mq = minimize_search_query(args.query)
        print(json.dumps(mq.to_audit_dict(), ensure_ascii=False, indent=2) if args.json else f"Minimized query: {mq.minimized_query} (leak_guard_passed={mq.leak_guard_passed})")
        return 0 if mq.leak_guard_passed else 2
    client = PrivacyWebSearchClient(
        WebSearchConfig(
            policy_mode=args.policy,
            backend=args.backend,
            searxng_base_url=args.searxng_url,
        )
    )
    res = client.search(args.query, approved=bool(args.approved))
    if args.json:
        print(json.dumps(res.to_audit_dict(), ensure_ascii=False, indent=2))
    else:
        print(f"Search status={res.status} backend={res.backend} query={res.minimized_query!r} hits={len(res.hits)}")
        if res.hits:
            print(res.format_markdown_context())
    return 0 if res.status in ("ok", "empty", "needs_confirmation") else 2


def _control_settings_field_specs() -> dict[str, dict[str, Any]]:
    """Return authoritative schema metadata for every editable `ControlCenterSettings` key."""
    specs: dict[str, dict[str, Any]] = {
        "default_engine": {
            "type": "string",
            "allowed": list(VALID_DEFAULT_ENGINES),
            "description": "Core setting 1: Default AI engine (Local AI, Private Cloud AI (TEE), or Frontier AI (Masked)).",
        },
        "private_files_mode": {
            "type": "string",
            "allowed": list(VALID_PRIVATE_FILES_MODES),
            "description": "Core setting 2: Where Private Files are handled (Local AI only or Private Cloud AI (TEE)).",
        },
        "mask_third_party_details": {
            "type": "boolean",
            "description": "Core setting 3: Mask PERSON, ORG, EMAIL, PHONE, LOC as typed tokens (DATE & AMOUNT stay plain; Hard Safety Floor always stays ON).",
        },
        "schema_exec_alias_columns": {
            "type": "boolean",
            "description": "Alias tabular column headers to col_M in Local Math / schema-exec (default True).",
        },
        "execution_lane": {
            "type": "string",
            "allowed": list(VALID_EXECUTION_LANES),
            "description": "Execution lane: masked_mirror (default), local_hands (optional local add-on), or single_target_cloud (isolated single-target opt-in).",
        },
        "lockdown": {
            "type": "boolean",
            "description": "Emergency Lockdown kill-switch forcing Local AI only, masking ON, and browser/desktop/web off.",
        },
        "custom_strip_terms": {
            "type": "array",
            "items_type": "string",
            "max_items": MAX_CUSTOM_STRIP_TERMS,
            "description": "People & Clients block list permanently removed before cloud handoff.",
        },
        "extra_system_prompt": {
            "type": "string",
            "max_length": MAX_EXTRA_SYSTEM_PROMPT_CHARS,
            "description": "Optional system guidance appended to proxied prompts.",
        },
        "local_chat_url": {
            "type": "string",
            "description": "Local loopback or Tailscale URL for local chat LLM (or empty).",
        },
        "local_chat_model": {
            "type": "string",
            "description": "Model ID for local chat LLM.",
        },
        "local_vision_url": {
            "type": "string",
            "description": "Local loopback or Tailscale URL for vision/OCR model (or empty).",
        },
        "local_vision_model": {
            "type": "string",
            "description": "Model ID for local vision model (or empty).",
        },
        "default_cloud_target": {
            "type": "string",
            "description": "Default Airlock cloud target model ID (or empty).",
        },
        "openweight_zdr_model": {
            "type": "string",
            "description": "Model ID for opt-in Private Cloud AI (TEE) / Policy ZDR inference (or empty).",
        },
        "mirror_mode": {
            "type": "string",
            "allowed": list(VALID_MIRROR_MODES),
            "description": "Masked mirror persistence mode.",
        },
        "mirror_auto_onboard_projects": {
            "type": "boolean",
            "description": "Allow automatic mirror onboarding for new workspaces.",
        },
        "mirror_strict_allowlist": {
            "type": "array",
            "items_type": "string",
            "max_items": MAX_MIRROR_STRICT_ALLOWLIST,
            "description": "Relative path / fnmatch patterns marked Normal (applies only to soft-detected Private files; Hard-Floor secrets remain blocked).",
        },
        "mirror_strict_additions": {
            "type": "array",
            "items_type": "string",
            "max_items": MAX_MIRROR_STRICT_ALLOWLIST,
            "description": "Relative path / fnmatch patterns manually marked Private (STRICT) for mirror exclusion.",
        },
        "encrypt_pseudonym_maps": {
            "type": "boolean",
            "description": "Encrypt mirror pseudonym maps at rest with AES-256-GCM (NIST PQ Level 5) and separated OS Keychain/Keystore.",
        },
        "reconciler_review_mode": {
            "type": "string",
            "allowed": list(VALID_RECONCILER_REVIEW_MODES),
            "description": "Local LLM reconciler review mode before applying mirror edits.",
        },
        "sandbox_allow_edits": {
            "type": "boolean",
            "description": "Permit sandboxed mirror file edits (always staged for Review & Apply).",
        },
        "sandbox_edit_approval": {
            "type": "string",
            "allowed": list(VALID_SANDBOX_EDIT_APPROVALS),
            "description": "Approval policy for applying sandbox mirror edits (always 'ask').",
        },
        "sandbox_allow_exec": {
            "type": "boolean",
            "description": "Permit sandboxed command execution inside masked mirrors.",
        },
        "sandbox_allow_subagents": {
            "type": "boolean",
            "description": "Permit sandboxed subagents.",
        },
        "sandbox_subagent_max_parallel": {
            "type": "integer",
            "min": MIN_SANDBOX_SUBAGENT_MAX_PARALLEL,
            "max": MAX_SANDBOX_SUBAGENT_MAX_PARALLEL,
            "description": "Maximum parallel sandbox subagents (1-5, default 3).",
        },
        "sandbox_prefer_deterministic_tables": {
            "type": "boolean",
            "description": "Prefer local Tier 0 deterministic SQL/schema execution for tabular files.",
        },
        "sandbox_git_mode": {
            "type": "string",
            "allowed": list(VALID_SANDBOX_GIT_MODES),
            "description": "Git commit/push policy for reconciled edits ('ask' or 'disabled').",
        },
        "sandbox_action_approval": {
            "type": "string",
            "allowed": list(VALID_SANDBOX_ACTION_APPROVALS),
            "description": "Approval mode for sandboxed tool actions.",
        },
        "sandbox_harness_mode": {
            "type": "string",
            "allowed": list(VALID_SANDBOX_HARNESS_MODES),
            "description": "Sandbox runtime harness mode.",
        },
        "sandbox_preflight_approval": {
            "type": "boolean",
            "description": "Require preflight approval before running sandbox tasks.",
        },
        "sandbox_max_turns": {
            "type": "integer",
            "min": 2,
            "max": 16,
            "description": "Maximum turns per sandbox run.",
        },
        "sandbox_max_wall_seconds": {
            "type": "integer",
            "min": MIN_SANDBOX_MAX_WALL_SECONDS,
            "max": MAX_SANDBOX_MAX_WALL_SECONDS,
            "description": "Maximum wall-clock seconds per sandbox run.",
        },
        "sandbox_inherit_workspace_rules": {
            "type": "boolean",
            "description": "Inherit masked workspace instruction files inside sandbox.",
        },
        "comms_personal_mode": {
            "type": "string",
            "allowed": list(VALID_COMMS_PERSONAL_MODES),
            "description": "Personal communications connector access mode.",
        },
        "image_policy_mode": {
            "type": "string",
            "allowed": list(VALID_IMAGE_POLICY_MODES),
            "description": "Images & Screenshots policy ('local_only' or 'ask').",
        },
        "enable_ocr_fallback": {
            "type": "boolean",
            "description": "Allow local offline OCR fallback when local vision LLM is unavailable.",
        },
        "web_search_policy_mode": {
            "type": "string",
            "allowed": list(VALID_WEB_SEARCH_POLICY_MODES),
            "description": "Privacy-minimized logged-out public web search policy.",
        },
        "web_search_backend": {
            "type": "string",
            "allowed": list(VALID_WEB_SEARCH_BACKENDS),
            "description": "Search backend used for minimized web queries.",
        },
        "searxng_url": {
            "type": "string",
            "description": "Local loopback or Tailscale URL for self-hosted SearXNG (or empty).",
        },
        "browser_interaction_mode": {
            "type": "string",
            "allowed": list(VALID_BROWSER_INTERACTION_MODES),
            "description": "Optional Local Add-on browser automation mode (default 'off').",
        },
        "browser_allowed_domains": {
            "type": "array",
            "items_type": "string",
            "max_items": 100,
            "description": "Allowlisted domains for browser automation (required for Lane 3).",
        },
        "desktop_control_mode": {
            "type": "string",
            "allowed": list(VALID_DESKTOP_CONTROL_MODES),
            "description": "Optional Local Add-on desktop UI control mode (default 'off').",
        },
        "desktop_allowed_apps": {
            "type": "array",
            "items_type": "string",
            "max_items": MAX_DESKTOP_ALLOWED_APPS,
            "description": "Allowlisted non-sensitive desktop apps (sensitive system apps are permanently blocked).",
        },
        "gliner_auto_learn_enabled": {
            "type": "boolean",
            "description": "Enable scheduled local GLiNER entity-masker auto-learning.",
        },
    }
    return specs


def build_control_settings_schema(
    current: ControlCenterSettings | None = None,
    *,
    defaults: ControlCenterSettings | None = None,
) -> dict[str, dict[str, Any]]:
    """Build complete key->schema descriptor dict covering 100% of `ControlCenterSettings`."""
    def_obj = defaults if defaults is not None else ControlCenterSettings()
    cur_obj = current if current is not None else def_obj
    def_dict = def_obj.to_dict()
    cur_dict = cur_obj.to_dict()
    specs = _control_settings_field_specs()

    out: dict[str, dict[str, Any]] = {}
    for dc_field in dataclasses.fields(ControlCenterSettings):
        name = dc_field.name
        if name == "updated_at":
            continue
        def_val = def_dict.get(name)
        cur_val = cur_dict.get(name)
        meta = dict(specs.get(name, {}))
        if "type" not in meta:
            if isinstance(def_val, bool):
                meta["type"] = "boolean"
            elif isinstance(def_val, int):
                meta["type"] = "integer"
            elif isinstance(def_val, float):
                meta["type"] = "number"
            elif isinstance(def_val, list):
                meta["type"] = "array"
            elif isinstance(def_val, dict):
                meta["type"] = "object"
            else:
                meta["type"] = "string"
        meta["default"] = def_val
        meta["current"] = cur_val
        out[name] = meta
    return out


def _parse_config_cli_value(key: str, raw_value: str, field_schema: Mapping[str, Any]) -> Any:
    """Strictly parse a CLI string value according to its schema type (fail-closed)."""
    ftype = str(field_schema.get("type") or "string")
    stripped = raw_value.strip()

    if ftype == "boolean":
        low = stripped.lower()
        if low in ("true", "1", "yes", "on"):
            return True
        if low in ("false", "0", "no", "off"):
            return False
        raise ControlCenterValidationError(
            f"Invalid boolean value {raw_value!r} for {key!r}; expected true/false."
        )

    if ftype == "integer":
        if not re.fullmatch(r"[+-]?\d+", stripped):
            raise ControlCenterValidationError(
                f"Invalid integer value {raw_value!r} for {key!r}."
            )
        return int(stripped)

    if ftype == "number":
        if stripped.lower() in ("true", "false"):
            raise ControlCenterValidationError(
                f"Invalid numeric value {raw_value!r} for {key!r}."
            )
        try:
            fval = float(stripped)
        except ValueError as exc:
            raise ControlCenterValidationError(
                f"Invalid numeric value {raw_value!r} for {key!r}."
            ) from exc
        if not math.isfinite(fval):
            raise ControlCenterValidationError(
                f"Non-finite numeric value {raw_value!r} for {key!r}."
            )
        return fval

    if ftype == "array":
        if stripped.startswith("["):
            if any((ord(ch) < 32 and ch not in "\r\n\t") or ord(ch) == 127 for ch in raw_value):
                raise ControlCenterValidationError(
                    f"Value for {key!r} must not contain control characters."
                )
            try:
                parsed = json.loads(stripped)
            except ValueError as exc:
                raise ControlCenterValidationError(
                    f"Invalid JSON array for {key!r}: {exc}"
                ) from exc
            if not isinstance(parsed, list):
                raise ControlCenterValidationError(
                    f"Value for {key!r} must be a JSON array of strings."
                )
            return parsed
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_value):
            raise ControlCenterValidationError(
                f"Value for {key!r} must not contain control characters."
            )
        if not stripped:
            return []
        return [seg.strip() for seg in raw_value.split(",") if seg.strip()]

    if ftype == "object":
        try:
            parsed = json.loads(stripped)
        except ValueError as exc:
            raise ControlCenterValidationError(
                f"Invalid JSON object for {key!r}: {exc}"
            ) from exc
        if not isinstance(parsed, dict):
            raise ControlCenterValidationError(
                f"Value for {key!r} must be a JSON object."
            )
        return parsed

    return raw_value


def _run_config(args: argparse.Namespace) -> int:
    action = str(args.config_action)
    settings_path = resolve_control_settings_path(getattr(args, "settings_path", None))
    as_json = bool(getattr(args, "json", False))
    path_label = str(settings_path) if settings_path is not None else ":memory:"

    def _require_persistent_path(cmd_label: str) -> Path:
        if settings_path is None:
            raise ContractValidationError(
                f"`config {cmd_label}` requires a persistent --settings-path (not ':memory:')."
            )
        return settings_path

    def _is_persisted(target: Path | None) -> bool:
        if target is None:
            return False
        reject_symlinks(
            target,
            error_cls=TelemetrySecurityError,
            label="control center settings path",
        )
        try:
            st = os.lstat(target)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise TelemetrySecurityError(
                f"Refusing to inspect control center settings {target}: {exc}"
            ) from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise TelemetrySecurityError(
                f"Refusing symlink or non-regular control center settings path: {target}"
            )
        return True

    if action == "show":
        persisted = _is_persisted(settings_path)
        store = ControlCenterStore(path=settings_path)
        current = store.get()
        payload = {
            "schema_version": CONTROL_CENTER_SCHEMA_VERSION,
            "settings_path": path_label,
            "persisted": persisted,
            "default_engine": current.default_engine,
            "private_files_mode": current.private_files_mode,
            "mask_third_party_details": current.mask_third_party_details,
            "execution_lane": current.execution_lane,
            "settings": current.to_dict(),
        }
        if as_json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"Control Center settings ({CONTROL_CENTER_SCHEMA_VERSION})")
            print(f"  Path: {path_label} ({'persisted' if persisted else 'defaults'})")
            print(
                f"  Core settings: default_engine={current.default_engine}, "
                f"private_files_mode={current.private_files_mode}, "
                f"mask_third_party_details={current.mask_third_party_details}, "
                f"execution_lane={current.execution_lane}"
            )
            for k, v in current.to_dict().items():
                if k == "schema_version":
                    continue
                print(f"  {k}: {json.dumps(v, ensure_ascii=False)}")
        return 0

    if action == "schema":
        _is_persisted(settings_path)
        store = ControlCenterStore(path=settings_path)
        current = store.get()
        fields_schema = build_control_settings_schema(current)
        payload = {
            "schema_version": CONTROL_CENTER_SCHEMA_VERSION,
            "settings_path": path_label,
            "default_engines": list(VALID_DEFAULT_ENGINES),
            "private_files_modes": list(VALID_PRIVATE_FILES_MODES),
            "execution_lanes": list(EXECUTION_LANES),
            "hard_locked_entities": list(HARD_LOCKED_STRIP_ENTITIES),
            "tunable_entities": list(TUNABLE_ENTITY_LABELS),
            "fields": fields_schema,
        }
        if as_json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"Control Center settings schema ({CONTROL_CENTER_SCHEMA_VERSION})")
            print(f"  Path: {path_label}")
            print(f"  Default engines: {', '.join(VALID_DEFAULT_ENGINES)}")
            print(f"  Private files modes: {', '.join(VALID_PRIVATE_FILES_MODES)}")
            print(f"  Execution lanes: {', '.join(EXECUTION_LANES)}")
            for name, spec in fields_schema.items():
                constraints: list[str] = []
                if "allowed" in spec:
                    constraints.append("allowed=" + "|".join(str(x) for x in spec["allowed"]))
                if "min" in spec or "max" in spec:
                    constraints.append(f"range=[{spec.get('min')}, {spec.get('max')}]")
                if "max_items" in spec:
                    constraints.append(f"max_items={spec['max_items']}")
                if "max_length" in spec:
                    constraints.append(f"max_length={spec['max_length']}")
                c_str = f" ({', '.join(constraints)})" if constraints else ""
                print(
                    f"  {name}: {spec['type']}{c_str} "
                    f"default={json.dumps(spec['default'], ensure_ascii=False)} "
                    f"current={json.dumps(spec['current'], ensure_ascii=False)}"
                )
        return 0

    if action == "set":
        target_path = _require_persistent_path("set")
        store = ControlCenterStore(path=target_path)
        current = store.get()
        fields_schema = build_control_settings_schema(current)
        patch: dict[str, Any] = {}
        updated_keys: list[str] = []

        for raw_item in args.assignments:
            if "=" not in raw_item:
                raise ControlCenterValidationError(
                    f"Invalid assignment {raw_item!r}; expected KEY=VALUE."
                )
            raw_key, raw_val = raw_item.split("=", 1)
            key = raw_key.strip()
            if not key:
                raise ControlCenterValidationError(
                    f"Empty key in assignment {raw_item!r}; expected KEY=VALUE."
                )

            if key.startswith("entity_policies."):
                entity_label = key.split(".", 1)[1].strip().upper()
                if not entity_label or entity_label not in ALL_ENTITY_LABELS:
                    raise ControlCenterValidationError(
                        f"Unknown entity_policies category {entity_label!r}; "
                        f"valid categories: {', '.join(ALL_ENTITY_LABELS)}."
                    )
                act = raw_val.strip().lower()
                if act not in VALID_ENTITY_ACTIONS:
                    raise ControlCenterValidationError(
                        f"Invalid action {act!r} for entity_policies.{entity_label}; "
                        f"expected one of: {', '.join(sorted(VALID_ENTITY_ACTIONS))}."
                    )
                ep_patch = patch.setdefault("entity_policies", {})
                if not isinstance(ep_patch, dict):
                    raise ControlCenterValidationError("entity_policies patch must be an object.")
                ep_patch[entity_label] = act
                updated_keys.append(f"entity_policies.{entity_label}")
                continue

            if key in ("preset", "normie_preset", "posture"):
                preset_val = raw_val.strip().lower()
                if preset_val in ("lockdown", "maximum_privacy"):
                    patch["lockdown"] = True
                    updated_keys.append("lockdown")
                    continue
                if preset_val == "balanced":
                    patch["lockdown"] = False
                    patch["default_engine"] = "frontier_masked"
                    patch["private_files_mode"] = "local_only"
                    patch["mask_third_party_details"] = True
                    updated_keys.extend(["lockdown", "default_engine", "private_files_mode", "mask_third_party_details"])
                    continue
                raise ControlCenterValidationError(
                    f"Legacy preset/posture {preset_val!r} is retired; set default_engine, private_files_mode, mask_third_party_details, or lockdown."
                )

            if key not in fields_schema:
                raise ControlCenterValidationError(
                    f"Unknown settings key {key!r}. Run `privacy-gateway-v2 config schema` to inspect valid keys."
                )

            parsed_val = _parse_config_cli_value(key, raw_val, fields_schema[key])
            patch[key] = parsed_val
            updated_keys.append(key)

        updated = store.update(patch, strict=True)
        payload = {
            "ok": True,
            "settings_path": str(target_path),
            "updated_keys": list(dict.fromkeys(updated_keys)),
            "settings": updated.to_dict(),
        }
        if as_json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"Updated {len(payload['updated_keys'])} setting(s) in {target_path}:")
            for k in payload["updated_keys"]:
                if k.startswith("entity_policies."):
                    lbl = k.split(".", 1)[1]
                    print(f"  {k} = {updated.entity_policies.get(lbl)!r}")
                elif k in ("preset", "normie_preset"):
                    print(f"  {k} = {updated.normie_preset!r} (posture={updated.posture!r})")
                else:
                    print(f"  {k} = {json.dumps(updated.to_dict().get(k), ensure_ascii=False)}")
        return 0

    if action == "strip":
        strip_act = str(args.strip_action)
        if strip_act == "list":
            _is_persisted(settings_path)
            store = ControlCenterStore(path=settings_path)
            terms = list(store.get().custom_strip_terms)
            payload = {
                "settings_path": path_label,
                "custom_strip_terms": terms,
                "count": len(terms),
            }
            if as_json:
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            elif not terms:
                print("No custom strip terms configured.")
            else:
                for term in terms:
                    print(f"- {term}")
            return 0

        target_path = _require_persistent_path(f"strip {strip_act}")
        store = ControlCenterStore(path=target_path)
        existing = list(store.get().custom_strip_terms)
        clean_inputs = [t.strip() for t in (args.terms or ()) if isinstance(t, str) and t.strip()]
        if not clean_inputs or len(clean_inputs) != len(args.terms or ()):
            raise ControlCenterValidationError("All strip terms must be non-empty strings.")

        if strip_act == "add":
            prev_lower = {t.lower() for t in existing}
            updated = store.update({"custom_strip_terms": [*existing, *clean_inputs]})
            added = [t for t in updated.custom_strip_terms if t.lower() not in prev_lower]
            payload = {
                "ok": True,
                "settings_path": str(target_path),
                "added": added,
                "custom_strip_terms": list(updated.custom_strip_terms),
                "count": len(updated.custom_strip_terms),
            }
            if as_json:
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            else:
                print(
                    f"Added {len(added)} strip term(s); total configured: {len(updated.custom_strip_terms)}."
                )
            return 0

        if strip_act == "remove":
            remove_lower = {t.lower() for t in clean_inputs}
            remaining = [t for t in existing if t.lower() not in remove_lower]
            removed = [t for t in existing if t.lower() in remove_lower]
            removed_lower = {t.lower() for t in removed}
            not_found = [t for t in clean_inputs if t.lower() not in removed_lower]
            updated = store.update({"custom_strip_terms": remaining})
            payload = {
                "ok": True,
                "settings_path": str(target_path),
                "removed": removed,
                "not_found": not_found,
                "custom_strip_terms": list(updated.custom_strip_terms),
                "count": len(updated.custom_strip_terms),
            }
            if as_json:
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            else:
                print(
                    f"Removed {len(removed)} strip term(s); total configured: {len(updated.custom_strip_terms)}."
                )
            return 0

        raise ContractValidationError(f"Unsupported strip action: {strip_act!r}.")

    if action == "strict":
        strict_act = str(args.strict_action)
        if strict_act == "list":
            _is_persisted(settings_path)
            store = ControlCenterStore(path=settings_path)
            patterns = list(store.get().mirror_strict_allowlist)
            payload = {
                "settings_path": path_label,
                "mirror_strict_allowlist": patterns,
                "count": len(patterns),
            }
            if as_json:
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            elif not patterns:
                print("No mirror_strict_allowlist patterns configured.")
            else:
                for pat in patterns:
                    print(f"- {pat}")
            return 0

        target_path = _require_persistent_path(f"strict {strict_act}")
        store = ControlCenterStore(path=target_path)
        existing = list(store.get().mirror_strict_allowlist)
        raw_patterns: list[str] = []
        for p in args.patterns or ():
            if not isinstance(p, str):
                raise ControlCenterValidationError("All strict allowlist patterns must be non-empty strings.")
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in p):
                raise ControlCenterValidationError(
                    "mirror_strict_allowlist entries must not contain control characters."
                )
            cleaned_p = p.strip()
            if not cleaned_p:
                raise ControlCenterValidationError("All strict allowlist patterns must be non-empty strings.")
            raw_patterns.append(cleaned_p)
        if not raw_patterns:
            raise ControlCenterValidationError("All strict allowlist patterns must be non-empty strings.")
        normalized_inputs = list(
            ControlCenterSettings(mirror_strict_allowlist=tuple(raw_patterns)).mirror_strict_allowlist
        )

        if strict_act == "allow":
            prev_set = set(existing)
            updated = store.update({"mirror_strict_allowlist": [*existing, *normalized_inputs]})
            allowed = [p for p in updated.mirror_strict_allowlist if p not in prev_set]
            payload = {
                "ok": True,
                "settings_path": str(target_path),
                "allowed": allowed,
                "mirror_strict_allowlist": list(updated.mirror_strict_allowlist),
                "count": len(updated.mirror_strict_allowlist),
            }
            if as_json:
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            else:
                print(
                    f"Allowed {len(allowed)} STRICT pattern(s); total configured: {len(updated.mirror_strict_allowlist)}."
                )
            return 0

        if strict_act == "deny":
            deny_set = set(normalized_inputs)
            remaining = [p for p in existing if p not in deny_set]
            removed = [p for p in existing if p in deny_set]
            not_found = [p for p in normalized_inputs if p not in set(removed)]
            updated = store.update({"mirror_strict_allowlist": remaining})
            payload = {
                "ok": True,
                "settings_path": str(target_path),
                "removed": removed,
                "not_found": not_found,
                "mirror_strict_allowlist": list(updated.mirror_strict_allowlist),
                "count": len(updated.mirror_strict_allowlist),
            }
            if as_json:
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            else:
                print(
                    f"Removed {len(removed)} STRICT allowlist pattern(s); "
                    f"total configured: {len(updated.mirror_strict_allowlist)}."
                )
            return 0

        raise ContractValidationError(f"Unsupported strict action: {strict_act!r}.")

    if action == "reset":
        if not bool(getattr(args, "confirm", False)):
            raise ContractValidationError(
                "Refusing to reset Control Center settings without explicit --confirm flag."
            )
        target_path = _require_persistent_path("reset")
        store = ControlCenterStore(path=target_path)
        reset_settings = store.reset()
        payload = {
            "ok": True,
            "reset": True,
            "settings_path": str(target_path),
            "settings": reset_settings.to_dict(),
        }
        if as_json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"Reset Control Center settings to defaults in {target_path}.")
        return 0

    raise ContractValidationError(f"Unsupported config action: {action!r}.")


def _run_selftest(args: argparse.Namespace) -> int:
    report = run_proxy_selftest()
    if bool(getattr(args, "json", False)):
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2, allow_nan=False))
    else:
        print(format_selftest_report(report))
    return 0 if report.ok else 1


def _run_doctor(args: argparse.Namespace) -> int:
    report = run_environment_doctor(
        state_dir=getattr(args, "state_dir", None),
        skip_sandbox=bool(getattr(args, "skip_sandbox", False)),
    )
    if bool(getattr(args, "json", False)):
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2, allow_nan=False))
    else:
        print(format_doctor_report(report))
    return 0 if report.ok else 1


def _run_launcher(args: argparse.Namespace) -> int:
    cmd = str(args.command)
    agent = str(args.agent) if cmd == "run" else cmd
    raw_agent_args = list(getattr(args, "agent_args", ()) or ())
    res = run_agent(
        agent,
        raw_agent_args,
        host=str(getattr(args, "host", DEFAULT_PROXY_HOST)),
        port=int(getattr(args, "port", DEFAULT_PROXY_PORT)),
        no_autostart=bool(getattr(args, "no_autostart", False)),
        allow_oauth_unproxied=bool(getattr(args, "allow_oauth_unproxied", False)),
    )
    return int(res.exit_code)


def _run_service(args: argparse.Namespace) -> int:
    action = str(args.service_action)
    as_json = bool(getattr(args, "json", False))

    if action == "install":
        res = install_background_service(
            host=str(getattr(args, "host", DEFAULT_PROXY_HOST)),
            port=int(getattr(args, "port", DEFAULT_PROXY_PORT)),
            dry_run=bool(getattr(args, "dry_run", False)),
        )
        if as_json:
            print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2, allow_nan=False))
        else:
            print(format_service_install_result(res))
        return 0 if res.ok else 1

    if action == "status":
        res_st = get_background_service_status(
            host=str(getattr(args, "host", DEFAULT_PROXY_HOST)),
            port=int(getattr(args, "port", DEFAULT_PROXY_PORT)),
        )
        if as_json:
            print(json.dumps(res_st.to_dict(), ensure_ascii=False, indent=2, allow_nan=False))
        else:
            print(format_service_status_result(res_st))
        return 0

    if action == "uninstall":
        res_un = uninstall_background_service(
            dry_run=bool(getattr(args, "dry_run", False)),
        )
        if as_json:
            print(json.dumps(res_un.to_dict(), ensure_ascii=False, indent=2, allow_nan=False))
        else:
            print(format_service_uninstall_result(res_un))
        return 0 if res_un.ok else 1

    raise ContractValidationError(f"Unsupported service action: {action!r}.")


def dispatch_v2_command(args: argparse.Namespace) -> int | None:
    """Dispatch a v2 subcommand; returns `None` if `args.command` is a v1 command."""
    cmd = getattr(args, "command", None)
    if cmd not in V2_COMMANDS:
        return None
    try:
        if cmd == "config":
            return _run_config(args)
        if cmd == "selftest":
            return _run_selftest(args)
        if cmd == "doctor":
            return _run_doctor(args)
        if cmd == "run" or cmd in SUPPORTED_AGENTS:
            return _run_launcher(args)
        if cmd == "service":
            return _run_service(args)
        if cmd == "init":
            return _run_init(args)
        if cmd == "mcp":
            return _run_mcp(args)
        if cmd == "proposals":
            return _run_proposals(args)
        if cmd == "route":
            return _run_route(args)
        if cmd == "airlock":
            return _run_airlock(args)
        if cmd == "restore":
            return _run_restore(args)
        if cmd == "schema-exec":
            return _run_schema_exec(args)
        if cmd == "serve":
            return _run_serve(args)
        if cmd == "audit":
            return _run_audit(args)
        if cmd == "dashboard":
            return _run_dashboard(args)
        if cmd == "bench":
            return _run_bench(args)
        if cmd == "atlas":
            return _run_atlas(args)
        if cmd == "mirror":
            return _run_mirror(args)
        if cmd == "seed":
            return _run_seed(args)
        if cmd == "vision":
            return _run_vision(args)
        if cmd == "search":
            return _run_search(args)
        if cmd in ("vault-index", "vault-search"):
            try:
                return _run_vault_index(args) if cmd == "vault-index" else _run_vault_search(args)
            except (
                sqlite3.Error,
                OSError,
                VaultIndexError,
                VaultSecurityError,
                CoreGatewayError,
                ValueError,
            ) as exc:
                print(f"privacy-gateway {cmd}: {exc}", file=sys.stderr)
                return 2
    except (CoreGatewayError, AirlockError, ValueError) as exc:
        print(f"privacy-gateway {cmd}: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"privacy-gateway {cmd}: {exc}", file=sys.stderr)
        return 1
    return 0


def build_v2_parser() -> argparse.ArgumentParser:
    """Build a standalone parser exposing all v2 privacy, vault, and proxy subcommands."""
    parser = argparse.ArgumentParser(
        prog="python3 -m gateway.v2_cli",
        description="Local-first privacy router, Airlock, Vault search, Schema SQL, and proxy CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    register_v2_subparsers(sub)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Standalone entrypoint for `python3 -m gateway.v2_cli ...`."""
    parser = build_v2_parser()
    args = parser.parse_args(argv)
    rc = dispatch_v2_command(args)
    return 0 if rc is None else int(rc)


__all__ = [
    "DEFAULT_AIRLOCK_MODEL",
    "DEFAULT_AUDIT_LEDGER_RELPATH",
    "DEFAULT_CONTROL_SETTINGS_RELPATH",
    "DEFAULT_EMBED_DIM",
    "DEFAULT_EMBED_MODEL",
    "DEFAULT_EMBED_URL",
    "DEFAULT_LAUNCHAGENT_LABEL",
    "DEFAULT_LAUNCHAGENT_RELPATH",
    "DEFAULT_LLM_PROBE_TIMEOUT_S",
    "DEFAULT_LOCAL_LLM_PROBE_TARGETS",
    "DEFAULT_LOCAL_LLM_URL",
    "DEFAULT_LOCAL_MODEL",
    "DEFAULT_MAX_ATTEMPTS",
    "DEFAULT_MAX_COST_USD",
    "DEFAULT_MAX_PARALLEL_CALLS",
    "DEFAULT_MIRRORS_RELPATH",
    "DEFAULT_PROPOSALS_RELPATH",
    "DEFAULT_RERANK_MODEL",
    "DEFAULT_RERANK_URL",
    "DEFAULT_VAULT_DB_RELPATH",
    "MAX_CLI_INPUT_BYTES",
    "MAX_TABULAR_FILE_BYTES",
    "MAX_TABULAR_ROWS",
    "MAX_VAULT_ENTRIES",
    "MAX_VAULT_FILE_BYTES",
    "V2_COMMANDS",
    "VAULT_SHARING_WARNING",
    "V2RuntimeConfig",
    "build_control_settings_schema",
    "build_default_audit_ledger",
    "build_default_availability",
    "build_default_dispatcher",
    "build_default_mcp_server",
    "build_default_pricing",
    "build_default_proxy_server",
    "build_default_router",
    "build_default_spend_guard",
    "build_mcp_client_configs",
    "build_mirror_status_provider",
    "build_mirror_strict_excluded_provider",
    "build_v2_parser",
    "default_audit_ledger_path",
    "default_control_settings_path",
    "default_mirrors_root",
    "default_proposals_dir",
    "default_vault_db_path",
    "detect_local_llm_servers",
    "dispatch_v2_command",
    "get_vault_index_stats",
    "load_runtime_config",
    "main",
    "register_v2_subparsers",
    "resolve_control_settings_path",
    "resolve_proposals_dir",
    "restore_airlock_text",
    "write_launchagent_plist",
]


if __name__ == "__main__":
    raise SystemExit(main())
