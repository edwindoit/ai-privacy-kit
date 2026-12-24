"""Unified v2 privacy, vault, and proxy CLI subcommands for `ai-privacy-kit` (stdlib only).

Runnable either via `python3 -m gateway.cli <cmd>` (via `register_v2_subparsers`)
or directly via `python3 -m gateway.v2_cli <cmd>`:
  - `route`: pure local dry-run via `PrivacyRouter.route` (0 network calls)
  - `airlock`: pure local Airlock mask + optional 0600 vault export & round-trip check (0 network calls)
  - `restore`: locally restore Airlock tokens/surrogates using a 0600 `airlock_vault.v1` JSON map (0 network calls)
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
import os
import re
import secrets
import sqlite3
import stat
import sys
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .atlas import cli as atlas_cli
from .core.airlock import AirlockConfig, AirlockMode, AirlockSession, VAULT_SCHEMA_VERSION
from .core.contracts import (
    AUDIT_SCHEMA_VERSION,
    ContractValidationError,
    CoreGatewayError,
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
from .core.control_center import ControlCenterSettings, ControlCenterStore
from .core.egress import SpendGuard, enforce_local_fallback_policy
from .core.dashboard import (
    DASHBOARD_SCHEMA_VERSION,
    build_synthetic_demo_entries,
    compute_dashboard_analytics,
    export_dashboard_html,
    load_ledger_dashboard_entries,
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
from .core.telemetry import AuditLedger, TelemetrySecurityError, open_parent_dir_nofollow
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

DEFAULT_MAX_COST_USD = 0.50
DEFAULT_MAX_ATTEMPTS = 2
DEFAULT_MAX_PARALLEL_CALLS = 4

_HARD_REDACTED_MARKER_RE = re.compile(r"^\[[A-Z_]+_REDACTED\]$")

V2_COMMANDS: frozenset[str] = frozenset({
    "route",
    "airlock",
    "restore",
    "schema-exec",
    "serve",
    "audit",
    "dashboard",
    "bench",
    "atlas",
    "vault-index",
    "vault-search",
    "mirror",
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


def build_mirror_strict_excluded_provider(
    mirrors_root: Path | str | None = None,
) -> Callable[[], list[str]]:
    """Build a read-only provider listing STRICT-excluded relative paths across onboarded mirrors."""
    root = Path(mirrors_root).expanduser() if mirrors_root is not None else default_mirrors_root()

    def _provider() -> list[str]:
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
            map_path = state_dir / "pseudonym_map.json"
            try:
                mst = os.lstat(map_path)
            except OSError:
                continue
            if stat.S_ISLNK(mst.st_mode) or not stat.S_ISREG(mst.st_mode):
                continue
            try:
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
        if self.airlock_mode not in ("typed_token", "plausible_surrogate"):
            raise ContractValidationError(f"Unsupported airlock_mode: {self.airlock_mode!r}.")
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


def load_runtime_config(env: Mapping[str, str] | None = None) -> V2RuntimeConfig:
    """Load generic v2 gateway settings from environment variables with fail-closed defaults."""
    source: Mapping[str, str] = os.environ if env is None else env

    raw_local_url = (
        source.get("AI_PRIVACY_KIT_LOCAL_URL")
        or source.get("LOCAL_LLM_BASE_URL")
        or source.get("LLAMA_SERVER_URL")
        or DEFAULT_LOCAL_LLM_URL
    )
    local_url = _normalize_chat_completions_url(raw_local_url)
    local_model = (source.get("AI_PRIVACY_KIT_LOCAL_MODEL") or DEFAULT_LOCAL_MODEL).strip()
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

    control_settings_path = resolve_control_settings_path(None, env=source)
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
    if airlock_mode_raw not in ("typed_token", "plausible_surrogate"):
        raise ContractValidationError(
            f"Invalid AI_PRIVACY_KIT_AIRLOCK_MODE: {airlock_mode_raw!r}."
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
    if vault_mode not in ("typed_token", "plausible_surrogate"):
        raise ContractValidationError(f"Unsupported airlock vault mode {vault_mode!r}.")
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
    """Restore Airlock tokens/surrogates in a single longest-token-first pass (no cascade replace)."""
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
        choices=("typed_token", "plausible_surrogate"),
        help="Airlock masking mode (defaults to AI_PRIVACY_KIT_AIRLOCK_MODE or typed_token).",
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
        help="Locally restore Airlock tokens/surrogates using a 0600 local vault JSON (0 network calls).",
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
        choices=("typed_token", "plausible_surrogate"),
        help="Airlock masking mode for Tier 3A (defaults to AI_PRIVACY_KIT_AIRLOCK_MODE or typed_token).",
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
        help="Persistent per-project Masked Sandbox Mirror (onboard, list, sync, status, diff, apply, rotate, sandbox).",
    )
    mir_sub = mir.add_subparsers(dest="mirror_action", required=True)
    for act_name, act_help in (
        ("onboard", "Standard one-step onboarding for any local repo or Obsidian vault (auto-profile + sync + Seatbelt check)."),
        ("list", "List all onboarded masked mirrors in the local project registry."),
        ("sync", "Incrementally sync real workspace into its masked mirror."),
        ("status", "Show metadata-only masked mirror health and pending diffs."),
        ("diff", "Inspect un-masked Mirror -> Real diffs and conflict checks."),
        ("apply", "Un-mask, reconcile, and apply approved mirror edits back to real files."),
        ("rotate", "Rotate project pseudonym IDs and rebuild the masked mirror cleanly."),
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
        elif act_name != "list":
            mp.add_argument("--project-id", "--project", dest="project_id", default=None, help="Registered project ID.")
            mp.add_argument("--source-root", "--source", dest="source_root", default=None, help="Source workspace folder (optional if already onboarded).")
            mp.add_argument("--profile", choices=("vault", "code"), default="code", help="Mirror profile (default: code).")
            mp.add_argument("--include-strict", action="store_true", help="Include strict notes (default: excluded).")
            if act_name == "sync":
                mp.add_argument("--all", action="store_true", help="Incrementally sync all onboarded projects.")
                mp.add_argument("--force", action="store_true", help="Force full re-mask of every file.")
            if act_name == "apply":
                mp.add_argument("--dry-run", action="store_true", help="Preview changes without modifying real files.")
                mp.add_argument("--force-conflicts", action="store_true", help="Overwrite 3-way conflicting files.")
            if act_name == "sandbox":
                mp.add_argument("--no-network", action="store_true", help="Deny network inside Seatbelt sandbox.")
                mp.add_argument("cmd", nargs=argparse.REMAINDER, help="Command to execute inside masked sandbox.")
            if act_name == "ask":
                mp.add_argument("prompt", help="Question or task for MaskedSandboxAgent.")
                mp.add_argument("--allow-edits", action="store_true", help="Allow proposed edits inside the masked mirror (review with `mirror diff` / `mirror apply`).")
                mp.add_argument("--max-turns", type=int, default=None, help="Max multi-turn tool steps (defaults to persisted Control Center setting or 8).")
                mp.add_argument("--no-web-search", action="store_true", help="Disable privacy-stripped public web search.")
                mp.add_argument("--preset", choices=("auto", "local", "safe-frontier"), default=None)
        mp.add_argument("--json", action="store_true", help="Output JSON.")

    vis = sub.add_parser(
        "vision",
        help="Read a local image via local Vision LLM or offline OCR and Airlock-mask extracted text.",
    )
    vis.add_argument("image_path", help="Local image path (.png/.jpg/.webp/.gif/.heic).")
    vis.add_argument("--policy", choices=("strict", "balanced", "permissive"), default="balanced")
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
    warnings = [w.to_dict() for w in res.warnings]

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
        "clinical_guard_triggered": res.clinical_guard_triggered,
        "date_perturbation_applied": res.date_perturbation_applied,
        "warnings": warnings,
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
        if warnings:
            print(f"Quasi-identifier warnings: {len(warnings)}")
            for w in warnings:
                print(f"  - [{w['code']}] {w['message']}")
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
    sanitized = extract_sanitized_schema(tables, args.task)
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
    base_cfg = load_runtime_config()
    host = args.host if args.host is not None else base_cfg.proxy_host
    port = args.port if args.port is not None else base_cfg.proxy_port
    allow_tailscale = bool(args.allow_tailscale) or base_cfg.allow_tailscale_bind
    preset = normalize_preset(args.preset) if args.preset is not None else base_cfg.default_preset
    airlock_mode = args.airlock_mode if args.airlock_mode is not None else base_cfg.airlock_mode
    audit_path = Path(args.audit_log).expanduser() if args.audit_log else base_cfg.audit_ledger_path
    settings_path = (
        resolve_control_settings_path(args.settings_path)
        if getattr(args, "settings_path", None) is not None
        else base_cfg.control_settings_path
    )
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
    from .core.masked_mirror import (  # noqa: PLC0415
        MirrorProjectRegistry,
        ProjectMirrorConfig,
        ProjectPseudonymStore,
        apply_mirror_diff,
        inspect_mirror_diff,
        onboard_project_mirror,
        run_in_masked_sandbox,
        sync_project_mirror,
    )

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
        eff_exclude_strict = False if include_strict_flag else bool(cc_settings.mirror_exclude_strict)
        return dataclasses.replace(
            m_cfg,
            exclude_strict=eff_exclude_strict,
            custom_strip_terms=merged_terms,
            strict_allowlist=merged_allow,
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
        exclude_strict = (
            False
            if bool(args.include_strict)
            else (
                bool(cc_settings.mirror_exclude_strict)
                if cc_settings is not None
                else True
            )
        )
        rep = onboard_project_mirror(
            args.target_path,
            mirrors_root=mirrors_root,
            project_id=args.project_id,
            profile=args.profile,
            exclude_strict=exclude_strict,
            strict_allowlist=strict_allowlist,
            custom_strip_terms=merged_strip,
            verify_sandbox=not bool(args.no_verify_sandbox),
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
        for entry in reg.list_entries():
            cfg = _apply_control_settings_to_mirror(
                entry.to_config(),
                include_strict_flag=bool(args.include_strict),
            )
            res = sync_project_mirror(cfg, force_full=bool(args.force))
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
        res = sync_project_mirror(sync_cfg, force_full=bool(args.force))
        reg.upsert(sync_cfg, res)
        reg.save()
        print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2) if args.json else f"Mirror synced ({res.project_id}): synced={res.synced_files} unchanged={res.unchanged_files} strict_excluded={res.strict_excluded_count} ({res.elapsed_ms:.0f} ms)")
        return 0
    if action == "status":
        map_path = cfg.state_dir / "pseudonym_map.json"
        if not map_path.is_file():
            data: dict[str, Any] = {"project_id": cfg.project_id, "initialized": False}
        else:
            store = ProjectPseudonymStore.load(cfg.state_dir, cfg.project_id)
            diff_rep = inspect_mirror_diff(cfg) if (cfg.mirror_root / ".git").is_dir() else None
            data = {
                "project_id": cfg.project_id,
                "initialized": True,
                "profile": cfg.profile,
                "generation": store.generation,
                "tracked_files": len(store.file_manifest),
                "strict_excluded_files": sum(1 for m in store.file_manifest.values() if m.get("excluded_strict")),
                "pending_diff_files": len(diff_rep.files) if diff_rep else 0,
                "mirror_root": str(cfg.mirror_root),
            }
        print(json.dumps(data, ensure_ascii=False, indent=2) if args.json else f"Mirror {data['project_id']}: initialized={data['initialized']} tracked={data.get('tracked_files', 0)} pending_diffs={data.get('pending_diff_files', 0)}")
        return 0
    if action == "diff":
        rep = inspect_mirror_diff(cfg)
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
        res = apply_mirror_diff(
            cfg,
            dry_run=bool(args.dry_run),
            force_overwrite_conflicts=bool(args.force_conflicts),
        )
        print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2) if args.json else f"Mirror apply (dry_run={res.dry_run}): applied={len(res.applied_files)} conflicts={len(res.conflict_files)}")
        return 0
    if action == "rotate":
        rotate_cfg = _apply_control_settings_to_mirror(
            cfg,
            include_strict_flag=bool(args.include_strict),
        )
        store = ProjectPseudonymStore.load_or_create(
            rotate_cfg.state_dir,
            rotate_cfg.project_id,
            airlock_mode=rotate_cfg.airlock_mode,
        )
        store.rotate()
        res = sync_project_mirror(rotate_cfg, force_full=True)
        reg.upsert(rotate_cfg, res)
        reg.save()
        print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2) if args.json else f"Mirror rotated to generation {res.generation}: synced={res.synced_files}")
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
        from .core.sandbox_agent import (  # noqa: PLC0415
            MaskedSandboxAgent,
            SandboxAgentConfig,
            SandboxWorkspace,
        )
        from .core.web_search import PrivacyWebSearchClient, WebSearchConfig  # noqa: PLC0415

        rt_cfg = load_runtime_config()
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
        else:
            preset = normalize_preset(args.preset or "safe-frontier")
            max_turns_val = max(1, min(16, int(args.max_turns if args.max_turns is not None else 8)))
            agent_cfg = SandboxAgentConfig(
                max_turns=max_turns_val,
                allow_edits=bool(args.allow_edits),
                allow_web_search=bool(not args.no_web_search and preset != Preset.LOCAL),
                preset=preset,
            )
            local_url = rt_cfg.local_url
            local_model = rt_cfg.local_model
            ws_policy = "auto_minimize"
            ws_backend = "duckduckgo"
            ws_searxng = None

        use_frontier = bool(rt_cfg.frontier_url and preset != Preset.LOCAL)
        endpoint_url = _normalize_chat_completions_url(rt_cfg.frontier_url) if use_frontier and rt_cfg.frontier_url else local_url
        model_id = rt_cfg.frontier_model if use_frontier else local_model
        api_key = os.environ.get(rt_cfg.frontier_api_key_env, "").strip() if (use_frontier and rt_cfg.frontier_api_key_env) else ""

        def _cli_llm_turn(sys_prompt: str, messages: Sequence[Mapping[str, str]]) -> str:
            import urllib.request  # noqa: PLC0415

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
        agent = MaskedSandboxAgent(
            [SandboxWorkspace(cfg.project_id, cfg)],
            llm_fn=_cli_llm_turn,
            config=agent_cfg,
            web_search_client=ws_client,
        )
        res = agent.run(args.prompt)
        if args.json:
            payload = dict(res.to_audit_dict())
            payload["final_answer"] = res.final_answer
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(res.final_answer or f"[status={res.status}] {res.error}")
            if res.edited_files:
                print(
                    f"\n---\nProposed {len(res.edited_files)} edit(s) inside masked mirror. "
                    f"Inspect with `mirror diff --project {cfg.project_id}` and apply with `mirror apply --project {cfg.project_id}`."
                )
        return 0 if res.status == "ok" else 1
    raise ContractValidationError(f"Unsupported mirror action: {action!r}.")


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


def dispatch_v2_command(args: argparse.Namespace) -> int | None:
    """Dispatch a v2 subcommand; returns `None` if `args.command` is a v1 command."""
    cmd = getattr(args, "command", None)
    if cmd not in V2_COMMANDS:
        return None
    try:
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
    except (CoreGatewayError, ValueError) as exc:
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
    "DEFAULT_LOCAL_LLM_URL",
    "DEFAULT_LOCAL_MODEL",
    "DEFAULT_MAX_ATTEMPTS",
    "DEFAULT_MAX_COST_USD",
    "DEFAULT_MAX_PARALLEL_CALLS",
    "DEFAULT_MIRRORS_RELPATH",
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
    "build_default_audit_ledger",
    "build_default_availability",
    "build_default_dispatcher",
    "build_default_pricing",
    "build_default_proxy_server",
    "build_default_router",
    "build_default_spend_guard",
    "build_mirror_status_provider",
    "build_mirror_strict_excluded_provider",
    "build_v2_parser",
    "default_audit_ledger_path",
    "default_control_settings_path",
    "default_mirrors_root",
    "default_vault_db_path",
    "dispatch_v2_command",
    "get_vault_index_stats",
    "load_runtime_config",
    "main",
    "register_v2_subparsers",
    "resolve_control_settings_path",
    "restore_airlock_text",
]


if __name__ == "__main__":
    raise SystemExit(main())
