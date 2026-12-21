"""Unified v2 privacy CLI subcommands for `privacy-gateway` (Python 3 stdlib only).

Subcommands registered onto `privacy-gateway` via `register_v2_subparsers(sub)`:
  - `route`: pure local dry-run via `PrivacyRouter.route` (0 network calls)
  - `airlock`: pure local Airlock mask + optional round-trip re-hydration check (0 network calls)
  - `schema-exec`: Tier 0 local schema extraction + restricted read-only SQLite execution (0 network calls)
  - `serve`: local OpenAI/Anthropic compatible privacy proxy server (`--check-only` for non-blocking validation)
  - `audit`: inspect metadata-only `gateway_audit.v2` ledger entries and summary stats
  - `bench`: forward arguments to `gateway.privacy_bench.cli.main`
  - `atlas`: forward arguments to `gateway.atlas.cli.main`
"""

from __future__ import annotations

import argparse
import csv
import dataclasses
import io
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any, Callable, Mapping

from .atlas import cli as atlas_cli
from .core.airlock import AirlockConfig, AirlockMode, AirlockSession
from .core.contracts import (
    AUDIT_SCHEMA_VERSION,
    ContractValidationError,
    CoreGatewayError,
    FORCED_LOCAL_FALLBACK,
    ModelPricing,
    Preset,
    RequestEnvelope,
    SpendBudget,
    VALID_PRESETS,
    normalize_preset,
    normalize_sensitivity,
)
from .core.egress import SpendGuard, enforce_local_fallback_policy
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
from .core.schema_exec import execute_restricted_sqlite, extract_sanitized_schema
from .core.splitter import SemanticSplitter
from .core.telemetry import AuditLedger, open_parent_dir_nofollow
from .core.tier2_tee import (
    BUILTIN_TEE_PROFILES,
    DEFAULT_TEE_PRICING_TABLE,
    TeeClientConfig,
    TeePricingTable,
    TeeSpendLedger,
    Tier2TeeClient,
    get_tee_profile,
)
from .privacy_bench import cli as bench_cli

MAX_CLI_INPUT_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_TABULAR_FILE_BYTES = 5 * 1024 * 1024  # 5 MiB
MAX_TABULAR_ROWS = 10_000

DEFAULT_LOCAL_LLM_URL = "http://127.0.0.1:8080/v1/chat/completions"
DEFAULT_LOCAL_MODEL = "muse-glimmer-1.5-30b-q4"
DEFAULT_TINFOIL_PROXY_URL = BUILTIN_TEE_PROFILES["tinfoil_local_proxy"].default_base_url
DEFAULT_PRIVATEMODE_PROXY_URL = BUILTIN_TEE_PROFILES["privatemode_eu_proxy"].default_base_url
DEFAULT_TINFOIL_MODEL = BUILTIN_TEE_PROFILES["tinfoil_local_proxy"].default_model
DEFAULT_PRIVATEMODE_MODEL = BUILTIN_TEE_PROFILES["privatemode_eu_proxy"].default_model
DEFAULT_AIRLOCK_MODEL = "frontier-airlock"
DEFAULT_SPLIT_MODEL = "frontier-split"
DEFAULT_AUDIT_LEDGER_RELPATH = Path(".local/state/ai-privacy-kit/audit.v2.jsonl")

DEFAULT_MAX_COST_USD = 0.50
DEFAULT_MAX_ATTEMPTS = 2
DEFAULT_MAX_PARALLEL_CALLS = 4

V2_COMMANDS: frozenset[str] = frozenset({
    "route",
    "airlock",
    "schema-exec",
    "serve",
    "audit",
    "bench",
    "atlas",
})

VAULT_SHARING_WARNING = (
    "WARNING: The local Airlock vault map holds original PII/secrets; "
    "NEVER share vault maps externally."
)

_SAFE_TABLE_RE = re.compile(r"[^A-Za-z0-9_]+")
_INT_RE = re.compile(r"^-?(?:0|[1-9]\d{0,7})$")
_FLOAT_RE = re.compile(r"^-?(?:0|[1-9]\d{0,11})\.\d+$")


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


def _default_spend_budget() -> SpendBudget:
    return SpendBudget(
        max_cost_usd=DEFAULT_MAX_COST_USD,
        max_attempts=DEFAULT_MAX_ATTEMPTS,
        max_parallel_calls=DEFAULT_MAX_PARALLEL_CALLS,
        max_turns=1,
    )


@dataclasses.dataclass(frozen=True)
class V2RuntimeConfig:
    """Generic public runtime configuration for v2 CLI and proxy commands."""

    local_url: str = DEFAULT_LOCAL_LLM_URL
    local_model: str = DEFAULT_LOCAL_MODEL
    local_available: bool = True
    local_fast: bool = True
    tinfoil_proxy_url: str = DEFAULT_TINFOIL_PROXY_URL
    tinfoil_model: str = DEFAULT_TINFOIL_MODEL
    tinfoil_api_key_env: str = "TINFOIL_API_KEY"
    privatemode_proxy_url: str = DEFAULT_PRIVATEMODE_PROXY_URL
    privatemode_model: str = DEFAULT_PRIVATEMODE_MODEL
    privatemode_api_key_env: str = "PRIVATEMODE_API_KEY"
    tee_profile: str = "tinfoil_local_proxy"
    tee_available: bool = False
    tee_attested: bool = False
    tier2b_available: bool = False
    tier2b_config_opt_in: bool = False
    frontier_available: bool = True
    frontier_url: str | None = None
    frontier_model: str = DEFAULT_AIRLOCK_MODEL
    frontier_api_key_env: str | None = None
    frontier_allowed_hosts: tuple[str, ...] = ()
    split_available: bool = False
    split_distinct_operators: int = 0
    split_model: str = DEFAULT_SPLIT_MODEL
    fallback_policy: str = FORCED_LOCAL_FALLBACK
    audit_ledger_path: Path = dataclasses.field(default_factory=default_audit_ledger_path)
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
        get_tee_profile(self.tee_profile)
        object.__setattr__(self, "default_preset", normalize_preset(self.default_preset))
        if self.airlock_mode not in ("typed_token", "plausible_surrogate"):
            raise ContractValidationError(f"Unsupported airlock_mode: {self.airlock_mode!r}.")
        if not isinstance(self.audit_ledger_path, Path):
            object.__setattr__(self, "audit_ledger_path", Path(self.audit_ledger_path))
        if self.token_file is not None and not isinstance(self.token_file, Path):
            object.__setattr__(self, "token_file", Path(self.token_file))

    def active_tee_base_url(self, profile_name: str | None = None) -> str:
        name = (profile_name or self.tee_profile).strip().lower()
        if name == "privatemode_eu_proxy":
            return self.privatemode_proxy_url
        if name == "tinfoil_local_proxy":
            return self.tinfoil_proxy_url
        return get_tee_profile(name).default_base_url

    def active_tee_model(self, profile_name: str | None = None) -> str:
        name = (profile_name or self.tee_profile).strip().lower()
        if name == "privatemode_eu_proxy":
            return self.privatemode_model
        if name == "tinfoil_local_proxy":
            return self.tinfoil_model
        return get_tee_profile(name).default_model

    def active_tee_api_key_env(self, profile_name: str | None = None) -> str:
        name = (profile_name or self.tee_profile).strip().lower()
        if name == "privatemode_eu_proxy":
            return self.privatemode_api_key_env
        if name == "tinfoil_local_proxy":
            return self.tinfoil_api_key_env
        return get_tee_profile(name).api_key_env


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

    tinfoil_url = (source.get("AI_PRIVACY_KIT_TINFOIL_URL") or DEFAULT_TINFOIL_PROXY_URL).strip()
    tinfoil_model = (source.get("AI_PRIVACY_KIT_TINFOIL_MODEL") or DEFAULT_TINFOIL_MODEL).strip()
    privatemode_url = (
        source.get("AI_PRIVACY_KIT_PRIVATEMODE_URL") or DEFAULT_PRIVATEMODE_PROXY_URL
    ).strip()
    privatemode_model = (
        source.get("AI_PRIVACY_KIT_PRIVATEMODE_MODEL") or DEFAULT_PRIVATEMODE_MODEL
    ).strip()
    tee_profile = (
        source.get("AI_PRIVACY_KIT_TEE_PROFILE") or "tinfoil_local_proxy"
    ).strip().lower()
    tee_enabled = _parse_bool_env(source.get("AI_PRIVACY_KIT_TEE_ENABLED"), default=False)

    tier2b_opt_in = _parse_bool_env(source.get("AI_PRIVACY_KIT_TIER2B_OPT_IN"), default=False)
    tier2b_available = tier2b_opt_in and _parse_bool_env(
        source.get("AI_PRIVACY_KIT_TIER2B_AVAILABLE"), default=True
    )

    frontier_url_raw = (source.get("AI_PRIVACY_KIT_FRONTIER_URL") or "").strip()
    frontier_url = frontier_url_raw or None
    frontier_model = (source.get("AI_PRIVACY_KIT_FRONTIER_MODEL") or DEFAULT_AIRLOCK_MODEL).strip()
    frontier_api_key_env = (source.get("AI_PRIVACY_KIT_FRONTIER_API_KEY_ENV") or "").strip() or None
    frontier_hosts_raw = (source.get("AI_PRIVACY_KIT_FRONTIER_ALLOWED_HOSTS") or "").strip()
    frontier_allowed_hosts = tuple(h.strip() for h in frontier_hosts_raw.split(",") if h.strip())
    frontier_available = _parse_bool_env(
        source.get("AI_PRIVACY_KIT_FRONTIER_AVAILABLE"), default=True
    )

    split_available = _parse_bool_env(source.get("AI_PRIVACY_KIT_SPLIT_AVAILABLE"), default=False)
    split_distinct_operators = _parse_int_env(
        source.get("AI_PRIVACY_KIT_SPLIT_OPERATORS"),
        default=2 if split_available else 0,
        name="AI_PRIVACY_KIT_SPLIT_OPERATORS",
    )

    audit_raw = (source.get("AI_PRIVACY_KIT_AUDIT_LEDGER") or "").strip()
    audit_path = Path(audit_raw).expanduser() if audit_raw else default_audit_ledger_path()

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
        tinfoil_proxy_url=tinfoil_url,
        tinfoil_model=tinfoil_model,
        privatemode_proxy_url=privatemode_url,
        privatemode_model=privatemode_model,
        tee_profile=tee_profile,
        tee_available=tee_enabled,
        tee_attested=tee_enabled,
        tier2b_available=tier2b_available,
        tier2b_config_opt_in=tier2b_opt_in,
        frontier_available=frontier_available,
        frontier_url=frontier_url,
        frontier_model=frontier_model,
        frontier_api_key_env=frontier_api_key_env,
        frontier_allowed_hosts=frontier_allowed_hosts,
        split_available=split_available,
        split_distinct_operators=split_distinct_operators,
        fallback_policy=FORCED_LOCAL_FALLBACK,
        audit_ledger_path=audit_path,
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
    """Build conservative worst-case `ModelPricing` map for TEE and frontier models."""
    cfg = config or load_runtime_config()
    pricing: dict[str, ModelPricing] = {}
    for (profile_name, model_name), price in DEFAULT_TEE_PRICING_TABLE.items():
        existing = pricing.get(model_name)
        if existing is None:
            pricing[model_name] = ModelPricing(
                model=model_name,
                input_usd_per_1m=price.input_usd_per_1m,
                output_usd_per_1m=price.output_usd_per_1m,
                provider=price.provider_profile,
            )
        else:
            max_in = max(existing.input_usd_per_1m, price.input_usd_per_1m)
            max_out = max(existing.output_usd_per_1m, price.output_usd_per_1m)
            provider = (
                cfg.tee_profile
                if profile_name == cfg.tee_profile or existing.provider == cfg.tee_profile
                else (
                    price.provider_profile
                    if (
                        price.input_usd_per_1m >= existing.input_usd_per_1m
                        and price.output_usd_per_1m >= existing.output_usd_per_1m
                    )
                    else existing.provider
                )
            )
            pricing[model_name] = ModelPricing(
                model=model_name,
                input_usd_per_1m=max_in,
                output_usd_per_1m=max_out,
                provider=provider,
            )
    active_tee_model = cfg.active_tee_model()
    if active_tee_model and active_tee_model not in pricing:
        lower_hit = pricing.get(active_tee_model.lower())
        if lower_hit is not None:
            pricing[active_tee_model] = ModelPricing(
                model=active_tee_model,
                input_usd_per_1m=lower_hit.input_usd_per_1m,
                output_usd_per_1m=lower_hit.output_usd_per_1m,
                provider=cfg.tee_profile,
            )
    pricing.setdefault(
        cfg.frontier_model,
        ModelPricing(
            model=cfg.frontier_model,
            input_usd_per_1m=3.00,
            output_usd_per_1m=15.00,
            provider="frontier-airlock",
        ),
    )
    pricing.setdefault(
        cfg.split_model,
        ModelPricing(
            model=cfg.split_model,
            input_usd_per_1m=3.00,
            output_usd_per_1m=15.00,
            provider="frontier-split",
        ),
    )
    return pricing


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


def build_default_tee_client(
    config: V2RuntimeConfig | None = None,
    *,
    profile_name: str | None = None,
    require_preflight: bool = True,
    max_spend_usd: float | None = None,
    pricing_table: TeePricingTable | None = None,
) -> Tier2TeeClient:
    cfg = config or load_runtime_config()
    chosen_profile = (profile_name or cfg.tee_profile).strip().lower()
    get_tee_profile(chosen_profile)
    tee_cfg = TeeClientConfig(
        profile_name=chosen_profile,
        base_url=cfg.active_tee_base_url(chosen_profile),
        model=cfg.active_tee_model(chosen_profile),
        api_key_env=cfg.active_tee_api_key_env(chosen_profile),
        require_preflight=require_preflight,
    )
    cap = cfg.spend_budget.max_cost_usd if max_spend_usd is None else float(max_spend_usd)
    return Tier2TeeClient(
        tee_cfg,
        spend_ledger=TeeSpendLedger(max_spend_usd=cap),
        pricing_table=pricing_table or TeePricingTable(),
    )


def build_default_availability(
    config: V2RuntimeConfig | None = None,
    *,
    spend_guard: SpendGuard | None = None,
    pricing: Mapping[str, ModelPricing] | None = None,
    local_available: bool | None = None,
    local_fast: bool | None = None,
    tee_available: bool | None = None,
    tee_attested: bool | None = None,
    tier2b_available: bool | None = None,
    tier2b_config_opt_in: bool | None = None,
    frontier_available: bool | None = None,
    split_available: bool | None = None,
    split_distinct_operators: int | None = None,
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
    eff_tier2b_opt_in = (
        cfg.tier2b_config_opt_in if tier2b_config_opt_in is None else bool(tier2b_config_opt_in)
    )
    eff_tier2b_avail = (
        cfg.tier2b_available if tier2b_available is None else bool(tier2b_available)
    ) and eff_tier2b_opt_in
    return TierAvailability(
        local_available=cfg.local_available if local_available is None else bool(local_available),
        local_fast=cfg.local_fast if local_fast is None else bool(local_fast),
        local_model=cfg.local_model,
        tee_available=cfg.tee_available if tee_available is None else bool(tee_available),
        tee_attested=cfg.tee_attested if tee_attested is None else bool(tee_attested),
        tee_model=cfg.active_tee_model(),
        tier2b_available=eff_tier2b_avail,
        tier2b_config_opt_in=eff_tier2b_opt_in,
        frontier_available=(
            cfg.frontier_available if frontier_available is None else bool(frontier_available)
        ),
        airlock_model=cfg.frontier_model,
        split_available=cfg.split_available if split_available is None else bool(split_available),
        split_distinct_operators=(
            cfg.split_distinct_operators
            if split_distinct_operators is None
            else int(split_distinct_operators)
        ),
        split_model=cfg.split_model,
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
    tee_client: Tier2TeeClient | None = None,
    tee_urlopen_fn: Callable[..., Any] | None = None,
    airlock_dispatcher: UpstreamDispatcher | None = None,
    splitter: SemanticSplitter | None = None,
    proxy_spend_guard: SpendGuard | None = None,
) -> MultiTierDispatcher:
    cfg = config or load_runtime_config()
    local_endpoint = (
        UpstreamEndpoint(
            url=cfg.local_url,
            provider_id="local-llama-server",
            protocol="openai",
            allowed_hosts=(),
            default_model=cfg.local_model,
        )
        if local_dispatcher is None and local_callback is None
        else None
    )

    resolved_tee = tee_client
    if resolved_tee is None and cfg.tee_available:
        resolved_tee = build_default_tee_client(cfg)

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
        tee_client=resolved_tee,
        tee_urlopen_fn=tee_urlopen_fn,
        airlock_endpoint=airlock_endpoint,
        airlock_dispatcher=airlock_dispatcher,
        splitter=splitter,
        proxy_spend_guard=proxy_spend_guard,
    )


def build_default_proxy_server(
    config: V2RuntimeConfig | None = None,
    *,
    proxy_config: ProxyConfig | None = None,
    router: PrivacyRouter | None = None,
    availability: TierAvailability | None = None,
    dispatcher: UpstreamDispatcher | None = None,
    ledger: AuditLedger | None = None,
    tee_client: Tier2TeeClient | None = None,
    splitter: SemanticSplitter | None = None,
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

    effective_tee_client = tee_client
    if effective_tee_client is None and dispatcher is None and cfg.tee_available:
        effective_tee_client = build_default_tee_client(cfg)

    if effective_tee_client is not None:
        resolved_tee_available = True
        resolved_tee_attested = bool(effective_tee_client.config.should_run_preflight())
    else:
        resolved_tee_available = cfg.tee_available
        resolved_tee_attested = False

    resolved_availability = availability or build_default_availability(
        cfg,
        spend_guard=guard,
        tee_available=resolved_tee_available,
        tee_attested=resolved_tee_attested,
        split_available=(splitter is not None) or cfg.split_available,
        split_distinct_operators=(
            len({ep.upstream_operator_id for ep in splitter.endpoints})
            if splitter is not None
            else cfg.split_distinct_operators
        ),
    )
    resolved_dispatcher = dispatcher or build_default_dispatcher(
        cfg,
        tee_client=effective_tee_client,
        splitter=splitter,
        proxy_spend_guard=guard,
    )
    return PrivacyProxyServer(
        resolved_proxy_cfg,
        router=resolved_router,
        availability=resolved_availability,
        dispatcher=resolved_dispatcher,
        ledger=resolved_ledger,
    )


def _coerce_csv_value(raw: str | None) -> Any:
    if raw is None:
        return None
    val = raw.strip()
    if val == "":
        return None
    if _INT_RE.fullmatch(val):
        return int(val)
    if _FLOAT_RE.fullmatch(val):
        return float(val)
    return raw


def _sanitize_table_name(raw_stem: str) -> str:
    cleaned = _SAFE_TABLE_RE.sub("_", (raw_stem or "").strip()).strip("_")
    if not cleaned or cleaned[0].isdigit() or cleaned.lower().startswith("sqlite_"):
        return "data"
    return cleaned


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key {key!r} is not permitted.")
        obj[key] = value
    return obj


def _reject_json_constant(constant: str) -> Any:
    raise ValueError(f"Non-standard JSON constant {constant!r} is not permitted.")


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
    """Load local CSV or JSON rows into `{table_name: [row_dict, ...]}` with strict bounds."""
    raw_bytes = _read_bounded_regular_file(path, max_bytes=max_bytes, label="tabular data file")

    table_name = _sanitize_table_name(path.stem)
    suffix = path.suffix.lower()

    if suffix not in (".csv", ".json"):
        raise ContractValidationError(
            f"Unsupported data file extension {suffix!r}; expected .csv or .json."
        )

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ContractValidationError(f"Data file {path} must be valid UTF-8: {exc}") from exc

    if suffix == ".csv":
        try:
            reader = csv.DictReader(io.StringIO(text, newline=""))
            if not reader.fieldnames:
                raise ContractValidationError(f"CSV file has no header columns: {path}")
            rows: list[dict[str, Any]] = []
            for row in reader:
                if len(rows) >= max_rows:
                    raise ContractValidationError(
                        f"CSV data file {path} exceeds maximum allowed row count ({max_rows})."
                    )
                rows.append(
                    {str(k): _coerce_csv_value(v) for k, v in row.items() if k is not None}
                )
        except csv.Error as exc:
            raise ContractValidationError(f"Invalid CSV data file {path}: {exc}") from exc
        return {table_name: rows}

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except ValueError as exc:
        raise ContractValidationError(f"Invalid JSON data file {path}: {exc}") from exc

    if isinstance(parsed, list):
        if len(parsed) > max_rows:
            raise ContractValidationError(
                f"JSON data file {path} exceeds maximum allowed row count ({max_rows})."
            )
        if not all(isinstance(r, Mapping) for r in parsed):
            raise ContractValidationError("JSON array must contain row objects.")
        return {table_name: [dict(r) for r in parsed]}
    if isinstance(parsed, Mapping):
        if parsed and all(
            isinstance(v, list) and all(isinstance(r, Mapping) for r in v)
            for v in parsed.values()
        ):
            total_rows = sum(len(v) for v in parsed.values())
            if total_rows > max_rows:
                raise ContractValidationError(
                    f"JSON data file {path} exceeds maximum allowed row count ({max_rows})."
                )
            tables_out: dict[str, list[dict[str, Any]]] = {}
            for raw_name, table_rows in parsed.items():
                sanitized_name = _sanitize_table_name(str(raw_name))
                if sanitized_name in tables_out:
                    raise ContractValidationError(
                        f"JSON data file {path} has colliding table names after sanitization: {sanitized_name!r}."
                    )
                tables_out[sanitized_name] = [dict(r) for r in table_rows]
            return tables_out
        return {table_name: [dict(parsed)]}
    raise ContractValidationError(
        "JSON data file must contain an array of row objects or a mapping of table -> rows."
    )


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
        raw = "".join(chunks)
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


def register_v2_subparsers(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    """Attach v2 privacy gateway subcommands to the main `privacy-gateway` parser."""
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
        help="Run local Airlock masking (and optional round-trip re-hydration) with zero network calls.",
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
        "--show-roundtrip",
        action="store_true",
        help="Locally verify and display round-trip re-hydration output.",
    )
    a.add_argument("--json", action="store_true", help="Output JSON instead of plain text.")

    se = sub.add_parser(
        "schema-exec",
        help="Run Tier 0 local schema extraction and optional restricted read-only SQLite query.",
    )
    se.add_argument("--data", required=True, help="Path to local CSV or JSON data file.")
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
    at.add_argument("--export", default=None, help="Export self-contained HTML Atlas to PATH.")
    at.add_argument("--json", dest="json_out", default=None, help="Export Atlas JSON snapshot to PATH.")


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
    mode = args.mode if args.mode is not None else cfg.airlock_mode
    session = AirlockSession("cli-airlock-local", config=AirlockConfig(mode=mode))
    res = session.mask(text, domain=args.domain)
    warnings = [w.to_dict() for w in res.warnings]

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
        airlock_mode=airlock_mode,
    )
    runtime_cfg = dataclasses.replace(
        base_cfg,
        audit_ledger_path=audit_path,
        proxy_host=host,
        proxy_port=port,
        allow_tailscale_bind=allow_tailscale,
        token_file=token_file,
        token_env_var=token_env,
        default_preset=preset,
        airlock_mode=airlock_mode,
    )
    server = build_default_proxy_server(runtime_cfg, proxy_config=proxy_cfg)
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
        if cmd == "schema-exec":
            return _run_schema_exec(args)
        if cmd == "serve":
            return _run_serve(args)
        if cmd == "audit":
            return _run_audit(args)
        if cmd == "bench":
            return _run_bench(args)
        if cmd == "atlas":
            return _run_atlas(args)
    except (CoreGatewayError, ValueError) as exc:
        print(f"privacy-gateway {cmd}: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"privacy-gateway {cmd}: {exc}", file=sys.stderr)
        return 1
    return 0


__all__ = [
    "DEFAULT_AIRLOCK_MODEL",
    "DEFAULT_AUDIT_LEDGER_RELPATH",
    "DEFAULT_LOCAL_LLM_URL",
    "DEFAULT_LOCAL_MODEL",
    "DEFAULT_MAX_ATTEMPTS",
    "DEFAULT_MAX_COST_USD",
    "DEFAULT_MAX_PARALLEL_CALLS",
    "DEFAULT_PRIVATEMODE_MODEL",
    "DEFAULT_PRIVATEMODE_PROXY_URL",
    "DEFAULT_SPLIT_MODEL",
    "DEFAULT_TINFOIL_MODEL",
    "DEFAULT_TINFOIL_PROXY_URL",
    "MAX_CLI_INPUT_BYTES",
    "MAX_TABULAR_FILE_BYTES",
    "MAX_TABULAR_ROWS",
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
    "build_default_tee_client",
    "default_audit_ledger_path",
    "dispatch_v2_command",
    "load_runtime_config",
    "register_v2_subparsers",
]
