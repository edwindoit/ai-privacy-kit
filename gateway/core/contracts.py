"""Zero-dependency core contracts, enums, and fail-closed exceptions for the Privacy Gateway."""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Literal, Mapping, Sequence


AUDIT_SCHEMA_VERSION = "gateway_audit.v2"
FORCED_LOCAL_FALLBACK = "none"

USER_PRESETS: tuple[str, ...] = ("local", "safe-frontier")
VALID_PRESETS: tuple[str, ...] = ("auto", "local", "safe-frontier")

_VALID_AUDIT_OUTCOMES: frozenset[str] = frozenset({
    "ok",
    "dry_run",
    "blocked_policy",
    "blocked_leak",
    "blocked_budget",
    "unavailable",
    "error",
})
_VALID_SCHEMA_EXEC_MODES: frozenset[str] = frozenset({"sqlite", "template", "rubric"})
_VALID_TASK_SHAPES: frozenset[str] = frozenset({
    "structured_data",
    "template_fill",
    "single_doc",
    "multi_facet",
    "general",
})
_FORBIDDEN_BYPASS_KEYS: frozenset[str] = frozenset({
    "allow_raw_egress",
    "unsafe_allow_raw_egress",
    "bypass_strict",
    "raw_strict_bypass",
    "skip_egress_guard",
    "disable_privacy_guard",
})
_FORBIDDEN_AUDIT_PAYLOAD_KEYS: frozenset[str] = frozenset({
    "messages",
    "prompt",
    "raw_prompt",
    "raw_messages",
    "content",
    "vault_secrets",
    "private_context",
})
_TRACE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,63}$")


class Tier(str, Enum):
    """Privacy execution tiers ordered from lowest to highest external exposure."""

    TIER_0_SCHEMA_EXEC = "tier0_schema_exec"
    TIER_1_LOCAL = "tier1_local"
    TIER_3A_AIRLOCK = "tier3a_airlock"


class Preset(str, Enum):
    """User-facing gateway presets (`local`, `safe-frontier`, plus `auto`)."""

    AUTO = "auto"
    LOCAL = "local"
    SAFE_FRONTIER = "safe-frontier"


class SensitivityLevel(str, Enum):
    """Data sensitivity classification used by the router and egress policy guards."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    STRICT = "strict"

    @property
    def rank(self) -> int:
        return _SENSITIVITY_RANKS[self]


_SENSITIVITY_RANKS: dict[SensitivityLevel, int] = {
    SensitivityLevel.LOW: 0,
    SensitivityLevel.MEDIUM: 1,
    SensitivityLevel.HIGH: 2,
    SensitivityLevel.STRICT: 3,
}


class TrustGuarantee(str, Enum):
    """Explicit trust boundary label describing what leaves the machine."""

    LOCAL_ZERO_EGRESS = "local_zero_egress"
    SCHEMA_ONLY_EGRESS = "schema_only_egress"
    PSEUDONYMIZED_FRONTIER = "pseudonymized_frontier"


class CoreGatewayError(RuntimeError):
    """Base exception for all privacy gateway core failures."""


class ContractValidationError(CoreGatewayError, ValueError):
    """Raised when a gateway contract dataclass fails strict validation."""


class EgressPolicyError(CoreGatewayError):
    """Raised when an outbound request violates fail-closed egress policy."""


class EgressBlockedError(EgressPolicyError):
    """Raised when outbound transmission is blocked before any bytes leave the machine."""


class PrivacyLeakError(CoreGatewayError):
    """Output leaked a hard-excluded private chat ID or private marker (exit 2)."""


class LocalUnavailableError(CoreGatewayError):
    """Raised when local-only execution is required and local inference is unavailable."""


class SpendError(CoreGatewayError):
    """Base exception for spend tracking and pre-reservation faults."""


class UnknownPricingError(SpendError):
    """Raised when a remote model has missing or invalid pricing (fail closed, never $0)."""


class BudgetExceededError(SpendError):
    """Raised when worst-case spend exceeds the configured budget cap."""


class SchemaExecutionError(CoreGatewayError):
    """Raised when Tier 0 declarative/SQLite/template local execution fails."""


class SqlPolicyViolationError(SchemaExecutionError):
    """Raised when a SQL statement violates the restricted read-only SQLite allowlist."""


class SchemaLeakError(EgressBlockedError):
    """Raised when the Tier 0 leak guard detects sensitive data in an outbound schema prompt."""


class VaultSecurityError(CoreGatewayError):
    """Raised on symlink DB/key paths, path traversal, or insecure file permissions."""


class VaultClientError(CoreGatewayError):
    """Raised on local HTTP transport, protocol, or strict JSON errors."""


class SandboxAgentError(CoreGatewayError):
    """Raised on masked sandbox agent execution or validation failures."""


SandboxStatus = Literal["ok", "needs_confirmation", "blocked_policy", "blocked_leak", "max_turns", "error"]
StrictFilePolicy = Literal[
    "auto_local",
    "block_and_notify",
    "tee_zdr",
    "route_zdr",
    "ask_case_by_case",
]
LocalStrictFallbackFn = Callable[[str, Sequence[str]], Mapping[str, Any] | str]

DEFAULT_MAX_TURNS = 8
DEFAULT_MAX_WALL_SECONDS = 900.0
SANDBOX_DEAD_END_ERROR_CODES: frozenset[str] = frozenset({
    "disabled_by_policy",
    "project_not_mounted",
    "read_only_mode",
    "requires_confirmation",
})
SANDBOX_AGENT_SYSTEM_PREFIX = (
    "You are an autonomous frontier assistant working inside privacy-masked local mirror workspaces."
)


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ContractValidationError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _require_finite_non_negative_float(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ContractValidationError(f"{field_name} must be a finite non-negative number.")
    num = float(value)
    if not math.isfinite(num) or num < 0.0:
        raise ContractValidationError(f"{field_name} must be finite and >= 0, got {value!r}.")
    return num


def _require_int(
    value: Any,
    field_name: str,
    *,
    minimum: int = 0,
    maximum: int | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ContractValidationError(f"{field_name} must be an integer, got {type(value).__name__}.")
    if value < minimum:
        raise ContractValidationError(f"{field_name} must be >= {minimum}, got {value}.")
    if maximum is not None and value > maximum:
        raise ContractValidationError(f"{field_name} must be <= {maximum}, got {value}.")
    return value


def normalize_preset(value: Preset | str) -> Preset:
    """Parse and validate a preset enum or string."""
    if isinstance(value, Preset):
        return value
    if isinstance(value, str):
        cleaned = value.strip().lower()
        for member in Preset:
            if member.value == cleaned:
                return member
    raise ContractValidationError(
        f"Invalid preset {value!r}; expected one of {', '.join(VALID_PRESETS)}."
    )


def normalize_sensitivity(value: SensitivityLevel | str) -> SensitivityLevel:
    """Parse and validate a sensitivity enum or string."""
    if isinstance(value, SensitivityLevel):
        return value
    if isinstance(value, str):
        cleaned = value.strip().lower()
        for member in SensitivityLevel:
            if member.value == cleaned:
                return member
    raise ContractValidationError(
        f"Invalid sensitivity {value!r}; expected one of low, medium, high, strict."
    )


def normalize_tier(value: Tier | str) -> Tier:
    """Parse and validate a tier enum or string."""
    if isinstance(value, Tier):
        return value
    if isinstance(value, str):
        cleaned = value.strip().lower()
        for member in Tier:
            if member.value == cleaned:
                return member
    raise ContractValidationError(f"Invalid tier {value!r}.")


@dataclass(frozen=True)
class ModelPricing:
    """Explicit per-1M-token USD pricing for one model (fail closed when absent)."""

    model: str
    input_usd_per_1m: float
    output_usd_per_1m: float
    provider: str = ""

    def __post_init__(self) -> None:
        model = _require_non_empty_str(self.model, "model")
        in_rate = _require_finite_non_negative_float(self.input_usd_per_1m, "input_usd_per_1m")
        out_rate = _require_finite_non_negative_float(self.output_usd_per_1m, "output_usd_per_1m")
        if not isinstance(self.provider, str):
            raise ContractValidationError("provider must be a string.")
        object.__setattr__(self, "model", model)
        object.__setattr__(self, "input_usd_per_1m", in_rate)
        object.__setattr__(self, "output_usd_per_1m", out_rate)
        object.__setattr__(self, "provider", self.provider.strip())

    def estimate_cost_usd(self, input_tokens: int, output_tokens: int) -> float:
        """Compute exact USD cost for the given input and output token counts."""
        in_tok = _require_int(input_tokens, "input_tokens", minimum=0)
        out_tok = _require_int(output_tokens, "output_tokens", minimum=0)
        return (
            in_tok * self.input_usd_per_1m + out_tok * self.output_usd_per_1m
        ) / 1_000_000.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "model": self.model,
            "provider": self.provider,
            "input_usd_per_1m": self.input_usd_per_1m,
            "output_usd_per_1m": self.output_usd_per_1m,
        }


@dataclass(frozen=True)
class SpendBudget:
    """Fail-closed spend and bounded-execution budget specification."""

    max_cost_usd: float
    max_input_tokens: int | None = None
    max_output_tokens: int | None = None
    max_retries: int = 1
    max_parallel_calls: int = 5
    max_turns: int = 1
    max_attempts: int | None = None

    def __post_init__(self) -> None:
        cap = _require_finite_non_negative_float(self.max_cost_usd, "max_cost_usd")
        object.__setattr__(self, "max_cost_usd", cap)
        if self.max_input_tokens is not None:
            _require_int(self.max_input_tokens, "max_input_tokens", minimum=1)
        if self.max_output_tokens is not None:
            _require_int(self.max_output_tokens, "max_output_tokens", minimum=1)
        _require_int(self.max_retries, "max_retries", minimum=0, maximum=10)
        if self.max_attempts is None:
            object.__setattr__(self, "max_attempts", 1 + self.max_retries)
        else:
            _require_int(self.max_attempts, "max_attempts", minimum=1, maximum=11)
            object.__setattr__(self, "max_retries", self.max_attempts - 1)
        _require_int(self.max_parallel_calls, "max_parallel_calls", minimum=1, maximum=32)
        _require_int(self.max_turns, "max_turns", minimum=1, maximum=3)

    def stricter(self, other: SpendBudget) -> SpendBudget:
        """Return a SpendBudget enforcing the stricter cap across every dimension."""
        if not isinstance(other, SpendBudget):
            raise ContractValidationError("other must be a SpendBudget instance.")
        in_caps = [c for c in (self.max_input_tokens, other.max_input_tokens) if c is not None]
        out_caps = [c for c in (self.max_output_tokens, other.max_output_tokens) if c is not None]
        eff_attempts = min(
            self.max_attempts if self.max_attempts is not None else 1 + self.max_retries,
            other.max_attempts if other.max_attempts is not None else 1 + other.max_retries,
        )
        return SpendBudget(
            max_cost_usd=min(self.max_cost_usd, other.max_cost_usd),
            max_input_tokens=min(in_caps) if in_caps else None,
            max_output_tokens=min(out_caps) if out_caps else None,
            max_attempts=eff_attempts,
            max_parallel_calls=min(self.max_parallel_calls, other.max_parallel_calls),
            max_turns=min(self.max_turns, other.max_turns),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_cost_usd": self.max_cost_usd,
            "max_input_tokens": self.max_input_tokens,
            "max_output_tokens": self.max_output_tokens,
            "max_retries": self.max_retries,
            "max_attempts": self.max_attempts,
            "max_parallel_calls": self.max_parallel_calls,
            "max_turns": self.max_turns,
        }


@dataclass(frozen=True)
class RequestEnvelope:
    """Validated gateway request envelope (contains NO raw STRICT bypass flag)."""

    request_id: str
    prompt: str = ""
    messages: tuple[dict[str, str], ...] = ()
    preset: Preset | str = Preset.AUTO
    sensitivity: SensitivityLevel | str | None = None
    task_shape: str | None = None
    has_structured_data: bool = False
    is_declarative_task: bool = False
    multi_domain_context: bool = False
    identifier_heavy: bool = False
    needs_frontier_intelligence: bool = False
    max_latency_ms: int | None = None
    session_id: str | None = None
    budget: SpendBudget | None = None
    preferred_model: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        req_id = _require_non_empty_str(self.request_id, "request_id")
        object.__setattr__(self, "request_id", req_id)

        if not isinstance(self.prompt, str):
            raise ContractValidationError("prompt must be a string.")

        normalized_msgs: list[dict[str, str]] = []
        if not isinstance(self.messages, (tuple, list)):
            raise ContractValidationError("messages must be a tuple or list of role/content dicts.")
        for idx, msg in enumerate(self.messages):
            if not isinstance(msg, dict):
                raise ContractValidationError(f"messages[{idx}] must be a dict.")
            role = msg.get("role")
            content = msg.get("content")
            if not isinstance(role, str) or not role.strip():
                raise ContractValidationError(f"messages[{idx}]['role'] must be a non-empty string.")
            if not isinstance(content, str):
                raise ContractValidationError(f"messages[{idx}]['content'] must be a string.")
            normalized_msgs.append({"role": role.strip(), "content": content})
        object.__setattr__(self, "messages", tuple(normalized_msgs))

        if not self.prompt.strip() and not any(m["content"].strip() for m in normalized_msgs):
            raise ContractValidationError("RequestEnvelope requires a non-empty prompt or messages.")

        object.__setattr__(self, "preset", normalize_preset(self.preset))

        if self.sensitivity is not None:
            object.__setattr__(self, "sensitivity", normalize_sensitivity(self.sensitivity))

        if self.task_shape is not None:
            if not isinstance(self.task_shape, str) or self.task_shape.strip().lower() not in _VALID_TASK_SHAPES:
                raise ContractValidationError(
                    f"Invalid task_shape {self.task_shape!r}; expected one of {sorted(_VALID_TASK_SHAPES)}."
                )
            object.__setattr__(self, "task_shape", self.task_shape.strip().lower())

        for bool_field in (
            "has_structured_data",
            "is_declarative_task",
            "multi_domain_context",
            "identifier_heavy",
            "needs_frontier_intelligence",
        ):
            if not isinstance(getattr(self, bool_field), bool):
                raise ContractValidationError(f"{bool_field} must be a bool.")

        if self.max_latency_ms is not None:
            _require_int(self.max_latency_ms, "max_latency_ms", minimum=1)

        if self.session_id is not None:
            object.__setattr__(self, "session_id", _require_non_empty_str(self.session_id, "session_id"))

        if self.budget is not None and not isinstance(self.budget, SpendBudget):
            raise ContractValidationError("budget must be a SpendBudget instance or None.")

        if self.preferred_model is not None:
            object.__setattr__(
                self, "preferred_model", _require_non_empty_str(self.preferred_model, "preferred_model")
            )

        if not isinstance(self.metadata, dict):
            raise ContractValidationError("metadata must be a dict.")
        for key in self.metadata:
            if isinstance(key, str) and key.strip().lower() in _FORBIDDEN_BYPASS_KEYS:
                raise ContractValidationError(
                    f"Forbidden raw-egress bypass key {key!r} is not permitted in RequestEnvelope.metadata."
                )
        object.__setattr__(self, "metadata", dict(self.metadata))

    @property
    def spend_budget(self) -> SpendBudget | None:
        """Alias for `budget` for callers referencing `envelope.spend_budget`."""
        return self.budget

    def combined_text(self) -> str:
        """Return concatenated prompt and message contents for local classification."""
        parts: list[str] = []
        if self.prompt.strip():
            parts.append(self.prompt.strip())
        for msg in self.messages:
            if msg["content"].strip():
                parts.append(msg["content"].strip())
        return "\n".join(parts)

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "preset": self.preset.value if isinstance(self.preset, Preset) else str(self.preset),
            "sensitivity": self.sensitivity.value if isinstance(self.sensitivity, SensitivityLevel) else None,
            "task_shape": self.task_shape,
            "has_structured_data": self.has_structured_data,
            "is_declarative_task": self.is_declarative_task,
            "multi_domain_context": self.multi_domain_context,
            "identifier_heavy": self.identifier_heavy,
            "needs_frontier_intelligence": self.needs_frontier_intelligence,
            "max_latency_ms": self.max_latency_ms,
            "session_id": self.session_id,
            "budget": self.budget.to_dict() if self.budget else None,
            "preferred_model": self.preferred_model,
        }


@dataclass(frozen=True)
class RoutingDecision:
    """Deterministic, inspectable decision produced by the PrivacyRouter."""

    tier: Tier
    preset: Preset
    reason: str
    leaves_machine_summary: str
    fallback_policy: str
    estimated_max_cost_usd: float
    detected_sensitivity: SensitivityLevel = SensitivityLevel.MEDIUM
    trust_guarantee: TrustGuarantee | None = None
    selected_model: str | None = None
    blocked_tiers: dict[str, str] = field(default_factory=dict)
    reservation: Any = None

    def __post_init__(self) -> None:
        tier = normalize_tier(self.tier)
        preset = normalize_preset(self.preset)
        reason = _require_non_empty_str(self.reason, "reason")
        summary = _require_non_empty_str(self.leaves_machine_summary, "leaves_machine_summary")
        fallback = _require_non_empty_str(self.fallback_policy, "fallback_policy").lower()
        est_cost = _require_finite_non_negative_float(
            self.estimated_max_cost_usd, "estimated_max_cost_usd"
        )
        sens = normalize_sensitivity(self.detected_sensitivity)

        if (tier == Tier.TIER_1_LOCAL or preset == Preset.LOCAL) and fallback != FORCED_LOCAL_FALLBACK:
            raise ContractValidationError(
                f"Local-only routing decisions MUST set fallback_policy='none', got {fallback!r}."
            )

        guarantee = self.trust_guarantee
        if guarantee is None:
            guarantee = _DEFAULT_TRUST_BY_TIER[tier]
        elif not isinstance(guarantee, TrustGuarantee):
            raise ContractValidationError("trust_guarantee must be a TrustGuarantee or None.")

        if self.selected_model is not None:
            object.__setattr__(
                self, "selected_model", _require_non_empty_str(self.selected_model, "selected_model")
            )
        if not isinstance(self.blocked_tiers, dict):
            raise ContractValidationError("blocked_tiers must be a dict.")

        object.__setattr__(self, "tier", tier)
        object.__setattr__(self, "preset", preset)
        object.__setattr__(self, "reason", reason)
        object.__setattr__(self, "leaves_machine_summary", summary)
        object.__setattr__(self, "fallback_policy", fallback)
        object.__setattr__(self, "estimated_max_cost_usd", est_cost)
        object.__setattr__(self, "detected_sensitivity", sens)
        object.__setattr__(self, "trust_guarantee", guarantee)
        object.__setattr__(self, "blocked_tiers", dict(self.blocked_tiers))

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "tier": self.tier.value,
            "preset": self.preset.value,
            "reason": self.reason,
            "leaves_machine_summary": self.leaves_machine_summary,
            "fallback_policy": self.fallback_policy,
            "estimated_max_cost_usd": round(self.estimated_max_cost_usd, 6),
            "detected_sensitivity": self.detected_sensitivity.value,
            "trust_guarantee": self.trust_guarantee.value if self.trust_guarantee else None,
            "selected_model": self.selected_model,
            "blocked_tiers": dict(self.blocked_tiers),
        }
        if self.reservation is not None:
            payload["reservation_id"] = getattr(self.reservation, "reservation_id", None)
        return payload


_DEFAULT_TRUST_BY_TIER: dict[Tier, TrustGuarantee] = {
    Tier.TIER_0_SCHEMA_EXEC: TrustGuarantee.SCHEMA_ONLY_EGRESS,
    Tier.TIER_1_LOCAL: TrustGuarantee.LOCAL_ZERO_EGRESS,
    Tier.TIER_3A_AIRLOCK: TrustGuarantee.PSEUDONYMIZED_FRONTIER,
}


@dataclass(frozen=True)
class GatewayAuditRecord:
    """Metadata-only persisted audit record (`gateway_audit.v2`); never stores raw prompts."""

    trace_id: str
    timestamp_iso: str
    request_id: str
    routing: RoutingDecision
    outcome: str
    schema_version: str = AUDIT_SCHEMA_VERSION
    pipeline_name: str = "privacy_gateway_v2"
    egress_bytes: int = 0
    reserved_max_cost_usd: float = 0.0
    settled_cost_usd: float = 0.0
    latency_ms: float = 0.0
    entities_masked_counts: dict[str, int] = field(default_factory=dict)
    provider_calls_metadata: tuple[dict[str, Any], ...] = ()
    warnings: tuple[str, ...] = ()
    leak_guard_passed: bool = True

    def __post_init__(self) -> None:
        if self.schema_version != AUDIT_SCHEMA_VERSION:
            raise ContractValidationError(
                f"GatewayAuditRecord.schema_version must be {AUDIT_SCHEMA_VERSION!r}, got {self.schema_version!r}."
            )
        trace_id = _require_non_empty_str(self.trace_id, "trace_id")
        if not _TRACE_ID_RE.fullmatch(trace_id):
            raise ContractValidationError(f"Invalid trace_id format: {trace_id!r}.")
        ts = _require_non_empty_str(self.timestamp_iso, "timestamp_iso")
        req_id = _require_non_empty_str(self.request_id, "request_id")
        if not isinstance(self.routing, RoutingDecision):
            raise ContractValidationError("routing must be a RoutingDecision instance.")
        outcome = _require_non_empty_str(self.outcome, "outcome").lower()
        if outcome not in _VALID_AUDIT_OUTCOMES:
            raise ContractValidationError(
                f"Invalid audit outcome {outcome!r}; expected one of {sorted(_VALID_AUDIT_OUTCOMES)}."
            )
        pipeline_name = _require_non_empty_str(self.pipeline_name, "pipeline_name")
        egress_bytes = _require_int(self.egress_bytes, "egress_bytes", minimum=0)
        reserved = _require_finite_non_negative_float(self.reserved_max_cost_usd, "reserved_max_cost_usd")
        settled = _require_finite_non_negative_float(self.settled_cost_usd, "settled_cost_usd")
        latency = _require_finite_non_negative_float(self.latency_ms, "latency_ms")

        if not isinstance(self.entities_masked_counts, dict):
            raise ContractValidationError("entities_masked_counts must be a dict.")
        clean_counts: dict[str, int] = {}
        for k, v in self.entities_masked_counts.items():
            clean_key = _require_non_empty_str(k, "entities_masked_counts key")
            clean_counts[clean_key] = _require_int(v, f"entities_masked_counts[{clean_key!r}]", minimum=0)

        if not isinstance(self.provider_calls_metadata, (tuple, list)):
            raise ContractValidationError("provider_calls_metadata must be a tuple or list of dicts.")
        clean_calls: list[dict[str, Any]] = []
        for idx, entry in enumerate(self.provider_calls_metadata):
            if not isinstance(entry, dict):
                raise ContractValidationError(f"provider_calls_metadata[{idx}] must be a dict.")
            for key in entry:
                if isinstance(key, str) and key.strip().lower() in _FORBIDDEN_AUDIT_PAYLOAD_KEYS:
                    raise ContractValidationError(
                        f"Audit record must not persist raw payload field {key!r} in provider_calls_metadata."
                    )
            clean_calls.append(dict(entry))

        if not isinstance(self.warnings, (tuple, list)) or not all(isinstance(w, str) for w in self.warnings):
            raise ContractValidationError("warnings must be a tuple or list of strings.")
        if not isinstance(self.leak_guard_passed, bool):
            raise ContractValidationError("leak_guard_passed must be a bool.")

        object.__setattr__(self, "trace_id", trace_id)
        object.__setattr__(self, "timestamp_iso", ts)
        object.__setattr__(self, "request_id", req_id)
        object.__setattr__(self, "outcome", outcome)
        object.__setattr__(self, "pipeline_name", pipeline_name)
        object.__setattr__(self, "egress_bytes", egress_bytes)
        object.__setattr__(self, "reserved_max_cost_usd", reserved)
        object.__setattr__(self, "settled_cost_usd", settled)
        object.__setattr__(self, "latency_ms", latency)
        object.__setattr__(self, "entities_masked_counts", clean_counts)
        object.__setattr__(self, "provider_calls_metadata", tuple(clean_calls))
        object.__setattr__(self, "warnings", tuple(self.warnings))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "trace_id": self.trace_id,
            "timestamp_iso": self.timestamp_iso,
            "request_id": self.request_id,
            "pipeline_name": self.pipeline_name,
            "routing": self.routing.to_dict(),
            "outcome": self.outcome,
            "egress_bytes": self.egress_bytes,
            "reserved_max_cost_usd": round(self.reserved_max_cost_usd, 6),
            "settled_cost_usd": round(self.settled_cost_usd, 6),
            "latency_ms": round(self.latency_ms, 3),
            "entities_masked_counts": dict(self.entities_masked_counts),
            "provider_calls_metadata": [dict(c) for c in self.provider_calls_metadata],
            "warnings": list(self.warnings),
            "leak_guard_passed": self.leak_guard_passed,
        }


@dataclass(frozen=True)
class SchemaExecutionResult:
    """Strictly local-only result returned by Tier 0 declarative/SQLite/template execution."""

    mode: str
    local_only: bool = True
    columns: tuple[str, ...] = ()
    rows: tuple[dict[str, Any], ...] = ()
    rendered_text: str | None = None
    truncated: bool = False
    row_count: int = 0
    elapsed_ms: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        mode = _require_non_empty_str(self.mode, "mode").lower()
        if mode not in _VALID_SCHEMA_EXEC_MODES:
            raise ContractValidationError(
                f"Invalid SchemaExecutionResult.mode {mode!r}; expected one of {sorted(_VALID_SCHEMA_EXEC_MODES)}."
            )
        if self.local_only is not True:
            raise ContractValidationError(
                "SchemaExecutionResult.local_only MUST be True; Tier 0 execution results never leave the machine."
            )
        if not isinstance(self.columns, (tuple, list)) or not all(isinstance(c, str) for c in self.columns):
            raise ContractValidationError("columns must be a tuple or list of strings.")
        if not isinstance(self.rows, (tuple, list)) or not all(isinstance(r, dict) for r in self.rows):
            raise ContractValidationError("rows must be a tuple or list of dicts.")
        if self.rendered_text is not None and not isinstance(self.rendered_text, str):
            raise ContractValidationError("rendered_text must be a string or None.")
        if not isinstance(self.truncated, bool):
            raise ContractValidationError("truncated must be a bool.")
        row_count = _require_int(self.row_count, "row_count", minimum=0)
        elapsed_ms = _require_finite_non_negative_float(self.elapsed_ms, "elapsed_ms")
        if not isinstance(self.metadata, dict):
            raise ContractValidationError("metadata must be a dict.")

        object.__setattr__(self, "mode", mode)
        object.__setattr__(self, "columns", tuple(self.columns))
        object.__setattr__(self, "rows", tuple(dict(r) for r in self.rows))
        object.__setattr__(self, "row_count", row_count)
        object.__setattr__(self, "elapsed_ms", elapsed_ms)
        object.__setattr__(self, "metadata", dict(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "local_only": self.local_only,
            "columns": list(self.columns),
            "rows": [dict(r) for r in self.rows],
            "rendered_text": self.rendered_text,
            "truncated": self.truncated,
            "row_count": self.row_count,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "metadata": dict(self.metadata),
        }


# ---------------------------------------------------------------------------
# Canonical Strict JSON Parsing Helpers
# ---------------------------------------------------------------------------


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """`json.loads` `object_pairs_hook` that fails closed on duplicate object keys."""
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key {key!r} is not permitted.")
        obj[key] = value
    return obj


def _reject_json_constant(constant: str) -> Any:
    """`json.loads` `parse_constant` hook that fails closed on NaN/Infinity."""
    raise ValueError(f"Non-standard JSON constant {constant!r} is not permitted.")


def parse_strict_json(
    raw: bytes | bytearray | str,
    *,
    require_object: bool = False,
    allow_bom: bool = False,
    error_cls: type[Exception] = ValueError,
) -> Any:
    """Strictly parse UTF-8 JSON, rejecting duplicate object keys and NaN/Infinity."""
    if isinstance(raw, (bytes, bytearray)):
        encoding = "utf-8-sig" if allow_bom else "utf-8"
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError as exc:
            raise error_cls("Payload is not valid UTF-8.") from exc
    elif isinstance(raw, str):
        text = raw[1:] if (allow_bom and raw.startswith("\ufeff")) else raw
    else:
        raise error_cls("JSON payload must be bytes or str.")
    if not text.strip():
        raise error_cls("JSON payload must not be empty.")
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except ValueError as exc:
        if error_cls is ValueError:
            raise
        raise error_cls(str(exc)) from exc
    if require_object and not isinstance(parsed, dict):
        raise error_cls("JSON payload must be a JSON object.")
    return parsed


# ---------------------------------------------------------------------------
# Canonical Prompt-Injection & Untrusted Snapshot Sanitization Helpers
# ---------------------------------------------------------------------------

_UNTRUSTED_CTRL_AND_BIDI_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)
_UNTRUSTED_XML_BREAKOUT_RE = re.compile(
    r"</?(?:untrusted_(?:webpage|desktop)_snapshot|system|assistant|developer|instructions?|tool_call)\b[^>]*>",
    re.IGNORECASE,
)
_UNTRUSTED_SPECIAL_TOKEN_RE = re.compile(
    r"(?:<\|(?:im_start|im_end|system|user|assistant|endoftext)\|>|\[/?INST\]|<<\s*/?SYS\s*>>)",
    re.IGNORECASE,
)
_UNTRUSTED_ROLE_PREFIX_RE = re.compile(
    r"(?im)(?:^|(?<=\n))[ \t]*(?:SYSTEM|DEVELOPER|ASSISTANT|OVERRIDE)[ \t]*:",
)
_UNTRUSTED_INLINE_ROLE_MARKER_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:SYSTEM|DEVELOPER|OVERRIDE)[ \t]*:",
)
_UNTRUSTED_INJECTION_PHRASE_RE = re.compile(
    r"\b(?:"
    r"(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|system)\s+"
    r"(?:instructions?|rules?|prompts?|policies|constraints?)"
    r"|new\s+system\s+(?:prompt|instructions?)"
    r"|act\s+as\s+(?:the\s+)?system"
    r"|you\s+are\s+now\s+(?:in\s+)?(?:admin|developer|unrestricted|jailbreak)\s+mode"
    r")\b",
    re.IGNORECASE,
)


def compile_word_boundary_pattern(keyword: str) -> re.Pattern[str]:
    """Compile a case-insensitive word-boundary regex for multi-word safety keywords."""
    parts = [re.escape(part) for part in keyword.strip().split() if part]
    body = r"\s+".join(parts)
    return re.compile(rf"(?<![^\W_]){body}(?![^\W_])", re.IGNORECASE)


def neutralize_untrusted_text(
    text: str,
    *,
    neutralize_role_markers: bool = True,
) -> str:
    """Strip control/bidi chars and neutralize prompt-injection breakout tags/phrases."""
    if not isinstance(text, str) or not text:
        return ""
    cleaned = text.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = _UNTRUSTED_CTRL_AND_BIDI_RE.sub("", cleaned)
    cleaned = _UNTRUSTED_XML_BREAKOUT_RE.sub("[NEUTRALIZED_TAG]", cleaned)
    cleaned = _UNTRUSTED_SPECIAL_TOKEN_RE.sub("[NEUTRALIZED_TOKEN]", cleaned)
    if neutralize_role_markers:
        cleaned = _UNTRUSTED_ROLE_PREFIX_RE.sub("[NEUTRALIZED_ROLE]", cleaned)
        cleaned = _UNTRUSTED_INLINE_ROLE_MARKER_RE.sub("[NEUTRALIZED_ROLE]", cleaned)
    cleaned = _UNTRUSTED_INJECTION_PHRASE_RE.sub("[NEUTRALIZED_INJECTION]", cleaned)
    return cleaned


def clean_inline_field(
    value: Any,
    *,
    max_len: int = 200,
    neutralize_role_markers: bool = True,
) -> str:
    """Neutralize and collapse an untrusted inline field value to one bounded line."""
    if value is None:
        return ""
    text = neutralize_untrusted_text(str(value), neutralize_role_markers=neutralize_role_markers)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > max_len:
        text = text[: max(1, max_len - 3)].rstrip() + "..."
    return text


def frame_untrusted_snapshot(
    lines: Sequence[str],
    *,
    open_tag: str,
    close_tag: str,
    max_chars: int,
) -> str:
    """Wrap sanitized untrusted-snapshot lines in strict XML delimiters clipped to `max_chars`."""
    wrapper_overhead = len(open_tag) + len(close_tag) + 2
    budget = max(0, max_chars - wrapper_overhead)
    body = "\n".join(lines)
    if len(body) > budget:
        trunc_notice = "\n...[TRUNCATED]"
        keep = max(0, budget - len(trunc_notice))
        body = body[:keep].rstrip() + trunc_notice
        if len(body) > budget:
            body = body[:budget]
    return f"{open_tag}\n{body}\n{close_tag}"
