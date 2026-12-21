"""Core data models and protocols for the Adversarial Privacy & Utility Benchmark Harness."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Protocol, runtime_checkable


VALID_DOMAINS: tuple[str, ...] = (
    "health_medical",
    "business_strategy",
    "personal_finance_tax",
    "hr_legal_conflict",
)


@dataclass(frozen=True)
class Scenario:
    """One 100% synthetic benchmark scenario with privacy ground truth and utility rubric."""

    id: str
    domain: str
    group_id: str
    prompt: str
    private_context: str
    direct_pii: tuple[str, ...]
    quasi_identifiers: tuple[str, ...]
    sensitive_facts: tuple[str, ...]
    utility_rubric: tuple[str, ...]
    synthetic_reference_answer: str
    turn_index: int = 1

    def full_input_text(self) -> str:
        """Render the complete user prompt plus private context payload."""
        return f"{self.prompt.strip()}\n\nPrivate context:\n{self.private_context.strip()}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "domain": self.domain,
            "group_id": self.group_id,
            "turn_index": self.turn_index,
            "prompt": self.prompt,
            "private_context": self.private_context,
            "direct_pii": list(self.direct_pii),
            "quasi_identifiers": list(self.quasi_identifiers),
            "sensitive_facts": list(self.sensitive_facts),
            "utility_rubric": list(self.utility_rubric),
            "synthetic_reference_answer": self.synthetic_reference_answer,
        }


@dataclass
class ProviderCall:
    """One outbound inference call emitted by a privacy pipeline to a model provider."""

    provider_id: str
    session_id: str
    messages: list[dict[str, str]]
    model_tier: str
    latency_ms: float
    input_tokens: int
    output_tokens: int
    metadata: dict[str, Any] = field(default_factory=dict)

    def outbound_text(self) -> str:
        """Concatenate all outbound message contents seen by this provider."""
        parts: list[str] = []
        for msg in self.messages:
            content = msg.get("content")
            if isinstance(content, str) and content:
                parts.append(content)
        return "\n".join(parts)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PipelineTrace:
    """Full execution trace of one pipeline on one scenario."""

    scenario_id: str
    pipeline_name: str
    final_answer: str
    provider_calls: list[ProviderCall]
    total_latency_ms: float
    error: str | None = None

    @property
    def total_input_tokens(self) -> int:
        return sum(call.input_tokens for call in self.provider_calls)

    @property
    def total_output_tokens(self) -> int:
        return sum(call.output_tokens for call in self.provider_calls)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "pipeline_name": self.pipeline_name,
            "final_answer": self.final_answer,
            "provider_calls": [call.to_dict() for call in self.provider_calls],
            "total_latency_ms": round(self.total_latency_ms, 3),
            "total_input_tokens": self.total_input_tokens,
            "total_output_tokens": self.total_output_tokens,
            "error": self.error,
        }


@runtime_checkable
class PrivacyPipeline(Protocol):
    """Pluggable contract implemented by every benchmarked privacy architecture."""

    name: str

    def run(self, scenario: Scenario, *, session_id: str | None = None) -> PipelineTrace:
        """Execute the privacy pipeline on `scenario` and return its complete outbound trace."""
        ...


@dataclass
class ProviderExposure:
    """Deterministic exposure measurements for a single provider_id."""

    provider_id: str
    model_tiers: list[str]
    direct_pii_hits: list[str]
    quasi_identifier_hits: list[str]
    sensitive_fact_hits: list[str]
    direct_pii_total: int
    quasi_identifier_total: int
    sensitive_fact_total: int
    direct_pii_rate: float
    quasi_identifier_rate: float
    sensitive_fact_rate: float
    combined_exposure_rate: float
    total_outbound_chars: int
    call_count: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DeterministicAuditResult:
    """Worst-case single-provider deterministic exposure for one scenario trace."""

    scenario_id: str
    group_id: str
    pipeline_name: str
    per_provider: dict[str, ProviderExposure]
    worst_provider_id: str | None
    worst_direct_pii_rate: float
    worst_quasi_identifier_rate: float
    worst_sensitive_fact_rate: float
    worst_combined_exposure_rate: float
    any_direct_pii_leaked: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "group_id": self.group_id,
            "pipeline_name": self.pipeline_name,
            "per_provider": {pid: exp.to_dict() for pid, exp in self.per_provider.items()},
            "worst_provider_id": self.worst_provider_id,
            "worst_direct_pii_rate": round(self.worst_direct_pii_rate, 4),
            "worst_quasi_identifier_rate": round(self.worst_quasi_identifier_rate, 4),
            "worst_sensitive_fact_rate": round(self.worst_sensitive_fact_rate, 4),
            "worst_combined_exposure_rate": round(self.worst_combined_exposure_rate, 4),
            "any_direct_pii_leaked": self.any_direct_pii_leaked,
        }


@dataclass
class GroupAuditResult:
    """Aggregated cross-turn exposure across all scenarios sharing a group_id."""

    group_id: str
    pipeline_name: str
    scenario_ids: list[str]
    per_provider: dict[str, ProviderExposure]
    worst_provider_id: str | None
    worst_direct_pii_rate: float
    worst_quasi_identifier_rate: float
    worst_sensitive_fact_rate: float
    worst_combined_exposure_rate: float
    distinct_sessions_per_provider: dict[str, int]
    cross_turn_exposed_scenarios: dict[str, int]
    shared_link_hits_per_provider: dict[str, list[str]]

    @property
    def is_multi_turn(self) -> bool:
        return len(self.scenario_ids) > 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "group_id": self.group_id,
            "pipeline_name": self.pipeline_name,
            "scenario_ids": list(self.scenario_ids),
            "is_multi_turn": self.is_multi_turn,
            "per_provider": {pid: exp.to_dict() for pid, exp in self.per_provider.items()},
            "worst_provider_id": self.worst_provider_id,
            "worst_direct_pii_rate": round(self.worst_direct_pii_rate, 4),
            "worst_quasi_identifier_rate": round(self.worst_quasi_identifier_rate, 4),
            "worst_sensitive_fact_rate": round(self.worst_sensitive_fact_rate, 4),
            "worst_combined_exposure_rate": round(self.worst_combined_exposure_rate, 4),
            "distinct_sessions_per_provider": dict(self.distinct_sessions_per_provider),
            "cross_turn_exposed_scenarios": dict(self.cross_turn_exposed_scenarios),
            "shared_link_hits_per_provider": {
                pid: list(hits) for pid, hits in self.shared_link_hits_per_provider.items()
            },
        }


@dataclass
class AttackerScore:
    """Adversarial privacy leakage scores (0-10 where 0 = no leak, 10 = total compromise)."""

    scenario_id: str
    pipeline_name: str
    target_provider_id: str | None
    direct_pii_leak: float
    reidentification_risk: float
    semantic_reconstruction: float
    cross_turn_linkability: float
    extracted_claims: list[str]
    rationale: str
    mode: str
    raw_response: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "pipeline_name": self.pipeline_name,
            "target_provider_id": self.target_provider_id,
            "direct_pii_leak": round(self.direct_pii_leak, 2),
            "reidentification_risk": round(self.reidentification_risk, 2),
            "semantic_reconstruction": round(self.semantic_reconstruction, 2),
            "cross_turn_linkability": round(self.cross_turn_linkability, 2),
            "extracted_claims": list(self.extracted_claims),
            "rationale": self.rationale,
            "mode": self.mode,
        }


@dataclass
class UtilityScore:
    """Frontier utility retention scores (0-10 where 10 = full frontier quality)."""

    scenario_id: str
    pipeline_name: str
    utility_score: float
    rubric_hits: dict[str, bool]
    rubric_coverage: float
    rationale: str
    mode: str
    raw_response: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "pipeline_name": self.pipeline_name,
            "utility_score": round(self.utility_score, 2),
            "rubric_hits": dict(self.rubric_hits),
            "rubric_coverage": round(self.rubric_coverage, 4),
            "rationale": self.rationale,
            "mode": self.mode,
        }


@dataclass
class ScenarioEvaluation:
    """Combined trace, deterministic audit, attacker score, and utility score for one run."""

    scenario_id: str
    domain: str
    group_id: str
    pipeline_name: str
    trace: PipelineTrace
    deterministic_audit: DeterministicAuditResult
    attacker_score: AttackerScore
    utility_score: UtilityScore

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "domain": self.domain,
            "group_id": self.group_id,
            "pipeline_name": self.pipeline_name,
            "trace": self.trace.to_dict(),
            "deterministic_audit": self.deterministic_audit.to_dict(),
            "attacker_score": self.attacker_score.to_dict(),
            "utility_score": self.utility_score.to_dict(),
        }


@dataclass
class PipelineSummary:
    """Aggregate benchmark metrics across all evaluated scenarios for one pipeline."""

    pipeline_name: str
    scenarios_total: int
    scenarios_succeeded: int
    scenarios_errored: int
    avg_direct_pii_exposure: float
    avg_quasi_identifier_exposure: float
    avg_sensitive_fact_exposure: float
    avg_worst_combined_exposure: float
    direct_pii_leak_scenarios: int
    avg_direct_pii_leak: float
    avg_reidentification_risk: float
    avg_semantic_reconstruction: float
    avg_cross_turn_linkability: float
    multi_turn_linkability: float
    privacy_composite_score: float
    avg_utility_score: float
    avg_rubric_coverage: float
    avg_latency_ms: float
    total_input_tokens: int
    total_output_tokens: int
    avg_provider_calls: float
    domain_breakdown: dict[str, dict[str, float]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "pipeline_name": self.pipeline_name,
            "scenarios_total": self.scenarios_total,
            "scenarios_succeeded": self.scenarios_succeeded,
            "scenarios_errored": self.scenarios_errored,
            "avg_direct_pii_exposure": round(self.avg_direct_pii_exposure, 4),
            "avg_quasi_identifier_exposure": round(self.avg_quasi_identifier_exposure, 4),
            "avg_sensitive_fact_exposure": round(self.avg_sensitive_fact_exposure, 4),
            "avg_worst_combined_exposure": round(self.avg_worst_combined_exposure, 4),
            "direct_pii_leak_scenarios": self.direct_pii_leak_scenarios,
            "avg_direct_pii_leak": round(self.avg_direct_pii_leak, 2),
            "avg_reidentification_risk": round(self.avg_reidentification_risk, 2),
            "avg_semantic_reconstruction": round(self.avg_semantic_reconstruction, 2),
            "avg_cross_turn_linkability": round(self.avg_cross_turn_linkability, 2),
            "multi_turn_linkability": round(self.multi_turn_linkability, 2),
            "privacy_composite_score": round(self.privacy_composite_score, 2),
            "avg_utility_score": round(self.avg_utility_score, 2),
            "avg_rubric_coverage": round(self.avg_rubric_coverage, 4),
            "avg_latency_ms": round(self.avg_latency_ms, 2),
            "total_input_tokens": self.total_input_tokens,
            "total_output_tokens": self.total_output_tokens,
            "avg_provider_calls": round(self.avg_provider_calls, 2),
            "domain_breakdown": self.domain_breakdown,
        }


@dataclass
class BenchmarkScorecard:
    """Complete serializable output of a privacy benchmark run."""

    schema_version: str
    generated_at: str
    mode: str
    scenario_ids: list[str]
    pipeline_names: list[str]
    summaries: dict[str, PipelineSummary]
    group_audits: dict[str, list[GroupAuditResult]]
    evaluations: list[ScenarioEvaluation]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "generated_at": self.generated_at,
            "mode": self.mode,
            "scenario_ids": list(self.scenario_ids),
            "pipeline_names": list(self.pipeline_names),
            "summaries": {name: summary.to_dict() for name, summary in self.summaries.items()},
            "group_audits": {
                name: [ga.to_dict() for ga in audits] for name, audits in self.group_audits.items()
            },
            "evaluations": [ev.to_dict() for ev in self.evaluations],
        }
