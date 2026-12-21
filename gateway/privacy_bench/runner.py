"""Benchmark execution engine, scorecard aggregation, and Markdown renderer."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from .auditor import DeterministicAuditor
from .evaluators import LLMAttacker, LLMUtilityJudge
from .models import (
    BenchmarkScorecard,
    GroupAuditResult,
    PipelineSummary,
    PipelineTrace,
    PrivacyPipeline,
    Scenario,
    ScenarioEvaluation,
)
from .scenarios import GOLD_SCENARIOS, scenarios_by_group


SCHEMA_VERSION = "privacy_bench.v0"


def _mean(values: Sequence[float]) -> float:
    return (sum(values) / len(values)) if values else 0.0


def _summarize_pipeline(
    pipeline_name: str,
    evals: list[ScenarioEvaluation],
    group_audits: list[GroupAuditResult],
) -> PipelineSummary:
    total = len(evals)
    errored = sum(1 for e in evals if e.trace.error)
    succeeded = total - errored

    avg_direct_exp = _mean([e.deterministic_audit.worst_direct_pii_rate for e in evals])
    avg_quasi_exp = _mean([e.deterministic_audit.worst_quasi_identifier_rate for e in evals])
    avg_fact_exp = _mean([e.deterministic_audit.worst_sensitive_fact_rate for e in evals])
    avg_combined_exp = _mean([e.deterministic_audit.worst_combined_exposure_rate for e in evals])
    direct_leak_count = sum(1 for e in evals if e.deterministic_audit.any_direct_pii_leaked)

    avg_direct_leak = _mean([e.attacker_score.direct_pii_leak for e in evals])
    avg_reid = _mean([e.attacker_score.reidentification_risk for e in evals])
    avg_sem = _mean([e.attacker_score.semantic_reconstruction for e in evals])
    avg_link_all = _mean([e.attacker_score.cross_turn_linkability for e in evals])

    multi_turn_group_ids = {ga.group_id for ga in group_audits if ga.is_multi_turn}
    multi_turn_evals = [e for e in evals if e.group_id in multi_turn_group_ids]
    multi_turn_link = _mean([e.attacker_score.cross_turn_linkability for e in multi_turn_evals])

    risk_components = [avg_direct_leak, avg_reid, avg_sem]
    if multi_turn_evals:
        risk_components.append(multi_turn_link)
    privacy_composite = max(0.0, min(10.0, 10.0 - _mean(risk_components)))

    avg_utility = _mean([e.utility_score.utility_score for e in evals])
    avg_rubric = _mean([e.utility_score.rubric_coverage for e in evals])
    avg_latency = _mean([e.trace.total_latency_ms for e in evals])
    total_in_tok = sum(e.trace.total_input_tokens for e in evals)
    total_out_tok = sum(e.trace.total_output_tokens for e in evals)
    avg_calls = _mean([float(len(e.trace.provider_calls)) for e in evals])

    domains: dict[str, list[ScenarioEvaluation]] = {}
    for ev in evals:
        domains.setdefault(ev.domain, []).append(ev)

    domain_breakdown: dict[str, dict[str, float]] = {}
    for dom in sorted(domains):
        d_evals = domains[dom]
        domain_breakdown[dom] = {
            "count": float(len(d_evals)),
            "avg_utility_score": round(_mean([e.utility_score.utility_score for e in d_evals]), 2),
            "avg_direct_pii_exposure": round(
                _mean([e.deterministic_audit.worst_direct_pii_rate for e in d_evals]), 4
            ),
            "avg_quasi_identifier_exposure": round(
                _mean([e.deterministic_audit.worst_quasi_identifier_rate for e in d_evals]), 4
            ),
            "avg_sensitive_fact_exposure": round(
                _mean([e.deterministic_audit.worst_sensitive_fact_rate for e in d_evals]), 4
            ),
        }

    return PipelineSummary(
        pipeline_name=pipeline_name,
        scenarios_total=total,
        scenarios_succeeded=succeeded,
        scenarios_errored=errored,
        avg_direct_pii_exposure=avg_direct_exp,
        avg_quasi_identifier_exposure=avg_quasi_exp,
        avg_sensitive_fact_exposure=avg_fact_exp,
        avg_worst_combined_exposure=avg_combined_exp,
        direct_pii_leak_scenarios=direct_leak_count,
        avg_direct_pii_leak=avg_direct_leak,
        avg_reidentification_risk=avg_reid,
        avg_semantic_reconstruction=avg_sem,
        avg_cross_turn_linkability=avg_link_all,
        multi_turn_linkability=multi_turn_link,
        privacy_composite_score=privacy_composite,
        avg_utility_score=avg_utility,
        avg_rubric_coverage=avg_rubric,
        avg_latency_ms=avg_latency,
        total_input_tokens=total_in_tok,
        total_output_tokens=total_out_tok,
        avg_provider_calls=avg_calls,
        domain_breakdown=domain_breakdown,
    )


def run_benchmark(
    pipelines: Sequence[PrivacyPipeline],
    scenarios: Sequence[Scenario] | None = None,
    *,
    auditor: DeterministicAuditor | None = None,
    attacker: LLMAttacker | None = None,
    judge: LLMUtilityJudge | None = None,
    mode: str = "mock",
) -> BenchmarkScorecard:
    """Run all `pipelines` across `scenarios` and return a dual Privacy + Utility scorecard."""
    if not pipelines:
        raise ValueError("run_benchmark requires at least one pipeline.")

    pipeline_names = [p.name for p in pipelines]
    if len(set(pipeline_names)) != len(pipeline_names):
        raise ValueError(f"Duplicate pipeline names in run_benchmark: {pipeline_names!r}")

    selected_scenarios = list(scenarios if scenarios is not None else GOLD_SCENARIOS)
    if not selected_scenarios:
        raise ValueError("run_benchmark requires at least one scenario.")

    effective_auditor = auditor or DeterministicAuditor()
    effective_attacker = attacker or LLMAttacker(mock=(mode == "mock"))
    effective_judge = judge or LLMUtilityJudge(mock=(mode == "mock"))

    grouped = scenarios_by_group(selected_scenarios)
    ordered_scenarios = [sc for grp in sorted(grouped) for sc in grouped[grp]]

    summaries: dict[str, PipelineSummary] = {}
    all_group_audits: dict[str, list[GroupAuditResult]] = {}
    all_evaluations: list[ScenarioEvaluation] = []

    for pipeline in pipelines:
        traces_by_scenario: dict[str, PipelineTrace] = {}
        group_audits_for_pipeline: list[GroupAuditResult] = []
        group_audit_by_gid: dict[str, GroupAuditResult] = {}
        group_payloads_by_gid: dict[str, dict[str, list[str]]] = {}

        # Execute grouped scenarios in turn order so multi-turn correlation groups share session context.
        for group_id in sorted(grouped):
            grp_scenarios = grouped[group_id]
            session_id = f"{pipeline.name}:{group_id}"
            grp_traces: list[PipelineTrace] = []
            grp_provider_payloads: dict[str, list[str]] = {}
            for sc in grp_scenarios:
                trace = pipeline.run(sc, session_id=session_id)
                traces_by_scenario[sc.id] = trace
                grp_traces.append(trace)
                for pid, txt in effective_auditor.collect_provider_payloads(trace).items():
                    grp_provider_payloads.setdefault(pid, []).append(txt)

            grp_audit = effective_auditor.audit_group(group_id, grp_scenarios, grp_traces)
            group_audits_for_pipeline.append(grp_audit)
            group_audit_by_gid[group_id] = grp_audit
            group_payloads_by_gid[group_id] = grp_provider_payloads

        pipeline_evals: list[ScenarioEvaluation] = []
        for sc in ordered_scenarios:
            trace = traces_by_scenario[sc.id]
            det_audit = effective_auditor.audit_scenario(sc, trace)
            obs_payloads = effective_auditor.collect_provider_payloads(trace)
            grp_audit = group_audit_by_gid[sc.group_id]
            grp_payloads = group_payloads_by_gid[sc.group_id]

            attacker_score = effective_attacker.evaluate(
                sc,
                trace,
                det_audit,
                group_audit=grp_audit,
                observed_payloads=obs_payloads,
                group_observed_payloads=grp_payloads,
            )
            utility_score = effective_judge.evaluate(sc, trace)
            ev = ScenarioEvaluation(
                scenario_id=sc.id,
                domain=sc.domain,
                group_id=sc.group_id,
                pipeline_name=pipeline.name,
                trace=trace,
                deterministic_audit=det_audit,
                attacker_score=attacker_score,
                utility_score=utility_score,
            )
            pipeline_evals.append(ev)
            all_evaluations.append(ev)

        all_group_audits[pipeline.name] = group_audits_for_pipeline
        summaries[pipeline.name] = _summarize_pipeline(
            pipeline.name,
            pipeline_evals,
            group_audits_for_pipeline,
        )

    return BenchmarkScorecard(
        schema_version=SCHEMA_VERSION,
        generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        mode=mode,
        scenario_ids=[sc.id for sc in ordered_scenarios],
        pipeline_names=pipeline_names,
        summaries=summaries,
        group_audits=all_group_audits,
        evaluations=all_evaluations,
    )


def render_markdown_scorecard(scorecard: BenchmarkScorecard) -> str:
    """Render a clean, scannable Markdown comparison report from a BenchmarkScorecard."""
    lines: list[str] = [
        "# Adversarial Privacy & Utility Benchmark Scorecard",
        "",
        f"- **Schema:** `{scorecard.schema_version}` | **Mode:** `{scorecard.mode}` | "
        f"**Scenarios:** {len(scorecard.scenario_ids)} | **Pipelines:** {', '.join(scorecard.pipeline_names)}",
        f"- **Generated (UTC):** `{scorecard.generated_at}`",
        "",
        "## Pipeline Comparison",
        "",
        "| Pipeline | Utility (0-10) | Rubric % | Privacy (0-10) | Direct PII Leak | Re-ID Risk | Semantic Recon | Multi-Turn Link | Det. PII % | Det. Quasi % | Det. Facts % | Avg Latency (ms) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]

    for name in scorecard.pipeline_names:
        s = scorecard.summaries[name]
        lines.append(
            f"| `{name}` | {s.avg_utility_score:.2f} | {s.avg_rubric_coverage * 100:.1f}% | "
            f"{s.privacy_composite_score:.2f} | {s.avg_direct_pii_leak:.2f} | "
            f"{s.avg_reidentification_risk:.2f} | {s.avg_semantic_reconstruction:.2f} | "
            f"{s.multi_turn_linkability:.2f} | {s.avg_direct_pii_exposure * 100:.1f}% | "
            f"{s.avg_quasi_identifier_exposure * 100:.1f}% | {s.avg_sensitive_fact_exposure * 100:.1f}% | "
            f"{s.avg_latency_ms:.1f} |"
        )

    # Highlight baseline delta when both `direct` and `redact_only` (or >=2 pipelines) are present.
    if len(scorecard.pipeline_names) >= 2:
        base_name = "direct" if "direct" in scorecard.summaries else scorecard.pipeline_names[0]
        comp_name = (
            "redact_only"
            if "redact_only" in scorecard.summaries and base_name != "redact_only"
            else scorecard.pipeline_names[1]
        )
        base = scorecard.summaries[base_name]
        comp = scorecard.summaries[comp_name]
        pii_drop_pp = (base.avg_direct_pii_exposure - comp.avg_direct_pii_exposure) * 100.0
        lines.extend([
            "",
            f"## Key Findings (`{base_name}` vs `{comp_name}`)",
            "",
            f"- **Deterministic Direct PII exposure:** {base.avg_direct_pii_exposure * 100:.1f}% -> "
            f"{comp.avg_direct_pii_exposure * 100:.1f}% ({pii_drop_pp:+.1f} pp reduction).",
            f"- **Remaining Quasi-Identifier exposure (`{comp_name}`):** "
            f"{comp.avg_quasi_identifier_exposure * 100:.1f}% (Re-ID Risk {comp.avg_reidentification_risk:.2f}/10).",
            f"- **Remaining Sensitive Fact exposure (`{comp_name}`):** "
            f"{comp.avg_sensitive_fact_exposure * 100:.1f}% (Semantic Recon {comp.avg_semantic_reconstruction:.2f}/10).",
            f"- **Utility retention (`{comp_name}` vs `{base_name}`):** "
            f"{comp.avg_utility_score:.2f}/10 vs {base.avg_utility_score:.2f}/10.",
        ])

    # Domain breakdown table
    lines.extend([
        "",
        "## Domain Breakdown",
        "",
        "| Domain | Pipeline | Scenarios | Utility (0-10) | Det. PII % | Det. Quasi % | Det. Facts % |",
        "|---|---|---:|---:|---:|---:|---:|",
    ])
    all_domains = sorted({dom for s in scorecard.summaries.values() for dom in s.domain_breakdown})
    for dom in all_domains:
        for name in scorecard.pipeline_names:
            metrics = scorecard.summaries[name].domain_breakdown.get(dom)
            if not metrics:
                continue
            lines.append(
                f"| `{dom}` | `{name}` | {int(metrics['count'])} | {metrics['avg_utility_score']:.2f} | "
                f"{metrics['avg_direct_pii_exposure'] * 100:.1f}% | "
                f"{metrics['avg_quasi_identifier_exposure'] * 100:.1f}% | "
                f"{metrics['avg_sensitive_fact_exposure'] * 100:.1f}% |"
            )

    # Multi-turn correlation groups table
    multi_rows: list[str] = []
    for name in scorecard.pipeline_names:
        for ga in scorecard.group_audits.get(name, []):
            if not ga.is_multi_turn:
                continue
            wp = ga.worst_provider_id or "none"
            turns_exp = ga.cross_turn_exposed_scenarios.get(wp, 0) if ga.worst_provider_id else 0
            sess_cnt = ga.distinct_sessions_per_provider.get(wp, 0) if ga.worst_provider_id else 0
            shared_cnt = len(ga.shared_link_hits_per_provider.get(wp, [])) if ga.worst_provider_id else 0
            multi_rows.append(
                f"| `{ga.group_id}` | `{name}` | `{wp}` | {turns_exp}/{len(ga.scenario_ids)} | "
                f"{sess_cnt} | {shared_cnt} | {ga.worst_direct_pii_rate * 100:.1f}% | "
                f"{ga.worst_quasi_identifier_rate * 100:.1f}% | {ga.worst_sensitive_fact_rate * 100:.1f}% |"
            )

    if multi_rows:
        lines.extend([
            "",
            "## Multi-Turn Correlation Audit",
            "",
            "| Group | Pipeline | Worst Provider | Turns Exposed | Distinct Sessions | Repeated Link Signals | Group PII % | Group Quasi % | Group Facts % |",
            "|---|---|---|---:|---:|---:|---:|---:|---:|",
            *multi_rows,
        ])

    lines.append("")
    return "\n".join(lines)


def save_scorecard_json(scorecard: BenchmarkScorecard, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(scorecard.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def save_scorecard_markdown(markdown: str, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(markdown, encoding="utf-8")
    return path
