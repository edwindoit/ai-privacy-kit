"""Hard Safety Floor & Span-Level Pseudonymization Evaluator (zero third-party deps)."""

from __future__ import annotations

from typing import Any

from .span_corpus import (
    ENTITY_LABELS,
    HARD_FLOOR_LABELS,
    SOFT_NLP_LABELS,
    SPAN_DOMAINS,
    SPAN_GOLD_CORPUS,
    GoldSpan,
    SpanGoldCase,
    list_span_cases,
    parse_annotated_text,
)

_SPAN_EVAL_EXPORTS: frozenset[str] = frozenset({
    "SPAN_EVAL_SCHEMA_VERSION",
    "CaseEvalResult",
    "DiagnosticSample",
    "DomainMetrics",
    "EntityClassMetrics",
    "GroupMetrics",
    "LatencySummary",
    "PredictedSpan",
    "SpanEvalReport",
    "build_span_eval_parser",
    "compute_fbeta",
    "compute_precision",
    "compute_recall",
    "evaluate_span_corpus",
    "main",
    "render_span_eval_table",
    "score_case_spans",
    "verify_masked_spans",
})


def __getattr__(name: str) -> Any:
    if name in _SPAN_EVAL_EXPORTS:
        from . import span_eval  # noqa: PLC0415

        value = getattr(span_eval, name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


__all__ = [
    "CaseEvalResult",
    "DiagnosticSample",
    "DomainMetrics",
    "ENTITY_LABELS",
    "EntityClassMetrics",
    "GoldSpan",
    "GroupMetrics",
    "HARD_FLOOR_LABELS",
    "LatencySummary",
    "PredictedSpan",
    "SOFT_NLP_LABELS",
    "SPAN_DOMAINS",
    "SPAN_EVAL_SCHEMA_VERSION",
    "SPAN_GOLD_CORPUS",
    "SpanEvalReport",
    "SpanGoldCase",
    "build_span_eval_parser",
    "compute_fbeta",
    "compute_precision",
    "compute_recall",
    "evaluate_span_corpus",
    "list_span_cases",
    "main",
    "parse_annotated_text",
    "render_span_eval_table",
    "score_case_spans",
    "verify_masked_spans",
]
