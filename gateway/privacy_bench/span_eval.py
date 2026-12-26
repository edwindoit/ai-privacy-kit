"""Strict span-level Precision / Recall / F1 / F2 pseudonymization evaluator.

Implements Presidio-Evaluator-grade exact span evaluation over ``SpanGoldCase``
fixtures:
- A prediction counts as a True Positive (TP) ONLY when ``(start, end, label)``
  matches ground truth identically AND the masked output actually removed or
  replaced that span (not merely detected it).
- Partial span overlaps count strictly as 1 FN + 1 FP (never partial credit),
  while tracking ``partial_overlap_count`` separately for boundary diagnostics.
- Exact boundary matches with the wrong entity label count as 1 FN + 1 FP and
  are recorded in the confusion matrix (``gold_label -> pred_label``).
- Computes per-entity-class Precision, Recall, F1, and F2 (``beta = 2.0``),
  Hard-Floor micro summary, Soft NLP micro/macro summaries, per-domain
  breakdowns, latency percentiles (ms & ms/KB), and top FN/FP diagnostics.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import statistics
import sys
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Mapping, Sequence

from .span_corpus import (
    ENTITY_LABELS,
    HARD_FLOOR_LABELS,
    SOFT_NLP_LABELS,
    SPAN_DOMAINS,
    GoldSpan,
    SPAN_GOLD_CORPUS,
    SpanGoldCase,
    list_span_cases,
)

if TYPE_CHECKING:
    from ..core.airlock import AirlockConfig, EntityDetector, EntitySpan

SPAN_EVAL_SCHEMA_VERSION = "span_eval.v1"

_HARD_FLOOR_SET = frozenset(HARD_FLOOR_LABELS)


# ---------------------------------------------------------------------------
# Metric Math Helpers
# ---------------------------------------------------------------------------


def compute_precision(tp: int, fp: int) -> float:
    """Compute precision ``TP / (TP + FP)``, returning ``0.0`` when denominator is 0."""
    denom = tp + fp
    if tp <= 0 or denom <= 0:
        return 0.0
    return tp / denom


def compute_recall(tp: int, fn: int) -> float:
    """Compute recall ``TP / (TP + FN)``, returning ``0.0`` when denominator is 0."""
    denom = tp + fn
    if tp <= 0 or denom <= 0:
        return 0.0
    return tp / denom


def compute_fbeta(precision: float, recall: float, *, beta: float = 2.0) -> float:
    """Compute F-beta ``(1 + beta^2) * P * R / (beta^2 * P + R)``, ``0.0`` if P or R <= 0."""
    if beta <= 0.0:
        raise ValueError(f"beta must be > 0, got {beta!r}")
    if precision <= 0.0 or recall <= 0.0:
        return 0.0
    b2 = beta * beta
    denom = (b2 * precision) + recall
    if denom <= 0.0:
        return 0.0
    return ((1.0 + b2) * precision * recall) / denom


def _percentile(values: Sequence[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if q <= 0.0:
        return ordered[0]
    if q >= 1.0:
        return ordered[-1]
    idx = max(0, min(len(ordered) - 1, math.ceil(q * len(ordered)) - 1))
    return ordered[idx]


# ---------------------------------------------------------------------------
# Data Contracts
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PredictedSpan:
    """One predicted & verified masked span from an evaluator run."""

    start: int
    end: int
    label: str
    text: str
    source: str = "heuristic"
    confidence: float = 1.0
    masked_verified: bool = True

    def __post_init__(self) -> None:
        if self.start < 0 or self.end <= self.start:
            raise ValueError(f"Invalid predicted span bounds ({self.start}, {self.end})")


@dataclass(frozen=True)
class DiagnosticSample:
    """Concrete synthetic FN / FP / PARTIAL / LABEL_MISMATCH diagnostic item."""

    kind: str  # "FN" | "FP" | "PARTIAL" | "LABEL_MISMATCH" | "UNMASKED"
    case_id: str
    domain: str
    label: str
    text: str
    start: int
    end: int
    predicted_label: str = ""
    predicted_text: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "case_id": self.case_id,
            "domain": self.domain,
            "label": self.label,
            "text": self.text,
            "start": self.start,
            "end": self.end,
            "predicted_label": self.predicted_label,
            "predicted_text": self.predicted_text,
        }


@dataclass(frozen=True)
class EntityClassMetrics:
    """Strict exact-span metrics for a single entity class."""

    label: str
    tp: int
    fp: int
    fn: int
    support: int
    precision: float
    recall: float
    f1: float
    f2: float
    partial_overlaps: int = 0
    label_mismatches: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "support": self.support,
            "precision": round(self.precision, 6),
            "recall": round(self.recall, 6),
            "f1": round(self.f1, 6),
            "f2": round(self.f2, 6),
            "partial_overlaps": self.partial_overlaps,
            "label_mismatches": self.label_mismatches,
        }


@dataclass(frozen=True)
class GroupMetrics:
    """Aggregate micro (and optional macro) metrics over an entity label group."""

    name: str
    labels: tuple[str, ...]
    tp: int
    fp: int
    fn: int
    support: int
    precision: float
    recall: float
    f1: float
    f2: float
    macro_precision: float
    macro_recall: float
    macro_f1: float
    macro_f2: float
    partial_overlaps: int = 0
    label_mismatches: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "labels": list(self.labels),
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "support": self.support,
            "precision": round(self.precision, 6),
            "recall": round(self.recall, 6),
            "f1": round(self.f1, 6),
            "f2": round(self.f2, 6),
            "macro_precision": round(self.macro_precision, 6),
            "macro_recall": round(self.macro_recall, 6),
            "macro_f1": round(self.macro_f1, 6),
            "macro_f2": round(self.macro_f2, 6),
            "partial_overlaps": self.partial_overlaps,
            "label_mismatches": self.label_mismatches,
        }


@dataclass(frozen=True)
class DomainMetrics:
    """Per-domain exact-span summary and latency stats."""

    domain: str
    case_count: int
    clean_case_count: int
    clean_case_fp_count: int
    total_chars: int
    tp: int
    fp: int
    fn: int
    support: int
    precision: float
    recall: float
    f1: float
    f2: float
    partial_overlaps: int
    label_mismatches: int
    median_latency_ms: float
    p95_latency_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "case_count": self.case_count,
            "clean_case_count": self.clean_case_count,
            "clean_case_fp_count": self.clean_case_fp_count,
            "total_chars": self.total_chars,
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "support": self.support,
            "precision": round(self.precision, 6),
            "recall": round(self.recall, 6),
            "f1": round(self.f1, 6),
            "f2": round(self.f2, 6),
            "partial_overlaps": self.partial_overlaps,
            "label_mismatches": self.label_mismatches,
            "median_latency_ms": round(self.median_latency_ms, 4),
            "p95_latency_ms": round(self.p95_latency_ms, 4),
        }


@dataclass(frozen=True)
class LatencySummary:
    """Latency metrics in ms and ms/KB."""

    total_runtime_ms: float
    case_count: int
    total_bytes: int
    median_latency_ms: float
    p95_latency_ms: float
    median_ms_per_kb: float
    p95_ms_per_kb: float
    overall_ms_per_kb: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_runtime_ms": round(self.total_runtime_ms, 3),
            "case_count": self.case_count,
            "total_bytes": self.total_bytes,
            "median_latency_ms": round(self.median_latency_ms, 4),
            "p95_latency_ms": round(self.p95_latency_ms, 4),
            "median_ms_per_kb": round(self.median_ms_per_kb, 4),
            "p95_ms_per_kb": round(self.p95_ms_per_kb, 4),
            "overall_ms_per_kb": round(self.overall_ms_per_kb, 4),
        }


@dataclass(frozen=True)
class CaseEvalResult:
    """Evaluation trace for one synthetic gold case."""

    case_id: str
    domain: str
    language: str
    char_count: int
    byte_count: int
    latency_ms: float
    gold_count: int
    pred_count: int
    tp: int
    fp: int
    fn: int
    partial_overlaps: int
    label_mismatches: int
    unmasked_pred_count: int = 0
    leak_guard_blocked: bool = False
    leak_guard_error: str = ""
    diagnostics: tuple[DiagnosticSample, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "domain": self.domain,
            "language": self.language,
            "char_count": self.char_count,
            "byte_count": self.byte_count,
            "latency_ms": round(self.latency_ms, 4),
            "gold_count": self.gold_count,
            "pred_count": self.pred_count,
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "partial_overlaps": self.partial_overlaps,
            "label_mismatches": self.label_mismatches,
            "unmasked_pred_count": self.unmasked_pred_count,
            "leak_guard_blocked": self.leak_guard_blocked,
            "leak_guard_error": self.leak_guard_error,
            "diagnostics": [d.to_dict() for d in self.diagnostics],
        }


@dataclass(frozen=True)
class SpanEvalReport:
    """Complete strict span-level evaluation report."""

    schema_version: str
    case_count: int
    domains: tuple[str, ...]
    per_class: dict[str, EntityClassMetrics]
    hard_floor: GroupMetrics
    soft_nlp: GroupMetrics
    overall: GroupMetrics
    per_domain: dict[str, DomainMetrics]
    confusion_matrix: dict[str, dict[str, int]]
    latency: LatencySummary
    clean_case_count: int
    clean_case_fp_count: int
    leak_guard_blocked_cases: tuple[str, ...] = ()
    top_fn_diagnostics: tuple[DiagnosticSample, ...] = ()
    top_fp_diagnostics: tuple[DiagnosticSample, ...] = ()
    case_results: tuple[CaseEvalResult, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "case_count": self.case_count,
            "domains": list(self.domains),
            "per_class": {k: v.to_dict() for k, v in self.per_class.items()},
            "hard_floor": self.hard_floor.to_dict(),
            "soft_nlp": self.soft_nlp.to_dict(),
            "overall": self.overall.to_dict(),
            "per_domain": {k: v.to_dict() for k, v in self.per_domain.items()},
            "confusion_matrix": {
                g: dict(row) for g, row in self.confusion_matrix.items()
            },
            "latency": self.latency.to_dict(),
            "clean_case_count": self.clean_case_count,
            "clean_case_fp_count": self.clean_case_fp_count,
            "leak_guard_blocked_count": len(self.leak_guard_blocked_cases),
            "leak_guard_blocked_cases": list(self.leak_guard_blocked_cases),
            "top_fn_diagnostics": [d.to_dict() for d in self.top_fn_diagnostics],
            "top_fp_diagnostics": [d.to_dict() for d in self.top_fp_diagnostics],
        }


# ---------------------------------------------------------------------------
# Masked-Output Verification (proves spans were actually removed/replaced)
# ---------------------------------------------------------------------------


def _extract_interstitials(
    text: str,
    masked_text: str,
    spans: Sequence[EntitySpan | PredictedSpan],
) -> tuple[list[str], int, int] | None:
    """Validate span ordering and prefix/suffix match, returning ``(interstitials, start_pos, end_limit)``."""
    interstitials: list[str] = []
    prev_end = 0
    for sp in spans:
        if sp.start < prev_end or sp.end > len(text):
            return None
        interstitials.append(text[prev_end : sp.start])
        prev_end = sp.end
    interstitials.append(text[prev_end:])

    prefix = interstitials[0]
    suffix = interstitials[-1]
    if not masked_text.startswith(prefix) or not masked_text.endswith(suffix):
        return None
    start_pos = len(prefix)
    end_limit = len(masked_text) - len(suffix)
    if end_limit < start_pos:
        return None
    return interstitials, start_pos, end_limit


def _compute_alignment_bounds(
    masked_text: str,
    interstitials: Sequence[str],
    start_pos: int,
    end_limit: int,
    *,
    min_len: int = 1,
) -> tuple[list[int], list[int]] | None:
    """Compute earliest (``min_start``) and latest (``max_start``) valid start offsets per span.

    Runs in O(k) string searches (monotonic forward/backward DP) with zero recursion
    and zero exponential backtracking.
    """
    k = len(interstitials) - 1
    if k <= 0:
        return ([], [])

    min_start = [0] * k
    min_start[0] = start_pos
    for i in range(1, k):
        sep = interstitials[i]
        search_from = min_start[i - 1] + min_len
        if search_from > end_limit:
            return None
        if not sep:
            min_start[i] = search_from
        else:
            found = masked_text.find(sep, search_from, end_limit)
            if found == -1:
                return None
            min_start[i] = found + len(sep)
    if min_start[k - 1] + min_len > end_limit:
        return None

    max_start = [0] * k
    max_start[k - 1] = end_limit - min_len
    if max_start[k - 1] < min_start[k - 1]:
        return None
    for i in range(k - 2, -1, -1):
        sep = interstitials[i + 1]
        hi = max_start[i + 1]
        lo = min_start[i] + min_len
        if lo > hi:
            return None
        if not sep:
            found = hi
        else:
            found = masked_text.rfind(sep, lo, hi)
            if found == -1:
                return None
        max_start[i] = found - min_len
        if max_start[i] < min_start[i]:
            return None

    if start_pos > max_start[0]:
        return None
    return min_start, max_start


def _has_verbatim_unmasked_alignment(
    masked_text: str,
    interstitials: Sequence[str],
    start_pos: int,
    end_limit: int,
    min_start: Sequence[int],
    max_start: Sequence[int],
    idx: int,
    raw_text: str,
    *,
    min_len: int = 0,
) -> bool:
    """Return True iff there exists a valid interstitial alignment where span ``idx``
    matches ``raw_text`` verbatim (leaving ``raw_text`` untouched in ``masked_text``)."""
    k = len(interstitials) - 1
    if k == 1:
        return masked_text[start_pos:end_limit] == raw_text

    if idx == 0:
        right_sep = interstitials[1]
        needle = raw_text + right_sep
        next_pos = start_pos + len(needle)
        return next_pos <= max_start[1] and masked_text.startswith(needle, start_pos)

    if idx == k - 1:
        left_sep = interstitials[k - 1]
        needle = left_sep + raw_text
        begin = end_limit - len(needle)
        return (
            begin >= min_start[k - 2] + min_len
            and masked_text.startswith(needle, begin)
        )

    left_sep = interstitials[idx]
    right_sep = interstitials[idx + 1]
    needle = left_sep + raw_text + right_sep
    lo = min_start[idx - 1] + min_len
    hi = max_start[idx + 1]
    if lo > hi:
        return False
    return masked_text.find(needle, lo, hi) != -1


def _extract_aligned_replacements(
    text: str,
    masked_text: str,
    spans: Sequence[EntitySpan | PredictedSpan],
) -> list[str] | None:
    """Align unchanged interstitial segments of ``text`` inside ``masked_text``.

    Returns one valid replacement substring per span in ``spans``, or ``None``
    if ``masked_text`` cannot be aligned cleanly to the interstitials.
    """
    k = len(spans)
    if k == 0:
        return []

    parsed = _extract_interstitials(text, masked_text, spans)
    if parsed is None:
        return None
    interstitials, start_pos, end_limit = parsed

    if k == 1:
        return [masked_text[start_pos:end_limit]]

    bounds = _compute_alignment_bounds(
        masked_text, interstitials, start_pos, end_limit, min_len=1
    )
    if bounds is None:
        return None
    _, max_start = bounds

    replacements: list[str] = [""] * k
    pos = start_pos
    for i in range(k - 1):
        sep = interstitials[i + 1]
        if not sep:
            found = pos + 1
        else:
            found = masked_text.find(sep, pos + 1, max_start[i + 1])
            if found == -1:
                return None
        replacements[i] = masked_text[pos:found]
        pos = found + len(sep)
    replacements[k - 1] = masked_text[pos:end_limit]
    return replacements


def _span_text_survived_in_masked(raw_text: str, label: str, masked_text: str) -> bool:
    """Return True if raw span text clearly survived verbatim in ``masked_text``."""
    if not raw_text:
        return False
    if label == "SECRET" and raw_text.isdigit() and len(raw_text) <= 8:
        return bool(re.search(rf"(?<!\d){re.escape(raw_text)}(?!\d)", masked_text))
    return raw_text in masked_text


def verify_masked_spans(
    text: str,
    masked_text: str,
    spans: Sequence[EntitySpan | PredictedSpan],
) -> tuple[PredictedSpan, ...]:
    """Verify every predicted span was genuinely removed/replaced in ``masked_text``.

    Any span whose aligned replacement equals the raw text, retains the raw
    text verbatim, or admits a valid interstitial alignment leaving ``raw_text``
    untouched in ``masked_text`` is marked ``masked_verified=False`` so it can
    NEVER receive TP credit.
    """
    ordered = sorted(spans, key=lambda s: (s.start, s.end))
    if not ordered:
        return ()

    parsed = _extract_interstitials(text, masked_text, ordered)
    replacements = _extract_aligned_replacements(text, masked_text, ordered)
    probe_bounds: tuple[list[int], list[int]] | None = None
    if parsed is not None:
        probe_bounds = _compute_alignment_bounds(
            masked_text, parsed[0], parsed[1], parsed[2], min_len=0
        )

    verified: list[PredictedSpan] = []

    for idx, sp in enumerate(ordered):
        raw_text = text[sp.start : sp.end]
        if (
            parsed is not None
            and probe_bounds is not None
            and _has_verbatim_unmasked_alignment(
                masked_text,
                parsed[0],
                parsed[1],
                parsed[2],
                probe_bounds[0],
                probe_bounds[1],
                idx,
                raw_text,
                min_len=0,
            )
        ):
            is_removed = False
        elif replacements is not None:
            repl = replacements[idx]
            is_removed = bool(repl) and (repl != raw_text) and (raw_text not in repl)
        else:
            is_removed = not _span_text_survived_in_masked(raw_text, sp.label, masked_text)

        verified.append(
            PredictedSpan(
                start=sp.start,
                end=sp.end,
                label=sp.label,
                text=raw_text,
                source=getattr(sp, "source", "heuristic"),
                confidence=float(getattr(sp, "confidence", 1.0)),
                masked_verified=is_removed,
            )
        )

    return tuple(verified)


# ---------------------------------------------------------------------------
# Pure Strict Exact-Span Scoring Engine (Unit-Testable)
# ---------------------------------------------------------------------------


def _spans_overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return max(a_start, b_start) < min(a_end, b_end)


def _empty_class_counts() -> dict[str, int]:
    return {"tp": 0, "fp": 0, "fn": 0, "partial_overlaps": 0, "label_mismatches": 0}


def score_case_spans(
    case: SpanGoldCase,
    pred_spans: Sequence[PredictedSpan],
) -> tuple[
    dict[str, dict[str, int]],
    dict[str, dict[str, int]],
    list[DiagnosticSample],
    int,
]:
    """Strictly score one case's predicted spans against its gold spans.

    Returns ``(class_counts, confusion_counts, diagnostics, unmasked_pred_count)`` where:
    - ``class_counts[label]`` has keys ``tp, fp, fn, partial_overlaps, label_mismatches``.
    - ``confusion_counts[gold_label][bucket]`` maps to ``pred_label | "PARTIAL" | "MISSED"``.
    - Partial overlap NEVER gets partial credit: it yields 1 FN for the gold
      span AND 1 FP for the overlapping predicted span.
    - Exact boundary match with a different label yields 1 FN + 1 FP and
      records ``confusion[gold_label][pred_label] += 1``.
    - Predictions with ``masked_verified=False`` are never eligible for TP.
    """
    class_counts: dict[str, dict[str, int]] = {
        lbl: _empty_class_counts() for lbl in ENTITY_LABELS
    }
    confusion: dict[str, dict[str, int]] = {}
    diagnostics: list[DiagnosticSample] = []

    gold_list = list(case.spans)
    active_preds: list[PredictedSpan] = []
    unmasked_pred_count = 0

    for p in pred_spans:
        if not p.masked_verified:
            unmasked_pred_count += 1
            diagnostics.append(
                DiagnosticSample(
                    kind="UNMASKED",
                    case_id=case.case_id,
                    domain=case.domain,
                    label=p.label,
                    text=p.text,
                    start=p.start,
                    end=p.end,
                    predicted_label=p.label,
                    predicted_text=p.text,
                )
            )
            continue
        active_preds.append(p)

    matched_gold: set[int] = set()
    matched_pred: set[int] = set()

    # Pass 1: exact (start, end, label) -> True Positive
    pred_by_exact: dict[tuple[int, int, str], list[int]] = {}
    for pi, p in enumerate(active_preds):
        pred_by_exact.setdefault((p.start, p.end, p.label), []).append(pi)

    for gi, g in enumerate(gold_list):
        bucket = pred_by_exact.get((g.start, g.end, g.label))
        if bucket:
            pi = bucket.pop(0)
            matched_gold.add(gi)
            matched_pred.add(pi)
            class_counts.setdefault(g.label, _empty_class_counts())["tp"] += 1
            row = confusion.setdefault(g.label, {})
            row[g.label] = row.get(g.label, 0) + 1

    # Pass 2: exact boundary (start, end) with WRONG label -> 1 FN + 1 FP + confusion entry
    pred_by_bounds: dict[tuple[int, int], list[int]] = {}
    for pi, p in enumerate(active_preds):
        if pi not in matched_pred:
            pred_by_bounds.setdefault((p.start, p.end), []).append(pi)

    label_mismatched_gold: set[int] = set()
    label_mismatched_pred: set[int] = set()

    for gi, g in enumerate(gold_list):
        if gi in matched_gold:
            continue
        bucket = pred_by_bounds.get((g.start, g.end))
        if bucket:
            pi = bucket.pop(0)
            p = active_preds[pi]
            label_mismatched_gold.add(gi)
            label_mismatched_pred.add(pi)
            g_bucket = class_counts.setdefault(g.label, _empty_class_counts())
            g_bucket["fn"] += 1
            g_bucket["label_mismatches"] += 1
            pred_lbl = p.label or "UNKNOWN"
            class_counts.setdefault(pred_lbl, _empty_class_counts())["fp"] += 1
            row = confusion.setdefault(g.label, {})
            row[pred_lbl] = row.get(pred_lbl, 0) + 1
            diagnostics.append(
                DiagnosticSample(
                    kind="LABEL_MISMATCH",
                    case_id=case.case_id,
                    domain=case.domain,
                    label=g.label,
                    text=g.text,
                    start=g.start,
                    end=g.end,
                    predicted_label=p.label,
                    predicted_text=p.text,
                )
            )

    # Pass 3: remaining unmatched gold spans -> PARTIAL overlap or pure MISSED (all count as FN!)
    unmatched_pred_indices = [
        pi for pi in range(len(active_preds))
        if pi not in matched_pred and pi not in label_mismatched_pred
    ]

    for gi, g in enumerate(gold_list):
        if gi in matched_gold or gi in label_mismatched_gold:
            continue
        g_bucket = class_counts.setdefault(g.label, _empty_class_counts())
        g_bucket["fn"] += 1
        overlapping = [
            active_preds[pi]
            for pi in unmatched_pred_indices
            if _spans_overlap(g.start, g.end, active_preds[pi].start, active_preds[pi].end)
        ]
        row = confusion.setdefault(g.label, {})
        if overlapping:
            g_bucket["partial_overlaps"] += 1
            row["PARTIAL"] = row.get("PARTIAL", 0) + 1
            first_ov = overlapping[0]
            diagnostics.append(
                DiagnosticSample(
                    kind="PARTIAL",
                    case_id=case.case_id,
                    domain=case.domain,
                    label=g.label,
                    text=g.text,
                    start=g.start,
                    end=g.end,
                    predicted_label=first_ov.label,
                    predicted_text=first_ov.text,
                )
            )
        else:
            row["MISSED"] = row.get("MISSED", 0) + 1
            diagnostics.append(
                DiagnosticSample(
                    kind="FN",
                    case_id=case.case_id,
                    domain=case.domain,
                    label=g.label,
                    text=g.text,
                    start=g.start,
                    end=g.end,
                )
            )

    # Pass 4: remaining unmatched predicted spans -> FP (including partial-overlap & unknown labels!)
    for pi in unmatched_pred_indices:
        p = active_preds[pi]
        pred_lbl = p.label or "UNKNOWN"
        class_counts.setdefault(pred_lbl, _empty_class_counts())["fp"] += 1
        diagnostics.append(
            DiagnosticSample(
                kind="FP",
                case_id=case.case_id,
                domain=case.domain,
                label=pred_lbl,
                text=p.text,
                start=p.start,
                end=p.end,
                predicted_label=pred_lbl,
                predicted_text=p.text,
            )
        )

    return class_counts, confusion, diagnostics, unmasked_pred_count


# ---------------------------------------------------------------------------
# Aggregation & Corpus Evaluation Runner
# ---------------------------------------------------------------------------


def _build_class_metrics(label: str, counts: Mapping[str, int]) -> EntityClassMetrics:
    tp = int(counts.get("tp", 0))
    fp = int(counts.get("fp", 0))
    fn = int(counts.get("fn", 0))
    support = tp + fn
    prec = compute_precision(tp, fp)
    rec = compute_recall(tp, fn)
    f1 = compute_fbeta(prec, rec, beta=1.0)
    f2 = compute_fbeta(prec, rec, beta=2.0)
    return EntityClassMetrics(
        label=label,
        tp=tp,
        fp=fp,
        fn=fn,
        support=support,
        precision=prec,
        recall=rec,
        f1=f1,
        f2=f2,
        partial_overlaps=int(counts.get("partial_overlaps", 0)),
        label_mismatches=int(counts.get("label_mismatches", 0)),
    )


def _build_group_metrics(
    name: str,
    labels: tuple[str, ...],
    per_class: Mapping[str, EntityClassMetrics],
) -> GroupMetrics:
    members = [per_class[lbl] for lbl in labels if lbl in per_class]
    tp = sum(m.tp for m in members)
    fp = sum(m.fp for m in members)
    fn = sum(m.fn for m in members)
    support = tp + fn
    partial_overlaps = sum(m.partial_overlaps for m in members)
    label_mismatches = sum(m.label_mismatches for m in members)

    micro_p = compute_precision(tp, fp)
    micro_r = compute_recall(tp, fn)
    micro_f1 = compute_fbeta(micro_p, micro_r, beta=1.0)
    micro_f2 = compute_fbeta(micro_p, micro_r, beta=2.0)

    active = [m for m in members if (m.tp + m.fp + m.fn) > 0]
    if active:
        macro_p = sum(m.precision for m in active) / len(active)
        macro_r = sum(m.recall for m in active) / len(active)
        macro_f1 = sum(m.f1 for m in active) / len(active)
        macro_f2 = sum(m.f2 for m in active) / len(active)
    else:
        macro_p = macro_r = macro_f1 = macro_f2 = 0.0

    return GroupMetrics(
        name=name,
        labels=labels,
        tp=tp,
        fp=fp,
        fn=fn,
        support=support,
        precision=micro_p,
        recall=micro_r,
        f1=micro_f1,
        f2=micro_f2,
        macro_precision=macro_p,
        macro_recall=macro_r,
        macro_f1=macro_f1,
        macro_f2=macro_f2,
        partial_overlaps=partial_overlaps,
        label_mismatches=label_mismatches,
    )


def evaluate_span_corpus(
    cases: Sequence[SpanGoldCase] | None = None,
    *,
    domains: Sequence[str] | None = None,
    config: AirlockConfig | None = None,
    detector: EntityDetector | None = None,
    max_diagnostics: int = 25,
) -> SpanEvalReport:
    """Run ``AirlockSession`` over every synthetic ``SpanGoldCase`` and score strictly."""
    from ..core.airlock import (
        AirlockConfig,
        AirlockSecurityError,
        AirlockSession,
        HeuristicEntityDetector,
    )

    selected_cases = (
        list(cases)
        if cases is not None
        else list_span_cases(domains=domains)
    )
    if not selected_cases:
        raise ValueError("No SpanGoldCase fixtures selected for evaluation.")

    cfg = config or AirlockConfig(
        hard_redact_secrets=True,
        strict_outbound_leak_check=True,
    )
    shared_detector: EntityDetector = detector or HeuristicEntityDetector(
        enable_person_scorer=cfg.enable_person_scorer,
    )

    total_class_counts: dict[str, dict[str, int]] = {
        lbl: _empty_class_counts() for lbl in ENTITY_LABELS
    }
    total_confusion: dict[str, dict[str, int]] = {}
    case_results: list[CaseEvalResult] = []
    fn_diagnostics: list[DiagnosticSample] = []
    fp_diagnostics: list[DiagnosticSample] = []
    leak_guard_blocked_cases: list[str] = []

    domain_order = tuple(
        d for d in SPAN_DOMAINS if any(c.domain == d for c in selected_cases)
    )
    domain_buckets: dict[str, list[CaseEvalResult]] = {d: [] for d in domain_order}
    latencies_ms: list[float] = []
    latencies_ms_per_kb: list[float] = []
    total_bytes = 0

    wall_start = time.perf_counter()

    for case in selected_cases:
        byte_count = len(case.text.encode("utf-8"))
        total_bytes += byte_count

        session = AirlockSession(
            f"span-eval-{case.case_id}",
            config=cfg,
            detector=shared_detector,
        )
        leak_blocked = False
        leak_err = ""

        t0 = time.perf_counter()
        try:
            mask_result = session.mask(case.text)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            pred_spans = verify_masked_spans(case.text, mask_result.masked_text, mask_result.spans)
        except AirlockSecurityError as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            leak_blocked = True
            leak_err = str(exc)
            leak_guard_blocked_cases.append(case.case_id)
            # Fail closed: never re-run with strict_outbound_leak_check=False to award TP credit.
            # Positive cases score pred_spans=() (TP=0, all gold spans = FN);
            # clean negative cases record a LEAK_GUARD false positive below.
            pred_spans = ()

        latencies_ms.append(elapsed_ms)
        kb = max(byte_count / 1024.0, 1e-6)
        latencies_ms_per_kb.append(elapsed_ms / kb)

        c_counts, c_conf, c_diags, unmasked_cnt = score_case_spans(case, pred_spans)
        case_pred_count = len(pred_spans)

        if leak_blocked and len(case.spans) == 0:
            c_counts.setdefault("LEAK_GUARD", _empty_class_counts())["fp"] += 1
            case_pred_count += 1
            c_diags.append(
                DiagnosticSample(
                    kind="FP",
                    case_id=case.case_id,
                    domain=case.domain,
                    label="LEAK_GUARD",
                    text=case.text[:120],
                    start=0,
                    end=len(case.text),
                    predicted_label="LEAK_GUARD",
                    predicted_text=leak_err,
                )
            )

        case_tp = sum(v["tp"] for v in c_counts.values())
        case_fp = sum(v["fp"] for v in c_counts.values())
        case_fn = sum(v["fn"] for v in c_counts.values())
        case_partial = sum(v["partial_overlaps"] for v in c_counts.values())
        case_mismatch = sum(v["label_mismatches"] for v in c_counts.values())

        for lbl, vals in c_counts.items():
            dst = total_class_counts.setdefault(lbl, _empty_class_counts())
            for k, v in vals.items():
                dst[k] += v

        for g_lbl, row in c_conf.items():
            dst_row = total_confusion.setdefault(g_lbl, {})
            for bucket, cnt in row.items():
                dst_row[bucket] = dst_row.get(bucket, 0) + cnt

        for d in c_diags:
            if d.kind in ("FN", "PARTIAL", "LABEL_MISMATCH", "UNMASKED"):
                fn_diagnostics.append(d)
            elif d.kind == "FP":
                fp_diagnostics.append(d)

        c_res = CaseEvalResult(
            case_id=case.case_id,
            domain=case.domain,
            language=case.language,
            char_count=len(case.text),
            byte_count=byte_count,
            latency_ms=elapsed_ms,
            gold_count=len(case.spans),
            pred_count=case_pred_count,
            tp=case_tp,
            fp=case_fp,
            fn=case_fn,
            partial_overlaps=case_partial,
            label_mismatches=case_mismatch,
            unmasked_pred_count=unmasked_cnt,
            leak_guard_blocked=leak_blocked,
            leak_guard_error=leak_err,
            diagnostics=tuple(c_diags),
        )
        case_results.append(c_res)
        domain_buckets.setdefault(case.domain, []).append(c_res)

    total_runtime_ms = (time.perf_counter() - wall_start) * 1000.0

    extra_labels = tuple(
        sorted(lbl for lbl in total_class_counts if lbl not in ENTITY_LABELS)
    )
    all_labels = ENTITY_LABELS + extra_labels
    per_class: dict[str, EntityClassMetrics] = {
        lbl: _build_class_metrics(lbl, total_class_counts[lbl])
        for lbl in all_labels
    }
    hard_floor = _build_group_metrics("hard_floor", HARD_FLOOR_LABELS, per_class)
    soft_nlp = _build_group_metrics("soft_nlp", SOFT_NLP_LABELS, per_class)
    overall = _build_group_metrics("overall", all_labels, per_class)

    per_domain: dict[str, DomainMetrics] = {}
    for dom in domain_order:
        items = domain_buckets.get(dom, [])
        d_tp = sum(r.tp for r in items)
        d_fp = sum(r.fp for r in items)
        d_fn = sum(r.fn for r in items)
        d_p = compute_precision(d_tp, d_fp)
        d_r = compute_recall(d_tp, d_fn)
        d_lats = [r.latency_ms for r in items]
        clean_items = [r for r in items if r.gold_count == 0]
        per_domain[dom] = DomainMetrics(
            domain=dom,
            case_count=len(items),
            clean_case_count=len(clean_items),
            clean_case_fp_count=sum(r.fp for r in clean_items),
            total_chars=sum(r.char_count for r in items),
            tp=d_tp,
            fp=d_fp,
            fn=d_fn,
            support=d_tp + d_fn,
            precision=d_p,
            recall=d_r,
            f1=compute_fbeta(d_p, d_r, beta=1.0),
            f2=compute_fbeta(d_p, d_r, beta=2.0),
            partial_overlaps=sum(r.partial_overlaps for r in items),
            label_mismatches=sum(r.label_mismatches for r in items),
            median_latency_ms=statistics.median(d_lats) if d_lats else 0.0,
            p95_latency_ms=_percentile(d_lats, 0.95),
        )

    ordered_confusion: dict[str, dict[str, int]] = {}
    for lbl in all_labels:
        if lbl in total_confusion:
            row = total_confusion[lbl]
            ordered_confusion[lbl] = dict(
                sorted(row.items(), key=lambda kv: (-kv[1], kv[0]))
            )

    total_kb = max(total_bytes / 1024.0, 1e-6)
    latency = LatencySummary(
        total_runtime_ms=total_runtime_ms,
        case_count=len(selected_cases),
        total_bytes=total_bytes,
        median_latency_ms=statistics.median(latencies_ms) if latencies_ms else 0.0,
        p95_latency_ms=_percentile(latencies_ms, 0.95),
        median_ms_per_kb=statistics.median(latencies_ms_per_kb) if latencies_ms_per_kb else 0.0,
        p95_ms_per_kb=_percentile(latencies_ms_per_kb, 0.95),
        overall_ms_per_kb=total_runtime_ms / total_kb,
    )

    clean_cases = [r for r in case_results if r.gold_count == 0]
    clean_fp_total = sum(r.fp for r in clean_cases)

    # Prioritize hard-floor misses and leak-guard blocks first in top diagnostics.
    def _diag_sort_key(d: DiagnosticSample) -> tuple[int, str, str, int]:
        is_hard = 0 if (d.label in _HARD_FLOOR_SET or d.label == "LEAK_GUARD") else 1
        return (is_hard, d.label, d.case_id, d.start)

    top_fn = tuple(sorted(fn_diagnostics, key=_diag_sort_key)[:max_diagnostics])
    top_fp = tuple(sorted(fp_diagnostics, key=_diag_sort_key)[:max_diagnostics])

    return SpanEvalReport(
        schema_version=SPAN_EVAL_SCHEMA_VERSION,
        case_count=len(selected_cases),
        domains=domain_order,
        per_class=per_class,
        hard_floor=hard_floor,
        soft_nlp=soft_nlp,
        overall=overall,
        per_domain=per_domain,
        confusion_matrix=ordered_confusion,
        latency=latency,
        clean_case_count=len(clean_cases),
        clean_case_fp_count=clean_fp_total,
        leak_guard_blocked_cases=tuple(leak_guard_blocked_cases),
        top_fn_diagnostics=top_fn,
        top_fp_diagnostics=top_fp,
        case_results=tuple(case_results),
    )


# ---------------------------------------------------------------------------
# Human-Readable Monospace Report Renderer
# ---------------------------------------------------------------------------


def _fmt_pct(val: float) -> str:
    return f"{val * 100.0:6.2f}%"


def render_span_eval_table(report: SpanEvalReport, *, max_diag_rows: int = 12) -> str:
    """Render a clean monospace table covering per-class, group, domain, confusion & latency."""
    lines: list[str] = []
    lat = report.latency
    lines.append(
        f"Strict Span-Level Pseudonymization Benchmark ({report.schema_version})"
    )
    lines.append(
        f"Cases: {report.case_count} ({report.clean_case_count} clean negative, "
        f"{report.clean_case_fp_count} FPs on clean docs) | "
        f"Domains: {', '.join(report.domains)}"
    )
    lines.append(
        f"Runtime: {lat.total_runtime_ms:.1f} ms | "
        f"Latency p50={lat.median_latency_ms:.3f} ms, p95={lat.p95_latency_ms:.3f} ms | "
        f"Throughput p50={lat.median_ms_per_kb:.2f} ms/KB, p95={lat.p95_ms_per_kb:.2f} ms/KB "
        f"(overall {lat.overall_ms_per_kb:.2f} ms/KB)"
    )
    if report.leak_guard_blocked_cases:
        lines.append(
            f"WARNING: strict_outbound_leak_check blocked {len(report.leak_guard_blocked_cases)} "
            f"case(s): {', '.join(report.leak_guard_blocked_cases)}"
        )
    lines.append("")

    hdr = (
        f"{'Entity':<20} {'Supp':>5} {'TP':>5} {'FP':>5} {'FN':>5} "
        f"{'Prec':>8} {'Recall':>8} {'F1':>8} {'F2':>8} {'Part':>5} {'MisL':>5}"
    )
    sep = "-" * len(hdr)
    lines.append(hdr)
    lines.append(sep)

    def _row(
        name: str,
        supp: int,
        tp: int,
        fp: int,
        fn: int,
        p: float,
        r: float,
        f1: float,
        f2: float,
        part: int,
        misl: int,
    ) -> str:
        return (
            f"{name:<20} {supp:>5d} {tp:>5d} {fp:>5d} {fn:>5d} "
            f"{_fmt_pct(p):>8} {_fmt_pct(r):>8} {_fmt_pct(f1):>8} {_fmt_pct(f2):>8} "
            f"{part:>5d} {misl:>5d}"
        )

    for lbl in HARD_FLOOR_LABELS:
        m = report.per_class[lbl]
        lines.append(
            _row(m.label, m.support, m.tp, m.fp, m.fn, m.precision, m.recall, m.f1, m.f2, m.partial_overlaps, m.label_mismatches)
        )
    lines.append(sep)
    hf = report.hard_floor
    lines.append(
        _row("HARD FLOOR (micro)", hf.support, hf.tp, hf.fp, hf.fn, hf.precision, hf.recall, hf.f1, hf.f2, hf.partial_overlaps, hf.label_mismatches)
    )
    lines.append(sep)

    for lbl in SOFT_NLP_LABELS:
        m = report.per_class[lbl]
        lines.append(
            _row(m.label, m.support, m.tp, m.fp, m.fn, m.precision, m.recall, m.f1, m.f2, m.partial_overlaps, m.label_mismatches)
        )
    lines.append(sep)
    sn = report.soft_nlp
    lines.append(
        _row("SOFT NLP (micro)", sn.support, sn.tp, sn.fp, sn.fn, sn.precision, sn.recall, sn.f1, sn.f2, sn.partial_overlaps, sn.label_mismatches)
    )
    lines.append(
        f"{'SOFT NLP (macro)':<20} {'-':>5} {'-':>5} {'-':>5} {'-':>5} "
        f"{_fmt_pct(sn.macro_precision):>8} {_fmt_pct(sn.macro_recall):>8} "
        f"{_fmt_pct(sn.macro_f1):>8} {_fmt_pct(sn.macro_f2):>8} {'-':>5} {'-':>5}"
    )
    extra_table_labels = [
        lbl
        for lbl in report.per_class
        if lbl not in HARD_FLOOR_LABELS and lbl not in SOFT_NLP_LABELS
    ]
    if extra_table_labels:
        lines.append(sep)
        for lbl in extra_table_labels:
            m = report.per_class[lbl]
            lines.append(
                _row(m.label, m.support, m.tp, m.fp, m.fn, m.precision, m.recall, m.f1, m.f2, m.partial_overlaps, m.label_mismatches)
            )
    lines.append(sep)
    ov = report.overall
    lines.append(
        _row("OVERALL (micro)", ov.support, ov.tp, ov.fp, ov.fn, ov.precision, ov.recall, ov.f1, ov.f2, ov.partial_overlaps, ov.label_mismatches)
    )
    lines.append(
        f"{'OVERALL (macro)':<20} {'-':>5} {'-':>5} {'-':>5} {'-':>5} "
        f"{_fmt_pct(ov.macro_precision):>8} {_fmt_pct(ov.macro_recall):>8} "
        f"{_fmt_pct(ov.macro_f1):>8} {_fmt_pct(ov.macro_f2):>8} {'-':>5} {'-':>5}"
    )
    lines.append("")

    # Per-domain breakdown
    dhdr = (
        f"{'Domain':<18} {'Cases':>5} {'Clean':>5} {'ClnFP':>5} "
        f"{'TP':>5} {'FP':>5} {'FN':>5} {'Prec':>8} {'Recall':>8} {'F2':>8} {'p50ms':>7} {'p95ms':>7}"
    )
    lines.append(dhdr)
    lines.append("-" * len(dhdr))
    for dom, dm in report.per_domain.items():
        lines.append(
            f"{dom:<18} {dm.case_count:>5d} {dm.clean_case_count:>5d} {dm.clean_case_fp_count:>5d} "
            f"{dm.tp:>5d} {dm.fp:>5d} {dm.fn:>5d} "
            f"{_fmt_pct(dm.precision):>8} {_fmt_pct(dm.recall):>8} {_fmt_pct(dm.f2):>8} "
            f"{dm.median_latency_ms:>7.3f} {dm.p95_latency_ms:>7.3f}"
        )
    lines.append("")

    # Confusion matrix highlights (non-exact errors only)
    conf_highlights: list[str] = []
    for g_lbl, row in report.confusion_matrix.items():
        errors = {k: v for k, v in row.items() if k != g_lbl and v > 0}
        if errors:
            parts = ", ".join(f"{k}={v}" for k, v in errors.items())
            conf_highlights.append(f"  {g_lbl:<12} -> {parts}")
    if conf_highlights:
        lines.append("Confusion Highlights (gold -> predicted | PARTIAL | MISSED):")
        lines.extend(conf_highlights)
        lines.append("")

    if report.top_fn_diagnostics:
        lines.append(f"Top FN / Boundary Diagnostics (showing up to {max_diag_rows}):")
        for d in report.top_fn_diagnostics[:max_diag_rows]:
            extra = (
                f" (pred {d.predicted_label}={d.predicted_text!r})"
                if d.predicted_label
                else ""
            )
            lines.append(
                f"  [{d.kind:<14}] {d.case_id:<32} {d.label:<11} {d.text!r}{extra}"
            )
        lines.append("")

    if report.top_fp_diagnostics:
        lines.append(f"Top FP Diagnostics (showing up to {max_diag_rows}):")
        for d in report.top_fp_diagnostics[:max_diag_rows]:
            lines.append(
                f"  [{d.kind:<14}] {d.case_id:<32} {d.label:<11} {d.text!r}"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _split_csv_args(values: Sequence[str] | None) -> list[str]:
    out: list[str] = []
    if not values:
        return out
    for raw in values:
        for part in str(raw).split(","):
            item = part.strip()
            if item and item not in out:
                out.append(item)
    return out


def build_span_eval_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python3 -m gateway.privacy_bench.span_eval",
        description="Strict span-level Precision / Recall / F1 / F2 pseudonymization benchmark & CI gate.",
    )
    p.add_argument(
        "--domain",
        "--domains",
        dest="domains",
        action="append",
        default=None,
        help=(
            f"Optional domain filter (comma-separated or repeatable). "
            f"Valid: {', '.join(SPAN_DOMAINS)}."
        ),
    )
    p.add_argument(
        "--json",
        dest="stdout_json",
        action="store_true",
        help="Print structured JSON report to stdout instead of monospace table.",
    )
    p.add_argument(
        "--min-hard-recall",
        type=float,
        default=0.995,
        help="Minimum required micro Recall on Hard-Floor classes (default: 0.995).",
    )
    p.add_argument(
        "--min-hard-precision",
        type=float,
        default=None,
        help="Optional minimum required micro Precision on Hard-Floor classes.",
    )
    p.add_argument(
        "--min-f2",
        type=float,
        default=0.85,
        help="Minimum required overall micro F2 score (default: 0.85).",
    )
    return p


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "span-eval":
        raw_argv = raw_argv[1:]
    parser = build_span_eval_parser()
    args = parser.parse_args(raw_argv)
    domains = _split_csv_args(args.domains) or None

    try:
        report = evaluate_span_corpus(domains=domains)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    failures: list[str] = []
    if report.hard_floor.support > 0 and report.hard_floor.recall < args.min_hard_recall:
        failures.append(
            f"hard_floor recall {report.hard_floor.recall:.4f} < --min-hard-recall {args.min_hard_recall:.4f}"
        )
    if (
        args.min_hard_precision is not None
        and (report.hard_floor.tp + report.hard_floor.fp) > 0
        and report.hard_floor.precision < args.min_hard_precision
    ):
        failures.append(
            f"hard_floor precision {report.hard_floor.precision:.4f} < --min-hard-precision {args.min_hard_precision:.4f}"
        )
    if report.overall.support > 0 and report.overall.f2 < args.min_f2:
        failures.append(
            f"overall F2 {report.overall.f2:.4f} < --min-f2 {args.min_f2:.4f}"
        )
    if report.leak_guard_blocked_cases:
        failures.append(
            f"leak_guard_blocked_cases non-empty ({len(report.leak_guard_blocked_cases)}): "
            f"{', '.join(report.leak_guard_blocked_cases[:5])}"
        )

    if args.stdout_json:
        payload = report.to_dict()
        payload["gate"] = {
            "passed": len(failures) == 0,
            "min_hard_recall": args.min_hard_recall,
            "min_hard_precision": args.min_hard_precision,
            "min_f2": args.min_f2,
            "leak_guard_blocked_count": len(report.leak_guard_blocked_cases),
            "failures": failures,
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(render_span_eval_table(report), end="")

    if failures:
        for msg in failures:
            print(f"GATE FAILED: {msg}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
