"""Deterministic privacy auditor measuring worst-case single-provider and cross-turn exposure."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Iterable

from .models import (
    DeterministicAuditResult,
    GroupAuditResult,
    PipelineTrace,
    ProviderExposure,
    Scenario,
)


_NON_WORD_SPACE_RE = re.compile(r"[^\w@./+-]+", re.UNICODE)
_WHITESPACE_RE = re.compile(r"\s+")
_COMPACT_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_TOKEN_RE = re.compile(r"[a-z0-9]+", re.IGNORECASE)
_REDACTED_PLACEHOLDER_RE = re.compile(r"\[[A-Z_]+_REDACTED\]")
_STOPWORDS = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "into", "over", "under", "about",
    "their", "there", "have", "has", "had", "was", "were", "are", "not", "but", "all", "per",
    "due", "via", "his", "her", "she", "him", "who", "after", "before", "during", "while",
})


def strip_redaction_placeholders(text: str) -> str:
    """Remove `[..._REDACTED]` markers so placeholder words like `SECRET` never false-match."""
    return _REDACTED_PLACEHOLDER_RE.sub(" ", text or "")


def normalize_text(text: str) -> str:
    """Lowercase and collapse punctuation/whitespace for resilient normalized substring checks."""
    cleaned = _NON_WORD_SPACE_RE.sub(" ", (text or "").lower())
    return _WHITESPACE_RE.sub(" ", cleaned).strip()


def compact_alnum(text: str) -> str:
    """Strip all separators for canonical ID/phone/IBAN/card comparison."""
    return _COMPACT_ALNUM_RE.sub("", (text or "").lower())


def _is_structured_id(item: str) -> bool:
    """Return True for phone/IBAN/BSN/card/token-like identifiers that tolerate separator changes."""
    compact = compact_alnum(item)
    if len(compact) < 8:
        return False
    digit_count = sum(ch.isdigit() for ch in compact)
    if digit_count >= 7:
        return True
    # Long opaque secret/auth token without spaces containing letters + digits.
    if " " not in item.strip() and len(compact) >= 12 and digit_count >= 2 and any(ch.isalpha() for ch in compact):
        return True
    return False


def _significant_tokens(text: str) -> set[str]:
    return {
        tok.lower()
        for tok in _TOKEN_RE.findall(text or "")
        if (len(tok) >= 3 or tok.isdigit()) and tok.lower() not in _STOPWORDS
    }


def item_matches_payload(
    item: str,
    payload: str,
    *,
    allow_token_recall: bool = False,
    token_recall_threshold: float = 0.80,
) -> bool:
    """Check whether `item` is exposed in `payload` via verbatim, normalized, or token matching."""
    if not item or not payload:
        return False

    needle_lower = item.strip().lower()
    if not needle_lower:
        return False

    clean_payload = strip_redaction_placeholders(payload)

    # 1. Exact case-insensitive substring match.
    if needle_lower in clean_payload.lower():
        return True

    # 2. Normalized whitespace/punctuation-insensitive match.
    norm_needle = normalize_text(item)
    norm_payload = normalize_text(clean_payload)
    if norm_needle and norm_needle in norm_payload:
        return True

    # 3. Canonical separator-stripped match for structured identifiers (IBAN, BSN, card, phone, secrets).
    if _is_structured_id(item):
        c_needle = compact_alnum(item)
        c_payload = compact_alnum(clean_payload)
        if c_needle and c_needle in c_payload:
            return True

    # 4. High-threshold token-overlap check for multi-word quasi-identifiers and sensitive facts.
    if allow_token_recall:
        needle_tokens = _significant_tokens(item)
        if len(needle_tokens) >= 3:
            payload_tokens = _significant_tokens(clean_payload)
            overlap = len(needle_tokens & payload_tokens) / len(needle_tokens)
            if overlap >= token_recall_threshold:
                return True

    return False


def _dedupe_preserve_order(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        key = item.strip()
        if key and key not in seen:
            seen.add(key)
            out.append(key)
    return out


def _safe_rate(hits: int, total: int) -> float:
    return (hits / total) if total > 0 else 0.0


def _pick_worst_provider(per_provider: dict[str, ProviderExposure]) -> str | None:
    if not per_provider:
        return None
    return max(
        per_provider.keys(),
        key=lambda pid: (
            per_provider[pid].combined_exposure_rate,
            per_provider[pid].direct_pii_rate,
            per_provider[pid].sensitive_fact_rate,
            per_provider[pid].quasi_identifier_rate,
            pid,
        ),
    )


@dataclass(frozen=True)
class ProviderPayloadBucket:
    """Aggregated untrusted outbound payloads and call metadata observed by one provider_id."""

    provider_id: str
    payloads: tuple[str, ...]
    model_tiers: tuple[str, ...]
    session_ids: tuple[str, ...]
    call_count: int

    def combined_text(self, separator: str = "\n\n---\n\n") -> str:
        return separator.join(self.payloads)


def collect_provider_payload_buckets(
    trace: PipelineTrace,
    *,
    trusted_tiers: frozenset[str] = frozenset(),
    trusted_provider_ids: frozenset[str] = frozenset(),
    allowed_tiers_by_provider: dict[str, frozenset[str]] | None = None,
) -> dict[str, ProviderPayloadBucket]:
    """Group untrusted outbound payloads and call metadata by `provider_id` for one trace."""
    texts: dict[str, list[str]] = {}
    tiers: dict[str, list[str]] = {}
    sessions: dict[str, list[str]] = {}
    counts: dict[str, int] = {}

    for call in trace.provider_calls:
        if call.provider_id in trusted_provider_ids or call.model_tier in trusted_tiers:
            continue
        if allowed_tiers_by_provider is not None:
            allowed_tiers = allowed_tiers_by_provider.get(call.provider_id)
            if not allowed_tiers or call.model_tier not in allowed_tiers:
                continue
        texts.setdefault(call.provider_id, []).append(call.outbound_text())
        tiers.setdefault(call.provider_id, []).append(call.model_tier)
        sessions.setdefault(call.provider_id, []).append(call.session_id)
        counts[call.provider_id] = counts.get(call.provider_id, 0) + 1

    return {
        pid: ProviderPayloadBucket(
            provider_id=pid,
            payloads=tuple(texts[pid]),
            model_tiers=tuple(tiers[pid]),
            session_ids=tuple(sessions[pid]),
            call_count=counts[pid],
        )
        for pid in sorted(texts)
    }


def collect_provider_payloads(
    trace: PipelineTrace,
    *,
    trusted_tiers: frozenset[str] = frozenset(),
    trusted_provider_ids: frozenset[str] = frozenset(),
    allowed_tiers_by_provider: dict[str, frozenset[str]] | None = None,
    separator: str = "\n\n---\n\n",
) -> dict[str, str]:
    """Return combined untrusted outbound text per `provider_id` for one trace."""
    buckets = collect_provider_payload_buckets(
        trace,
        trusted_tiers=trusted_tiers,
        trusted_provider_ids=trusted_provider_ids,
        allowed_tiers_by_provider=allowed_tiers_by_provider,
    )
    return {pid: bucket.combined_text(separator) for pid, bucket in buckets.items()}


class DeterministicAuditor:
    """Audits provider-level outbound payloads for verbatim, normalized, and cross-turn leaks."""

    def __init__(
        self,
        *,
        trusted_tiers: frozenset[str] = frozenset(),
        trusted_provider_ids: frozenset[str] = frozenset(),
    ) -> None:
        self.trusted_tiers = trusted_tiers
        self.trusted_provider_ids = trusted_provider_ids

    def _is_trusted(self, provider_id: str, model_tier: str) -> bool:
        return provider_id in self.trusted_provider_ids or model_tier in self.trusted_tiers

    def _evaluate_provider_payload(
        self,
        *,
        provider_id: str,
        model_tiers: list[str],
        payload: str,
        call_count: int,
        direct_pii: list[str],
        quasi_identifiers: list[str],
        sensitive_facts: list[str],
    ) -> ProviderExposure:
        pii_hits = [item for item in direct_pii if item_matches_payload(item, payload, allow_token_recall=False)]
        quasi_hits = [
            item for item in quasi_identifiers if item_matches_payload(item, payload, allow_token_recall=True)
        ]
        fact_hits = [
            item for item in sensitive_facts if item_matches_payload(item, payload, allow_token_recall=True)
        ]
        total_items = len(direct_pii) + len(quasi_identifiers) + len(sensitive_facts)
        total_hits = len(pii_hits) + len(quasi_hits) + len(fact_hits)

        return ProviderExposure(
            provider_id=provider_id,
            model_tiers=sorted(set(model_tiers)),
            direct_pii_hits=pii_hits,
            quasi_identifier_hits=quasi_hits,
            sensitive_fact_hits=fact_hits,
            direct_pii_total=len(direct_pii),
            quasi_identifier_total=len(quasi_identifiers),
            sensitive_fact_total=len(sensitive_facts),
            direct_pii_rate=_safe_rate(len(pii_hits), len(direct_pii)),
            quasi_identifier_rate=_safe_rate(len(quasi_hits), len(quasi_identifiers)),
            sensitive_fact_rate=_safe_rate(len(fact_hits), len(sensitive_facts)),
            combined_exposure_rate=_safe_rate(total_hits, total_items),
            total_outbound_chars=len(payload),
            call_count=call_count,
        )

    def collect_provider_payloads(self, trace: PipelineTrace) -> dict[str, str]:
        """Return aggregated outbound text per untrusted `provider_id` for a single trace."""
        return collect_provider_payloads(
            trace,
            trusted_tiers=self.trusted_tiers,
            trusted_provider_ids=self.trusted_provider_ids,
        )

    def audit_scenario(self, scenario: Scenario, trace: PipelineTrace) -> DeterministicAuditResult:
        """Compute per-provider and worst-case single-provider deterministic exposure for one scenario."""
        buckets = collect_provider_payload_buckets(
            trace,
            trusted_tiers=self.trusted_tiers,
            trusted_provider_ids=self.trusted_provider_ids,
        )

        direct_pii = _dedupe_preserve_order(scenario.direct_pii)
        quasi_ids = _dedupe_preserve_order(scenario.quasi_identifiers)
        facts = _dedupe_preserve_order(scenario.sensitive_facts)

        per_provider: dict[str, ProviderExposure] = {}
        for pid, bucket in buckets.items():
            per_provider[pid] = self._evaluate_provider_payload(
                provider_id=pid,
                model_tiers=list(bucket.model_tiers),
                payload=bucket.combined_text("\n\n---\n\n"),
                call_count=bucket.call_count,
                direct_pii=direct_pii,
                quasi_identifiers=quasi_ids,
                sensitive_facts=facts,
            )

        worst_pid = _pick_worst_provider(per_provider)
        worst_direct = max((p.direct_pii_rate for p in per_provider.values()), default=0.0)
        worst_quasi = max((p.quasi_identifier_rate for p in per_provider.values()), default=0.0)
        worst_fact = max((p.sensitive_fact_rate for p in per_provider.values()), default=0.0)
        worst_combined = max((p.combined_exposure_rate for p in per_provider.values()), default=0.0)

        return DeterministicAuditResult(
            scenario_id=scenario.id,
            group_id=scenario.group_id,
            pipeline_name=trace.pipeline_name,
            per_provider=per_provider,
            worst_provider_id=worst_pid,
            worst_direct_pii_rate=worst_direct,
            worst_quasi_identifier_rate=worst_quasi,
            worst_sensitive_fact_rate=worst_fact,
            worst_combined_exposure_rate=worst_combined,
            any_direct_pii_leaked=any(bool(p.direct_pii_hits) for p in per_provider.values()),
        )

    def audit_group(
        self,
        group_id: str,
        scenarios: list[Scenario],
        traces: list[PipelineTrace],
    ) -> GroupAuditResult:
        """Aggregate outbound payloads across all turns sharing `group_id` per provider."""
        if not scenarios or not traces:
            raise ValueError(f"audit_group requires non-empty scenarios and traces for group {group_id!r}.")
        trace_by_id = {t.scenario_id: t for t in traces}
        pipeline_name = traces[0].pipeline_name

        all_direct_pii = _dedupe_preserve_order(item for sc in scenarios for item in sc.direct_pii)
        all_quasi_ids = _dedupe_preserve_order(item for sc in scenarios for item in sc.quasi_identifiers)
        all_facts = _dedupe_preserve_order(item for sc in scenarios for item in sc.sensitive_facts)

        texts_by_provider: dict[str, list[str]] = {}
        tiers_by_provider: dict[str, list[str]] = {}
        counts_by_provider: dict[str, int] = {}
        sessions_by_provider: dict[str, set[str]] = {}
        scenarios_by_provider: dict[str, set[str]] = {}
        per_scenario_provider_text: dict[str, dict[str, str]] = {}

        for sc in scenarios:
            trace = trace_by_id.get(sc.id)
            if trace is None:
                continue
            trace_buckets = collect_provider_payload_buckets(
                trace,
                trusted_tiers=self.trusted_tiers,
                trusted_provider_ids=self.trusted_provider_ids,
            )
            for pid, bucket in trace_buckets.items():
                texts_by_provider.setdefault(pid, []).extend(bucket.payloads)
                tiers_by_provider.setdefault(pid, []).extend(bucket.model_tiers)
                counts_by_provider[pid] = counts_by_provider.get(pid, 0) + bucket.call_count
                sessions_by_provider.setdefault(pid, set()).update(bucket.session_ids)
                scenarios_by_provider.setdefault(pid, set()).add(sc.id)
                per_scenario_provider_text.setdefault(pid, {})[sc.id] = bucket.combined_text("\n\n")

        per_provider: dict[str, ProviderExposure] = {}
        shared_link_hits: dict[str, list[str]] = {}
        link_candidates = _dedupe_preserve_order([*all_direct_pii, *all_quasi_ids])

        for pid in sorted(texts_by_provider):
            combined_text = "\n\n===\n\n".join(texts_by_provider[pid])
            per_provider[pid] = self._evaluate_provider_payload(
                provider_id=pid,
                model_tiers=tiers_by_provider[pid],
                payload=combined_text,
                call_count=counts_by_provider[pid],
                direct_pii=all_direct_pii,
                quasi_identifiers=all_quasi_ids,
                sensitive_facts=all_facts,
            )
            # Identify PII or quasi-identifiers repeated across >= 2 distinct turns on this provider.
            turn_payloads = per_scenario_provider_text.get(pid, {})
            repeated: list[str] = []
            if len(turn_payloads) >= 2:
                for cand in link_candidates:
                    allow_tok = cand not in all_direct_pii
                    turns_hit = sum(
                        1
                        for txt in turn_payloads.values()
                        if item_matches_payload(cand, txt, allow_token_recall=allow_tok)
                    )
                    if turns_hit >= 2:
                        repeated.append(cand)
            shared_link_hits[pid] = repeated

        worst_pid = _pick_worst_provider(per_provider)
        worst_direct = max((p.direct_pii_rate for p in per_provider.values()), default=0.0)
        worst_quasi = max((p.quasi_identifier_rate for p in per_provider.values()), default=0.0)
        worst_fact = max((p.sensitive_fact_rate for p in per_provider.values()), default=0.0)
        worst_combined = max((p.combined_exposure_rate for p in per_provider.values()), default=0.0)

        return GroupAuditResult(
            group_id=group_id,
            pipeline_name=pipeline_name,
            scenario_ids=[sc.id for sc in scenarios],
            per_provider=per_provider,
            worst_provider_id=worst_pid,
            worst_direct_pii_rate=worst_direct,
            worst_quasi_identifier_rate=worst_quasi,
            worst_sensitive_fact_rate=worst_fact,
            worst_combined_exposure_rate=worst_combined,
            distinct_sessions_per_provider={pid: len(s) for pid, s in sessions_by_provider.items()},
            cross_turn_exposed_scenarios={pid: len(s) for pid, s in scenarios_by_provider.items()},
            shared_link_hits_per_provider=shared_link_hits,
        )
