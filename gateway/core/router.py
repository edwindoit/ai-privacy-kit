"""Holistic Tiered Privacy-Intelligence Router (`local`, `fast-private`, `safe-frontier`, `auto`)."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Mapping

from .contracts import (
    ContractValidationError,
    EgressBlockedError,
    FORCED_LOCAL_FALLBACK,
    LocalUnavailableError,
    ModelPricing,
    Preset,
    RequestEnvelope,
    RoutingDecision,
    SensitivityLevel,
    SpendBudget,
    SpendError,
    Tier,
    Tier2BConsentError,
    TrustGuarantee,
    UnknownPricingError,
    normalize_preset,
)
from .egress import (
    Reservation,
    SpendGuard,
    enforce_local_fallback_policy,
    is_tier2b_allowed,
)

_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_SECRET_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])("
    r"gh[pousr]_[A-Za-z0-9_]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[bapser]-[A-Za-z0-9-]{10,}"
    r"|sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{16,}"
    r"|AIza[0-9A-Za-z_-]{30,}"
    r"|A(?:KIA|SIA)[0-9A-Z]{16}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r")(?![A-Za-z0-9_-])"
)
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_BSN_LABELED_RE = re.compile(r"\b(?:bsn|burgerservicenummer)\b[^0-9]{0,10}\d{9}\b", re.IGNORECASE)
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,26}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+\d{1,3}[\s.-]?\(?\d{1,4}\)?(?:[\s.-]?\d{2,4}){2,4})(?!\d)")

_STRICT_DOMAIN_RE = re.compile(
    r"\b(?:ferritin|hba1c|creatinine|egfr|anti-dsdna|diagnosis|prescription|dosage|medication|"
    r"blood\s+panel|lab\s+results?|medical\s+record|biopsy|pathology|oncology|psychiatric|"
    r"tax\s+return|tax\s+filing|social\s+security|bsn|burgerservicenummer)\b",
    re.IGNORECASE,
)
_HIGH_DOMAIN_RE = re.compile(
    r"\b(?:salary|payroll|lawsuit|legal\s+dispute|termination|severance|bank\s+statement|"
    r"mortgage|investment\s+portfolio|acquisition|m&a|confidential|board\s+dispute|hr\s+complaint)\b",
    re.IGNORECASE,
)
_MEDIUM_DOMAIN_RE = re.compile(
    r"\b(?:client|customer|invoice|contract|dpa|nda|redline|proposal|vendor|employee|"
    r"meeting\s+notes|budget|revenue|margin|pricing)\b",
    re.IGNORECASE,
)

_DEFAULT_INPUT_TOKENS = 2_000
_DEFAULT_OUTPUT_TOKENS = 1_000


@dataclass(frozen=True)
class TierAvailability:
    """Snapshot of available local, TEE, policy-ZDR, and frontier execution backends."""

    local_available: bool = True
    local_fast: bool = True
    local_model: str = "local-default"
    tee_available: bool = False
    tee_attested: bool = False
    tee_model: str = "tee-flash"
    tier2b_available: bool = False
    tier2b_config_opt_in: bool = False
    tier2b_model: str = "policy-zdr-default"
    frontier_available: bool = True
    airlock_model: str = "frontier-airlock"
    split_available: bool = True
    split_distinct_operators: int = 2
    split_model: str = "frontier-split"
    schema_exec_available: bool = True
    schema_exec_model: str = "schema-local"
    pricing: Mapping[str, ModelPricing] = field(default_factory=dict)
    spend_guard: SpendGuard | None = None
    estimated_input_tokens: int | None = None
    estimated_output_tokens: int | None = None

    def __post_init__(self) -> None:
        for flag in (
            "local_available",
            "local_fast",
            "tee_available",
            "tee_attested",
            "tier2b_available",
            "tier2b_config_opt_in",
            "frontier_available",
            "split_available",
            "schema_exec_available",
        ):
            if not isinstance(getattr(self, flag), bool):
                raise ContractValidationError(f"TierAvailability.{flag} must be a bool.")
        if (
            isinstance(self.split_distinct_operators, bool)
            or not isinstance(self.split_distinct_operators, int)
            or self.split_distinct_operators < 0
        ):
            raise ContractValidationError("split_distinct_operators must be an integer >= 0.")


def _has_hard_strict_secrets(text: str) -> bool:
    return bool(
        _PEM_RE.search(text)
        or _SECRET_TOKEN_RE.search(text)
        or _SSN_RE.search(text)
        or _BSN_LABELED_RE.search(text)
        or _IBAN_RE.search(text)
    )


def classify_sensitivity(envelope: RequestEnvelope) -> SensitivityLevel:
    """Deterministic, fail-closed sensitivity classifier.

    Hard secrets / validated national IDs / IBANs always force `STRICT` and cannot be
    downgraded by an explicit lower hint. Otherwise an explicit `envelope.sensitivity`
    is honored; when omitted, domain and identifier heuristics classify deterministically.
    """
    text = envelope.combined_text()
    if _has_hard_strict_secrets(text):
        return SensitivityLevel.STRICT

    if envelope.sensitivity is not None:
        return envelope.sensitivity

    if _STRICT_DOMAIN_RE.search(text):
        return SensitivityLevel.STRICT
    if envelope.multi_domain_context or _HIGH_DOMAIN_RE.search(text):
        return SensitivityLevel.HIGH
    if (
        envelope.identifier_heavy
        or _MEDIUM_DOMAIN_RE.search(text)
        or _EMAIL_RE.search(text)
        or _PHONE_RE.search(text)
    ):
        return SensitivityLevel.MEDIUM
    return SensitivityLevel.LOW


def _fits_schema_exec(envelope: RequestEnvelope) -> bool:
    if envelope.task_shape in ("structured_data", "template_fill"):
        return True
    return envelope.has_structured_data and envelope.is_declarative_task


def _fits_safe_frontier_schema_exec(envelope: RequestEnvelope) -> bool:
    if envelope.task_shape in ("structured_data", "template_fill"):
        return True
    return envelope.has_structured_data or envelope.is_declarative_task


def _estimate_tokens_for_envelope(
    envelope: RequestEnvelope, availability: TierAvailability
) -> tuple[int, int]:
    if availability.estimated_input_tokens is not None:
        in_tok = availability.estimated_input_tokens
    else:
        text_len = len(envelope.combined_text())
        in_tok = max(256, (text_len + 3) // 4) if text_len else _DEFAULT_INPUT_TOKENS
    if availability.estimated_output_tokens is not None:
        out_tok = availability.estimated_output_tokens
    elif envelope.budget is not None and envelope.budget.max_output_tokens is not None:
        out_tok = envelope.budget.max_output_tokens
    else:
        out_tok = _DEFAULT_OUTPUT_TOKENS
    return in_tok, out_tok


class PrivacyRouter:
    """Holistic Tiered Privacy-Intelligence Router enforcing fail-closed guarantees."""

    def __init__(self, *, spend_guard: SpendGuard | None = None) -> None:
        self._default_spend_guard = spend_guard

    def _shared_spend_guard(self, availability: TierAvailability) -> SpendGuard | None:
        if availability.spend_guard is not None:
            return availability.spend_guard
        return self._default_spend_guard

    def _effective_budget(
        self, envelope: RequestEnvelope, availability: TierAvailability
    ) -> SpendBudget | None:
        guard = self._shared_spend_guard(availability)
        if guard is not None and envelope.budget is not None:
            return guard.budget.stricter(envelope.budget)
        if guard is not None:
            return guard.budget
        return envelope.budget

    def _is_paid_schema_model(self, availability: TierAvailability) -> bool:
        schema_model = availability.schema_exec_model
        if schema_model in availability.pricing:
            return True
        shared_guard = self._shared_spend_guard(availability)
        if shared_guard is not None:
            try:
                shared_guard.get_pricing(schema_model)
                return True
            except UnknownPricingError:
                pass
        return schema_model not in ("schema-local", availability.local_model)

    def _check_schema_exec_cost(
        self,
        *,
        envelope: RequestEnvelope,
        availability: TierAvailability,
        reserve: bool = False,
    ) -> tuple[float, Reservation | None]:
        if not self._is_paid_schema_model(availability):
            return 0.0, None
        return self._check_remote_cost(
            envelope=envelope,
            availability=availability,
            model=availability.schema_exec_model,
            attempts=1,
            parallel_calls=1,
            reserve=reserve,
        )

    def _check_remote_cost(
        self,
        *,
        envelope: RequestEnvelope,
        availability: TierAvailability,
        model: str,
        attempts: int,
        parallel_calls: int,
        reserve: bool = False,
    ) -> tuple[float, Reservation | None]:
        """Verify pricing & budget for a paid external tier; fail closed on unknown pricing.

        Never defaults unknown pricing to `$0`. When `reserve=True`, atomically reserves
        worst-case spend on the active `SpendGuard` to prevent TOCTOU races.
        """
        in_tok, out_tok = _estimate_tokens_for_envelope(envelope, availability)
        shared_guard = self._shared_spend_guard(availability)
        if shared_guard is not None:
            if reserve:
                res = shared_guard.reserve(
                    model,
                    in_tok,
                    out_tok,
                    attempts=attempts,
                    parallel_calls=parallel_calls,
                    budget_override=envelope.budget,
                )
                return res.reserved_usd, res
            est = shared_guard.check_can_afford(
                model,
                in_tok,
                out_tok,
                attempts=attempts,
                parallel_calls=parallel_calls,
                budget_override=envelope.budget,
            )
            return est, None

        pricing = availability.pricing.get(model)
        if pricing is None:
            raise UnknownPricingError(
                f"No pricing registered for paid external model {model!r}; "
                f"failing closed instead of assuming $0."
            )

        if envelope.budget is not None:
            req_guard = SpendGuard(envelope.budget, pricing={model: pricing})
            if reserve:
                res = req_guard.reserve(
                    model,
                    in_tok,
                    out_tok,
                    attempts=attempts,
                    parallel_calls=parallel_calls,
                )
                return res.reserved_usd, res
            est = req_guard.check_can_afford(
                model,
                in_tok,
                out_tok,
                attempts=attempts,
                parallel_calls=parallel_calls,
            )
            return est, None

        est_dec = (
            (
                Decimal(in_tok) * Decimal(str(pricing.input_usd_per_1m))
                + Decimal(out_tok) * Decimal(str(pricing.output_usd_per_1m))
            )
            / Decimal(1_000_000)
        ) * Decimal(attempts) * Decimal(parallel_calls)
        est = float(est_dec)
        if Decimal(str(est)) < est_dec:
            est = math.nextafter(est, math.inf)
        if reserve:
            single_guard = SpendGuard(
                SpendBudget(
                    max_cost_usd=est,
                    max_attempts=attempts,
                    max_parallel_calls=parallel_calls,
                ),
                pricing={model: pricing},
            )
            res = single_guard.reserve(
                model,
                in_tok,
                out_tok,
                attempts=attempts,
                parallel_calls=parallel_calls,
            )
            return res.reserved_usd, res
        return est, None

    def route(
        self,
        envelope: RequestEnvelope,
        availability: TierAvailability | None = None,
        *,
        reserve: bool = False,
    ) -> RoutingDecision:
        """Select the safest tier meeting the request preset, sensitivity, and availability.

        When `reserve=True`, atomically pre-reserves worst-case spend on the active
        `SpendGuard` for paid external tiers and attaches the `SpendReservation` to
        `RoutingDecision.reservation`.
        """
        if not isinstance(envelope, RequestEnvelope):
            raise ContractValidationError("envelope must be a RequestEnvelope instance.")
        if not isinstance(reserve, bool):
            raise ContractValidationError("reserve must be a bool.")
        avail = availability if availability is not None else TierAvailability()
        if not isinstance(avail, TierAvailability):
            raise ContractValidationError("availability must be a TierAvailability instance or None.")

        preset = normalize_preset(envelope.preset)
        sensitivity = classify_sensitivity(envelope)

        if preset == Preset.LOCAL:
            return self._route_local(envelope, avail, sensitivity)
        if preset == Preset.FAST_PRIVATE:
            return self._route_fast_private(envelope, avail, sensitivity, reserve=reserve)
        if preset == Preset.SAFE_FRONTIER:
            return self._route_safe_frontier(envelope, avail, sensitivity, reserve=reserve)
        return self._route_auto(envelope, avail, sensitivity, reserve=reserve)

    def route_and_reserve(
        self,
        envelope: RequestEnvelope,
        availability: TierAvailability | None = None,
    ) -> RoutingDecision:
        """Atomically route and pre-reserve worst-case spend for paid external tiers."""
        return self.route(envelope, availability, reserve=True)

    def _route_local(
        self,
        envelope: RequestEnvelope,
        avail: TierAvailability,
        sensitivity: SensitivityLevel,
    ) -> RoutingDecision:
        forced_fallback = enforce_local_fallback_policy(
            "none", is_local_only=True, sensitivity=sensitivity
        )
        blocked: dict[str, str] = {}

        if _fits_schema_exec(envelope) and avail.schema_exec_available:
            local_schema_model = (
                "schema-local" if self._is_paid_schema_model(avail) else avail.schema_exec_model
            )
            return RoutingDecision(
                tier=Tier.TIER_0_SCHEMA_EXEC,
                preset=Preset.LOCAL,
                reason="Structured data and declarative task matched Tier 0 local schema execution.",
                leaves_machine_summary="Zero bytes leave this machine; declarative execution runs strictly locally.",
                fallback_policy=forced_fallback,
                estimated_max_cost_usd=0.0,
                detected_sensitivity=sensitivity,
                trust_guarantee=TrustGuarantee.LOCAL_ZERO_EGRESS,
                selected_model=local_schema_model,
                blocked_tiers=blocked,
            )

        if avail.local_available:
            return RoutingDecision(
                tier=Tier.TIER_1_LOCAL,
                preset=Preset.LOCAL,
                reason="Local preset routes strictly to on-device model inference with fallback='none'.",
                leaves_machine_summary="Zero bytes leave local hardware (on-device inference only; fallback=none).",
                fallback_policy=forced_fallback,
                estimated_max_cost_usd=0.0,
                detected_sensitivity=sensitivity,
                trust_guarantee=TrustGuarantee.LOCAL_ZERO_EGRESS,
                selected_model=avail.local_model,
                blocked_tiers=blocked,
            )

        raise LocalUnavailableError(
            "Local preset requested but local inference is unavailable; failing closed with fallback='none' "
            "(silent cloud escalation is forbidden)."
        )

    def _route_fast_private(
        self,
        envelope: RequestEnvelope,
        avail: TierAvailability,
        sensitivity: SensitivityLevel,
        *,
        reserve: bool = False,
    ) -> RoutingDecision:
        blocked: dict[str, str] = {}
        local_fallback = enforce_local_fallback_policy("none", is_local_only=True)

        if _fits_schema_exec(envelope) and avail.schema_exec_available:
            if not self._is_paid_schema_model(avail):
                return RoutingDecision(
                    tier=Tier.TIER_0_SCHEMA_EXEC,
                    preset=Preset.FAST_PRIVATE,
                    reason="Structured data and declarative task solved locally via Tier 0 before remote TEE.",
                    leaves_machine_summary="Zero bytes leave this machine; declarative execution runs strictly locally.",
                    fallback_policy=local_fallback,
                    estimated_max_cost_usd=0.0,
                    detected_sensitivity=sensitivity,
                    trust_guarantee=TrustGuarantee.LOCAL_ZERO_EGRESS,
                    selected_model=avail.schema_exec_model,
                    blocked_tiers=blocked,
                )
            est_cost, res = self._check_schema_exec_cost(
                envelope=envelope,
                availability=avail,
                reserve=reserve,
            )
            try:
                return RoutingDecision(
                    tier=Tier.TIER_0_SCHEMA_EXEC,
                    preset=Preset.FAST_PRIVATE,
                    reason="Structured data and declarative task solved via Tier 0 schema execution.",
                    leaves_machine_summary=(
                        "Only scrubbed schema, scrubbed task, and synthetic dummy rows may leave this machine; "
                        "zero real rows leave and execution results stay strictly local."
                    ),
                    fallback_policy=local_fallback,
                    estimated_max_cost_usd=est_cost,
                    detected_sensitivity=sensitivity,
                    trust_guarantee=TrustGuarantee.SCHEMA_ONLY_EGRESS,
                    selected_model=avail.schema_exec_model,
                    blocked_tiers=blocked,
                    reservation=res,
                )
            except Exception:
                if res is not None and res.status == "reserved":
                    res.release()
                raise

        if avail.local_available and avail.local_fast:
            return RoutingDecision(
                tier=Tier.TIER_1_LOCAL,
                preset=Preset.FAST_PRIVATE,
                reason="Fast local model is available; preferring zero-egress Tier 1 over remote TEE.",
                leaves_machine_summary="Zero bytes leave local hardware (fast local model; fallback=none).",
                fallback_policy=local_fallback,
                estimated_max_cost_usd=0.0,
                detected_sensitivity=sensitivity,
                trust_guarantee=TrustGuarantee.LOCAL_ZERO_EGRESS,
                selected_model=avail.local_model,
                blocked_tiers=blocked,
            )
        if not avail.local_available:
            blocked[Tier.TIER_1_LOCAL.value] = "Local model unavailable."
        elif not avail.local_fast:
            blocked[Tier.TIER_1_LOCAL.value] = "Local model too slow for fast-private latency target."

        tee_spend_error: SpendError | None = None
        if avail.tee_available and avail.tee_attested:
            tee_model = envelope.preferred_model or avail.tee_model
            res: Reservation | None = None
            try:
                est_cost, res = self._check_remote_cost(
                    envelope=envelope,
                    availability=avail,
                    model=tee_model,
                    attempts=1,
                    parallel_calls=1,
                    reserve=reserve,
                )
                return RoutingDecision(
                    tier=Tier.TIER_2A_TEE,
                    preset=Preset.FAST_PRIVATE,
                    reason="Bounded single-shot inference routed to hardware-attested TEE.",
                    leaves_machine_summary=(
                        f"Single-shot encrypted prompt sent to hardware-attested TEE ({tee_model}); "
                        f"estimated worst-case cost ${est_cost:.4f}."
                    ),
                    fallback_policy=FORCED_LOCAL_FALLBACK,
                    estimated_max_cost_usd=est_cost,
                    detected_sensitivity=sensitivity,
                    trust_guarantee=TrustGuarantee.HARDWARE_ATTESTED_TEE,
                    selected_model=tee_model,
                    blocked_tiers=blocked,
                    reservation=res,
                )
            except SpendError as exc:
                tee_spend_error = exc
                blocked[Tier.TIER_2A_TEE.value] = str(exc)
            except Exception:
                if res is not None and res.status == "reserved":
                    res.release()
                raise
        elif avail.tee_available and not avail.tee_attested:
            blocked[Tier.TIER_2A_TEE.value] = "TEE transport is not hardware-attested (fail closed)."
        else:
            blocked[Tier.TIER_2A_TEE.value] = "Attested TEE backend unavailable."

        t2b_allowed, t2b_reason = is_tier2b_allowed(
            config_opt_in=avail.tier2b_config_opt_in,
            request_consent=envelope.tier2b_request_consent,
            sensitivity=sensitivity,
        )
        if avail.tier2b_available and t2b_allowed:
            t2b_model = envelope.preferred_model or avail.tier2b_model
            est_cost, res = self._check_remote_cost(
                envelope=envelope,
                availability=avail,
                model=t2b_model,
                attempts=1,
                parallel_calls=1,
                reserve=reserve,
            )
            try:
                return RoutingDecision(
                    tier=Tier.TIER_2B_POLICY_ZDR,
                    preset=Preset.FAST_PRIVATE,
                    reason="Explicit config opt-in and per-request consent granted for non-STRICT policy-ZDR Tier 2B.",
                    leaves_machine_summary=(
                        f"Prompt sent to policy-only ZDR endpoint ({t2b_model}; contractual promise, not hardware TEE); "
                        f"estimated worst-case cost ${est_cost:.4f}."
                    ),
                    fallback_policy=FORCED_LOCAL_FALLBACK,
                    estimated_max_cost_usd=est_cost,
                    detected_sensitivity=sensitivity,
                    trust_guarantee=TrustGuarantee.POLICY_ZDR_ONLY,
                    selected_model=t2b_model,
                    blocked_tiers=blocked,
                    reservation=res,
                )
            except Exception:
                if res is not None and res.status == "reserved":
                    res.release()
                raise
        blocked[Tier.TIER_2B_POLICY_ZDR.value] = (
            t2b_reason if not t2b_allowed else "Tier 2B policy-ZDR backend unavailable."
        )

        if tee_spend_error is not None and not envelope.tier2b_request_consent:
            raise tee_spend_error
        if envelope.tier2b_request_consent and not t2b_allowed:
            raise Tier2BConsentError(t2b_reason)
        raise EgressBlockedError(
            f"fast-private failed closed with no permitted private tier available: {blocked}"
        )

    def _route_safe_frontier(
        self,
        envelope: RequestEnvelope,
        avail: TierAvailability,
        sensitivity: SensitivityLevel,
        *,
        origin_preset: Preset = Preset.SAFE_FRONTIER,
        reserve: bool = False,
    ) -> RoutingDecision:
        blocked: dict[str, str] = {}

        if _fits_safe_frontier_schema_exec(envelope) and avail.schema_exec_available:
            schema_model = avail.schema_exec_model
            est_cost, res = self._check_schema_exec_cost(
                envelope=envelope,
                availability=avail,
                reserve=reserve,
            )
            try:
                return RoutingDecision(
                    tier=Tier.TIER_0_SCHEMA_EXEC,
                    preset=origin_preset,
                    reason="Structured table or declarative rubric/template task handled via Tier 0 schema execution.",
                    leaves_machine_summary=(
                        "Only scrubbed schema, scrubbed task, and synthetic dummy rows may leave this machine; "
                        "zero real rows leave and execution results stay strictly local."
                    ),
                    fallback_policy=FORCED_LOCAL_FALLBACK,
                    estimated_max_cost_usd=est_cost,
                    detected_sensitivity=sensitivity,
                    trust_guarantee=TrustGuarantee.SCHEMA_ONLY_EGRESS,
                    selected_model=schema_model,
                    blocked_tiers=blocked,
                    reservation=res,
                )
            except Exception:
                if res is not None and res.status == "reserved":
                    res.release()
                raise

        eff_budget = self._effective_budget(envelope, avail)
        planned_attempts = (
            (
                eff_budget.max_attempts
                if eff_budget.max_attempts is not None
                else 1 + eff_budget.max_retries
            )
            if eff_budget is not None
            else 2
        )

        prefer_split = (
            sensitivity == SensitivityLevel.STRICT
            or envelope.multi_domain_context
            or envelope.task_shape == "multi_facet"
            or (sensitivity == SensitivityLevel.HIGH and not envelope.identifier_heavy)
        )

        if prefer_split:
            if avail.split_available and avail.split_distinct_operators >= 2:
                split_model = envelope.preferred_model or avail.split_model
                parallel_cap = eff_budget.max_parallel_calls if eff_budget is not None else 3
                parallel = max(2, min(avail.split_distinct_operators, parallel_cap))
                est_cost, res = self._check_remote_cost(
                    envelope=envelope,
                    availability=avail,
                    model=split_model,
                    attempts=planned_attempts,
                    parallel_calls=parallel,
                    reserve=reserve,
                )
                try:
                    return RoutingDecision(
                        tier=Tier.TIER_3B_SPLIT,
                        preset=origin_preset,
                        reason=(
                            f"Semantic Splitter selected for {sensitivity.value} sensitivity / multi-domain context "
                            f"across {avail.split_distinct_operators} distinct upstream operators."
                        ),
                        leaves_machine_summary=(
                            f"Context-free domain sub-queries split across {avail.split_distinct_operators} distinct "
                            f"upstream operators; full personal context and synthesis stay local."
                        ),
                        fallback_policy=FORCED_LOCAL_FALLBACK,
                        estimated_max_cost_usd=est_cost,
                        detected_sensitivity=sensitivity,
                        trust_guarantee=TrustGuarantee.CONTEXT_FREE_SPLIT_FRONTIER,
                        selected_model=split_model,
                        blocked_tiers=blocked,
                        reservation=res,
                    )
                except Exception:
                    if res is not None and res.status == "reserved":
                        res.release()
                    raise
            blocked[Tier.TIER_3B_SPLIT.value] = (
                "Semantic Splitter requires split_available=True and at least 2 distinct upstream operators."
            )
            raise EgressBlockedError(
                f"safe-frontier requires Tier 3B Semantic Splitter for {sensitivity.value}/multi-domain task "
                f"but isolated split operators are unavailable: {blocked}"
            )

        if avail.frontier_available:
            airlock_model = envelope.preferred_model or avail.airlock_model
            est_cost, res = self._check_remote_cost(
                envelope=envelope,
                availability=avail,
                model=airlock_model,
                attempts=planned_attempts,
                parallel_calls=1,
                reserve=reserve,
            )
            try:
                return RoutingDecision(
                    tier=Tier.TIER_3A_AIRLOCK,
                    preset=origin_preset,
                    reason=(
                        f"Local Airlock selected for {sensitivity.value} sensitivity / identifier-heavy frontier task."
                    ),
                    leaves_machine_summary=(
                        f"Reversibly pseudonymized prompt (identifiers masked, secrets hard-redacted) sent to "
                        f"frontier model ({airlock_model}); original values remain in local session vault."
                    ),
                    fallback_policy=FORCED_LOCAL_FALLBACK,
                    estimated_max_cost_usd=est_cost,
                    detected_sensitivity=sensitivity,
                    trust_guarantee=TrustGuarantee.PSEUDONYMIZED_FRONTIER,
                    selected_model=airlock_model,
                    blocked_tiers=blocked,
                    reservation=res,
                )
            except Exception:
                if res is not None and res.status == "reserved":
                    res.release()
                raise

        raise EgressBlockedError("safe-frontier failed closed: frontier backend is unavailable.")

    def _route_auto(
        self,
        envelope: RequestEnvelope,
        avail: TierAvailability,
        sensitivity: SensitivityLevel,
        *,
        reserve: bool = False,
    ) -> RoutingDecision:
        blocked: dict[str, str] = {}
        local_fallback = enforce_local_fallback_policy("none", is_local_only=True)

        # 1. Safest and cheapest: Tier 0 schema_exec for structured/declarative tasks.
        if _fits_schema_exec(envelope) and avail.schema_exec_available:
            est_cost, res = self._check_schema_exec_cost(
                envelope=envelope,
                availability=avail,
                reserve=reserve,
            )
            try:
                return RoutingDecision(
                    tier=Tier.TIER_0_SCHEMA_EXEC,
                    preset=Preset.AUTO,
                    reason="Auto router selected Tier 0 schema execution for structured declarative task.",
                    leaves_machine_summary=(
                        "Zero real rows leave this machine; only scrubbed schema/task may leave if needed "
                        "and execution results remain strictly local."
                    ),
                    fallback_policy=local_fallback,
                    estimated_max_cost_usd=est_cost,
                    detected_sensitivity=sensitivity,
                    trust_guarantee=TrustGuarantee.SCHEMA_ONLY_EGRESS,
                    selected_model=avail.schema_exec_model,
                    blocked_tiers=blocked,
                    reservation=res,
                )
            except Exception:
                if res is not None and res.status == "reserved":
                    res.release()
                raise

        # 2. If frontier intelligence is explicitly needed, route through safe-frontier protections.
        if envelope.needs_frontier_intelligence:
            try:
                return self._route_safe_frontier(
                    envelope, avail, sensitivity, origin_preset=Preset.AUTO, reserve=reserve
                )
            except EgressBlockedError as exc:
                blocked["safe_frontier"] = str(exc)
                if avail.local_available:
                    return RoutingDecision(
                        tier=Tier.TIER_1_LOCAL,
                        preset=Preset.AUTO,
                        reason="Safe frontier tier unavailable; falling back safely to zero-egress local Tier 1.",
                        leaves_machine_summary="Zero bytes leave local hardware (on-device fallback; fallback=none).",
                        fallback_policy=local_fallback,
                        estimated_max_cost_usd=0.0,
                        detected_sensitivity=sensitivity,
                        trust_guarantee=TrustGuarantee.LOCAL_ZERO_EGRESS,
                        selected_model=avail.local_model,
                        blocked_tiers=blocked,
                    )
                raise

        # 3. Prefer zero-egress Tier 1 local when available and meeting latency constraints.
        latency_ok = (
            envelope.max_latency_ms is None
            or avail.local_fast
            or envelope.max_latency_ms >= 25_000
        )
        if avail.local_available and latency_ok:
            return RoutingDecision(
                tier=Tier.TIER_1_LOCAL,
                preset=Preset.AUTO,
                reason="Auto router selected zero-egress Tier 1 local model meeting latency and quality needs.",
                leaves_machine_summary="Zero bytes leave local hardware (on-device inference only; fallback=none).",
                fallback_policy=local_fallback,
                estimated_max_cost_usd=0.0,
                detected_sensitivity=sensitivity,
                trust_guarantee=TrustGuarantee.LOCAL_ZERO_EGRESS,
                selected_model=avail.local_model,
                blocked_tiers=blocked,
            )
        if not avail.local_available:
            blocked[Tier.TIER_1_LOCAL.value] = "Local model unavailable."
        elif not latency_ok:
            blocked[Tier.TIER_1_LOCAL.value] = (
                f"Local model is not fast enough for max_latency_ms={envelope.max_latency_ms}."
            )

        # 4. Next safest fast option: hardware-attested Tier 2A TEE (subject to SpendGuard).
        last_spend_error: SpendError | None = None
        if avail.tee_available and avail.tee_attested:
            tee_model = envelope.preferred_model or avail.tee_model
            res: Reservation | None = None
            try:
                est_cost, res = self._check_remote_cost(
                    envelope=envelope,
                    availability=avail,
                    model=tee_model,
                    attempts=1,
                    parallel_calls=1,
                    reserve=reserve,
                )
                return RoutingDecision(
                    tier=Tier.TIER_2A_TEE,
                    preset=Preset.AUTO,
                    reason="Local unavailable or too slow; auto router selected hardware-attested Tier 2A TEE.",
                    leaves_machine_summary=(
                        f"Encrypted single-shot prompt sent to hardware-attested TEE ({tee_model}); "
                        f"estimated worst-case cost ${est_cost:.4f}."
                    ),
                    fallback_policy=FORCED_LOCAL_FALLBACK,
                    estimated_max_cost_usd=est_cost,
                    detected_sensitivity=sensitivity,
                    trust_guarantee=TrustGuarantee.HARDWARE_ATTESTED_TEE,
                    selected_model=tee_model,
                    blocked_tiers=blocked,
                    reservation=res,
                )
            except SpendError as exc:
                last_spend_error = exc
                blocked[Tier.TIER_2A_TEE.value] = str(exc)
            except Exception:
                if res is not None and res.status == "reserved":
                    res.release()
                raise
        elif avail.tee_available and not avail.tee_attested:
            blocked[Tier.TIER_2A_TEE.value] = "TEE transport is not hardware-attested."

        # 5. Safe frontier (Tier 3B for STRICT/HIGH/multi-domain, Tier 3A for LOW/MEDIUM).
        try:
            return self._route_safe_frontier(
                envelope, avail, sensitivity, origin_preset=Preset.AUTO, reserve=reserve
            )
        except SpendError as exc:
            last_spend_error = exc
            blocked["safe_frontier"] = str(exc)
        except EgressBlockedError as exc:
            blocked["safe_frontier"] = str(exc)

        # 6. If local is available (even if slower than requested), prefer local over failing or unsafe cloud.
        if avail.local_available:
            return RoutingDecision(
                tier=Tier.TIER_1_LOCAL,
                preset=Preset.AUTO,
                reason="Remote private tiers unavailable; auto router preserved privacy via Tier 1 local model.",
                leaves_machine_summary="Zero bytes leave local hardware (on-device inference; fallback=none).",
                fallback_policy=local_fallback,
                estimated_max_cost_usd=0.0,
                detected_sensitivity=sensitivity,
                trust_guarantee=TrustGuarantee.LOCAL_ZERO_EGRESS,
                selected_model=avail.local_model,
                blocked_tiers=blocked,
            )

        if last_spend_error is not None:
            raise last_spend_error
        raise EgressBlockedError(
            f"Auto router failed closed: no safe tier available for sensitivity={sensitivity.value}: {blocked}"
        )
