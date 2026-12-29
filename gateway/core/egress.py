"""Fail-closed egress policy, atomic SpendGuard, and safe HTTP transport."""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import socket
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid
from decimal import Decimal
from typing import Any, Mapping, Sequence

from .contracts import (
    BudgetExceededError,
    ContractValidationError,
    EgressBlockedError,
    EgressPolicyError,
    FORCED_LOCAL_FALLBACK,
    ModelPricing,
    SensitivityLevel,
    SpendBudget,
    SpendError,
    UnknownPricingError,
    VaultClientError,
    normalize_sensitivity,
    parse_strict_json,
)

DEFAULT_HTTP_TIMEOUT_S = 30.0
AI_PRIVACY_KIT_PUBLIC_URL_ENV = "AI_PRIVACY_KIT_PUBLIC_URL"

_DEFAULT_DASHBOARD_HOST = "127.0.0.1"
_DEFAULT_DASHBOARD_PORT = 8787
_MAX_PUBLIC_DASHBOARD_URL_LEN = 512
_PUBLIC_URL_HOST_NAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
_PUBLIC_URL_PATH_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._~-]+$")

_TAILSCALE_CGNAT_V4 = ipaddress.ip_network("100.64.0.0/10")
_TAILSCALE_ULA_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")
_ONE_MILLION = Decimal("1000000")
_SAFE_NON_LOCAL_FALLBACKS: frozenset[str] = frozenset({"none", "local", "airlock"})


def enforce_local_fallback_policy(
    requested_fallback: str | None = None,
    *,
    is_local_only: bool = True,
    sensitivity: SensitivityLevel | str | None = None,
    strict_reject: bool = False,
) -> str:
    """Force `fallback='none'` for all v2 local-only calls (and all STRICT calls).

    Legacy v1 callers defaulted to `fallback='frontier'`; v2 local-only paths always override
    that to `'none'` so local outages fail closed and never silently escalate to cloud.
    """
    if not isinstance(is_local_only, bool):
        raise ContractValidationError("is_local_only must be a bool.")
    if not isinstance(strict_reject, bool):
        raise ContractValidationError("strict_reject must be a bool.")

    norm_sens = normalize_sensitivity(sensitivity) if sensitivity is not None else None
    normalized_req = (
        requested_fallback.strip().lower()
        if isinstance(requested_fallback, str) and requested_fallback.strip()
        else None
    )

    if is_local_only or norm_sens == SensitivityLevel.STRICT:
        if strict_reject and normalized_req not in (None, FORCED_LOCAL_FALLBACK):
            raise EgressPolicyError(
                f"Local-only/STRICT policy forbids fallback={requested_fallback!r}; must be 'none'."
            )
        return FORCED_LOCAL_FALLBACK

    if normalized_req is None:
        return FORCED_LOCAL_FALLBACK
    if normalized_req not in _SAFE_NON_LOCAL_FALLBACKS:
        raise EgressPolicyError(
            f"Unsupported or unsafe fallback policy {requested_fallback!r}; raw cloud fallback is forbidden."
        )
    return normalized_req


def _to_decimal_usd(value: float, field_name: str) -> Decimal:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SpendError(f"{field_name} must be a finite non-negative number.")
    num = float(value)
    if not math.isfinite(num) or num < 0.0:
        raise SpendError(f"{field_name} must be finite and >= 0, got {value!r}.")
    return Decimal(str(num))


class Reservation:
    """Handle to an atomic worst-case spend pre-reservation issued by `SpendGuard`.

    Tracks remote dispatch attempts so exceptions BEFORE dispatch release the full
    reservation, while exceptions AFTER dispatch retain worst-case spend for every
    potentially billed dispatched attempt (releasing only un-dispatched retry slots).
    """

    def __init__(
        self,
        *,
        guard: SpendGuard,
        reservation_id: str,
        model: str,
        reserved_usd: Decimal,
        attempts: int,
        parallel_calls: int,
        per_attempt_usd: Decimal | None = None,
        request_cap_usd: Decimal | None = None,
    ) -> None:
        self._guard = guard
        self.reservation_id = reservation_id
        self.model = model
        self._reserved_dec = reserved_usd
        self.attempts = attempts
        self.parallel_calls = parallel_calls
        self._per_attempt_dec = (
            per_attempt_usd
            if per_attempt_usd is not None
            else (reserved_usd / Decimal(attempts) if attempts > 0 else reserved_usd)
        )
        self._request_cap_dec = request_cap_usd
        self._dispatched_attempts = 0
        self._status = "reserved"
        self._settled_dec: Decimal | None = None

    @property
    def reserved_usd(self) -> float:
        return float(self._reserved_dec)

    @property
    def per_attempt_worst_case_usd(self) -> float:
        return float(self._per_attempt_dec)

    @property
    def dispatched_attempts(self) -> int:
        with self._guard._lock:
            return self._dispatched_attempts

    @property
    def status(self) -> str:
        return self._status

    @property
    def settled_usd(self) -> float | None:
        return float(self._settled_dec) if self._settled_dec is not None else None

    def mark_dispatched(self, count: int = 1) -> int:
        """Record that `count` remote attempt(s) have been dispatched on the wire."""
        return self._guard.mark_dispatched(self, count=count)

    def record_dispatch_attempt(self, count: int = 1) -> int:
        """Alias for `mark_dispatched()` recording remote dispatch attempt(s)."""
        return self.mark_dispatched(count=count)

    def commit(self, actual_cost: float, *, include_failed_attempts: bool = True) -> float:
        """Settle this reservation to actual spend and release unused headroom.

        When `include_failed_attempts=True` (default) and multiple dispatch attempts
        occurred (`dispatched_attempts > 1`), prior failed dispatched attempts are
        billed at `per_attempt_worst_case_usd` in addition to `actual_cost` so prior
        attempts are never silently dropped. Pass `include_failed_attempts=False` only
        when `actual_cost` already represents the exact summed spend across all attempts.
        """
        return self._guard.commit(
            self, actual_cost, include_failed_attempts=include_failed_attempts
        )

    def release(self) -> None:
        """Release this reservation without charging spend (for pre-dispatch aborts only)."""
        self._guard.release(self)

    def __enter__(self) -> Reservation:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._status == "reserved":
            if self.dispatched_attempts == 0:
                self.release()
            else:
                self._guard._settle_dispatched_abort(self)


SpendReservation = Reservation


class SpendGuard:
    """Thread-safe atomic worst-case spend pre-reservation guard.

    Pre-reserves worst-case cost across retries (`attempts`) and parallel fan-out
    (`parallel_calls`) BEFORE dispatching any remote request, and fails closed with
    `UnknownPricingError` on any unpriced model.
    """

    def __init__(
        self,
        budget: SpendBudget | float,
        pricing: Mapping[str, ModelPricing] | Sequence[ModelPricing] | None = None,
    ) -> None:
        if isinstance(budget, SpendBudget):
            self._budget = budget
        elif not isinstance(budget, bool) and isinstance(budget, (int, float)):
            self._budget = SpendBudget(max_cost_usd=float(budget))
        else:
            raise ContractValidationError("budget must be a SpendBudget or non-negative float.")

        self._lock = threading.Lock()
        self._cap = _to_decimal_usd(self._budget.max_cost_usd, "max_cost_usd")
        self._spent = Decimal("0")
        self._reserved = Decimal("0")
        self._pricing: dict[str, ModelPricing] = {}
        self._active: dict[str, Reservation] = {}

        if pricing is not None:
            if isinstance(pricing, Mapping):
                for key, item in pricing.items():
                    if not isinstance(item, ModelPricing):
                        raise ContractValidationError(
                            f"pricing[{key!r}] must be a ModelPricing instance."
                        )
                    self._pricing[item.model] = item
                    if isinstance(key, str) and key.strip():
                        self._pricing[key.strip()] = item
            else:
                for item in pricing:
                    if not isinstance(item, ModelPricing):
                        raise ContractValidationError("pricing entries must be ModelPricing instances.")
                    self._pricing[item.model] = item

    @property
    def budget(self) -> SpendBudget:
        return self._budget

    @property
    def max_cost_usd(self) -> float:
        return float(self._cap)

    @property
    def spent_usd(self) -> float:
        with self._lock:
            return float(self._spent)

    @property
    def reserved_usd(self) -> float:
        with self._lock:
            return float(self._reserved)

    @property
    def remaining_usd(self) -> float:
        with self._lock:
            rem = self._cap - self._spent - self._reserved
            return float(rem if rem > Decimal("0") else Decimal("0"))

    def register_pricing(self, model_pricing: ModelPricing) -> None:
        """Register or update explicit pricing for one model."""
        if not isinstance(model_pricing, ModelPricing):
            raise ContractValidationError("model_pricing must be a ModelPricing instance.")
        with self._lock:
            self._pricing[model_pricing.model] = model_pricing

    def get_pricing(self, model: str) -> ModelPricing:
        """Return pricing for `model` or fail closed with `UnknownPricingError`."""
        if not isinstance(model, str) or not model.strip():
            raise UnknownPricingError("Model name must be a non-empty string.")
        key = model.strip()
        with self._lock:
            pricing = self._pricing.get(key)
        if pricing is None:
            raise UnknownPricingError(
                f"No pricing registered for model {key!r}; failing closed instead of assuming $0."
            )
        return pricing

    def _effective_budget(self, budget_override: SpendBudget | None) -> SpendBudget:
        if budget_override is None:
            return self._budget
        if not isinstance(budget_override, SpendBudget):
            raise ContractValidationError("budget_override must be a SpendBudget instance or None.")
        return self._budget.stricter(budget_override)

    def _compute_cost_parts(
        self,
        model: str,
        max_input_tokens: int,
        max_output_tokens: int,
        attempts: int,
        parallel_calls: int,
        *,
        budget_override: SpendBudget | None = None,
    ) -> tuple[Decimal, Decimal, SpendBudget]:
        if isinstance(max_input_tokens, bool) or not isinstance(max_input_tokens, int) or max_input_tokens < 0:
            raise ContractValidationError(
                f"max_input_tokens must be a non-negative int, got {max_input_tokens!r}."
            )
        if isinstance(max_output_tokens, bool) or not isinstance(max_output_tokens, int) or max_output_tokens < 0:
            raise ContractValidationError(
                f"max_output_tokens must be a non-negative int, got {max_output_tokens!r}."
            )
        if isinstance(attempts, bool) or not isinstance(attempts, int) or attempts < 1:
            raise ContractValidationError(f"attempts must be an int >= 1, got {attempts!r}.")
        if isinstance(parallel_calls, bool) or not isinstance(parallel_calls, int) or parallel_calls < 1:
            raise ContractValidationError(
                f"parallel_calls must be an int >= 1, got {parallel_calls!r}."
            )

        eff_budget = self._effective_budget(budget_override)
        max_allowed_attempts = (
            eff_budget.max_attempts
            if eff_budget.max_attempts is not None
            else 1 + eff_budget.max_retries
        )
        if attempts > max_allowed_attempts:
            raise BudgetExceededError(
                f"attempts={attempts} exceeds budget max_attempts={max_allowed_attempts}."
            )
        if parallel_calls > eff_budget.max_parallel_calls:
            raise BudgetExceededError(
                f"parallel_calls={parallel_calls} exceeds budget max_parallel_calls={eff_budget.max_parallel_calls}."
            )
        if eff_budget.max_input_tokens is not None and max_input_tokens > eff_budget.max_input_tokens:
            raise BudgetExceededError(
                f"max_input_tokens={max_input_tokens} exceeds budget cap {eff_budget.max_input_tokens}."
            )
        if eff_budget.max_output_tokens is not None and max_output_tokens > eff_budget.max_output_tokens:
            raise BudgetExceededError(
                f"max_output_tokens={max_output_tokens} exceeds budget cap {eff_budget.max_output_tokens}."
            )

        pricing = self.get_pricing(model)
        in_rate = Decimal(str(pricing.input_usd_per_1m))
        out_rate = Decimal(str(pricing.output_usd_per_1m))
        per_call = (
            Decimal(max_input_tokens) * in_rate + Decimal(max_output_tokens) * out_rate
        ) / _ONE_MILLION
        per_attempt = per_call * Decimal(parallel_calls)
        worst_case = per_attempt * Decimal(attempts)
        return per_attempt, worst_case, eff_budget

    def estimate_worst_case_usd(
        self,
        model: str,
        max_input_tokens: int,
        max_output_tokens: int,
        attempts: int = 1,
        parallel_calls: int = 1,
        *,
        budget_override: SpendBudget | None = None,
    ) -> float:
        """Compute worst-case USD spend without reserving (fails closed on unknown pricing)."""
        _, worst_case, _ = self._compute_cost_parts(
            model,
            max_input_tokens,
            max_output_tokens,
            attempts,
            parallel_calls,
            budget_override=budget_override,
        )
        return float(worst_case)

    def check_can_afford(
        self,
        model: str,
        max_input_tokens: int,
        max_output_tokens: int,
        attempts: int = 1,
        parallel_calls: int = 1,
        *,
        budget_override: SpendBudget | None = None,
    ) -> float:
        """Read-only check verifying pricing exists and worst-case spend fits remaining cap."""
        _, worst_case, eff_budget = self._compute_cost_parts(
            model,
            max_input_tokens,
            max_output_tokens,
            attempts,
            parallel_calls,
            budget_override=budget_override,
        )
        eff_cap = _to_decimal_usd(eff_budget.max_cost_usd, "max_cost_usd")
        if worst_case > eff_cap:
            raise BudgetExceededError(
                f"Worst-case spend ${float(worst_case):.6f} for {model!r} "
                f"(attempts={attempts}, parallel_calls={parallel_calls}) exceeds "
                f"effective request budget cap ${float(eff_cap):.6f}."
            )
        with self._lock:
            projected = self._spent + self._reserved + worst_case
            if projected > self._cap:
                raise BudgetExceededError(
                    f"Worst-case spend ${float(worst_case):.6f} for {model!r} "
                    f"(attempts={attempts}, parallel_calls={parallel_calls}) would reach "
                    f"${float(projected):.6f}, exceeding cap ${float(self._cap):.6f}."
                )
        return float(worst_case)

    def reserve(
        self,
        model: str,
        max_input_tokens: int,
        max_output_tokens: int,
        attempts: int = 1,
        parallel_calls: int = 1,
        *,
        budget_override: SpendBudget | None = None,
    ) -> Reservation:
        """Atomically pre-reserve worst-case spend across retries and parallel fan-out."""
        if not isinstance(model, str) or not model.strip():
            raise UnknownPricingError("Model name must be a non-empty string.")
        model_key = model.strip()
        per_attempt, worst_case, eff_budget = self._compute_cost_parts(
            model_key,
            max_input_tokens,
            max_output_tokens,
            attempts,
            parallel_calls,
            budget_override=budget_override,
        )
        eff_cap = _to_decimal_usd(eff_budget.max_cost_usd, "max_cost_usd")
        if worst_case > eff_cap:
            raise BudgetExceededError(
                f"Worst-case spend ${float(worst_case):.6f} for {model_key!r} "
                f"(attempts={attempts}, parallel_calls={parallel_calls}) exceeds "
                f"effective request budget cap ${float(eff_cap):.6f}."
            )

        with self._lock:
            projected = self._spent + self._reserved + worst_case
            if projected > self._cap:
                raise BudgetExceededError(
                    f"Worst-case spend ${float(worst_case):.6f} for {model_key!r} "
                    f"(attempts={attempts}, parallel_calls={parallel_calls}) would reach "
                    f"${float(projected):.6f}, exceeding cap ${float(self._cap):.6f}."
                )
            self._reserved += worst_case
            res_id = f"res_{uuid.uuid4().hex[:12]}"
            reservation = Reservation(
                guard=self,
                reservation_id=res_id,
                model=model_key,
                reserved_usd=worst_case,
                attempts=attempts,
                parallel_calls=parallel_calls,
                per_attempt_usd=per_attempt,
                request_cap_usd=eff_cap if budget_override is not None else None,
            )
            self._active[res_id] = reservation
            return reservation

    def mark_dispatched(self, reservation: Reservation, *, count: int = 1) -> int:
        """Atomically record remote dispatch attempt(s) on an active reservation."""
        if not isinstance(reservation, Reservation):
            raise SpendError("reservation must be a Reservation instance.")
        if isinstance(count, bool) or not isinstance(count, int) or count < 1:
            raise ContractValidationError(f"count must be an int >= 1, got {count!r}.")

        with self._lock:
            stored = self._active.get(reservation.reservation_id)
            if stored is not reservation or reservation._status != "reserved":
                raise SpendError(
                    f"Cannot mark dispatch on reservation {reservation.reservation_id!r} "
                    f"in status {reservation._status!r}."
                )
            next_count = reservation._dispatched_attempts + count
            if next_count > reservation.attempts:
                raise BudgetExceededError(
                    f"Dispatch attempt {next_count} exceeds reserved attempts={reservation.attempts} "
                    f"for reservation {reservation.reservation_id!r}."
                )
            reservation._dispatched_attempts = next_count
            return next_count

    def commit(
        self,
        reservation: Reservation,
        actual_cost: float,
        *,
        include_failed_attempts: bool = True,
    ) -> float:
        """Atomically settle `reservation` to actual spend and release unused headroom."""
        if not isinstance(reservation, Reservation):
            raise SpendError("reservation must be a Reservation instance.")
        if not isinstance(include_failed_attempts, bool):
            raise ContractValidationError("include_failed_attempts must be a bool.")
        actual_dec = _to_decimal_usd(actual_cost, "actual_cost")

        with self._lock:
            stored = self._active.get(reservation.reservation_id)
            if stored is not reservation or reservation._status != "reserved":
                raise SpendError(
                    f"Cannot commit reservation {reservation.reservation_id!r} in status {reservation._status!r}."
                )
            effective_dec = actual_dec
            if include_failed_attempts and reservation._dispatched_attempts > 1:
                failed_dispatched = reservation._dispatched_attempts - 1
                effective_dec = actual_dec + Decimal(failed_dispatched) * reservation._per_attempt_dec

            if (
                reservation._request_cap_dec is not None
                and effective_dec > reservation._reserved_dec
                and effective_dec > reservation._request_cap_dec
            ):
                raise BudgetExceededError(
                    f"Actual cost ${float(effective_dec):.6f} exceeds reservation "
                    f"${float(reservation._reserved_dec):.6f} and request cap "
                    f"${float(reservation._request_cap_dec):.6f}."
                )

            new_reserved = self._reserved - reservation._reserved_dec
            new_spent = self._spent + effective_dec
            if effective_dec > reservation._reserved_dec and (new_spent + new_reserved) > self._cap:
                raise BudgetExceededError(
                    f"Actual cost ${float(effective_dec):.6f} exceeds reservation "
                    f"${float(reservation._reserved_dec):.6f} and budget cap ${float(self._cap):.6f}."
                )
            self._reserved = new_reserved
            self._spent = new_spent
            reservation._status = "committed"
            reservation._settled_dec = effective_dec
            self._active.pop(reservation.reservation_id, None)
            return float(effective_dec)

    def _settle_dispatched_abort(self, reservation: Reservation) -> float:
        """Retain worst-case spend for dispatched attempts on post-dispatch exception."""
        if not isinstance(reservation, Reservation):
            raise SpendError("reservation must be a Reservation instance.")

        with self._lock:
            stored = self._active.get(reservation.reservation_id)
            if stored is not reservation or reservation._status != "reserved":
                return 0.0
            dispatched = reservation._dispatched_attempts
            retained = min(
                reservation._reserved_dec,
                reservation._per_attempt_dec * Decimal(dispatched),
            )
            self._reserved -= reservation._reserved_dec
            self._spent += retained
            reservation._status = "committed"
            reservation._settled_dec = retained
            self._active.pop(reservation.reservation_id, None)
            return float(retained)

    def release(self, reservation: Reservation) -> None:
        """Atomically release an uncommitted, un-dispatched reservation."""
        if not isinstance(reservation, Reservation):
            raise SpendError("reservation must be a Reservation instance.")

        with self._lock:
            if reservation._status == "released":
                return
            if reservation._status != "reserved":
                raise SpendError(
                    f"Cannot release reservation {reservation.reservation_id!r} in status {reservation._status!r}."
                )
            stored = self._active.get(reservation.reservation_id)
            if stored is not reservation:
                raise SpendError(f"Reservation {reservation.reservation_id!r} is not active in this guard.")
            if reservation._dispatched_attempts > 0:
                raise SpendError(
                    f"Cannot fully release reservation {reservation.reservation_id!r} after "
                    f"{reservation._dispatched_attempts} dispatched attempt(s); settle via commit() "
                    f"or let the context manager retain dispatched attempt spend."
                )
            self._reserved -= reservation._reserved_dec
            reservation._status = "released"
            self._active.pop(reservation.reservation_id, None)


def _is_loopback_host(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def _is_tailscale_host(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv4Address):
        return ip in _TAILSCALE_CGNAT_V4
    return ip in _TAILSCALE_ULA_V6


def validate_egress_url(
    url: str,
    *,
    allowed_hosts: Sequence[str] = (),
) -> str:
    """Validate an outbound HTTP(S) destination against fail-closed egress rules.

    - Permits loopback (`localhost`, `127.0.0.0/8`, `::1`) and Tailscale (`100.64.0.0/10`,
      `fd7a:115c:a1e0::/48`) over `http` or `https`.
    - Requires BOTH `https` AND an explicit host entry in `allowed_hosts` for all other hosts.
    - Unconditionally blocks embedded credentials, non-HTTP(S) schemes, control characters,
      and wildcard allowlist entries (`*`).
    """
    if not isinstance(url, str) or not url.strip():
        raise EgressBlockedError("Egress URL must be a non-empty string.")
    cleaned = url.strip()
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise EgressBlockedError("Egress URL must not contain whitespace or control characters.")

    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError as exc:
        raise EgressBlockedError(f"Malformed egress URL {cleaned!r}: {exc}") from exc

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise EgressBlockedError(
            f"Unsupported egress URL scheme {scheme!r}; only http and https are allowed."
        )
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise EgressBlockedError("Embedded credentials in egress URL are not permitted.")

    raw_host = parsed.hostname
    if not raw_host:
        raise EgressBlockedError(f"Egress URL is missing a hostname: {cleaned!r}")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise EgressBlockedError(f"Invalid port in egress URL {cleaned!r}: {exc}") from exc

    host = raw_host.lower().rstrip(".")
    if _is_loopback_host(host) or _is_tailscale_host(host):
        return cleaned

    if scheme != "https":
        raise EgressBlockedError(
            f"Plaintext HTTP to non-loopback/non-Tailscale host {host!r} is blocked; HTTPS is required."
        )

    normalized_allowlist: set[str] = set()
    for entry in allowed_hosts:
        if not isinstance(entry, str):
            continue
        norm = entry.strip().lower().rstrip(".")
        if not norm or "*" in norm:
            continue
        normalized_allowlist.add(norm)

    if host in normalized_allowlist:
        return cleaned

    raise EgressBlockedError(
        f"Public/non-local host {host!r} is not in allowed_hosts; outbound egress blocked."
    )


def validate_local_endpoint_url(
    url: str,
    *,
    allow_tailscale: bool = False,
    allow_query: bool = True,
) -> str:
    """Validate that an endpoint URL targets loopback (or opt-in Tailscale only).

    Delegates primary scheme/credential/host validation to `validate_egress_url(url,
    allowed_hosts=())` so public and LAN hosts are unconditionally refused, rejects
    URL fragments (`#`), `.` / `..` path traversal segments, and backslashes, optionally
    blocks query strings (`?`) for base URLs (`allow_query=False`), and blocks Tailscale
    hosts unless `allow_tailscale=True`.
    """
    if not isinstance(allow_tailscale, bool):
        raise ContractValidationError("allow_tailscale must be a bool.")
    if not isinstance(allow_query, bool):
        raise ContractValidationError("allow_query must be a bool.")
    cleaned = validate_egress_url(url, allowed_hosts=())
    parsed = urllib.parse.urlsplit(cleaned)
    if "#" in cleaned or parsed.fragment:
        raise EgressBlockedError("Local endpoint URL must not contain a fragment ('#').")
    if not allow_query and ("?" in cleaned or parsed.query):
        raise EgressBlockedError("Local endpoint base URL must not contain a query string ('?').")
    raw_path = parsed.path or ""
    unquoted_path = urllib.parse.unquote(raw_path)
    if "\\" in raw_path or "\\" in unquoted_path:
        raise EgressBlockedError("Local endpoint URL path must not contain backslashes.")
    for seg in (*raw_path.split("/"), *unquoted_path.split("/")):
        if seg in (".", ".."):
            raise EgressBlockedError(
                "Local endpoint URL path must not contain '.' or '..' path segments."
            )
    host = (parsed.hostname or "").lower().rstrip(".")
    if host == "localhost":
        return cleaned
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise EgressBlockedError(f"Non-local endpoint host {host!r} is blocked.") from exc
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_loopback:
        return cleaned
    if allow_tailscale:
        return cleaned
    raise EgressBlockedError(
        f"Tailscale endpoint host {host!r} requires allow_tailscale=True; default policy is loopback-only."
    )


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect handler refusing all HTTP 3xx redirects."""

    def _block(self, req: urllib.request.Request, code: int) -> None:
        raise EgressBlockedError(
            f"HTTP redirect ({code}) blocked by fail-closed egress policy for {req.full_url!r}."
        )

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self._block(req, code)

    def http_error_301(self, req, fp, code, msg, headers):
        self._block(req, code)

    def http_error_302(self, req, fp, code, msg, headers):
        self._block(req, code)

    def http_error_303(self, req, fp, code, msg, headers):
        self._block(req, code)

    def http_error_307(self, req, fp, code, msg, headers):
        self._block(req, code)

    def http_error_308(self, req, fp, code, msg, headers):
        self._block(req, code)


def build_safe_opener() -> urllib.request.OpenerDirector:
    """Return a `urllib.request.OpenerDirector` with proxies disabled and redirects blocked."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirectHandler())


def validate_positive_timeout(timeout_s: float) -> float:
    """Validate that `timeout_s` is a finite positive number."""
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)):
        raise ContractValidationError("timeout_s must be a finite positive number.")
    val = float(timeout_s)
    if not math.isfinite(val) or val <= 0.0:
        raise ContractValidationError(f"timeout_s must be finite and > 0, got {timeout_s!r}.")
    return val


def validate_positive_int(value: Any, name: str, *, minimum: int = 1) -> int:
    """Validate that `value` is a non-bool integer >= `minimum`."""
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ContractValidationError(f"{name} must be an integer >= {minimum}, got {value!r}.")
    return value


def resolve_local_endpoint(base_url: str, suffix: str) -> str:
    """Resolve an OpenAI-compatible local `/v1/<suffix>` endpoint URL from `base_url`."""
    if not isinstance(base_url, str) or not base_url.strip():
        raise EgressBlockedError("base_url must be a non-empty string.")
    trimmed = base_url.strip().rstrip("/")
    full_suffix = f"/v1/{suffix.lstrip('/')}"
    if trimmed.endswith(full_suffix):
        return trimmed
    if trimmed.endswith("/v1"):
        return f"{trimmed}/{suffix.lstrip('/')}"
    return f"{trimmed}{full_suffix}"


def post_local_json(
    url: str,
    payload: Mapping[str, Any],
    *,
    timeout_s: float,
    max_response_bytes: int,
    api_key: str | None = None,
    connect_timeout_s: float | None = 2.0,
    allow_tailscale: bool = True,
) -> Any:
    """POST strict JSON to a validated local URL using `build_safe_opener()`.

    Enforces `validate_local_endpoint_url(url, allow_tailscale=allow_tailscale)` and
    strict bounds on `timeout_s`, `connect_timeout_s`, and `max_response_bytes` before
    opening any socket. Performs a fast bounded TCP reachability pre-check
    (`connect_timeout_s=2.0`) when `timeout_s > connect_timeout_s`, so a sleeping/offline
    Tailscale peer fails over in <= 2 s instead of blocking for the full read timeout.
    """
    url = validate_local_endpoint_url(url, allow_tailscale=allow_tailscale)
    timeout_s = validate_positive_timeout(timeout_s)
    max_response_bytes = validate_positive_int(
        max_response_bytes, "max_response_bytes", minimum=1
    )
    if connect_timeout_s is not None:
        connect_timeout_s = validate_positive_timeout(connect_timeout_s)

    try:
        body = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise VaultClientError(f"Failed to serialize JSON request payload: {exc}") from exc

    if connect_timeout_s is not None and timeout_s > connect_timeout_s:
        parsed_u = urllib.parse.urlsplit(url)
        host = parsed_u.hostname
        port = parsed_u.port or (443 if parsed_u.scheme == "https" else 80)
        if host:
            try:
                with socket.create_connection((host, port), timeout=connect_timeout_s):
                    pass
            except (TimeoutError, OSError) as exc:
                raise VaultClientError(
                    f"Local endpoint unreachable (connect probe {type(exc).__name__}): {exc}"
                ) from exc

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    req = urllib.request.Request(url=url, data=body, headers=headers, method="POST")
    opener = build_safe_opener()
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            status = getattr(resp, "status", None)
            if status is None:
                status = resp.getcode()
            raw = resp.read(max_response_bytes + 1)
    except EgressBlockedError:
        raise
    except urllib.error.HTTPError as exc:
        try:
            code = exc.code
        finally:
            try:
                exc.close()
            except Exception:
                pass
        raise VaultClientError(f"Local endpoint HTTP error {code}.") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise VaultClientError(f"Local endpoint unreachable ({type(exc).__name__}): {exc}") from exc

    if status is not None and not (200 <= int(status) < 300):
        raise VaultClientError(f"Local endpoint returned unexpected HTTP status {status}.")
    if len(raw) > max_response_bytes:
        raise VaultClientError(
            f"Local endpoint response exceeded max_response_bytes ({max_response_bytes})."
        )
    try:
        return parse_strict_json(raw)
    except ValueError as exc:
        raise VaultClientError(f"Invalid strict JSON from local endpoint: {exc}") from exc


# ---------------------------------------------------------------------------
# Public Dashboard URL Validation & Resolution (fail-closed, stdlib-only)
# ---------------------------------------------------------------------------


def _parse_host_port_strict(netloc: str, *, field_label: str) -> tuple[str, int | None, bool]:
    """Strictly parse `host[:port]` (IPv4, bracketed IPv6, or hostname) without userinfo/paths.

    Returns `(canonical_host_rendered, port_or_none, is_loopback)`.
    """
    if not isinstance(netloc, str) or not netloc:
        raise ContractValidationError(f"{field_label} must contain a non-empty host.")
    if not netloc.isascii() or any(ord(ch) <= 32 or ord(ch) == 127 or ch.isspace() for ch in netloc):
        raise ContractValidationError(
            f"{field_label} must contain only printable ASCII characters without whitespace or control chars."
        )
    if any(ch in netloc for ch in ("@", "/", "\\", "?", "#", "*", ",", ";", "'", '"', "%")):
        raise ContractValidationError(
            f"{field_label} contains forbidden characters: {netloc!r}."
        )

    port: int | None = None
    if netloc.startswith("["):
        end_idx = netloc.find("]")
        if end_idx <= 1:
            raise ContractValidationError(f"Malformed IPv6 host in {field_label}: {netloc!r}.")
        host_part = netloc[1:end_idx]
        remainder = netloc[end_idx + 1 :]
        try:
            ipv6 = ipaddress.IPv6Address(host_part)
        except ValueError as exc:
            raise ContractValidationError(f"Invalid IPv6 address in {field_label}: {netloc!r}.") from exc
        if ipv6.is_unspecified:
            raise ContractValidationError(
                f"Unspecified IPv6 address is not allowed in {field_label}: {netloc!r}."
            )
        if remainder:
            if not remainder.startswith(":"):
                raise ContractValidationError(f"Invalid port syntax in {field_label}: {netloc!r}.")
            port_str = remainder[1:]
            if not port_str or not port_str.isdigit() or port_str.startswith("0"):
                raise ContractValidationError(f"Invalid port in {field_label}: {netloc!r}.")
            port = int(port_str)
            if port < 1 or port > 65535:
                raise ContractValidationError(
                    f"Port out of range (1..65535) in {field_label}: {netloc!r}."
                )
        return f"[{ipv6.compressed}]", port, bool(ipv6.is_loopback)

    if "[" in netloc or "]" in netloc:
        raise ContractValidationError(f"Malformed brackets in {field_label}: {netloc!r}.")
    if netloc.count(":") > 1:
        raise ContractValidationError(
            f"Unbracketed IPv6 or extra colon in {field_label}: {netloc!r}."
        )
    if ":" in netloc:
        host_part, port_str = netloc.split(":", 1)
        if not port_str or not port_str.isdigit() or port_str.startswith("0"):
            raise ContractValidationError(f"Invalid port in {field_label}: {netloc!r}.")
        port = int(port_str)
        if port < 1 or port > 65535:
            raise ContractValidationError(
                f"Port out of range (1..65535) in {field_label}: {netloc!r}."
            )
    else:
        host_part = netloc

    norm_host = host_part.lower()
    if not norm_host or len(norm_host) > 253:
        raise ContractValidationError(f"Invalid hostname in {field_label}: {netloc!r}.")

    try:
        ipv4 = ipaddress.IPv4Address(norm_host)
    except ValueError:
        ipv4 = None

    if ipv4 is not None:
        if ipv4.is_unspecified:
            raise ContractValidationError(
                f"Unspecified IPv4 address is not allowed in {field_label}: {netloc!r}."
            )
        return str(ipv4), port, bool(ipv4.is_loopback)

    labels = norm_host.split(".")
    if all(lbl.isdigit() for lbl in labels):
        raise ContractValidationError(f"Invalid IPv4 address in {field_label}: {netloc!r}.")
    if not _PUBLIC_URL_HOST_NAME_RE.fullmatch(norm_host):
        raise ContractValidationError(f"Invalid hostname in {field_label}: {netloc!r}.")

    is_loopback = norm_host == "localhost" or norm_host.endswith(".localhost")
    return norm_host, port, is_loopback


def normalize_public_dashboard_url(raw_url: str) -> str:
    """Strictly validate and normalize a public dashboard base URL (fail-closed).

    Accepts ONLY `http://` or `https://` URLs with a valid hostname/IP, optional valid port,
    and optional clean path whose non-empty segments strictly match `^[A-Za-z0-9._~-]+$`
    (no userinfo/credentials, no query string, no fragment, no percent-encoding, no HTML/
    Markdown/shell metacharacters, no control chars or whitespace, no `.` or `..` segments).
    Strips trailing `/`. Raises `ContractValidationError` on any invalid value.
    """
    if not isinstance(raw_url, str) or not raw_url:
        raise ContractValidationError("Public dashboard URL must be a non-empty string.")
    if len(raw_url) > _MAX_PUBLIC_DASHBOARD_URL_LEN:
        raise ContractValidationError(
            f"Public dashboard URL exceeds maximum length of {_MAX_PUBLIC_DASHBOARD_URL_LEN} characters."
        )
    if not raw_url.isascii() or any(ord(ch) <= 32 or ord(ch) == 127 or ch.isspace() for ch in raw_url):
        raise ContractValidationError(
            "Public dashboard URL must contain only printable ASCII characters without whitespace or control chars."
        )
    if "\\" in raw_url:
        raise ContractValidationError(
            f"Public dashboard URL must not contain backslashes: {raw_url!r}."
        )
    if "?" in raw_url or "#" in raw_url:
        raise ContractValidationError(
            f"Public dashboard URL must not include a query string or fragment: {raw_url!r}."
        )
    if "%" in raw_url:
        raise ContractValidationError(
            f"Public dashboard URL must not contain percent-encoded sequences: {raw_url!r}."
        )

    lower = raw_url.lower()
    if not (lower.startswith("http://") or lower.startswith("https://")):
        raise ContractValidationError(
            f"Public dashboard URL must use http:// or https:// scheme: {raw_url!r}."
        )

    parsed = urllib.parse.urlsplit(raw_url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ContractValidationError(
            f"Public dashboard URL scheme must be http or https: {raw_url!r}."
        )
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ContractValidationError(
            f"Public dashboard URL must not include credentials or userinfo: {raw_url!r}."
        )
    if parsed.query or parsed.fragment:
        raise ContractValidationError(
            f"Public dashboard URL must not include a query string or fragment: {raw_url!r}."
        )
    if not parsed.netloc:
        raise ContractValidationError(
            f"Public dashboard URL must include a valid hostname: {raw_url!r}."
        )

    host_rendered, port, _is_loopback = _parse_host_port_strict(
        parsed.netloc, field_label="public dashboard URL"
    )

    path = parsed.path
    if path:
        if "//" in path:
            raise ContractValidationError(
                f"Public dashboard URL path must not contain empty segments: {raw_url!r}."
            )
        for seg in path.split("/"):
            if not seg:
                continue
            if seg in (".", ".."):
                raise ContractValidationError(
                    f"Public dashboard URL path must not contain '.' or '..' segments: {raw_url!r}."
                )
            if not _PUBLIC_URL_PATH_SEGMENT_RE.fullmatch(seg):
                raise ContractValidationError(
                    f"Public dashboard URL path segment contains disallowed characters: {raw_url!r}."
                )

    clean_path = path.rstrip("/")
    netloc_canon = f"{host_rendered}:{port}" if port is not None else host_rendered
    return f"{scheme}://{netloc_canon}{clean_path}"


def resolve_dashboard_base_url(
    *,
    public_url: str | None = None,
    allowed_host_headers: Sequence[str] = (),
    dashboard_host: str = _DEFAULT_DASHBOARD_HOST,
    dashboard_port: int = _DEFAULT_DASHBOARD_PORT,
    env: Mapping[str, str] | None = None,
) -> str:
    """Resolve the reachable dashboard base URL with strict fail-closed validation.

    Precedence:
    1. Explicit `public_url` (validated via `normalize_public_dashboard_url`).
    2. `AI_PRIVACY_KIT_PUBLIC_URL` from `env` (or `os.environ`) if set and non-empty.
    3. First non-loopback host in `allowed_host_headers` as `https://<host[:port]>`,
       preferring the first entry with an explicit port if present.
    4. Loopback default `http://<dashboard_host>:<dashboard_port>`.
    """
    if public_url is not None:
        return normalize_public_dashboard_url(public_url)

    source: Mapping[str, str] = os.environ if env is None else env
    env_public = source.get(AI_PRIVACY_KIT_PUBLIC_URL_ENV)
    if env_public is not None and env_public != "":
        return normalize_public_dashboard_url(env_public)

    if isinstance(allowed_host_headers, (str, bytes)):
        raise ContractValidationError(
            "allowed_host_headers must be a sequence of host[:port] strings."
        )
    first_with_port: str | None = None
    first_without_port: str | None = None
    for raw_entry in allowed_host_headers:
        if not isinstance(raw_entry, str) or not raw_entry:
            raise ContractValidationError("Allowed host header must be a non-empty string.")
        if "://" in raw_entry:
            raise ContractValidationError(
                f"Allowed host header must not include a URL scheme: {raw_entry!r}."
            )
        host_rendered, port, is_loopback = _parse_host_port_strict(
            raw_entry, field_label="allowed host header"
        )
        if is_loopback:
            continue
        candidate = f"{host_rendered}:{port}" if port is not None else host_rendered
        if port is not None and first_with_port is None:
            first_with_port = candidate
        elif port is None and first_without_port is None:
            first_without_port = candidate

    chosen_host = first_with_port if first_with_port is not None else first_without_port
    if chosen_host is not None:
        return normalize_public_dashboard_url(f"https://{chosen_host}")

    if isinstance(dashboard_port, bool) or not isinstance(dashboard_port, int):
        raise ContractValidationError(
            f"dashboard_port must be an integer, got {dashboard_port!r}."
        )
    if dashboard_port < 1 or dashboard_port > 65535:
        raise ContractValidationError(
            f"dashboard_port must be between 1 and 65535, got {dashboard_port}."
        )
    if not isinstance(dashboard_host, str) or not dashboard_host:
        raise ContractValidationError("dashboard_host must be a non-empty string.")
    if ":" in dashboard_host and not dashboard_host.startswith("["):
        host_for_url = f"[{dashboard_host}]"
    else:
        host_for_url = dashboard_host
    return normalize_public_dashboard_url(f"http://{host_for_url}:{dashboard_port}")
