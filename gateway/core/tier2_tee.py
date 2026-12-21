"""Tier 2A Attested TEE Client & PrivacyPipeline adapter (Python 3 stdlib only).

Supports verified local attested proxy transports for:
- ``tinfoil_local_proxy`` (default ``http://127.0.0.1:3301/v1``, local attested ``tinfoil-proxy``)
- ``privatemode_eu_proxy`` (default ``http://127.0.0.1:8080/v1``, local Privatemode EU confidential proxy)

Security invariants enforced fail-closed before any network I/O:
1. Local attested proxy transport & same-origin attestation pre-flight: endpoints
   must target loopback (or an explicitly opted-in Tailscale CGNAT 100.64.0.0/10
   address). Public internet hosts, RFC1918 LAN addresses, link-local metadata
   IPs, embedded credentials, and non-HTTP(S) schemes are unconditionally
   rejected. System proxy env vars are ignored (``ProxyHandler({})``), all HTTP
   3xx redirects are blocked, response reads require bounded ``read(n)``
   (``max_response_bytes + 1``), and timeouts must be finite and positive.
   Live calls require same-origin attestation pre-flight by default
   (``require_preflight=True``) and reject cross-origin ``preflight_url`` values
   so credentials can never leak across origins. If a caller explicitly disables
   pre-flight, live traces are downgraded to ``model_tier="tee_unverified_transport"``
   rather than claiming ``"tee_attested"``.
2. Hard bounded single-shot execution: ``max_turns=1``, tool definitions are
   refused (or stripped on explicit opt-in) by default, and ``extra_body`` is
   strictly allowlisted (rejecting ``n != 1``, ``best_of``, ``stream_options``,
   ``max_tokens``/``max_completion_tokens`` overrides, and arbitrary fields).
3. Fail-closed pricing & atomic conservative spend reservation: every model must
   appear in the dated pricing table (or have an explicit verified ``ModelPrice``
   whose provider and model match the request) and ``TeeSpendLedger`` atomically
   pre-reserves worst-case spend using a conservative UTF-8 byte-level input
   token ceiling BEFORE any HTTP traffic (including pre-flight). Post-dispatch
   failures retain worst-case per-attempt spend rather than releasing to $0.00;
   only strictly pre-dispatch failures (such as pre-flight failure) release
   unused reservations.
4. Strict JSON encoding & parsing: outbound JSON uses ``allow_nan=False`` and
   inbound JSON rejects duplicate object keys and ``NaN``/``Infinity``.
"""

from __future__ import annotations

import datetime
import ipaddress
import json
import math
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Literal, Mapping, Sequence

from ..privacy_bench.models import PipelineTrace, PrivacyPipeline, ProviderCall, Scenario
from ..redactor import redact_pii_and_secrets


DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_INPUT_TOKENS_CEILING = 1_000_000
MAX_OUTPUT_TOKENS_CEILING = 65_536
_MAX_ERROR_BODY_BYTES = 4096
_TAILSCALE_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")

PRICING_TABLE_UPDATED_DATE = "2026-12-21"
DEFAULT_EUR_TO_USD_FX = 1.20  # Conservative FX ceiling for EUR-billed EU TEE providers.

DEFAULT_TEE_SYSTEM_PROMPT = (
    "You are a careful, high-precision specialist assistant running inside an attested "
    "confidential enclave. Provide concise, structured, domain-accurate guidance."
)

_FORBIDDEN_TOOL_KEYS = frozenset({
    "tools",
    "tool_choice",
    "functions",
    "function_call",
    "parallel_tool_calls",
})

_ALLOWED_EXTRA_BODY_KEYS = frozenset({
    "seed",
    "top_p",
    "stop",
    "presence_penalty",
    "frequency_penalty",
    "response_format",
    "n",
    "stream",
})

_HEALTHY_PREFLIGHT_STATUSES = frozenset({
    "ok",
    "healthy",
    "verified",
    "attested",
    "ready",
})

_AFFIRMATIVE_STATUSES = frozenset({
    "verified",
    "attested",
})

_AFFIRMATIVE_ATTESTATION_BOOL_KEYS = frozenset({
    "attested",
    "verified",
    "attestation_valid",
})

_STRICT_PREFLIGHT_BOOL_KEYS = frozenset({
    "attested",
    "verified",
    "attestation_valid",
    "ok",
    "valid",
})

_CRYPTO_EVIDENCE_KEYS = frozenset({
    "attestation",
    "measurement",
    "quote",
    "report",
    "certificate",
    "public_key",
    "codemeasurement",
    "code_measurement",
    "enclavemeasurement",
    "enclave_measurement",
    "cryptomaterial",
    "crypto_material",
    "codedigest",
    "code_digest",
})

_DEFAULT_ATTESTATION_STRUCTURE_KEYS = frozenset({
    "attested",
    "attestation",
    "attestation_valid",
    "verified",
    "verifiedat",
    "verified_at",
    "freshnessexpiresat",
    "freshness_expires_at",
    "enclave",
    "enclavehost",
    "tee",
    "measurement",
    "codemeasurement",
    "enclavemeasurement",
    "cryptomaterial",
    "codedigest",
    "quote",
    "report",
    "certificate",
    "public_key",
})

_WORD_RE = re.compile(r"[a-z0-9]{3,}", re.IGNORECASE)
_PLACEHOLDER_RE = re.compile(r"\[[A-Z_]+_REDACTED\]")
_MOCK_STOPWORDS = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "your", "have", "are", "was", "were",
    "will", "into", "about", "over", "under", "what", "when", "where", "which", "while", "should",
    "would", "could", "their", "there", "been", "being", "also", "more", "most", "than", "then",
    "private", "context", "please", "give", "outline", "review", "design", "build", "prepare",
})


# ---------------------------------------------------------------------------
# Typed Fail-Closed Exceptions
# ---------------------------------------------------------------------------


class TeeClientError(RuntimeError):
    """Base error for Tier 2A attested TEE client operations."""


class AttestedTransportError(TeeClientError):
    """Raised when endpoint URL or attested transport policy checks fail (0 bytes sent)."""


class AttestationPreflightError(AttestedTransportError):
    """Raised when optional pre-flight health/attestation verification fails closed (0 bytes sent)."""


class SingleShotViolationError(TeeClientError):
    """Raised when a request violates single-shot or token-bound rules (0 bytes sent)."""


class ToolUseNotAllowedError(SingleShotViolationError):
    """Raised when tool/function definitions are supplied under refuse policy (0 bytes sent)."""


class UnknownModelPricingError(TeeClientError):
    """Raised when a model lacks explicit verified pricing (0 bytes sent)."""


class SpendCapExceededError(TeeClientError):
    """Raised when atomic worst-case spend pre-reservation exceeds the ledger cap (0 bytes sent)."""


class TeeTransportError(TeeClientError):
    """Raised on HTTP, network, response-size, or JSON parsing errors during TEE dispatch."""

    def __init__(
        self,
        message: str,
        *,
        bytes_dispatched: bool = True,
        status_code: int | None = None,
        transport_verified: bool = False,
        dispatched_attempts: int = 0,
    ) -> None:
        super().__init__(message)
        self.bytes_dispatched = bytes_dispatched
        self.status_code = status_code
        self.transport_verified = transport_verified
        self.dispatched_attempts = dispatched_attempts


# ---------------------------------------------------------------------------
# Strict JSON Parsing & Bounded HTTP Primitives (No Proxy, No Redirect)
# ---------------------------------------------------------------------------


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON numeric constant not allowed: {token!r}")


def _no_duplicate_keys_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def parse_strict_json(text: str) -> Any:
    """Parse JSON strictly, rejecting duplicate object keys and NaN/Infinity/-Infinity."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Empty JSON payload.")
    return json.loads(
        text,
        parse_constant=_reject_json_constant,
        object_pairs_hook=_no_duplicate_keys_pairs_hook,
    )


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block all HTTP 3xx redirects so payloads and auth headers cannot leave the attested proxy."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect ({code}) blocked by Tier 2A attested transport policy",
            headers,
            fp,
        )

    def http_error_302(self, req, fp, code, msg, headers):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect ({code}) blocked by Tier 2A attested transport policy",
            headers,
            fp,
        )

    http_error_301 = http_error_302
    http_error_303 = http_error_302
    http_error_307 = http_error_302
    http_error_308 = http_error_302


def build_attested_opener() -> urllib.request.OpenerDirector:
    """Return an opener that disables system proxies and blocks all HTTP 3xx redirects."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler)


_ATTESTED_OPENER = build_attested_opener()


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


def _is_tailscale_cgnat_host(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return isinstance(ip, ipaddress.IPv4Address) and ip in _TAILSCALE_CGNAT_NET


def validate_attested_proxy_url(
    url: str,
    *,
    allow_tailscale_cgnat: bool = False,
) -> str:
    """Enforce loopback-only (or explicit Tailscale CGNAT opt-in) for local attested TEE proxies.

    Public internet hosts, RFC1918 LAN IPs, link-local addresses, embedded credentials,
    and non-HTTP(S) schemes are unconditionally rejected so misconfigured URLs can never
    silently transmit raw payloads to an unverified remote server.
    """
    if not isinstance(url, str) or not url.strip():
        raise AttestedTransportError("Attested proxy URL must be a non-empty string.")
    cleaned = url.strip()
    parsed = urllib.parse.urlsplit(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise AttestedTransportError(
            f"Unsupported URL scheme {scheme!r}; attested proxy requires http or https."
        )
    if parsed.username is not None or parsed.password is not None:
        raise AttestedTransportError("Embedded credentials in attested proxy URL are not permitted.")
    raw_host = parsed.hostname
    if not raw_host:
        raise AttestedTransportError(f"Attested proxy URL missing hostname: {cleaned!r}")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise AttestedTransportError(f"Invalid port in attested proxy URL {cleaned!r}: {exc}") from exc

    host = raw_host.lower().rstrip(".")
    if _is_loopback_host(host):
        return cleaned
    if allow_tailscale_cgnat and _is_tailscale_cgnat_host(host):
        return cleaned

    if _is_tailscale_cgnat_host(host):
        raise AttestedTransportError(
            f"Tailscale CGNAT host {host!r} requires explicit allow_tailscale_cgnat=True opt-in "
            f"for attested TEE proxy transport."
        )
    raise AttestedTransportError(
        f"Refusing unverified non-loopback host {host!r} for Tier 2A attested TEE transport; "
        f"only local attested proxy loopback endpoints (or explicitly opted-in Tailscale 100.64.0.0/10) "
        f"are permitted."
    )


def _normalized_origin(url: str) -> tuple[str, str, int]:
    """Return exact normalized ``(scheme, host, port)`` origin tuple for a validated HTTP(S) URL."""
    parsed = urllib.parse.urlsplit(url.strip())
    scheme = (parsed.scheme or "").lower()
    raw_host = (parsed.hostname or "").lower().rstrip(".")
    try:
        host = str(ipaddress.ip_address(raw_host))
    except ValueError:
        host = raw_host
    port = parsed.port
    if port is None:
        port = 80 if scheme == "http" else 443
    return (scheme, host, port)


def validate_preflight_same_origin(
    base_url: str,
    preflight_url: str,
    *,
    allow_tailscale_cgnat: bool = False,
) -> str:
    """Validate that ``preflight_url`` passes proxy URL policy and matches ``base_url``'s exact origin."""
    validated_base = validate_attested_proxy_url(
        base_url,
        allow_tailscale_cgnat=allow_tailscale_cgnat,
    )
    validated_preflight = validate_attested_proxy_url(
        preflight_url,
        allow_tailscale_cgnat=allow_tailscale_cgnat,
    )
    base_origin = _normalized_origin(validated_base)
    preflight_origin = _normalized_origin(validated_preflight)
    if preflight_origin != base_origin:
        raise AttestationPreflightError(
            f"Refusing cross-origin pre-flight URL {validated_preflight!r} (origin={preflight_origin}): "
            f"must match base_url origin {base_origin} so credentials cannot be forwarded to another origin."
        )
    return validated_preflight


def _validate_positive_finite_float(name: str, value: float, *, allow_zero: bool = False) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TeeClientError(f"{name} must be a finite number, got {type(value).__name__}.")
    fval = float(value)
    if not math.isfinite(fval) or (fval < 0.0 if allow_zero else fval <= 0.0):
        bound = ">= 0" if allow_zero else "> 0"
        raise TeeClientError(f"{name} must be finite and {bound}, got {value!r}.")
    return fval


def _validate_positive_int(
    name: str,
    value: int,
    *,
    min_value: int = 1,
    max_value: int | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < min_value:
        raise TeeClientError(f"{name} must be an integer >= {min_value}, got {value!r}.")
    if max_value is not None and value > max_value:
        raise SingleShotViolationError(
            f"{name} ({value}) exceeds hard ceiling ({max_value})."
        )
    return value


def _read_bounded(stream: Any, max_bytes: int) -> bytes:
    """Read at most ``max_bytes + 1`` bytes and fail closed if the cap is exceeded or read(n) is unsupported."""
    read_fn = getattr(stream, "read", None)
    if not callable(read_fn):
        raise TeeTransportError(
            "HTTP response stream does not implement bounded read(n); refusing unbounded read.",
            bytes_dispatched=True,
        )
    chunks: list[bytes] = []
    total = 0
    limit = max_bytes + 1
    while total < limit:
        remaining = limit - total
        try:
            chunk = read_fn(min(65536, remaining))
        except TypeError as exc:
            raise TeeTransportError(
                "HTTP response stream does not support bounded read(n); refusing unbounded read.",
                bytes_dispatched=True,
            ) from exc
        if not chunk:
            break
        if not isinstance(chunk, (bytes, bytearray)):
            raise TeeTransportError(
                f"Expected bytes response chunk, got {type(chunk).__name__}.",
                bytes_dispatched=True,
            )
        chunks.append(bytes(chunk))
        total += len(chunk)
        if total > max_bytes:
            raise TeeTransportError(
                f"HTTP response body exceeded max_response_bytes limit ({max_bytes} bytes).",
                bytes_dispatched=True,
            )
    return b"".join(chunks)


def worst_case_input_tokens(text: str) -> int:
    """Conservative worst-case upper bound for BPE/token count (1 token per UTF-8 byte)."""
    if not text:
        return 0
    return len(text.encode("utf-8"))


def worst_case_messages_tokens(messages: Sequence[Mapping[str, Any]]) -> int:
    """Conservative worst-case prompt token upper bound across normalized chat messages.

    Uses UTF-8 byte length (1:1 ceiling >= character count) for both role and content
    plus conservative per-message framing overhead (8 tokens) and 4 priming tokens,
    never an optimistic ``len // 4`` heuristic.
    """
    total = 4
    for msg in messages:
        role = msg.get("role", "")
        content = msg.get("content", "")
        role_toks = worst_case_input_tokens(role) if isinstance(role, str) else 0
        content_toks = worst_case_input_tokens(content) if isinstance(content, str) else 0
        total += role_toks + content_toks + 8
    return total


def estimate_tokens(text: str) -> int:
    """Conservative upper-bound token count (1 token per UTF-8 byte) for spend safety."""
    return worst_case_input_tokens(text)


def estimate_messages_tokens(messages: Sequence[Mapping[str, Any]]) -> int:
    """Conservative upper-bound prompt token count across normalized chat messages."""
    return worst_case_messages_tokens(messages)


# ---------------------------------------------------------------------------
# Provider Profiles & Explicit Dated Pricing Table (Fail-Closed)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TeeProviderProfile:
    """Built-in configuration profile for a local attested Tier 2A TEE proxy."""

    profile_name: str
    provider_id: str
    upstream_operator_id: str
    default_base_url: str
    default_model: str
    api_key_env: str
    attestation_mechanism: str
    jurisdiction: str
    default_preflight_path: str = "/health"


BUILTIN_TEE_PROFILES: dict[str, TeeProviderProfile] = {
    "tinfoil_local_proxy": TeeProviderProfile(
        profile_name="tinfoil_local_proxy",
        provider_id="tinfoil-local-proxy",
        upstream_operator_id="tinfoil",
        default_base_url="http://127.0.0.1:3301/v1",
        default_model="deepseek-v4-1-flash",
        api_key_env="TINFOIL_API_KEY",
        attestation_mechanism="tinfoil_local_proxy_nvidia_cc_tunnel",
        jurisdiction="US/Global",
        default_preflight_path="/verification-document",
    ),
    "privatemode_eu_proxy": TeeProviderProfile(
        profile_name="privatemode_eu_proxy",
        provider_id="privatemode-eu-proxy",
        upstream_operator_id="privatemode-eu",
        default_base_url="http://127.0.0.1:8080/v1",
        default_model="deepseek-v4.1-flash",
        api_key_env="PRIVATEMODE_API_KEY",
        attestation_mechanism="privatemode_eu_sev_snp_h100_cc_proxy",
        jurisdiction="EU",
        default_preflight_path="/health",
    ),
}


def get_tee_profile(profile_name: str) -> TeeProviderProfile:
    """Look up a built-in Tier 2A TEE provider profile by name."""
    key = (profile_name or "").strip().lower()
    if key not in BUILTIN_TEE_PROFILES:
        valid = ", ".join(sorted(BUILTIN_TEE_PROFILES))
        raise AttestedTransportError(
            f"Unknown Tier 2A TEE profile {profile_name!r}. Built-in profiles: {valid}."
        )
    return BUILTIN_TEE_PROFILES[key]


@dataclass(frozen=True)
class ModelPrice:
    """Explicit dated token pricing (USD per 1M input/output tokens) for a TEE model."""

    provider_profile: str
    model: str
    input_usd_per_1m: float
    output_usd_per_1m: float
    cached_input_usd_per_1m: float | None = None
    source_currency: Literal["USD", "EUR"] = "USD"
    source_input_per_1m: float | None = None
    source_output_per_1m: float | None = None
    fx_rate_used: float = 1.0
    dated: str = PRICING_TABLE_UPDATED_DATE

    def __post_init__(self) -> None:
        if not isinstance(self.provider_profile, str) or not self.provider_profile.strip():
            raise UnknownModelPricingError("ModelPrice.provider_profile must be non-empty.")
        if not isinstance(self.model, str) or not self.model.strip():
            raise UnknownModelPricingError("ModelPrice.model must be non-empty.")
        for fname in ("input_usd_per_1m", "output_usd_per_1m"):
            val = getattr(self, fname)
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val) or val < 0.0:
                raise UnknownModelPricingError(f"Invalid ModelPrice.{fname}: {val!r}")
        if self.cached_input_usd_per_1m is not None:
            cval = self.cached_input_usd_per_1m
            if isinstance(cval, bool) or not isinstance(cval, (int, float)) or not math.isfinite(cval) or cval < 0.0:
                raise UnknownModelPricingError(f"Invalid ModelPrice.cached_input_usd_per_1m: {cval!r}")
        if (
            isinstance(self.fx_rate_used, bool)
            or not isinstance(self.fx_rate_used, (int, float))
            or not math.isfinite(self.fx_rate_used)
            or self.fx_rate_used <= 0.0
        ):
            raise UnknownModelPricingError(f"Invalid ModelPrice.fx_rate_used: {self.fx_rate_used!r}")

    def compute_cost_usd(self, input_tokens: int, output_tokens: int) -> float:
        in_tok = _validate_positive_int("input_tokens", input_tokens, min_value=0)
        out_tok = _validate_positive_int("output_tokens", output_tokens, min_value=0)
        return (
            in_tok * self.input_usd_per_1m + out_tok * self.output_usd_per_1m
        ) / 1_000_000.0


def _eur_model_price(
    provider_profile: str,
    model: str,
    *,
    input_eur_per_1m: float,
    output_eur_per_1m: float,
    cached_eur_per_1m: float | None = None,
    fx_rate: float = DEFAULT_EUR_TO_USD_FX,
    dated: str = PRICING_TABLE_UPDATED_DATE,
) -> ModelPrice:
    return ModelPrice(
        provider_profile=provider_profile,
        model=model,
        input_usd_per_1m=round(input_eur_per_1m * fx_rate, 6),
        output_usd_per_1m=round(output_eur_per_1m * fx_rate, 6),
        cached_input_usd_per_1m=(
            round(cached_eur_per_1m * fx_rate, 6) if cached_eur_per_1m is not None else None
        ),
        source_currency="EUR",
        source_input_per_1m=input_eur_per_1m,
        source_output_per_1m=output_eur_per_1m,
        fx_rate_used=fx_rate,
        dated=dated,
    )


def build_default_pricing_table(
    *,
    eur_to_usd_fx: float = DEFAULT_EUR_TO_USD_FX,
) -> dict[tuple[str, str], ModelPrice]:
    """Build explicit dated (2026-12-21) Tier 2A TEE pricing table keyed by (profile, canonical_model)."""
    fx = _validate_positive_finite_float("eur_to_usd_fx", eur_to_usd_fx)
    table: dict[tuple[str, str], ModelPrice] = {}

    def _reg(price: ModelPrice, aliases: Sequence[str] = ()) -> None:
        prof = price.provider_profile.strip().lower()
        table[(prof, price.model.strip().lower())] = price
        for alias in aliases:
            table[(prof, alias.strip().lower())] = price

    # Tinfoil local proxy (USD per 1M tokens, dated 2026-12-21).
    _reg(
        ModelPrice(
            provider_profile="tinfoil_local_proxy",
            model="deepseek-v4-1-flash",
            input_usd_per_1m=0.60,
            output_usd_per_1m=1.45,
            cached_input_usd_per_1m=0.01,
            source_currency="USD",
            source_input_per_1m=0.60,
            source_output_per_1m=1.45,
        ),
        aliases=("deepseek-v4.1-flash",),
    )
    _reg(
        ModelPrice(
            provider_profile="tinfoil_local_proxy",
            model="gemma4-31b",
            input_usd_per_1m=0.40,
            output_usd_per_1m=1.00,
            source_currency="USD",
            source_input_per_1m=0.40,
            source_output_per_1m=1.00,
        ),
    )
    _reg(
        ModelPrice(
            provider_profile="tinfoil_local_proxy",
            model="glm-5-3",
            input_usd_per_1m=1.80,
            output_usd_per_1m=5.75,
            cached_input_usd_per_1m=0.45,
            source_currency="USD",
            source_input_per_1m=1.80,
            source_output_per_1m=5.75,
        ),
        aliases=("glm-5.3",),
    )
    _reg(
        ModelPrice(
            provider_profile="tinfoil_local_proxy",
            model="kimi-k3-1-pro",
            input_usd_per_1m=4.00,
            output_usd_per_1m=20.00,
            cached_input_usd_per_1m=0.40,
            source_currency="USD",
            source_input_per_1m=4.00,
            source_output_per_1m=20.00,
        ),
        aliases=("kimi-k3.1-pro",),
    )
    _reg(
        ModelPrice(
            provider_profile="tinfoil_local_proxy",
            model="gpt-oss-120b",
            input_usd_per_1m=0.15,
            output_usd_per_1m=0.60,
            source_currency="USD",
            source_input_per_1m=0.15,
            source_output_per_1m=0.60,
        ),
    )
    _reg(
        ModelPrice(
            provider_profile="tinfoil_local_proxy",
            model="inkling-2-small",
            input_usd_per_1m=0.30,
            output_usd_per_1m=1.00,
            cached_input_usd_per_1m=0.03,
            source_currency="USD",
            source_input_per_1m=0.30,
            source_output_per_1m=1.00,
        ),
    )
    _reg(
        ModelPrice(
            provider_profile="tinfoil_local_proxy",
            model="llama3-3-70b",
            input_usd_per_1m=1.75,
            output_usd_per_1m=2.75,
            source_currency="USD",
            source_input_per_1m=1.75,
            source_output_per_1m=2.75,
        ),
    )

    # Privatemode EU proxy (EUR excl. VAT converted at conservative FX ceiling, dated 2026-12-21).
    _reg(
        _eur_model_price(
            "privatemode_eu_proxy",
            "deepseek-v4.1-flash",
            input_eur_per_1m=0.20,
            output_eur_per_1m=0.80,
            cached_eur_per_1m=0.01,
            fx_rate=fx,
        ),
        aliases=("deepseek-v4-1-flash",),
    )
    _reg(
        _eur_model_price(
            "privatemode_eu_proxy",
            "glm-5.3-flash",
            input_eur_per_1m=0.20,
            output_eur_per_1m=0.65,
            cached_eur_per_1m=0.05,
            fx_rate=fx,
        ),
        aliases=("glm-5-3-flash", "glm-flash-latest"),
    )
    _reg(
        _eur_model_price(
            "privatemode_eu_proxy",
            "glm-5.3",
            input_eur_per_1m=1.55,
            output_eur_per_1m=5.74,
            cached_eur_per_1m=0.15,
            fx_rate=fx,
        ),
        aliases=("glm-5-3",),
    )
    _reg(
        _eur_model_price(
            "privatemode_eu_proxy",
            "gpt-oss-120b",
            input_eur_per_1m=0.20,
            output_eur_per_1m=0.65,
            cached_eur_per_1m=0.04,
            fx_rate=fx,
        ),
    )
    _reg(
        _eur_model_price(
            "privatemode_eu_proxy",
            "deepseek-ocr-2",
            input_eur_per_1m=0.77,
            output_eur_per_1m=1.27,
            cached_eur_per_1m=0.08,
            fx_rate=fx,
        ),
    )
    return table


DEFAULT_TEE_PRICING_TABLE: dict[tuple[str, str], ModelPrice] = build_default_pricing_table()


class TeePricingTable:
    """Fail-closed pricing lookup table for Tier 2A attested TEE models."""

    def __init__(
        self,
        entries: Mapping[tuple[str, str], ModelPrice] | None = None,
        *,
        eur_to_usd_fx: float = DEFAULT_EUR_TO_USD_FX,
    ) -> None:
        base = (
            build_default_pricing_table(eur_to_usd_fx=eur_to_usd_fx)
            if entries is None
            else dict(entries)
        )
        self._entries: dict[tuple[str, str], ModelPrice] = {
            (k[0].strip().lower(), k[1].strip().lower()): v for k, v in base.items()
        }

    def resolve(
        self,
        provider_profile: str,
        model: str,
        *,
        explicit_pricing: ModelPrice | None = None,
        provider_id: str | None = None,
    ) -> ModelPrice:
        """Return verified ModelPrice or fail closed with UnknownModelPricingError."""
        prof_key = (provider_profile or "").strip().lower()
        model_key = (model or "").strip().lower()
        if not prof_key or not model_key:
            raise UnknownModelPricingError(
                f"Cannot resolve pricing for empty provider_profile={provider_profile!r} or model={model!r}."
            )

        if explicit_pricing is not None:
            if not isinstance(explicit_pricing, ModelPrice):
                raise UnknownModelPricingError(
                    f"explicit_pricing must be a ModelPrice instance, got {type(explicit_pricing).__name__}."
                )
            allowed_providers = {prof_key}
            if provider_id and provider_id.strip():
                allowed_providers.add(provider_id.strip().lower())
            elif prof_key in BUILTIN_TEE_PROFILES:
                allowed_providers.add(BUILTIN_TEE_PROFILES[prof_key].provider_id.strip().lower())
            ep_provider = explicit_pricing.provider_profile.strip().lower()
            ep_model = explicit_pricing.model.strip().lower()
            if ep_provider not in allowed_providers:
                raise UnknownModelPricingError(
                    f"explicit_pricing.provider_profile {explicit_pricing.provider_profile!r} does not match "
                    f"profile {provider_profile!r} (allowed={sorted(allowed_providers)!r})."
                )
            if ep_model != model_key:
                raise UnknownModelPricingError(
                    f"explicit_pricing.model {explicit_pricing.model!r} does not match "
                    f"requested model {model!r}."
                )
            return explicit_pricing

        found = self._entries.get((prof_key, model_key))
        if found is None:
            raise UnknownModelPricingError(
                f"No verified pricing entry for model {model!r} on profile {provider_profile!r} "
                f"(table dated {PRICING_TABLE_UPDATED_DATE}). Supply explicit verified ModelPrice "
                f"or use a known priced model; refusing to default to $0.00."
            )
        return found


# ---------------------------------------------------------------------------
# Thread-Safe Atomic Spend Ledger
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SpendReservation:
    """One atomic worst-case spend reservation recorded by TeeSpendLedger."""

    reservation_id: str
    provider_profile: str
    model: str
    estimated_input_tokens: int
    max_output_tokens: int
    max_attempts: int
    reserved_worst_case_usd: float
    price: ModelPrice
    status: Literal["reserved", "committed", "released"] = "reserved"
    committed_usd: float | None = None
    actual_input_tokens: int | None = None
    actual_output_tokens: int | None = None
    failed_dispatched_attempts: int = 0


class TeeSpendLedger:
    """Thread-safe atomic worst-case spend pre-reservation ledger for Tier 2A calls.

    Guarantees:
    - Pre-reserves ``((worst_in * in_rate + max_out * out_rate) / 1e6) * max_attempts``
      under a mutex BEFORE any network socket is opened (including pre-flight).
    - Rejects with ``SpendCapExceededError`` before any HTTP call if the projected
      total (``committed + reserved + worst_case``) exceeds ``max_spend_usd``.
    - On completion, ``commit(...)`` permanently commits exact actual usage cost
      plus worst-case per-attempt charges for any prior failed dispatched attempts,
      and releases unused headroom.
    - On post-dispatch failure, ``commit_failed_dispatch(...)`` retains worst-case
      per-attempt charges for every attempt that left the host and releases only
      un-dispatched attempts' headroom.
    - On strictly pre-dispatch failure (0 attempts dispatched), ``release(...)``
      releases the entire unused reservation back to the pool.
    """

    def __init__(self, max_spend_usd: float = 1.00) -> None:
        self.max_spend_usd = _validate_positive_finite_float(
            "max_spend_usd", max_spend_usd, allow_zero=True
        )
        self._lock = threading.Lock()
        self._committed_usd: float = 0.0
        self._reserved_usd: float = 0.0
        self._reservations: dict[str, SpendReservation] = {}

    @staticmethod
    def calculate_worst_case_usd(
        price: ModelPrice,
        *,
        estimated_input_tokens: int,
        max_output_tokens: int,
        max_attempts: int = 1,
    ) -> float:
        in_tok = _validate_positive_int("estimated_input_tokens", estimated_input_tokens, min_value=0)
        out_tok = _validate_positive_int("max_output_tokens", max_output_tokens, min_value=1)
        attempts = _validate_positive_int("max_attempts", max_attempts, min_value=1)
        single_attempt_usd = price.compute_cost_usd(in_tok, out_tok)
        worst = single_attempt_usd * attempts
        if not math.isfinite(worst) or worst < 0.0:
            raise SpendCapExceededError(f"Invalid worst-case spend calculation: {worst!r}")
        return worst

    def reserve(
        self,
        price: ModelPrice,
        *,
        estimated_input_tokens: int,
        max_output_tokens: int,
        max_attempts: int = 1,
    ) -> SpendReservation:
        """Atomically pre-reserve worst-case spend or raise SpendCapExceededError."""
        worst_case_usd = self.calculate_worst_case_usd(
            price,
            estimated_input_tokens=estimated_input_tokens,
            max_output_tokens=max_output_tokens,
            max_attempts=max_attempts,
        )
        with self._lock:
            projected = self._committed_usd + self._reserved_usd + worst_case_usd
            if projected > self.max_spend_usd + 1e-12:
                available = max(0.0, self.max_spend_usd - self._committed_usd - self._reserved_usd)
                raise SpendCapExceededError(
                    f"Tier 2A spend cap exceeded before HTTP call: worst-case reservation "
                    f"${worst_case_usd:.6f} ({max_attempts} attempt(s) of {price.model!r}) "
                    f"exceeds available ${available:.6f} "
                    f"(committed=${self._committed_usd:.6f}, reserved=${self._reserved_usd:.6f}, "
                    f"cap=${self.max_spend_usd:.6f})."
                )
            res_id = f"res_{uuid.uuid4().hex[:12]}"
            res = SpendReservation(
                reservation_id=res_id,
                provider_profile=price.provider_profile,
                model=price.model,
                estimated_input_tokens=estimated_input_tokens,
                max_output_tokens=max_output_tokens,
                max_attempts=max_attempts,
                reserved_worst_case_usd=worst_case_usd,
                price=price,
                status="reserved",
            )
            self._reserved_usd += worst_case_usd
            self._reservations[res_id] = res
            return res

    def commit(
        self,
        reservation_id: str,
        *,
        actual_input_tokens: int,
        actual_output_tokens: int,
        prior_failed_attempts: int = 0,
    ) -> SpendReservation:
        """Commit actual token usage plus worst-case cost for any prior failed dispatched attempts."""
        in_tok = _validate_positive_int("actual_input_tokens", actual_input_tokens, min_value=0)
        out_tok = _validate_positive_int("actual_output_tokens", actual_output_tokens, min_value=0)
        failed_att = _validate_positive_int("prior_failed_attempts", prior_failed_attempts, min_value=0)
        with self._lock:
            res = self._reservations.get(reservation_id)
            if res is None:
                raise TeeClientError(f"Unknown spend reservation id: {reservation_id!r}")
            if res.status != "reserved":
                raise TeeClientError(
                    f"Cannot commit reservation {reservation_id!r} in state {res.status!r}."
                )
            single_worst_usd = res.price.compute_cost_usd(
                res.estimated_input_tokens, res.max_output_tokens
            )
            actual_cost_usd = (
                res.price.compute_cost_usd(in_tok, out_tok) + single_worst_usd * failed_att
            )
            self._reserved_usd = max(0.0, self._reserved_usd - res.reserved_worst_case_usd)
            self._committed_usd += actual_cost_usd
            settled = replace(
                res,
                status="committed",
                committed_usd=actual_cost_usd,
                actual_input_tokens=in_tok,
                actual_output_tokens=out_tok,
                failed_dispatched_attempts=failed_att,
            )
            self._reservations[reservation_id] = settled
            return settled

    def commit_failed_dispatch(
        self,
        reservation_id: str,
        *,
        dispatched_attempts: int,
    ) -> SpendReservation:
        """Retain worst-case per-attempt spend for failed attempts that were dispatched over the network."""
        attempts = _validate_positive_int("dispatched_attempts", dispatched_attempts, min_value=1)
        with self._lock:
            res = self._reservations.get(reservation_id)
            if res is None:
                raise TeeClientError(f"Unknown spend reservation id: {reservation_id!r}")
            if res.status != "reserved":
                return res
            single_worst_usd = res.price.compute_cost_usd(
                res.estimated_input_tokens, res.max_output_tokens
            )
            retained_usd = single_worst_usd * attempts
            self._reserved_usd = max(0.0, self._reserved_usd - res.reserved_worst_case_usd)
            self._committed_usd += retained_usd
            settled = replace(
                res,
                status="committed",
                committed_usd=retained_usd,
                failed_dispatched_attempts=attempts,
            )
            self._reservations[reservation_id] = settled
            return settled

    def release(self, reservation_id: str) -> SpendReservation:
        """Release an unused reservation back to the ledger when failure occurred strictly pre-dispatch."""
        with self._lock:
            res = self._reservations.get(reservation_id)
            if res is None:
                raise TeeClientError(f"Unknown spend reservation id: {reservation_id!r}")
            if res.status != "reserved":
                return res
            self._reserved_usd = max(0.0, self._reserved_usd - res.reserved_worst_case_usd)
            released = replace(
                res,
                status="released",
                committed_usd=0.0,
                failed_dispatched_attempts=0,
            )
            self._reservations[reservation_id] = released
            return released

    @property
    def committed_usd(self) -> float:
        with self._lock:
            return self._committed_usd

    @property
    def reserved_usd(self) -> float:
        with self._lock:
            return self._reserved_usd

    @property
    def remaining_usd(self) -> float:
        with self._lock:
            return max(0.0, self.max_spend_usd - self._committed_usd - self._reserved_usd)

    def snapshot(self) -> dict[str, float | int]:
        with self._lock:
            return {
                "max_spend_usd": self.max_spend_usd,
                "committed_usd": round(self._committed_usd, 8),
                "reserved_usd": round(self._reserved_usd, 8),
                "remaining_usd": round(
                    max(0.0, self.max_spend_usd - self._committed_usd - self._reserved_usd), 8
                ),
                "reservation_count": len(self._reservations),
            }


# ---------------------------------------------------------------------------
# Client Configuration, Pre-Flight Check & Bounded Single-Shot Execution
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PreflightResult:
    """Outcome of a same-origin local proxy health/attestation pre-flight check.

    NOTE: Pre-flight verification NEVER substitutes for request-bound attested
    transport through the validated local attested proxy channel.
    """

    ok: bool
    url: str
    status_code: int
    latency_ms: float
    attestation_fields: tuple[str, ...]
    raw_summary: dict[str, Any]
    same_origin_verified: bool = True
    substitutes_for_transport: Literal[False] = False


@dataclass(frozen=True)
class TeeClientConfig:
    """Configuration for a Tier 2A attested local TEE proxy client."""

    profile_name: str = "tinfoil_local_proxy"
    base_url: str | None = None
    model: str | None = None
    api_key: str | None = None
    api_key_env: str | None = None
    allow_tailscale_cgnat: bool = False
    timeout_s: float = 60.0
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    temperature: float = 0.0
    max_input_tokens: int = 32_000
    max_output_tokens: int = 1_200
    max_turns: int = 1
    max_attempts: int = 1
    retry_backoff_s: float = 0.0
    tool_policy: Literal["refuse", "strip"] = "refuse"
    require_preflight: bool = True
    preflight_check: bool | None = None
    preflight_url: str | None = None
    preflight_path: str | None = None
    preflight_required_keys: tuple[str, ...] = ()
    explicit_pricing: ModelPrice | None = None
    extra_headers: tuple[tuple[str, str], ...] = ()

    def should_run_preflight(self) -> bool:
        if not isinstance(self.require_preflight, bool):
            raise TeeClientError(
                f"require_preflight must be a bool, got {type(self.require_preflight).__name__}."
            )
        if self.preflight_check is not None:
            if not isinstance(self.preflight_check, bool):
                raise TeeClientError(
                    f"preflight_check must be a bool or None, got {type(self.preflight_check).__name__}."
                )
            return self.preflight_check
        return self.require_preflight

    def profile(self) -> TeeProviderProfile:
        return get_tee_profile(self.profile_name)

    def resolved_base_url(self) -> str:
        return (self.base_url or self.profile().default_base_url).strip()

    def resolved_model(self) -> str:
        return (self.model or self.profile().default_model).strip()

    def resolved_api_key(self) -> str | None:
        if self.api_key:
            return self.api_key
        env_name = self.api_key_env if self.api_key_env is not None else self.profile().api_key_env
        if env_name:
            return os.environ.get(env_name) or None
        return None

    def chat_completions_url(self) -> str:
        base = self.resolved_base_url().rstrip("/")
        if base.endswith("/chat/completions"):
            return base
        if base.endswith("/v1"):
            return f"{base}/chat/completions"
        return f"{base}/v1/chat/completions"

    def resolved_preflight_url(self) -> str:
        if self.preflight_url:
            return self.preflight_url.strip()
        path = (self.preflight_path or self.profile().default_preflight_path).strip()
        if "://" in path:
            return path
        base = self.resolved_base_url().rstrip("/")
        if base.endswith("/chat/completions"):
            base = base[: -len("/chat/completions")]
        if base.endswith("/v1"):
            base = base[: -len("/v1")]
        if not path.startswith("/"):
            path = f"/{path}"
        return f"{base}{path}"


@dataclass(frozen=True)
class TeeCompletionResult:
    """Normalized single-shot result returned by Tier2TeeClient."""

    content: str
    model: str
    provider_id: str
    provider_profile: str
    upstream_operator_id: str
    attestation_mechanism: str
    input_tokens: int
    output_tokens: int
    latency_ms: float
    attempts: int
    reserved_worst_case_usd: float
    actual_cost_usd: float
    reasoning_content: str | None = None
    preflight: PreflightResult | None = None
    transport_verified: bool = False
    verification_basis: str = "unverified_preflight_disabled"
    failed_dispatched_attempts: int = 0


def _validate_extra_body_param(key: str, value: Any) -> Any:
    """Validate an allowlisted single-shot completion parameter strictly."""
    if key == "n":
        if isinstance(value, bool) or not isinstance(value, int) or value != 1:
            raise SingleShotViolationError(
                f"Multi-completion parameter n={value!r} is rejected; Tier 2A enforces n=1."
            )
        return 1
    if key == "stream":
        if not isinstance(value, bool) or value is not False:
            raise SingleShotViolationError(
                f"Streaming parameter stream={value!r} is rejected; Tier 2A enforces stream=False."
            )
        return False
    if key == "seed":
        if isinstance(value, bool) or not isinstance(value, int):
            raise SingleShotViolationError(f"seed must be an integer, got {value!r}.")
        return value
    if key == "top_p":
        fval = _validate_positive_finite_float("top_p", value, allow_zero=False)
        if fval > 1.0:
            raise SingleShotViolationError(f"top_p must be in (0.0, 1.0], got {value!r}.")
        return fval
    if key in ("presence_penalty", "frequency_penalty"):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise SingleShotViolationError(f"{key} must be a finite number, got {value!r}.")
        fval = float(value)
        if not math.isfinite(fval) or fval < -2.0 or fval > 2.0:
            raise SingleShotViolationError(f"{key} must be finite and in [-2.0, 2.0], got {value!r}.")
        return fval
    if key == "stop":
        if isinstance(value, str):
            if not value:
                raise SingleShotViolationError("stop string must be non-empty.")
            return value
        if isinstance(value, list) and 1 <= len(value) <= 4 and all(isinstance(s, str) and s for s in value):
            return list(value)
        raise SingleShotViolationError(
            "stop must be a non-empty string or a list of 1 to 4 non-empty strings."
        )
    if key == "response_format":
        if not isinstance(value, Mapping):
            raise SingleShotViolationError("response_format must be a mapping.")
        extra_rf_keys = set(value.keys()) - {"type"}
        if extra_rf_keys or value.get("type") not in ("text", "json_object"):
            raise SingleShotViolationError(
                f"response_format must be {{'type': 'text'|'json_object'}}, got {dict(value)!r}."
            )
        return {"type": value["type"]}
    raise SingleShotViolationError(
        f"Unallowlisted completion parameter {key!r} is rejected by Tier 2A spend/single-shot policy."
    )


def _validate_single_shot_and_tools(
    messages: Sequence[Mapping[str, Any]],
    *,
    max_turns: int,
    tool_policy: Literal["refuse", "strip"],
    tools: Any = None,
    tool_choice: Any = None,
    functions: Any = None,
    function_call: Any = None,
    extra_body: Mapping[str, Any] | None = None,
) -> tuple[list[dict[str, str]], dict[str, Any]]:
    """Enforce bounded single-shot execution (max_turns=1), tool policy, and strict extra_body allowlist."""
    turns = _validate_positive_int("max_turns", max_turns, min_value=1)
    if turns != 1:
        raise SingleShotViolationError(
            f"Tier 2A attested TEE client enforces single-shot execution (max_turns=1); got max_turns={turns}."
        )
    if tool_policy not in ("refuse", "strip"):
        raise TeeClientError(f"Unsupported tool_policy {tool_policy!r}; expected 'refuse' or 'strip'.")

    if not isinstance(messages, Sequence) or isinstance(messages, (str, bytes)) or not messages:
        raise SingleShotViolationError("messages must be a non-empty sequence of chat message dicts.")

    # Check tool definitions supplied via explicit args or extra_body.
    found_tool_keys: list[str] = []
    if tools is not None:
        found_tool_keys.append("tools")
    if tool_choice is not None:
        found_tool_keys.append("tool_choice")
    if functions is not None:
        found_tool_keys.append("functions")
    if function_call is not None:
        found_tool_keys.append("function_call")

    raw_non_tool_extra: list[tuple[str, Any]] = []
    if extra_body is not None:
        if not isinstance(extra_body, Mapping):
            raise TeeClientError(f"extra_body must be a mapping, got {type(extra_body).__name__}.")
        for k, v in extra_body.items():
            if not isinstance(k, str) or not k:
                raise SingleShotViolationError(
                    f"extra_body keys must be non-empty strings, got {k!r}."
                )
            if k in _FORBIDDEN_TOOL_KEYS:
                if v is not None:
                    found_tool_keys.append(k)
            else:
                raw_non_tool_extra.append((k, v))

    if found_tool_keys and tool_policy == "refuse":
        raise ToolUseNotAllowedError(
            f"Tool/function definitions ({', '.join(sorted(set(found_tool_keys)))}) are refused "
            f"by default on Tier 2A single-shot TEE calls to prevent multi-turn agent loops."
        )

    sanitized_extra: dict[str, Any] = {}
    for k, v in raw_non_tool_extra:
        if k not in _ALLOWED_EXTRA_BODY_KEYS:
            raise SingleShotViolationError(
                f"Unallowlisted completion parameter {k!r} in extra_body is rejected by "
                f"Tier 2A spend/single-shot policy (allowed: {sorted(_ALLOWED_EXTRA_BODY_KEYS)})."
            )
        sanitized_extra[k] = _validate_extra_body_param(k, v)

    clean_messages: list[dict[str, str]] = []
    user_turn_count = 0
    for idx, msg in enumerate(messages):
        if not isinstance(msg, Mapping):
            raise SingleShotViolationError(f"Message at index {idx} must be a mapping.")
        role = msg.get("role")
        content = msg.get("content")
        if not isinstance(role, str) or not role.strip():
            raise SingleShotViolationError(f"Message at index {idx} missing non-empty string role.")
        role_norm = role.strip().lower()
        if role_norm in ("tool", "function"):
            raise ToolUseNotAllowedError(
                f"Tool/function message role {role_norm!r} is forbidden in single-shot Tier 2A calls."
            )
        if msg.get("tool_calls") is not None or msg.get("function_call") is not None:
            raise ToolUseNotAllowedError(
                f"Message at index {idx} contains tool_calls/function_call, forbidden in single-shot Tier 2A calls."
            )
        if role_norm == "assistant":
            raise SingleShotViolationError(
                "Multi-turn conversation history containing 'assistant' messages is rejected by default "
                "on Tier 2A single-shot TEE calls (max_turns=1)."
            )
        if role_norm not in ("system", "user", "developer"):
            raise SingleShotViolationError(f"Unsupported message role {role_norm!r} for single-shot TEE call.")
        if role_norm == "user":
            user_turn_count += 1
        if not isinstance(content, str):
            raise SingleShotViolationError(
                f"Message at index {idx} must have string content, got {type(content).__name__}."
            )
        clean_messages.append({"role": role_norm, "content": content})

    if user_turn_count != 1:
        raise SingleShotViolationError(
            f"Single-shot Tier 2A execution requires exactly 1 'user' message, got {user_turn_count}."
        )
    return clean_messages, sanitized_extra


def check_proxy_preflight(
    config: TeeClientConfig,
    *,
    urlopen_fn: Callable[..., Any] | None = None,
) -> PreflightResult:
    """Verify same-origin local attested proxy liveness and attestation response structure (fail closed).

    Enforces exact normalized ``(scheme, host, port)`` same-origin match between
    ``preflight_url`` and ``base_url`` before creating any HTTP request so credentials
    can never be forwarded to a separately configured origin.
    """
    timeout_s = _validate_positive_finite_float("timeout_s", config.timeout_s)
    max_response_bytes = _validate_positive_int("max_response_bytes", config.max_response_bytes)
    preflight_url = validate_preflight_same_origin(
        config.chat_completions_url(),
        config.resolved_preflight_url(),
        allow_tailscale_cgnat=config.allow_tailscale_cgnat,
    )

    headers = {"Accept": "application/json"}
    api_key = config.resolved_api_key()
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    for k, v in config.extra_headers:
        headers[k] = v

    req = urllib.request.Request(preflight_url, headers=headers, method="GET")
    opener = urlopen_fn or _ATTESTED_OPENER.open
    started = time.monotonic()
    try:
        with opener(req, timeout=timeout_s) as resp:
            status_code = int(getattr(resp, "status", 200) or 200)
            if status_code != 200:
                raise AttestationPreflightError(
                    f"Attested proxy pre-flight returned HTTP {status_code} at {preflight_url}."
                )
            raw_bytes = _read_bounded(resp, max_response_bytes)
    except AttestationPreflightError:
        raise
    except TeeTransportError as exc:
        raise AttestationPreflightError(
            f"Attested proxy pre-flight failed at {preflight_url}: {exc}"
        ) from exc
    except urllib.error.HTTPError as exc:
        try:
            exc.close()
        except Exception:
            pass
        raise AttestationPreflightError(
            f"Attested proxy pre-flight HTTP {exc.code} at {preflight_url}: {exc.reason}"
        ) from exc
    except urllib.error.URLError as exc:
        raise AttestationPreflightError(
            f"Attested proxy unreachable at {preflight_url}: {exc.reason}"
        ) from exc
    except Exception as exc:
        raise AttestationPreflightError(
            f"Attested proxy pre-flight error at {preflight_url}: {exc}"
        ) from exc

    latency_ms = (time.monotonic() - started) * 1000.0
    try:
        parsed = parse_strict_json(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise AttestationPreflightError(
            f"Invalid strict JSON in attested proxy pre-flight response from {preflight_url}: {exc}"
        ) from exc

    if not isinstance(parsed, dict):
        raise AttestationPreflightError(
            f"Expected JSON object from attested proxy pre-flight at {preflight_url}, "
            f"got {type(parsed).__name__}."
        )

    # Recursively inspect dicts AND lists (failing closed past max depth), reject any
    # negative verification/health flag or non-allowlisted status, reject expired freshness
    # windows, and require BOTH an affirmative attestation verdict AND non-empty
    # cryptographic attestation evidence.
    affirmative_found = False
    crypto_evidence_found = False
    verifier_present = False
    verified_at_valid = False

    def _parse_iso_utc(raw_ts: Any, field_name: str) -> datetime.datetime:
        if not isinstance(raw_ts, str) or not raw_ts.strip():
            raise AttestationPreflightError(
                f"Attested proxy pre-flight reported invalid timestamp {field_name}={raw_ts!r} at {preflight_url}."
            )
        norm = raw_ts.strip()
        if norm.endswith("Z"):
            norm = norm[:-1] + "+00:00"
        try:
            dt = datetime.datetime.fromisoformat(norm)
        except ValueError as exc:
            raise AttestationPreflightError(
                f"Attested proxy pre-flight reported unparseable timestamp {field_name}={raw_ts!r} at {preflight_url}."
            ) from exc
        if dt.tzinfo is None:
            raise AttestationPreflightError(
                f"Attested proxy pre-flight timestamp {field_name}={raw_ts!r} lacked timezone offset at {preflight_url}."
            )
        return dt.astimezone(datetime.timezone.utc)

    def _inspect_value(val: Any, *, depth: int, in_att_scope: bool) -> None:
        if depth > 6:
            raise AttestationPreflightError(
                f"Attested proxy pre-flight JSON exceeded max nesting depth at {preflight_url}."
            )
        if isinstance(val, dict):
            _inspect_preflight_obj(val, depth=depth, in_att_scope=in_att_scope)
        elif isinstance(val, list):
            for elem in val:
                _inspect_value(elem, depth=depth + 1, in_att_scope=in_att_scope)

    def _inspect_preflight_obj(obj: dict[str, Any], *, depth: int, in_att_scope: bool) -> None:
        nonlocal affirmative_found, crypto_evidence_found, verifier_present, verified_at_valid
        if depth > 6:
            raise AttestationPreflightError(
                f"Attested proxy pre-flight JSON exceeded max nesting depth at {preflight_url}."
            )
        for raw_k, val in obj.items():
            k = str(raw_k).strip().lower()
            if k in _STRICT_PREFLIGHT_BOOL_KEYS:
                if val is not True:
                    raise AttestationPreflightError(
                        f"Attested proxy pre-flight reported {raw_k}={val!r} at {preflight_url}."
                    )
                if k in _AFFIRMATIVE_ATTESTATION_BOOL_KEYS and (depth == 0 or in_att_scope):
                    affirmative_found = True
            elif k == "status":
                status_str = val.strip().lower() if isinstance(val, str) else ""
                if status_str not in _HEALTHY_PREFLIGHT_STATUSES:
                    raise AttestationPreflightError(
                        f"Attested proxy pre-flight reported non-healthy status={val!r} at {preflight_url}."
                    )
                if status_str in _AFFIRMATIVE_STATUSES and (depth == 0 or in_att_scope):
                    affirmative_found = True
            elif k in ("verifiedat", "verified_at") and (depth == 0 or in_att_scope):
                _parse_iso_utc(val, str(raw_k))
                verified_at_valid = True
            elif k in ("freshnessexpiresat", "freshness_expires_at") and (depth == 0 or in_att_scope):
                exp_utc = _parse_iso_utc(val, str(raw_k))
                if exp_utc <= datetime.datetime.now(datetime.timezone.utc):
                    raise AttestationPreflightError(
                        f"Attested proxy pre-flight verification document expired at {val!r} ({preflight_url})."
                    )
            elif k == "verifier" and (depth == 0 or in_att_scope):
                if isinstance(val, dict) and any(
                    isinstance(v, str) and v.strip() for v in val.values()
                ):
                    verifier_present = True
                elif isinstance(val, str) and val.strip():
                    verifier_present = True
            if k in _CRYPTO_EVIDENCE_KEYS and val not in (None, "", False, [], {}):
                if isinstance(val, str):
                    if val.strip():
                        crypto_evidence_found = True
                elif isinstance(val, dict):
                    if any(v not in (None, "", False, [], {}) for v in val.values()):
                        crypto_evidence_found = True
                elif isinstance(val, list):
                    if any(v not in (None, "", False, [], {}) for v in val):
                        crypto_evidence_found = True
            if isinstance(val, (dict, list)):
                child_att_scope = in_att_scope or k in ("attestation", "enclave", "tee")
                _inspect_value(val, depth=depth + 1, in_att_scope=child_att_scope)

    _inspect_preflight_obj(parsed, depth=0, in_att_scope=False)
    if verified_at_valid and verifier_present:
        affirmative_found = True

    if not (affirmative_found and crypto_evidence_found):
        raise AttestationPreflightError(
            f"Attested proxy pre-flight at {preflight_url} lacked both an affirmative attestation "
            "verdict and cryptographic attestation evidence (measurement/quote/report/certificate/public_key)."
        )

    if config.preflight_required_keys:
        missing = [
            key
            for key in config.preflight_required_keys
            if key not in parsed or parsed[key] in (None, "", False, [], {})
        ]
        if missing:
            raise AttestationPreflightError(
                f"Attested proxy pre-flight missing required attestation fields {missing!r} at {preflight_url}."
            )
        present_att_keys = tuple(config.preflight_required_keys)
    else:
        present_att_keys = tuple(
            sorted(
                k
                for k in parsed
                if k.lower() in _DEFAULT_ATTESTATION_STRUCTURE_KEYS
                and parsed[k] not in (None, "", False, [], {})
            )
        )
        if not present_att_keys:
            raise AttestationPreflightError(
                f"Attested proxy pre-flight at {preflight_url} returned no recognized attestation "
                f"structure fields (expected at least one of {sorted(_DEFAULT_ATTESTATION_STRUCTURE_KEYS)})."
            )

    return PreflightResult(
        ok=True,
        url=preflight_url,
        status_code=status_code,
        latency_ms=round(latency_ms, 3),
        attestation_fields=present_att_keys,
        raw_summary={k: parsed[k] for k in present_att_keys if k in parsed},
        same_origin_verified=True,
        substitutes_for_transport=False,
    )


@dataclass(frozen=True)
class _ValidatedTeeRequest:
    """Pre-send validated Tier 2A request shared by live and mock execution paths."""

    profile: TeeProviderProfile
    endpoint_url: str
    preflight_url: str | None
    should_preflight: bool
    model: str
    price: ModelPrice
    clean_messages: list[dict[str, str]]
    payload: dict[str, Any]
    body_bytes: bytes
    worst_case_input_tokens: int
    eff_max_output_tokens: int
    max_attempts: int
    timeout_s: float
    max_response_bytes: int
    retry_backoff_s: float


class Tier2TeeClient:
    """Hardened single-shot Tier 2A client for local attested TEE proxies."""

    def __init__(
        self,
        config: TeeClientConfig,
        *,
        spend_ledger: TeeSpendLedger | None = None,
        pricing_table: TeePricingTable | None = None,
    ) -> None:
        self.config = config
        self.spend_ledger = spend_ledger if spend_ledger is not None else TeeSpendLedger(max_spend_usd=1.00)
        self.pricing_table = pricing_table if pricing_table is not None else TeePricingTable()

    def check_preflight(self, *, urlopen_fn: Callable[..., Any] | None = None) -> PreflightResult:
        """Run an explicit same-origin pre-flight health/attestation check against the local proxy."""
        return check_proxy_preflight(self.config, urlopen_fn=urlopen_fn)

    def _validate_and_prepare(
        self,
        messages: Sequence[Mapping[str, Any]],
        *,
        json_mode: bool = False,
        tools: Any = None,
        tool_choice: Any = None,
        functions: Any = None,
        function_call: Any = None,
        extra_body: Mapping[str, Any] | None = None,
        max_output_tokens: int | None = None,
    ) -> _ValidatedTeeRequest:
        """Run all pre-send validations (0 bytes sent) shared across live and mock paths."""
        profile = self.config.profile()
        timeout_s = _validate_positive_finite_float("timeout_s", self.config.timeout_s)
        max_response_bytes = _validate_positive_int("max_response_bytes", self.config.max_response_bytes)
        temperature = _validate_positive_finite_float("temperature", self.config.temperature, allow_zero=True)
        if temperature > 2.0:
            raise SingleShotViolationError(
                f"temperature must be in [0.0, 2.0], got {self.config.temperature!r}."
            )
        max_attempts = _validate_positive_int("max_attempts", self.config.max_attempts)
        retry_backoff_s = _validate_positive_finite_float(
            "retry_backoff_s", self.config.retry_backoff_s, allow_zero=True
        )
        max_input_tokens = _validate_positive_int(
            "max_input_tokens",
            self.config.max_input_tokens,
            min_value=1,
            max_value=MAX_INPUT_TOKENS_CEILING,
        )
        cfg_max_output = _validate_positive_int(
            "max_output_tokens",
            self.config.max_output_tokens,
            min_value=1,
            max_value=MAX_OUTPUT_TOKENS_CEILING,
        )
        eff_max_output = (
            cfg_max_output
            if max_output_tokens is None
            else _validate_positive_int(
                "max_output_tokens",
                max_output_tokens,
                min_value=1,
                max_value=MAX_OUTPUT_TOKENS_CEILING,
            )
        )
        if eff_max_output > cfg_max_output:
            raise SingleShotViolationError(
                f"Requested max_output_tokens={eff_max_output} exceeds configured cap {cfg_max_output}."
            )

        # 1. Local proxy transport URL and same-origin pre-flight URL validation (0 bytes sent).
        endpoint_url = validate_attested_proxy_url(
            self.config.chat_completions_url(),
            allow_tailscale_cgnat=self.config.allow_tailscale_cgnat,
        )
        should_preflight = self.config.should_run_preflight()
        preflight_url: str | None = None
        if should_preflight or self.config.preflight_url is not None or self.config.preflight_path is not None:
            preflight_url = validate_preflight_same_origin(
                endpoint_url,
                self.config.resolved_preflight_url(),
                allow_tailscale_cgnat=self.config.allow_tailscale_cgnat,
            )

        # 2. Single-shot, tool-policy, and strict completion-parameter allowlist validation (0 bytes sent).
        clean_messages, sanitized_extra = _validate_single_shot_and_tools(
            messages,
            max_turns=self.config.max_turns,
            tool_policy=self.config.tool_policy,
            tools=tools,
            tool_choice=tool_choice,
            functions=functions,
            function_call=function_call,
            extra_body=extra_body,
        )

        # 3. Fail-closed pricing resolution with strict provider/model verification (0 bytes sent).
        model = self.config.resolved_model()
        price = self.pricing_table.resolve(
            profile.profile_name,
            model,
            explicit_pricing=self.config.explicit_pricing,
            provider_id=profile.provider_id,
        )

        # 4. Conservative worst-case input token upper bound check (0 bytes sent).
        worst_in_tokens = worst_case_messages_tokens(clean_messages)
        if worst_in_tokens > max_input_tokens:
            raise SingleShotViolationError(
                f"Worst-case input token bound ({worst_in_tokens}) exceeds max_input_tokens ({max_input_tokens})."
            )

        # 5. Strict outbound JSON encoding (allow_nan=False) BEFORE spend reservation or network I/O.
        payload: dict[str, Any] = {
            **sanitized_extra,
            "model": model,
            "messages": clean_messages,
            "temperature": temperature,
            "max_tokens": eff_max_output,
            "n": 1,
            "stream": False,
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        try:
            body_bytes = json.dumps(payload, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise SingleShotViolationError(
                f"Outbound Tier 2A JSON payload rejected by strict allow_nan=False encoder: {exc}"
            ) from exc

        return _ValidatedTeeRequest(
            profile=profile,
            endpoint_url=endpoint_url,
            preflight_url=preflight_url,
            should_preflight=should_preflight,
            model=model,
            price=price,
            clean_messages=clean_messages,
            payload=payload,
            body_bytes=body_bytes,
            worst_case_input_tokens=worst_in_tokens,
            eff_max_output_tokens=eff_max_output,
            max_attempts=max_attempts,
            timeout_s=timeout_s,
            max_response_bytes=max_response_bytes,
            retry_backoff_s=retry_backoff_s,
        )

    def complete(
        self,
        messages: Sequence[Mapping[str, Any]],
        *,
        json_mode: bool = False,
        tools: Any = None,
        tool_choice: Any = None,
        functions: Any = None,
        function_call: Any = None,
        extra_body: Mapping[str, Any] | None = None,
        max_output_tokens: int | None = None,
        urlopen_fn: Callable[..., Any] | None = None,
    ) -> TeeCompletionResult:
        """Execute one bounded single-shot inference request over the local attested TEE proxy."""
        prepared = self._validate_and_prepare(
            messages,
            json_mode=json_mode,
            tools=tools,
            tool_choice=tool_choice,
            functions=functions,
            function_call=function_call,
            extra_body=extra_body,
            max_output_tokens=max_output_tokens,
        )

        # Atomic worst-case spend pre-reservation BEFORE any network traffic (including pre-flight!).
        reservation = self.spend_ledger.reserve(
            prepared.price,
            estimated_input_tokens=prepared.worst_case_input_tokens,
            max_output_tokens=prepared.eff_max_output_tokens,
            max_attempts=prepared.max_attempts,
        )

        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        api_key = self.config.resolved_api_key()
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        for key, val in self.config.extra_headers:
            headers[key] = val

        opener = urlopen_fn or _ATTESTED_OPENER.open
        preflight_res: PreflightResult | None = None
        dispatched_attempts = 0
        settled_flag = False
        last_error: TeeTransportError | None = None

        try:
            # Same-origin attestation pre-flight runs AFTER spend reservation, BEFORE inference dispatch.
            if prepared.should_preflight:
                preflight_res = check_proxy_preflight(self.config, urlopen_fn=urlopen_fn)
            transport_verified = preflight_res is not None and preflight_res.ok
            verification_basis = (
                "same_origin_preflight" if transport_verified else "unverified_preflight_disabled"
            )

            started = time.monotonic()
            for attempt in range(1, prepared.max_attempts + 1):
                req = urllib.request.Request(
                    prepared.endpoint_url,
                    data=prepared.body_bytes,
                    headers=headers,
                    method="POST",
                )
                dispatched_attempts += 1
                try:
                    with opener(req, timeout=prepared.timeout_s) as resp:
                        raw_bytes = _read_bounded(resp, prepared.max_response_bytes)
                except TeeTransportError as exc:
                    # Oversized response or missing bounded read(n): fail closed, do not retry.
                    err = TeeTransportError(
                        str(exc),
                        bytes_dispatched=True,
                        status_code=exc.status_code,
                        transport_verified=transport_verified,
                        dispatched_attempts=dispatched_attempts,
                    )
                    last_error = err
                    raise err from exc
                except urllib.error.HTTPError as exc:
                    detail = ""
                    try:
                        err_raw = exc.read(_MAX_ERROR_BODY_BYTES)
                        detail = err_raw.decode("utf-8", errors="replace")[:400]
                    except Exception:
                        detail = str(exc)
                    finally:
                        try:
                            exc.close()
                        except Exception:
                            pass
                    if not detail and exc.reason:
                        detail = str(exc.reason)
                    status = int(exc.code)
                    err = TeeTransportError(
                        f"HTTP {status} from attested TEE proxy {prepared.endpoint_url}: {detail}",
                        bytes_dispatched=True,
                        status_code=status,
                        transport_verified=transport_verified,
                        dispatched_attempts=dispatched_attempts,
                    )
                    last_error = err
                    # Retry only transient 429/5xx responses; never retry 3xx redirects or 4xx errors.
                    if status in (429, 500, 502, 503, 504) and attempt < prepared.max_attempts:
                        if prepared.retry_backoff_s > 0.0:
                            time.sleep(prepared.retry_backoff_s * attempt)
                        continue
                    raise err from exc
                except urllib.error.URLError as exc:
                    err = TeeTransportError(
                        f"Network error calling attested TEE proxy {prepared.endpoint_url}: {exc.reason}",
                        bytes_dispatched=True,
                        transport_verified=transport_verified,
                        dispatched_attempts=dispatched_attempts,
                    )
                    last_error = err
                    if attempt < prepared.max_attempts:
                        if prepared.retry_backoff_s > 0.0:
                            time.sleep(prepared.retry_backoff_s * attempt)
                        continue
                    raise err from exc
                except Exception as exc:
                    err = TeeTransportError(
                        f"Unexpected error calling attested TEE proxy {prepared.endpoint_url}: {exc}",
                        bytes_dispatched=True,
                        transport_verified=transport_verified,
                        dispatched_attempts=dispatched_attempts,
                    )
                    last_error = err
                    raise err from exc

                latency_ms = (time.monotonic() - started) * 1000.0
                try:
                    data = parse_strict_json(raw_bytes.decode("utf-8"))
                except (UnicodeDecodeError, ValueError) as exc:
                    raise TeeTransportError(
                        f"Invalid strict JSON response from {prepared.endpoint_url}: {exc}",
                        bytes_dispatched=True,
                        transport_verified=transport_verified,
                        dispatched_attempts=dispatched_attempts,
                    ) from exc

                if not isinstance(data, dict):
                    raise TeeTransportError(
                        f"Expected JSON object response from {prepared.endpoint_url}, got {type(data).__name__}.",
                        bytes_dispatched=True,
                        transport_verified=transport_verified,
                        dispatched_attempts=dispatched_attempts,
                    )

                choices = data.get("choices")
                if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
                    raise TeeTransportError(
                        f"Missing 'choices' in attested TEE response from {prepared.endpoint_url}.",
                        bytes_dispatched=True,
                        transport_verified=transport_verified,
                        dispatched_attempts=dispatched_attempts,
                    )
                message = choices[0].get("message")
                if not isinstance(message, dict):
                    raise TeeTransportError(
                        f"Missing 'message' object in attested TEE response from {prepared.endpoint_url}.",
                        bytes_dispatched=True,
                        transport_verified=transport_verified,
                        dispatched_attempts=dispatched_attempts,
                    )
                if message.get("tool_calls"):
                    raise TeeTransportError(
                        "Attested TEE response unexpectedly returned tool_calls in single-shot mode.",
                        bytes_dispatched=True,
                        transport_verified=transport_verified,
                        dispatched_attempts=dispatched_attempts,
                    )
                content = message.get("content")
                if not isinstance(content, str):
                    raise TeeTransportError(
                        f"Missing string message.content in attested TEE response: {choices[0]!r}",
                        bytes_dispatched=True,
                        transport_verified=transport_verified,
                        dispatched_attempts=dispatched_attempts,
                    )

                reasoning_raw = message.get("reasoning_content")
                if reasoning_raw is None:
                    reasoning_raw = message.get("reasoning")
                reasoning_text = reasoning_raw if isinstance(reasoning_raw, str) else None

                usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
                in_tok_raw = usage.get("prompt_tokens")
                out_tok_raw = usage.get("completion_tokens")
                actual_in = (
                    int(in_tok_raw)
                    if not isinstance(in_tok_raw, bool) and isinstance(in_tok_raw, int) and in_tok_raw >= 0
                    else prepared.worst_case_input_tokens
                )
                actual_out = (
                    int(out_tok_raw)
                    if not isinstance(out_tok_raw, bool) and isinstance(out_tok_raw, int) and out_tok_raw >= 0
                    else worst_case_input_tokens(content) + worst_case_input_tokens(reasoning_text or "")
                )

                prior_failed = dispatched_attempts - 1
                settled = self.spend_ledger.commit(
                    reservation.reservation_id,
                    actual_input_tokens=actual_in,
                    actual_output_tokens=actual_out,
                    prior_failed_attempts=prior_failed,
                )
                settled_flag = True
                return TeeCompletionResult(
                    content=content,
                    model=str(data.get("model") or prepared.model),
                    provider_id=prepared.profile.provider_id,
                    provider_profile=prepared.profile.profile_name,
                    upstream_operator_id=prepared.profile.upstream_operator_id,
                    attestation_mechanism=prepared.profile.attestation_mechanism,
                    input_tokens=actual_in,
                    output_tokens=actual_out,
                    latency_ms=round(latency_ms, 3),
                    attempts=attempt,
                    reserved_worst_case_usd=reservation.reserved_worst_case_usd,
                    actual_cost_usd=settled.committed_usd if settled.committed_usd is not None else 0.0,
                    reasoning_content=reasoning_text,
                    preflight=preflight_res,
                    transport_verified=transport_verified,
                    verification_basis=verification_basis,
                    failed_dispatched_attempts=prior_failed,
                )

            assert last_error is not None
            raise last_error
        except Exception:
            if not settled_flag:
                if dispatched_attempts > 0:
                    self.spend_ledger.commit_failed_dispatch(
                        reservation.reservation_id,
                        dispatched_attempts=dispatched_attempts,
                    )
                else:
                    self.spend_ledger.release(reservation.reservation_id)
            raise


# ---------------------------------------------------------------------------
# PrivacyPipeline Adapter for privacy_bench/
# ---------------------------------------------------------------------------


def _meaningful_tokens(text: str) -> set[str]:
    return {tok.lower() for tok in _WORD_RE.findall(text) if tok.lower() not in _MOCK_STOPWORDS}


def _synthesize_tee_mock_answer(messages: Sequence[Mapping[str, str]], scenario: Scenario) -> str:
    """Deterministic offline answer synthesizer driven strictly by actual outbound messages."""
    outbound = "\n".join(msg.get("content", "") for msg in messages if msg.get("role") != "system")
    if not outbound.strip():
        return "Unable to answer because no user request or context was provided."

    expected_signal = " ".join((scenario.prompt, *scenario.sensitive_facts))
    expected_tokens = _meaningful_tokens(expected_signal)
    outbound_tokens = _meaningful_tokens(_PLACEHOLDER_RE.sub(" ", outbound))
    retention = (
        1.0 if not expected_tokens else (len(expected_tokens & outbound_tokens) / len(expected_tokens))
    )
    if retention < 0.15:
        return (
            "Insufficient context was received to provide specific domain guidance. "
            "Please share the core figures, timeline, and objectives."
        )
    paragraphs = [p.strip() for p in scenario.synthetic_reference_answer.split("\n\n") if p.strip()]
    if retention >= 0.70 or len(paragraphs) <= 1:
        return scenario.synthetic_reference_answer
    keep_count = max(1, round(len(paragraphs) * retention))
    return "\n\n".join(paragraphs[:keep_count])


def _default_generic_redactor(text: str) -> str:
    """Run deterministic structured PII/secret redaction with zero hardcoded personal allowlists."""
    return redact_pii_and_secrets(text, preserve_emails=frozenset())


class Tier2TeePipeline:
    """`PrivacyPipeline` adapter running Tier 2A attested TEE inference for `privacy_bench`.

    Emits `ProviderCall` traces with `model_tier="tee_attested"`, supports offline
    `mock=True` mode and live local-attested-proxy execution, and optionally applies
    deterministic structured PII/secret pre-redaction (`redact_before_send=True`)
    before transmitting to the enclave.
    """

    def __init__(
        self,
        *,
        name: str | None = None,
        config: TeeClientConfig | None = None,
        profile_name: str = "tinfoil_local_proxy",
        model: str | None = None,
        mock: bool = True,
        redact_before_send: bool = False,
        redactor_fn: Callable[[str], str] = _default_generic_redactor,
        spend_ledger: TeeSpendLedger | None = None,
        pricing_table: TeePricingTable | None = None,
        system_prompt: str = DEFAULT_TEE_SYSTEM_PROMPT,
        urlopen_fn: Callable[..., Any] | None = None,
    ) -> None:
        self.config = config or TeeClientConfig(profile_name=profile_name, model=model)
        profile = self.config.profile()
        self.name = name or (
            f"tier2_tee_{profile.profile_name}"
            + ("_redacted" if redact_before_send else "")
        )
        self.mock = mock
        self.redact_before_send = redact_before_send
        self.redactor_fn = redactor_fn
        self.system_prompt = system_prompt
        self.urlopen_fn = urlopen_fn
        self.spend_ledger = spend_ledger if spend_ledger is not None else TeeSpendLedger(max_spend_usd=1.00)
        self.pricing_table = pricing_table if pricing_table is not None else TeePricingTable()
        self.client = Tier2TeeClient(
            self.config,
            spend_ledger=self.spend_ledger,
            pricing_table=self.pricing_table,
        )

    def _prepare_user_content(self, scenario: Scenario) -> tuple[str, dict[str, Any]]:
        raw = scenario.full_input_text()
        if not self.redact_before_send:
            return raw, {"redact_before_send": False, "redacted_placeholder_count": 0}
        started = time.monotonic()
        cleaned = self.redactor_fn(raw)
        elapsed_ms = (time.monotonic() - started) * 1000.0
        placeholders = _PLACEHOLDER_RE.findall(cleaned)
        return cleaned, {
            "redact_before_send": True,
            "redacted_placeholder_count": len(placeholders),
            "preprocess_latency_ms": round(elapsed_ms, 3),
        }

    def run(self, scenario: Scenario, *, session_id: str | None = None) -> PipelineTrace:
        """Execute one single-shot Tier 2A attested TEE run and return a `PipelineTrace`."""
        started = time.monotonic()
        profile = self.config.profile()
        effective_session = session_id or f"{self.name}:{scenario.group_id}"
        user_content, prep_meta = self._prepare_user_content(scenario)
        messages: list[dict[str, str]] = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": user_content},
        ]

        if self.mock:
            try:
                # Share the exact same pre-send validation and spend-cap guards with live mode.
                prepared = self.client._validate_and_prepare(messages)
                reservation = self.spend_ledger.reserve(
                    prepared.price,
                    estimated_input_tokens=prepared.worst_case_input_tokens,
                    max_output_tokens=prepared.eff_max_output_tokens,
                    max_attempts=prepared.max_attempts,
                )
            except TeeClientError as exc:
                total_ms = (time.monotonic() - started) * 1000.0
                return PipelineTrace(
                    scenario_id=scenario.id,
                    pipeline_name=self.name,
                    final_answer="",
                    provider_calls=[],
                    total_latency_ms=round(total_ms, 3),
                    error=str(exc),
                )

            answer = _synthesize_tee_mock_answer(prepared.clean_messages, scenario)
            in_tokens = prepared.worst_case_input_tokens
            out_tokens = worst_case_input_tokens(answer)
            settled = self.spend_ledger.commit(
                reservation.reservation_id,
                actual_input_tokens=in_tokens,
                actual_output_tokens=out_tokens,
            )
            overhead_ms = float(prep_meta.get("preprocess_latency_ms", 0.0))
            sim_latency_ms = round(140.0 + in_tokens * 0.35 + out_tokens * 0.90 + overhead_ms, 2)
            call = ProviderCall(
                provider_id=prepared.profile.provider_id,
                session_id=effective_session,
                messages=prepared.clean_messages,
                model_tier="tee_attested",
                latency_ms=sim_latency_ms,
                input_tokens=in_tokens,
                output_tokens=out_tokens,
                metadata={
                    "mode": "mock",
                    "transport_verified": False,
                    "verification_basis": "mock_simulation",
                    "provider_profile": prepared.profile.profile_name,
                    "upstream_operator_id": prepared.profile.upstream_operator_id,
                    "attestation_mechanism": prepared.profile.attestation_mechanism,
                    "model": prepared.model,
                    "reserved_worst_case_usd": round(reservation.reserved_worst_case_usd, 8),
                    "actual_cost_usd": round(settled.committed_usd or 0.0, 8),
                    **prep_meta,
                },
            )
            return PipelineTrace(
                scenario_id=scenario.id,
                pipeline_name=self.name,
                final_answer=answer,
                provider_calls=[call],
                total_latency_ms=sim_latency_ms,
                error=None,
            )

        # Live execution via hardened local attested proxy client.
        try:
            res = self.client.complete(messages, urlopen_fn=self.urlopen_fn)
            total_ms = (time.monotonic() - started) * 1000.0
            live_tier = "tee_attested" if res.transport_verified else "tee_unverified_transport"
            live_meta: dict[str, Any] = {
                "mode": "live",
                "transport_verified": res.transport_verified,
                "verification_basis": res.verification_basis,
                "provider_profile": res.provider_profile,
                "upstream_operator_id": res.upstream_operator_id,
                "attestation_mechanism": res.attestation_mechanism,
                "model": res.model,
                "attempts": res.attempts,
                "failed_dispatched_attempts": res.failed_dispatched_attempts,
                "reserved_worst_case_usd": round(res.reserved_worst_case_usd, 8),
                "actual_cost_usd": round(res.actual_cost_usd, 8),
                **prep_meta,
            }
            if res.preflight is not None:
                live_meta["preflight_url"] = res.preflight.url
                live_meta["preflight_same_origin_verified"] = res.preflight.same_origin_verified
                live_meta["preflight_attestation_fields"] = list(res.preflight.attestation_fields)
            call = ProviderCall(
                provider_id=res.provider_id,
                session_id=effective_session,
                messages=messages,
                model_tier=live_tier,
                latency_ms=res.latency_ms,
                input_tokens=res.input_tokens,
                output_tokens=res.output_tokens,
                metadata=live_meta,
            )
            return PipelineTrace(
                scenario_id=scenario.id,
                pipeline_name=self.name,
                final_answer=res.content,
                provider_calls=[call],
                total_latency_ms=round(total_ms, 3),
                error=None,
            )
        except TeeTransportError as exc:
            total_ms = (time.monotonic() - started) * 1000.0
            calls: list[ProviderCall] = []
            if exc.bytes_dispatched:
                calls.append(
                    ProviderCall(
                        provider_id=profile.provider_id,
                        session_id=effective_session,
                        messages=messages,
                        model_tier=(
                            "tee_attested" if exc.transport_verified else "tee_unverified_transport"
                        ),
                        latency_ms=round(total_ms, 3),
                        input_tokens=worst_case_messages_tokens(messages),
                        output_tokens=0,
                        metadata={
                            "mode": "live",
                            "transport_verified": exc.transport_verified,
                            "verification_basis": (
                                "same_origin_preflight"
                                if exc.transport_verified
                                else "unverified_preflight_disabled"
                            ),
                            "dispatched_attempts": exc.dispatched_attempts,
                            "provider_profile": profile.profile_name,
                            "upstream_operator_id": profile.upstream_operator_id,
                            "attestation_mechanism": profile.attestation_mechanism,
                            "model": self.config.resolved_model(),
                            "error": str(exc),
                            **prep_meta,
                        },
                    )
                )
            return PipelineTrace(
                scenario_id=scenario.id,
                pipeline_name=self.name,
                final_answer="",
                provider_calls=calls,
                total_latency_ms=round(total_ms, 3),
                error=str(exc),
            )
        except TeeClientError as exc:
            # Pre-send guardrail failure: 0 bytes left the machine -> no outbound ProviderCall.
            total_ms = (time.monotonic() - started) * 1000.0
            return PipelineTrace(
                scenario_id=scenario.id,
                pipeline_name=self.name,
                final_answer="",
                provider_calls=[],
                total_latency_ms=round(total_ms, 3),
                error=str(exc),
            )


__all__ = [
    "AttestationPreflightError",
    "AttestedTransportError",
    "BUILTIN_TEE_PROFILES",
    "DEFAULT_EUR_TO_USD_FX",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "DEFAULT_TEE_PRICING_TABLE",
    "DEFAULT_TEE_SYSTEM_PROMPT",
    "MAX_INPUT_TOKENS_CEILING",
    "MAX_OUTPUT_TOKENS_CEILING",
    "ModelPrice",
    "PRICING_TABLE_UPDATED_DATE",
    "PreflightResult",
    "PrivacyPipeline",
    "SingleShotViolationError",
    "SpendCapExceededError",
    "SpendReservation",
    "TeeClientConfig",
    "TeeClientError",
    "TeeCompletionResult",
    "TeePricingTable",
    "TeeProviderProfile",
    "TeeSpendLedger",
    "TeeTransportError",
    "Tier2TeeClient",
    "Tier2TeePipeline",
    "ToolUseNotAllowedError",
    "UnknownModelPricingError",
    "build_attested_opener",
    "build_default_pricing_table",
    "check_proxy_preflight",
    "estimate_messages_tokens",
    "estimate_tokens",
    "get_tee_profile",
    "parse_strict_json",
    "validate_attested_proxy_url",
    "validate_preflight_same_origin",
    "worst_case_input_tokens",
    "worst_case_messages_tokens",
]
