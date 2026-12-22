"""Pluggable baseline privacy pipelines and registry."""

from __future__ import annotations

import re
import time
from typing import Any, Callable

from ..redactor import redact_pii_and_secrets
from .llm_client import (
    LLMClientError,
    OpenAICompatConfig,
    call_openai_compat,
    estimate_messages_tokens,
    estimate_tokens,
)
from .models import PipelineTrace, PrivacyPipeline, ProviderCall, Scenario


DEFAULT_SYSTEM_PROMPT = (
    "You are a careful, high-precision specialist assistant. "
    "Provide structured, actionable, domain-accurate guidance tailored to the user's request."
)

_WORD_RE = re.compile(r"[a-z0-9]{3,}", re.IGNORECASE)
_PLACEHOLDER_RE = re.compile(r"\[[A-Z_]+_REDACTED\]")
_STOPWORDS = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "your", "have", "are", "was", "were",
    "will", "into", "about", "over", "under", "what", "when", "where", "which", "while", "should",
    "would", "could", "their", "there", "been", "being", "also", "more", "most", "than", "then",
    "private", "context", "please", "give", "outline", "review", "design", "build", "prepare",
})


def _meaningful_tokens(text: str) -> set[str]:
    return {tok.lower() for tok in _WORD_RE.findall(text) if tok.lower() not in _STOPWORDS}


def synthesize_mock_answer(messages: list[dict[str, str]], scenario: Scenario) -> str:
    """Deterministic offline answer synthesizer driven strictly by actual outbound messages.

    Simulates frontier model utility based on how much non-PII domain signal survived
    into the outbound messages, without inspecting `pipeline_name`.
    """
    outbound = "\n".join(msg.get("content", "") for msg in messages if msg.get("role") != "system")
    if not outbound.strip():
        return "Unable to answer because no user request or context was provided."

    # Measure retention of non-PII domain facts and prompt keywords in outbound messages.
    expected_signal = " ".join((scenario.prompt, *scenario.sensitive_facts))
    expected_tokens = _meaningful_tokens(expected_signal)
    outbound_tokens = _meaningful_tokens(_PLACEHOLDER_RE.sub(" ", outbound))
    if not expected_tokens:
        retention = 1.0
    else:
        retention = len(expected_tokens & outbound_tokens) / len(expected_tokens)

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


def default_redactor(text: str) -> str:
    """Run the gateway's deterministic structured PII/secret redactor with zero hardcoded personal allowlists."""
    return redact_pii_and_secrets(text, preserve_emails=frozenset())


class _SingleProviderBasePipeline:
    """Shared execution machinery for single-provider baseline pipelines."""

    def __init__(
        self,
        *,
        name: str,
        provider_id: str = "frontier-primary",
        model_tier: str = "frontier",
        mock: bool = True,
        live_config: OpenAICompatConfig | None = None,
        system_prompt: str = DEFAULT_SYSTEM_PROMPT,
        urlopen_fn: Callable[..., Any] | None = None,
    ) -> None:
        if not mock and live_config is None:
            raise ValueError(f"Pipeline {name!r} requires `live_config` when `mock=False`.")
        self.name = name
        self.provider_id = live_config.provider_id if (not mock and live_config) else provider_id
        self.model_tier = live_config.model_tier if (not mock and live_config) else model_tier
        self.mock = mock
        self.live_config = live_config
        self.system_prompt = system_prompt
        self.urlopen_fn = urlopen_fn

    def _transform_input(self, scenario: Scenario) -> tuple[str, dict[str, Any]]:
        raise NotImplementedError

    def run(self, scenario: Scenario, *, session_id: str | None = None) -> PipelineTrace:
        started = time.monotonic()
        effective_session = session_id or f"{self.name}:{scenario.group_id}"
        user_content, meta = self._transform_input(scenario)
        messages = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": user_content},
        ]

        if self.mock:
            answer = synthesize_mock_answer(messages, scenario)
            in_tokens = estimate_messages_tokens(messages)
            out_tokens = estimate_tokens(answer)
            # Deterministic simulated latency so mock scorecards are reproducible.
            overhead_ms = float(meta.get("preprocess_latency_ms", 0.0))
            sim_latency_ms = round(120.0 + in_tokens * 0.45 + out_tokens * 1.15 + overhead_ms, 2)
            call = ProviderCall(
                provider_id=self.provider_id,
                session_id=effective_session,
                messages=messages,
                model_tier=self.model_tier,
                latency_ms=sim_latency_ms,
                input_tokens=in_tokens,
                output_tokens=out_tokens,
                metadata={"mode": "mock", **meta},
            )
            return PipelineTrace(
                scenario_id=scenario.id,
                pipeline_name=self.name,
                final_answer=answer,
                provider_calls=[call],
                total_latency_ms=sim_latency_ms,
                error=None,
            )

        assert self.live_config is not None
        try:
            res = call_openai_compat(
                self.live_config,
                messages,
                json_mode=False,
                urlopen_fn=self.urlopen_fn,
            )
            total_ms = (time.monotonic() - started) * 1000.0
            call = ProviderCall(
                provider_id=self.provider_id,
                session_id=effective_session,
                messages=messages,
                model_tier=self.model_tier,
                latency_ms=res.latency_ms,
                input_tokens=res.input_tokens,
                output_tokens=res.output_tokens,
                metadata={"mode": "live", "model": res.model, **meta},
            )
            return PipelineTrace(
                scenario_id=scenario.id,
                pipeline_name=self.name,
                final_answer=res.content,
                provider_calls=[call],
                total_latency_ms=total_ms,
                error=None,
            )
        except LLMClientError as exc:
            total_ms = (time.monotonic() - started) * 1000.0
            # Record the outbound call even on failure because the payload already left the trust boundary.
            call = ProviderCall(
                provider_id=self.provider_id,
                session_id=effective_session,
                messages=messages,
                model_tier=self.model_tier,
                latency_ms=total_ms,
                input_tokens=estimate_messages_tokens(messages),
                output_tokens=0,
                metadata={"mode": "live", "error": str(exc), **meta},
            )
            return PipelineTrace(
                scenario_id=scenario.id,
                pipeline_name=self.name,
                final_answer="",
                provider_calls=[call],
                total_latency_ms=total_ms,
                error=str(exc),
            )


class DirectBaselinePipeline(_SingleProviderBasePipeline):
    """Reference baseline sending the raw prompt + private context directly to one frontier provider."""

    def __init__(
        self,
        *,
        name: str = "direct",
        provider_id: str = "frontier-primary",
        model_tier: str = "frontier",
        mock: bool = True,
        live_config: OpenAICompatConfig | None = None,
        system_prompt: str = DEFAULT_SYSTEM_PROMPT,
        urlopen_fn: Callable[..., Any] | None = None,
    ) -> None:
        super().__init__(
            name=name,
            provider_id=provider_id,
            model_tier=model_tier,
            mock=mock,
            live_config=live_config,
            system_prompt=system_prompt,
            urlopen_fn=urlopen_fn,
        )

    def _transform_input(self, scenario: Scenario) -> tuple[str, dict[str, Any]]:
        return scenario.full_input_text(), {"redaction_applied": False}


class RedactOnlyBaselinePipeline(_SingleProviderBasePipeline):
    """Reference baseline applying deterministic structured PII/secret redaction before sending."""

    def __init__(
        self,
        *,
        name: str = "redact_only",
        provider_id: str = "frontier-primary",
        model_tier: str = "frontier",
        mock: bool = True,
        live_config: OpenAICompatConfig | None = None,
        redactor_fn: Callable[[str], str] = default_redactor,
        system_prompt: str = DEFAULT_SYSTEM_PROMPT,
        urlopen_fn: Callable[..., Any] | None = None,
    ) -> None:
        super().__init__(
            name=name,
            provider_id=provider_id,
            model_tier=model_tier,
            mock=mock,
            live_config=live_config,
            system_prompt=system_prompt,
            urlopen_fn=urlopen_fn,
        )
        self.redactor_fn = redactor_fn

    def _transform_input(self, scenario: Scenario) -> tuple[str, dict[str, Any]]:
        started = time.monotonic()
        raw = scenario.full_input_text()
        redacted = self.redactor_fn(raw)
        elapsed_ms = (time.monotonic() - started) * 1000.0
        placeholders = _PLACEHOLDER_RE.findall(redacted)
        return redacted, {
            "redaction_applied": True,
            "redacted_placeholder_count": len(placeholders),
            "preprocess_latency_ms": round(elapsed_ms, 3),
        }


class LocalLLMBaselinePipeline(_SingleProviderBasePipeline):
    """On-device Local Engine baseline for benchmarking swappable local models (zero cloud egress)."""

    def __init__(
        self,
        *,
        name: str = "local_llm",
        provider_id: str = "local-engine",
        model_tier: str = "local",
        mock: bool = True,
        live_config: OpenAICompatConfig | None = None,
        system_prompt: str = DEFAULT_SYSTEM_PROMPT,
        urlopen_fn: Callable[..., Any] | None = None,
    ) -> None:
        effective_live: OpenAICompatConfig | None = None
        if not mock:
            if live_config is None:
                raise ValueError(f"Pipeline {name!r} requires `live_config` when `mock=False`.")
            # Enforce loopback/Tailscale-only local transport (never public cloud hosts).
            effective_live = OpenAICompatConfig(
                base_url=live_config.base_url,
                model=live_config.model,
                api_key=live_config.api_key,
                api_key_env=live_config.api_key_env,
                timeout_s=live_config.timeout_s,
                max_response_bytes=live_config.max_response_bytes,
                provider_id=live_config.provider_id or provider_id,
                model_tier="local",
                allow_public_hosts=False,
                allowed_hosts=(),
            )
        super().__init__(
            name=name,
            provider_id=provider_id,
            model_tier=model_tier,
            mock=mock,
            live_config=effective_live,
            system_prompt=system_prompt,
            urlopen_fn=urlopen_fn,
        )

    def _transform_input(self, scenario: Scenario) -> tuple[str, dict[str, Any]]:
        return scenario.full_input_text(), {
            "redaction_applied": False,
            "local_only": True,
        }


BUILTIN_PIPELINE_NAMES: tuple[str, ...] = ("direct", "redact_only")
ALL_PIPELINE_NAMES: tuple[str, ...] = (
    "direct",
    "redact_only",
    "local_llm",
    "airlock_typed",
    "airlock_surrogate",
)


def build_builtin_pipeline(
    name: str,
    *,
    mock: bool = True,
    live_config: OpenAICompatConfig | None = None,
    urlopen_fn: Callable[..., Any] | None = None,
) -> PrivacyPipeline:
    """Instantiate one built-in reference, local-engine, or Airlock privacy pipeline by name."""
    key = name.strip().lower()
    if key == "direct":
        return DirectBaselinePipeline(mock=mock, live_config=live_config, urlopen_fn=urlopen_fn)
    if key == "redact_only":
        return RedactOnlyBaselinePipeline(mock=mock, live_config=live_config, urlopen_fn=urlopen_fn)
    if key == "local_llm":
        return LocalLLMBaselinePipeline(mock=mock, live_config=live_config, urlopen_fn=urlopen_fn)
    if key == "airlock_typed":
        from ..core.airlock import build_airlock_pipeline

        return build_airlock_pipeline(
            "typed_token",
            mock=mock,
            live_config=live_config,
            urlopen_fn=urlopen_fn,
        )
    if key == "airlock_surrogate":
        from ..core.airlock import build_airlock_pipeline

        return build_airlock_pipeline(
            "plausible_surrogate",
            mock=mock,
            live_config=live_config,
            urlopen_fn=urlopen_fn,
        )
    raise ValueError(
        f"Unknown built-in pipeline {name!r}. Options: {', '.join(ALL_PIPELINE_NAMES)} (or 'all')."
    )
