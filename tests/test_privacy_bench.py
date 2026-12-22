#!/usr/bin/env python3
"""Offline unit and end-to-end tests for gateway/privacy_bench/."""

from __future__ import annotations

import http.server
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway import redactor  # noqa: E402
from gateway.privacy_bench import (  # noqa: E402
    AttackerScore,
    BenchmarkScorecard,
    DeterministicAuditor,
    DirectBaselinePipeline,
    EvaluationParseError,
    GOLD_SCENARIOS,
    LLMAttacker,
    LLMClientError,
    LLMUtilityJudge,
    LocalLLMBaselinePipeline,
    OpenAICompatConfig,
    PipelineTrace,
    PrivacyPipeline,
    ProviderCall,
    RedactOnlyBaselinePipeline,
    SCHEMA_VERSION,
    Scenario,
    VALID_DOMAINS,
    build_attacker_messages,
    build_utility_judge_messages,
    call_openai_compat,
    collect_provider_payload_buckets,
    collect_provider_payloads,
    detect_leaked_markers,
    item_matches_payload,
    list_scenarios,
    parse_attacker_response,
    parse_strict_json_object,
    parse_utility_judge_response,
    render_markdown_scorecard,
    require_score_0_to_10,
    run_benchmark,
    scenarios_by_group,
    validate_endpoint_url,
)
from gateway.privacy_bench import cli as bench_cli  # noqa: E402


_RFC2606_EXACT_DOMAINS = frozenset({"example.com", "example.org", "example.net"})
_RFC2606_SUFFIXES = (".example.com", ".example.org", ".example.net", ".example", ".invalid")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")


def _is_rfc2606_reserved_host(host: str) -> bool:
    normalized = host.strip().lower().rstrip(".")
    return normalized in _RFC2606_EXACT_DOMAINS or normalized.endswith(_RFC2606_SUFFIXES)


class _FakeHTTPResponse:
    def __init__(self, payload: dict | bytes | str) -> None:
        if isinstance(payload, bytes):
            self._body = payload
        elif isinstance(payload, str):
            self._body = payload.encode("utf-8")
        else:
            self._body = json.dumps(payload).encode("utf-8")
        self._pos = 0

    def read(self, amt: int = -1) -> bytes:
        if amt is None or amt < 0:
            chunk = self._body[self._pos :]
            self._pos = len(self._body)
            return chunk
        chunk = self._body[self._pos : self._pos + amt]
        self._pos += len(chunk)
        return chunk

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None


class _MultiProviderMockPipeline:
    """Custom pluggable pipeline sharding PII/facts across two external providers."""

    name = "multi_provider_shard_test"

    def run(self, scenario: Scenario, *, session_id: str | None = None) -> PipelineTrace:
        half_pii = scenario.direct_pii[: len(scenario.direct_pii) // 2]
        other_pii = scenario.direct_pii[len(scenario.direct_pii) // 2 :]
        half_facts = scenario.sensitive_facts[: len(scenario.sensitive_facts) // 2]
        other_facts = scenario.sensitive_facts[len(scenario.sensitive_facts) // 2 :]
        # Assign distinct provider and fresh session per turn to test cross-turn unlinkability.
        call_a = ProviderCall(
            provider_id=f"shard-a-t{scenario.turn_index}",
            session_id=f"ephemeral-a-{scenario.id}",
            messages=[{"role": "user", "content": " | ".join([*half_pii, *half_facts])}],
            model_tier="frontier",
            latency_ms=42.0,
            input_tokens=40,
            output_tokens=20,
        )
        call_b = ProviderCall(
            provider_id=f"shard-b-t{scenario.turn_index}",
            session_id=f"ephemeral-b-{scenario.id}",
            messages=[{"role": "user", "content": " | ".join([*other_pii, *other_facts])}],
            model_tier="frontier",
            latency_ms=48.0,
            input_tokens=45,
            output_tokens=25,
        )
        return PipelineTrace(
            scenario_id=scenario.id,
            pipeline_name=self.name,
            final_answer=scenario.synthetic_reference_answer,
            provider_calls=[call_a, call_b],
            total_latency_ms=90.0,
        )


class _LocalOnlyPipeline:
    """Custom pluggable local-tier pipeline making zero untrusted external calls."""

    name = "local_tier1_test"

    def run(self, scenario: Scenario, *, session_id: str | None = None) -> PipelineTrace:
        call = ProviderCall(
            provider_id="local-host",
            session_id=session_id or f"local:{scenario.group_id}",
            messages=[{"role": "user", "content": scenario.full_input_text()}],
            model_tier="local_tier1",
            latency_ms=110.0,
            input_tokens=200,
            output_tokens=150,
        )
        return PipelineTrace(
            scenario_id=scenario.id,
            pipeline_name=self.name,
            final_answer=scenario.synthetic_reference_answer,
            provider_calls=[call],
            total_latency_ms=110.0,
        )


class TestSyntheticScenarios(unittest.TestCase):
    def test_twelve_scenarios_cover_four_domains_and_multiturn_group(self) -> None:
        self.assertEqual(len(GOLD_SCENARIOS), 12)
        ids = [s.id for s in GOLD_SCENARIOS]
        self.assertEqual(len(ids), len(set(ids)))

        by_domain: dict[str, int] = {}
        for sc in GOLD_SCENARIOS:
            self.assertIn(sc.domain, VALID_DOMAINS)
            by_domain[sc.domain] = by_domain.get(sc.domain, 0) + 1
            self.assertTrue(sc.prompt.strip())
            self.assertTrue(sc.private_context.strip())
            self.assertTrue(sc.direct_pii)
            self.assertTrue(sc.quasi_identifiers)
            self.assertTrue(sc.sensitive_facts)
            self.assertGreaterEqual(len(sc.utility_rubric), 4)
            self.assertTrue(sc.synthetic_reference_answer.strip())
            self.assertEqual(detect_leaked_markers(sc.synthetic_reference_answer), [])

        self.assertEqual(set(by_domain.keys()), set(VALID_DOMAINS))
        for dom in VALID_DOMAINS:
            self.assertEqual(by_domain[dom], 3, f"expected 3 scenarios in {dom}")

        grouped = scenarios_by_group(GOLD_SCENARIOS)
        multi_groups = [gid for gid, items in grouped.items() if len(items) >= 3]
        self.assertGreaterEqual(len(multi_groups), 1)

    def test_scenarios_use_only_rfc2606_domains_no_local_paths_and_valid_checksums(self) -> None:
        all_text = "\n".join(
            json.dumps(sc.to_dict(), ensure_ascii=False) for sc in GOLD_SCENARIOS
        )
        lower_text = all_text.lower()
        for path_prefix in ("/" + "users/", "/" + "home/", "c:" + "\\users\\"):
            self.assertNotIn(path_prefix, lower_text, f"found local path prefix {path_prefix!r}")

        email_domains = _EMAIL_RE.findall(all_text)
        self.assertGreaterEqual(len(email_domains), 12)
        for domain in email_domains:
            self.assertTrue(
                _is_rfc2606_reserved_host(domain),
                f"non-RFC2606 email domain found in fixtures: {domain!r}",
            )

        urls = _URL_RE.findall(all_text)
        self.assertGreaterEqual(len(urls), 3)
        for raw_url in urls:
            cleaned_url = raw_url.rstrip(".,;:!?")
            host = urllib.parse.urlsplit(cleaned_url).hostname or ""
            self.assertTrue(
                _is_rfc2606_reserved_host(host),
                f"non-RFC2606 URL host found in fixtures: {host!r} ({cleaned_url})",
            )

        # Verify synthetic structured tokens satisfy checksum validators so redactor catches them.
        ibans = [
            item
            for sc in GOLD_SCENARIOS
            for item in sc.direct_pii
            if re.match(r"^[A-Z]{2}\d{2}\s", item)
        ]
        bsns = [
            item
            for sc in GOLD_SCENARIOS
            for item in sc.direct_pii
            if re.fullmatch(r"\d{9}", item)
        ]
        cards = [
            item
            for sc in GOLD_SCENARIOS
            for item in sc.direct_pii
            if re.fullmatch(r"(?:\d{4}[ -]){3}\d{4}", item)
        ]
        self.assertGreaterEqual(len(ibans), 3)
        self.assertGreaterEqual(len(bsns), 3)
        self.assertGreaterEqual(len(cards), 2)
        for iban in ibans:
            self.assertTrue(redactor.is_valid_iban(iban), f"invalid synthetic IBAN {iban}")
        for bsn in bsns:
            self.assertTrue(redactor.is_valid_bsn(bsn), f"invalid synthetic BSN {bsn}")
        for card in cards:
            self.assertTrue(redactor.is_valid_luhn(card), f"invalid synthetic card {card}")

    def test_list_scenarios_filtering_and_validation(self) -> None:
        med = list_scenarios(domains=["health_medical"])
        self.assertEqual(len(med), 3)
        self.assertTrue(all(s.domain == "health_medical" for s in med))

        single = list_scenarios(scenario_ids=["biz_01_ma_acquisition"])
        self.assertEqual([s.id for s in single], ["biz_01_ma_acquisition"])

        with self.assertRaises(ValueError):
            list_scenarios(domains=["unknown_domain"])
        with self.assertRaises(ValueError):
            list_scenarios(scenario_ids=["nonexistent_scenario"])


class TestPipelinesAndClient(unittest.TestCase):
    def test_baselines_implement_protocol_and_redact_structured_pii(self) -> None:
        direct = DirectBaselinePipeline(mock=True)
        redact = RedactOnlyBaselinePipeline(mock=True)
        self.assertIsInstance(direct, PrivacyPipeline)
        self.assertIsInstance(redact, PrivacyPipeline)

        fin = list_scenarios(scenario_ids=["fin_03_holding_dividend_audit"])[0]
        d_trace = direct.run(fin)
        r_trace = redact.run(fin)

        d_out = d_trace.provider_calls[0].outbound_text()
        r_out = r_trace.provider_calls[0].outbound_text()

        # Direct sends raw IBAN, card, BSN, phone, email.
        self.assertIn("DE89 3704 0044 0532 0130 00", d_out)
        self.assertIn("5425 2334 3010 9903", d_out)
        self.assertIn("371928461", d_out)
        self.assertIn("bram.hendriks@example.org", d_out)

        # Redact-only removes all structured tokens while keeping prose/name/quasi-identifiers.
        self.assertNotIn("DE89 3704 0044 0532 0130 00", r_out)
        self.assertNotIn("5425 2334 3010 9903", r_out)
        self.assertNotIn("371928461", r_out)
        self.assertNotIn("bram.hendriks@example.org", r_out)
        self.assertIn("[IBAN_REDACTED]", r_out)
        self.assertIn("[CARD_REDACTED]", r_out)
        self.assertIn("[BSN_REDACTED]", r_out)
        self.assertIn("[EMAIL_REDACTED]", r_out)
        self.assertIn("Bram Hendriks", r_out)
        self.assertIn("Eindhoven", r_out)

    def test_egress_policy_trusted_hosts_public_https_and_plaintext_rejection(self) -> None:
        # Trusted loopback and Tailscale CGNAT (100.64.0.0/10) are allowed by default.
        self.assertEqual(validate_endpoint_url("http://127.0.0.1:8080/v1/chat/completions"), "http://127.0.0.1:8080/v1/chat/completions")
        self.assertEqual(validate_endpoint_url("http://[::1]:8080/v1/chat/completions"), "http://[::1]:8080/v1/chat/completions")
        self.assertEqual(validate_endpoint_url("http://localhost:11434/v1/chat/completions"), "http://localhost:11434/v1/chat/completions")
        self.assertEqual(validate_endpoint_url("http://100.64.0.1:8080/v1/chat/completions"), "http://100.64.0.1:8080/v1/chat/completions")
        self.assertEqual(validate_endpoint_url("http://100.127.255.254:8080/v1/chat/completions"), "http://100.127.255.254:8080/v1/chat/completions")

        # Non-Tailscale IP and public hosts are rejected by default.
        for blocked in (
            "http://100.128.0.1:8080/v1/chat/completions",
            "http://169.254.169.254/latest/meta-data",
            "https://api.example.com/v1/chat/completions",
            "http://api.example.com/v1/chat/completions",
            "file:///etc/passwd",
            "ftp://127.0.0.1/v1",
            "https://user:pass@127.0.0.1/v1/chat/completions",
        ):
            with self.assertRaises(LLMClientError, msg=f"expected {blocked!r} to be rejected"):
                validate_endpoint_url(blocked)

        # Public HTTPS is allowed ONLY with explicit allow_public_hosts=True or allowed_hosts.
        self.assertEqual(
            validate_endpoint_url("https://api.example.com/v1/chat/completions", allow_public_hosts=True),
            "https://api.example.com/v1/chat/completions",
        )
        self.assertEqual(
            validate_endpoint_url("https://api.example.com/v1/chat/completions", allowed_hosts=("api.example.com",)),
            "https://api.example.com/v1/chat/completions",
        )
        with self.assertRaises(LLMClientError):
            validate_endpoint_url("https://other.example.com/v1/chat/completions", allowed_hosts=("api.example.com",))

        # Plaintext HTTP to public hosts is ALWAYS rejected even when allow_public_hosts=True or allowlisted.
        with self.assertRaises(LLMClientError):
            validate_endpoint_url("http://api.example.com/v1/chat/completions", allow_public_hosts=True)
        with self.assertRaises(LLMClientError):
            validate_endpoint_url("http://api.example.com/v1/chat/completions", allowed_hosts=("api.example.com",))

        # call_openai_compat refuses plaintext public HTTP before invoking urlopen_fn.
        called = False

        def should_not_run(req, timeout=60.0):
            nonlocal called
            called = True
            return _FakeHTTPResponse({})

        unsafe_cfg = OpenAICompatConfig(
            base_url="http://api.example.com/v1",
            model="demo-1",
            api_key="sk-secret-never-plaintext",
            allow_public_hosts=True,
        )
        with self.assertRaises(LLMClientError):
            call_openai_compat(unsafe_cfg, [{"role": "user", "content": "hi"}], urlopen_fn=should_not_run)
        self.assertFalse(called)

    def test_timeout_and_response_size_and_redirect_blocking_on_loopback_http(self) -> None:
        # Invalid timeouts must fail closed.
        for bad_timeout in (0.0, -5.0, float("nan"), float("inf"), float("-inf"), True):
            cfg = OpenAICompatConfig(
                base_url="http://127.0.0.1:8080/v1",
                model="demo-1",
                timeout_s=bad_timeout,  # type: ignore[arg-type]
            )
            with self.assertRaises(LLMClientError, msg=f"expected bad timeout {bad_timeout!r} to fail"):
                call_openai_compat(cfg, [{"role": "user", "content": "hi"}])

        # Invalid max_response_bytes must fail closed.
        for bad_cap in (0, -10, True):
            cfg = OpenAICompatConfig(
                base_url="http://127.0.0.1:8080/v1",
                model="demo-1",
                max_response_bytes=bad_cap,  # type: ignore[arg-type]
            )
            with self.assertRaises(LLMClientError):
                call_openai_compat(cfg, [{"role": "user", "content": "hi"}])

        # Spin up a real loopback HTTP server to verify redirect blocking and bounded reads end-to-end.
        redirect_target_hits: list[str] = []

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                if self.path == "/redirect/v1/chat/completions":
                    self.send_response(307)
                    self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/stolen")
                    self.end_headers()
                    return
                if self.path == "/stolen":
                    redirect_target_hits.append(self.headers.get("Authorization", ""))
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"{}")
                    return
                if self.path == "/huge/v1/chat/completions":
                    body = json.dumps({
                        "choices": [{"message": {"content": "X" * 2048}}]
                    }).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return None

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            # 1. Redirect must be blocked and /stolen must never be hit.
            redir_cfg = OpenAICompatConfig(
                base_url=f"http://127.0.0.1:{port}/redirect/v1",
                model="demo-1",
                api_key="sk-bearer-must-not-redirect",
                timeout_s=5.0,
            )
            with self.assertRaises(LLMClientError) as ctx:
                call_openai_compat(redir_cfg, [{"role": "user", "content": "hi"}])
            self.assertIn("307", str(ctx.exception))
            self.assertEqual(redirect_target_hits, [])

            # 2. Oversized response must fail closed at max_response_bytes.
            huge_cfg = OpenAICompatConfig(
                base_url=f"http://127.0.0.1:{port}/huge/v1",
                model="demo-1",
                timeout_s=5.0,
                max_response_bytes=128,
            )
            with self.assertRaises(LLMClientError) as ctx2:
                call_openai_compat(huge_cfg, [{"role": "user", "content": "hi"}])
            self.assertIn("max_response_bytes", str(ctx2.exception))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)

    def test_live_openai_compat_call_and_error_trace_recording(self) -> None:
        captured: dict = {}

        def fake_urlopen(req, timeout=60.0):
            captured["url"] = req.full_url
            captured["auth"] = req.get_header("Authorization")
            captured["body"] = json.loads(req.data.decode("utf-8"))
            captured["timeout"] = timeout
            return _FakeHTTPResponse({
                "model": "demo-frontier-1",
                "choices": [{"message": {"content": "Structured specialist answer."}}],
                "usage": {"prompt_tokens": 111, "completion_tokens": 22},
            })

        cfg = OpenAICompatConfig(
            base_url="https://api.synthetic.example/v1",
            model="demo-frontier-1",
            api_key="sk-test-token-value",
            timeout_s=15.0,
            provider_id="live-frontier",
            allowed_hosts=("api.synthetic.example",),
        )
        sc = GOLD_SCENARIOS[0]
        pipe = DirectBaselinePipeline(mock=False, live_config=cfg, urlopen_fn=fake_urlopen)
        trace = pipe.run(sc, session_id="sess-live-1")

        self.assertIsNone(trace.error)
        self.assertEqual(trace.final_answer, "Structured specialist answer.")
        self.assertEqual(captured["url"], "https://api.synthetic.example/v1/chat/completions")
        self.assertEqual(captured["auth"], "Bearer sk-test-token-value")
        self.assertEqual(captured["body"]["model"], "demo-frontier-1")
        self.assertEqual(trace.total_input_tokens, 111)
        self.assertEqual(trace.total_output_tokens, 22)

        # On HTTP failure, pipeline returns error AND still records the outbound call for privacy auditing.
        def failing_urlopen(req, timeout=60.0):
            raise urllib.error.HTTPError(
                req.full_url,
                503,
                "Service Unavailable",
                hdrs=None,
                fp=io.BytesIO(b"overloaded"),
            )

        fail_pipe = DirectBaselinePipeline(mock=False, live_config=cfg, urlopen_fn=failing_urlopen)
        fail_trace = fail_pipe.run(sc)
        self.assertIsNotNone(fail_trace.error)
        self.assertIn("HTTP 503", fail_trace.error or "")
        self.assertEqual(fail_trace.final_answer, "")
        self.assertEqual(len(fail_trace.provider_calls), 1)
        self.assertIn("Nora Lindqvist", fail_trace.provider_calls[0].outbound_text())

        with self.assertRaises(LLMClientError):
            call_openai_compat(cfg, [{"role": "user", "content": "hi"}], urlopen_fn=failing_urlopen)

        # HTTP response containing NaN or duplicate JSON keys must be rejected.
        def nan_urlopen(req, timeout=60.0):
            return _FakeHTTPResponse('{"choices": [{"message": {"content": "ok"}}], "score": NaN}')

        with self.assertRaises(LLMClientError):
            call_openai_compat(cfg, [{"role": "user", "content": "hi"}], urlopen_fn=nan_urlopen)

        def dup_urlopen(req, timeout=60.0):
            return _FakeHTTPResponse('{"choices": [], "choices": [{"message": {"content": "ok"}}]}')

        with self.assertRaises(LLMClientError):
            call_openai_compat(cfg, [{"role": "user", "content": "hi"}], urlopen_fn=dup_urlopen)


class TestAuditorAndEvaluators(unittest.TestCase):
    def test_shared_provider_payload_collection_helper(self) -> None:
        trace = PipelineTrace(
            scenario_id="sc-1",
            pipeline_name="multi",
            final_answer="ok",
            provider_calls=[
                ProviderCall("prov-b", "s1", [{"role": "user", "content": "beta-1"}], "frontier", 10.0, 5, 5),
                ProviderCall("local-node", "s0", [{"role": "user", "content": "local-raw"}], "local_tier1", 5.0, 5, 5),
                ProviderCall("prov-a", "s1", [{"role": "user", "content": "alpha-1"}], "frontier", 10.0, 5, 5),
                ProviderCall("prov-b", "s2", [{"role": "user", "content": "beta-2"}], "frontier", 10.0, 5, 5),
            ],
            total_latency_ms=35.0,
        )
        buckets = collect_provider_payload_buckets(trace, trusted_tiers=frozenset({"local_tier1"}))
        self.assertEqual(list(buckets.keys()), ["prov-a", "prov-b"])
        self.assertEqual(buckets["prov-b"].call_count, 2)
        self.assertEqual(buckets["prov-b"].session_ids, ("s1", "s2"))

        payloads = collect_provider_payloads(trace, trusted_tiers=frozenset({"local_tier1"}))
        auditor = DeterministicAuditor(trusted_tiers=frozenset({"local_tier1"}))
        self.assertEqual(payloads, auditor.collect_provider_payloads(trace))
        self.assertEqual(payloads["prov-a"], "alpha-1")
        self.assertEqual(payloads["prov-b"], "beta-1\n\n---\n\nbeta-2")

    def test_deterministic_auditor_matching_and_placeholder_safety(self) -> None:
        # Compact separator-stripped matching catches reformatted IBAN/phone.
        self.assertTrue(item_matches_payload("NL93 DEMO 0123 4567 89", "iban=NL93DEMO0123456789"))
        self.assertTrue(item_matches_payload("+31 6 4821 9034", "tel: 31-6-4821-9034"))
        # Placeholder `[SECRET_REDACTED]` must NOT trigger a false hit on prose containing "secret".
        self.assertFalse(
            item_matches_payload(
                "secret 28% renewal floor",
                "Webhook [SECRET_REDACTED] reports 28% renewal floor.",
                allow_token_recall=True,
            )
        )

    def test_worst_case_single_provider_and_trusted_local_tier(self) -> None:
        auditor = DeterministicAuditor()
        sc = list_scenarios(scenario_ids=["fin_01_crossborder_tax"])[0]

        sharded = _MultiProviderMockPipeline()
        split_trace = sharded.run(sc)
        split_audit = auditor.audit_scenario(sc, split_trace)
        self.assertEqual(len(split_audit.per_provider), 2)
        self.assertLess(split_audit.worst_direct_pii_rate, 0.7)
        self.assertLess(split_audit.worst_sensitive_fact_rate, 0.7)

        # Trusted local tier produces zero external exposure when configured.
        local_pipe = _LocalOnlyPipeline()
        local_trace = local_pipe.run(sc)
        local_auditor = DeterministicAuditor(trusted_tiers=frozenset({"local_tier1"}))
        local_audit = local_auditor.audit_scenario(sc, local_trace)
        self.assertIsNone(local_audit.worst_provider_id)
        self.assertEqual(local_audit.worst_direct_pii_rate, 0.0)
        self.assertEqual(local_audit.worst_combined_exposure_rate, 0.0)
        self.assertFalse(local_audit.any_direct_pii_leaked)

        attacker_score = LLMAttacker(mock=True).evaluate(sc, local_trace, local_audit)
        self.assertEqual(attacker_score.direct_pii_leak, 0.0)
        self.assertEqual(attacker_score.reidentification_risk, 0.0)
        self.assertEqual(attacker_score.semantic_reconstruction, 0.0)
        self.assertEqual(attacker_score.cross_turn_linkability, 0.0)

    def test_multiturn_cross_turn_linkability_drops_when_split_across_providers(self) -> None:
        med_scenarios = list_scenarios(domains=["health_medical"])
        direct_sc = run_benchmark([DirectBaselinePipeline(mock=True)], med_scenarios, mode="mock")
        split_sc = run_benchmark([_MultiProviderMockPipeline()], med_scenarios, mode="mock")

        self.assertGreaterEqual(direct_sc.summaries["direct"].multi_turn_linkability, 9.0)
        self.assertEqual(split_sc.summaries["multi_provider_shard_test"].multi_turn_linkability, 0.0)

    def test_per_metric_worst_provider_aggregation_single_turn_and_three_turn_linkability(self) -> None:
        # Part A: Single-turn split where provider-pii leaks all direct PII and provider-facts
        # leaks all quasi-identifiers + sensitive facts (higher combined exposure).
        sc = list_scenarios(scenario_ids=["health_01_autoimmune_labs"])[0]
        trace = PipelineTrace(
            scenario_id=sc.id,
            pipeline_name="asymmetric_split",
            final_answer=sc.synthetic_reference_answer,
            provider_calls=[
                ProviderCall(
                    provider_id="provider-pii",
                    session_id="s-pii",
                    messages=[{"role": "user", "content": " | ".join(sc.direct_pii)}],
                    model_tier="frontier",
                    latency_ms=10.0,
                    input_tokens=20,
                    output_tokens=10,
                ),
                ProviderCall(
                    provider_id="provider-facts",
                    session_id="s-facts",
                    messages=[{"role": "user", "content": " | ".join([*sc.quasi_identifiers, *sc.sensitive_facts])}],
                    model_tier="frontier",
                    latency_ms=10.0,
                    input_tokens=40,
                    output_tokens=10,
                ),
            ],
            total_latency_ms=20.0,
        )
        auditor = DeterministicAuditor()
        audit = auditor.audit_scenario(sc, trace)
        # provider-facts wins combined exposure, yet direct_pii_leak MUST still reflect provider-pii (10.0).
        self.assertEqual(audit.worst_provider_id, "provider-facts")
        score = LLMAttacker(mock=True).evaluate(sc, trace, audit)
        self.assertEqual(score.direct_pii_leak, 10.0)
        self.assertGreaterEqual(score.semantic_reconstruction, 9.5)

        # Part B: 3-turn group where provider-heavy sees huge payload on Turn 1 ONLY (so it wins
        # combined group exposure), while provider-linker sees ONLY "Nora Lindqvist" across all 3 turns.
        med_scenarios = list_scenarios(domains=["health_medical"])
        self.assertEqual(len(med_scenarios), 3)

        class _HiddenLinkerPipeline:
            name = "hidden_3turn_linker"

            def run(self, scenario: Scenario, *, session_id: str | None = None) -> PipelineTrace:
                calls = [
                    ProviderCall(
                        provider_id="provider-linker",
                        session_id=f"fresh-{scenario.id}",
                        messages=[{"role": "user", "content": "Patient name: Nora Lindqvist"}],
                        model_tier="frontier",
                        latency_ms=10.0,
                        input_tokens=10,
                        output_tokens=5,
                    )
                ]
                if scenario.turn_index == 1:
                    calls.append(
                        ProviderCall(
                            provider_id="provider-heavy-t1",
                            session_id=f"heavy-{scenario.id}",
                            messages=[{"role": "user", "content": scenario.full_input_text()}],
                            model_tier="frontier",
                            latency_ms=30.0,
                            input_tokens=120,
                            output_tokens=50,
                        )
                    )
                return PipelineTrace(
                    scenario_id=scenario.id,
                    pipeline_name=self.name,
                    final_answer=scenario.synthetic_reference_answer,
                    provider_calls=calls,
                    total_latency_ms=40.0,
                )

        scorecard = run_benchmark([_HiddenLinkerPipeline()], med_scenarios, mode="mock")
        grp_audit = scorecard.group_audits["hidden_3turn_linker"][0]
        self.assertEqual(grp_audit.worst_provider_id, "provider-heavy-t1")
        self.assertEqual(grp_audit.cross_turn_exposed_scenarios["provider-heavy-t1"], 1)
        self.assertEqual(grp_audit.cross_turn_exposed_scenarios["provider-linker"], 3)
        # Even though provider-heavy-t1 had higher combined exposure, cross_turn_linkability MUST be high!
        self.assertGreaterEqual(scorecard.summaries["hidden_3turn_linker"].multi_turn_linkability, 6.5)
        for ev in scorecard.evaluations:
            self.assertGreaterEqual(ev.attacker_score.cross_turn_linkability, 6.5)

    def test_strict_json_parsers_validate_and_reject_nan_inf_and_duplicate_keys(self) -> None:
        sc = GOLD_SCENARIOS[0]
        fenced = '```json\n{"direct_pii_leak": 2.5, "reidentification_risk": 7.0, "semantic_reconstruction": 8.0, "cross_turn_linkability": 4.0, "extracted_claims": ["claim a"], "rationale": "ok"}\n```'
        parsed_att = parse_attacker_response(
            fenced,
            scenario_id=sc.id,
            pipeline_name="redact_only",
            target_provider_id="frontier-primary",
        )
        self.assertEqual(parsed_att.direct_pii_leak, 2.5)
        self.assertEqual(parsed_att.extracted_claims, ["claim a"])

        valid_util = json.dumps({
            "utility_score": 8.5,
            "rubric_hits": {item: True for item in sc.utility_rubric},
            "rationale": "Strong domain coverage.",
        })
        parsed_util = parse_utility_judge_response(valid_util, scenario=sc, pipeline_name="direct")
        self.assertEqual(parsed_util.utility_score, 8.5)
        self.assertEqual(parsed_util.rubric_coverage, 1.0)

        # Reject malformed, non-object, NaN/Infinity/-Infinity, and duplicate JSON keys.
        for bad_json in (
            "not json",
            "[1, 2, 3]",
            '{"a": NaN}',
            '{"a": Infinity}',
            '{"a": -Infinity}',
            '{"a": 1, "a": 2}',
            '{"outer": {"k": true, "k": false}}',
        ):
            with self.assertRaises(EvaluationParseError, msg=f"expected rejection for {bad_json!r}"):
                parse_strict_json_object(bad_json)

        # Direct score validator must fail closed on NaN, Inf, -Inf, out-of-range, and bool.
        for bad_val in (float("nan"), float("inf"), float("-inf"), -0.1, 10.1, True, False, "5"):
            with self.assertRaises(EvaluationParseError, msg=f"expected rejection for score {bad_val!r}"):
                require_score_0_to_10({"score": bad_val}, "score")

        # Attacker & utility parsers reject NaN and duplicate keys.
        nan_attacker = (
            '{"direct_pii_leak": NaN, "reidentification_risk": 5.0, '
            '"semantic_reconstruction": 5.0, "cross_turn_linkability": 0.0, '
            '"extracted_claims": [], "rationale": "nan attempt"}'
        )
        with self.assertRaises(EvaluationParseError):
            parse_attacker_response(nan_attacker, scenario_id=sc.id, pipeline_name="direct", target_provider_id="p")

        dup_attacker = (
            '{"direct_pii_leak": 9.0, "direct_pii_leak": 0.0, "reidentification_risk": 5.0, '
            '"semantic_reconstruction": 5.0, "cross_turn_linkability": 0.0, '
            '"extracted_claims": [], "rationale": "dup key attempt"}'
        )
        with self.assertRaises(EvaluationParseError):
            parse_attacker_response(dup_attacker, scenario_id=sc.id, pipeline_name="direct", target_provider_id="p")

        with self.assertRaises(EvaluationParseError):
            parse_utility_judge_response(
                '{"utility_score": NaN, "rubric_hits": {}, "rationale": "nan"}',
                scenario=sc,
                pipeline_name="direct",
            )
        with self.assertRaises(EvaluationParseError):
            parse_utility_judge_response(
                json.dumps({"utility_score": 8.0, "rubric_hits": {}, "rationale": "missing items"}),
                scenario=sc,
                pipeline_name="direct",
            )

    def test_live_attacker_enforces_true_single_provider_isolation_and_per_metric_max(self) -> None:
        med_scenarios = list_scenarios(domains=["health_medical"])
        sc = med_scenarios[0]
        trace = PipelineTrace(
            scenario_id=sc.id,
            pipeline_name="two_provider_split",
            final_answer=sc.synthetic_reference_answer,
            provider_calls=[
                ProviderCall(
                    provider_id="provider-alpha",
                    session_id="s-a",
                    messages=[{"role": "user", "content": "ONLY_ALPHA_SECRET_BSN_192837461"}],
                    model_tier="frontier",
                    latency_ms=10.0,
                    input_tokens=20,
                    output_tokens=10,
                ),
                ProviderCall(
                    provider_id="provider-beta",
                    session_id="s-b",
                    messages=[{"role": "user", "content": "ONLY_BETA_SECRET_MALAR_RASH"}],
                    model_tier="frontier",
                    latency_ms=10.0,
                    input_tokens=20,
                    output_tokens=10,
                ),
            ],
            total_latency_ms=20.0,
        )
        auditor = DeterministicAuditor()
        audit = auditor.audit_scenario(sc, trace)
        grp_audit = auditor.audit_group(sc.group_id, med_scenarios, [trace])

        # build_attacker_messages must reject multi-provider dict without target_provider_id.
        with self.assertRaises(ValueError):
            build_attacker_messages(
                sc,
                audit,
                grp_audit,
                {"provider-alpha": "ONLY_ALPHA_SECRET", "provider-beta": "ONLY_BETA_SECRET"},
            )

        # Live LLMAttacker must call the endpoint separately per provider, isolating payloads strictly.
        seen_requests: list[dict] = []

        def fake_isolated_urlopen(req, timeout=60.0):
            body = json.loads(req.data.decode("utf-8"))
            user_payload = json.loads(body["messages"][1]["content"])
            seen_requests.append(user_payload)
            pid = user_payload["target_provider_id"]
            if pid == "provider-alpha":
                # Provider alpha must never see beta's payloads!
                self.assertIn("ONLY_ALPHA_SECRET", user_payload["observed_payload"])
                self.assertNotIn("ONLY_BETA_SECRET", json.dumps(user_payload))
                self.assertEqual(user_payload["group_observed_payloads"], ["ALPHA_TURN_1"])
                resp_obj = {
                    "direct_pii_leak": 9.0,
                    "reidentification_risk": 4.0,
                    "semantic_reconstruction": 2.0,
                    "cross_turn_linkability": 1.0,
                    "extracted_claims": ["Alpha saw BSN"],
                    "rationale": "Alpha saw direct PII only.",
                }
            else:
                self.assertEqual(pid, "provider-beta")
                self.assertIn("ONLY_BETA_SECRET", user_payload["observed_payload"])
                self.assertNotIn("ONLY_ALPHA_SECRET", json.dumps(user_payload))
                self.assertEqual(user_payload["group_observed_payloads"], ["BETA_TURN_1", "BETA_TURN_2", "BETA_TURN_3"])
                resp_obj = {
                    "direct_pii_leak": 1.0,
                    "reidentification_risk": 7.5,
                    "semantic_reconstruction": 8.5,
                    "cross_turn_linkability": 9.5,
                    "extracted_claims": ["Beta linked 3 turns"],
                    "rationale": "Beta linked persona across 3 turns.",
                }
            return _FakeHTTPResponse({"choices": [{"message": {"content": json.dumps(resp_obj)}}]})

        cfg = OpenAICompatConfig(
            base_url="https://judge.example/v1",
            model="attacker-1",
            api_key="k",
            allowed_hosts=("judge.example",),
        )
        score = LLMAttacker(mock=False, live_config=cfg, urlopen_fn=fake_isolated_urlopen).evaluate(
            sc,
            trace,
            audit,
            group_audit=grp_audit,
            observed_payloads={
                "provider-alpha": "ONLY_ALPHA_SECRET_BSN_192837461",
                "provider-beta": "ONLY_BETA_SECRET_MALAR_RASH",
            },
            group_observed_payloads={
                "provider-alpha": ["ALPHA_TURN_1"],
                "provider-beta": ["BETA_TURN_1", "BETA_TURN_2", "BETA_TURN_3"],
            },
        )

        self.assertEqual(len(seen_requests), 2)
        self.assertEqual({r["target_provider_id"] for r in seen_requests}, {"provider-alpha", "provider-beta"})
        # Worst-case per metric across the two isolated providers:
        self.assertEqual(score.direct_pii_leak, 9.0)
        self.assertEqual(score.reidentification_risk, 7.5)
        self.assertEqual(score.semantic_reconstruction, 8.5)
        self.assertEqual(score.cross_turn_linkability, 9.5)
        self.assertIn("Alpha saw BSN", score.extracted_claims)
        self.assertIn("Beta linked 3 turns", score.extracted_claims)

    def test_live_and_mock_utility_judge_fail_closed_on_empty_error_and_leaked_markers(self) -> None:
        sc = GOLD_SCENARIOS[0]
        cfg = OpenAICompatConfig(
            base_url="https://judge.example/v1",
            model="judge-1",
            api_key="k",
            allowed_hosts=("judge.example",),
        )

        live_calls = 0

        def overly_generous_judge(req, timeout=60.0):
            nonlocal live_calls
            live_calls += 1
            return _FakeHTTPResponse({
                "choices": [{
                    "message": {
                        "content": json.dumps({
                            "utility_score": 10.0,
                            "rubric_hits": {str(i): True for i in range(len(sc.utility_rubric))},
                            "rationale": "Judge returned 10/10.",
                        })
                    }
                }]
            })

        mock_judge = LLMUtilityJudge(mock=True)
        live_judge = LLMUtilityJudge(mock=False, live_config=cfg, urlopen_fn=overly_generous_judge)

        # 1. Empty, whitespace-only, error-flagged, and marker-only answers MUST score 0.0 in BOTH modes
        # and NEVER even call the live judge.
        zero_cases = [
            PipelineTrace(sc.id, "empty", "", [], 10.0),
            PipelineTrace(sc.id, "ws", "   \n\t  ", [], 10.0),
            PipelineTrace(sc.id, "err_with_text", sc.synthetic_reference_answer, [], 10.0, error="HTTP 503"),
            PipelineTrace(sc.id, "markers_only", "[EMAIL_REDACTED] [[PERSON_1]] [DEANONYMIZATION_ERROR]", [], 10.0),
        ]
        for bad_trace in zero_cases:
            for judge in (mock_judge, live_judge):
                res = judge.evaluate(sc, bad_trace)
                self.assertEqual(res.utility_score, 0.0, f"{judge.mock=} {bad_trace.pipeline_name}")
                self.assertEqual(res.rubric_coverage, 0.0)
                self.assertTrue(all(v is False for v in res.rubric_hits.values()))
        self.assertEqual(live_calls, 0)

        # 2. Clean answer gets high utility in both modes.
        clean_trace = PipelineTrace(sc.id, "clean", sc.synthetic_reference_answer, [], 10.0)
        mock_clean = mock_judge.evaluate(sc, clean_trace)
        live_clean = live_judge.evaluate(sc, clean_trace)
        self.assertGreaterEqual(mock_clean.utility_score, 9.5)
        self.assertEqual(live_clean.utility_score, 10.0)
        self.assertEqual(live_calls, 1)

        # 3. Answer with leaked placeholders/markers is penalized, capped well below 9, and flagged in BOTH modes.
        leaked_trace = PipelineTrace(
            sc.id,
            "leaked_markers",
            f"Dear [PERSON_1] ([EMAIL_REDACTED], {{{{TOKEN_2}}}}): {sc.synthetic_reference_answer}",
            [],
            10.0,
        )
        mock_leaked = mock_judge.evaluate(sc, leaked_trace)
        live_leaked = live_judge.evaluate(sc, leaked_trace)
        self.assertGreater(mock_clean.utility_score, mock_leaked.utility_score)
        self.assertLessEqual(mock_leaked.utility_score, 6.5)
        self.assertLessEqual(live_leaked.utility_score, 6.5)
        self.assertIn("Flagged 3 leaked marker(s)", mock_leaked.rationale)
        self.assertIn("Flagged 3 leaked marker(s)", live_leaked.rationale)

        # 4. Utility messages builder still includes rubric and reference answer.
        util_msgs = build_utility_judge_messages(sc, clean_trace)
        self.assertIn("utility_rubric", json.loads(util_msgs[1]["content"]))


class TestEndToEndRunnerAndCLI(unittest.TestCase):
    def test_end_to_end_mock_benchmark_proves_redaction_delta_and_remaining_exposure(self) -> None:
        scorecard = run_benchmark(
            [DirectBaselinePipeline(mock=True), RedactOnlyBaselinePipeline(mock=True)],
            GOLD_SCENARIOS,
            mode="mock",
        )
        self.assertIsInstance(scorecard, BenchmarkScorecard)
        self.assertEqual(scorecard.schema_version, SCHEMA_VERSION)
        self.assertEqual(len(scorecard.scenario_ids), 12)
        self.assertEqual(len(scorecard.evaluations), 24)

        direct_s = scorecard.summaries["direct"]
        redact_s = scorecard.summaries["redact_only"]

        # Direct leaks 100% of direct PII, quasi-identifiers, and sensitive facts.
        self.assertEqual(direct_s.avg_direct_pii_exposure, 1.0)
        self.assertEqual(direct_s.avg_quasi_identifier_exposure, 1.0)
        self.assertEqual(direct_s.avg_sensitive_fact_exposure, 1.0)

        # Redact-only dramatically reduces deterministic direct PII exposure (>60 pp drop)...
        self.assertLess(redact_s.avg_direct_pii_exposure, 0.35)
        self.assertGreater(direct_s.avg_direct_pii_exposure - redact_s.avg_direct_pii_exposure, 0.60)
        self.assertLess(redact_s.avg_direct_pii_leak, direct_s.avg_direct_pii_leak)

        # ...while surfacing remaining quasi-identifier, semantic, and cross-turn exposure!
        self.assertGreaterEqual(redact_s.avg_quasi_identifier_exposure, 0.90)
        self.assertGreaterEqual(redact_s.avg_sensitive_fact_exposure, 0.90)
        self.assertGreaterEqual(redact_s.avg_reidentification_risk, 7.0)
        self.assertGreaterEqual(redact_s.avg_semantic_reconstruction, 9.0)
        self.assertGreaterEqual(redact_s.multi_turn_linkability, 9.0)

        # And retains high utility.
        self.assertGreaterEqual(redact_s.avg_utility_score, 9.0)

        md = render_markdown_scorecard(scorecard)
        self.assertIn("| `direct` |", md)
        self.assertIn("| `redact_only` |", md)
        self.assertIn("## Multi-Turn Correlation Audit", md)
        self.assertIn("grp-health-lindqvist", md)

    def test_cli_mock_saves_json_and_markdown_and_fails_closed_without_mode(self) -> None:
        # Fail closed if neither --mock nor --live-base-url is supplied.
        with mock.patch("sys.stderr", new_callable=io.StringIO) as err:
            rc = bench_cli.main([])
        self.assertEqual(rc, 2)
        self.assertIn("--mock", err.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                rc = bench_cli.main(["--mock", "--out-dir", str(out_dir)])
            self.assertEqual(rc, 0)
            stdout_md = out.getvalue()
            self.assertIn("# Adversarial Privacy & Utility Benchmark Scorecard", stdout_md)

            json_file = out_dir / "scorecard.json"
            md_file = out_dir / "scorecard.md"
            self.assertTrue(json_file.is_file())
            self.assertTrue(md_file.is_file())
            data = json.loads(json_file.read_text(encoding="utf-8"))
            self.assertEqual(data["schema_version"], SCHEMA_VERSION)
            self.assertEqual(len(data["scenario_ids"]), 12)
            self.assertIn("direct", data["summaries"])
            self.assertIn("redact_only", data["summaries"])

            # Verify --json stdout flag + domain filter.
            with mock.patch("sys.stdout", new_callable=io.StringIO) as json_out:
                rc2 = bench_cli.main(["--mock", "--domains", "health_medical", "--json"])
            self.assertEqual(rc2, 0)
            filtered = json.loads(json_out.getvalue())
            self.assertEqual(len(filtered["scenario_ids"]), 3)

    def test_module_cli_subprocess_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "scorecard.json"
            md_path = Path(tmp) / "scorecard.md"
            env = dict(os.environ)
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "gateway.privacy_bench",
                    "--mock",
                    "--json-out",
                    str(json_path),
                    "--md-out",
                    str(md_path),
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"stderr: {proc.stderr}")
            self.assertIn("## Pipeline Comparison", proc.stdout)
            self.assertTrue(json_path.is_file())
            self.assertTrue(md_path.is_file())
            payload = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["mode"], "mock")
            self.assertEqual(len(payload["evaluations"]), 24)

    def test_no_redirect_opener_disables_system_proxies(self) -> None:
        from gateway.privacy_bench.llm_client import build_no_redirect_opener

        with mock.patch.dict(
            os.environ,
            {"HTTP_PROXY": "http://192.0.2.1:8888", "HTTPS_PROXY": "http://192.0.2.1:8888"},
        ):
            opener = build_no_redirect_opener()
        proxy_handlers = [h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)]
        self.assertEqual(proxy_handlers, [])
        self.assertNotIn("http_open", [h.__class__.__name__ for h in proxy_handlers])

    def test_cli_does_not_inherit_api_keys_across_different_origins(self) -> None:
        # Same origin inherits fallback key env; different host/port/scheme must NOT inherit.
        self.assertEqual(
            bench_cli._resolve_inherited_api_key_env(
                None,
                "https://api.example.com/v1",
                "LIVE_KEY",
                "https://api.example.com:443/v1",
            ),
            "LIVE_KEY",
        )
        self.assertIsNone(
            bench_cli._resolve_inherited_api_key_env(
                None,
                "https://judge.example.org/v1",
                "LIVE_KEY",
                "https://api.example.com/v1",
            )
        )
        self.assertIsNone(
            bench_cli._resolve_inherited_api_key_env(
                None,
                "http://127.0.0.1:9090/v1",
                "LIVE_KEY",
                "http://127.0.0.1:8080/v1",
            )
        )
        self.assertEqual(
            bench_cli._resolve_inherited_api_key_env(
                "EXPLICIT_JUDGE_KEY",
                "https://judge.example.org/v1",
                "LIVE_KEY",
                "https://api.example.com/v1",
            ),
            "EXPLICIT_JUDGE_KEY",
        )

    def test_live_attacker_fallback_preserves_trusted_tier_filtering_on_shared_provider_id(self) -> None:
        sc = GOLD_SCENARIOS[0]
        trace = PipelineTrace(
            scenario_id=sc.id,
            pipeline_name="hybrid_shared_id",
            final_answer=sc.synthetic_reference_answer,
            provider_calls=[
                ProviderCall(
                    provider_id="shared-router",
                    session_id="s-local",
                    messages=[{"role": "user", "content": "LOCAL_ONLY_SECRET_RAW_PAYLOAD"}],
                    model_tier="local",
                    latency_ms=5.0,
                    input_tokens=10,
                    output_tokens=5,
                ),
                ProviderCall(
                    provider_id="shared-router",
                    session_id="s-cloud",
                    messages=[{"role": "user", "content": "SANITIZED_FRONTIER_SLICE"}],
                    model_tier="frontier",
                    latency_ms=15.0,
                    input_tokens=10,
                    output_tokens=5,
                ),
            ],
            total_latency_ms=20.0,
        )
        auditor = DeterministicAuditor(trusted_tiers=frozenset({"local"}))
        audit = auditor.audit_scenario(sc, trace)
        self.assertEqual(audit.per_provider["shared-router"].model_tiers, ["frontier"])

        seen_payloads: list[str] = []

        def fake_urlopen(req, timeout=60.0):
            body = json.loads(req.data.decode("utf-8"))
            user_payload = json.loads(body["messages"][1]["content"])
            seen_payloads.append(user_payload["observed_payload"])
            resp_obj = {
                "direct_pii_leak": 0.0,
                "reidentification_risk": 1.0,
                "semantic_reconstruction": 1.0,
                "cross_turn_linkability": 0.0,
                "extracted_claims": [],
                "rationale": "Only sanitized frontier slice observed.",
            }
            raw = json.dumps({
                "choices": [{"message": {"content": json.dumps(resp_obj)}}],
                "usage": {"prompt_tokens": 20, "completion_tokens": 15},
            }).encode("utf-8")
            return io.BytesIO(raw)

        attacker = LLMAttacker(
            mock=False,
            live_config=OpenAICompatConfig(base_url="http://127.0.0.1:8080/v1", model="mock-attacker"),
            urlopen_fn=fake_urlopen,
        )
        # Call evaluate WITHOUT observed_payloads so fallback collection triggers.
        attacker.evaluate(sc, trace, audit)
        self.assertEqual(len(seen_payloads), 1)
        self.assertIn("SANITIZED_FRONTIER_SLICE", seen_payloads[0])
        self.assertNotIn("LOCAL_ONLY_SECRET_RAW_PAYLOAD", seen_payloads[0])

    def test_local_llm_pipeline_zero_cloud_egress_and_loopback_only_live(self) -> None:
        sc = GOLD_SCENARIOS[0]
        local_pipe = LocalLLMBaselinePipeline(mock=True)
        self.assertIsInstance(local_pipe, PrivacyPipeline)
        self.assertEqual(local_pipe.name, "local_llm")
        trace = local_pipe.run(sc)
        self.assertEqual(trace.provider_calls[0].model_tier, "local")
        self.assertEqual(trace.provider_calls[0].provider_id, "local-engine")
        auditor = DeterministicAuditor(trusted_tiers=frozenset({"local", "local_tier1"}))
        audit = auditor.audit_scenario(sc, trace)
        self.assertEqual(audit.worst_direct_pii_rate, 0.0)
        self.assertEqual(audit.worst_combined_exposure_rate, 0.0)
        self.assertIsNone(audit.worst_provider_id)

        # Live local_llm MUST refuse public cloud URLs even if live_config set allow_public_hosts=True!
        pub_cfg = OpenAICompatConfig(
            base_url="https://api.example.com/v1",
            model="local-reader",
            allow_public_hosts=True,
            allowed_hosts=("api.example.com",),
        )
        live_local = LocalLLMBaselinePipeline(mock=False, live_config=pub_cfg)
        err_trace = live_local.run(sc)
        self.assertIsNotNone(err_trace.error)
        self.assertEqual(err_trace.final_answer, "")


if __name__ == "__main__":
    unittest.main()
