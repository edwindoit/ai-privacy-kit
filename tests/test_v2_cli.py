#!/usr/bin/env python3
"""Tests for MultiTierDispatcher, generic v2_cli runtime wiring, 6-pipeline privacy_bench, and v2 CLI."""

from __future__ import annotations

import http.client
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway import cli, v2_cli  # noqa: E402
from gateway.core.contracts import (  # noqa: E402
    ContractValidationError,
    EgressBlockedError,
    ModelPricing,
    Preset,
    RoutingDecision,
    SensitivityLevel,
    SpendBudget,
    Tier,
    TrustGuarantee,
)
from gateway.core.egress import Reservation, SpendGuard  # noqa: E402
from gateway.core.proxy import (  # noqa: E402
    MultiTierDispatcher,
    PrivacyProxyServer,
    ProxyAuthError,
    ProxyBindError,
    ProxyConfig,
    UpstreamEndpoint,
    UpstreamRequest,
    UpstreamResult,
    UpstreamUnavailableError,
)
from gateway.core.router import PrivacyRouter, TierAvailability  # noqa: E402
from gateway.core.splitter import (  # noqa: E402
    DEFAULT_MOCK_ENDPOINTS,
    DecomposedSlice,
    OperatorEndpoint,
    SemanticSplitter,
    SplitterConfig,
    SynthesisOutput,
)
from gateway.core.tier2_tee import (  # noqa: E402
    DEFAULT_TEE_PRICING_TABLE,
    TeeClientConfig,
    TeeSpendLedger,
    Tier2TeeClient,
)
from gateway.privacy_bench import (  # noqa: E402
    ALL_PIPELINE_NAMES,
    BUILTIN_PIPELINE_NAMES,
    build_builtin_pipeline,
    cli as bench_cli,
)


class _FakeHTTPResponse:
    def __init__(self, payload: dict[str, Any]) -> None:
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

    def close(self) -> None:
        return None

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None


def _make_decision(
    tier: Tier,
    *,
    preset: Preset = Preset.AUTO,
    model: str = "test-model",
    sensitivity: SensitivityLevel = SensitivityLevel.MEDIUM,
) -> RoutingDecision:
    return RoutingDecision(
        tier=tier,
        preset=preset,
        reason="Test routing decision.",
        leaves_machine_summary="Test summary.",
        fallback_policy="none",
        estimated_max_cost_usd=0.01,
        detected_sensitivity=sensitivity,
        trust_guarantee=TrustGuarantee.LOCAL_ZERO_EGRESS,
        selected_model=model,
    )


def _mock_splitter() -> SemanticSplitter:
    def _fake_cloud(sq: Any, ep: Any) -> tuple[str, int, int, float]:
        return (
            f"Reference clinical guidance for {sq.topic} from {ep.upstream_operator_id}.",
            45,
            25,
            18.0,
        )

    return SemanticSplitter(
        DEFAULT_MOCK_ENDPOINTS[:4],
        config=SplitterConfig(max_sub_queries=3, min_distinct_operators=2, max_rounds=1),
        dispatcher=_fake_cloud,
    )


def _http_request(
    server: PrivacyProxyServer,
    method: str,
    path: str,
    *,
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(server.host, server.port, timeout=10)
    try:
        req_headers = {"Host": f"{server.host}:{server.port}"}
        if headers:
            req_headers.update(headers)
        raw = b""
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            req_headers["Content-Type"] = "application/json"
            req_headers["Content-Length"] = str(len(raw))
        conn.request(method, path, body=raw if body is not None else None, headers=req_headers)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, data
    finally:
        conn.close()


class TestMultiTierDispatcher(unittest.TestCase):
    def test_tier1_local_callback_and_strict_no_cloud_fallback(self) -> None:
        seen: list[UpstreamRequest] = []

        def local_cb(req: UpstreamRequest) -> UpstreamResult:
            seen.append(req)
            return UpstreamResult(
                provider_id="local-llama-server",
                model="local-reader",
                content="Local answer only.",
                input_tokens=12,
                output_tokens=6,
            )

        dispatcher = MultiTierDispatcher(local_callback=local_cb)
        req = UpstreamRequest(
            protocol="openai",
            request_id="req_t1",
            model="local-reader",
            messages=({"role": "user", "content": "Summarize local notes."},),
            system=None,
            stream=False,
            max_tokens=128,
            decision=_make_decision(Tier.TIER_1_LOCAL, preset=Preset.LOCAL, model="local-reader"),
        )
        res = dispatcher.dispatch(req)
        self.assertEqual(res.provider_id, "local-llama-server")
        self.assertEqual(res.content, "Local answer only.")
        self.assertEqual(len(seen), 1)

        cloud_called = False

        class _CloudSpy:
            def dispatch(self, request: UpstreamRequest) -> UpstreamResult:
                nonlocal cloud_called
                cloud_called = True
                return UpstreamResult(provider_id="cloud", model="m", content="bad")

        no_local = MultiTierDispatcher(airlock_dispatcher=_CloudSpy())
        with self.assertRaises(UpstreamUnavailableError):
            no_local.dispatch(req)
        self.assertFalse(cloud_called)

        bad_local = MultiTierDispatcher(
            local_endpoint=UpstreamEndpoint(
                url="https://api.example.com/v1/chat/completions",
                provider_id="bad-local",
                allowed_hosts=("api.example.com",),
            )
        )
        with self.assertRaises(EgressBlockedError):
            bad_local.dispatch(req)

    def test_tier2a_tee_verified_preflight_and_fail_closed_errors(self) -> None:
        empty = MultiTierDispatcher()
        req = UpstreamRequest(
            protocol="openai",
            request_id="req_t2",
            model="deepseek-v4-1-flash",
            messages=({"role": "user", "content": "Draft project risk summary."},),
            system=None,
            stream=False,
            max_tokens=256,
            decision=_make_decision(
                Tier.TIER_2A_TEE, preset=Preset.FAST_PRIVATE, model="deepseek-v4-1-flash"
            ),
        )
        with self.assertRaises(UpstreamUnavailableError):
            empty.dispatch(req)

        calls: list[str] = []

        def ok_urlopen(http_req: Any, timeout: float = 30.0) -> _FakeHTTPResponse:
            calls.append(http_req.full_url)
            if http_req.full_url.endswith("/verification-document"):
                return _FakeHTTPResponse(
                    {
                        "status": "verified",
                        "attested": True,
                        "measurement": "sha256:synthetic-enclave-quote-001",
                    }
                )
            return _FakeHTTPResponse(
                {
                    "model": "deepseek-v4-1-flash",
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": "TEE confidential synthesis complete.",
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 10},
                }
            )

        ledger = TeeSpendLedger(max_spend_usd=0.50)
        tee_client = Tier2TeeClient(
            TeeClientConfig(profile_name="tinfoil_local_proxy", require_preflight=True),
            spend_ledger=ledger,
        )
        dispatcher = MultiTierDispatcher(tee_client=tee_client, tee_urlopen_fn=ok_urlopen)
        res = dispatcher.dispatch(req)
        self.assertEqual(res.content, "TEE confidential synthesis complete.")
        self.assertEqual(res.provider_id, "tinfoil-local-proxy")
        self.assertTrue(res.metadata["transport_verified"])
        self.assertGreater(res.actual_cost_usd or 0.0, 0.0)
        self.assertGreater(ledger.committed_usd, 0.0)
        self.assertEqual(len(calls), 2)

        preflight_only_calls: list[str] = []

        def bad_preflight(http_req: Any, timeout: float = 30.0) -> _FakeHTTPResponse:
            preflight_only_calls.append(http_req.full_url)
            return _FakeHTTPResponse({"status": "ok", "attested": False})

        bad_dispatcher = MultiTierDispatcher(
            tee_client=Tier2TeeClient(
                TeeClientConfig(profile_name="tinfoil_local_proxy", require_preflight=True),
                spend_ledger=TeeSpendLedger(max_spend_usd=0.50),
            ),
            tee_urlopen_fn=bad_preflight,
        )
        with self.assertRaises(UpstreamUnavailableError):
            bad_dispatcher.dispatch(req)
        self.assertEqual(len(preflight_only_calls), 1)
        self.assertTrue(preflight_only_calls[0].endswith("/verification-document"))

    def test_tier3a_airlock_streaming_rehydration_through_proxy(self) -> None:
        observed_outbound: list[str] = []

        class _FrontierStreamStub:
            def dispatch(self, request: UpstreamRequest) -> UpstreamResult:
                user_text = request.messages[-1]["content"]
                observed_outbound.append(user_text)
                reply = f"Review complete: {user_text}"
                step = max(1, len(reply) // 5)
                chunks = [reply[i : i + step] for i in range(0, len(reply), step)]
                return UpstreamResult(
                    provider_id="frontier-stub",
                    model=request.model,
                    chunks=chunks,
                    input_tokens=30,
                    output_tokens=15,
                )

        pricing = {
            "frontier-airlock": ModelPricing(
                model="frontier-airlock",
                input_usd_per_1m=3.0,
                output_usd_per_1m=15.0,
                provider="frontier-stub",
            )
        }
        guard = SpendGuard(SpendBudget(max_cost_usd=1.00), pricing=pricing)
        avail = TierAvailability(
            local_available=True,
            frontier_available=True,
            airlock_model="frontier-airlock",
            pricing=pricing,
            spend_guard=guard,
        )
        dispatcher = MultiTierDispatcher(airlock_dispatcher=_FrontierStreamStub())

        with PrivacyProxyServer(
            ProxyConfig(host="127.0.0.1", port=0, default_preset=Preset.SAFE_FRONTIER),
            router=PrivacyRouter(spend_guard=guard),
            availability=avail,
            dispatcher=dispatcher,
        ) as server:
            status, headers, raw = _http_request(
                server,
                "POST",
                "/v1/chat/completions",
                body={
                    "model": "privacy:safe-frontier/frontier-airlock",
                    "stream": True,
                    "messages": [
                        {
                            "role": "user",
                            "content": "Review contract for Elena Lindqvist (elena.lindqvist@example.com).",
                        }
                    ],
                },
            )
            self.assertEqual(status, 200)
            self.assertEqual(headers["x-privacy-tier"], Tier.TIER_3A_AIRLOCK.value)
            self.assertEqual(len(observed_outbound), 1)
            self.assertNotIn("Elena Lindqvist", observed_outbound[0])
            self.assertNotIn("elena.lindqvist@example.com", observed_outbound[0])

            sse_text = raw.decode("utf-8")
            self.assertIn("data: [DONE]", sse_text)
            deltas = []
            for line in sse_text.splitlines():
                if line.startswith("data: ") and line != "data: [DONE]":
                    evt = json.loads(line[6:])
                    content = evt["choices"][0]["delta"].get("content")
                    if content:
                        deltas.append(content)
            joined = "".join(deltas)
            self.assertIn("Elena Lindqvist", joined)
            self.assertIn("elena.lindqvist@example.com", joined)

    def test_tier3b_splitter_non_stream_and_openai_anthropic_sse_through_proxy(self) -> None:
        pricing = {
            "frontier-split": ModelPricing(
                model="frontier-split",
                input_usd_per_1m=2.5,
                output_usd_per_1m=10.0,
                provider="multi-op",
            )
        }
        guard = SpendGuard(SpendBudget(max_cost_usd=1.00, max_parallel_calls=4), pricing=pricing)
        avail = TierAvailability(
            local_available=True,
            frontier_available=True,
            split_available=True,
            split_distinct_operators=3,
            split_model="frontier-split",
            pricing=pricing,
            spend_guard=guard,
        )
        dispatcher = MultiTierDispatcher(splitter=_mock_splitter(), stream_chunk_chars=32)

        strict_prompt = (
            "Synthesize clinical preparation covering rheumatology autoantibody monitoring, "
            "renal function trends, drug interaction review, and workplace leave accommodations."
        )
        strict_context = (
            "Patient Elena Lindqvist (born 1984-06-12) has elevated anti-dsDNA autoantibodies, "
            "low complement C3/C4, declining eGFR and proteinuria, takes hydroxychloroquine with "
            "mycophenolate mofetil, and needs Dutch Wet verbetering poortwachter guidance plus "
            "cross-border tax residency planning."
        )

        with PrivacyProxyServer(
            ProxyConfig(host="127.0.0.1", port=0, default_preset=Preset.SAFE_FRONTIER),
            router=PrivacyRouter(spend_guard=guard),
            availability=avail,
            dispatcher=dispatcher,
        ) as server:
            st1, hdr1, body1 = _http_request(
                server,
                "POST",
                "/v1/chat/completions",
                headers={"X-Privacy-Sensitivity": "strict"},
                body={
                    "model": "privacy:safe-frontier/frontier-split",
                    "stream": False,
                    "messages": [
                        {"role": "system", "content": strict_context},
                        {"role": "user", "content": strict_prompt},
                    ],
                },
            )
            self.assertEqual(st1, 200, body1.decode("utf-8", errors="replace"))
            self.assertEqual(hdr1["x-privacy-tier"], Tier.TIER_3B_SPLIT.value)
            parsed1 = json.loads(body1.decode("utf-8"))
            self.assertTrue(parsed1["choices"][0]["message"]["content"].strip())

            st2, hdr2, body2 = _http_request(
                server,
                "POST",
                "/v1/chat/completions",
                headers={"X-Privacy-Sensitivity": "strict"},
                body={
                    "model": "privacy:safe-frontier/frontier-split",
                    "stream": True,
                    "messages": [
                        {"role": "system", "content": strict_context},
                        {"role": "user", "content": strict_prompt},
                    ],
                },
            )
            self.assertEqual(st2, 200, body2.decode("utf-8", errors="replace"))
            self.assertEqual(hdr2["x-privacy-tier"], Tier.TIER_3B_SPLIT.value)
            sse_openai = body2.decode("utf-8")
            self.assertIn("data: [DONE]", sse_openai)
            self.assertIn("chat.completion.chunk", sse_openai)

            st3, hdr3, body3 = _http_request(
                server,
                "POST",
                "/v1/messages",
                headers={"X-Privacy-Sensitivity": "strict"},
                body={
                    "model": "privacy:safe-frontier/frontier-split",
                    "stream": True,
                    "max_tokens": 512,
                    "system": strict_context,
                    "messages": [{"role": "user", "content": strict_prompt}],
                },
            )
            self.assertEqual(st3, 200, body3.decode("utf-8", errors="replace"))
            self.assertEqual(hdr3["x-privacy-tier"], Tier.TIER_3B_SPLIT.value)
            sse_anthropic = body3.decode("utf-8")
            self.assertIn("event: message_start", sse_anthropic)
            self.assertIn("event: content_block_delta", sse_anthropic)
            self.assertIn("event: message_stop", sse_anthropic)


class TestGenericRuntimeConfig(unittest.TestCase):
    def test_fail_closed_defaults_and_generic_audit_path(self) -> None:
        cfg = v2_cli.load_runtime_config(env={})
        self.assertEqual(cfg.fallback_policy, "none")
        self.assertEqual(cfg.proxy_host, "127.0.0.1")
        self.assertEqual(cfg.proxy_port, 8787)
        self.assertFalse(cfg.allow_tailscale_bind)
        self.assertFalse(cfg.tee_available)
        self.assertFalse(cfg.tier2b_available)
        self.assertFalse(cfg.tier2b_config_opt_in)
        self.assertEqual(cfg.tinfoil_proxy_url, "http://127.0.0.1:3301/v1")
        self.assertEqual(cfg.privatemode_proxy_url, "http://127.0.0.1:8080/v1")
        self.assertTrue(str(cfg.audit_ledger_path).endswith(".local/state/ai-privacy-kit/audit.v2.jsonl"))

        avail = v2_cli.build_default_availability(cfg)
        self.assertFalse(avail.tier2b_available)
        self.assertFalse(avail.tier2b_config_opt_in)
        self.assertIsNotNone(avail.spend_guard)

        tinfoil_client = v2_cli.build_default_tee_client(cfg, profile_name="tinfoil_local_proxy")
        eu_client = v2_cli.build_default_tee_client(cfg, profile_name="privatemode_eu_proxy")
        self.assertEqual(tinfoil_client.config.resolved_base_url(), "http://127.0.0.1:3301/v1")
        self.assertEqual(eu_client.config.resolved_base_url(), "http://127.0.0.1:8080/v1")

    def test_tailscale_bind_requires_opt_in_and_0600_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit_path = Path(tmp) / "audit.v2.jsonl"

            cfg_no_opt = v2_cli.V2RuntimeConfig(
                proxy_host="100.64.0.10",
                proxy_port=0,
                allow_tailscale_bind=False,
                audit_ledger_path=audit_path,
            )
            with self.assertRaises(ProxyBindError):
                v2_cli.build_default_proxy_server(cfg_no_opt)

            cfg_no_tok = v2_cli.V2RuntimeConfig(
                proxy_host="100.64.0.10",
                proxy_port=0,
                allow_tailscale_bind=True,
                audit_ledger_path=audit_path,
            )
            with self.assertRaises(ProxyAuthError):
                v2_cli.build_default_proxy_server(cfg_no_tok)

            tok_file = Path(tmp) / "token.txt"
            tok_file.write_text("SyntheticHighEntropyBearerToken_9876543210!", encoding="utf-8")
            os.chmod(tok_file, 0o644)
            cfg_bad_mode = v2_cli.V2RuntimeConfig(
                proxy_host="100.64.0.10",
                proxy_port=0,
                allow_tailscale_bind=True,
                token_file=tok_file,
                audit_ledger_path=audit_path,
            )
            with self.assertRaises(ProxyAuthError):
                v2_cli.build_default_proxy_server(cfg_bad_mode)

            os.chmod(tok_file, stat.S_IRUSR | stat.S_IWUSR)
            srv = v2_cli.build_default_proxy_server(cfg_bad_mode)
            try:
                self.assertEqual(srv.bind_mode, "tailscale")
                self.assertTrue(srv.auth_required)
            finally:
                srv.shutdown()


class TestSixPipelineRegistryAndV2CLI(unittest.TestCase):
    def test_six_pipeline_registry_and_cli_all(self) -> None:
        self.assertEqual(BUILTIN_PIPELINE_NAMES, ("direct", "redact_only"))
        self.assertEqual(
            ALL_PIPELINE_NAMES,
            (
                "direct",
                "redact_only",
                "tier2_tee",
                "airlock_typed",
                "airlock_surrogate",
                "semantic_splitter",
            ),
        )
        for name in ALL_PIPELINE_NAMES:
            pipe = build_builtin_pipeline(name, mock=True)
            self.assertEqual(pipe.name, name)

        out = io.StringIO()
        with redirect_stdout(out):
            rc = bench_cli.main(["--mock", "--pipelines", "all", "--domains", "health_medical"])
        self.assertEqual(rc, 0)
        md = out.getvalue()
        for name in ALL_PIPELINE_NAMES:
            self.assertIn(f"| `{name}` |", md)

    def test_v2_cli_route_airlock_schema_exec_serve_audit_bench_atlas(self) -> None:
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.main([
                "route",
                "--q",
                "Review client contract for Nordic BioTech",
                "--preset",
                "safe-frontier",
                "--json",
            ])
        self.assertEqual(rc, 0)
        route_data = json.loads(out.getvalue())
        self.assertTrue(route_data["dry_run"])
        self.assertEqual(route_data["tier"], Tier.TIER_3A_AIRLOCK.value)
        self.assertTrue(route_data["leaves_machine_summary"])

        out_struct = io.StringIO()
        with redirect_stdout(out_struct):
            rc_s = cli.main(["route", "--q", "Sum quarterly totals", "--structured", "--json"])
        self.assertEqual(rc_s, 0)
        self.assertEqual(json.loads(out_struct.getvalue())["tier"], Tier.TIER_0_SCHEMA_EXEC.value)

        out_air = io.StringIO()
        with redirect_stdout(out_air):
            rc_air = cli.main([
                "airlock",
                "--text",
                "Contact Elena Lindqvist at elena.lindqvist@example.com regarding contract.",
                "--mode",
                "typed_token",
                "--show-roundtrip",
                "--json",
            ])
        self.assertEqual(rc_air, 0)
        air_data = json.loads(out_air.getvalue())
        self.assertNotIn("elena.lindqvist@example.com", air_data["masked_text"])
        self.assertTrue(air_data["roundtrip_exact"])
        self.assertIn("NEVER share vault maps", air_data["vault_warning"])

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "expenses.csv"
            csv_path.write_text(
                "category,amount\nTravel,120.50\nMeals,45.00\nTravel,79.50\n",
                encoding="utf-8",
            )
            out_se = io.StringIO()
            with redirect_stdout(out_se):
                rc_se = cli.main([
                    "schema-exec",
                    "--data",
                    str(csv_path),
                    "--task",
                    "Compute total spend per category",
                    "--sql",
                    "SELECT category, SUM(amount) AS total FROM expenses GROUP BY category ORDER BY category",
                    "--max-rows",
                    "10",
                    "--json",
                ])
            self.assertEqual(rc_se, 0)
            se_data = json.loads(out_se.getvalue())
            self.assertTrue(se_data["local_only"])
            self.assertEqual(se_data["execution"]["row_count"], 2)
            rows_by_cat = {r["category"]: r["total"] for r in se_data["execution"]["rows"]}
            self.assertAlmostEqual(rows_by_cat["Travel"], 200.0)
            self.assertAlmostEqual(rows_by_cat["Meals"], 45.0)

            ledger_path = Path(tmp) / "audit.v2.jsonl"
            out_srv = io.StringIO()
            with redirect_stdout(out_srv):
                rc_srv = cli.main([
                    "serve",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    "8787",
                    "--preset",
                    "safe-frontier",
                    "--audit-log",
                    str(ledger_path),
                    "--airlock-mode",
                    "typed_token",
                    "--check-only",
                    "--json",
                ])
            self.assertEqual(rc_srv, 0)
            srv_data = json.loads(out_srv.getvalue())
            self.assertEqual(srv_data["status"], "ok")
            self.assertTrue(srv_data["check_only"])
            self.assertEqual(srv_data["bind_mode"], "loopback")

            err_srv = io.StringIO()
            with redirect_stderr(err_srv):
                rc_bad = cli.main(["serve", "--host", "0.0.0.0", "--check-only"])
            self.assertEqual(rc_bad, 2)

            out_aud = io.StringIO()
            with redirect_stdout(out_aud):
                rc_aud = cli.main(["audit", "--ledger", str(ledger_path), "--limit", "5", "--json"])
            self.assertEqual(rc_aud, 0)
            aud_data = json.loads(out_aud.getvalue())
            self.assertEqual(aud_data["entries"], [])
            self.assertEqual(aud_data["stats"]["total_requests"], 0)

        out_bench = io.StringIO()
        with redirect_stdout(out_bench):
            rc_bench = cli.main([
                "bench",
                "--mock",
                "--pipelines",
                "direct,airlock_typed",
                "--scenarios",
                "biz_01_ma_acquisition",
            ])
        self.assertEqual(rc_bench, 0)
        self.assertIn("| `airlock_typed` |", out_bench.getvalue())

        out_atlas = io.StringIO()
        with redirect_stdout(out_atlas):
            rc_atlas = cli.main(["atlas", "--check"])
        self.assertEqual(rc_atlas, 0)
        self.assertIn("atlas --check: OK", out_atlas.getvalue())

    def test_v1_parser_commands_preserved(self) -> None:
        parser = cli.build_parser()
        args_h = parser.parse_args(["health", "--config", "examples/config.example.toml"])
        self.assertEqual(args_h.command, "health")

        args_q = parser.parse_args([
            "query",
            "--config",
            "examples/config.example.toml",
            "--q",
            "budget status",
            "--days",
            "7",
            "--mock",
        ])
        self.assertEqual(args_q.command, "query")
        self.assertEqual(args_q.q, "budget status")
        self.assertEqual(args_q.days, 7)
        self.assertTrue(args_q.mock)

        args_d = parser.parse_args([
            "daily",
            "--config",
            "examples/config.example.toml",
            "--date",
            "2026-10-15",
            "--no-save",
            "--mock",
        ])
        self.assertEqual(args_d.command, "daily")
        self.assertEqual(args_d.date, "2026-10-15")
        self.assertTrue(args_d.no_save)


class TestHardeningRegressions(unittest.TestCase):
    """Targeted regression tests for bounded inputs, symlinks, strict JSON, spend & TEE hardening."""

    def test_tier2a_model_mismatch_and_spend_cap_fail_closed(self) -> None:
        http_calls: list[str] = []

        def fail_if_called(http_req: Any, timeout: float = 30.0) -> _FakeHTTPResponse:
            http_calls.append(http_req.full_url)
            raise AssertionError("TEE transport must NEVER be invoked on pre-dispatch failure")

        pricing = {
            "cheap-alias": ModelPricing(
                model="cheap-alias", input_usd_per_1m=0.01, output_usd_per_1m=0.01, provider="tee"
            ),
            "kimi-k3-1-pro": ModelPricing(
                model="kimi-k3-1-pro", input_usd_per_1m=4.00, output_usd_per_1m=20.00, provider="tinfoil_local_proxy"
            ),
            "deepseek-v4-1-flash": ModelPricing(
                model="deepseek-v4-1-flash", input_usd_per_1m=0.60, output_usd_per_1m=1.45, provider="tinfoil_local_proxy"
            ),
        }
        guard = SpendGuard(SpendBudget(max_cost_usd=0.50), pricing=pricing)
        avail = TierAvailability(
            local_available=False,
            local_fast=False,
            tee_available=True,
            tee_attested=True,
            tee_model="kimi-k3-1-pro",
            pricing=pricing,
            spend_guard=guard,
        )
        tee_client = Tier2TeeClient(
            TeeClientConfig(
                profile_name="tinfoil_local_proxy",
                model="kimi-k3-1-pro",
                require_preflight=True,
            ),
            spend_ledger=TeeSpendLedger(max_spend_usd=0.50),
        )
        with PrivacyProxyServer(
            ProxyConfig(host="127.0.0.1", port=0, default_preset=Preset.FAST_PRIVATE),
            router=PrivacyRouter(spend_guard=guard),
            availability=avail,
            dispatcher=MultiTierDispatcher(tee_client=tee_client, tee_urlopen_fn=fail_if_called),
        ) as server:
            status, _headers, body = _http_request(
                server,
                "POST",
                "/v1/chat/completions",
                body={
                    "model": "privacy:fast-private/cheap-alias",
                    "messages": [{"role": "user", "content": "Draft quarterly update."}],
                },
            )
            self.assertIn(status, (400, 403), body.decode("utf-8", errors="replace"))
            self.assertEqual(http_calls, [])
            self.assertEqual(guard.reserved_usd, 0.0)
            self.assertEqual(guard.spent_usd, 0.0)

        avail_cap = TierAvailability(
            local_available=False,
            local_fast=False,
            tee_available=True,
            tee_attested=True,
            tee_model="deepseek-v4-1-flash",
            pricing=pricing,
            spend_guard=guard,
        )
        tiny_ledger_tee = Tier2TeeClient(
            TeeClientConfig(profile_name="tinfoil_local_proxy", require_preflight=True),
            spend_ledger=TeeSpendLedger(max_spend_usd=0.000001),
        )
        with PrivacyProxyServer(
            ProxyConfig(host="127.0.0.1", port=0, default_preset=Preset.FAST_PRIVATE),
            router=PrivacyRouter(spend_guard=guard),
            availability=avail_cap,
            dispatcher=MultiTierDispatcher(tee_client=tiny_ledger_tee, tee_urlopen_fn=fail_if_called),
        ) as server:
            st, _hdr, raw = _http_request(
                server,
                "POST",
                "/v1/chat/completions",
                body={
                    "model": "privacy:fast-private/deepseek-v4-1-flash",
                    "messages": [{"role": "user", "content": "Summarize operational risks."}],
                },
            )
            self.assertEqual(st, 402, raw.decode("utf-8", errors="replace"))
            self.assertEqual(guard.reserved_usd, 0.0)
            self.assertEqual(http_calls, [])

    def test_v2_cli_bounded_inputs_symlinks_strict_json_and_serve_env(self) -> None:
        with mock.patch.object(sys, "stdin", io.StringIO("x" * 128)):
            with self.assertRaises(ContractValidationError):
                v2_cli._read_text_input(None, True, flag_name="--q", max_bytes=64)

        with self.assertRaises(ContractValidationError):
            v2_cli._read_text_input("y" * 128, False, flag_name="--q", max_bytes=64)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            big_csv = root / "big.csv"
            big_csv.write_text("col\n" + ("val\n" * 100), encoding="utf-8")
            with self.assertRaises(ContractValidationError):
                v2_cli._load_tabular_data(big_csv, max_bytes=64)
            with self.assertRaises(ContractValidationError):
                v2_cli._load_tabular_data(big_csv, max_rows=5)

            many_json = root / "many.json"
            many_json.write_text(json.dumps([{"a": i} for i in range(10)]), encoding="utf-8")
            with self.assertRaises(ContractValidationError):
                v2_cli._load_tabular_data(many_json, max_rows=5)

            real_csv = root / "real.csv"
            real_csv.write_text("k,v\na,1\n", encoding="utf-8")
            sym_csv = root / "sym.csv"
            sym_csv.symlink_to(real_csv)
            with self.assertRaises(ContractValidationError):
                v2_cli._load_tabular_data(sym_csv)

            real_dir = root / "real_dir"
            real_dir.mkdir()
            nested_csv = real_dir / "nested.csv"
            nested_csv.write_text("k,v\na,1\n", encoding="utf-8")
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            with self.assertRaises(ContractValidationError):
                v2_cli._load_tabular_data(sym_dir / "nested.csv")

            dup_json = root / "dup.json"
            dup_json.write_text('[{"a": 1, "a": 2}]', encoding="utf-8")
            with self.assertRaises(ContractValidationError):
                v2_cli._load_tabular_data(dup_json)

            nan_json = root / "nan.json"
            nan_json.write_text('[{"a": NaN}]', encoding="utf-8")
            with self.assertRaises(ContractValidationError):
                v2_cli._load_tabular_data(nan_json)

            inf_json = root / "inf.json"
            inf_json.write_text('[{"a": Infinity}]', encoding="utf-8")
            with self.assertRaises(ContractValidationError):
                v2_cli._load_tabular_data(inf_json)

            ledger_path = root / "audit.v2.jsonl"
            out_srv = io.StringIO()
            with mock.patch.dict(
                os.environ,
                {"AI_PRIVACY_KIT_LOCAL_AVAILABLE": "0", "AI_PRIVACY_KIT_LOCAL_FAST": "0"},
            ):
                with redirect_stdout(out_srv):
                    rc = cli.main([
                        "serve",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        "8787",
                        "--audit-log",
                        str(ledger_path),
                        "--check-only",
                        "--json",
                    ])
            self.assertEqual(rc, 0)
            summary = json.loads(out_srv.getvalue())
            self.assertFalse(summary["local_available"])
            self.assertFalse(summary["local_fast"])

    def test_tee_preflight_attestation_and_conservative_pricing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit_path = Path(tmp) / "audit.v2.jsonl"
            unverified_tee = Tier2TeeClient(
                TeeClientConfig(profile_name="tinfoil_local_proxy", require_preflight=False),
                spend_ledger=TeeSpendLedger(max_spend_usd=0.50),
            )
            cfg = v2_cli.V2RuntimeConfig(
                proxy_host="127.0.0.1",
                proxy_port=0,
                tee_available=True,
                tee_attested=True,
                audit_ledger_path=audit_path,
            )
            srv = v2_cli.build_default_proxy_server(cfg, tee_client=unverified_tee)
            try:
                self.assertTrue(srv._state.availability.tee_available)
                self.assertFalse(srv._state.availability.tee_attested)
            finally:
                srv.shutdown()

            eu_cfg = v2_cli.V2RuntimeConfig(
                tee_profile="privatemode_eu_proxy",
                privatemode_model="gpt-oss-120b",
                audit_ledger_path=audit_path,
            )
            eu_pricing = v2_cli.build_default_pricing(eu_cfg)
            eu_ref = DEFAULT_TEE_PRICING_TABLE[("privatemode_eu_proxy", "gpt-oss-120b")]
            tinfoil_ref = DEFAULT_TEE_PRICING_TABLE[("tinfoil_local_proxy", "gpt-oss-120b")]
            self.assertGreater(eu_ref.input_usd_per_1m, tinfoil_ref.input_usd_per_1m)
            self.assertGreater(eu_ref.output_usd_per_1m, tinfoil_ref.output_usd_per_1m)
            self.assertGreaterEqual(
                eu_pricing["gpt-oss-120b"].input_usd_per_1m, eu_ref.input_usd_per_1m
            )
            self.assertGreaterEqual(
                eu_pricing["gpt-oss-120b"].output_usd_per_1m, eu_ref.output_usd_per_1m
            )

    def test_tier3b_shared_spend_guard_and_multi_round_egress_bytes(self) -> None:
        class _TwoRoundDecomposer:
            def decompose(self, prompt: str, *, round_index: int = 1, **_kw: Any) -> list[DecomposedSlice]:
                if round_index == 1:
                    return [
                        DecomposedSlice(
                            topic="cardiology_triage",
                            query_text="What echocardiogram indicators guide pericarditis evaluation?",
                        ),
                        DecomposedSlice(
                            topic="tax_residency",
                            query_text="How do bilateral treaty tie-breaker rules assess domicile?",
                        ),
                    ]
                return [
                    DecomposedSlice(
                        topic="employment_leave",
                        query_text="What occupational health milestones govern statutory sick leave?",
                    ),
                    DecomposedSlice(
                        topic="software_licensing",
                        query_text="How do dual-license CLA agreements handle pre-existing patents?",
                    ),
                ]

        class _TwoRoundSynthesizer:
            def synthesize(self, prompt: str, *, round_index: int = 1, **_kw: Any) -> SynthesisOutput:
                return SynthesisOutput(
                    answer=f"Synthesized round {round_index}.",
                    unresolved_gaps=("occupational health milestones", "dual-license patents") if round_index == 1 else (),
                    input_tokens=50,
                    output_tokens=20,
                    latency_ms=5.0,
                )

        def _fake_cloud(sq: Any, ep: Any) -> tuple[str, int, int, float]:
            return (f"Domain note for {sq.topic}.", 1000, 500, 10.0)

        pricing = {
            "frontier-split": ModelPricing(
                model="frontier-split", input_usd_per_1m=2.5, output_usd_per_1m=10.0, provider="multi-op"
            )
        }
        shared_guard = SpendGuard(
            SpendBudget(max_cost_usd=1.00, max_attempts=2, max_parallel_calls=4),
            pricing=pricing,
        )
        splitter = SemanticSplitter(
            DEFAULT_MOCK_ENDPOINTS[:4],
            decomposer=_TwoRoundDecomposer(),
            synthesizer=_TwoRoundSynthesizer(),
            spend_guard=shared_guard,
            config=SplitterConfig(max_sub_queries=2, min_distinct_operators=2, max_rounds=2),
            dispatcher=_fake_cloud,
        )
        avail = TierAvailability(
            local_available=True,
            frontier_available=True,
            split_available=True,
            split_distinct_operators=4,
            split_model="frontier-split",
            pricing=pricing,
            spend_guard=shared_guard,
        )
        dispatcher = MultiTierDispatcher(splitter=splitter, proxy_spend_guard=shared_guard)
        huge_local_context = "Private local dossier sentence. " * 400

        with PrivacyProxyServer(
            ProxyConfig(host="127.0.0.1", port=0, default_preset=Preset.SAFE_FRONTIER),
            router=PrivacyRouter(spend_guard=shared_guard),
            availability=avail,
            dispatcher=dispatcher,
        ) as server:
            st, hdr, body = _http_request(
                server,
                "POST",
                "/v1/chat/completions",
                headers={"X-Privacy-Sensitivity": "strict"},
                body={
                    "model": "privacy:safe-frontier/frontier-split",
                    "messages": [
                        {"role": "system", "content": huge_local_context},
                        {"role": "user", "content": "Coordinate multi-domain review."},
                    ],
                },
            )
            self.assertEqual(st, 200, body.decode("utf-8", errors="replace"))
            self.assertEqual(shared_guard.reserved_usd, 0.0)
            entries, _ = server.ledger.recent_and_stats(limit=5)
            self.assertEqual(len(entries), 1)
            expected_cost = sum(
                ep.pricing.estimate_cost_usd(1000, 500)
                for ep in DEFAULT_MOCK_ENDPOINTS[:4]
                if ep.pricing is not None
            )
            self.assertAlmostEqual(shared_guard.spent_usd, expected_cost, places=6)
            self.assertAlmostEqual(entries[0]["actual_cost_usd"], expected_cost, places=6)
            egress_header_bytes = int(hdr["x-privacy-egress-bytes"])
            self.assertGreater(egress_header_bytes, 0)
            self.assertLess(egress_header_bytes, 4000)
            self.assertEqual(entries[0]["bytes_outbound"], egress_header_bytes)

    def test_v2_cli_env_overrides_csv_error_and_json_table_collision(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Colliding sanitized JSON table names raise ContractValidationError.
            colliding = root / "collide.json"
            colliding.write_text(
                '{"sales-q1": [{"a": 1}], "sales q1": [{"a": 2}]}',
                encoding="utf-8",
            )
            with self.assertRaises(ContractValidationError):
                v2_cli._load_tabular_data(colliding)

            # 2. Malformed/oversized CSV field errors wrap into ContractValidationError.
            bad_csv = root / "bad.csv"
            bad_csv.write_text("col\n" + ("x" * 140000) + "\n", encoding="utf-8")
            with self.assertRaises(ContractValidationError):
                v2_cli._load_tabular_data(bad_csv)

            # 3. AI_PRIVACY_KIT_* env overrides survive `serve --check-only` when CLI flags omitted.
            ledger_path = root / "audit.v2.jsonl"
            out_srv = io.StringIO()
            with mock.patch.dict(
                os.environ,
                {
                    "AI_PRIVACY_KIT_PROXY_PORT": "0",
                    "AI_PRIVACY_KIT_DEFAULT_PRESET": "local",
                    "AI_PRIVACY_KIT_AIRLOCK_MODE": "plausible_surrogate",
                },
            ):
                with redirect_stdout(out_srv):
                    rc = cli.main([
                        "serve",
                        "--audit-log",
                        str(ledger_path),
                        "--check-only",
                        "--json",
                    ])
            self.assertEqual(rc, 0)
            summary = json.loads(out_srv.getvalue())
            self.assertEqual(summary["default_preset"], "local")
            self.assertEqual(summary["airlock_mode"], "plausible_surrogate")


if __name__ == "__main__":
    unittest.main()
