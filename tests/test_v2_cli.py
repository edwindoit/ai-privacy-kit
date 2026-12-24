#!/usr/bin/env python3
"""Tests for MultiTierDispatcher, generic v2_cli runtime wiring, 5-pipeline privacy_bench, and v2 CLI."""

from __future__ import annotations

import http.client
import io
import json
import os
import stat
import sys
import tempfile
import unittest
import zipfile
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
from gateway.privacy_bench import (  # noqa: E402
    ALL_PIPELINE_NAMES,
    BUILTIN_PIPELINE_NAMES,
    build_builtin_pipeline,
    cli as bench_cli,
)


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
                provider_id="local-engine",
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
        self.assertEqual(res.provider_id, "local-engine")
        self.assertEqual(res.content, "Local answer only.")
        self.assertEqual(len(seen), 1)

        # Unconfigured local backend MUST fail closed with UpstreamUnavailableError (never cloud fallback).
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

        # Unconfigured Airlock backend fails closed cleanly.
        airlock_req = UpstreamRequest(
            protocol="openai",
            request_id="req_t3a",
            model="frontier-airlock",
            messages=({"role": "user", "content": "Review redacted brief."},),
            system=None,
            stream=False,
            max_tokens=128,
            decision=_make_decision(
                Tier.TIER_3A_AIRLOCK, preset=Preset.SAFE_FRONTIER, model="frontier-airlock"
            ),
        )
        with self.assertRaises(UpstreamUnavailableError):
            MultiTierDispatcher(local_callback=local_cb).dispatch(airlock_req)

        # Public URL configured as local_endpoint MUST be blocked by validate_egress_url.
        bad_local = MultiTierDispatcher(
            local_endpoint=UpstreamEndpoint(
                url="https://api.example.com/v1/chat/completions",
                provider_id="bad-local",
                allowed_hosts=("api.example.com",),
            )
        )
        with self.assertRaises(EgressBlockedError):
            bad_local.dispatch(req)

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


class TestGenericRuntimeConfig(unittest.TestCase):
    def test_fail_closed_defaults_and_swappable_local_engine_env(self) -> None:
        cfg = v2_cli.load_runtime_config(env={})
        self.assertEqual(cfg.fallback_policy, "none")
        self.assertEqual(cfg.proxy_host, "127.0.0.1")
        self.assertEqual(cfg.proxy_port, 8787)
        self.assertFalse(cfg.allow_tailscale_bind)
        self.assertTrue(cfg.local_available)
        self.assertTrue(cfg.local_fast)
        self.assertTrue(str(cfg.audit_ledger_path).endswith(".local/state/ai-privacy-kit/audit.v2.jsonl"))
        self.assertTrue(str(cfg.vault_db_path).endswith(".local/state/ai-privacy-kit/vault.sqlite3"))

        # Swappable local engine overrides via env vars work cleanly.
        swapped = v2_cli.load_runtime_config(
            env={
                "AI_PRIVACY_KIT_LOCAL_URL": "http://127.0.0.1:9090",
                "AI_PRIVACY_KIT_LOCAL_MODEL": "local-next-32b",
                "AI_PRIVACY_KIT_EMBED_URL": "http://127.0.0.1:9091",
                "AI_PRIVACY_KIT_EMBED_MODEL": "nomic-embed-v2",
                "AI_PRIVACY_KIT_EMBED_DIM": "384",
                "AI_PRIVACY_KIT_RERANK_URL": "http://127.0.0.1:9092",
                "AI_PRIVACY_KIT_RERANK_MODEL": "bge-reranker-v2-m3",
            }
        )
        self.assertEqual(swapped.local_url, "http://127.0.0.1:9090/v1/chat/completions")
        self.assertEqual(swapped.local_model, "local-next-32b")
        self.assertEqual(swapped.embed_url, "http://127.0.0.1:9091")
        self.assertEqual(swapped.embed_model, "nomic-embed-v2")
        self.assertEqual(swapped.embed_dim, 384)
        self.assertEqual(swapped.rerank_url, "http://127.0.0.1:9092")
        self.assertEqual(swapped.rerank_model, "bge-reranker-v2-m3")

        avail = v2_cli.build_default_availability(cfg)
        self.assertTrue(avail.local_available)
        self.assertTrue(avail.schema_exec_available)
        self.assertIsNotNone(avail.spend_guard)

        disp = v2_cli.build_default_dispatcher(cfg)
        self.assertIsInstance(disp, MultiTierDispatcher)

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


class TestFivePipelineRegistryAndV2CLI(unittest.TestCase):
    def test_five_pipeline_registry_and_cli_all(self) -> None:
        self.assertEqual(BUILTIN_PIPELINE_NAMES, ("direct", "redact_only"))
        self.assertEqual(
            ALL_PIPELINE_NAMES,
            (
                "direct",
                "redact_only",
                "local_llm",
                "airlock_typed",
                "airlock_surrogate",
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

    def test_v2_cli_route_airlock_restore_schema_exec_vault_serve_audit_bench_atlas(self) -> None:
        # 1. route (via both gateway.cli and standalone gateway.v2_cli)
        out = io.StringIO()
        with redirect_stdout(out):
            rc = v2_cli.main([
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

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 2. airlock with 0600 --vault-out + local restore round-trip
            vault_json = root / "session.vault.json"
            out_air = io.StringIO()
            with redirect_stdout(out_air):
                rc_air = v2_cli.main([
                    "airlock",
                    "--text",
                    "Contact Elena Lindqvist at elena.lindqvist@example.com regarding contract.",
                    "--mode",
                    "typed_token",
                    "--vault-out",
                    str(vault_json),
                    "--show-roundtrip",
                    "--json",
                ])
            self.assertEqual(rc_air, 0)
            air_data = json.loads(out_air.getvalue())
            self.assertNotIn("elena.lindqvist@example.com", air_data["masked_text"])
            self.assertTrue(air_data["roundtrip_exact"])
            self.assertIn("NEVER share vault maps", air_data["vault_warning"])
            self.assertTrue(vault_json.is_file())
            self.assertEqual(stat.S_IMODE(os.stat(vault_json).st_mode), 0o600)

            out_rest = io.StringIO()
            with redirect_stdout(out_rest):
                rc_rest = v2_cli.main([
                    "restore",
                    "--vault",
                    str(vault_json),
                    "--text",
                    air_data["masked_text"],
                    "--json",
                ])
            self.assertEqual(rc_rest, 0)
            rest_data = json.loads(out_rest.getvalue())
            self.assertTrue(rest_data["local_only"])
            self.assertGreater(rest_data["replacements"], 0)
            self.assertIn("elena.lindqvist@example.com", rest_data["restored_text"])
            self.assertIn("Elena Lindqvist", rest_data["restored_text"])

            # restore refuses insecure 0644 vault permissions fail-closed
            os.chmod(vault_json, 0o644)
            err_rest = io.StringIO()
            with redirect_stderr(err_rest):
                rc_rest_bad = v2_cli.main([
                    "restore",
                    "--vault",
                    str(vault_json),
                    "--text",
                    air_data["masked_text"],
                ])
            self.assertEqual(rc_rest_bad, 2)

            # 3. schema-exec on CSV
            csv_path = root / "expenses.csv"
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

            # 4. vault-index & vault-search (generic --root / --db, zero hardcoded paths)
            notes_dir = root / "notes"
            notes_dir.mkdir()
            (notes_dir / "atlas_plan.md").write_text(
                "---\ntitle: Atlas Rollout Plan\ntags: [work, architecture]\n---\n"
                "# Atlas Rollout Plan\n\n"
                "The Beacon logistics connector goes live in Q4 with strict read-only safeguards.\n"
                "See [[security_checklist]].\n",
                encoding="utf-8",
            )
            (notes_dir / "security_checklist.md").write_text(
                "# Security Checklist\n\n"
                "Verify 0600 SQLite permissions and loopback-only local engine endpoints.\n",
                encoding="utf-8",
            )
            vault_db = root / "vault.sqlite3"
            out_vi = io.StringIO()
            with redirect_stdout(out_vi):
                rc_vi = v2_cli.main([
                    "vault-index",
                    "--root",
                    str(notes_dir),
                    "--db",
                    str(vault_db),
                    "--sync",
                    "--stats",
                    "--no-embed",
                    "--json",
                ])
            self.assertEqual(rc_vi, 0)
            vi_data = json.loads(out_vi.getvalue())
            self.assertEqual(vi_data["sync"]["added"], 2)
            self.assertEqual(vi_data["stats"]["documents"], 2)
            self.assertGreaterEqual(vi_data["stats"]["links"], 1)

            out_vs = io.StringIO()
            with redirect_stdout(out_vs):
                rc_vs = v2_cli.main([
                    "vault-search",
                    "Beacon logistics rollout",
                    "--db",
                    str(vault_db),
                    "--no-embed",
                    "--no-rerank",
                    "--json",
                ])
            self.assertEqual(rc_vs, 0)
            vs_data = json.loads(out_vs.getvalue())
            self.assertGreaterEqual(len(vs_data["final_chunks"]), 1)
            self.assertIn("Beacon", vs_data["final_chunks"][0]["text"])

            # 5. serve --check-only
            ledger_path = root / "audit.v2.jsonl"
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

            # 6. audit
            out_aud = io.StringIO()
            with redirect_stdout(out_aud):
                rc_aud = cli.main(["audit", "--ledger", str(ledger_path), "--limit", "5", "--json"])
            self.assertEqual(rc_aud, 0)
            aud_data = json.loads(out_aud.getvalue())
            self.assertEqual(aud_data["entries"], [])
            self.assertEqual(aud_data["stats"]["total_requests"], 0)

            # 7. atlas --out alias
            atlas_html = root / "atlas.html"
            out_atlas_exp = io.StringIO()
            with redirect_stdout(out_atlas_exp):
                rc_atlas_exp = cli.main(["atlas", "--out", str(atlas_html)])
            self.assertEqual(rc_atlas_exp, 0)
            self.assertTrue(atlas_html.is_file())

        # 8. bench
        out_bench = io.StringIO()
        with redirect_stdout(out_bench):
            rc_bench = cli.main([
                "bench",
                "--mock",
                "--pipelines",
                "direct,local_llm,airlock_typed",
                "--scenarios",
                "biz_01_ma_acquisition",
            ])
        self.assertEqual(rc_bench, 0)
        self.assertIn("| `local_llm` |", out_bench.getvalue())
        self.assertIn("| `airlock_typed` |", out_bench.getvalue())

        # 9. atlas --check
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
    """Targeted regression tests for spend settlement, bounded inputs, symlinks, strict JSON, and XLSX."""

    def test_commit_budget_exceeded_never_leaks_reserved_or_drops_audit(self) -> None:
        pricing = {
            "frontier-airlock": ModelPricing(
                model="frontier-airlock", input_usd_per_1m=1.0, output_usd_per_1m=1.0, provider="frontier"
            )
        }

        class _OverpricedDispatcher:
            def dispatch(self, request: UpstreamRequest) -> UpstreamResult:
                if isinstance(request.decision.reservation, Reservation):
                    request.decision.reservation.mark_dispatched(1)
                return UpstreamResult(
                    provider_id="frontier-stub",
                    model=request.model,
                    content="Over-budget response",
                    chunks=["Over-budget ", "response"] if request.stream else None,
                    input_tokens=10,
                    output_tokens=10,
                    actual_cost_usd=99.0,
                )

        guard_ns = SpendGuard(SpendBudget(max_cost_usd=0.05), pricing=pricing)
        avail_ns = TierAvailability(
            local_available=True,
            frontier_available=True,
            airlock_model="frontier-airlock",
            pricing=pricing,
            spend_guard=guard_ns,
        )
        with PrivacyProxyServer(
            ProxyConfig(host="127.0.0.1", port=0, default_preset=Preset.SAFE_FRONTIER),
            router=PrivacyRouter(spend_guard=guard_ns),
            availability=avail_ns,
            dispatcher=_OverpricedDispatcher(),
        ) as server:
            st, _hdr, raw = _http_request(
                server,
                "POST",
                "/v1/chat/completions",
                body={
                    "model": "privacy:safe-frontier/frontier-airlock",
                    "stream": False,
                    "messages": [{"role": "user", "content": "Review contract for Alice Smith."}],
                },
            )
            self.assertEqual(st, 402, raw.decode("utf-8", errors="replace"))
            self.assertEqual(guard_ns.reserved_usd, 0.0)
            self.assertGreater(guard_ns.spent_usd, 0.0)
            entries, _ = server.ledger.recent_and_stats(limit=5)
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["status"], "blocked_budget")

        guard_s = SpendGuard(SpendBudget(max_cost_usd=0.05), pricing=pricing)
        avail_s = TierAvailability(
            local_available=True,
            frontier_available=True,
            airlock_model="frontier-airlock",
            pricing=pricing,
            spend_guard=guard_s,
        )
        with PrivacyProxyServer(
            ProxyConfig(host="127.0.0.1", port=0, default_preset=Preset.SAFE_FRONTIER),
            router=PrivacyRouter(spend_guard=guard_s),
            availability=avail_s,
            dispatcher=_OverpricedDispatcher(),
        ) as server:
            st2, _hdr2, raw2 = _http_request(
                server,
                "POST",
                "/v1/chat/completions",
                body={
                    "model": "privacy:safe-frontier/frontier-airlock",
                    "stream": True,
                    "messages": [{"role": "user", "content": "Review contract for Alice Smith."}],
                },
            )
            self.assertEqual(st2, 200)
            self.assertIn("data: [DONE]", raw2.decode("utf-8"))
            self.assertEqual(guard_s.reserved_usd, 0.0)
            self.assertGreater(guard_s.spent_usd, 0.0)
            entries2, _ = server.ledger.recent_and_stats(limit=5)
            self.assertEqual(len(entries2), 1)
            self.assertEqual(entries2[0]["status"], "blocked_budget")

    def test_post_dispatch_egress_blocked_audits_nonzero_bytes_and_settled_cost(self) -> None:
        pricing = {
            "frontier-airlock": ModelPricing(
                model="frontier-airlock", input_usd_per_1m=2.0, output_usd_per_1m=10.0, provider="frontier"
            )
        }
        guard = SpendGuard(SpendBudget(max_cost_usd=1.00, max_attempts=2), pricing=pricing)
        avail = TierAvailability(
            local_available=True,
            frontier_available=True,
            airlock_model="frontier-airlock",
            pricing=pricing,
            spend_guard=guard,
        )

        class _PostDispatchBlockedDispatcher:
            def dispatch(self, request: UpstreamRequest) -> UpstreamResult:
                res = request.decision.reservation
                assert isinstance(res, Reservation)
                res.mark_dispatched(1)
                raise EgressBlockedError("Post-dispatch redirect blocked.")

        with PrivacyProxyServer(
            ProxyConfig(host="127.0.0.1", port=0, default_preset=Preset.SAFE_FRONTIER),
            router=PrivacyRouter(spend_guard=guard),
            availability=avail,
            dispatcher=_PostDispatchBlockedDispatcher(),
        ) as server:
            st, _hdr, raw = _http_request(
                server,
                "POST",
                "/v1/chat/completions",
                body={
                    "model": "privacy:safe-frontier/frontier-airlock",
                    "messages": [{"role": "user", "content": "Review contract for Elena Lindqvist."}],
                },
            )
            self.assertEqual(st, 403, raw.decode("utf-8", errors="replace"))
            self.assertEqual(guard.reserved_usd, 0.0)
            self.assertGreater(guard.spent_usd, 0.0)
            entries, _ = server.ledger.recent_and_stats(limit=5)
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["status"], "blocked_policy")
            self.assertGreater(entries[0]["bytes_outbound"], 0)
            self.assertAlmostEqual(entries[0]["actual_cost_usd"], guard.spent_usd, places=6)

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

            colliding = root / "collide.json"
            colliding.write_text(
                '{"sales-q1": [{"a": 1}], "sales q1": [{"a": 2}]}',
                encoding="utf-8",
            )
            deduped = v2_cli._load_tabular_data(colliding)
            self.assertEqual(set(deduped.keys()), {"sales_q1", "sales_q1_2"})

            ledger_path = root / "audit.v2.jsonl"
            out_srv = io.StringIO()
            with mock.patch.dict(
                os.environ,
                {
                    "AI_PRIVACY_KIT_LOCAL_AVAILABLE": "0",
                    "AI_PRIVACY_KIT_LOCAL_FAST": "0",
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
            self.assertFalse(summary["local_available"])
            self.assertFalse(summary["local_fast"])
            self.assertEqual(summary["default_preset"], "local")
            self.assertEqual(summary["airlock_mode"], "plausible_surrogate")

    def test_stream_disconnect_before_sse_headers_settles_spend_and_audits(self) -> None:
        pricing = {
            "frontier-airlock": ModelPricing(
                model="frontier-airlock", input_usd_per_1m=1.0, output_usd_per_1m=2.0, provider="frontier"
            ),
        }

        class _DispatchedStreamDispatcher:
            def dispatch(self, request: UpstreamRequest) -> UpstreamResult:
                if isinstance(request.decision.reservation, Reservation):
                    request.decision.reservation.mark_dispatched(1)
                return UpstreamResult(
                    provider_id="frontier-stub",
                    model=request.model,
                    content="",
                    chunks=["hello ", "world"],
                    input_tokens=20,
                    output_tokens=10,
                    actual_cost_usd=0.00004,
                )

        for endpoint, payload in (
            (
                "/v1/chat/completions",
                {
                    "model": "privacy:safe-frontier/frontier-airlock",
                    "stream": True,
                    "messages": [{"role": "user", "content": "Review timeline."}],
                },
            ),
            (
                "/v1/messages",
                {
                    "model": "privacy:safe-frontier/frontier-airlock",
                    "stream": True,
                    "max_tokens": 64,
                    "messages": [{"role": "user", "content": "Review timeline."}],
                },
            ),
        ):
            guard = SpendGuard(SpendBudget(max_cost_usd=1.00), pricing=pricing)
            avail = TierAvailability(
                local_available=False,
                local_fast=False,
                frontier_available=True,
                airlock_model="frontier-airlock",
                pricing=pricing,
                spend_guard=guard,
            )
            with PrivacyProxyServer(
                ProxyConfig(host="127.0.0.1", port=0, default_preset=Preset.SAFE_FRONTIER),
                router=PrivacyRouter(spend_guard=guard),
                availability=avail,
                dispatcher=_DispatchedStreamDispatcher(),
            ) as server:
                handler_cls = server._httpd.RequestHandlerClass
                with mock.patch.object(
                    handler_cls,
                    "_begin_sse_response",
                    side_effect=BrokenPipeError("client disconnected before SSE headers"),
                ):
                    try:
                        _http_request(server, "POST", endpoint, body=payload)
                    except Exception:
                        pass
                self.assertEqual(guard.reserved_usd, 0.0, endpoint)
                self.assertGreater(guard.spent_usd, 0.0, endpoint)
                entries, _ = server.ledger.recent_and_stats(limit=5)
                self.assertEqual(len(entries), 1, endpoint)
                self.assertEqual(entries[0]["status"], "error", endpoint)
                self.assertEqual(entries[0]["error_code"], "stream_interrupted", endpoint)

    def test_v2_cli_schema_exec_supports_xlsx_files(self) -> None:
        buf = io.BytesIO()
        ws_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            "<sheetData>"
            '<row r="1"><c r="A1" t="inlineStr"><is><t>category</t></is></c><c r="B1" t="inlineStr"><is><t>amount</t></is></c></row>'
            '<row r="2"><c r="A2" t="inlineStr"><is><t>Travel</t></is></c><c r="B2"><v>120.5</v></c></row>'
            '<row r="3"><c r="A3" t="inlineStr"><is><t>Travel</t></is></c><c r="B3"><v>79.5</v></c></row>'
            '<row r="4"><c r="A4" t="inlineStr"><is><t>Meals</t></is></c><c r="B4"><v>45</v></c></row>'
            "</sheetData></worksheet>"
        )
        wb_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>'
        )
        rels_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            'Target="worksheets/sheet1.xml"/></Relationships>'
        )
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("xl/worksheets/sheet1.xml", ws_xml.encode("utf-8"))
            zf.writestr("xl/workbook.xml", wb_xml.encode("utf-8"))
            zf.writestr("xl/_rels/workbook.xml.rels", rels_xml.encode("utf-8"))

        with tempfile.TemporaryDirectory() as tmp:
            xlsx_path = Path(tmp) / "expenses.xlsx"
            xlsx_path.write_bytes(buf.getvalue())
            out = io.StringIO()
            with redirect_stdout(out):
                rc = cli.main([
                    "schema-exec",
                    "--data",
                    str(xlsx_path),
                    "--task",
                    "Sum spend by category",
                    "--sql",
                    "SELECT category, SUM(amount) AS total FROM expenses GROUP BY category ORDER BY category",
                    "--json",
                ])
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertTrue(payload["local_only"])
            rows_by_cat = {r["category"]: r["total"] for r in payload["execution"]["rows"]}
            self.assertAlmostEqual(rows_by_cat["Travel"], 200.0)
            self.assertAlmostEqual(rows_by_cat["Meals"], 45.0)

    def test_v2_cli_persists_control_settings_0600_and_wires_live_mirror_providers(self) -> None:
        self.assertEqual(
            v2_cli.default_control_settings_path(),
            Path.home() / ".local" / "state" / "ai-privacy-kit" / "control-center.json",
        )
        self.assertIsNone(v2_cli.resolve_control_settings_path(":memory:"))
        self.assertIsNone(
            v2_cli.resolve_control_settings_path(
                None, env={"AI_PRIVACY_KIT_CONTROL_SETTINGS_PATH": ":memory:"}
            )
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings_path = root / "state" / "control-center.json"
            ledger_path = root / "state" / "audit.v2.jsonl"
            mirrors_root = root / "mirrors"
            vault_src = root / "sample-vault"
            vault_src.mkdir(parents=True)
            (vault_src / "public-note.md").write_text("# Notes\nProject Alpha summary.\n", encoding="utf-8")
            (vault_src / "health").mkdir()
            (vault_src / "health" / "annual-labs.md").write_text(
                "---\nsensitivity: strict\n---\nPatient Elena Lindqvist blood panel.\n",
                encoding="utf-8",
            )

            # 1. serve --check-only reports persisted path and supports :memory:
            out_check = io.StringIO()
            with redirect_stdout(out_check):
                rc_mem = cli.main([
                    "serve",
                    "--port", "0",
                    "--audit-log", str(ledger_path),
                    "--settings-path", ":memory:",
                    "--mirrors-root", str(mirrors_root),
                    "--check-only",
                    "--json",
                ])
            self.assertEqual(rc_mem, 0)
            mem_summary = json.loads(out_check.getvalue())
            self.assertIsNone(mem_summary["control_settings_path"])
            self.assertFalse(settings_path.exists())

            # 2. First proxy run persists settings to 0600 control-center.json (0700 parent dir)
            rt_cfg = v2_cli.load_runtime_config(
                {
                    "AI_PRIVACY_KIT_PROXY_PORT": "0",
                    "AI_PRIVACY_KIT_AUDIT_LEDGER": str(ledger_path),
                    "AI_PRIVACY_KIT_CONTROL_SETTINGS_PATH": str(settings_path),
                    "AI_PRIVACY_KIT_MIRRORS_ROOT": str(mirrors_root),
                }
            )
            self.assertEqual(rt_cfg.control_settings_path, settings_path)

            with v2_cli.build_default_proxy_server(rt_cfg) as srv1:
                # Empty mirrors_root fails safely to empty mirror_status & strict_excluded_files
                st0, _, raw0 = _http_request(srv1, "GET", "/v1/control/state")
                self.assertEqual(st0, 200)
                data0 = json.loads(raw0.decode("utf-8"))
                self.assertEqual(data0["strict_excluded_files"], [])
                self.assertEqual(data0["mirror_status"]["projects"], [])

                good_hdrs = {
                    "Origin": f"http://{srv1.host}:{srv1.port}",
                    "X-Privacy-Control-Token": srv1.control_token,
                }
                st_save, _, raw_save = _http_request(
                    srv1,
                    "POST",
                    "/v1/control/settings",
                    headers=good_hdrs,
                    body={
                        "reconciler_review_mode": "always",
                        "strict_file_policy": "ask_case_by_case",
                        "sandbox_max_turns": 5,
                        "custom_strip_terms": ["ProjectKestrel"],
                    },
                )
                self.assertEqual(st_save, 200)
                saved = json.loads(raw_save.decode("utf-8"))["settings"]
                self.assertEqual(saved["reconciler_review_mode"], "always")
                self.assertEqual(saved["strict_file_policy"], "ask_case_by_case")

            self.assertTrue(settings_path.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(settings_path).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(settings_path.parent).st_mode), 0o700)

            # 3. Onboard a synthetic vault mirror and restart proxy -> persisted settings + live mirror providers!
            out_onb = io.StringIO()
            with redirect_stdout(out_onb):
                rc_onb = cli.main([
                    "mirror", "onboard", str(vault_src),
                    "--project-id", "demo-vault",
                    "--profile", "vault",
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", str(settings_path),
                    "--no-verify-sandbox",
                    "--json",
                ])
            self.assertEqual(rc_onb, 0)

            with v2_cli.build_default_proxy_server(rt_cfg) as srv2:
                st2, _, raw2 = _http_request(srv2, "GET", "/v1/control/state")
                self.assertEqual(st2, 200)
                data2 = json.loads(raw2.decode("utf-8"))
                self.assertEqual(data2["settings"]["reconciler_review_mode"], "always")
                self.assertEqual(data2["settings"]["strict_file_policy"], "ask_case_by_case")
                self.assertEqual(data2["settings"]["sandbox_max_turns"], 5)
                self.assertEqual(data2["strict_excluded_files"], ["health/annual-labs.md"])
                ms2 = data2["mirror_status"]
                self.assertEqual(ms2["project_count"], 1)
                self.assertEqual(ms2["projects"][0]["name"], "demo-vault")
                self.assertEqual(ms2["projects"][0]["strict_excluded_count"], 1)
                self.assertNotIn("source_root", ms2["projects"][0])

            # 4. mirror ask loads the exact same persisted ControlCenterStore settings!
            captured_configs: list[Any] = []

            class _FakeAgentResult:
                status = "ok"
                final_answer = "Done."
                edited_files: tuple[str, ...] = ()
                error = ""

                def to_audit_dict(self) -> dict[str, Any]:
                    return {"status": "ok"}

            class _SpyAgent:
                def __init__(self, workspaces: Any, *, llm_fn: Any, config: Any, web_search_client: Any = None) -> None:
                    captured_configs.append(config)

                def run(self, prompt: str) -> _FakeAgentResult:
                    return _FakeAgentResult()

            with mock.patch("gateway.core.sandbox_agent.MaskedSandboxAgent", _SpyAgent):
                out_ask = io.StringIO()
                with redirect_stdout(out_ask):
                    rc_ask = cli.main([
                        "mirror", "ask", "Summarize project",
                        "--project-id", "demo-vault",
                        "--mirrors-root", str(mirrors_root),
                        "--settings-path", str(settings_path),
                        "--no-web-search",
                        "--json",
                    ])
            self.assertEqual(rc_ask, 0)
            self.assertEqual(len(captured_configs), 1)
            self.assertEqual(captured_configs[0].strict_file_policy, "ask_case_by_case")
            self.assertEqual(captured_configs[0].max_turns, 5)
            self.assertIn("ProjectKestrel", captured_configs[0].custom_strip_terms)

    def test_mirror_onboard_and_rotate_honor_persisted_settings_env_and_dangling_symlink_refusal(self) -> None:
        from gateway.core.control_center import ControlCenterStore
        from gateway.core.telemetry import TelemetrySecurityError

        # 1. Path normalization: Path(":memory:") -> None; empty string -> default_control_settings_path()
        self.assertIsNone(v2_cli.resolve_control_settings_path(Path(":memory:")))
        self.assertEqual(
            v2_cli.V2RuntimeConfig(control_settings_path="").control_settings_path,
            v2_cli.default_control_settings_path(),
        )
        self.assertIsNone(
            v2_cli.V2RuntimeConfig(control_settings_path=Path(":memory:")).control_settings_path
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings_path = root / "state" / "control-center.json"
            mirrors_root = root / "env-mirrors"
            vault_src = root / "vault-src"
            vault_src.mkdir(parents=True)
            (vault_src / "notes.md").write_text(
                "# Summary\nProjectKestrel and CliOnlyToken and LaterRotateToken.\n",
                encoding="utf-8",
            )
            (vault_src / "health").mkdir()
            (vault_src / "health" / "allowed-strict.md").write_text(
                "---\nsensitivity: strict\n---\nAllowed strict note for ProjectKestrel.\n",
                encoding="utf-8",
            )
            (vault_src / "health" / "blocked-strict.md").write_text(
                "---\nsensitivity: strict\n---\nPrivate strict blood panel.\n",
                encoding="utf-8",
            )

            # 2. Dangling symlink at control_settings_path must fail closed on read and in CLI.
            dangling_link = root / "dangling-settings.json"
            dangling_link.symlink_to(root / "missing-target.json")
            with self.assertRaises(TelemetrySecurityError):
                v2_cli._load_persisted_control_settings(dangling_link)
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc_sym = cli.main([
                    "mirror", "list",
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", str(dangling_link),
                ])
            self.assertNotEqual(rc_sym, 0)

            # 3. Persist Control Center settings and run mirror onboard WITHOUT --mirrors-root (using env var).
            store = ControlCenterStore(path=settings_path)
            store.update({
                "custom_strip_terms": ["ProjectKestrel"],
                "mirror_exclude_strict": True,
                "mirror_strict_allowlist": ["health/allowed-strict.md"],
            })

            with mock.patch.dict(os.environ, {"AI_PRIVACY_KIT_MIRRORS_ROOT": str(mirrors_root)}):
                out_onb = io.StringIO()
                with redirect_stdout(out_onb):
                    rc_onb = cli.main([
                        "mirror", "onboard", str(vault_src),
                        "--project-id", "env-vault",
                        "--profile", "vault",
                        "--strip", "CliOnlyToken",
                        "--settings-path", str(settings_path),
                        "--no-verify-sandbox",
                        "--json",
                    ])
            self.assertEqual(rc_onb, 0)
            onb_data = json.loads(out_onb.getvalue())
            mirror_dir = mirrors_root / "worktrees" / "env-vault"
            self.assertTrue(mirror_dir.is_dir(), "AI_PRIVACY_KIT_MIRRORS_ROOT must be honored by mirror onboard")
            notes_mirrored = (mirror_dir / "notes.md").read_text(encoding="utf-8")
            self.assertNotIn("ProjectKestrel", notes_mirrored)
            self.assertNotIn("CliOnlyToken", notes_mirrored)
            self.assertIn("LaterRotateToken", notes_mirrored)
            # Allowlisted strict note synced, non-allowlisted strict note excluded
            allowed_mirrored = (mirror_dir / "health" / "allowed-strict.md").read_text(encoding="utf-8")
            self.assertNotIn("ProjectKestrel", allowed_mirrored)
            self.assertIn("Allowed strict note", allowed_mirrored)
            blocked_mirrored = (mirror_dir / "health" / "blocked-strict.md").read_text(encoding="utf-8")
            self.assertNotIn("blood panel", blocked_mirrored)
            self.assertEqual(onb_data["sync"]["strict_excluded_count"], 1)

            # 3b. Explicit --include-strict overrides persisted mirror_exclude_strict=True on onboard.
            with mock.patch.dict(os.environ, {"AI_PRIVACY_KIT_MIRRORS_ROOT": str(mirrors_root)}):
                out_inc = io.StringIO()
                with redirect_stdout(out_inc):
                    rc_inc = cli.main([
                        "mirror", "onboard", str(vault_src),
                        "--project-id", "env-vault-inc",
                        "--profile", "vault",
                        "--include-strict",
                        "--settings-path", str(settings_path),
                        "--no-verify-sandbox",
                        "--json",
                    ])
            self.assertEqual(rc_inc, 0)
            self.assertEqual(json.loads(out_inc.getvalue())["sync"]["strict_excluded_count"], 0)

            # 4. Update persisted settings and run mirror rotate (also via AI_PRIVACY_KIT_MIRRORS_ROOT env).
            store.update({
                "custom_strip_terms": ["ProjectKestrel", "LaterRotateToken"],
                "mirror_exclude_strict": False,
            })
            with mock.patch.dict(os.environ, {"AI_PRIVACY_KIT_MIRRORS_ROOT": str(mirrors_root)}):
                out_rot = io.StringIO()
                with redirect_stdout(out_rot):
                    rc_rot = cli.main([
                        "mirror", "rotate",
                        "--project-id", "env-vault",
                        "--settings-path", str(settings_path),
                        "--json",
                    ])
            self.assertEqual(rc_rot, 0)
            rot_data = json.loads(out_rot.getvalue())
            self.assertEqual(rot_data["strict_excluded_count"], 0)
            notes_after_rotate = (mirror_dir / "notes.md").read_text(encoding="utf-8")
            self.assertNotIn("ProjectKestrel", notes_after_rotate)
            self.assertNotIn("LaterRotateToken", notes_after_rotate)
            blocked_after_rotate = (mirror_dir / "health" / "blocked-strict.md").read_text(encoding="utf-8")
            self.assertIn("blood panel", blocked_after_rotate)


if __name__ == "__main__":
    unittest.main()
