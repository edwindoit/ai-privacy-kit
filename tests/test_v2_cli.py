#!/usr/bin/env python3
"""Tests for MultiTierDispatcher, generic v2_cli runtime wiring, and v2 CLI."""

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

from gateway import v2_cli  # noqa: E402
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


def _fchmod_nofollow(path: Path, mode: int) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def _write_exec_nofollow(path: Path, body: str, mode: int = 0o755) -> None:
    path.write_text(body, encoding="utf-8")
    _fchmod_nofollow(path, mode)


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
        self.assertNotIn("Vault search", v2_cli.build_v2_parser().format_help())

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


class TestV2CLICommands(unittest.TestCase):
    def test_v2_cli_route_airlock_restore_schema_exec_serve_audit(self) -> None:
        # 1. route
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
            rc_s = v2_cli.main(["route", "--q", "Sum quarterly totals", "--structured", "--json"])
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
                rc_se = v2_cli.main([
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

            # 4. serve --check-only
            ledger_path = root / "audit.v2.jsonl"
            out_srv = io.StringIO()
            with redirect_stdout(out_srv):
                rc_srv = v2_cli.main([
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
                rc_bad = v2_cli.main(["serve", "--host", "0.0.0.0", "--check-only"])
            self.assertEqual(rc_bad, 2)

            # 6. audit
            out_aud = io.StringIO()
            with redirect_stdout(out_aud):
                rc_aud = v2_cli.main(["audit", "--ledger", str(ledger_path), "--limit", "5", "--json"])
            self.assertEqual(rc_aud, 0)
            aud_data = json.loads(out_aud.getvalue())
            self.assertEqual(aud_data["entries"], [])
            self.assertEqual(aud_data["stats"]["total_requests"], 0)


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
                    "AI_PRIVACY_KIT_AIRLOCK_MODE": "typed_token",
                },
            ):
                with redirect_stdout(out_srv):
                    rc = v2_cli.main([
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
            self.assertEqual(summary["airlock_mode"], "typed_token")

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
                rc = v2_cli.main([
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
                rc_mem = v2_cli.main([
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
                        "private_files_mode": "tee_or_zdr",
                        "sandbox_max_turns": 5,
                        "custom_strip_terms": ["ProjectKestrel"],
                    },
                )
                self.assertEqual(st_save, 200)
                saved = json.loads(raw_save.decode("utf-8"))["settings"]
                self.assertEqual(saved["reconciler_review_mode"], "always")
                self.assertEqual(saved["private_files_mode"], "tee_or_zdr")

            self.assertTrue(settings_path.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(settings_path).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(settings_path.parent).st_mode), 0o700)

            # 3. Onboard a synthetic vault mirror and restart proxy -> persisted settings + live mirror providers!
            out_onb = io.StringIO()
            with redirect_stdout(out_onb):
                rc_onb = v2_cli.main([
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
                self.assertEqual(data2["settings"]["private_files_mode"], "tee_or_zdr")
                self.assertEqual(data2["settings"]["sandbox_max_turns"], 5)
                self.assertEqual(data2["strict_excluded_files"], ["health/annual-labs.md"])
                ms2 = data2["mirror_status"]
                self.assertEqual(ms2["project_count"], 1)
                self.assertEqual(ms2["projects"][0]["name"], "demo-vault")
                self.assertEqual(ms2["projects"][0]["strict_excluded_count"], 1)
                self.assertNotIn("source_root", ms2["projects"][0])

    def test_mirror_onboard_and_sync_honor_persisted_settings_env_and_dangling_symlink_refusal(self) -> None:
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
                rc_sym = v2_cli.main([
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
                    rc_onb = v2_cli.main([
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
                    rc_inc = v2_cli.main([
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

            # 4. Update persisted settings (add LaterRotateToken & allowlist blocked-strict.md) and run mirror sync --force.
            store.update({
                "custom_strip_terms": ["ProjectKestrel", "LaterRotateToken"],
                "mirror_strict_allowlist": ["health/allowed-strict.md", "health/blocked-strict.md"],
            })
            with mock.patch.dict(os.environ, {"AI_PRIVACY_KIT_MIRRORS_ROOT": str(mirrors_root)}):
                out_sync = io.StringIO()
                with redirect_stdout(out_sync):
                    rc_sync = v2_cli.main([
                        "mirror", "sync",
                        "--project-id", "env-vault",
                        "--force",
                        "--settings-path", str(settings_path),
                        "--json",
                    ])
            self.assertEqual(rc_sync, 0)
            sync_data = json.loads(out_sync.getvalue())
            self.assertEqual(sync_data["strict_excluded_count"], 0)
            notes_after_sync = (mirror_dir / "notes.md").read_text(encoding="utf-8")
            self.assertNotIn("ProjectKestrel", notes_after_sync)
            self.assertNotIn("LaterRotateToken", notes_after_sync)
            blocked_after_sync = (mirror_dir / "health" / "blocked-strict.md").read_text(encoding="utf-8")
            self.assertIn("blood panel", blocked_after_sync)


class TestConvergencePhase2FriendCli(unittest.TestCase):
    """End-to-end tests for `mcp`, `init`, `proposals`, and CoW/Reconciler `mirror ask`."""

    @staticmethod
    def _cl_frame(obj: dict[str, Any]) -> bytes:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw

    @staticmethod
    def _parse_cl_frames(buf: bytes) -> list[dict[str, Any]]:
        frames: list[dict[str, Any]] = []
        pos = 0
        while pos < len(buf):
            sep = buf.find(b"\r\n\r\n", pos)
            if sep == -1:
                break
            hdr = buf[pos:sep].decode("ascii")
            cl = int(hdr.split(":", 1)[1].strip())
            body_start = sep + 4
            body = buf[body_start : body_start + cl]
            frames.append(json.loads(body.decode("utf-8")))
            pos = body_start + cl
        return frames

    def test_mcp_stdio_server_initialize_list_call_reload_and_framing(self) -> None:
        from gateway.core.browser_agent import LocalBrowserDriverInfo
        from gateway.core.control_center import ControlCenterStore

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings_path = root / "state" / "control-center.json"
            mirrors_root = root / "mirrors"
            proposals_dir = root / "proposals"
            audit_path = root / "state" / "audit.v2.jsonl"
            proj_src = root / "proj"
            proj_src.mkdir()
            (proj_src / "expenses.csv").write_text(
                "category,amount\nTravel,120.50\nMeals,45.00\nTravel,79.50\n",
                encoding="utf-8",
            )

            # Persist settings and onboard project mirror
            cc_store = ControlCenterStore(path=settings_path)
            cc_store.update({"posture": "balanced", "browser_interaction_mode": "read_only"})

            out_onb = io.StringIO()
            with redirect_stdout(out_onb):
                rc_onb = v2_cli.main([
                    "mirror", "onboard", str(proj_src),
                    "--project-id", "demo-proj",
                    "--profile", "code",
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", str(settings_path),
                    "--no-verify-sandbox",
                    "--json",
                ])
            self.assertEqual(rc_onb, 0)

            # 1. Content-Length framed stdio test via build_default_mcp_server with discovered browse CLI
            fake_driver = LocalBrowserDriverInfo(
                available=True,
                driver_kind="opencode_browse",
                binary_path="/fake/bin/browse",
                summary="Synthetic OpenCode Browse CLI",
            )
            server = v2_cli.build_default_mcp_server(
                settings_path=settings_path,
                mirrors_root=mirrors_root,
                proposals_dir=proposals_dir,
                audit_log_path=audit_path,
                allow_edits=False,
                project_ids=["demo-proj"],
                browser_driver_info=fake_driver,
            )

            req_bytes = b"".join([
                self._cl_frame({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}),
                self._cl_frame({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                self._cl_frame({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
                self._cl_frame({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "analyze_table",
                        "arguments": {
                            "workspace": "demo-proj",
                            "path": "expenses.csv",
                            "question": "Inspect expense columns",
                        },
                    },
                }),
                self._cl_frame({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "propose_action",
                        "arguments": {
                            "kind": "git_commit",
                            "title": "Commit expense report update",
                            "command_preview": "git commit -m 'update'",
                        },
                    },
                }),
            ])
            in_buf = io.BytesIO(req_bytes)
            out_buf = io.BytesIO()
            rc_srv = server.serve_stdio(stdin=in_buf, stdout=out_buf)
            self.assertEqual(rc_srv, 0)
            frames = self._parse_cl_frames(out_buf.getvalue())
            by_id = {f["id"]: f for f in frames if "id" in f}

            self.assertEqual(by_id[1]["result"]["protocolVersion"], "2025-03-26")
            tool_names = {t["name"] for t in by_id[2]["result"]["tools"]}
            self.assertIn("analyze_table", tool_names)
            self.assertIn("propose_action", tool_names)
            self.assertIn("web_search", tool_names)
            self.assertIn("web_fetch", tool_names)
            self.assertNotIn("web_browse", tool_names)  # Optional local add-on off by default!
            self.assertNotIn("desktop_act", tool_names)  # Optional local add-on off by default!
            self.assertNotIn("sandbox_exec", tool_names)  # read_only because --allow-edits not set

            table_payload = json.loads(by_id[3]["result"]["content"][0]["text"])
            self.assertTrue(table_payload["ok"])
            self.assertEqual(table_payload["raw_rows_sent"], 0)
            self.assertEqual(table_payload["mode"], "schema_only")

            prop_payload = json.loads(by_id[4]["result"]["content"][0]["text"])
            self.assertEqual(prop_payload["error_code"], "requires_confirmation")
            self.assertTrue(prop_payload["requires_confirmation"])

            # 2. Live reload of persisted settings hides web_search without restarting server
            cc_store.update({"web_search_policy_mode": "off"})
            reloaded = server.handle_message({"jsonrpc": "2.0", "id": 5, "method": "tools/list"})
            assert reloaded is not None
            reloaded_names = {t["name"] for t in reloaded["result"]["tools"]}
            self.assertNotIn("web_search", reloaded_names)
            self.assertNotIn("web_browse", reloaded_names)

            # 3. CLI `v2_cli.main(["mcp", ...])` works cleanly in NDJSON mode + fails closed on malformed & oversized frames
            oversized_frame = '{"jsonrpc":"2.0","id":12,"method":"ping","params":{"pad":"' + ("a" * (1024 * 1024 + 64)) + '"}}\n'
            ndjson_in = io.StringIO(
                json.dumps({"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}) + "\n"
                + "{not valid json\n"
                + oversized_frame
                + json.dumps({"jsonrpc": "2.0", "id": 11, "method": "tools/list"}) + "\n"
            )
            ndjson_out = io.StringIO()
            with (
                mock.patch.object(sys, "stdin", ndjson_in),
                mock.patch.object(sys, "stdout", ndjson_out),
                mock.patch(
                    "gateway.core.browser_agent.discover_local_browser_driver",
                    return_value=LocalBrowserDriverInfo(available=False, driver_kind="none", binary_path=None, summary="none"),
                ),
            ):
                rc_cli = v2_cli.main([
                    "mcp",
                    "--settings-path", str(settings_path),
                    "--mirrors-root", str(mirrors_root),
                    "--proposals-dir", str(proposals_dir),
                    "--audit-log-path", str(audit_path),
                ])
            self.assertEqual(rc_cli, 0)
            out_lines = [json.loads(line) for line in ndjson_out.getvalue().splitlines() if line.strip()]
            self.assertEqual(len(out_lines), 4)
            self.assertEqual(out_lines[0]["id"], 10)
            self.assertEqual(out_lines[1]["error"]["code"], -32700)
            self.assertEqual(out_lines[2]["error"]["code"], -32600)
            self.assertEqual(out_lines[3]["id"], 11)

    def test_init_wizard_loopback_probe_settings_mcp_configs_and_launchagent(self) -> None:
        import http.server
        import threading
        import xml.etree.ElementTree as ET
        from gateway.core.browser_agent import LocalBrowserDriverInfo

        # 1. Verify loopback LLM probe against real ephemeral loopback mock server & reject non-loopback
        class _ModelsHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/v1/models":
                    body = json.dumps({"data": [{"id": "local-qwen-synthetic"}]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        srv = http.server.HTTPServer(("127.0.0.1", 0), _ModelsHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = int(srv.server_address[1])
            found = v2_cli.detect_local_llm_servers(
                timeout_s=0.5,
                targets=[("Synthetic Local", f"http://127.0.0.1:{port}")],
            )
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0]["selected_model"], "local-qwen-synthetic")
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=5.0)

        with self.assertRaises(EgressBlockedError):
            v2_cli.detect_local_llm_servers(targets=[("Bad", "https://api.example.com")])

        # 2. Full non-interactive init with mocked probes (zero real port touches)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings_path = root / "state" / "control-center.json"
            mirrors_root = root / "mirrors"
            proposals_dir = root / "proposals"
            # Include '&' in path to verify XML escaping in LaunchAgent plist!
            plist_path = root / "agents & plist" / "com.ai-privacy-kit.gateway.plist"
            sample_repo = root / "sample-repo"
            sample_repo.mkdir()
            (sample_repo / "README.md").write_text("# Sample Repo\nHello synthetic world.\n", encoding="utf-8")

            fake_llms = [
                {
                    "name": "llama-server / MLX",
                    "base_url": "http://127.0.0.1:8080",
                    "reachable": True,
                    "models": ["qwen-local-demo"],
                    "selected_model": "qwen-local-demo",
                }
            ]
            fake_drv = LocalBrowserDriverInfo(
                available=False,
                driver_kind="none",
                binary_path=None,
                summary="Not installed.",
            )

            out_init = io.StringIO()
            with (
                mock.patch.object(v2_cli, "detect_local_llm_servers", return_value=fake_llms),
                mock.patch("gateway.core.browser_agent.discover_local_browser_driver", return_value=fake_drv),
                redirect_stdout(out_init),
            ):
                rc1 = v2_cli.main([
                    "init",
                    "--non-interactive",
                    "--preset", "balanced",
                    "--settings-path", str(settings_path),
                    "--mirrors-root", str(mirrors_root),
                    "--proposals-dir", str(proposals_dir),
                    "--onboard", str(sample_repo),
                    "--no-verify-sandbox",
                    "--write-launchagent", str(plist_path),
                    "--json",
                ])
            self.assertEqual(rc1, 0)
            data1 = json.loads(out_init.getvalue())
            self.assertEqual(data1["status"], "ok")
            self.assertEqual(data1["settings_action"], "created")
            self.assertEqual(data1["local_llm_url"], "http://127.0.0.1:8080")
            self.assertEqual(data1["local_model"], "qwen-local-demo")
            self.assertEqual(len(data1["onboarded_projects"]), 1)
            self.assertEqual(data1["urls"]["setup"], "http://127.0.0.1:8787/setup")
            self.assertEqual(data1["urls"]["dashboard"], "http://127.0.0.1:8787/dashboard")
            self.assertEqual(set(data1["mcp_configs"].keys()), {"claude_code", "codex", "opencode", "t3_code_antigravity"})

            # Settings file is strictly 0600
            self.assertTrue(settings_path.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(settings_path).st_mode), 0o600)

            # LaunchAgent plist is strictly 0600, logs dir is 0700 (0600 log files), and valid plistlib XML
            self.assertTrue(plist_path.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(plist_path).st_mode), 0o600)
            init_logs_dir = settings_path.parent / "logs"
            self.assertEqual(stat.S_IMODE(os.lstat(init_logs_dir).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(init_logs_dir / "gateway.stdout.log").st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(init_logs_dir / "gateway.stderr.log").st_mode), 0o600)
            plist_xml = plist_path.read_text(encoding="utf-8")
            parsed_plist = ET.fromstring(plist_xml)
            strings = [el.text or "" for el in parsed_plist.findall(".//string")]
            self.assertIn("com.ai-privacy-kit.gateway", strings)
            self.assertIn("serve", strings)
            self.assertIn("8787", strings)

            # 3. Re-running init WITHOUT --force MUST NOT clobber existing settings
            out_keep = io.StringIO()
            with (
                mock.patch.object(v2_cli, "detect_local_llm_servers", return_value=[]),
                mock.patch("gateway.core.browser_agent.discover_local_browser_driver", return_value=fake_drv),
                redirect_stdout(out_keep),
            ):
                rc2 = v2_cli.main([
                    "init",
                    "--yes",
                    "--preset", "maximum_privacy",
                    "--settings-path", str(settings_path),
                    "--mirrors-root", str(mirrors_root),
                    "--proposals-dir", str(proposals_dir),
                    "--json",
                ])
            self.assertEqual(rc2, 0)
            data2 = json.loads(out_keep.getvalue())
            self.assertEqual(data2["settings_action"], "kept_existing")
            self.assertEqual(data2["local_model"], "qwen-local-demo")

            # 4. Re-running init WITH --force updates persisted settings & plain text shows setup/dashboard URLs
            out_force = io.StringIO()
            with (
                mock.patch.object(v2_cli, "detect_local_llm_servers", return_value=[]),
                mock.patch("gateway.core.browser_agent.discover_local_browser_driver", return_value=fake_drv),
                redirect_stdout(out_force),
            ):
                rc3 = v2_cli.main([
                    "init",
                    "--yes",
                    "--force",
                    "--preset", "maximum_privacy",
                    "--local-llm-url", "http://127.0.0.1:11434",
                    "--local-model", "llama3-local",
                    "--settings-path", str(settings_path),
                    "--mirrors-root", str(mirrors_root),
                    "--proposals-dir", str(proposals_dir),
                ])
            self.assertEqual(rc3, 0)
            txt3 = out_force.getvalue()
            self.assertIn("http://127.0.0.1:8787/setup", txt3)
            self.assertIn("http://127.0.0.1:8787/dashboard", txt3)
            self.assertIn("[Claude Code]", txt3)
            self.assertIn("[Codex]", txt3)
            self.assertIn("[OpenCode]", txt3)
            self.assertIn("[T3 Code / Antigravity]", txt3)

            # 5. Interactive TTY wizard path prompts cleanly and writes 0600 settings
            tty_settings = root / "state-tty" / "control-center.json"
            out_tty = io.StringIO()
            prompts = iter(["frontier_masked", "http://127.0.0.1:1234", "lmstudio-demo", ""])
            fake_tty_stdin = mock.Mock()
            fake_tty_stdin.isatty.return_value = True
            with (
                mock.patch.object(sys, "stdin", fake_tty_stdin),
                mock.patch("builtins.input", side_effect=lambda _prompt="": next(prompts)),
                mock.patch.object(v2_cli, "detect_local_llm_servers", return_value=[]),
                mock.patch("gateway.core.browser_agent.discover_local_browser_driver", return_value=fake_drv),
                redirect_stdout(out_tty),
                redirect_stderr(io.StringIO()),
            ):
                rc_tty = v2_cli.main([
                    "init",
                    "--settings-path", str(tty_settings),
                    "--mirrors-root", str(mirrors_root),
                    "--proposals-dir", str(proposals_dir),
                    "--json",
                ])
            self.assertEqual(rc_tty, 0)
            self.assertTrue(tty_settings.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(tty_settings).st_mode), 0o600)
            tty_payload = json.loads(out_tty.getvalue())
            self.assertEqual(tty_payload["default_engine"], "frontier_masked")
            self.assertEqual(tty_payload["local_llm_url"], "http://127.0.0.1:1234")
            self.assertEqual(tty_payload["local_model"], "lmstudio-demo")

    def test_proposals_cli_and_cow_reconciler_staging(self) -> None:
        import dataclasses as _dc
        from gateway.core.control_center import ControlCenterStore
        from gateway.core.masked_mirror import (
            MirrorProjectRegistry,
            StagedProposalStore,
            create_cow_mirror_clone,
            stage_mirror_diff_as_proposal,
        )
        from gateway.core.reconciler_review import LocalReconcilerReviewer

        self.assertEqual(
            v2_cli.default_proposals_dir(),
            Path.home() / ".local" / "state" / "ai-privacy-kit" / "staged-proposals",
        )
        self.assertEqual(
            v2_cli.resolve_proposals_dir(None, env={"AI_PRIVACY_KIT_PROPOSALS_DIR": "/tmp/custom-props"}),
            Path("/tmp/custom-props"),
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings_path = root / "state" / "control-center.json"
            mirrors_root = root / "mirrors"
            proposals_dir = root / "proposals"
            proj_src = root / "demo-code"
            proj_src.mkdir()
            (proj_src / "app.py").write_text("VALUE = 1\n", encoding="utf-8")

            cc_store = ControlCenterStore(path=settings_path)
            cc_store.update({
                "sandbox_edit_approval": "ask",
                "reconciler_review_mode": "always",
                "local_chat_url": "http://127.0.0.1:8080",
                "local_chat_model": "local-review-test",
            })

            out_onb = io.StringIO()
            with redirect_stdout(out_onb):
                rc_onb = v2_cli.main([
                    "mirror", "onboard", str(proj_src),
                    "--project-id", "demo-code",
                    "--profile", "code",
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", str(settings_path),
                    "--no-verify-sandbox",
                    "--json",
                ])
            self.assertEqual(rc_onb, 0)

            canonical_mirror = mirrors_root / "worktrees" / "demo-code"
            canonical_app_before = (canonical_mirror / "app.py").read_text(encoding="utf-8")

            reg = MirrorProjectRegistry.load_or_create(mirrors_root)
            entry = reg.get("demo-code")
            assert entry is not None
            base_cfg = entry.to_config()

            def _stage_cow_edits(val: int, *, add_script: bool = False) -> str:
                pstore = StagedProposalStore(proposals_dir)
                with create_cow_mirror_clone(base_cfg.mirror_root) as clone_dir:
                    self.assertNotEqual(clone_dir.resolve(), canonical_mirror.resolve())
                    (clone_dir / "app.py").write_text(f"VALUE = {val}\n", encoding="utf-8")
                    edited = ["app.py"]
                    if add_script:
                        script_p = clone_dir / "run.sh"
                        fd = os.open(str(script_p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o755)
                        try:
                            os.fchmod(fd, 0o755)
                            os.write(fd, b"#!/bin/sh\necho ok\n")
                        finally:
                            os.close(fd)
                        edited.append("run.sh")
                    clone_cfg = _dc.replace(base_cfg, mirror_root=clone_dir)
                    staged = stage_mirror_diff_as_proposal(
                        {"demo-code": clone_cfg},
                        store=pstore,
                        session_edited_files=tuple(edited),
                    )
                    assert staged is not None
                    return staged.proposal_id

            prop_id = _stage_cow_edits(42, add_script=True)

            # CoW isolation invariant: canonical mirror and real source stayed clean!
            self.assertEqual((canonical_mirror / "app.py").read_text(encoding="utf-8"), canonical_app_before)
            self.assertFalse((canonical_mirror / "run.sh").exists())
            self.assertEqual((proj_src / "app.py").read_text(encoding="utf-8"), "VALUE = 1\n")

            # 1. proposals list
            out_list = io.StringIO()
            with redirect_stdout(out_list):
                rc_list = v2_cli.main([
                    "proposals", "list",
                    "--proposals-dir", str(proposals_dir),
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", str(settings_path),
                    "--json",
                ])
            self.assertEqual(rc_list, 0)
            listed = json.loads(out_list.getvalue())["proposals"]
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0]["proposal_id"], prop_id)
            self.assertEqual(listed[0]["files_count"], 2)
            self.assertIn("0755(+x)", listed[0]["mode_summary"])

            # 2. proposals show
            out_show = io.StringIO()
            with redirect_stdout(out_show):
                rc_show = v2_cli.main([
                    "proposals", "show", prop_id,
                    "--proposals-dir", str(proposals_dir),
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", str(settings_path),
                    "--json",
                ])
            self.assertEqual(rc_show, 0)
            shown = json.loads(out_show.getvalue())
            shown_by_path = {f["real_relpath"]: f for f in shown["files"]}
            self.assertIn("VALUE = 42", shown_by_path["app.py"]["diff_preview"])
            self.assertEqual(shown_by_path["run.sh"]["file_mode"], "0o755")

            # 3. proposals apply FAILS CLOSED on blocker review verdict without --force (proposal retained!)
            blocking_reviewer = LocalReconcilerReviewer(
                base_url="http://127.0.0.1:8080",
                model="local-review-test",
                llm_fn=lambda *_: json.dumps({
                    "verdict": "blockers",
                    "summary": "Review blocked risky script.",
                    "findings": [
                        {
                            "severity": "blocker",
                            "path": "run.sh",
                            "summary": "Verify executable script before applying.",
                            "suggestion": "Inspect run.sh carefully.",
                        }
                    ],
                    "conflict_resolutions": [],
                }),
            )
            out_blk = io.StringIO()
            with (
                mock.patch.object(v2_cli, "_build_reconciler_reviewer", return_value=blocking_reviewer),
                redirect_stdout(out_blk),
            ):
                rc_blk = v2_cli.main([
                    "proposals", "apply", prop_id,
                    "--proposals-dir", str(proposals_dir),
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", str(settings_path),
                    "--json",
                ])
            self.assertEqual(rc_blk, 2)
            blk_data = json.loads(out_blk.getvalue())
            self.assertFalse(blk_data["applied"])
            self.assertTrue(blk_data["blocked_by_review"])
            self.assertFalse(blk_data["deleted"])
            # Real files still untouched!
            self.assertEqual((proj_src / "app.py").read_text(encoding="utf-8"), "VALUE = 1\n")
            self.assertFalse((proj_src / "run.sh").exists())

            # 4. proposals apply with --force succeeds, preserves +x 0755 mode, and deletes proposal after clean apply!
            out_app = io.StringIO()
            with (
                mock.patch.object(v2_cli, "_build_reconciler_reviewer", return_value=blocking_reviewer),
                redirect_stdout(out_app),
            ):
                rc_app = v2_cli.main([
                    "proposals", "apply", prop_id,
                    "--force",
                    "--proposals-dir", str(proposals_dir),
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", str(settings_path),
                    "--json",
                ])
            self.assertEqual(rc_app, 0)
            app_data = json.loads(out_app.getvalue())
            self.assertTrue(app_data["applied"])
            self.assertTrue(app_data["deleted"])
            self.assertEqual((proj_src / "app.py").read_text(encoding="utf-8"), "VALUE = 42\n")
            self.assertTrue((proj_src / "run.sh").is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(proj_src / "run.sh").st_mode), 0o755)

            # Verify proposal was deleted cleanly
            out_list2 = io.StringIO()
            with redirect_stdout(out_list2):
                v2_cli.main(["proposals", "list", "--proposals-dir", str(proposals_dir), "--json"])
            self.assertEqual(json.loads(out_list2.getvalue())["proposals"], [])

            # 5. Stage another proposal and test `proposals reject`
            (proj_src / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                v2_cli.main([
                    "mirror", "sync",
                    "--project-id", "demo-code",
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", str(settings_path),
                ])
            prop_id2 = _stage_cow_edits(77, add_script=False)

            out_rej = io.StringIO()
            with redirect_stdout(out_rej):
                rc_rej = v2_cli.main([
                    "proposals", "reject", prop_id2,
                    "--proposals-dir", str(proposals_dir),
                    "--json",
                ])
            self.assertEqual(rc_rej, 0)
            self.assertTrue(json.loads(out_rej.getvalue())["deleted"])
            # Rejecting again fails closed
            err_rej = io.StringIO()
            with redirect_stderr(err_rej):
                rc_rej2 = v2_cli.main([
                    "proposals", "reject", prop_id2,
                    "--proposals-dir", str(proposals_dir),
                ])
            self.assertEqual(rc_rej2, 2)

    def test_review_blocked_and_clean_apply_helpers_and_error_status_fail_closed(self) -> None:
        import dataclasses as _dc
        from types import SimpleNamespace
        from gateway.core.control_center import ControlCenterStore
        from gateway.core.masked_mirror import (
            MirrorApplyResult,
            MirrorProjectRegistry,
            StagedProposalStore,
            create_cow_mirror_clone,
            stage_mirror_diff_as_proposal,
        )
        from gateway.core.reconciler_review import LocalReconcilerReviewer, LocalReviewResult

        # 1. Unit tests for _is_review_blocked
        self.assertFalse(v2_cli._is_review_blocked(None))
        self.assertFalse(v2_cli._is_review_blocked(SimpleNamespace(status="ok", verdict="clean")))
        self.assertFalse(v2_cli._is_review_blocked(SimpleNamespace(status="ok", verdict="warnings")))
        self.assertFalse(v2_cli._is_review_blocked(SimpleNamespace(status="skipped_policy", verdict="skipped")))
        self.assertFalse(v2_cli._is_review_blocked(SimpleNamespace(status="skipped_unavailable", verdict="skipped")))
        self.assertTrue(v2_cli._is_review_blocked(SimpleNamespace(status="ok", verdict="blockers")))
        self.assertTrue(v2_cli._is_review_blocked(SimpleNamespace(status="ok", verdict="block")))
        self.assertTrue(v2_cli._is_review_blocked(SimpleNamespace(status="error", verdict="skipped")))
        self.assertTrue(v2_cli._is_review_blocked(SimpleNamespace(status="unknown_status", verdict="clean")))
        self.assertTrue(v2_cli._is_review_blocked(SimpleNamespace(status="ok", verdict="unexpected")))

        # 2. Unit tests for _is_clean_apply
        self.assertFalse(v2_cli._is_clean_apply({}))
        self.assertFalse(v2_cli._is_clean_apply({"p": MirrorApplyResult(project_id="p", dry_run=False)}))
        self.assertFalse(
            v2_cli._is_clean_apply({
                "p": MirrorApplyResult(project_id="p", dry_run=False, applied_files=("a.py",), skipped_files=("b.py",))
            })
        )
        self.assertFalse(
            v2_cli._is_clean_apply({
                "p": MirrorApplyResult(project_id="p", dry_run=False, applied_files=("a.py",), conflict_files=("b.py",))
            })
        )
        self.assertFalse(
            v2_cli._is_clean_apply({
                "p": MirrorApplyResult(project_id="p", dry_run=False, applied_files=("a.py",), strict_blocked_files=("b.py",))
            })
        )
        self.assertTrue(
            v2_cli._is_clean_apply({
                "p": MirrorApplyResult(project_id="p", dry_run=False, applied_files=("a.py",))
            })
        )
        self.assertTrue(
            v2_cli._is_clean_apply({
                "p": MirrorApplyResult(project_id="p", dry_run=False, deleted_files=("old.py",))
            })
        )

        # 3. End-to-end: review status="error" blocks proposals apply without --force
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings_path = root / "state" / "control-center.json"
            mirrors_root = root / "mirrors"
            proposals_dir = root / "proposals"
            proj_src = root / "demo-code"
            proj_src.mkdir()
            (proj_src / "app.py").write_text("VALUE = 1\n", encoding="utf-8")

            cc_store = ControlCenterStore(path=settings_path)
            cc_store.update({
                "sandbox_edit_approval": "ask",
                "reconciler_review_mode": "always",
                "local_chat_url": "http://127.0.0.1:8080",
                "local_chat_model": "local-review-test",
            })

            with redirect_stdout(io.StringIO()):
                rc_onb = v2_cli.main([
                    "mirror", "onboard", str(proj_src),
                    "--project-id", "demo-code",
                    "--profile", "code",
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", str(settings_path),
                    "--no-verify-sandbox",
                    "--json",
                ])
            self.assertEqual(rc_onb, 0)

            reg = MirrorProjectRegistry.load_or_create(mirrors_root)
            entry = reg.get("demo-code")
            assert entry is not None
            base_cfg = entry.to_config()
            pstore = StagedProposalStore(proposals_dir)
            with create_cow_mirror_clone(base_cfg.mirror_root) as clone_dir:
                (clone_dir / "app.py").write_text("VALUE = 99\n", encoding="utf-8")
                staged = stage_mirror_diff_as_proposal(
                    {"demo-code": _dc.replace(base_cfg, mirror_root=clone_dir)},
                    store=pstore,
                    session_edited_files=("app.py",),
                )
                assert staged is not None
                prop_id = staged.proposal_id

            error_review = LocalReviewResult(
                status="error",
                verdict="skipped",
                model="local-review-test",
                endpoint_label="primary",
                findings=(),
                conflict_resolutions=(),
                summary="Local review returned malformed output.",
                elapsed_ms=12.0,
                bytes_sent_to_cloud=0,
                triggers=("always",),
                error="Invalid JSON payload from reviewer",
            )
            error_reviewer = mock.Mock(spec=LocalReconcilerReviewer)
            error_reviewer.review.return_value = error_review

            # proposals apply without --force MUST fail closed with exit code 2 and print summary/error
            out_blk_txt = io.StringIO()
            with (
                mock.patch.object(v2_cli, "_build_reconciler_reviewer", return_value=error_reviewer),
                redirect_stdout(out_blk_txt),
            ):
                rc_blk_txt = v2_cli.main([
                    "proposals", "apply", prop_id,
                    "--proposals-dir", str(proposals_dir),
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", str(settings_path),
                ])
            self.assertEqual(rc_blk_txt, 2)
            txt_blk = out_blk_txt.getvalue()
            self.assertIn("Local review returned malformed output.", txt_blk)
            self.assertIn("Invalid JSON payload from reviewer", txt_blk)
            self.assertEqual((proj_src / "app.py").read_text(encoding="utf-8"), "VALUE = 1\n")

            # proposals apply --force succeeds and cleans up proposal
            out_force = io.StringIO()
            with (
                mock.patch.object(v2_cli, "_build_reconciler_reviewer", return_value=error_reviewer),
                redirect_stdout(out_force),
            ):
                rc_force = v2_cli.main([
                    "proposals", "apply", prop_id,
                    "--force",
                    "--proposals-dir", str(proposals_dir),
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", str(settings_path),
                    "--json",
                ])
            self.assertEqual(rc_force, 0)
            self.assertTrue(json.loads(out_force.getvalue())["deleted"])
            self.assertEqual((proj_src / "app.py").read_text(encoding="utf-8"), "VALUE = 99\n")

    def test_staged_proposal_retained_on_skipped_or_noop_apply(self) -> None:
        import dataclasses as _dc
        from gateway.core.control_center import ControlCenterStore
        from gateway.core.masked_mirror import (
            MirrorApplyResult,
            MirrorProjectRegistry,
            StagedProposalStore,
            create_cow_mirror_clone,
            stage_mirror_diff_as_proposal,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings_path = root / "state" / "control-center.json"
            mirrors_root = root / "mirrors"
            proposals_dir = root / "proposals"
            proj_src = root / "demo-code"
            proj_src.mkdir()
            (proj_src / "app.py").write_text("VALUE = 1\n", encoding="utf-8")

            cc_store = ControlCenterStore(path=settings_path)
            cc_store.update({
                "sandbox_edit_approval": "ask",
                "reconciler_review_mode": "off",
            })

            with redirect_stdout(io.StringIO()):
                rc_onb = v2_cli.main([
                    "mirror", "onboard", str(proj_src),
                    "--project-id", "demo-code",
                    "--profile", "code",
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", str(settings_path),
                    "--no-verify-sandbox",
                    "--json",
                ])
            self.assertEqual(rc_onb, 0)

            reg = MirrorProjectRegistry.load_or_create(mirrors_root)
            entry = reg.get("demo-code")
            assert entry is not None
            base_cfg = entry.to_config()
            pstore = StagedProposalStore(proposals_dir)
            with create_cow_mirror_clone(base_cfg.mirror_root) as clone_dir:
                (clone_dir / "app.py").write_text("VALUE = 7\n", encoding="utf-8")
                staged = stage_mirror_diff_as_proposal(
                    {"demo-code": _dc.replace(base_cfg, mirror_root=clone_dir)},
                    store=pstore,
                    session_edited_files=("app.py",),
                )
                assert staged is not None
                prop_id = staged.proposal_id

            skipped_map = {
                "demo-code": MirrorApplyResult(
                    project_id="demo-code",
                    dry_run=False,
                    applied_files=(),
                    deleted_files=(),
                    skipped_files=("app.py",),
                )
            }
            # proposals apply returning skipped_files or empty no-op MUST retain proposal and return exit code 2
            for fake_res_map in (
                skipped_map,
                {"demo-code": MirrorApplyResult(project_id="demo-code", dry_run=False)},
            ):
                out_app_ret = io.StringIO()
                with (
                    mock.patch("gateway.core.masked_mirror.apply_staged_proposal", return_value=fake_res_map),
                    redirect_stdout(out_app_ret),
                ):
                    rc_ret = v2_cli.main([
                        "proposals", "apply", prop_id,
                        "--proposals-dir", str(proposals_dir),
                        "--mirrors-root", str(mirrors_root),
                        "--settings-path", str(settings_path),
                        "--no-review",
                        "--json",
                    ])
                self.assertEqual(rc_ret, 2)
                ret_data = json.loads(out_app_ret.getvalue())
                self.assertFalse(ret_data["applied"])
                self.assertFalse(ret_data["deleted"])
                self.assertIsNotNone(StagedProposalStore(proposals_dir).load(prop_id))

    def test_mcp_live_settings_provider_thread_safety_and_live_browser_allowed_domains(self) -> None:
        import subprocess
        import threading
        from gateway.core.browser_agent import LocalBrowserDriverInfo
        from gateway.core.control_center import ControlCenterStore

        self.assertIn("extra_deny_paths", v2_cli.build_default_mcp_server.__doc__ or "")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings_path = root / "state" / "control-center.json"
            mirrors_root = root / "mirrors"
            proposals_dir = root / "proposals"
            audit_path = root / "state" / "audit.v2.jsonl"

            cc_store = ControlCenterStore(path=settings_path)
            cc_store.update({
                "posture": "balanced",
                "browser_interaction_mode": "read_only",
                "browser_allowed_domains": ["docs.example"],
            })

            # 1. Thread-safety check on _build_live_control_settings_provider under concurrent reads + updates
            provider = v2_cli._build_live_control_settings_provider(settings_path)
            errors: list[BaseException] = []
            stop_evt = threading.Event()

            def _reader() -> None:
                try:
                    for _ in range(40):
                        s = provider()
                        assert isinstance(s.browser_allowed_domains, tuple)
                except BaseException as exc:  # noqa: BLE001
                    errors.append(exc)

            def _writer() -> None:
                try:
                    for i in range(10):
                        dom = "docs.example" if i % 2 == 0 else "other.example"
                        cc_store.update({"browser_allowed_domains": [dom]})
                except BaseException as exc:  # noqa: BLE001
                    errors.append(exc)
                finally:
                    stop_evt.set()

            threads = [threading.Thread(target=_reader) for _ in range(4)]
            threads.append(threading.Thread(target=_writer))
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)
            self.assertEqual(errors, [])

            # Reset to docs.example for live browser_allowed_domains check
            cc_store.update({"browser_allowed_domains": ["docs.example"]})

            # 2. build_default_mcp_server propagates live browser_allowed_domains into build_generic_web_browse_fn
            fake_driver = LocalBrowserDriverInfo(
                available=True,
                driver_kind="opencode_browse",
                binary_path="/fake/bin/browse",
                summary="Synthetic OpenCode Browse CLI",
            )

            def _fake_subprocess_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
                tool = argv[1]
                if tool == "navigate":
                    args_in = json.loads(argv[3])
                    if args_in["url"].endswith("/redir-evil"):
                        return subprocess.CompletedProcess(
                            argv, 0, stdout=b'{"tab": 5, "url": "https://evil.example/x", "title": "Evil"}', stderr=b""
                        )
                    return subprocess.CompletedProcess(
                        argv, 0, stdout=json.dumps({"tab": 4, "url": args_in["url"], "title": "OK"}).encode("utf-8"), stderr=b""
                    )
                if tool == "snapshot":
                    return subprocess.CompletedProcess(
                        argv, 0, stdout=b'{"url": "https://docs.example/page", "title": "OK", "snapshot": "content"}', stderr=b""
                    )
                if tool == "tabs":
                    return subprocess.CompletedProcess(argv, 0, stdout=b'{"ok": true}', stderr=b"")
                return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"unknown")

            with mock.patch("gateway.core.browser_agent._is_regular_executable", return_value=True):
                server = v2_cli.build_default_mcp_server(
                    settings_path=settings_path,
                    mirrors_root=mirrors_root,
                    proposals_dir=proposals_dir,
                    audit_log_path=audit_path,
                    browser_driver_info=fake_driver,
                )
                browse_fn = server._handlers._web_browse_fn
                assert browse_fn is not None

                with mock.patch("gateway.core.browser_agent.subprocess.run", side_effect=_fake_subprocess_run):
                    ok_res = browse_fn("https://docs.example/page", "Read", interaction_mode="read_only")
                    self.assertTrue(ok_res["ok"])

                    # Redirect to domain outside browser_allowed_domains fails closed!
                    redir_res = browse_fn("https://docs.example/redir-evil", "Read", interaction_mode="read_only")
                    self.assertFalse(redir_res["ok"])

                    # Live update of control-center.json updates allowed_domains without restarting MCP server
                    cc_store.update({"browser_allowed_domains": ["other.example"]})
                    now_blocked = browse_fn("https://docs.example/page", "Read", interaction_mode="read_only")
                    self.assertFalse(now_blocked["ok"])

    def test_init_force_overwrites_corrupt_regular_settings_but_refuses_symlinks(self) -> None:
        from gateway.core.browser_agent import LocalBrowserDriverInfo

        fake_drv = LocalBrowserDriverInfo(
            available=False,
            driver_kind="none",
            binary_path=None,
            summary="Not installed.",
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings_path = root / "state" / "control-center.json"
            settings_path.parent.mkdir(parents=True, exist_ok=True)
            settings_path.write_text("{corrupt json!!!", encoding="utf-8")
            mirrors_root = root / "mirrors"
            proposals_dir = root / "proposals"

            # 1. Without --force, corrupted settings file fails closed
            with (
                mock.patch.object(v2_cli, "detect_local_llm_servers", return_value=[]),
                mock.patch("gateway.core.browser_agent.discover_local_browser_driver", return_value=fake_drv),
                redirect_stderr(io.StringIO()),
            ):
                rc_no_force = v2_cli.main([
                    "init",
                    "--yes",
                    "--settings-path", str(settings_path),
                    "--mirrors-root", str(mirrors_root),
                    "--proposals-dir", str(proposals_dir),
                    "--json",
                ])
            self.assertNotEqual(rc_no_force, 0)
            self.assertEqual(settings_path.read_text(encoding="utf-8"), "{corrupt json!!!")

            # 2. With --force, corrupted regular settings file is atomically overwritten with valid 0600 settings
            out_force = io.StringIO()
            with (
                mock.patch.object(v2_cli, "detect_local_llm_servers", return_value=[]),
                mock.patch("gateway.core.browser_agent.discover_local_browser_driver", return_value=fake_drv),
                redirect_stdout(out_force),
            ):
                rc_force = v2_cli.main([
                    "init",
                    "--yes",
                    "--force",
                    "--preset", "balanced",
                    "--settings-path", str(settings_path),
                    "--mirrors-root", str(mirrors_root),
                    "--proposals-dir", str(proposals_dir),
                    "--json",
                ])
            self.assertEqual(rc_force, 0)
            data_force = json.loads(out_force.getvalue())
            self.assertEqual(data_force["settings_action"], "overwritten")
            self.assertEqual(stat.S_IMODE(os.lstat(settings_path).st_mode), 0o600)
            parsed = json.loads(settings_path.read_text(encoding="utf-8"))
            self.assertIn("settings", parsed)

            # 3. Symlink settings_path MUST STILL fail closed even with --force!
            target_file = root / "victim.json"
            target_file.write_text("KEEP_ME", encoding="utf-8")
            sym_settings = root / "state" / "symlink-settings.json"
            sym_settings.symlink_to(target_file)
            with (
                mock.patch.object(v2_cli, "detect_local_llm_servers", return_value=[]),
                mock.patch("gateway.core.browser_agent.discover_local_browser_driver", return_value=fake_drv),
                redirect_stderr(io.StringIO()),
            ):
                rc_sym = v2_cli.main([
                    "init",
                    "--yes",
                    "--force",
                    "--settings-path", str(sym_settings),
                    "--mirrors-root", str(mirrors_root),
                    "--proposals-dir", str(proposals_dir),
                    "--json",
                ])
            self.assertEqual(rc_sym, 2)
            self.assertEqual(target_file.read_text(encoding="utf-8"), "KEEP_ME")


class TestConfigCLI(unittest.TestCase):
    def _run_cli(self, argv: list[str], *, env: dict[str, str] | None = None) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        if env is not None:
            with mock.patch.dict(os.environ, env, clear=False), redirect_stdout(out), redirect_stderr(err):
                rc = v2_cli.main(argv)
        else:
            with redirect_stdout(out), redirect_stderr(err):
                rc = v2_cli.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_config_show_schema_set_strip_strict_reset_and_security(self) -> None:
        from gateway.core.control_center import CONTROL_CENTER_SCHEMA_VERSION, ControlCenterSettings

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings_path = root / "state" / "control-center.json"

            # 1. `config show --json` works before file exists (uses env var too)
            rc, out, err = self._run_cli(
                ["config", "show", "--json"],
                env={"AI_PRIVACY_KIT_CONTROL_SETTINGS_PATH": str(settings_path)},
            )
            self.assertEqual(rc, 0, err)
            show_data = json.loads(out)
            self.assertEqual(show_data["schema_version"], CONTROL_CENTER_SCHEMA_VERSION)
            self.assertEqual(show_data["settings_path"], str(settings_path))
            self.assertFalse(show_data["persisted"])
            self.assertEqual(show_data["settings"]["default_engine"], "frontier_masked")
            self.assertEqual(show_data["settings"]["private_files_mode"], "local_only")
            self.assertTrue(show_data["settings"]["mask_third_party_details"])
            self.assertTrue(show_data["settings"]["schema_exec_alias_columns"])

            # 2. `config schema --json` covers 100% of ControlCenterSettings fields
            rc, out, err = self._run_cli(["config", "--settings-path", str(settings_path), "schema", "--json"])
            self.assertEqual(rc, 0, err)
            schema_data = json.loads(out)
            self.assertEqual(schema_data["schema_version"], CONTROL_CENTER_SCHEMA_VERSION)
            expected_fields = set(ControlCenterSettings().to_dict().keys()) - {"schema_version", "updated_at"}
            self.assertEqual(set(schema_data["fields"].keys()), expected_fields)
            self.assertEqual(schema_data["fields"]["sandbox_max_turns"]["type"], "integer")
            self.assertEqual(schema_data["fields"]["sandbox_max_turns"]["min"], 2)
            self.assertEqual(schema_data["fields"]["sandbox_max_turns"]["max"], 16)
            self.assertEqual(schema_data["fields"]["sandbox_subagent_max_parallel"]["type"], "integer")
            self.assertEqual(schema_data["fields"]["sandbox_subagent_max_parallel"]["min"], 1)
            self.assertEqual(schema_data["fields"]["sandbox_subagent_max_parallel"]["max"], 5)
            self.assertEqual(schema_data["fields"]["sandbox_subagent_max_parallel"]["default"], 3)
            self.assertEqual(schema_data["fields"]["private_files_mode"]["allowed"], ["local_only", "tee_or_zdr"])
            self.assertEqual(schema_data["fields"]["image_policy_mode"]["allowed"], ["local_only", "ask"])

            # 3. `config set` atomically updates 3 core settings, booleans, ints, strings, and JSON arrays
            rc, out, err = self._run_cli([
                "config",
                "set",
                "--settings-path",
                str(settings_path),
                "default_engine=tee_or_zdr",
                "private_files_mode=tee_or_zdr",
                "mask_third_party_details=false",
                "schema_exec_alias_columns=false",
                "sandbox_allow_exec=false",
                "sandbox_max_turns=12",
                "sandbox_subagent_max_parallel=5",
                'browser_allowed_domains=["example.com","docs.example.org"]',
                "--json",
            ])
            self.assertEqual(rc, 0, err)
            set_data = json.loads(out)
            self.assertTrue(set_data["ok"])
            self.assertEqual(set_data["settings"]["default_engine"], "tee_or_zdr")
            self.assertEqual(set_data["settings"]["private_files_mode"], "tee_or_zdr")
            self.assertFalse(set_data["settings"]["mask_third_party_details"])
            self.assertFalse(set_data["settings"]["schema_exec_alias_columns"])
            self.assertFalse(set_data["settings"]["sandbox_allow_exec"])
            self.assertEqual(set_data["settings"]["sandbox_max_turns"], 12)
            self.assertEqual(set_data["settings"]["sandbox_subagent_max_parallel"], 5)
            self.assertEqual(
                set_data["settings"]["browser_allowed_domains"],
                ["example.com", "docs.example.org"],
            )
            # Persisted atomically with 0600 mode
            self.assertEqual(stat.S_IMODE(os.lstat(settings_path).st_mode), 0o600)

            # 4. Fail-closed rejections: unknown key, invalid/removed enum, invalid int, hard-locked floor
            before_bytes = settings_path.read_bytes()
            for bad_assign in (
                "unknown_key_xyz=1",
                "private_files_mode=allow_masked",
                "sandbox_edit_approval=auto_apply",
                "sandbox_git_mode=auto_commit",
                "image_policy_mode=balanced",
                "sandbox_max_turns=999",
                "sandbox_subagent_max_parallel=6",
                "sandbox_subagent_max_parallel=0",
                "sandbox_allow_exec=not_a_bool",
                "entity_policies.SECRET=allow",
                "local_chat_url=https://evil.example/v1",
                "missing_equals_sign",
            ):
                rc_bad, _, err_bad = self._run_cli([
                    "config",
                    "set",
                    "--settings-path",
                    str(settings_path),
                    bad_assign,
                ])
                self.assertEqual(rc_bad, 2, f"Expected exit 2 for {bad_assign!r}, got {rc_bad}")
                self.assertTrue(err_bad.strip(), f"Expected error message for {bad_assign!r}")
            self.assertEqual(settings_path.read_bytes(), before_bytes)

            # 5. `config strip list|add|remove`
            rc, out, err = self._run_cli(["config", "strip", "add", "Project Orion", "Codename Vega", "--settings-path", str(settings_path), "--json"])
            self.assertEqual(rc, 0, err)
            strip_add = json.loads(out)
            self.assertEqual(strip_add["count"], 2)
            self.assertEqual(strip_add["custom_strip_terms"], ["Project Orion", "Codename Vega"])

            rc, out, err = self._run_cli(["config", "strip", "list", "--settings-path", str(settings_path), "--json"])
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["custom_strip_terms"], ["Project Orion", "Codename Vega"])

            rc, out, err = self._run_cli(["config", "strip", "remove", "project orion", "--settings-path", str(settings_path), "--json"])
            self.assertEqual(rc, 0, err)
            strip_rm = json.loads(out)
            self.assertEqual(strip_rm["removed"], ["Project Orion"])
            self.assertEqual(strip_rm["custom_strip_terms"], ["Codename Vega"])

            # 6. `config strict list|allow|deny` (plus fail-closed traversal/absolute path rejection)
            rc, out, err = self._run_cli(["config", "strict", "allow", "journal/work-notes.md", "finance/*.md", "--settings-path", str(settings_path), "--json"])
            self.assertEqual(rc, 0, err)
            strict_allow = json.loads(out)
            self.assertEqual(strict_allow["mirror_strict_allowlist"], ["journal/work-notes.md", "finance/*.md"])

            rc_bad_pat, _, _ = self._run_cli(["config", "strict", "allow", "../escape.md", "--settings-path", str(settings_path)])
            self.assertEqual(rc_bad_pat, 2)
            rc_abs_pat, _, _ = self._run_cli(["config", "strict", "allow", "/etc/passwd", "--settings-path", str(settings_path)])
            self.assertEqual(rc_abs_pat, 2)

            rc, out, err = self._run_cli(["config", "strict", "list", "--settings-path", str(settings_path), "--json"])
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["mirror_strict_allowlist"], ["journal/work-notes.md", "finance/*.md"])

            rc, out, err = self._run_cli(["config", "strict", "deny", "./journal/work-notes.md", "--settings-path", str(settings_path), "--json"])
            self.assertEqual(rc, 0, err)
            strict_deny = json.loads(out)
            self.assertEqual(strict_deny["removed"], ["journal/work-notes.md"])
            self.assertEqual(strict_deny["mirror_strict_allowlist"], ["finance/*.md"])

            # 7. `config reset` refuses without --confirm, resets cleanly with --confirm (0600)
            rc_no_confirm, _, err_no_confirm = self._run_cli([
                "config",
                "reset",
                "--settings-path",
                str(settings_path),
            ])
            self.assertEqual(rc_no_confirm, 2)
            self.assertIn("--confirm", err_no_confirm)
            # Settings remain unchanged after refused reset
            rc, out, _ = self._run_cli(["config", "show", "--settings-path", str(settings_path), "--json"])
            self.assertEqual(rc, 0)
            self.assertFalse(json.loads(out)["settings"]["mask_third_party_details"])

            rc_reset, out_reset, err_reset = self._run_cli([
                "config",
                "reset",
                "--confirm",
                "--settings-path",
                str(settings_path),
                "--json",
            ])
            self.assertEqual(rc_reset, 0, err_reset)
            reset_data = json.loads(out_reset)
            self.assertTrue(reset_data["reset"])
            self.assertTrue(reset_data["settings"]["mask_third_party_details"])
            self.assertEqual(reset_data["settings"]["default_engine"], "frontier_masked")
            self.assertEqual(reset_data["settings"]["private_files_mode"], "local_only")
            self.assertEqual(reset_data["settings"]["custom_strip_terms"], [])
            self.assertEqual(reset_data["settings"]["mirror_strict_allowlist"], [])
            self.assertEqual(stat.S_IMODE(os.lstat(settings_path).st_mode), 0o600)

            # 8. Symlink settings_path fails closed on read and write
            victim = root / "victim.json"
            victim.write_text("DO_NOT_TOUCH", encoding="utf-8")
            sym_path = root / "state" / "link-settings.json"
            sym_path.symlink_to(victim)
            rc_sym_set, _, _ = self._run_cli([
                "config",
                "set",
                "--settings-path",
                str(sym_path),
                "sandbox_allow_exec=false",
            ])
            self.assertEqual(rc_sym_set, 2)
            self.assertEqual(victim.read_text(encoding="utf-8"), "DO_NOT_TOUCH")

    def test_config_rejects_control_chars_before_strip_and_symlinked_parent_on_reads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings_path = root / "state" / "control-center.json"

            # 1. Leading/trailing control characters MUST fail closed (exit 2) before .strip()
            for bad_argv in (
                ["config", "strict", "allow", "notes.md\n", "--settings-path", str(settings_path)],
                ["config", "strict", "allow", "\tnotes.md", "--settings-path", str(settings_path)],
                ["config", "strict", "deny", "notes.md\n", "--settings-path", str(settings_path)],
                ["config", "set", "mirror_strict_allowlist=notes.md\n", "--settings-path", str(settings_path)],
                ["config", "set", 'mirror_strict_allowlist=["notes.md\\n"]', "--settings-path", str(settings_path)],
            ):
                rc, _, err = self._run_cli(bad_argv)
                self.assertEqual(rc, 2, f"Expected exit 2 for {bad_argv!r}, got {rc} (err={err!r})")

            # 2. Read-only config commands MUST fail closed (exit 2) when parent dir is a symlink,
            #    even before the settings file exists
            real_dir = root / "real_dir"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir, target_is_directory=True)
            sym_child_settings = sym_dir / "control-center.json"
            self.assertFalse(sym_child_settings.exists())

            for ro_argv in (
                ["config", "show", "--settings-path", str(sym_child_settings), "--json"],
                ["config", "schema", "--settings-path", str(sym_child_settings), "--json"],
                ["config", "strip", "list", "--settings-path", str(sym_child_settings), "--json"],
                ["config", "strict", "list", "--settings-path", str(sym_child_settings), "--json"],
            ):
                rc, _, err = self._run_cli(ro_argv)
                self.assertEqual(rc, 2, f"Expected exit 2 for {ro_argv!r}, got {rc} (err={err!r})")

    def test_serve_and_load_runtime_config_honor_saved_local_chat_settings(self) -> None:
        from gateway.core.contracts import EgressBlockedError
        from gateway.core.control_center import ControlCenterStore, ControlCenterValidationError

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings_path = root / "state" / "control-center.json"
            audit_path = root / "state" / "audit.v2.jsonl"

            store = ControlCenterStore(path=settings_path)
            store.update({
                "local_chat_url": "http://127.0.0.1:11434/v1",
                "local_chat_model": "qwen3-local-30b",
            })

            # 1. load_runtime_config honors saved local_chat_url & local_chat_model when env vars are unset
            cfg = v2_cli.load_runtime_config(
                env={"AI_PRIVACY_KIT_CONTROL_SETTINGS_PATH": str(settings_path)}
            )
            self.assertEqual(cfg.local_url, "http://127.0.0.1:11434/v1/chat/completions")
            self.assertEqual(cfg.local_model, "qwen3-local-30b")

            # Also preserves full /v1/chat/completions if already present
            store.update({"local_chat_url": "http://127.0.0.1:1234/v1/chat/completions"})
            cfg_full = v2_cli.load_runtime_config(
                env={"AI_PRIVACY_KIT_CONTROL_SETTINGS_PATH": str(settings_path)}
            )
            self.assertEqual(cfg_full.local_url, "http://127.0.0.1:1234/v1/chat/completions")

            # 2. Explicit env vars take precedence over control-center.json
            cfg_env = v2_cli.load_runtime_config(
                env={
                    "AI_PRIVACY_KIT_CONTROL_SETTINGS_PATH": str(settings_path),
                    "AI_PRIVACY_KIT_LOCAL_URL": "http://127.0.0.1:9099",
                    "AI_PRIVACY_KIT_LOCAL_MODEL": "env-override-model",
                }
            )
            self.assertEqual(cfg_env.local_url, "http://127.0.0.1:9099/v1/chat/completions")
            self.assertEqual(cfg_env.local_model, "env-override-model")

            # 3. `serve --check-only --settings-path ...` honors saved values when env vars are unset
            store.update({
                "local_chat_url": "http://127.0.0.1:11434/v1",
                "local_chat_model": "qwen3-local-30b",
            })
            clean_env = {
                k: v
                for k, v in os.environ.items()
                if k
                not in (
                    "AI_PRIVACY_KIT_LOCAL_URL",
                    "LOCAL_LLM_BASE_URL",
                    "LLAMA_SERVER_URL",
                    "AI_PRIVACY_KIT_LOCAL_MODEL",
                    "AI_PRIVACY_KIT_CONTROL_SETTINGS_PATH",
                )
            }
            out_s = io.StringIO()
            err_s = io.StringIO()
            with mock.patch.dict(os.environ, clean_env, clear=True), redirect_stdout(out_s), redirect_stderr(err_s):
                rc_s = v2_cli.main([
                    "serve",
                    "--port",
                    "0",
                    "--audit-log",
                    str(audit_path),
                    "--settings-path",
                    str(settings_path),
                    "--check-only",
                    "--json",
                ])
            self.assertEqual(rc_s, 0, err_s.getvalue())
            summary = json.loads(out_s.getvalue())
            self.assertEqual(summary["local_url"], "http://127.0.0.1:11434/v1/chat/completions")
            self.assertEqual(summary["local_model"], "qwen3-local-30b")

            # 4. Env vars take precedence in `serve --check-only` too
            env_override = dict(clean_env)
            env_override["AI_PRIVACY_KIT_LOCAL_URL"] = "http://127.0.0.1:9098/v1"
            env_override["AI_PRIVACY_KIT_LOCAL_MODEL"] = "override-serve-model"
            out_e = io.StringIO()
            err_e = io.StringIO()
            with mock.patch.dict(os.environ, env_override, clear=True), redirect_stdout(out_e), redirect_stderr(err_e):
                rc_e = v2_cli.main([
                    "serve",
                    "--port",
                    "0",
                    "--audit-log",
                    str(audit_path),
                    "--settings-path",
                    str(settings_path),
                    "--check-only",
                    "--json",
                ])
            self.assertEqual(rc_e, 0, err_e.getvalue())
            summary_e = json.loads(out_e.getvalue())
            self.assertEqual(summary_e["local_url"], "http://127.0.0.1:9098/v1/chat/completions")
            self.assertEqual(summary_e["local_model"], "override-serve-model")

            # 5. Tampered non-local URL in control-center.json fails closed
            raw_json = json.loads(settings_path.read_text(encoding="utf-8"))
            raw_json["settings"]["local_chat_url"] = "https://evil.example/v1"
            settings_path.write_text(json.dumps(raw_json), encoding="utf-8")
            with self.assertRaises((ControlCenterValidationError, EgressBlockedError)):
                v2_cli.load_runtime_config(
                    env={"AI_PRIVACY_KIT_CONTROL_SETTINGS_PATH": str(settings_path)}
                )

    def test_config_cli_schema_and_set_for_pseudonym_encryption(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings_path = Path(tmp) / "state" / "control-center.json"

            from gateway.core.control_center import is_pseudonym_encryption_available  # noqa: PLC0415

            rc_sch, out_sch, err_sch = self._run_cli([
                "config", "schema", "--settings-path", str(settings_path), "--json",
            ])
            self.assertEqual(rc_sch, 0, err_sch)
            fields = json.loads(out_sch)["fields"]
            self.assertEqual(fields["encrypt_pseudonym_maps"]["type"], "boolean")
            self.assertIs(fields["encrypt_pseudonym_maps"]["default"], is_pseudonym_encryption_available())

            rc_set, _, err_set = self._run_cli([
                "config", "set", "--settings-path", str(settings_path),
                "encrypt_pseudonym_maps=true",
            ])
            self.assertEqual(rc_set, 0, err_set)

            rc_show, out_show, err_show = self._run_cli([
                "config", "show", "--settings-path", str(settings_path), "--json",
            ])
            self.assertEqual(rc_show, 0, err_show)
            cur = json.loads(out_show)["settings"]
            self.assertTrue(cur["encrypt_pseudonym_maps"])

            rc_bad, _, _ = self._run_cli([
                "config", "set", "--settings-path", str(settings_path), "encrypt_pseudonym_maps=maybe",
            ])
            self.assertEqual(rc_bad, 2)


class TestSeedAndMirrorNoSeedCli(unittest.TestCase):
    """Verify `v2_cli seed` privacy-safe output and `--no-seed` on `mirror onboard`/`sync`."""

    @staticmethod
    def _run_cli(argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = v2_cli.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_seed_cli_multi_source_counts_only_by_default_and_show_local_opt_in(self) -> None:
        import sqlite3
        from gateway.core.entity_seeder import SEED_STATE_JSON_FILENAME

        with tempfile.TemporaryDirectory(prefix="cli-seed-") as td:
            root = Path(td).resolve()
            src_dir = root / "vault"
            src_dir.mkdir()
            (src_dir / "note.md").write_text(
                "---\npeople:\n  - Soren Veldhuizen\ncompany: Solara Dynamics\n---\n"
                "## People\n- Mira Lindqvist\n",
                encoding="utf-8",
            )

            db_path = root / "contacts.sqlite3"
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute("CREATE TABLE people (full_name TEXT, company_name TEXT)")
                conn.execute(
                    "INSERT INTO people (full_name, company_name) VALUES (?, ?)",
                    ("Tarik Mansouri", "Kestrel Photonics"),
                )
                conn.commit()
            finally:
                conn.close()

            vcf_path = root / "addressbook.vcf"
            vcf_path.write_text(
                "BEGIN:VCARD\nVERSION:3.0\nFN:Yael Ben-David\nORG:Veldcore\nEND:VCARD\n",
                encoding="utf-8",
            )

            state_dir = root / "seed_state"

            # 1. Default JSON output with --stats prints counts + fingerprints only (ZERO raw names/orgs!).
            rc, out, err = self._run_cli([
                "seed",
                "--source", str(src_dir),
                "--sqlite", str(db_path),
                "--contacts", str(vcf_path),
                "--state-dir", str(state_dir),
                "--stats",
                "--json",
            ])
            self.assertEqual(rc, 0, err)
            data = json.loads(out)
            self.assertTrue(data["refreshed"])
            self.assertFalse(data["skipped_unchanged"])
            self.assertTrue(data["state_saved"])
            self.assertGreaterEqual(data["name_count"], 4)
            self.assertGreaterEqual(data["org_count"], 3)
            self.assertEqual(data["sources_scanned"], 3)
            self.assertIn("source_stats", data)
            self.assertNotIn("names", data)
            self.assertNotIn("orgs", data)
            for raw_entity in (
                "Soren", "Veldhuizen", "Mira", "Lindqvist",
                "Tarik", "Yael", "Solara", "Kestrel", "Veldcore",
            ):
                self.assertNotIn(raw_entity.lower(), out.lower())

            # State file written with 0600 permissions inside 0700 dir.
            seed_file = state_dir / SEED_STATE_JSON_FILENAME
            self.assertTrue(seed_file.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(seed_file).st_mode), 0o600)

            # 2. Second run against unchanged sources skips re-scan; --show-local opts in to names/orgs.
            rc2, out2, err2 = self._run_cli([
                "seed",
                "--source", str(src_dir),
                "--sqlite", str(db_path),
                "--contacts", str(vcf_path),
                "--state-dir", str(state_dir),
                "--show-local",
                "--json",
            ])
            self.assertEqual(rc2, 0, err2)
            data2 = json.loads(out2)
            self.assertTrue(data2["skipped_unchanged"])
            self.assertFalse(data2["refreshed"])
            self.assertIn("Soren Veldhuizen", data2["names"])
            self.assertIn("Tarik Mansouri", data2["names"])
            self.assertIn("Yael Ben-David", data2["names"])
            self.assertIn("Solara Dynamics", data2["orgs"])

            # 3. Plain-text default output also emits zero raw names.
            rc3, out3, err3 = self._run_cli([
                "seed",
                "--source", str(src_dir),
                "--stats",
            ])
            self.assertEqual(rc3, 0, err3)
            self.assertIn("Entity seed:", out3)
            self.assertNotIn("Soren", out3)
            self.assertNotIn("Solara", out3)

            # 4. --source <empty_dir> returns a clean zero-source summary without raising or returning stale cache!
            empty_dir = root / "empty_src"
            empty_dir.mkdir()
            rc4, out4, err4 = self._run_cli([
                "seed",
                "--source", str(empty_dir),
                "--json",
            ])
            self.assertEqual(rc4, 0, err4)
            data4 = json.loads(out4)
            self.assertEqual(data4["sources_configured"], 0)
            self.assertEqual(data4["sources_scanned"], 0)
            self.assertEqual(data4["name_count"], 0)
            self.assertEqual(data4["org_count"], 0)
            self.assertFalse(data4["refreshed"])
            self.assertFalse(data4["state_saved"])

            # Even when --state-dir has prior cached entities, --source <empty_dir> must NOT return stale cache.
            rc5, out5, err5 = self._run_cli([
                "seed",
                "--source", str(empty_dir),
                "--state-dir", str(state_dir),
                "--json",
            ])
            self.assertEqual(rc5, 0, err5)
            data5 = json.loads(out5)
            self.assertEqual(data5["sources_configured"], 0)
            self.assertEqual(data5["name_count"], 0)
            self.assertEqual(data5["org_count"], 0)
            self.assertEqual(data5["source_fingerprints"], {})

            # Inspecting --state-dir alone (no input flags) still loads persisted state cleanly.
            rc6, out6, err6 = self._run_cli([
                "seed",
                "--state-dir", str(state_dir),
                "--json",
            ])
            self.assertEqual(rc6, 0, err6)
            data6 = json.loads(out6)
            self.assertGreaterEqual(data6["name_count"], 4)
            self.assertTrue(data6["skipped_unchanged"])

            # Inspecting an empty --state-dir alone (no input flags) still fails cleanly.
            missing_state_dir = root / "missing_seed_state"
            missing_state_dir.mkdir()
            rc6b, _out6b, err6b = self._run_cli([
                "seed",
                "--state-dir", str(missing_state_dir),
                "--json",
            ])
            self.assertNotEqual(rc6b, 0)
            self.assertIn("No persisted seed state found", err6b)

            # FIFO .git inside --source is safely ignored (never treated as a git repo).
            if hasattr(os, "mkfifo"):
                fifo_dir = root / "fifo_src"
                fifo_dir.mkdir()
                os.mkfifo(fifo_dir / ".git")
                rc7, out7, err7 = self._run_cli([
                    "seed",
                    "--source", str(fifo_dir),
                    "--json",
                ])
                self.assertEqual(rc7, 0, err7)
                data7 = json.loads(out7)
                self.assertEqual(data7["sources_configured"], 0)
                self.assertEqual(data7["name_count"], 0)

    def test_mirror_onboard_and_sync_no_seed_flag(self) -> None:
        from gateway.core.entity_seeder import SEED_STATE_JSON_FILENAME

        with tempfile.TemporaryDirectory(prefix="cli-mir-noseed-") as td:
            root = Path(td).resolve()
            src = root / "vault"
            mirrors = root / "mirrors"
            src.mkdir()
            (src / "note.md").write_text(
                "## People\n- Soren Veldhuizen\n\nAsk soren veldhuizen.\n",
                encoding="utf-8",
            )

            rc_on, out_on, err_on = self._run_cli([
                "mirror", "onboard", str(src),
                "--mirrors-root", str(mirrors),
                "--settings-path", ":memory:",
                "--project-id", "cli-noseed",
                "--profile", "vault",
                "--no-verify-sandbox",
                "--no-seed",
                "--json",
            ])
            self.assertEqual(rc_on, 0, err_on)
            rep = json.loads(out_on)
            self.assertEqual(rep["sync"]["seeded_names_count"], 0)
            self.assertEqual(rep["sync"]["seeded_orgs_count"], 0)
            self.assertFalse(rep["project"]["seed_entities"])
            state_dir = Path(rep["project"]["state_dir"])
            self.assertFalse((state_dir / SEED_STATE_JSON_FILENAME).exists())

            rc_sy, out_sy, err_sy = self._run_cli([
                "mirror", "sync",
                "--mirrors-root", str(mirrors),
                "--settings-path", ":memory:",
                "--project-id", "cli-noseed",
                "--no-seed",
                "--json",
            ])
            self.assertEqual(rc_sy, 0, err_sy)
            sync_data = json.loads(out_sy)
            self.assertEqual(sync_data["seeded_names_count"], 0)
            self.assertEqual(sync_data["seeded_orgs_count"], 0)
            self.assertFalse((state_dir / SEED_STATE_JSON_FILENAME).exists())

    def test_config_set_rejects_sensitive_system_apps_in_desktop_allowed_apps(self) -> None:
        """P0-2 / S1: `v2_cli config set desktop_allowed_apps=...` fails closed (rc=2) on sensitive apps."""
        with tempfile.TemporaryDirectory(prefix="cli-desk-apps-") as td:
            settings_path = Path(td).resolve() / "settings.json"
            for bad_app in (
                "Terminal",
                "com.apple.Terminal",
                "/Applications/Bitwarden.app/Contents/MacOS/Electron",
                "com.1password.1password",
                "md.obsidian",
            ):
                rc, _out, err = self._run_cli([
                    "config", "set",
                    f"desktop_allowed_apps={bad_app}",
                    "--settings-path", str(settings_path),
                ])
                self.assertEqual(rc, 2, f"Expected rc=2 for {bad_app!r}, got {rc}, err={err!r}")

            rc_ok, out_ok, err_ok = self._run_cli([
                "config", "set",
                "desktop_allowed_apps=Calculator,Notes",
                "--settings-path", str(settings_path),
                "--json",
            ])
            self.assertEqual(rc_ok, 0, err_ok)
            self.assertEqual(json.loads(out_ok)["settings"]["desktop_allowed_apps"], ["Calculator", "Notes"])


class TestSelftestAndDoctorCli(unittest.TestCase):
    """Verify `selftest` and `doctor` CLI subcommands, strict JSON schemas, and exit codes (0 vs 1)."""

    @staticmethod
    def _run_cli(argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = v2_cli.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_selftest_cli_json_human_and_exit_codes(self) -> None:
        from gateway.core.diagnostics import (  # noqa: PLC0415
            DiagnosticCheck,
            SELFTEST_CHECK_IDS,
            SELFTEST_SCHEMA_VERSION,
            SelftestReport,
        )

        # 1. Live offline selftest --json -> exit 0 + strict JSON schema
        rc_j, out_j, err_j = self._run_cli(["selftest", "--json"])
        self.assertEqual(rc_j, 0, err_j)
        data = json.loads(out_j)
        self.assertEqual(data["schema_version"], SELFTEST_SCHEMA_VERSION)
        self.assertTrue(data["ok"])
        self.assertEqual(data["failed_count"], 0)
        self.assertEqual(data["total_checks"], len(SELFTEST_CHECK_IDS))
        self.assertEqual([c["id"] for c in data["checks"]], list(SELFTEST_CHECK_IDS))

        # 2. Human-readable output via privacy-kit CLI too
        out_h = io.StringIO()
        with redirect_stdout(out_h):
            rc_h = v2_cli.main(["selftest"])
        self.assertEqual(rc_h, 0)
        self.assertIn("✓", out_h.getvalue())
        self.assertIn("PASS", out_h.getvalue())

        # 3. Failing selftest report -> exit 1
        failing_report = SelftestReport(
            ok=False,
            checks=(
                DiagnosticCheck(
                    id="outbound_raw_and_encoded_leaks",
                    status="fail",
                    category="selftest",
                    summary="Simulated outbound leak detected.",
                    detail="openai_key(raw)",
                ),
            ),
            failed_count=1,
            duration_ms=12.5,
        )
        with mock.patch.object(v2_cli, "run_proxy_selftest", return_value=failing_report):
            rc_fail, out_fail, _ = self._run_cli(["selftest", "--json"])
            self.assertEqual(rc_fail, 1)
            fail_data = json.loads(out_fail)
            self.assertFalse(fail_data["ok"])
            self.assertEqual(fail_data["failed_count"], 1)

            rc_fail_txt, out_fail_txt, _ = self._run_cli(["selftest"])
            self.assertEqual(rc_fail_txt, 1)
            self.assertIn("✗", out_fail_txt)
            self.assertIn("FAIL", out_fail_txt)

    def test_doctor_cli_json_human_skip_sandbox_and_exit_codes(self) -> None:
        from gateway.core.diagnostics import DOCTOR_SCHEMA_VERSION  # noqa: PLC0415

        with tempfile.TemporaryDirectory(prefix="cli-doctor-") as td:
            root = Path(td)
            clean_absent = root / "not-created"

            # 1. --skip-sandbox --state-dir --json -> exit 0 + strict JSON schema
            rc_j, out_j, err_j = self._run_cli([
                "doctor",
                "--skip-sandbox",
                "--state-dir",
                str(clean_absent),
                "--json",
            ])
            self.assertEqual(rc_j, 0, err_j)
            self.assertFalse(clean_absent.exists())
            data = json.loads(out_j)
            self.assertEqual(data["schema_version"], DOCTOR_SCHEMA_VERSION)
            self.assertTrue(data["ok"])
            self.assertEqual(data["failed_count"], 0)
            self.assertEqual(data["skipped_count"], 14)

            # 2. Human-readable output prints ✓ and ! lines
            rc_h, out_h, err_h = self._run_cli([
                "doctor",
                "--skip-sandbox",
                "--state-dir",
                str(clean_absent),
            ])
            self.assertEqual(rc_h, 0, err_h)
            self.assertIn("✓", out_h)
            self.assertIn("!", out_h)
            self.assertIn("PASS", out_h)

            # 3. Symlinked state_dir -> exit 1 (fail)
            real_dir = root / "real"
            real_dir.mkdir(mode=0o700)
            sym_state = root / "sym_state"
            sym_state.symlink_to(real_dir)
            rc_bad, out_bad, _ = self._run_cli([
                "doctor",
                "--skip-sandbox",
                "--state-dir",
                str(sym_state),
            ])
            self.assertEqual(rc_bad, 1)
            self.assertIn("✗", out_bad)
            self.assertIn("FAIL", out_bad)


class TestBrief6LauncherServiceAndT3InitCli(unittest.TestCase):
    """CLI tests for `run`, agent aliases, `service`, and T3 Code `init` output."""

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = v2_cli.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_init_t3_code_privacy_kit_mcp_snippet_fallback_and_provider_env_hint(self) -> None:
        from gateway.core.browser_agent import LocalBrowserDriverInfo  # noqa: PLC0415

        fake_drv = LocalBrowserDriverInfo(
            available=False,
            driver_kind="none",
            binary_path=None,
            summary="Not installed.",
        )

        with tempfile.TemporaryDirectory(prefix="cli-init-t3-") as td:
            root = Path(td)
            settings_path = root / "state" / "control-center.json"
            mirrors_root = root / "mirrors"
            proposals_dir = root / "proposals"

            # 1. When `privacy-kit` IS on PATH -> t3_code_antigravity uses command="privacy-kit", args=["mcp", ...]
            with (
                mock.patch.object(v2_cli, "detect_local_llm_servers", return_value=[]),
                mock.patch("gateway.core.browser_agent.discover_local_browser_driver", return_value=fake_drv),
                mock.patch.object(
                    v2_cli.shutil,
                    "which",
                    side_effect=lambda name: "/usr/local/bin/privacy-kit" if name == "privacy-kit" else None,
                ),
            ):
                rc1, out1, err1 = self._run_cli([
                    "init",
                    "--yes",
                    "--engine", "tee_or_zdr",
                    "--private-files-mode", "tee_or_zdr",
                    "--no-mask-third-party-details",
                    "--settings-path", str(settings_path),
                    "--mirrors-root", str(mirrors_root),
                    "--proposals-dir", str(proposals_dir),
                    "--json",
                ])
            self.assertEqual(rc1, 0, err1)
            data1 = json.loads(out1)
            self.assertEqual(data1["default_engine"], "tee_or_zdr")
            self.assertEqual(data1["private_files_mode"], "tee_or_zdr")
            self.assertFalse(data1["mask_third_party_details"])
            t3_entry = data1["mcp_configs"]["t3_code_antigravity"]["mcpServers"]["ai-privacy-kit"]
            self.assertEqual(t3_entry["command"], "privacy-kit")
            self.assertEqual(t3_entry["args"][0], "mcp")

            hint = data1["t3_code_provider_env_hint"]
            self.assertEqual(hint["anthropic_base_url"], "http://127.0.0.1:8787")
            self.assertEqual(hint["openai_base_url"], "http://127.0.0.1:8787/v1")
            self.assertEqual(hint["env"]["ANTHROPIC_BASE_URL"], "http://127.0.0.1:8787")
            self.assertEqual(hint["env"]["OPENAI_BASE_URL"], "http://127.0.0.1:8787/v1")
            self.assertEqual(hint["mcp_registration_tool"], "t3_mcp_server_update")
            self.assertIn("Masked Mirror", hint["note"])
            self.assertIn("privacy-kit mcp", hint["note"])

            # 2. When `privacy-kit` is NOT on PATH -> fallback to [sys.executable, "-m", "gateway.v2_cli", "mcp"]
            with (
                mock.patch.object(v2_cli, "detect_local_llm_servers", return_value=[]),
                mock.patch("gateway.core.browser_agent.discover_local_browser_driver", return_value=fake_drv),
                mock.patch.object(v2_cli.shutil, "which", return_value=None),
            ):
                rc2, out2, err2 = self._run_cli([
                    "init",
                    "--yes",
                    "--settings-path", str(settings_path),
                    "--mirrors-root", str(mirrors_root),
                    "--proposals-dir", str(proposals_dir),
                    "--json",
                ])
                rc3, out3, err3 = self._run_cli([
                    "init",
                    "--yes",
                    "--settings-path", str(settings_path),
                    "--mirrors-root", str(mirrors_root),
                    "--proposals-dir", str(proposals_dir),
                ])
            self.assertEqual(rc2, 0, err2)
            t3_fallback = json.loads(out2)["mcp_configs"]["t3_code_antigravity"]["mcpServers"]["ai-privacy-kit"]
            self.assertEqual(t3_fallback["command"], sys.executable)
            self.assertEqual(t3_fallback["args"][:3], ["-m", "gateway.v2_cli", "mcp"])

            self.assertEqual(rc3, 0, err3)
            self.assertIn("ANTHROPIC_BASE_URL=http://127.0.0.1:8787", out3)
            self.assertIn("OPENAI_BASE_URL=http://127.0.0.1:8787/v1", out3)
            self.assertIn("t3_mcp_server_update", out3)

    def test_service_cli_wiring(self) -> None:
        from gateway.core.launcher import (  # noqa: PLC0415
            PROXY_SERVICE_IDENTITY,
            ProxyHealthResult,
            ServiceStatusResult,
        )

        # 1. Removed proxy-only wrappers and atlas subcommand stay absent; Full-Seatbelt launchers exist
        for removed_cmd in ("run", "opencode", "agy", "atlas"):
            self.assertNotIn(removed_cmd, v2_cli.V2_COMMANDS)
        for sandbox_cmd in ("claude", "codex"):
            self.assertIn(sandbox_cmd, v2_cli.V2_COMMANDS)

        # 2. `service install --dry-run` (human + json) touches nothing and emits plist/unit
        rc_dry, out_dry, err_dry = self._run_cli(["service", "install", "--dry-run", "--port", "8787"])
        self.assertEqual(rc_dry, 0, err_dry)
        self.assertIn("Dry run", out_dry)
        self.assertIn("8787", out_dry)

        rc_dry_j, out_dry_j, err_dry_j = self._run_cli(["service", "install", "--dry-run", "--json"])
        self.assertEqual(rc_dry_j, 0, err_dry_j)
        dry_payload = json.loads(out_dry_j)
        self.assertTrue(dry_payload["ok"])
        self.assertTrue(dry_payload["dry_run"])
        self.assertIn("gateway.v2_cli", dry_payload["content"])

        # 4. `service status --json` (both ok=True -> exit 0 and ok=False -> exit 1) and `service uninstall --dry-run --json`
        fake_status = ServiceStatusResult(
            ok=True,
            platform="darwin",
            label="com.ai-privacy-kit.gateway",
            service_file="/tmp/fake.plist",
            file_exists=True,
            file_is_symlink=False,
            file_mode="0600",
            permissions_ok=True,
            service_loaded=True,
            health=ProxyHealthResult(
                True, True, 200, PROXY_SERVICE_IDENTITY, "http://127.0.0.1:8787/health", "Verified."
            ),
        )
        with mock.patch.object(v2_cli, "get_background_service_status", return_value=fake_status):
            rc_st, out_st, err_st = self._run_cli(["service", "status", "--json"])
        self.assertEqual(rc_st, 0, err_st)
        st_data = json.loads(out_st)
        self.assertTrue(st_data["ok"])
        self.assertTrue(st_data["health"]["verified"])
        self.assertEqual(st_data["health"]["service"], PROXY_SERVICE_IDENTITY)

        fake_status_down = ServiceStatusResult(
            ok=False,
            platform="darwin",
            label="com.ai-privacy-kit.gateway",
            service_file="/tmp/fake.plist",
            file_exists=False,
            file_is_symlink=False,
            file_mode=None,
            permissions_ok=False,
            service_loaded=False,
            health=ProxyHealthResult(
                False, False, None, None, "http://127.0.0.1:8787/health", "Not listening."
            ),
            warnings=("Service not loaded.",),
        )
        with mock.patch.object(v2_cli, "get_background_service_status", return_value=fake_status_down):
            rc_down_j, out_down_j, err_down_j = self._run_cli(["service", "status", "--json"])
            rc_down_h, out_down_h, err_down_h = self._run_cli(["service", "status"])
        self.assertEqual(rc_down_j, 1, err_down_j)
        self.assertFalse(json.loads(out_down_j)["ok"])
        self.assertEqual(rc_down_h, 1, err_down_h)
        self.assertIn("NOT READY", out_down_h)

        rc_un, out_un, err_un = self._run_cli(["service", "uninstall", "--dry-run", "--json"])
        self.assertEqual(rc_un, 0, err_un)
        un_data = json.loads(out_un)
        self.assertTrue(un_data["ok"])
        self.assertTrue(un_data["dry_run"])

        # 5. Non-loopback host on `service install --dry-run` fails closed with exit 2
        rc_bad_host, _, err_bad_host = self._run_cli([
            "service", "install", "--dry-run", "--host", "0.0.0.0"
        ])
        self.assertEqual(rc_bad_host, 2)
        self.assertIn("loopback", err_bad_host.lower())

    def test_config_cli_tee_provider_and_proxy_url_validation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cli-tee-cfg-") as td:
            settings_path = Path(td) / "control-center.json"

            # 1. `config schema` exposes tee_provider and tee_proxy_url
            rc_sch, out_sch, err_sch = self._run_cli([
                "config", "schema", "--settings-path", str(settings_path), "--json"
            ])
            self.assertEqual(rc_sch, 0, err_sch)
            schema = json.loads(out_sch)
            self.assertEqual(
                schema["fields"]["tee_provider"]["allowed"],
                ["tinfoil", "maple", "openrouter_tee", "custom_tee_proxy"],
            )
            self.assertIn("tee_proxy_url", schema["fields"])

            # 2. `config set` switches to maple with default proxy URL and verified_e2ee_proxy trust level
            rc_set, out_set, err_set = self._run_cli([
                "config", "set",
                "tee_provider=maple",
                "--settings-path", str(settings_path),
                "--json",
            ])
            self.assertEqual(rc_set, 0, err_set)
            set_data = json.loads(out_set)
            self.assertEqual(set_data["settings"]["tee_provider"], "maple")
            self.assertEqual(set_data["settings"]["tee_proxy_url"], "http://127.0.0.1:8080/v1")

            # 3. `config show` reports truthful tee_trust_level
            rc_show, out_show, err_show = self._run_cli([
                "config", "show", "--settings-path", str(settings_path), "--json"
            ])
            self.assertEqual(rc_show, 0, err_show)
            show_data = json.loads(out_show)
            self.assertEqual(show_data["tee_provider"], "maple")
            self.assertEqual(show_data["tee_trust_level"], "verified_e2ee_proxy")

            # 4. Tailscale tee_proxy_url accepted, public/SSRF URL rejected
            rc_ts, out_ts, err_ts = self._run_cli([
                "config", "set",
                "tee_provider=custom_tee_proxy",
                "tee_proxy_url=http://100.64.10.2:3301/v1",
                "--settings-path", str(settings_path),
                "--json",
            ])
            self.assertEqual(rc_ts, 0, err_ts)
            self.assertEqual(
                json.loads(out_ts)["settings"]["tee_proxy_url"],
                "http://100.64.10.2:3301/v1",
            )

            rc_bad, _, err_bad = self._run_cli([
                "config", "set",
                "tee_provider=tinfoil",
                "tee_proxy_url=https://evil.example/v1",
                "--settings-path", str(settings_path),
            ])
            self.assertNotEqual(rc_bad, 0)
            self.assertTrue(err_bad)

            # 5. openrouter_tee reports provider_declared_tee (never verified_e2ee_proxy)
            rc_or, _, err_or = self._run_cli([
                "config", "set",
                "tee_provider=openrouter_tee",
                "openweight_zdr_model=google/gemma-4-31b-it:tee",
                "--settings-path", str(settings_path),
                "--json",
            ])
            self.assertEqual(rc_or, 0, err_or)
            rc_show2, out_show2, _ = self._run_cli([
                "config", "show", "--settings-path", str(settings_path), "--json"
            ])
            self.assertEqual(rc_show2, 0)
            self.assertEqual(json.loads(out_show2)["tee_trust_level"], "provider_declared_tee")

    def test_wave4a_setup_cli_and_loopback_auto_detect_zero_external_calls(self) -> None:
        from gateway.core.control_center import ControlCenterStore
        from gateway.core.diagnostics import DiagnosticCheck, DoctorReport, SelftestReport

        # 1. detect_local_and_tee_endpoints probes only 127.0.0.1 ports and closes sockets cleanly
        probed_addrs: list[tuple[str, int]] = []
        closed_ports: list[int] = []

        class _FakeSocket:
            def __init__(self, port: int) -> None:
                self._port = port

            def close(self) -> None:
                closed_ports.append(self._port)

        def _fake_connector(addr: tuple[str, int], timeout: float) -> Any:
            probed_addrs.append(addr)
            host, port = addr
            self.assertEqual(host, "127.0.0.1")
            self.assertLessEqual(timeout, 1.0)
            if port in (11434, 3301):
                return _FakeSocket(port)
            raise OSError("connection refused")

        detected = v2_cli.detect_local_and_tee_endpoints(connector=_fake_connector)
        self.assertEqual([p for _, p in probed_addrs], [11434, 1234, 8080, 8788, 3301])
        self.assertEqual(closed_ports, [11434, 3301])
        self.assertEqual([d["id"] for d in detected], ["ollama", "tee_proxy"])
        self.assertEqual(detected[0]["base_url"], "http://127.0.0.1:11434")
        self.assertEqual(detected[1]["base_url"], "http://127.0.0.1:3301/v1")

        # 2. `privacy-kit setup --yes --no-open --no-service --json` creates 0600 settings idempotently
        #    and runs doctor + selftest without invoking launchctl or /usr/bin/open!
        fake_doc = DoctorReport(
            ok=True,
            checks=(
                DiagnosticCheck(id="python-runtime", status="pass", category="host", summary="Python OK"),
            ),
            failed_count=0,
            warn_count=0,
            skipped_count=0,
            duration_ms=11.0,
        )
        fake_st = SelftestReport(
            ok=True,
            checks=(
                DiagnosticCheck(id="outbound_raw_and_encoded_leaks", status="pass", category="selftest", summary="OK"),
            ),
            failed_count=0,
            duration_ms=9.5,
        )

        with tempfile.TemporaryDirectory(prefix="apk-setup-cli-") as td:
            root = Path(td)
            settings_path = root / "state" / "control-center.json"
            mirrors_root = root / "mirrors"
            with (
                mock.patch.object(v2_cli, "detect_local_and_tee_endpoints", return_value=detected),
                mock.patch.object(v2_cli, "run_environment_doctor", return_value=fake_doc) as m_doc,
                mock.patch.object(v2_cli, "run_proxy_selftest", return_value=fake_st) as m_st,
                mock.patch.object(v2_cli, "is_pseudonym_encryption_available", return_value=False),
            ):
                rc1, out1, err1 = self._run_cli([
                    "setup",
                    "--yes",
                    "--no-open",
                    "--no-service",
                    "--port", "8791",
                    "--settings-path", str(settings_path),
                    "--mirrors-root", str(mirrors_root),
                    "--json",
                ])
                self.assertEqual(rc1, 0, err1)
                data1 = json.loads(out1)
                self.assertTrue(data1["ok"])
                self.assertEqual(data1["settings_action"], "created")
                self.assertFalse(data1["service_installed"])
                self.assertFalse(data1["browser_opened"])
                self.assertEqual(data1["urls"]["dashboard"], "http://127.0.0.1:8791/")
                self.assertEqual(data1["urls"]["setup"], "http://127.0.0.1:8791/#setup")
                self.assertEqual(data1["doctor"]["passed"], 1)
                self.assertEqual(data1["selftest"]["passed"], 1)
                self.assertEqual(len(data1["detected_endpoints"]), 2)
                self.assertEqual(m_doc.call_count, 1)
                self.assertEqual(m_st.call_count, 1)

                # File permissions strictly 0600, pre-filled with detected Ollama + TEE endpoints
                self.assertTrue(settings_path.is_file())
                self.assertEqual(stat.S_IMODE(os.lstat(settings_path).st_mode), 0o600)
                saved = ControlCenterStore(settings_path).get()
                self.assertEqual(saved.local_chat_url, "http://127.0.0.1:11434")
                self.assertEqual(saved.tee_proxy_url, "http://127.0.0.1:3301/v1")

                # Re-running setup preserves existing settings cleanly
                rc2, out2, err2 = self._run_cli([
                    "setup",
                    "--yes",
                    "--no-open",
                    "--no-service",
                    "--settings-path", str(settings_path),
                    "--mirrors-root", str(mirrors_root),
                    "--json",
                ])
                self.assertEqual(rc2, 0, err2)
                data2 = json.loads(out2)
                self.assertEqual(data2["settings_action"], "kept_existing")
                self.assertEqual(data2["doctor_failed_checks"], [])
                self.assertEqual(data2["selftest_failed_checks"], [])

    def test_setup_cli_surfaces_failed_and_warning_checks_in_text_and_json(self) -> None:
        from gateway.core.diagnostics import DiagnosticCheck, DoctorReport, SelftestReport

        fake_home_path = "/" + "Users" + "/example"
        fail_doc = DoctorReport(
            ok=False,
            checks=(
                DiagnosticCheck(id="python-runtime", status="pass", category="host", summary="Python OK"),
                DiagnosticCheck(
                    id="control-read-mirror",
                    status="fail",
                    category="sandbox_control",
                    summary=f"Positive control failed in {fake_home_path}/sandbox.",
                ),
                DiagnosticCheck(
                    id="sandbox-backend",
                    status="warn",
                    category="host",
                    summary="Seatbelt warning check.",
                ),
            ),
            failed_count=1,
            warn_count=1,
            skipped_count=0,
            duration_ms=14.0,
        )
        fail_st = SelftestReport(
            ok=False,
            checks=(
                DiagnosticCheck(id="outbound_raw_and_encoded_leaks", status="pass", category="selftest", summary="OK"),
                DiagnosticCheck(
                    id="multi_turn_tool_result_leak",
                    status="fail",
                    category="selftest",
                    summary="Multi-turn tool_result check failed.",
                ),
            ),
            failed_count=1,
            duration_ms=18.0,
        )

        with tempfile.TemporaryDirectory(prefix="apk-setup-fail-") as td:
            root = Path(td)
            settings_path = root / "state" / "control-center.json"
            mirrors_root = root / "mirrors"
            with (
                mock.patch.object(v2_cli, "detect_local_and_tee_endpoints", return_value=[]),
                mock.patch.object(v2_cli, "run_environment_doctor", return_value=fail_doc),
                mock.patch.object(v2_cli, "run_proxy_selftest", return_value=fail_st),
                mock.patch.object(v2_cli, "is_pseudonym_encryption_available", return_value=False),
            ):
                rc_txt, out_txt, err_txt = self._run_cli([
                    "setup",
                    "--yes",
                    "--no-open",
                    "--no-service",
                    "--settings-path", str(settings_path),
                    "--mirrors-root", str(mirrors_root),
                ])
                self.assertEqual(rc_txt, 1, err_txt)
                self.assertIn("Doctor:   FAIL", out_txt)
                self.assertIn("    ✗ control-read-mirror:", out_txt)
                self.assertIn("    ! sandbox-backend: Seatbelt warning check.", out_txt)
                self.assertIn("Selftest: FAIL", out_txt)
                self.assertIn("    ✗ multi_turn_tool_result_leak: Multi-turn tool_result check failed.", out_txt)
                self.assertNotIn(fake_home_path, out_txt)

                rc_json, out_json, err_json = self._run_cli([
                    "setup",
                    "--yes",
                    "--no-open",
                    "--no-service",
                    "--settings-path", str(settings_path),
                    "--mirrors-root", str(mirrors_root),
                    "--json",
                ])
                self.assertEqual(rc_json, 1, err_json)
                payload = json.loads(out_json)
                self.assertFalse(payload["ok"])
                self.assertEqual(
                    [c["id"] for c in payload["doctor_failed_checks"]],
                    ["control-read-mirror"],
                )
                self.assertEqual(
                    [c["id"] for c in payload["selftest_failed_checks"]],
                    ["multi_turn_tool_result_leak"],
                )
                self.assertNotIn(fake_home_path, payload["doctor_failed_checks"][0]["summary"])

    def test_serve_control_cors_origin_flag_and_env_var(self) -> None:
        # 1. Default runtime config keeps control_cors_allowed_origins empty (fail-closed)
        default_cfg = v2_cli.load_runtime_config(env={})
        self.assertEqual(default_cfg.control_cors_allowed_origins, ())

        # 2. Env var AI_PRIVACY_KIT_CONTROL_CORS_ORIGINS loads, lowercases, and deduplicates
        env_cfg = v2_cli.load_runtime_config(
            env={"AI_PRIVACY_KIT_CONTROL_CORS_ORIGINS": "T3CODE://APP, http://localhost:5173, t3code://app"}
        )
        self.assertEqual(
            env_cfg.control_cors_allowed_origins,
            ("t3code://app", "http://localhost:5173"),
        )

        # 3. Repeatable --control-cors-origin flag on `serve --check-only --json`
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "cors_cli_audit.v2.jsonl"
            out_flag = io.StringIO()
            with redirect_stdout(out_flag):
                rc_flag = v2_cli.main([
                    "serve",
                    "--audit-log",
                    str(ledger_path),
                    "--settings-path",
                    ":memory:",
                    "--control-cors-origin",
                    "t3code://app",
                    "--control-cors-origin",
                    "http://localhost:5173",
                    "--check-only",
                    "--json",
                ])
            self.assertEqual(rc_flag, 0)
            summary = json.loads(out_flag.getvalue())
            self.assertEqual(
                summary["control_cors_allowed_origins"],
                ["t3code://app", "http://localhost:5173"],
            )

            # 4. Env var propagates through `serve --check-only --json` when flag omitted
            out_env = io.StringIO()
            with mock.patch.dict(
                os.environ,
                {"AI_PRIVACY_KIT_CONTROL_CORS_ORIGINS": "t3code://app,http://127.0.0.1:5173"},
            ):
                with redirect_stdout(out_env):
                    rc_env = v2_cli.main([
                        "serve",
                        "--audit-log",
                        str(ledger_path),
                        "--settings-path",
                        ":memory:",
                        "--check-only",
                        "--json",
                    ])
            self.assertEqual(rc_env, 0)
            summary_env = json.loads(out_env.getvalue())
            self.assertEqual(
                summary_env["control_cors_allowed_origins"],
                ["t3code://app", "http://127.0.0.1:5173"],
            )

            # 5. Unsafe CORS origins fail closed with exit code 2
            for bad_origin in ("*", "null", "https://evil.com", "javascript://app"):
                err_bad = io.StringIO()
                with redirect_stderr(err_bad):
                    rc_bad = v2_cli.main([
                        "serve",
                        "--audit-log",
                        str(ledger_path),
                        "--settings-path",
                        ":memory:",
                        "--control-cors-origin",
                        bad_origin,
                        "--check-only",
                    ])
                self.assertEqual(rc_bad, 2, f"Expected exit 2 for --control-cors-origin {bad_origin!r}")

    def test_interactive_setup_wizard_with_injected_callbacks_zero_real_side_effects(self) -> None:
        from gateway.core.diagnostics import DiagnosticCheck, DoctorReport, SelftestReport
        from gateway.core.launcher import ProxyHealthResult, ServiceInstallResult

        pass_doc = DoctorReport(
            ok=True,
            checks=(
                DiagnosticCheck(id="python-runtime", status="pass", category="host", summary="Python OK"),
            ),
            failed_count=0,
            warn_count=0,
            skipped_count=0,
            duration_ms=8.0,
        )
        pass_st = SelftestReport(
            ok=True,
            checks=(
                DiagnosticCheck(id="outbound_raw_and_encoded_leaks", status="pass", category="selftest", summary="OK"),
            ),
            failed_count=0,
            duration_ms=6.0,
        )
        fail_doc = DoctorReport(
            ok=False,
            checks=(
                DiagnosticCheck(
                    id="sandbox-probe",
                    status="fail",
                    category="sandbox",
                    summary="Sandbox probe failed.",
                ),
            ),
            failed_count=1,
            warn_count=0,
            skipped_count=0,
            duration_ms=5.0,
        )

        parser = v2_cli.build_v2_parser()
        no_cloud_retention = {
            "schema_version": "cloud_retention.v1",
            "connected_provider_ids": [],
            "providers": [],
            "summary": {"connected_total": 0, "connected_done": 0, "cli_needs_fix_count": 0},
        }

        with (
            mock.patch.object(v2_cli, "detect_cloud_retention_status", return_value=no_cloud_retention),
            tempfile.TemporaryDirectory(prefix="apk-setup-interactive-") as td,
        ):
            root = Path(td)
            settings_path = root / "state" / "control-center.json"
            mirrors_root = root / "mirrors"

            # 1. Full interactive happy path: choose Ollama pull (2), service install (y), open browser (Enter=Y)
            prompts: list[str] = []
            answers = iter(["2", "y", ""])
            pulled: list[tuple[str, str]] = []
            service_calls: list[tuple[str, int, bool]] = []
            health_calls: list[tuple[str, int]] = []
            opened_urls: list[str] = []

            def _fake_input(prompt: str) -> str:
                prompts.append(prompt)
                return next(answers)

            def _fake_service_install(*, host: str, port: int, dry_run: bool = False) -> ServiceInstallResult:
                service_calls.append((host, port, dry_run))
                return ServiceInstallResult(
                    ok=True,
                    dry_run=dry_run,
                    platform="darwin",
                    service_file=str(root / "fake.plist"),
                    log_dir=str(root / "logs"),
                    host=host,
                    port=port,
                    content="<plist/>",
                    commands=(("launchctl", "bootstrap"),),
                    detail="mocked",
                )

            def _fake_health(host: str, port: int) -> ProxyHealthResult:
                health_calls.append((host, port))
                return ProxyHealthResult(
                    reachable=True,
                    verified=True,
                    status_code=200,
                    service="ai-privacy-kit",
                    url=f"http://{host}:{port}/health",
                    reason="ok",
                )

            args = parser.parse_args([
                "setup",
                "--port", "8795",
                "--settings-path", str(settings_path),
                "--mirrors-root", str(mirrors_root),
            ])
            buf = io.StringIO()
            with (
                mock.patch.object(
                    v2_cli,
                    "detect_local_and_tee_endpoints",
                    return_value=[{"id": "ollama", "name": "Ollama", "kind": "local_llm", "base_url": "http://127.0.0.1:11434"}],
                ),
                mock.patch.object(v2_cli, "run_environment_doctor", return_value=pass_doc),
                mock.patch.object(v2_cli, "run_proxy_selftest", return_value=pass_st),
                mock.patch.object(v2_cli, "is_pseudonym_encryption_available", return_value=True),
                redirect_stdout(buf),
            ):
                rc = v2_cli._run_setup(
                    args,
                    input_fn=_fake_input,
                    ollama_bin_fn=lambda: "/opt/homebrew/bin/ollama",
                    ollama_pull_fn=lambda binary, model: pulled.append((binary, model)) or True,
                    service_installer_fn=_fake_service_install,
                    health_probe_fn=_fake_health,
                    browser_open_fn=lambda url: opened_urls.append(url) or True,
                )
            out = buf.getvalue()
            self.assertEqual(rc, 0, out)
            self.assertEqual(pulled, [("/opt/homebrew/bin/ollama", "gemma4:12b")])
            self.assertEqual(service_calls, [("127.0.0.1", 8795, True), ("127.0.0.1", 8795, False)])
            self.assertEqual(health_calls, [("127.0.0.1", 8795)])
            self.assertEqual(opened_urls, ["http://127.0.0.1:8795/#setup"])
            self.assertEqual(len(prompts), 3)
            self.assertIn("Step 1 — Essentials & Local Detection", out)
            self.assertIn("Step 2 — Optional Local Models", out)
            self.assertIn("Pull recommended local model via Ollama (gemma4:12b — local chat + vision)", out)
            self.assertIn("Step 3 — Verify Privacy Walls", out)
            self.assertIn("✓ Privacy Shield is installed, verified, and running!", out)
            self.assertIn("Setup dashboard: http://127.0.0.1:8795/#setup", out)
            self.assertIn("Custom host tools (mail, chats, internal APIs)? See docs/custom-tools.md", out)
            self.assertEqual(stat.S_IMODE(os.lstat(settings_path).st_mode), 0o600)

            # 2. Ollama absent + user declines service -> zero ollama/service-install/browser calls
            service_calls.clear()
            opened_urls.clear()
            buf_no_svc = io.StringIO()
            with (
                mock.patch.object(v2_cli, "detect_local_and_tee_endpoints", return_value=[]),
                mock.patch.object(v2_cli, "run_environment_doctor", return_value=pass_doc),
                mock.patch.object(v2_cli, "run_proxy_selftest", return_value=pass_st),
                mock.patch.object(v2_cli, "is_pseudonym_encryption_available", return_value=False),
                redirect_stdout(buf_no_svc),
            ):
                rc2 = v2_cli._run_setup(
                    args,
                    input_fn=lambda _p: "n",
                    ollama_bin_fn=lambda: None,
                    ollama_pull_fn=lambda _b, _m: (_ for _ in ()).throw(AssertionError("should not pull")),
                    service_installer_fn=_fake_service_install,
                    health_probe_fn=_fake_health,
                    browser_open_fn=lambda url: opened_urls.append(url) or True,
                )
            out2 = buf_no_svc.getvalue()
            self.assertEqual(rc2, 0, out2)
            self.assertIn("Ollama not detected", out2)
            self.assertIn("Custom host tools (mail, chats, internal APIs)? See docs/custom-tools.md", out2)
            self.assertEqual(service_calls, [("127.0.0.1", 8795, True)])
            self.assertEqual(opened_urls, [])

            # 3. Failing doctor stops cleanly with exit 1 BEFORE offering service install or browser
            service_calls.clear()
            opened_urls.clear()
            buf_fail = io.StringIO()
            with (
                mock.patch.object(v2_cli, "detect_local_and_tee_endpoints", return_value=[]),
                mock.patch.object(v2_cli, "run_environment_doctor", return_value=fail_doc),
                mock.patch.object(v2_cli, "run_proxy_selftest", return_value=pass_st),
                mock.patch.object(v2_cli, "is_pseudonym_encryption_available", return_value=False),
                redirect_stdout(buf_fail),
            ):
                rc3 = v2_cli._run_setup(
                    args,
                    input_fn=lambda _p: "1",
                    ollama_bin_fn=lambda: None,
                    service_installer_fn=_fake_service_install,
                    health_probe_fn=_fake_health,
                    browser_open_fn=lambda url: opened_urls.append(url) or True,
                )
            out3 = buf_fail.getvalue()
            self.assertEqual(rc3, 1, out3)
            self.assertIn("✗ sandbox-probe: Sandbox probe failed.", out3)
            self.assertEqual(service_calls, [])
            self.assertEqual(opened_urls, [])

            # 4. --yes --no-open --no-service stays 100% non-interactive even if input_fn is provided
            args_yes = parser.parse_args([
                "setup",
                "--yes",
                "--no-open",
                "--no-service",
                "--port", "8795",
                "--settings-path", str(settings_path),
                "--mirrors-root", str(mirrors_root),
            ])
            buf_yes = io.StringIO()
            with (
                mock.patch.object(v2_cli, "detect_local_and_tee_endpoints", return_value=[]),
                mock.patch.object(v2_cli, "run_environment_doctor", return_value=pass_doc),
                mock.patch.object(v2_cli, "run_proxy_selftest", return_value=pass_st),
                mock.patch.object(v2_cli, "is_pseudonym_encryption_available", return_value=False),
                redirect_stdout(buf_yes),
            ):
                rc4 = v2_cli._run_setup(
                    args_yes,
                    input_fn=lambda _p: (_ for _ in ()).throw(AssertionError("must not prompt")),
                    ollama_bin_fn=lambda: "/opt/homebrew/bin/ollama",
                    ollama_pull_fn=lambda _b, _m: (_ for _ in ()).throw(AssertionError("must not pull")),
                    service_installer_fn=lambda **_kw: (_ for _ in ()).throw(AssertionError("must not install service")),
                    browser_open_fn=lambda _u: (_ for _ in ()).throw(AssertionError("must not open browser")),
                )
            self.assertEqual(rc4, 0, buf_yes.getvalue())
            self.assertIn("Privacy Shield — 60-Second Setup", buf_yes.getvalue())
            self.assertIn(
                "Optional custom host tools (mail, chats, internal APIs): see docs/custom-tools.md",
                buf_yes.getvalue(),
            )

            # 5. Non-interactive --json also includes the 4th custom host tools next_step
            args_yes_json = parser.parse_args([
                "setup",
                "--yes",
                "--no-open",
                "--no-service",
                "--json",
                "--port", "8795",
                "--settings-path", str(settings_path),
                "--mirrors-root", str(mirrors_root),
            ])
            buf_yes_json = io.StringIO()
            with (
                mock.patch.object(v2_cli, "detect_local_and_tee_endpoints", return_value=[]),
                mock.patch.object(v2_cli, "run_environment_doctor", return_value=pass_doc),
                mock.patch.object(v2_cli, "run_proxy_selftest", return_value=pass_st),
                mock.patch.object(v2_cli, "is_pseudonym_encryption_available", return_value=False),
                redirect_stdout(buf_yes_json),
            ):
                rc5 = v2_cli._run_setup(args_yes_json)
            self.assertEqual(rc5, 0, buf_yes_json.getvalue())
            data5 = json.loads(buf_yes_json.getvalue())
            self.assertEqual(
                data5["next_steps"][3],
                "Optional custom host tools (mail, chats, internal APIs): see docs/custom-tools.md",
            )

            # 6. Failing selftest aborts before Step 4 (service_installer_fn not called)
            fail_st = SelftestReport(
                ok=False,
                checks=(
                    DiagnosticCheck(
                        id="outbound_raw_and_encoded_leaks",
                        status="fail",
                        category="selftest",
                        summary="Canary leak check failed.",
                    ),
                ),
                failed_count=1,
                duration_ms=4.0,
            )
            service_calls.clear()
            opened_urls.clear()
            buf_fail_st = io.StringIO()
            with (
                mock.patch.object(v2_cli, "detect_local_and_tee_endpoints", return_value=[]),
                mock.patch.object(v2_cli, "run_environment_doctor", return_value=pass_doc),
                mock.patch.object(v2_cli, "run_proxy_selftest", return_value=fail_st),
                mock.patch.object(v2_cli, "is_pseudonym_encryption_available", return_value=False),
                redirect_stdout(buf_fail_st),
            ):
                rc6 = v2_cli._run_setup(
                    args,
                    input_fn=lambda _p: "1",
                    ollama_bin_fn=lambda: None,
                    service_installer_fn=_fake_service_install,
                    health_probe_fn=_fake_health,
                    browser_open_fn=lambda url: opened_urls.append(url) or True,
                )
            self.assertEqual(rc6, 1, buf_fail_st.getvalue())
            self.assertIn("✗ outbound_raw_and_encoded_leaks: Canary leak check failed.", buf_fail_st.getvalue())
            self.assertEqual(service_calls, [])
            self.assertEqual(opened_urls, [])

            # 7. EOFError fails closed on Step 2 (essentials) and Step 4 (no service install, no browser)
            service_calls.clear()
            opened_urls.clear()
            buf_eof = io.StringIO()

            def _eof_input(_prompt: str) -> str:
                raise EOFError

            with (
                mock.patch.object(v2_cli, "detect_local_and_tee_endpoints", return_value=[]),
                mock.patch.object(v2_cli, "run_environment_doctor", return_value=pass_doc),
                mock.patch.object(v2_cli, "run_proxy_selftest", return_value=pass_st),
                mock.patch.object(v2_cli, "is_pseudonym_encryption_available", return_value=False),
                redirect_stdout(buf_eof),
            ):
                rc_eof = v2_cli._run_setup(
                    args,
                    input_fn=_eof_input,
                    ollama_bin_fn=lambda: "/opt/homebrew/bin/ollama",
                    ollama_pull_fn=lambda _b, _m: (_ for _ in ()).throw(AssertionError("EOF must not pull")),
                    service_installer_fn=_fake_service_install,
                    health_probe_fn=_fake_health,
                    browser_open_fn=lambda url: opened_urls.append(url) or True,
                )
            self.assertEqual(rc_eof, 0, buf_eof.getvalue())
            self.assertEqual(service_calls, [("127.0.0.1", 8795, True)])
            self.assertEqual(opened_urls, [])

            # 8. Unrecognized yes/no answers ("nope", "q", "cancel") re-prompt and fail closed
            service_calls.clear()
            opened_urls.clear()
            bad_answers = iter(["nope", "q", "cancel"])
            buf_bad = io.StringIO()
            with (
                mock.patch.object(v2_cli, "detect_local_and_tee_endpoints", return_value=[]),
                mock.patch.object(v2_cli, "run_environment_doctor", return_value=pass_doc),
                mock.patch.object(v2_cli, "run_proxy_selftest", return_value=pass_st),
                mock.patch.object(v2_cli, "is_pseudonym_encryption_available", return_value=False),
                redirect_stdout(buf_bad),
            ):
                rc_bad = v2_cli._run_setup(
                    args,
                    input_fn=lambda _p: next(bad_answers),
                    ollama_bin_fn=lambda: None,
                    service_installer_fn=_fake_service_install,
                    health_probe_fn=_fake_health,
                    browser_open_fn=lambda url: opened_urls.append(url) or True,
                )
            out_bad = buf_bad.getvalue()
            self.assertEqual(rc_bad, 0, out_bad)
            self.assertEqual(out_bad.count("Please answer y or n."), 3)
            self.assertEqual(service_calls, [("127.0.0.1", 8795, True)])
            self.assertEqual(opened_urls, [])

            # 9. KeyboardInterrupt returns exit 130 cleanly
            buf_kb = io.StringIO()

            def _kb_input(_prompt: str) -> str:
                raise KeyboardInterrupt

            with (
                mock.patch.object(v2_cli, "detect_local_and_tee_endpoints", return_value=[]),
                mock.patch.object(v2_cli, "run_environment_doctor", return_value=pass_doc),
                mock.patch.object(v2_cli, "run_proxy_selftest", return_value=pass_st),
                mock.patch.object(v2_cli, "is_pseudonym_encryption_available", return_value=False),
                redirect_stdout(buf_kb),
            ):
                rc_kb = v2_cli._run_setup(
                    args,
                    input_fn=_kb_input,
                    ollama_bin_fn=lambda: None,
                    service_installer_fn=_fake_service_install,
                )
            self.assertEqual(rc_kb, 130, buf_kb.getvalue())
            self.assertIn("Setup cancelled.", buf_kb.getvalue())

            # 10. NONINTERACTIVE=1, NONINTERACTIVE=maybe, and non-TTY stdin stay non-interactive without crashing
            for env_val in ("1", "maybe", None):
                buf_ni = io.StringIO()
                env_patch = {"NONINTERACTIVE": env_val} if env_val is not None else {}
                with (
                    mock.patch.dict(os.environ, env_patch, clear=False),
                    mock.patch.object(v2_cli, "detect_local_and_tee_endpoints", return_value=[]),
                    mock.patch.object(v2_cli, "run_environment_doctor", return_value=pass_doc),
                    mock.patch.object(v2_cli, "run_proxy_selftest", return_value=pass_st),
                    mock.patch.object(v2_cli, "is_pseudonym_encryption_available", return_value=False),
                    redirect_stdout(buf_ni),
                ):
                    if env_val is None:
                        os.environ.pop("NONINTERACTIVE", None)
                    with mock.patch.object(sys, "stdin", io.StringIO("")):
                        rc_ni = v2_cli._run_setup(
                            args,
                            input_fn=(
                                (lambda _p: (_ for _ in ()).throw(AssertionError("must not prompt")))
                                if env_val is not None
                                else None
                            ),
                            ollama_bin_fn=lambda: "/opt/homebrew/bin/ollama",
                            ollama_pull_fn=lambda _b, _m: (_ for _ in ()).throw(AssertionError("must not pull")),
                            service_installer_fn=lambda **_kw: (_ for _ in ()).throw(AssertionError("must not install")),
                            browser_open_fn=lambda _u: (_ for _ in ()).throw(AssertionError("must not open")),
                        )
                self.assertEqual(rc_ni, 0, f"env={env_val!r}: {buf_ni.getvalue()}")
                self.assertIn("Privacy Shield — 60-Second Setup", buf_ni.getvalue())

            # 11. --no-models, --no-service, and --no-open skip their respective interactive steps
            args_flags = parser.parse_args([
                "setup",
                "--no-models",
                "--no-service",
                "--no-open",
                "--port", "8795",
                "--settings-path", str(settings_path),
                "--mirrors-root", str(mirrors_root),
            ])
            buf_flags = io.StringIO()
            with (
                mock.patch.object(v2_cli, "detect_local_and_tee_endpoints", return_value=[]),
                mock.patch.object(v2_cli, "run_environment_doctor", return_value=pass_doc),
                mock.patch.object(v2_cli, "run_proxy_selftest", return_value=pass_st),
                mock.patch.object(v2_cli, "is_pseudonym_encryption_available", return_value=False),
                redirect_stdout(buf_flags),
            ):
                rc_flags = v2_cli._run_setup(
                    args_flags,
                    input_fn=lambda _p: (_ for _ in ()).throw(AssertionError("all interactive steps skipped")),
                    ollama_bin_fn=lambda: (_ for _ in ()).throw(AssertionError("--no-models should skip ollama check")),
                    service_installer_fn=lambda **_kw: (_ for _ in ()).throw(AssertionError("--no-service should skip")),
                    browser_open_fn=lambda _u: (_ for _ in ()).throw(AssertionError("--no-open should skip")),
                )
            self.assertEqual(rc_flags, 0, buf_flags.getvalue())
            self.assertNotIn("Step 2 — Optional Local Models", buf_flags.getvalue())
            self.assertNotIn("Step 4 — Background Service", buf_flags.getvalue())

            # 11b. --no-open still skips browser prompt even when service is installed
            args_no_open = parser.parse_args([
                "setup",
                "--no-models",
                "--no-open",
                "--port", "8795",
                "--settings-path", str(settings_path),
                "--mirrors-root", str(mirrors_root),
            ])
            service_calls.clear()
            buf_no_open = io.StringIO()
            with (
                mock.patch.object(v2_cli, "detect_local_and_tee_endpoints", return_value=[]),
                mock.patch.object(v2_cli, "run_environment_doctor", return_value=pass_doc),
                mock.patch.object(v2_cli, "run_proxy_selftest", return_value=pass_st),
                mock.patch.object(v2_cli, "is_pseudonym_encryption_available", return_value=False),
                redirect_stdout(buf_no_open),
            ):
                rc_no_open = v2_cli._run_setup(
                    args_no_open,
                    input_fn=lambda _p: "y",
                    service_installer_fn=_fake_service_install,
                    health_probe_fn=_fake_health,
                    browser_open_fn=lambda _u: (_ for _ in ()).throw(AssertionError("--no-open must not open")),
                )
            self.assertEqual(rc_no_open, 0, buf_no_open.getvalue())
            self.assertEqual(service_calls, [("127.0.0.1", 8795, True), ("127.0.0.1", 8795, False)])

            # 12. Failing Step 4 preview returns 1 before prompting; browser error prints fallback URL cleanly
            buf_prev_fail = io.StringIO()

            def _bad_preview(*, host: str, port: int, dry_run: bool = False) -> ServiceInstallResult:
                return ServiceInstallResult(
                    ok=False,
                    dry_run=dry_run,
                    platform="darwin",
                    service_file=str(root / "fake.plist"),
                    log_dir=str(root / "logs"),
                    host=host,
                    port=port,
                    content="",
                    commands=(),
                    detail="Unsupported host platform",
                )

            with (
                mock.patch.object(v2_cli, "detect_local_and_tee_endpoints", return_value=[]),
                mock.patch.object(v2_cli, "run_environment_doctor", return_value=pass_doc),
                mock.patch.object(v2_cli, "run_proxy_selftest", return_value=pass_st),
                mock.patch.object(v2_cli, "is_pseudonym_encryption_available", return_value=False),
                redirect_stdout(buf_prev_fail),
            ):
                rc_pf = v2_cli._run_setup(
                    args,
                    input_fn=lambda _p: (_ for _ in ()).throw(AssertionError("must not prompt on failed preview")),
                    ollama_bin_fn=lambda: None,
                    service_installer_fn=_bad_preview,
                )
            self.assertEqual(rc_pf, 1, buf_prev_fail.getvalue())
            self.assertIn("Unsupported host platform", buf_prev_fail.getvalue())

            buf_browser_err = io.StringIO()
            ans_be = iter(["y", "y"])

            def _raising_browser(_url: str) -> bool:
                raise v2_cli.webbrowser.Error("no browser")

            with (
                mock.patch.object(v2_cli, "detect_local_and_tee_endpoints", return_value=[]),
                mock.patch.object(v2_cli, "run_environment_doctor", return_value=pass_doc),
                mock.patch.object(v2_cli, "run_proxy_selftest", return_value=pass_st),
                mock.patch.object(v2_cli, "is_pseudonym_encryption_available", return_value=False),
                redirect_stdout(buf_browser_err),
            ):
                rc_be = v2_cli._run_setup(
                    args,
                    input_fn=lambda _p: next(ans_be),
                    ollama_bin_fn=lambda: None,
                    service_installer_fn=_fake_service_install,
                    health_probe_fn=_fake_health,
                    browser_open_fn=_raising_browser,
                )
            self.assertEqual(rc_be, 0, buf_browser_err.getvalue())
            self.assertIn("Open manually: http://127.0.0.1:8795/#setup", buf_browser_err.getvalue())

    def test_find_trusted_ollama_bin_rejects_world_writable_and_symlinks_to_world_writable(self) -> None:
        with tempfile.TemporaryDirectory(prefix="apk-ollama-trust-") as td:
            root = Path(td)
            safe_dir = root / "safe_bin"
            safe_dir.mkdir(mode=0o755)
            writable_dir = root / "writable_dir"
            writable_dir.mkdir(mode=0o755)

            # 1. World-writable binary directly in trusted dir is rejected
            ww_bin = safe_dir / "ollama"
            _write_exec_nofollow(ww_bin, "#!/bin/sh\nexit 0\n", mode=0o777)
            with mock.patch.object(v2_cli, "_TRUSTED_OLLAMA_DIRS", (str(safe_dir),)):
                self.assertIsNone(v2_cli._find_trusted_ollama_bin())

            # 2. Symlink in trusted dir pointing to a world-writable target is rejected
            ww_bin.unlink()
            ww_target = root / "target_ww"
            _write_exec_nofollow(ww_target, "#!/bin/sh\nexit 0\n", mode=0o757)
            os.symlink(ww_target, safe_dir / "ollama")
            with mock.patch.object(v2_cli, "_TRUSTED_OLLAMA_DIRS", (str(safe_dir),)):
                self.assertIsNone(v2_cli._find_trusted_ollama_bin())

            # 3. Symlink pointing into a world-writable directory (or nested child of one) is rejected
            (safe_dir / "ollama").unlink()
            _fchmod_nofollow(writable_dir, 0o777)
            nested_under_ww = writable_dir / "nested"
            nested_under_ww.mkdir(mode=0o755)
            target_in_ww_ancestor = nested_under_ww / "ollama_real"
            _write_exec_nofollow(target_in_ww_ancestor, "#!/bin/sh\nexit 0\n", mode=0o755)
            os.symlink(target_in_ww_ancestor, safe_dir / "ollama")
            with mock.patch.object(v2_cli, "_TRUSTED_OLLAMA_DIRS", (str(safe_dir),)):
                self.assertIsNone(v2_cli._find_trusted_ollama_bin())

            # 4. World-writable trusted directory itself is rejected even if symlink target is safe
            (safe_dir / "ollama").unlink()
            good_dir = root / "cellar_bin"
            good_dir.mkdir(mode=0o755)
            good_target = good_dir / "ollama"
            _write_exec_nofollow(good_target, "#!/bin/sh\nexit 0\n", mode=0o755)
            os.symlink(good_target, writable_dir / "ollama")
            with mock.patch.object(v2_cli, "_TRUSTED_OLLAMA_DIRS", (str(writable_dir),)):
                self.assertIsNone(v2_cli._find_trusted_ollama_bin())

            # 5. Binary owned by an untrusted UID (neither 0 nor geteuid()) is rejected
            os.symlink(good_target, safe_dir / "ollama")
            real_lstat = os.lstat

            def _fake_foreign_uid_lstat(path: Any) -> os.stat_result:
                res = real_lstat(path)
                return os.stat_result((
                    res.st_mode, res.st_ino, res.st_dev, res.st_nlink,
                    65534, res.st_gid, res.st_size, res.st_atime, res.st_mtime, res.st_ctime,
                ))

            with (
                mock.patch.object(v2_cli, "_TRUSTED_OLLAMA_DIRS", (str(safe_dir),)),
                mock.patch.object(v2_cli.os, "lstat", side_effect=_fake_foreign_uid_lstat),
            ):
                self.assertIsNone(v2_cli._find_trusted_ollama_bin())

            # 6. Symlink to a regular 0755 binary owned by self/root in non-world-writable ancestors is accepted
            with mock.patch.object(v2_cli, "_TRUSTED_OLLAMA_DIRS", (str(safe_dir),)):
                self.assertEqual(v2_cli._find_trusted_ollama_bin(), os.path.realpath(str(good_target)))

    def test_run_ollama_pull_rejects_invalid_model_names_without_subprocess(self) -> None:
        bad_models = (
            "",
            "--help",
            "-v",
            "gemma4 12b",
            "gemma4:12b\n",
            "gemma4:12b;id",
            "a" * 129,
        )
        for bad in bad_models:
            with self.subTest(bad_model=bad), mock.patch.object(
                v2_cli.subprocess,
                "run",
                side_effect=AssertionError("subprocess.run must not be called for invalid model"),
            ):
                self.assertFalse(v2_cli._run_ollama_pull("/opt/homebrew/bin/ollama", bad))

        with mock.patch.object(v2_cli.subprocess, "run", return_value=mock.Mock(returncode=0)) as m_run:
            self.assertTrue(v2_cli._run_ollama_pull("/opt/homebrew/bin/ollama", "gemma4:12b"))
            m_run.assert_called_once_with(
                ["/opt/homebrew/bin/ollama", "pull", "gemma4:12b"],
                shell=False,
                check=False,
            )

    def test_install_script_syntax_flags_and_mocked_installers(self) -> None:
        import subprocess

        script_path = REPO_ROOT / "scripts" / "install.sh"
        self.assertTrue(script_path.is_file())
        self.assertTrue(bool(os.stat(script_path).st_mode & stat.S_IXUSR))
        script_text = script_path.read_text(encoding="utf-8")
        self.assertNotIn("sudo ", script_text)
        self.assertNotIn("launchctl setenv", script_text)

        # 1. bash -n syntax check + --help + unknown flag
        syn = subprocess.run(["bash", "-n", str(script_path)], capture_output=True, text=True, check=False)
        self.assertEqual(syn.returncode, 0, syn.stderr)

        hlp = subprocess.run(["bash", str(script_path), "--help"], capture_output=True, text=True, check=False)
        self.assertEqual(hlp.returncode, 0, hlp.stderr)
        self.assertIn("--non-interactive", hlp.stdout)
        self.assertIn("--from-dir", hlp.stdout)
        self.assertIn("--no-setup", hlp.stdout)

        bad = subprocess.run(["bash", str(script_path), "--bogus-flag"], capture_output=True, text=True, check=False)
        self.assertEqual(bad.returncode, 2)

        # 2. Mocked uv / pipx / venv flows in isolated temp HOME (zero network, zero real HOME writes)
        for mode in ("uv", "pipx", "venv"):
            with self.subTest(installer=mode), tempfile.TemporaryDirectory(prefix=f"apk-inst-{mode}-") as td:
                root = Path(td)
                fake_home = root / "home"
                fake_home.mkdir()
                fake_bin = root / "bin"
                fake_bin.mkdir()
                log_file = root / "calls.log"

                cli_stub_body = (
                    "#!/usr/bin/env bash\n"
                    f"printf 'cli:%s\\n' \"$*\" >> \"{log_file}\"\n"
                    "exit 0\n"
                )

                # Fake python3 that passes 3.11+ version check and fakes `-m venv` + `-m pip`
                _write_exec_nofollow(
                    fake_bin / "python3",
                    "#!/usr/bin/env bash\n"
                    f"printf 'py:%s\\n' \"$*\" >> \"{log_file}\"\n"
                    "if [ \"${1:-}\" = \"-c\" ]; then exit 0; fi\n"
                    "if [ \"${1:-}\" = \"-m\" ] && [ \"${2:-}\" = \"venv\" ]; then\n"
                    "  mkdir -p \"$3/bin\"\n"
                    f"  cp \"{fake_bin / 'python3'}\" \"$3/bin/python\"\n"
                    "  cat > \"$3/bin/privacy-kit\" <<'EOC'\n"
                    + cli_stub_body
                    + "EOC\n"
                    "  chmod 0755 \"$3/bin/python\" \"$3/bin/privacy-kit\"\n"
                    "  exit 0\n"
                    "fi\n"
                    "if [ \"${1:-}\" = \"-m\" ] && [ \"${2:-}\" = \"pip\" ]; then exit 0; fi\n"
                    "exit 0\n",
                )

                if mode in ("uv", "pipx"):
                    _write_exec_nofollow(
                        fake_bin / mode,
                        "#!/usr/bin/env bash\n"
                        f"printf '{mode}:%s\\n' \"$*\" >> \"{log_file}\"\n"
                        "mkdir -p \"$HOME/.local/bin\"\n"
                        "cat > \"$HOME/.local/bin/privacy-kit\" <<'EOC'\n"
                        + cli_stub_body
                        + "EOC\n"
                        "chmod 0755 \"$HOME/.local/bin/privacy-kit\"\n"
                        "exit 0\n",
                    )

                env = {
                    "HOME": str(fake_home),
                    "PATH": f"{fake_bin}:/usr/bin:/bin",
                    "LANG": "C",
                }
                proc = subprocess.run(
                    [
                        "/bin/bash",
                        str(script_path),
                        "--from-dir",
                        str(REPO_ROOT),
                        "--non-interactive",
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
                calls = log_file.read_text(encoding="utf-8")
                expected_spec = f"{os.path.realpath(str(REPO_ROOT))}[recommended]"
                if mode == "uv":
                    self.assertIn(f"uv:tool install --force --python {fake_bin / 'python3'} {expected_spec}", calls)
                elif mode == "pipx":
                    self.assertIn(f"pipx:install --force --python {fake_bin / 'python3'} {expected_spec}", calls)
                else:
                    self.assertIn(f"py:-m venv {fake_home / '.local/venvs/ai-privacy-kit'}", calls)
                    self.assertIn(f"py:-m pip install --upgrade {expected_spec}", calls)
                    self.assertTrue((fake_home / ".local/bin/privacy-kit").is_symlink())
                    self.assertEqual(stat.S_IMODE(os.lstat(fake_home / ".local/bin").st_mode), 0o700)
                    self.assertEqual(stat.S_IMODE(os.lstat(fake_home / ".local/venvs/ai-privacy-kit").st_mode), 0o700)
                self.assertIn("cli:--help", calls)
                self.assertIn("cli:setup --yes --no-open --no-service", calls)
                self.assertIn("PATH hint:", proc.stdout)

        # 2b. Piped stdin (no --non-interactive) and NONINTERACTIVE=1 run setup non-interactively;
        #     versioned python3.12 fallback works when python3 is <3.11; custom UV_TOOL_BIN_DIR is respected
        for trigger in ("piped_stdin", "noninteractive_env"):
            with self.subTest(trigger=trigger), tempfile.TemporaryDirectory(prefix=f"apk-inst-{trigger}-") as td:
                root = Path(td)
                fake_home = root / "home"
                fake_home.mkdir()
                fake_bin = root / "bin"
                fake_bin.mkdir()
                custom_uv_bin = root / "custom-uv-bin"
                log_file = root / "calls.log"

                # python3 fails 3.11+ check; python3.12 passes
                _write_exec_nofollow(fake_bin / "python3", "#!/usr/bin/env bash\nexit 1\n")
                _write_exec_nofollow(
                    fake_bin / "python3.12",
                    "#!/usr/bin/env bash\n"
                    "if [ \"${1:-}\" = \"-c\" ]; then exit 0; fi\n"
                    "exit 0\n",
                )
                _write_exec_nofollow(
                    fake_bin / "uv",
                    "#!/usr/bin/env bash\n"
                    f"printf 'uv:%s\\n' \"$*\" >> \"{log_file}\"\n"
                    "mkdir -p \"$UV_TOOL_BIN_DIR\"\n"
                    "cat > \"$UV_TOOL_BIN_DIR/privacy-kit\" <<'EOC'\n"
                    "#!/usr/bin/env bash\n"
                    f"printf 'cli:%s\\n' \"$*\" >> \"{log_file}\"\n"
                    "exit 0\n"
                    "EOC\n"
                    "chmod 0755 \"$UV_TOOL_BIN_DIR/privacy-kit\"\n"
                    "exit 0\n",
                )
                env = {
                    "HOME": str(fake_home),
                    "PATH": f"{fake_bin}:/usr/bin:/bin",
                    "LANG": "C",
                    "UV_TOOL_BIN_DIR": str(custom_uv_bin),
                }
                if trigger == "noninteractive_env":
                    env["NONINTERACTIVE"] = "1"
                proc = subprocess.run(
                    ["/bin/bash", str(script_path), "--from-dir", str(REPO_ROOT)],
                    input="",
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
                calls = log_file.read_text(encoding="utf-8")
                self.assertIn(f"--python {fake_bin / 'python3.12'}", calls)
                self.assertIn("cli:setup --yes --no-open --no-service", calls)
                self.assertIn(f'PATH hint: export PATH="{custom_uv_bin}:$PATH"', proc.stdout)

        # 2c. Leading-`-` --from-dir does not inject options into grep/cd; unsafe LOCAL_DIR chars fail closed
        with tempfile.TemporaryDirectory(prefix="apk-from-dash-") as td:
            root = Path(td)
            fake_home = root / "home"
            fake_home.mkdir()
            fake_bin = root / "bin"
            fake_bin.mkdir()
            log_file = root / "calls.log"
            _write_exec_nofollow(
                fake_bin / "python3",
                "#!/usr/bin/env bash\nif [ \"${1:-}\" = \"-c\" ]; then exit 0; fi\nexit 0\n",
            )
            _write_exec_nofollow(
                fake_bin / "uv",
                "#!/usr/bin/env bash\n"
                f"printf 'uv:%s\\n' \"$*\" >> \"{log_file}\"\n"
                "mkdir -p \"$HOME/.local/bin\"\n"
                "printf '#!/usr/bin/env bash\\nexit 0\\n' > \"$HOME/.local/bin/privacy-kit\"\n"
                "chmod 0755 \"$HOME/.local/bin/privacy-kit\"\n"
                "exit 0\n",
            )
            env = {"HOME": str(fake_home), "PATH": f"{fake_bin}:/usr/bin:/bin", "LANG": "C"}

            # Real relative checkout directory whose name starts with '-'
            dash_repo = root / "-dash-checkout"
            dash_repo.mkdir()
            (dash_repo / "pyproject.toml").write_text('name = "ai-privacy-kit"\n', encoding="utf-8")
            proc_dash = subprocess.run(
                ["/bin/bash", str(script_path), "--from-dir", "-dash-checkout", "--non-interactive", "--no-setup"],
                cwd=str(root),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_dash.returncode, 0, f"stdout={proc_dash.stdout}\nstderr={proc_dash.stderr}")
            self.assertIn(f"{os.path.realpath(str(dash_repo))}[recommended]", log_file.read_text(encoding="utf-8"))

            # Non-existent leading-`-` --from-dir fails cleanly without cd/grep option error
            proc_missing_dash = subprocess.run(
                ["/bin/bash", str(script_path), "--from-dir", "-nonexistent", "--non-interactive", "--no-setup"],
                cwd=str(root),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_missing_dash.returncode, 0)
            self.assertIn("--from-dir must point to an ai-privacy-kit checkout", proc_missing_dash.stderr)

            # Checkout directory with PEP 508 delimiter ';' is rejected before invoking installer
            log_file.unlink()
            semi_repo = root / "bad;checkout"
            semi_repo.mkdir()
            (semi_repo / "pyproject.toml").write_text('name = "ai-privacy-kit"\n', encoding="utf-8")
            proc_semi = subprocess.run(
                ["/bin/bash", str(script_path), "--from-dir", str(semi_repo), "--non-interactive", "--no-setup"],
                cwd=str(root),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_semi.returncode, 0)
            self.assertFalse(log_file.exists())

        # 2d. Symlinked $VENV_DIR, symlinked $BIN_DIR, directory $BIN_DIR/privacy-kit, and stale Python <3.11 venv fail closed
        for bad_venv_case in ("symlink_venv", "symlink_bin", "dir_cli", "old_python_venv"):
            with self.subTest(bad_venv_case=bad_venv_case), tempfile.TemporaryDirectory(prefix="apk-venv-safe-") as td:
                root = Path(td)
                fake_home = root / "home"
                fake_home.mkdir()
                fake_bin = root / "bin"
                fake_bin.mkdir()
                log_file = root / "calls.log"
                _write_exec_nofollow(
                    fake_bin / "python3",
                    "#!/usr/bin/env bash\n"
                    "if [ \"${1:-}\" = \"-c\" ]; then exit 0; fi\n"
                    f"printf 'py:%s\\n' \"$*\" >> \"{log_file}\"\n"
                    "exit 0\n",
                )
                local_dir = fake_home / ".local"
                local_dir.mkdir()
                if bad_venv_case == "symlink_venv":
                    (local_dir / "venvs").mkdir()
                    target = root / "outside"
                    target.mkdir()
                    os.symlink(target, local_dir / "venvs" / "ai-privacy-kit")
                elif bad_venv_case == "symlink_bin":
                    target = root / "outside_bin"
                    target.mkdir()
                    os.symlink(target, local_dir / "bin")
                elif bad_venv_case == "dir_cli":
                    (local_dir / "bin" / "privacy-kit").mkdir(parents=True)
                elif bad_venv_case == "old_python_venv":
                    old_py = local_dir / "venvs" / "ai-privacy-kit" / "bin" / "python"
                    old_py.parent.mkdir(parents=True)
                    _write_exec_nofollow(old_py, "#!/usr/bin/env bash\nexit 1\n")

                env = {"HOME": str(fake_home), "PATH": f"{fake_bin}:/usr/bin:/bin", "LANG": "C"}
                proc = subprocess.run(
                    ["/bin/bash", str(script_path), "--from-dir", str(REPO_ROOT), "--non-interactive", "--no-setup"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"Expected failure for {bad_venv_case}; stdout={proc.stdout}")
                self.assertFalse(log_file.exists(), f"Should fail before pip/venv for {bad_venv_case}")

        # 3. Invalid AI_PRIVACY_KIT_REPO_URL fails closed before invoking any installer
        bad_urls = (
            "http://example.com/edwindoit/ai-privacy-kit.git",
            "file:///tmp/ai-privacy-kit",
            "https://user:pass@example.com/edwindoit/ai-privacy-kit.git",
            "git+https://token@example.com/edwindoit/ai-privacy-kit.git",
            "https://example.com/repo.git --extra-index-url https://evil.example",
            "https://example.com/repo.git\nevil",
            "https://example.com/repo.git;os_name=='posix'",
            "https://",
            "https://example.com",
            "https://example.com/",
            "https://example.com/owner/repo.git?ref=main",
            "https://example.com/owner/repo.git#egg=evil",
            "https://example.com:0/owner/repo.git",
            "https://example.com:65536/owner/repo.git",
            "https://example..com/owner/repo.git",
            "https://a.-b.com/owner/repo.git",
            "git+https://example.com/owner/repo.git@--upload-pack=evil",
            "git+https://example.com/owner/repo.git@",
            "https://example.com/owner/repo.git$(id)",
        )
        for bad_url in bad_urls:
            with self.subTest(bad_repo_url=bad_url), tempfile.TemporaryDirectory(prefix="apk-bad-url-") as td:
                root = Path(td)
                fake_home = root / "home"
                fake_home.mkdir()
                fake_bin = root / "bin"
                fake_bin.mkdir()
                log_file = root / "calls.log"
                copied_script = root / "install.sh"
                copied_script.write_text(script_text, encoding="utf-8")

                _write_exec_nofollow(
                    fake_bin / "python3",
                    "#!/usr/bin/env bash\n"
                    "if [ \"${1:-}\" = \"-c\" ]; then exit 0; fi\n"
                    f"printf 'py:%s\\n' \"$*\" >> \"{log_file}\"\n"
                    "exit 0\n",
                )
                _write_exec_nofollow(
                    fake_bin / "uv",
                    "#!/usr/bin/env bash\n"
                    f"printf 'uv:%s\\n' \"$*\" >> \"{log_file}\"\n"
                    "exit 0\n",
                )

                env = {
                    "HOME": str(fake_home),
                    "PATH": f"{fake_bin}:/usr/bin:/bin",
                    "LANG": "C",
                    "AI_PRIVACY_KIT_REPO_URL": bad_url,
                }
                proc = subprocess.run(
                    ["/bin/bash", str(copied_script), "--non-interactive", "--no-setup"],
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"Expected rejection for {bad_url!r}; stdout={proc.stdout}")
                self.assertFalse(log_file.exists(), f"Installer was invoked for invalid URL {bad_url!r}")

    def test_interactive_setup_cloud_retention_step_and_retention_cli(self) -> None:
        from gateway.core.diagnostics import (
            DiagnosticCheck,
            DoctorReport,
            SelftestReport,
            apply_local_cli_telemetry_lockdown,
            detect_cloud_retention_status,
        )

        pass_doc = DoctorReport(
            ok=True,
            checks=(DiagnosticCheck(id="python-runtime", status="pass", category="host", summary="Python OK"),),
            failed_count=0,
            warn_count=0,
            skipped_count=0,
            duration_ms=4.0,
        )
        pass_st = SelftestReport(
            ok=True,
            checks=(DiagnosticCheck(id="outbound_raw_and_encoded_leaks", status="pass", category="selftest", summary="OK"),),
            failed_count=0,
            duration_ms=3.0,
        )
        parser = v2_cli.build_v2_parser()

        with tempfile.TemporaryDirectory(prefix="apk-setup-retention-") as td:
            root = Path(td)
            fake_home = root / "home"
            (fake_home / ".claude").mkdir(parents=True, mode=0o700)
            (fake_home / ".codex").mkdir(parents=True, mode=0o700)
            (fake_home / ".codex" / "config.toml").write_text(
                "[otel]\nlog_user_prompt = true\n", encoding="utf-8"
            )
            settings_path = root / "state" / "control-center.json"
            mirrors_root = root / "mirrors"

            # 1. Connected providers: auto-apply Claude telemetry (Enter=Y), mark Claude done (y),
            #    decline OpenAI on Enter (fail-closed default_yes=False)
            answers = iter(["", "y", ""])
            prompts: list[str] = []

            def _fake_input(prompt: str) -> str:
                prompts.append(prompt)
                return next(answers)

            args = parser.parse_args([
                "setup",
                "--no-models",
                "--no-service",
                "--no-open",
                "--port", "8795",
                "--settings-path", str(settings_path),
                "--mirrors-root", str(mirrors_root),
            ])
            buf = io.StringIO()
            with (
                mock.patch.object(v2_cli, "detect_local_and_tee_endpoints", return_value=[]),
                mock.patch.object(v2_cli, "run_environment_doctor", return_value=pass_doc),
                mock.patch.object(v2_cli, "run_proxy_selftest", return_value=pass_st),
                mock.patch.object(v2_cli, "is_pseudonym_encryption_available", return_value=False),
                redirect_stdout(buf),
            ):
                rc = v2_cli._run_setup(
                    args,
                    input_fn=_fake_input,
                    cloud_retention_detector_fn=lambda **kw: detect_cloud_retention_status(
                        home_dir=fake_home, env={}, **kw
                    ),
                    cloud_retention_applier_fn=lambda pid: apply_local_cli_telemetry_lockdown(
                        pid, home_dir=fake_home
                    ),
                )
            out = buf.getvalue()
            self.assertEqual(rc, 0, out)
            self.assertIn("Step 4 — Minimal Cloud Data Retention", out)
            self.assertIn("✓ Verified (~/.claude/settings.json)", out)
            self.assertIn("https://claude.ai/settings/data-privacy-controls", out)
            self.assertIn("https://chatgpt.com/#settings/DataControls", out)
            self.assertIn("log_user_prompt = true", out)
            self.assertEqual(len(prompts), 3)

            # Claude telemetry file written at 0600; only Claude marked done in ControlCenterStore
            saved_claude = json.loads((fake_home / ".claude" / "settings.json").read_text(encoding="utf-8"))
            self.assertEqual(saved_claude["env"]["DISABLE_TELEMETRY"], "1")
            self.assertEqual(stat.S_IMODE(os.lstat(fake_home / ".claude" / "settings.json").st_mode), 0o600)
            persisted = v2_cli.ControlCenterStore(path=settings_path).get()
            self.assertEqual(persisted.cloud_retention_checked_providers, ("claude",))

            # 2. Zero cloud providers -> 1-line note, zero prompts
            empty_home = root / "empty_home"
            empty_home.mkdir(mode=0o700)
            buf_empty = io.StringIO()
            with (
                mock.patch.object(v2_cli, "detect_local_and_tee_endpoints", return_value=[]),
                mock.patch.object(v2_cli, "run_environment_doctor", return_value=pass_doc),
                mock.patch.object(v2_cli, "run_proxy_selftest", return_value=pass_st),
                mock.patch.object(v2_cli, "is_pseudonym_encryption_available", return_value=False),
                redirect_stdout(buf_empty),
            ):
                rc_empty = v2_cli._run_setup(
                    args,
                    input_fn=lambda _p: (_ for _ in ()).throw(AssertionError("must not prompt with 0 providers")),
                    cloud_retention_detector_fn=lambda **kw: detect_cloud_retention_status(
                        home_dir=empty_home, env={}, **kw
                    ),
                )
            self.assertEqual(rc_empty, 0)
            self.assertIn("No cloud providers detected — nothing to configure.", buf_empty.getvalue())

            # 3. Standalone `privacy-kit retention --check --json` and `--apply-cli --json`
            (fake_home / ".gemini").mkdir(mode=0o700)
            ret_args_check = parser.parse_args([
                "retention",
                "--check",
                "--settings-path", str(settings_path),
                "--json",
            ])
            buf_ret_chk = io.StringIO()
            with redirect_stdout(buf_ret_chk):
                rc_chk = v2_cli._run_retention(ret_args_check, home_dir=fake_home, env={})
            self.assertEqual(rc_chk, 0)
            chk_data = json.loads(buf_ret_chk.getvalue())
            self.assertTrue(chk_data["ok"])
            self.assertEqual(chk_data["connected_provider_ids"], ["claude", "openai", "google"])
            self.assertEqual(chk_data["summary"]["cli_needs_fix_count"], 1)  # only google left

            ret_args_apply = parser.parse_args([
                "retention",
                "--apply-cli",
                "--settings-path", str(settings_path),
                "--json",
            ])
            buf_ret_ap = io.StringIO()
            with redirect_stdout(buf_ret_ap):
                rc_ap = v2_cli._run_retention(ret_args_apply, home_dir=fake_home, env={})
            self.assertEqual(rc_ap, 0)
            ap_data = json.loads(buf_ret_ap.getvalue())
            self.assertEqual([a["provider_id"] for a in ap_data["applied"]], ["google"])
            self.assertEqual(ap_data["summary"]["cli_needs_fix_count"], 0)

            # 4. `privacy-kit config schema` includes cloud_retention_checked_providers
            schema = v2_cli.build_control_settings_schema(persisted)
            self.assertIn("cloud_retention_checked_providers", schema)
            self.assertEqual(schema["cloud_retention_checked_providers"]["type"], "array")

    def test_retention_cli_and_setup_gate_openrouter_zdr_on_tee_provider(self) -> None:
        from gateway.core.diagnostics import (
            DiagnosticCheck,
            DoctorReport,
            SelftestReport,
            detect_cloud_retention_status,
        )

        pass_doc = DoctorReport(
            ok=True,
            checks=(DiagnosticCheck(id="python-runtime", status="pass", category="host", summary="Python OK"),),
            failed_count=0,
            warn_count=0,
            skipped_count=0,
            duration_ms=2.0,
        )
        pass_st = SelftestReport(
            ok=True,
            checks=(DiagnosticCheck(id="outbound_raw_and_encoded_leaks", status="pass", category="selftest", summary="OK"),),
            failed_count=0,
            duration_ms=2.0,
        )
        parser = v2_cli.build_v2_parser()

        with tempfile.TemporaryDirectory(prefix="apk-ret-zdr-gate-") as td:
            root = Path(td)
            empty_home = root / "empty_home"
            empty_home.mkdir(mode=0o700)
            settings_path = root / "state" / "control-center.json"
            mirrors_root = root / "mirrors"

            # Case 1: default_engine="tee_or_zdr" with tee_provider="tinfoil" -> OpenRouter NOT connected
            store = v2_cli.ControlCenterStore(path=settings_path)
            store.update({"default_engine": "tee_or_zdr", "tee_provider": "tinfoil"})

            ret_args = parser.parse_args(["retention", "--check", "--settings-path", str(settings_path), "--json"])
            buf_tf = io.StringIO()
            with redirect_stdout(buf_tf):
                rc_tf = v2_cli._run_retention(ret_args, home_dir=empty_home, env={})
            self.assertEqual(rc_tf, 0)
            self.assertNotIn("openrouter", json.loads(buf_tf.getvalue())["connected_provider_ids"])

            setup_args = parser.parse_args([
                "setup",
                "--no-models",
                "--no-service",
                "--no-open",
                "--port", "8796",
                "--settings-path", str(settings_path),
                "--mirrors-root", str(mirrors_root),
            ])
            seen_zdr_tf: list[bool] = []
            buf_setup_tf = io.StringIO()
            with (
                mock.patch.object(v2_cli, "detect_local_and_tee_endpoints", return_value=[]),
                mock.patch.object(v2_cli, "run_environment_doctor", return_value=pass_doc),
                mock.patch.object(v2_cli, "run_proxy_selftest", return_value=pass_st),
                mock.patch.object(v2_cli, "is_pseudonym_encryption_available", return_value=False),
                redirect_stdout(buf_setup_tf),
            ):
                rc_setup_tf = v2_cli._run_setup(
                    setup_args,
                    input_fn=lambda _p: (_ for _ in ()).throw(AssertionError("must not prompt with 0 providers")),
                    cloud_retention_detector_fn=lambda **kw: (
                        seen_zdr_tf.append(bool(kw.get("zdr_enabled"))),
                        detect_cloud_retention_status(home_dir=empty_home, env={}, **kw),
                    )[1],
                )
            self.assertEqual(rc_setup_tf, 0)
            self.assertEqual(seen_zdr_tf, [False])
            self.assertIn("No cloud providers detected", buf_setup_tf.getvalue())

            # Case 2: default_engine="tee_or_zdr" with tee_provider="openrouter_tee" -> OpenRouter IS connected
            store.update({"default_engine": "tee_or_zdr", "tee_provider": "openrouter_tee"})

            buf_or = io.StringIO()
            with redirect_stdout(buf_or):
                rc_or = v2_cli._run_retention(ret_args, home_dir=empty_home, env={})
            self.assertEqual(rc_or, 0)
            self.assertIn("openrouter", json.loads(buf_or.getvalue())["connected_provider_ids"])

            seen_zdr_or: list[bool] = []
            buf_setup_or = io.StringIO()
            with (
                mock.patch.object(v2_cli, "detect_local_and_tee_endpoints", return_value=[]),
                mock.patch.object(v2_cli, "run_environment_doctor", return_value=pass_doc),
                mock.patch.object(v2_cli, "run_proxy_selftest", return_value=pass_st),
                mock.patch.object(v2_cli, "is_pseudonym_encryption_available", return_value=False),
                redirect_stdout(buf_setup_or),
            ):
                rc_setup_or = v2_cli._run_setup(
                    setup_args,
                    input_fn=lambda _p: "",
                    cloud_retention_detector_fn=lambda **kw: (
                        seen_zdr_or.append(bool(kw.get("zdr_enabled"))),
                        detect_cloud_retention_status(home_dir=empty_home, env={}, **kw),
                    )[1],
                )
            self.assertEqual(rc_setup_or, 0)
            self.assertEqual(seen_zdr_or, [True])
            self.assertIn("OpenRouter ZDR", buf_setup_or.getvalue())

    def test_serve_and_service_install_allowed_hosts_and_tokenless_desktop_flags_and_env(self) -> None:
        # 1. Fail-closed defaults in load_runtime_config
        default_cfg = v2_cli.load_runtime_config(env={})
        self.assertEqual(default_cfg.allowed_host_headers, ())
        self.assertFalse(default_cfg.control_cors_allow_tokenless_desktop)

        # 2. Env var parsing: comma-separated hosts + strict bool env
        env_cfg = v2_cli.load_runtime_config(
            env={
                "AI_PRIVACY_KIT_ALLOWED_HOST_HEADERS": "BOX.DEMO.TS.NET:8445, 100.64.0.1:8445, box.demo.ts.net:8445",
                "AI_PRIVACY_KIT_CONTROL_CORS_TOKENLESS_DESKTOP": "true",
            }
        )
        self.assertEqual(
            env_cfg.allowed_host_headers,
            ("box.demo.ts.net:8445", "100.64.0.1:8445"),
        )
        self.assertTrue(env_cfg.control_cors_allow_tokenless_desktop)

        env_cfg_false = v2_cli.load_runtime_config(
            env={"AI_PRIVACY_KIT_CONTROL_CORS_TOKENLESS_DESKTOP": "false"}
        )
        self.assertFalse(env_cfg_false.control_cors_allow_tokenless_desktop)

        # Strict bool env MUST reject explicit empty or invalid strings
        for bad_bool in ("", "   ", "maybe", "2", "TRUE_ISH"):
            with self.assertRaises(ContractValidationError, msg=f"Should reject strict bool {bad_bool!r}"):
                v2_cli.load_runtime_config(
                    env={"AI_PRIVACY_KIT_CONTROL_CORS_TOKENLESS_DESKTOP": bad_bool}
                )

        # Adversarial AI_PRIVACY_KIT_ALLOWED_HOST_HEADERS fails closed
        for bad_env_hosts in (
            "*.demo.ts.net",
            "http://box.demo.ts.net:8445",
            "box.demo.ts.net/api",
            "user@box.example",
            "box.demo.ts.net:8445\r\n",
            ",".join(f"n{i}.demo.ts.net:8445" for i in range(17)),
        ):
            with self.assertRaises(ContractValidationError, msg=f"Should reject env hosts {bad_env_hosts!r}"):
                v2_cli.load_runtime_config(env={"AI_PRIVACY_KIT_ALLOWED_HOST_HEADERS": bad_env_hosts})

        # 3. `serve --check-only --json` default, CLI flags, env propagation, and adversarial failures
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "host_flags_audit.v2.jsonl"

            clean_env = {
                k: v
                for k, v in os.environ.items()
                if k
                not in (
                    "AI_PRIVACY_KIT_ALLOWED_HOST_HEADERS",
                    "AI_PRIVACY_KIT_CONTROL_CORS_ORIGINS",
                    "AI_PRIVACY_KIT_CONTROL_CORS_TOKENLESS_DESKTOP",
                    "AI_PRIVACY_KIT_MCP_COMMAND",
                )
            }
            with mock.patch.dict(os.environ, clean_env, clear=True):
                rc_def, out_def, err_def = self._run_cli([
                    "serve",
                    "--audit-log", str(ledger_path),
                    "--settings-path", ":memory:",
                    "--check-only",
                    "--json",
                ])
                self.assertEqual(rc_def, 0, err_def)
                sum_def = json.loads(out_def)
                self.assertEqual(sum_def["allowed_host_headers"], [])
                self.assertEqual(sum_def["control_cors_allowed_origins"], [])
                self.assertFalse(sum_def["control_cors_allow_tokenless_desktop"])

                rc_flg, out_flg, err_flg = self._run_cli([
                    "serve",
                    "--audit-log", str(ledger_path),
                    "--settings-path", ":memory:",
                    "--allowed-host", "BOX.DEMO.TS.NET:8445",
                    "--allowed-host", "100.64.0.1:8445",
                    "--control-cors-origin", "deskapp://app",
                    "--control-cors-allow-tokenless-desktop",
                    "--check-only",
                    "--json",
                ])
                self.assertEqual(rc_flg, 0, err_flg)
                sum_flg = json.loads(out_flg)
                self.assertEqual(sum_flg["allowed_host_headers"], ["box.demo.ts.net:8445", "100.64.0.1:8445"])
                self.assertEqual(sum_flg["control_cors_allowed_origins"], ["deskapp://app"])
                self.assertTrue(sum_flg["control_cors_allow_tokenless_desktop"])

            # Env propagation when flags omitted (verifies --control-cors-allow-tokenless-desktop default=None)
            with mock.patch.dict(
                os.environ,
                {
                    **clean_env,
                    "AI_PRIVACY_KIT_ALLOWED_HOST_HEADERS": "node1.demo.ts.net:8445",
                    "AI_PRIVACY_KIT_CONTROL_CORS_ORIGINS": "deskapp://app",
                    "AI_PRIVACY_KIT_CONTROL_CORS_TOKENLESS_DESKTOP": "1",
                },
                clear=True,
            ):
                rc_env, out_env, err_env = self._run_cli([
                    "serve",
                    "--audit-log", str(ledger_path),
                    "--settings-path", ":memory:",
                    "--check-only",
                    "--json",
                ])
                self.assertEqual(rc_env, 0, err_env)
                sum_env = json.loads(out_env)
                self.assertEqual(sum_env["allowed_host_headers"], ["node1.demo.ts.net:8445"])
                self.assertEqual(sum_env["control_cors_allowed_origins"], ["deskapp://app"])
                self.assertTrue(sum_env["control_cors_allow_tokenless_desktop"])

            # Adversarial `--allowed-host` fails closed with exit 2
            with mock.patch.dict(os.environ, clean_env, clear=True):
                for bad_host in ("*.demo.ts.net", "http://box.demo.ts.net", "box.demo.ts.net/path", "box.demo.ts.net:99999"):
                    rc_bad, _, _ = self._run_cli([
                        "serve",
                        "--audit-log", str(ledger_path),
                        "--settings-path", ":memory:",
                        "--allowed-host", bad_host,
                        "--check-only",
                    ])
                    self.assertEqual(rc_bad, 2, f"Expected exit 2 for --allowed-host {bad_host!r}")

            # 4. `service install --dry-run --json` with flags, env vars, and fail-closed rejections
            with mock.patch.dict(os.environ, clean_env, clear=True):
                rc_svc_flg, out_svc_flg, err_svc_flg = self._run_cli([
                    "service", "install",
                    "--dry-run", "--json",
                    "--allowed-host", "BOX.DEMO.TS.NET:8445",
                    "--control-cors-origin", "deskapp://app",
                    "--control-cors-allow-tokenless-desktop",
                ])
                self.assertEqual(rc_svc_flg, 0, err_svc_flg)
                svc_payload = json.loads(out_svc_flg)
                self.assertIn("--allowed-host", svc_payload["content"])
                self.assertIn("box.demo.ts.net:8445", svc_payload["content"])
                self.assertIn("--control-cors-origin", svc_payload["content"])
                self.assertIn("deskapp://app", svc_payload["content"])
                self.assertIn("--control-cors-allow-tokenless-desktop", svc_payload["content"])
                self.assertIn("/opt/homebrew/bin", svc_payload["content"])

                rc_svc_bad, _, _ = self._run_cli([
                    "service", "install",
                    "--dry-run",
                    "--allowed-host", "https://evil.example",
                ])
                self.assertEqual(rc_svc_bad, 2)

            with mock.patch.dict(
                os.environ,
                {
                    **clean_env,
                    "AI_PRIVACY_KIT_ALLOWED_HOST_HEADERS": "node2.demo.ts.net:8445",
                    "AI_PRIVACY_KIT_CONTROL_CORS_TOKENLESS_DESKTOP": "true",
                },
                clear=True,
            ):
                rc_svc_env, out_svc_env, err_svc_env = self._run_cli([
                    "service", "install", "--dry-run", "--json",
                ])
                self.assertEqual(rc_svc_env, 0, err_svc_env)
                svc_env_content = json.loads(out_svc_env)["content"]
                self.assertIn("node2.demo.ts.net:8445", svc_env_content)
                self.assertIn("--control-cors-allow-tokenless-desktop", svc_env_content)

            # Explicit empty strict bool env fails closed on `service install`
            with mock.patch.dict(
                os.environ,
                {**clean_env, "AI_PRIVACY_KIT_CONTROL_CORS_TOKENLESS_DESKTOP": ""},
                clear=True,
            ):
                rc_svc_empty, _, _ = self._run_cli(["service", "install", "--dry-run"])
                self.assertEqual(rc_svc_empty, 2)

            # 5. `service install --dry-run --mcp-command ...` validates fail-closed and is explicit-flag-only
            mcp_root = Path(tmp).resolve()
            good_mcp = mcp_root / "custom_mcp_wrapper.sh"
            fd_mcp = os.open(str(good_mcp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o700)
            try:
                os.write(fd_mcp, b"#!/bin/sh\necho ok\n")
                os.fchmod(fd_mcp, 0o700)
            finally:
                os.close(fd_mcp)
            resolved_mcp = str(good_mcp.resolve())

            with mock.patch.dict(os.environ, clean_env, clear=True):
                rc_mcp_ok, out_mcp_ok, err_mcp_ok = self._run_cli([
                    "service", "install",
                    "--dry-run", "--json",
                    "--mcp-command", resolved_mcp,
                ])
                self.assertEqual(rc_mcp_ok, 0, err_mcp_ok)
                mcp_content = json.loads(out_mcp_ok)["content"]
                self.assertIn("AI_PRIVACY_KIT_MCP_COMMAND", mcp_content)
                self.assertIn(resolved_mcp, mcp_content)

                # Invalid --mcp-command fails closed with exit 2 even in --dry-run
                for bad_mcp in ("relative/wrapper.sh", str(mcp_root / "missing.sh"), f"{resolved_mcp};id"):
                    rc_mcp_bad, _, _ = self._run_cli([
                        "service", "install",
                        "--dry-run",
                        "--mcp-command", bad_mcp,
                    ])
                    self.assertEqual(rc_mcp_bad, 2, f"Expected exit 2 for --mcp-command {bad_mcp!r}")

            # Ambient shell AI_PRIVACY_KIT_MCP_COMMAND must NOT silently persist when --mcp-command is omitted
            with mock.patch.dict(
                os.environ,
                {**clean_env, "AI_PRIVACY_KIT_MCP_COMMAND": resolved_mcp},
                clear=True,
            ):
                rc_ambient, out_ambient, err_ambient = self._run_cli([
                    "service", "install", "--dry-run", "--json",
                ])
                self.assertEqual(rc_ambient, 0, err_ambient)
                self.assertNotIn("AI_PRIVACY_KIT_MCP_COMMAND", json.loads(out_ambient)["content"])


class MirrorProgressAndBackgroundCliTests(unittest.TestCase):
    """Tests for CLI foreground stderr progress and `--background` mirror onboarding."""

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        import contextlib
        from gateway.v2_cli import main

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = main(argv)
        return rc, out_buf.getvalue(), err_buf.getvalue()

    def test_foreground_onboard_and_sync_emit_stderr_progress_without_stdout_json_pollution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "code_repo"
            src.mkdir()
            # 24 files (>= 20 threshold) so stderr progress activates.
            for i in range(24):
                (src / f"mod_{i:02d}.py").write_text(
                    f"def fn_{i}():\n    return {i}\n",
                    encoding="utf-8",
                )
            mirrors_root = root / "mirrors"

            rc_onb, out_onb, err_onb = self._run_cli([
                "mirror", "onboard", str(src),
                "--mirrors-root", str(mirrors_root),
                "--settings-path", ":memory:",
                "--project-id", "cli-prog",
                "--profile", "code",
                "--no-verify-sandbox",
                "--no-seed",
                "--json",
            ])
            self.assertEqual(rc_onb, 0, err_onb)
            # stdout MUST remain pure JSON (zero progress bar pollution!)
            parsed_onb = json.loads(out_onb)
            self.assertEqual(parsed_onb["project"]["project_id"], "cli-prog")
            self.assertEqual(parsed_onb["sync"]["scanned_files"], 24)
            # stderr MUST contain clean progress updates
            self.assertIn("cli-prog", err_onb)
            self.assertIn("24 / 24", err_onb)

            rc_sync, out_sync, err_sync = self._run_cli([
                "mirror", "sync",
                "--project", "cli-prog",
                "--mirrors-root", str(mirrors_root),
                "--settings-path", ":memory:",
                "--force",
                "--no-seed",
                "--json",
            ])
            self.assertEqual(rc_sync, 0, err_sync)
            parsed_sync = json.loads(out_sync)
            self.assertEqual(parsed_sync["project_id"], "cli-prog")
            self.assertEqual(parsed_sync["scanned_files"], 24)
            self.assertIn("cli-prog", err_sync)
            self.assertIn("24 / 24", err_sync)

    def test_onboard_background_validates_fail_closed_preregisters_and_spawns_detached(self) -> None:
        import subprocess
        from gateway.core.masked_mirror import (
            MIRROR_SYNC_PROGRESS_FILENAME,
            MirrorProjectRegistry,
            read_mirror_sync_progress,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "bg_repo"
            src.mkdir()
            (src / "app.py").write_text("print('ok')\n", encoding="utf-8")
            mirrors_root = root / "mirrors"

            # 1. Fail-closed synchronous validation: missing source dir MUST NOT spawn subprocess!
            with mock.patch("gateway.v2_cli.subprocess.Popen") as popen_bad:
                rc_bad, _, _ = self._run_cli([
                    "mirror", "onboard", str(root / "does_not_exist"),
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", ":memory:",
                    "--background",
                ])
                self.assertEqual(rc_bad, 2)
                popen_bad.assert_not_called()

            # 2. Invalid project_id MUST fail closed synchronously before spawning!
            with mock.patch("gateway.v2_cli.subprocess.Popen") as popen_bad_pid:
                rc_bad_pid, _, _ = self._run_cli([
                    "mirror", "onboard", str(src),
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", ":memory:",
                    "--project-id", "../escape",
                    "--background",
                ])
                self.assertEqual(rc_bad_pid, 2)
                popen_bad_pid.assert_not_called()

            # 3. Valid --background onboard pre-registers, writes 0600 sync_progress.json, spawns detached!
            fake_proc = mock.MagicMock()
            fake_proc.pid = 42424
            with mock.patch("gateway.v2_cli.subprocess.Popen", return_value=fake_proc) as popen_ok:
                rc_ok, out_ok, err_ok = self._run_cli([
                    "mirror", "onboard", str(src),
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", ":memory:",
                    "--project-id", "bg-demo",
                    "--profile", "code",
                    "--no-seed",
                    "--background",
                    "--json",
                ])
                self.assertEqual(rc_ok, 0, err_ok)
                popen_ok.assert_called_once()
                call_args, call_kwargs = popen_ok.call_args
                argv_spawned = call_args[0]
                self.assertEqual(argv_spawned[:6], [sys.executable, "-m", "gateway.v2_cli", "mirror", "sync", "--project"])
                self.assertIn("bg-demo", argv_spawned)
                self.assertIn("--mirrors-root", argv_spawned)
                self.assertIn("--no-seed", argv_spawned)
                self.assertNotIn("shell", call_kwargs)
                self.assertTrue(call_kwargs.get("start_new_session"))
                self.assertEqual(call_kwargs.get("stdin"), subprocess.DEVNULL)
                self.assertEqual(call_kwargs.get("stdout"), subprocess.DEVNULL)
                self.assertEqual(call_kwargs.get("stderr"), subprocess.DEVNULL)

            payload = json.loads(out_ok)
            self.assertTrue(payload["ok"])
            self.assertTrue(payload["accepted"])
            self.assertTrue(payload["background"])
            self.assertEqual(payload["pid"], 42424)
            self.assertEqual(payload["sync_progress"]["state"], "syncing")
            self.assertEqual(payload["sync_progress"]["phase"], "scanning")

            # Verify pre-registration in projects.json + 0600 sync_progress.json on disk
            reg = MirrorProjectRegistry.load_or_create(mirrors_root)
            entry = reg.get("bg-demo")
            self.assertIsNotNone(entry)
            assert entry is not None
            prog_file = Path(entry.state_dir) / MIRROR_SYNC_PROGRESS_FILENAME
            self.assertEqual(stat.S_IMODE(os.lstat(prog_file).st_mode), 0o600)
            sp = read_mirror_sync_progress(Path(entry.state_dir))
            self.assertIsNotNone(sp)
            assert sp is not None
            self.assertEqual(sp["state"], "syncing")

            # Verify `mirror status --json` exposes sync_progress cleanly
            rc_st, out_st, err_st = self._run_cli([
                "mirror", "status",
                "--project", "bg-demo",
                "--mirrors-root", str(mirrors_root),
                "--settings-path", ":memory:",
                "--json",
            ])
            self.assertEqual(rc_st, 0, err_st)
            st_obj = json.loads(out_st)
            self.assertEqual(st_obj["project_id"], "bg-demo")
            self.assertEqual(st_obj["sync_progress"]["state"], "syncing")

    def test_onboard_background_validates_key_dir_preserves_encryption_and_guards_duplicate_spawn(self) -> None:
        import hashlib
        import hmac
        from gateway.core import airlock as airlock_mod
        from gateway.core.masked_mirror import (
            ProjectPseudonymStore,
            _acquire_mirror_sync_lock,
            _release_mirror_sync_lock,
            build_mirror_sync_progress,
            read_mirror_sync_progress,
            write_mirror_sync_progress,
        )

        class _TestAEAD:
            def __init__(self, key: bytes) -> None:
                self._key = bytes(key)

            def _keystream(self, nonce: bytes, length: int) -> bytes:
                out = bytearray()
                ctr = 0
                while len(out) < length:
                    out.extend(hashlib.sha256(self._key + nonce + ctr.to_bytes(4, "big")).digest())
                    ctr += 1
                return bytes(out[:length])

            def encrypt(self, nonce: bytes, data: bytes, aad: bytes | None) -> bytes:
                ks_b = self._keystream(nonce, len(data))
                ct = bytes(a ^ b for a, b in zip(data, ks_b))
                tag = hmac.new(self._key, nonce + (aad or b"") + ct, hashlib.sha256).digest()[:16]
                return ct + tag

            def decrypt(self, nonce: bytes, data: bytes, aad: bytes | None) -> bytes:
                if len(data) < 16:
                    raise ValueError("short ciphertext")
                ct, tag = data[:-16], data[-16:]
                exp = hmac.new(self._key, nonce + (aad or b"") + ct, hashlib.sha256).digest()[:16]
                if not hmac.compare_digest(tag, exp):
                    raise ValueError("auth tag mismatch")
                ks_b = self._keystream(nonce, len(ct))
                return bytes(a ^ b for a, b in zip(ct, ks_b))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "enc_cli_repo"
            src.mkdir()
            (src / "note.md").write_text("Client Nora Lindqvist at Northbridge Holdings.\n", encoding="utf-8")
            mirrors_root = root / "mirrors"
            sep_key_dir = root / "keys"
            sep_key_dir.mkdir(mode=0o700)

            with (
                mock.patch.object(
                    airlock_mod,
                    "_resolve_aesgcm",
                    side_effect=lambda key, aead_cls=None: (aead_cls or _TestAEAD)(bytes(key)),
                ),
                mock.patch.object(v2_cli, "is_pseudonym_encryption_available", return_value=True),
            ):
                # 1. Co-located key_dir (nested inside state_dir) MUST fail closed BEFORE spawning!
                bad_key_dir = mirrors_root / "state" / "coloc-demo" / "keys"
                bad_key_dir.mkdir(parents=True, mode=0o700)
                with mock.patch("gateway.v2_cli.subprocess.Popen") as popen_coloc:
                    rc_coloc, _, _ = self._run_cli([
                        "mirror", "onboard", str(src),
                        "--mirrors-root", str(mirrors_root),
                        "--settings-path", ":memory:",
                        "--project-id", "coloc-demo",
                        "--key-dir", str(bad_key_dir),
                        "--background",
                    ])
                    self.assertNotEqual(rc_coloc, 0)
                    popen_coloc.assert_not_called()

                # 2. Missing control-center.json (`--settings-path :memory:` + separated `--key-dir`):
                #    `onboard --background` forwards `--encrypt` and `--key-dir`, and running that
                #    spawned child command creates `pseudonym_map.enc` (NEVER plaintext `pseudonym_map.json`)!
                fake_proc = mock.MagicMock()
                fake_proc.pid = 51515
                with mock.patch("gateway.v2_cli.subprocess.Popen", return_value=fake_proc) as popen_enc:
                    rc_enc, out_enc, err_enc = self._run_cli([
                        "mirror", "onboard", str(src),
                        "--mirrors-root", str(mirrors_root),
                        "--settings-path", ":memory:",
                        "--project-id", "enc-bg-cli",
                        "--profile", "vault",
                        "--key-dir", str(sep_key_dir),
                        "--no-seed",
                        "--background",
                        "--json",
                    ])
                    self.assertEqual(rc_enc, 0, err_enc)
                    popen_enc.assert_called_once()
                    spawned_argv = popen_enc.call_args[0][0]
                    self.assertIn("--encrypt", spawned_argv)
                    self.assertIn("--key-dir", spawned_argv)
                    self.assertIn(str(sep_key_dir), spawned_argv)

                # Execute the exact child CLI args (`mirror sync ...`) and verify `.enc` only!
                child_cli_args = spawned_argv[3:]  # strip [sys.executable, "-m", "gateway.v2_cli"]
                rc_child, _, err_child = self._run_cli(child_cli_args)
                self.assertEqual(rc_child, 0, err_child)
                enc_sdir = mirrors_root / "state" / "enc-bg-cli"
                self.assertTrue((enc_sdir / ProjectPseudonymStore.ENCRYPTED_FILENAME).is_file())
                self.assertFalse((enc_sdir / ProjectPseudonymStore.FILENAME).exists())

            # 3. Duplicate `--background` guard: while `sync.lock` is held, MUST NOT overwrite
            #    `sync_progress.json` or spawn a second worker!
            dup_sdir = mirrors_root / "state" / "dup-bg-cli"
            dup_sdir.mkdir(parents=True, exist_ok=True)
            write_mirror_sync_progress(
                dup_sdir,
                build_mirror_sync_progress(
                    state="syncing",
                    phase="masking",
                    processed_files=42,
                    total_files=100,
                    percent=42,
                ),
            )
            lock_fd = _acquire_mirror_sync_lock(dup_sdir)
            try:
                with mock.patch("gateway.v2_cli.subprocess.Popen") as popen_dup:
                    rc_dup, out_dup, err_dup = self._run_cli([
                        "mirror", "onboard", str(src),
                        "--mirrors-root", str(mirrors_root),
                        "--settings-path", ":memory:",
                        "--project-id", "dup-bg-cli",
                        "--profile", "code",
                        "--no-seed",
                        "--background",
                        "--json",
                    ])
                    self.assertEqual(rc_dup, 0, err_dup)
                    popen_dup.assert_not_called()
                dup_payload = json.loads(out_dup)
                self.assertTrue(dup_payload["ok"])
                self.assertTrue(dup_payload["already_running"])
                self.assertEqual(dup_payload["sync_progress"]["percent"], 42)
                self.assertEqual(dup_payload["sync_progress"]["phase"], "masking")
                disk_sp = read_mirror_sync_progress(dup_sdir)
                self.assertIsNotNone(disk_sp)
                assert disk_sp is not None
                self.assertEqual(disk_sp["percent"], 42)
                self.assertEqual(disk_sp["phase"], "masking")
            finally:
                _release_mirror_sync_lock(lock_fd)


class VanillaProxyBrowserAndDesktopDriverTests(unittest.TestCase):
    """Regression tests for vanilla build_default_proxy_server() browser & desktop wiring."""

    def test_build_default_proxy_server_browser_driver_no_nameerror_and_detects_opencode_and_playwright(self) -> None:
        import urllib.request
        from gateway.core.browser_agent import LocalBrowserDriverInfo

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            rt_cfg = v2_cli.V2RuntimeConfig(
                proxy_host="127.0.0.1",
                proxy_port=0,
                audit_ledger_path=root / "audit.jsonl",
                control_settings_path=root / "control.json",
                mirrors_root=root / "mirrors",
            )
            fake_opencode = LocalBrowserDriverInfo(
                available=True,
                driver_kind="opencode_browse",
                version="1.2.3",
                summary="OpenCode Browse ready",
            )
            with mock.patch("gateway.core.proxy.discover_local_browser_driver", return_value=fake_opencode):
                with v2_cli.build_default_proxy_server(rt_cfg) as srv:
                    self.assertIsNone(srv._state.browser_driver_available)
                    self.assertIsNone(srv._state.desktop_driver_info_provider)
                    self.assertIsNone(srv._state.desktop_permission_request_fn)
                    with urllib.request.urlopen(f"{srv.base_url}/v1/control/capabilities", timeout=3.0) as resp:
                        caps = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(caps["browser_driver_available"])
                    self.assertTrue(caps["browser_driver"]["available"])
                    self.assertEqual(caps["browser_driver"]["name"], "OpenCode Browse")
                    self.assertEqual(caps["browser_driver"]["version"], "1.2.3")

            fake_playwright = LocalBrowserDriverInfo(
                available=True,
                driver_kind="playwright_cli",
                version="1.49.0",
                summary="Playwright ready",
            )
            with mock.patch("gateway.core.proxy.discover_local_browser_driver", return_value=fake_playwright):
                with v2_cli.build_default_proxy_server(rt_cfg) as srv_pw:
                    with urllib.request.urlopen(f"{srv_pw.base_url}/v1/control/capabilities", timeout=3.0) as resp:
                        caps_pw = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(caps_pw["browser_driver_available"])
                    self.assertTrue(caps_pw["browser_driver"]["available"])
                    self.assertEqual(caps_pw["browser_driver"]["name"], "Playwright")
                    self.assertEqual(caps_pw["browser_driver"]["version"], "1.49.0")

    def test_build_default_proxy_server_defaults_to_proxy_builtin_desktop_handlers_and_forwards_overrides(self) -> None:
        import urllib.request

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            rt_cfg = v2_cli.V2RuntimeConfig(
                proxy_host="127.0.0.1",
                proxy_port=0,
                audit_ledger_path=root / "audit.jsonl",
                control_settings_path=root / "control.json",
                mirrors_root=root / "mirrors",
            )

            # Default passthrough leaves browser & desktop handlers as None so
            # PrivacyProxyServer runs its built-in macOS TCC/app-name handlers.
            for platform_name in ("darwin", "linux"):
                with mock.patch.object(v2_cli.sys, "platform", platform_name):
                    srv_default = v2_cli.build_default_proxy_server(rt_cfg)
                    self.assertIsNone(srv_default._state.browser_driver_available)
                    self.assertIsNone(srv_default._state.desktop_driver_info_provider)
                    self.assertIsNone(srv_default._state.desktop_permission_request_fn)

            # Verify default None delegates to proxy.py's built-in macOS TCC probe & request fn.
            fake_probe = {
                "screen_recording_granted": True,
                "accessibility_granted": False,
                "grant_target_name": "Terminal",
            }
            fake_req_result = {
                "ok": True,
                "permission": "accessibility",
                "prompted": True,
                "opened_settings": True,
                "already_granted": False,
                "screen_recording_granted": True,
                "accessibility_granted": False,
                "grant_target_name": "Terminal",
            }
            with (
                mock.patch("gateway.core.proxy.sys.platform", "darwin"),
                mock.patch("gateway.core.proxy._probe_macos_desktop_permissions", return_value=fake_probe) as probe_mock,
                mock.patch("gateway.core.proxy._request_macos_desktop_permission", return_value=fake_req_result) as req_mock,
                v2_cli.build_default_proxy_server(rt_cfg) as srv_builtin,
            ):
                with urllib.request.urlopen(f"{srv_builtin.base_url}/v1/control/capabilities", timeout=3.0) as resp:
                    caps_builtin = json.loads(resp.read().decode("utf-8"))
                probe_mock.assert_called()
                self.assertTrue(caps_builtin["desktop_driver"]["screen_recording_granted"])
                self.assertFalse(caps_builtin["desktop_driver"]["accessibility_granted"])
                self.assertEqual(caps_builtin["desktop_driver"]["grant_target_name"], "Terminal")
                self.assertTrue(caps_builtin["desktop_driver"]["can_request_permission"])

                req = urllib.request.Request(
                    f"{srv_builtin.base_url}/v1/control/desktop/request-permission",
                    data=json.dumps({"permission": "accessibility"}).encode("utf-8"),
                    headers={
                        "Content-Type": "application/json",
                        "X-Privacy-Control-Token": srv_builtin.control_token,
                        "Origin": srv_builtin.base_url,
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=3.0) as resp_req:
                    res_builtin = json.loads(resp_req.read().decode("utf-8"))
                req_mock.assert_called_once_with("accessibility")
                self.assertTrue(res_builtin["ok"])
                self.assertEqual(res_builtin["grant_target_name"], "Terminal")

            # Callers/tests can cleanly override browser & desktop providers.
            calls: list[str] = []

            def _fake_browser() -> bool:
                return False

            def _fake_info() -> dict[str, Any]:
                return {
                    "available": False,
                    "screen_recording_granted": False,
                    "accessibility_granted": True,
                    "grant_target_name": "CustomApp",
                    "can_request_permission": True,
                }

            def _fake_request(permission: str) -> dict[str, Any]:
                calls.append(permission)
                return {
                    "ok": True,
                    "permission": permission,
                    "prompted": False,
                    "opened_settings": True,
                    "already_granted": False,
                    "screen_recording_granted": True,
                    "accessibility_granted": True,
                    "grant_target_name": "CustomApp",
                }

            with v2_cli.build_default_proxy_server(
                rt_cfg,
                browser_driver_available=_fake_browser,
                desktop_driver_info_provider=_fake_info,
                desktop_permission_request_fn=_fake_request,
            ) as srv_override:
                self.assertIs(srv_override._state.browser_driver_available, _fake_browser)
                self.assertIs(srv_override._state.desktop_driver_info_provider, _fake_info)
                self.assertIs(srv_override._state.desktop_permission_request_fn, _fake_request)
                with urllib.request.urlopen(f"{srv_override.base_url}/v1/control/capabilities", timeout=3.0) as resp:
                    caps = json.loads(resp.read().decode("utf-8"))
                self.assertFalse(caps["browser_driver_available"])
                self.assertFalse(caps["desktop_driver"]["available"])
                self.assertFalse(caps["desktop_driver"]["screen_recording_granted"])
                self.assertTrue(caps["desktop_driver"]["accessibility_granted"])
                self.assertEqual(caps["desktop_driver"]["grant_target_name"], "CustomApp")
                self.assertTrue(caps["desktop_driver"]["can_request_permission"])

                req = urllib.request.Request(
                    f"{srv_override.base_url}/v1/control/desktop/request-permission",
                    data=json.dumps({"permission": "screen_recording"}).encode("utf-8"),
                    headers={
                        "Content-Type": "application/json",
                        "X-Privacy-Control-Token": srv_override.control_token,
                        "Origin": srv_override.base_url,
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=3.0) as resp_req:
                    res_json = json.loads(resp_req.read().decode("utf-8"))
                self.assertTrue(res_json["ok"])
                self.assertTrue(res_json["opened_settings"])
                self.assertEqual(calls, ["screen_recording"])

    def test_sandbox_cli_claude_and_codex_subcommands_dry_run_and_proposals_review_alias(self) -> None:
        from gateway.core.masked_mirror import onboard_project_mirror

        self.assertIn("claude", v2_cli.V2_COMMANDS)
        self.assertIn("codex", v2_cli.V2_COMMANDS)

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            src = tmp / "sample_repo"
            src.mkdir()
            (src / "README.md").write_text("# Sample\nHello world.\n", encoding="utf-8")
            mirrors_root = tmp / "mirrors"
            proposals_dir = tmp / "proposals"
            settings_path = tmp / "control-center.json"
            audit_path = tmp / "audit.v2.jsonl"

            onboard_project_mirror(
                src,
                mirrors_root=mirrors_root,
                project_id="sample-repo",
                profile="code",
                verify_sandbox=False,
                encrypt_at_rest=False,
                seed_entities=False,
            )

            for cli_name in ("claude", "codex"):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = v2_cli.main([
                        cli_name,
                        "--project", "sample-repo",
                        "--settings-path", str(settings_path),
                        "--mirrors-root", str(mirrors_root),
                        "--proposals-dir", str(proposals_dir),
                        "--audit-log-path", str(audit_path),
                        "--dry-run",
                        "--json",
                    ])
                self.assertEqual(rc, 0)
                data = json.loads(buf.getvalue())
                self.assertTrue(data["ok"])
                self.assertTrue(data["dry_run"])
                self.assertEqual(data["plan"]["cli"], cli_name)
                self.assertEqual(data["plan"]["projects"], ["sample-repo"])

            # Forbidden security flag override, multi-positional, and subcommand bypass fail closed (rc=2)
            for bad_cli, bad_extra in (
                ("claude", ["--dangerously-skip-permissions"]),
                ("claude", ["hello", "world"]),
                ("codex", ["hello", "exec"]),
                ("codex", ["", "exec"]),
            ):
                err_buf = io.StringIO()
                with redirect_stderr(err_buf):
                    rc_bad = v2_cli.main([
                        bad_cli,
                        "--settings-path", str(settings_path),
                        "--mirrors-root", str(mirrors_root),
                        "--dry-run",
                        "--",
                        *bad_extra,
                    ])
                self.assertEqual(rc_bad, 2, f"Expected rc=2 for {bad_cli} {bad_extra}")
                self.assertIn("Refusing", err_buf.getvalue())

            # Allowed extra flag + single prompt emits `"--"` immediately before prompt
            for cli_name, extra_flag in (("claude", "--verbose"), ("codex", "--no-alt-screen")):
                buf_p = io.StringIO()
                with redirect_stdout(buf_p):
                    rc_p = v2_cli.main([
                        cli_name,
                        "--project", "sample-repo",
                        "--settings-path", str(settings_path),
                        "--mirrors-root", str(mirrors_root),
                        "--proposals-dir", str(proposals_dir),
                        "--audit-log-path", str(audit_path),
                        "--dry-run",
                        "--json",
                        "--",
                        extra_flag,
                        "Summarize README.md",
                    ])
                self.assertEqual(rc_p, 0)
                argv_p = json.loads(buf_p.getvalue())["plan"]["argv"]
                self.assertEqual(argv_p[-3:], [extra_flag, "--", "Summarize README.md"])

            # `proposals review` alias parses identically to `proposals show`; `config review` stays rejected (P2-2)
            parser = v2_cli.build_v2_parser()
            parsed = parser.parse_args(["proposals", "review", "prop_deadbeef"])
            self.assertEqual(parsed.proposals_action, "review")
            self.assertEqual(parsed.proposal_id, "prop_deadbeef")
            with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
                parser.parse_args(["config", "review"])

    def test_build_default_proxy_server_wires_sandbox_chat_handler_and_models(self) -> None:
        import urllib.request

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            cfg = v2_cli.V2RuntimeConfig(
                proxy_host="127.0.0.1",
                proxy_port=0,
                audit_ledger_path=root / "audit.v2.jsonl",
                control_settings_path=root / "control-center.json",
                mirrors_root=root / "mirrors",
            )
            srv = v2_cli.build_default_proxy_server(cfg)
            self.assertIsNotNone(srv._state.sandbox_chat_handler)
            with srv:
                url = f"{srv.base_url}/v1/models"
                with urllib.request.urlopen(url, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    doc = json.loads(resp.read().decode("utf-8"))
                model_ids = {m["id"] for m in doc["data"]}
                self.assertIn("sandbox-airlock-opus", model_ids)
                self.assertIn("sandbox-airlock-astra", model_ids)
                self.assertIn("sandbox-airlock-neon", model_ids)

    def test_v2_runtime_scheduler_defaults_serve_flags_and_vanilla_gliner_run(self) -> None:
        import urllib.request

        # 1. Default V2RuntimeConfig intervals (5 min mirror sync, 24h GLiNER)
        default_cfg = v2_cli.V2RuntimeConfig()
        self.assertEqual(default_cfg.mirror_auto_sync_interval_s, 300.0)
        self.assertEqual(default_cfg.gliner_nightly_interval_s, 86400.0)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            # 2. `serve --check-only --mirror-sync-interval 0 --gliner-interval 0 --json`
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = v2_cli.main([
                    "serve",
                    "--port", "0",
                    "--audit-log", str(root / "audit.v2.jsonl"),
                    "--settings-path", str(root / "control-center.json"),
                    "--mirrors-root", str(root / "mirrors"),
                    "--mirror-sync-interval", "0",
                    "--gliner-interval", "0",
                    "--check-only",
                    "--json",
                ])
            self.assertEqual(rc, 0)
            summary = json.loads(buf.getvalue())
            self.assertEqual(summary["mirror_auto_sync_interval_s"], 0.0)
            self.assertEqual(summary["gliner_nightly_interval_s"], 0.0)

            # 3. Vanilla `build_default_proxy_server` auto-wires GLiNER status, run_fn, and learned_entities_path,
            #    and POST /v1/control/gliner/run returns 200 metadata-only JSON (never 501).
            rt_cfg = v2_cli.V2RuntimeConfig(
                proxy_host="127.0.0.1",
                proxy_port=0,
                audit_ledger_path=root / "audit2.jsonl",
                control_settings_path=root / "control-center.json",
                mirrors_root=root / "mirrors",
                mirror_auto_sync_interval_s=0.0,
                gliner_nightly_interval_s=86400.0,
            )
            with v2_cli.build_default_proxy_server(rt_cfg) as srv:
                self.assertIsNotNone(srv._state.gliner_status_provider)
                self.assertIsNotNone(srv._state.gliner_run_fn)
                self.assertEqual(srv._state.learned_entities_path, root / "learned_entities.json")

                req = urllib.request.Request(
                    f"{srv.base_url}/v1/control/gliner/run",
                    data=b"{}",
                    method="POST",
                    headers={
                        "Content-Type": "application/json",
                        "X-Control-Token": srv.control_token,
                        "Origin": srv.base_url,
                    },
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    gl_res = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(gl_res["ok"])
                self.assertEqual(gl_res["status"], "no_changes")
                self.assertNotIn(str(root), json.dumps(gl_res))

            # 4. Caller overrides are preserved cleanly.
            custom_called = {"n": 0}

            def _custom_run() -> dict[str, Any]:
                custom_called["n"] += 1
                return {"ok": True, "status": "ok", "new_names_added": 2, "learned_count": 5}

            with v2_cli.build_default_proxy_server(
                rt_cfg,
                gliner_status_provider=lambda: {"installed": True, "learned_count": 5},
                gliner_run_fn=_custom_run,
            ) as srv_custom:
                self.assertIs(srv_custom._state.gliner_run_fn, _custom_run)

    def test_gliner_learn_cli_subcommand_flags_and_json_output(self) -> None:
        from gateway.core.gliner_learner import GlinerLearnResult

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            vault = root / "vault"
            vault.mkdir()
            (vault / "note.md").write_text("Empty prose note.\n", encoding="utf-8")

            captured_kwargs: dict[str, Any] = {}

            def _fake_run(**kwargs: Any) -> GlinerLearnResult:
                captured_kwargs.update(kwargs)
                return GlinerLearnResult(
                    status="ok",
                    files_scanned=1,
                    newly_learned_count=1,
                    total_learned_count=3,
                    newly_learned_names=("Private SecretName",),
                )

            buf = io.StringIO()
            with mock.patch.object(v2_cli, "run_gliner_learn", side_effect=_fake_run):
                with redirect_stdout(buf):
                    rc = v2_cli.main([
                        "gliner-learn",
                        "--vault-root", str(vault),
                        "--store-path", str(root / "learned_entities.json"),
                        "--force",
                        "--no-download",
                        "--json",
                    ])
            self.assertEqual(rc, 0)
            self.assertTrue(captured_kwargs["force"])
            self.assertFalse(captured_kwargs["allow_model_download"])
            self.assertEqual(captured_kwargs["vault_roots"], [str(vault)])
            out_doc = json.loads(buf.getvalue())
            self.assertEqual(out_doc["status"], "ok")
            self.assertEqual(out_doc["newly_learned_count"], 1)
            self.assertEqual(out_doc["total_learned_count"], 3)
            # Metadata-only output must NEVER print raw learned names.
            self.assertNotIn("Private SecretName", buf.getvalue())

    def test_build_default_mcp_server_passthrough_kwargs_and_keystore_deny_path(self) -> None:
        from gateway.core.keystore import KeyFileKeyStore, KeyStoreError

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            key_dir = root / "separated-keys"
            key_dir.mkdir(mode=0o700)
            ks = KeyFileKeyStore(key_dir)

            comms_fn = lambda **_kw: []
            attach_fn = lambda _aid: None
            cal_fn = lambda **_kw: []
            thread_fn = lambda **_kw: []
            desktop_fn = lambda _act: {"ok": True}
            vision_stub = object()

            srv = v2_cli.build_default_mcp_server(
                settings_path=root / "state" / "control-center.json",
                mirrors_root=root / "mirrors",
                proposals_dir=root / "proposals",
                audit_log_path=root / "state" / "audit.v2.jsonl",
                comms_search_fn=comms_fn,
                comms_attachment_fetcher_fn=attach_fn,
                calendar_fn=cal_fn,
                thread_search_fn=thread_fn,
                desktop_act_fn=desktop_fn,
                vision_reader=vision_stub,
                keystore=ks,
            )
            handlers = srv._handlers
            self.assertIs(handlers._comms_search_fn, comms_fn)
            self.assertIs(handlers._comms_attachment_fetcher_fn, attach_fn)
            self.assertIs(handlers._calendar_fn, cal_fn)
            self.assertIs(handlers._thread_search_fn, thread_fn)
            self.assertIs(handlers._desktop_act_fn, desktop_fn)
            self.assertIs(handlers._vision_reader, vision_stub)
            self.assertIs(handlers._keystore, ks)
            # KeyFileKeyStore.key_dir MUST be added to extra_deny_paths!
            real_key_dir = Path(os.path.realpath(str(key_dir)))
            self.assertIn(real_key_dir, handlers._extra_deny_paths)

            # When keystore=None, auto-wires default keystore (or cleanly falls back to None on KeyStoreError).
            with mock.patch("gateway.core.keystore.resolve_default_keystore", return_value=ks):
                srv_auto = v2_cli.build_default_mcp_server(
                    settings_path=root / "state" / "control-center.json",
                    mirrors_root=root / "mirrors",
                    proposals_dir=root / "proposals",
                    audit_log_path=root / "state" / "audit.v2.jsonl",
                )
                self.assertIs(srv_auto._handlers._keystore, ks)
                self.assertIn(real_key_dir, srv_auto._handlers._extra_deny_paths)

            with mock.patch("gateway.core.keystore.resolve_default_keystore", side_effect=KeyStoreError("no backend")):
                srv_none = v2_cli.build_default_mcp_server(
                    settings_path=root / "state" / "control-center.json",
                    mirrors_root=root / "mirrors",
                    proposals_dir=root / "proposals",
                    audit_log_path=root / "state" / "audit.v2.jsonl",
                )
                self.assertIsNone(srv_none._handlers._keystore)

    def test_proposals_apply_without_control_settings_preserves_vault_learned_names(self) -> None:
        from gateway.core.gliner_learner import save_learned_store_state
        from gateway.core.masked_mirror import (
            StagedProposalStore,
            onboard_project_mirror,
            stage_mirror_diff_as_proposal,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            mirrors_root = root / "mirrors"
            proposals_dir = root / "proposals"
            state_dir = root / "state"
            settings_path = state_dir / "control-center.json"  # intentionally absent!
            learned_path = state_dir / "learned_entities.json"
            unusual_name = "Xylophia Qwertzberg"
            save_learned_store_state(learned_path, names=[unusual_name])

            src = root / "vault-src"
            src.mkdir()
            (src / "note.md").write_text(
                f"Notes from {unusual_name} about Q2.\n",
                encoding="utf-8",
            )
            rep = onboard_project_mirror(
                src,
                mirrors_root=mirrors_root,
                project_id="vault-prop",
                profile="vault",
                verify_sandbox=False,
                seed_entities=False,
                learned_person_names=[unusual_name],
            )
            mir_note = Path(rep.entry.mirror_root) / "note.md"
            self.assertNotIn(unusual_name, mir_note.read_text(encoding="utf-8"))
            mir_note.write_text(mir_note.read_text(encoding="utf-8") + "Edited line.\n", encoding="utf-8")

            prop_store = StagedProposalStore(proposals_dir)
            prop = stage_mirror_diff_as_proposal(
                {rep.entry.project_id: rep.entry.to_config()},
                store=prop_store,
                proposal_id="prop_deadbeef",
            )
            self.assertIsNotNone(prop)
            self.assertFalse(settings_path.exists())

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = v2_cli.main([
                    "proposals",
                    "apply",
                    "prop_deadbeef",
                    "--no-review",
                    "--proposals-dir", str(proposals_dir),
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", str(settings_path),
                    "--json",
                ])
            self.assertEqual(rc, 0)
            out = json.loads(buf.getvalue())
            self.assertTrue(out["applied"])
            self.assertTrue(out["deleted"])
            # Real file has restored name + edit; mirror file keeps learned name masked!
            self.assertIn(unusual_name, (src / "note.md").read_text(encoding="utf-8"))
            self.assertIn("Edited line.", (src / "note.md").read_text(encoding="utf-8"))
            self.assertNotIn(unusual_name, mir_note.read_text(encoding="utf-8"))

    def test_build_default_mcp_server_denies_custom_learned_entities_env_path(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            custom_dir = root / "custom-learned-dir"
            custom_dir.mkdir(mode=0o700)
            custom_file = custom_dir / "learned_entities.json"

            with mock.patch.dict(
                os.environ,
                {"AI_PRIVACY_KIT_LEARNED_ENTITIES_PATH": str(custom_file)},
                clear=False,
            ):
                srv = v2_cli.build_default_mcp_server(
                    settings_path=root / "state" / "control-center.json",
                    mirrors_root=root / "mirrors",
                    proposals_dir=root / "proposals",
                    audit_log_path=root / "state" / "audit.v2.jsonl",
                )
            self.assertIn(custom_file, srv._handlers._extra_deny_paths)
            self.assertIn(custom_dir, srv._handlers._extra_deny_paths)
            self.assertIn(custom_file, srv.extra_deny_paths)
            self.assertIn(custom_dir, srv.extra_deny_paths)

    def test_serve_and_service_install_public_url_and_allowed_host_wiring(self) -> None:
        def _run_cli(argv: list[str]) -> tuple[int, str, str]:
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc = v2_cli.main(argv)
            return rc, out_buf.getvalue(), err_buf.getvalue()

        # 1. load_runtime_config env parsing and fail-closed validation
        default_cfg = v2_cli.load_runtime_config(env={})
        self.assertIsNone(default_cfg.public_url)

        env_cfg = v2_cli.load_runtime_config(
            env={"AI_PRIVACY_KIT_PUBLIC_URL": "https://DEMO-HOST.TAILNET.EXAMPLE:8445/"}
        )
        self.assertEqual(env_cfg.public_url, "https://demo-host.tailnet.example:8445")

        empty_env_cfg = v2_cli.load_runtime_config(env={"AI_PRIVACY_KIT_PUBLIC_URL": ""})
        self.assertIsNone(empty_env_cfg.public_url)

        for bad_url in (
            "javascript:alert(1)",
            "file:///etc/passwd",
            "https://user:pass@demo-host.tailnet.example:8445",
            "https://demo-host.tailnet.example:8445?q=1",
            "https://demo-host.tailnet.example:8445#proposals",
            "https://demo-host.tailnet.example:8445/a/../b",
        ):
            with self.subTest(bad_env_public_url=bad_url):
                with self.assertRaises(ContractValidationError):
                    v2_cli.load_runtime_config(env={"AI_PRIVACY_KIT_PUBLIC_URL": bad_url})

        # 2. build_default_proxy_server wires resolved dashboard_base_url to SandboxBridgeHandler
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k
            not in (
                "AI_PRIVACY_KIT_PUBLIC_URL",
                "AI_PRIVACY_KIT_ALLOWED_HOST_HEADERS",
                "AI_PRIVACY_KIT_CONTROL_CORS_ORIGINS",
                "AI_PRIVACY_KIT_CONTROL_CORS_TOKENLESS_DESKTOP",
                "AI_PRIVACY_KIT_MCP_COMMAND",
            )
        }
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "public_url_audit.v2.jsonl"
            with mock.patch.dict(os.environ, clean_env, clear=True):
                # Explicit public_url wins over allowed_host_headers
                cfg_pub = v2_cli.V2RuntimeConfig(
                    audit_ledger_path=ledger_path,
                    control_settings_path=None,
                    proxy_port=0,
                    allowed_host_headers=("other.tailnet.example:9443",),
                    public_url="https://demo-host.tailnet.example:8445/",
                )
                srv_pub = v2_cli.build_default_proxy_server(cfg_pub)
                try:
                    self.assertEqual(
                        srv_pub._state.sandbox_chat_handler.dashboard_base_url,
                        "https://demo-host.tailnet.example:8445",
                    )
                finally:
                    srv_pub.shutdown()

                # --allowed-host fallback when public_url is None
                cfg_ah = v2_cli.V2RuntimeConfig(
                    audit_ledger_path=ledger_path,
                    control_settings_path=None,
                    proxy_port=0,
                    allowed_host_headers=("demo-host.tailnet.example:8445",),
                )
                srv_ah = v2_cli.build_default_proxy_server(cfg_ah)
                try:
                    self.assertEqual(
                        srv_ah._state.sandbox_chat_handler.dashboard_base_url,
                        "https://demo-host.tailnet.example:8445",
                    )
                finally:
                    srv_ah.shutdown()

                # Loopback default with explicit port when neither public_url nor allowed_host is set
                cfg_def = v2_cli.V2RuntimeConfig(
                    audit_ledger_path=ledger_path,
                    control_settings_path=None,
                    proxy_port=8792,
                )
                srv_def = v2_cli.build_default_proxy_server(cfg_def)
                try:
                    self.assertEqual(
                        srv_def._state.sandbox_chat_handler.dashboard_base_url,
                        "http://127.0.0.1:8792",
                    )
                finally:
                    srv_def.shutdown()

                # Non-127.0.0.1 bind host (::1) propagates to dashboard_base_url
                cfg_v6 = v2_cli.V2RuntimeConfig(
                    audit_ledger_path=ledger_path,
                    control_settings_path=None,
                    proxy_host="::1",
                    proxy_port=8793,
                )
                srv_v6 = v2_cli.build_default_proxy_server(cfg_v6)
                try:
                    self.assertEqual(
                        srv_v6._state.sandbox_chat_handler.dashboard_base_url,
                        "http://[::1]:8793",
                    )
                finally:
                    srv_v6.shutdown()

                rc_v6, out_v6, err_v6 = _run_cli([
                    "serve",
                    "--host", "::1",
                    "--port", "8795",
                    "--audit-log", str(ledger_path),
                    "--settings-path", ":memory:",
                    "--check-only",
                    "--json",
                ])
                self.assertEqual(rc_v6, 0, err_v6)
                sum_v6 = json.loads(out_v6)
                self.assertEqual(sum_v6["host"], "::1")
                self.assertEqual(sum_v6["dashboard_base_url"], "http://[::1]:8795")

                # 3. `serve --check-only --json` CLI flags & env propagation
                rc_flg, out_flg, err_flg = _run_cli([
                    "serve",
                    "--port", "0",
                    "--audit-log", str(ledger_path),
                    "--settings-path", ":memory:",
                    "--public-url", "https://DEMO-HOST.TAILNET.EXAMPLE:8445/",
                    "--allowed-host", "other.tailnet.example:9443",
                    "--check-only",
                    "--json",
                ])
                self.assertEqual(rc_flg, 0, err_flg)
                sum_flg = json.loads(out_flg)
                self.assertEqual(sum_flg["public_url"], "https://demo-host.tailnet.example:8445")
                self.assertEqual(sum_flg["dashboard_base_url"], "https://demo-host.tailnet.example:8445")

                rc_ah, out_ah, err_ah = _run_cli([
                    "serve",
                    "--port", "0",
                    "--audit-log", str(ledger_path),
                    "--settings-path", ":memory:",
                    "--allowed-host", "demo-host.tailnet.example:8445",
                    "--check-only",
                    "--json",
                ])
                self.assertEqual(rc_ah, 0, err_ah)
                sum_ah = json.loads(out_ah)
                self.assertIsNone(sum_ah["public_url"])
                self.assertEqual(sum_ah["dashboard_base_url"], "https://demo-host.tailnet.example:8445")

                rc_bad, _, _ = _run_cli([
                    "serve",
                    "--port", "0",
                    "--audit-log", str(ledger_path),
                    "--settings-path", ":memory:",
                    "--public-url", "javascript:alert(1)",
                    "--check-only",
                ])
                self.assertEqual(rc_bad, 2)

                # 4. `service install --dry-run --json` with `--public-url`
                rc_svc, out_svc, err_svc = _run_cli([
                    "service", "install",
                    "--dry-run", "--json",
                    "--public-url", "https://DEMO-HOST.TAILNET.EXAMPLE:8445/",
                ])
                self.assertEqual(rc_svc, 0, err_svc)
                svc_content = json.loads(out_svc)["content"]
                self.assertIn("--public-url", svc_content)
                self.assertIn("https://demo-host.tailnet.example:8445", svc_content)

                rc_svc_bad, _, _ = _run_cli([
                    "service", "install",
                    "--dry-run",
                    "--public-url", "https://demo-host.tailnet.example:8445#frag",
                ])
                self.assertEqual(rc_svc_bad, 2)

            # Env propagation for both `serve` and `service install`
            with mock.patch.dict(
                os.environ,
                {
                    **clean_env,
                    "AI_PRIVACY_KIT_PUBLIC_URL": "https://env-host.tailnet.example:8445/",
                },
                clear=True,
            ):
                rc_env, out_env, err_env = _run_cli([
                    "serve",
                    "--port", "0",
                    "--audit-log", str(ledger_path),
                    "--settings-path", ":memory:",
                    "--check-only",
                    "--json",
                ])
                self.assertEqual(rc_env, 0, err_env)
                sum_env = json.loads(out_env)
                self.assertEqual(sum_env["public_url"], "https://env-host.tailnet.example:8445")
                self.assertEqual(sum_env["dashboard_base_url"], "https://env-host.tailnet.example:8445")

                rc_svc_env, out_svc_env, err_svc_env = _run_cli([
                    "service", "install", "--dry-run", "--json",
                ])
                self.assertEqual(rc_svc_env, 0, err_svc_env)
                svc_env_content = json.loads(out_svc_env)["content"]
                self.assertIn("--public-url", svc_env_content)
                self.assertIn("https://env-host.tailnet.example:8445", svc_env_content)

                # Programmatic V2RuntimeConfig(public_url=None) ignores ambient AI_PRIVACY_KIT_PUBLIC_URL
                cfg_prog = v2_cli.V2RuntimeConfig(
                    audit_ledger_path=ledger_path,
                    control_settings_path=None,
                    proxy_host="::1",
                    proxy_port=8794,
                    public_url=None,
                )
                srv_prog = v2_cli.build_default_proxy_server(cfg_prog)
                try:
                    self.assertEqual(
                        srv_prog._state.sandbox_chat_handler.dashboard_base_url,
                        "http://[::1]:8794",
                    )
                finally:
                    srv_prog.shutdown()

                cfg_prog_zero = v2_cli.V2RuntimeConfig(
                    audit_ledger_path=ledger_path,
                    control_settings_path=None,
                    proxy_port=0,
                    public_url=None,
                )
                srv_prog_zero = v2_cli.build_default_proxy_server(cfg_prog_zero)
                try:
                    self.assertEqual(
                        srv_prog_zero._state.sandbox_chat_handler.dashboard_base_url,
                        f"http://127.0.0.1:{v2_cli.DEFAULT_PROXY_PORT}",
                    )
                finally:
                    srv_prog_zero.shutdown()

    def test_proposals_apply_cli_on_encrypted_mirror_preserves_encryption(self) -> None:
        import hashlib
        import hmac
        from gateway.core import airlock as airlock_mod
        from gateway.core.keystore import KeyFileKeyStore
        from gateway.core.masked_mirror import (
            ProjectPseudonymStore,
            StagedProposalStore,
            onboard_project_mirror,
            stage_mirror_diff_as_proposal,
        )

        class _TestAEAD:
            def __init__(self, key: bytes) -> None:
                self._key = bytes(key)

            def _keystream(self, nonce: bytes, length: int) -> bytes:
                out = bytearray()
                ctr = 0
                while len(out) < length:
                    out.extend(hashlib.sha256(self._key + nonce + ctr.to_bytes(4, "big")).digest())
                    ctr += 1
                return bytes(out[:length])

            def encrypt(self, nonce: bytes, data: bytes, aad: bytes | None) -> bytes:
                ks_b = self._keystream(nonce, len(data))
                ct = bytes(a ^ b for a, b in zip(data, ks_b))
                tag = hmac.new(self._key, nonce + (aad or b"") + ct, hashlib.sha256).digest()[:16]
                return ct + tag

            def decrypt(self, nonce: bytes, data: bytes, aad: bytes | None) -> bytes:
                if len(data) < 16:
                    raise ValueError("short ciphertext")
                ct, tag = data[:-16], data[-16:]
                exp = hmac.new(self._key, nonce + (aad or b"") + ct, hashlib.sha256).digest()[:16]
                if not hmac.compare_digest(tag, exp):
                    raise ValueError("auth tag mismatch")
                ks_b = self._keystream(nonce, len(ct))
                return bytes(a ^ b for a, b in zip(ct, ks_b))

        def _run_cli(argv: list[str]) -> tuple[int, str, str]:
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc = v2_cli.main(argv)
            return rc, out_buf.getvalue(), err_buf.getvalue()

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            src = root / "enc-cli-vault"
            src.mkdir()
            real_note = src / "note.md"
            real_note.write_text(
                "Notes from Nora Lindqvist about Northbridge Holdings.\n",
                encoding="utf-8",
            )
            mirrors_root = root / "mirrors"
            proposals_dir = root / "proposals"
            sep_key_dir = root / "keys"
            sep_key_dir.mkdir(mode=0o700)
            ks = KeyFileKeyStore(sep_key_dir)

            with mock.patch.object(
                airlock_mod,
                "_resolve_aesgcm",
                side_effect=lambda key, aead_cls=None: (aead_cls or _TestAEAD)(bytes(key)),
            ):
                rep = onboard_project_mirror(
                    src,
                    mirrors_root=mirrors_root,
                    project_id="enc-cli-prop",
                    profile="vault",
                    verify_sandbox=False,
                    seed_entities=False,
                    encrypt_at_rest=True,
                    keystore=ks,
                )
                state_dir = Path(rep.entry.state_dir)
                enc_file = state_dir / ProjectPseudonymStore.ENCRYPTED_FILENAME
                plain_file = state_dir / ProjectPseudonymStore.FILENAME
                self.assertTrue(enc_file.is_file())
                self.assertFalse(plain_file.exists())

                mir_note = Path(rep.entry.mirror_root) / "note.md"
                masked_before = mir_note.read_text(encoding="utf-8")
                self.assertNotIn("Nora Lindqvist", masked_before)
                mir_note.write_text(masked_before + "CLI edit confirmed.\n", encoding="utf-8")

                prop_store = StagedProposalStore(proposals_dir)
                prop = stage_mirror_diff_as_proposal(
                    {rep.entry.project_id: rep.entry.to_config()},
                    store=prop_store,
                    proposal_id="prop_e9c1b2a3",
                    keystore=ks,
                )
                self.assertIsNotNone(prop)

                # 1. Co-located --key-dir inside state_dir MUST fail closed
                bad_key_dir = state_dir / "bad-keys"
                bad_key_dir.mkdir(mode=0o700)
                rc_bad, _, err_bad = _run_cli([
                    "proposals",
                    "apply",
                    "prop_e9c1b2a3",
                    "--no-review",
                    "--proposals-dir", str(proposals_dir),
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", ":memory:",
                    "--key-dir", str(bad_key_dir),
                    "--json",
                ])
                self.assertNotEqual(rc_bad, 0)
                self.assertIn("proposals", err_bad)
                self.assertIsNotNone(prop_store.load("prop_e9c1b2a3"))
                self.assertNotIn("CLI edit confirmed.", real_note.read_text(encoding="utf-8"))

                # 2. Valid separated --key-dir applies, re-syncs encrypted mirror, and deletes proposal
                rc_ok, out_ok, err_ok = _run_cli([
                    "proposals",
                    "apply",
                    "prop_e9c1b2a3",
                    "--no-review",
                    "--proposals-dir", str(proposals_dir),
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", ":memory:",
                    "--key-dir", str(sep_key_dir),
                    "--json",
                ])
                self.assertEqual(rc_ok, 0, err_ok)
                payload = json.loads(out_ok)
                self.assertTrue(payload["applied"])
                self.assertTrue(payload["deleted"])
                self.assertIsNone(prop_store.load("prop_e9c1b2a3"))

                real_after = real_note.read_text(encoding="utf-8")
                self.assertIn("Nora Lindqvist", real_after)
                self.assertIn("CLI edit confirmed.", real_after)

                mir_after = mir_note.read_text(encoding="utf-8")
                self.assertNotIn("Nora Lindqvist", mir_after)
                self.assertIn("CLI edit confirmed.", mir_after)
                self.assertTrue(enc_file.is_file())
                self.assertFalse(plain_file.exists())
                reloaded = ProjectPseudonymStore.load(state_dir, "enc-cli-prop", keystore=ks)
                self.assertTrue(reloaded.encrypt_at_rest)


if __name__ == "__main__":
    unittest.main()
