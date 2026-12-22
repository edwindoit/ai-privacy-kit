#!/usr/bin/env python3
"""100% synthetic offline tests for Privacy Shield Analytics & Blocked-Egress Dashboard.

Uses RFC 2606 domains and synthetic fixtures only. Verifies analytics accuracy,
zero-PII scrubbing, strict CSP SHA-256 script hash, O_NOFOLLOW 0600 export,
live proxy `/dashboard` + `/v1/audit/recent` endpoints, CLI `dashboard`, and stdlib purity.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import html
import http.client
import json
import os
import re
import stat
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core.contracts import (  # noqa: E402
    AUDIT_SCHEMA_VERSION,
    FORCED_LOCAL_FALLBACK,
    Preset,
    RoutingDecision,
    SensitivityLevel,
    Tier,
    TrustGuarantee,
)
from gateway.core.dashboard import (  # noqa: E402
    DASHBOARD_SCHEMA_VERSION,
    _DASHBOARD_JS,
    build_synthetic_demo_entries,
    compute_dashboard_analytics,
    dashboard_csp_header,
    export_dashboard_html,
    load_ledger_dashboard_entries,
    render_dashboard_html,
)
from gateway.core.proxy import PrivacyProxyServer, ProxyConfig  # noqa: E402
from gateway.core.telemetry import (  # noqa: E402
    AuditLedger,
    TelemetrySecurityError,
    build_audit_record,
)
from gateway import v2_cli  # noqa: E402

_HOME_PATH_RE = re.compile(r"/" + r"(?:Users|home)/[A-Za-z0-9._-]+", re.IGNORECASE)


def _http_call(
    server: PrivacyProxyServer,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(server.host, server.port, timeout=10)
    try:
        req_headers = {"Host": f"{server.host}:{server.port}"}
        if headers:
            req_headers.update(headers)
        conn.request(method, path, headers=req_headers)
        resp = conn.getresponse()
        body = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, body
    finally:
        conn.close()


class PrivacyDashboardAnalyticsTests(unittest.TestCase):
    def test_synthetic_demo_analytics_counts_blocked_stripped_masked_and_local(self) -> None:
        entries = build_synthetic_demo_entries()
        analytics = compute_dashboard_analytics(entries)

        self.assertEqual(analytics["schema_version"], DASHBOARD_SCHEMA_VERSION)
        self.assertEqual(analytics["audit_schema_version"], AUDIT_SCHEMA_VERSION)

        kpis = analytics["kpis"]
        self.assertEqual(kpis["total_requests"], len(entries))
        self.assertEqual(kpis["hard_blocked_requests"], 4)
        self.assertGreaterEqual(kpis["zero_egress_requests"], 8)
        self.assertEqual(kpis["cloud_protected_requests"], 2)
        self.assertEqual(kpis["schema_sql_requests"], 1)
        self.assertEqual(kpis["table_rows_kept_local"], 482 + 768)
        self.assertEqual(kpis["private_messages_filtered"], 146 + 89)
        self.assertGreater(kpis["permanently_removed_total"], 20)
        self.assertGreater(kpis["reversibly_masked_total"], 90)
        self.assertEqual(
            kpis["total_items_protected"],
            kpis["permanently_removed_total"] + kpis["reversibly_masked_total"],
        )

        perm = analytics["permanently_removed_by_type"]
        rev = analytics["reversibly_masked_by_type"]
        self.assertIn("SECRET", perm)
        self.assertIn("IBAN", perm)
        self.assertIn("NATIONAL_ID", perm)
        self.assertIn("CUSTOM_REDACTED", perm)
        self.assertIn("PERSON", rev)
        self.assertIn("EMAIL", rev)

        reason_codes = {r["code"] for r in analytics["block_reasons"]}
        self.assertIn("outbound_leak_blocked", reason_codes)
        self.assertIn("local_only_policy", reason_codes)
        self.assertIn("sql_policy_violation", reason_codes)
        self.assertIn("private_chat_refused", reason_codes)

        days = [d["day"] for d in analytics["daily_series"]]
        self.assertEqual(days, sorted(days))
        self.assertEqual(len(analytics["recent_events"]), len(entries))
        self.assertGreaterEqual(
            analytics["recent_events"][0]["timestamp"],
            analytics["recent_events"][-1]["timestamp"],
        )

    def test_defense_in_depth_scrubs_forbidden_keys_and_secrets_in_html(self) -> None:
        poisoned = [
            {
                "schema_version": AUDIT_SCHEMA_VERSION,
                "trace_id": "tr_poison_1",
                "timestamp": "2026-12-22T10:00:00Z",
                "status": "blocked_leak",
                "selected_tier": "tier1_local",
                "sensitivity": "strict",
                "bytes_outbound": 0,
                "leak_guard_passed": False,
                "error_code": "sk-proj-syntheticSECRET99887766554433221100",
                "prompt": "RAW_PROMPT_MUST_NEVER_APPEAR",
                "api_key": "sk-live-SUPERSECRETKEY1234567890",
                "leaves_machine_summary": (
                    "Blocked clara.vance@northstar.example IBAN NL91ABNA0417164300 "
                    "and </script><script>alert(1)</script>"
                ),
                "provider_calls_metadata": [
                    {
                        "prompt": "NESTED_RAW_PROMPT_FORBIDDEN",
                        "permanently_removed_counts": {
                            "SECRET": 1,
                            "IBAN": 1,
                            "SMUGGLED": "sk-smuggled-secret-must-drop",
                        },
                    }
                ],
            }
        ]
        html_doc = render_dashboard_html(poisoned)
        for forbidden in (
            "RAW_PROMPT_MUST_NEVER_APPEAR",
            "NESTED_RAW_PROMPT_FORBIDDEN",
            "sk-live-SUPERSECRETKEY1234567890",
            "sk-proj-syntheticSECRET99887766554433221100",
            "clara.vance@northstar.example",
            "NL91ABNA0417164300",
            "sk-smuggled-secret-must-drop",
            "<script>alert(1)</script>",
        ):
            self.assertNotIn(forbidden, html_doc)

    def test_csp_sha256_hash_matches_inline_script_and_zero_external_urls(self) -> None:
        entries = build_synthetic_demo_entries()
        html_doc = render_dashboard_html(entries, live_api_path="/v1/audit/recent")
        csp = dashboard_csp_header()

        expected_hash = base64.b64encode(hashlib.sha256(_DASHBOARD_JS.encode("utf-8")).digest()).decode("ascii")
        self.assertIn(f"script-src 'sha256-{expected_hash}'", csp)
        self.assertIn("default-src 'none'", csp)
        self.assertIn("connect-src 'self'", csp)
        self.assertIn(f'content="{html.escape(csp, quote=True)}"', html_doc)

        scripts = re.findall(r"<script(?![^>]*type=\"application/json\")>([\s\S]*?)</script>", html_doc)
        self.assertEqual(len(scripts), 1)
        self.assertEqual(scripts[0], _DASHBOARD_JS)

        non_svg_urls = [
            u for u in re.findall(r"https?://[^\s\"'<>]+", html_doc)
            if not u.startswith("http://www.w3.org/")
        ]
        self.assertEqual(non_svg_urls, [])

    def test_export_dashboard_html_enforces_0600_and_refuses_symlinks(self) -> None:
        entries = build_synthetic_demo_entries()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out = root / "dash" / "privacy-dashboard.html"
            written, analytics = export_dashboard_html(entries, out, is_demo=True, file_mode=0o600)
            self.assertEqual(written, out)
            self.assertTrue(out.exists())
            mode = stat.S_IMODE(os.lstat(out).st_mode)
            self.assertEqual(mode, 0o600)
            self.assertEqual(analytics["kpis"]["total_requests"], len(entries))

            real_dir = root / "real_dir"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            with self.assertRaises(TelemetrySecurityError):
                export_dashboard_html(entries, sym_dir / "out.html")


class PrivacyDashboardProxyAndCLITests(unittest.TestCase):
    def test_live_proxy_serves_dashboard_html_and_recent_analytics_with_auth_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger_path = Path(td) / "audit.v2.jsonl"
            ledger = AuditLedger(ledger_path)
            decision = RoutingDecision(
                tier=Tier.TIER_1_LOCAL,
                preset=Preset.SAFE_FRONTIER,
                reason="Outbound leak guard blocked payload fail-closed.",
                leaves_machine_summary="Zero bytes left this machine; outbound leak guard blocked payload.",
                fallback_policy=FORCED_LOCAL_FALLBACK,
                estimated_max_cost_usd=0.0,
                detected_sensitivity=SensitivityLevel.STRICT,
                trust_guarantee=TrustGuarantee.LOCAL_ZERO_EGRESS,
                selected_model="vault-airlock-sonnet",
            )
            rec = build_audit_record(
                request_id="req_dash_live_1",
                trace_id="tr_dash_live_1",
                routing=decision,
                outcome="blocked_leak",
                egress_bytes=0,
                latency_ms=42.0,
                entities_masked_counts={"PERSON": 2},
                provider_calls_metadata=[{"permanently_removed_counts": {"SECRET": 1}}],
                leak_guard_passed=False,
            )
            ledger.record(rec, error_code="outbound_leak_blocked")

            cfg = ProxyConfig(host="127.0.0.1", port=0, audit_ledger_path=ledger_path)
            srv = PrivacyProxyServer(cfg, ledger=ledger)
            srv.start()
            try:
                st, hdrs, body = _http_call(srv, "GET", "/dashboard")
                self.assertEqual(st, 200)
                self.assertIn("text/html", hdrs.get("content-type", ""))
                self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
                self.assertEqual(hdrs.get("x-frame-options"), "DENY")
                self.assertIn("sha256-", hdrs.get("content-security-policy", ""))
                html_text = body.decode("utf-8")
                self.assertIn("tr_dash_live_1", html_text)
                self.assertIn("/v1/audit/recent", html_text)

                st_alias, _, _ = _http_call(srv, "GET", "/v1/audit/dashboard")
                self.assertEqual(st_alias, 200)

                st_post, hdrs_post, _ = _http_call(srv, "POST", "/dashboard")
                self.assertEqual(st_post, 405)
                self.assertEqual(hdrs_post.get("allow"), "GET")

                st_rec, _, body_rec = _http_call(srv, "GET", "/v1/audit/recent?limit=10")
                self.assertEqual(st_rec, 200)
                rec_json = json.loads(body_rec.decode("utf-8"))
                self.assertIn("dashboard", rec_json)
                self.assertEqual(rec_json["dashboard"]["kpis"]["hard_blocked_requests"], 1)
                self.assertEqual(rec_json["dashboard"]["permanently_removed_by_type"]["SECRET"], 1)
            finally:
                srv.shutdown()

            token = "synthetic-dashboard-bearer-token-9876543210-AbCdEf"
            cfg_auth = ProxyConfig(
                host="127.0.0.1",
                port=0,
                bearer_token=token,
                audit_ledger_path=ledger_path,
            )
            srv_auth = PrivacyProxyServer(cfg_auth, ledger=ledger)
            srv_auth.start()
            try:
                st_noauth, _, _ = _http_call(srv_auth, "GET", "/dashboard")
                self.assertEqual(st_noauth, 401)
                st_ok, _, _ = _http_call(
                    srv_auth,
                    "GET",
                    "/dashboard",
                    headers={"Authorization": f"Bearer {token}"},
                )
                self.assertEqual(st_ok, 200)
            finally:
                srv_auth.shutdown()

    def test_cli_dashboard_demo_and_ledger_export(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_demo = Path(td) / "demo.html"
            rc = v2_cli.main(["dashboard", "--demo", "--out", str(out_demo), "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(out_demo.exists())
            content = out_demo.read_text(encoding="utf-8")
            self.assertIn("Synthetic Demo Data", content)

            ledger_path = Path(td) / "empty.jsonl"
            entries = load_ledger_dashboard_entries(ledger_path)
            self.assertEqual(entries, [])

    def test_core_dashboard_is_stdlib_only_and_public_safe(self) -> None:
        dash_path = REPO_ROOT / "gateway" / "core" / "dashboard.py"
        src = dash_path.read_text(encoding="utf-8")
        self.assertIsNone(_HOME_PATH_RE.search(src))
        self.assertIsNone(re.search(r"\.tail[a-f0-9]+\.ts\.net", src, re.IGNORECASE))

        stdlib_names = set(sys.stdlib_module_names)
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertIn(alias.name.split(".")[0], stdlib_names)
            elif isinstance(node, ast.ImportFrom):
                if node.level > 0:
                    self.assertEqual(node.level, 1)
                else:
                    self.assertIn((node.module or "").split(".")[0], stdlib_names)


if __name__ == "__main__":
    unittest.main()
