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
import importlib.metadata
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from email.message import Message
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core.contracts import (  # noqa: E402
    AUDIT_SCHEMA_VERSION,
    FORCED_LOCAL_FALLBACK,
    ModelPricing,
    Preset,
    RoutingDecision,
    SensitivityLevel,
    Tier,
    TrustGuarantee,
)
from gateway.core import control_center  # noqa: E402
from gateway.core import masked_mirror  # noqa: E402
from gateway.core import proxy as proxy_module  # noqa: E402
from gateway.core.dashboard import (  # noqa: E402
    DASHBOARD_SCHEMA_VERSION,
    SYNTHETIC_DEMO_CAPABILITIES,
    SYNTHETIC_DEMO_CLOUD_RETENTION,
    _DASHBOARD_CSS,
    _DASHBOARD_JS,
    _is_loopback_url,
    _resolve_repo_url,
    _sanitize_exported_control_state,
    build_synthetic_demo_entries,
    build_synthetic_shield_events,
    compute_dashboard_analytics,
    dashboard_csp_header,
    export_dashboard_html,
    load_ledger_dashboard_entries,
    render_dashboard_html,
)
from gateway.core.desktop_agent import DesktopAgentConfig  # noqa: E402
from gateway.core.diagnostics import CLOUD_RETENTION_PROVIDERS, detect_cloud_retention_status  # noqa: E402
from gateway.core.privacy_mcp import PRIVACY_MCP_SERVER_NAME  # noqa: E402
from gateway.core.proxy import (  # noqa: E402
    PrivacyProxyServer,
    ProxyConfig,
    UpstreamRequest,
    UpstreamResult,
    _load_architecture_guide_html,
)
from gateway.core.router import TierAvailability  # noqa: E402
from gateway.core.telemetry import (  # noqa: E402
    AuditLedger,
    LocalHiddenItem,
    TelemetrySecurityError,
    build_audit_record,
)
from gateway import v2_cli  # noqa: E402

# The published project page, as the package metadata gives it.
PROJECT_URL = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["urls"]["Repository"]

_HOME_PATH_RE = re.compile(r"/" + r"(?:Users|home)/[A-Za-z0-9._-]+", re.IGNORECASE)


def _http_call(
    server: PrivacyProxyServer,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(server.host, server.port, timeout=10)
    try:
        req_headers = {"Host": f"{server.host}:{server.port}"}
        if body is not None:
            req_headers["Content-Type"] = "application/json"
            req_headers["Content-Length"] = str(len(body))
        if headers:
            req_headers.update(headers)
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        resp_body = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, resp_body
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

    def test_render_uses_precomputed_analytics_when_given(self) -> None:
        entries = build_synthetic_demo_entries()
        ready = compute_dashboard_analytics(entries, max_events=2)
        page = render_dashboard_html(entries, live_api_path="/v1/audit/recent", analytics=ready)
        self.assertEqual(
            page, render_dashboard_html(entries, live_api_path="/v1/audit/recent", max_events=2)
        )
        self.assertNotEqual(page, render_dashboard_html(entries, live_api_path="/v1/audit/recent"))

    def test_csp_sha256_hash_matches_inline_script_and_zero_external_urls(self) -> None:
        entries = build_synthetic_demo_entries()
        with mock.patch("gateway.core.dashboard._resolve_repo_url", return_value=PROJECT_URL):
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

        # The page itself loads nothing from outside. The only outside addresses are the project page in the data, for
        # links that you select yourself, and the install command for tinfoil-proxy in the script, which you copy.
        non_local_urls = [
            u for u in re.findall(r"https?://[^\s\"'<>]+", html_doc)
            if not u.startswith(("http://www.w3.org/", "http://127.0.0.1", "http://localhost"))
        ]
        self.assertEqual(
            sorted(non_local_urls),
            sorted([PROJECT_URL, "https://github.com/tinfoilsh/tinfoil-proxy/raw/main/install.sh"]),
        )
        self.assertNotIn(PROJECT_URL, _DASHBOARD_JS)
        self.assertEqual(_page_payload(html_doc)["repo_url"], PROJECT_URL)
        markup = re.sub(r'<script id="dashboard-data".*?</script>', "", html_doc.replace(_DASHBOARD_JS, ""), flags=re.S)
        self.assertEqual([u for u in non_local_urls if u in markup], [])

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


# The one prompt that the README and the dashboard share, word for word.
AGENT_PROMPT = (
    f"Install and start Privacy Shield using `{PROJECT_URL}/blob/main/llms-install.md`. Explain how it works in plain English, "
    "show me one quick checklist of the folders, models, safe tools, and AI apps you can set up for me, and wait for my choices before "
    "downloading anything or changing my setup. Then set up everything I approve, and give me the Dashboard link when it is ready."
)


def _page_payload(html_doc: str) -> dict:
    match = re.search(r'<script id="dashboard-data" type="application/json">(.*?)</script>', html_doc, re.S)
    assert match is not None
    return json.loads(match.group(1))


def _js_block(start: str, end: str) -> str:
    begin = _DASHBOARD_JS.index(start)
    return _DASHBOARD_JS[begin:_DASHBOARD_JS.index(end, begin)]


class PrivacyShieldInterfaceTests(unittest.TestCase):
    """Structure and contract of the Configuration / Activity / Advanced page and its Setup dialog."""

    # Settings that the page does not offer. You change them with `privacy-kit config set`.
    CLI_ONLY_SETTINGS = {
        "default_engine",
        "default_cloud_target",
        "execution_lane",
        "extra_system_prompt",
        "mirror_mode",
        "sandbox_edit_approval",
        "sandbox_harness_mode",
        "sandbox_inherit_workspace_rules",
        "sandbox_max_turns",
        "sandbox_max_wall_seconds",
        "sandbox_preflight_approval",
    }
    LIVE = {"live_api_path": "/v1/audit/recent", "control_api_base": "/v1/control", "control_token": "t" * 32}

    def setUp(self) -> None:
        # The same page for an installed package and for a checkout.
        patcher = mock.patch("gateway.core.dashboard._resolve_repo_url", return_value=PROJECT_URL)
        self.repo_url = patcher.start()
        self.addCleanup(patcher.stop)
        self.demo = render_dashboard_html(build_synthetic_demo_entries(), is_demo=True)

    def _node(self, *parts: str) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node is not installed")
        source = "\n".join(('const assert = require("assert");', *parts))
        with tempfile.TemporaryDirectory() as td:
            script = Path(td) / "check.js"
            script.write_text(source, encoding="utf-8")
            proc = subprocess.run([node_bin, str(script)], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, f"JS runtime check failed:\n{proc.stderr[:4000]}\n{proc.stdout}")

    def _views(self, page: str, *asserts: str) -> None:
        """Run the real view functions of `page` in Node. They are pure: data in, markup out."""
        self._node(
            f"const PAYLOAD = {json.dumps(json.dumps(_page_payload(page)))};",
            "const document = { getElementById: () => ({ textContent: PAYLOAD }), querySelector: () => null };",
            _js_block("var ICONS = {", "  // ---- Drawing."),
            # Words that show a missing value, or markup that a value brought along.
            "function clean(name, html) {"
            " assert.ok(html.length > 200, name + ' is empty');"
            " const text = html.replace(/<[^>]*>/g, ' ');"
            " assert.ok(!/undefined|\\[object|NaN|\\bnull\\b/.test(text), name + ': ' + (/.{60}(undefined|\\[object|NaN|\\bnull\\b).{60}/s.exec(text) || [''])[0]);"
            " return html; }",
            "const VIEWS = { configRail: configRail, config: config, activityRail: activityRail, activity: activity, advancedRail: advancedRail, advanced: advanced, setup: setupRows };",
            "function every() { return Object.keys(VIEWS).map(k => clean(k, VIEWS[k]())).join('\\n'); }",
            *asserts,
        )

    def _actions(self, page: str, *asserts: str) -> None:
        """Run the real actions and forms of `page` in Node. `answer(path, body)` plays the gateway; `sent` keeps each request."""
        self._views(
            page,
            _js_block("  // ---- Small helpers for the page ----", "  // ---- Listeners"),
            "const said = [], sent = [], state = () => ({ settings: Object.assign({}, truth, ...sent.filter(s => s.ok).map(s => s.body)) });",
            "function toast(text) { said.push(text); } function render() {} function draw() {} function set(patch) { Object.assign(U, patch); } function focusOn() {} function openGuide() {}",
            "let answer = () => ({});",
            "var fetch = (path, opts) => { const s = { path, body: opts.body ? JSON.parse(opts.body) : null }, a = answer(path, s.body); s.ok = !a.refuse; sent.push(s);"
            " return Promise.resolve({ ok: s.ok, status: a.status || (s.ok ? 200 : 400), json: () => Promise.resolve(a.refuse && !a.body ? { error: { message: a.refuse, code: 'invalid' } } : a.body || state()) }); };",
            "const settled = () => new Promise(done => setTimeout(done, 5));",
            "(async () => {",
            *asserts,
            "})().catch(e => { console.error(e); process.exit(1); });",
        )

    # ---- Page and Setup dialog ----

    def test_three_tabs_and_a_clean_header(self) -> None:
        tabs = _js_block("var TABS = [", "];")
        self.assertEqual(re.findall(r'\["(\w+)", "(\w+)", (\w+), (\w+)\]', tabs), [("config", "Configuration", "config", "configRail"), ("activity", "Activity", "activity", "activityRail"), ("advanced", "Advanced", "advanced", "advancedRail")])
        self.assertEqual(re.findall(r'<div id="view-(\w+)" role="tabpanel"', self.demo), ["config", "activity", "advanced"])
        self.assertIn("<h1>Privacy Shield</h1>", self.demo)
        header = _js_block('draw("header-actions"', ";\n")
        self.assertEqual(re.findall(r'act\("(\w+)"\)', header), ["setup", "agentprompt", "theme"])
        self.assertIn('id="setup-open"\' + act("setup") + \'>Quick-start</button>', header)
        self.assertIn("Set up with my AI agent", header)
        self.assertNotIn(">Set up</button>", self.demo)
        for old in ("Full Sandbox on", "level-chip", "Edit with AI agent", "Fold all", "Hide the map", "What changed", ">Models<", "goToModel"):
            self.assertNotIn(old, self.demo)

    def test_tabs_sit_below_the_header_line_in_one_sticky_left_column(self) -> None:
        page = self.demo[self.demo.index('<header class="top">'):self.demo.index('<div class="veil"')]
        marks = ['</header>', '<main class="workbench" id="workbench">', '<div class="rail">', 'id="tabs" role="tablist"', '<div id="rail"></div>', 'id="view-config"', 'id="view-activity"', 'id="view-advanced"', "</main>"]
        places = [page.index(m) for m in marks]
        self.assertEqual(places, sorted(places))
        self.assertRegex(self.demo, r"header\.top \{[^}]*border-bottom: 1px solid var\(--border\)")
        self.assertIn(".rail { position: sticky; top: 0; }", self.demo)
        # One grid for all three tabs. No view brings its own width.
        self.assertEqual(self.demo.count("workbench"), len(re.findall(r"\.workbench \{", self.demo)) + 3)
        self.assertIn(".workbench { display: grid; grid-template-columns: 430px minmax(0, 1fr);", self.demo)
        self.assertNotIn('class="reading"', self.demo)
        # Below 980 px there is one column, and the tabs no longer stick.
        narrow = self.demo[self.demo.index("@media (max-width: 979px) {"):]
        narrow = narrow[:narrow.index("\n}\n")]
        self.assertIn(".workbench { grid-template-columns: minmax(0, 1fr);", narrow)
        self.assertIn(".rail { position: static; }", narrow)
        # A tab switch from far down keeps the tabs in place.
        self.assertIn('window.scrollTo(0, Math.min(window.scrollY, byId("workbench").offsetTop));', _js_block("    tab: function (v) {", "\n"))

    def test_left_column_sums_up_activity_and_links_to_each_part_of_advanced(self) -> None:
        self._views(
            self.demo,
            "const today_ = clean('activityRail', activityRail()), feed_ = clean('activity', activity());",
            "assert.strictEqual(today_.split('<b>').length, 5);",
            "for (const t of ['protected threads', 'details masked or removed', 'kept on this Mac', 'leak blocked', 'data-act=\"reload-activity\"', 'Secrets are never written to this log.']) assert.ok(today_.includes(t), t);",
            "assert.ok(!/class=\"stats\"|reload-activity|never written to this log/.test(feed_), 'the summary is only on the left');",
            "assert.ok(feed_.indexOf('class=\"filters\"') > 0 && feed_.indexOf('class=\"filters\"') < feed_.indexOf('class=\"feed\"'));",
            # Every link has its part, in the same order and with the same name.
            "const rail = clean('advancedRail', advancedRail()), page = clean('advanced', advanced());",
            "const links = [...rail.matchAll(/<a href=\"#(part-\\w+)\" data-act=\"jump\" data-v=\"(\\d)\"[^>]*>([^<]+)</g)].map(m => [m[1], m[3]]);",
            "assert.deepStrictEqual(links.map(l => l[1]), ['Access &#38; Blocked Apps', 'Power Controls', 'Local &#38; TEE Endpoints', 'Diagnostics &#38; Bug Report']);",
            "assert.deepStrictEqual([...page.matchAll(/<section class=\"adv\" id=\"(part-\\w+)\".*?<h3 class=\"part-t\"[^>]*>([^<]+)</g)].map(m => [m[1], m[2]]), links);",
            "U.spy = 3; assert.ok(/data-v=\"3\" aria-current=\"true\"/.test(advancedRail())); U.spy = 1;",
            # The summary follows the settings.
            "const facts = () => [...advancedRail().matchAll(/<dt>[^<]+<\\/dt><dd>(.*?)<\\/dd>/g)].map(m => m[1].replace(/<[^>]*>/g, ''));",
            "C.settings.default_engine = 'frontier_masked'; C.settings.lockdown = false; C.settings.browser_desktop_access_mode = 'ask_first'; C.settings.encrypt_pseudonym_maps = true;",
            "folders.items = [{ project_id: 'a', encrypted: true }, { project_id: 'b', encrypted: true }]; assert.deepStrictEqual(facts(), ['Frontier (Masked)', 'Ask first', 'Encrypted', '2 folders']);",
            "folders.items[1].encrypted = false; C.settings.default_engine = 'tee_or_zdr'; C.settings.browser_desktop_access_mode = 'blocklist'; assert.deepStrictEqual(facts(), ['Private Cloud AI (TEE)', 'Blocklist', '1 folder not encrypted', '2 folders']);",
            "folders.items = []; C.settings.lockdown = true; C.settings.browser_desktop_access_mode = 'allowlist_only'; C.settings.encrypt_pseudonym_maps = false; assert.deepStrictEqual(facts(), ['Local AI only', 'Allowlist only', 'Not encrypted', 'None yet']);",
        )
        # A saved copy holds no folders and no lists, and it says so.
        self._views(render_dashboard_html([]), "assert.ok(advancedRail().includes('Not in this copy') && advancedRail().includes('A shared copy does not show your lists'));")

    def test_preview_badge_shows_only_without_a_live_token(self) -> None:
        self.assertIn('title="Synthetic Demo Data. Nothing you change here is saved.">Preview</span>', self.demo)
        self.assertIn('title="Saved copy. Nothing you change here is saved.">Preview</span>', render_dashboard_html([]))
        self.assertNotIn(">Preview</span>", render_dashboard_html([], **self.LIVE))
        # A page on a public link gets the gateway path but no token, so it is a preview too.
        self.assertIn(">Preview</span>", render_dashboard_html([], live_api_path="/v1/audit/recent", control_api_base="/v1/control"))

    def test_setup_dialog_has_five_steps_in_two_columns(self) -> None:
        self.assertIn('id="setup" role="dialog" aria-modal="true" aria-labelledby="setup-title"', self.demo)
        self.assertIn('<h2 id="setup-title" tabindex="-1">Set up Privacy Shield</h2><span id="setup-sum"></span><button type="button" class="btn-agent" data-act="agentprompt">', self.demo)
        self._views(
            self.demo,
            "const html = clean('setup', setupRows());",
            "const titles = [...html.matchAll(/<h3 id=\"sr-(\\d)\">([^<]+)</g)].map(m => m[2]);",
            "assert.deepStrictEqual(titles, ['Smart Name Masking', 'Folders &amp; Sensitive File Handling', 'Safe Tools', 'Safety Checks', 'Connect your agent']);",
            "assert.strictEqual(html.split('class=\"sr-l\"').length, 6); assert.strictEqual(html.split('class=\"sr-r\"').length, 6);",
            # One step is the next one. Safe Tools is one decision, not a list of switches.
            "assert.strictEqual(html.split('Do this next').length, 2);",
            "const three = html.slice(html.indexOf('data-step=\"3\"'), html.indexOf('data-step=\"4\"'));",
            "assert.ok(three.includes('Set up recommended Safe Tools (download local models)') && three.includes('Skip for now'));",
            "assert.ok(!three.includes('role=\"switch\"') && !three.includes('class=\"seg'));",
            "assert.ok(!/pattern|allowlist/i.test(html.slice(html.indexOf('data-step=\"2\"'), html.indexOf('data-step=\"3\"'))));",
            # Every change shows on the right side at once.
            "const before = html; C.settings.newmean_pii_enabled = false; C.settings.gliner_auto_learn_enabled = false;",
            "const after = setupRows(); assert.notStrictEqual(before, after);",
            "assert.ok(after.includes('Turn on newmean-pii') && after.includes('class=\"leak\">Jordan Vale'));",
            "C.settings.private_files_mode = 'tee_or_zdr'; assert.ok(setupRows().includes('Sensitive files stay blocked from cloud until you connect'));",
            "U.tee = 'ok|' + teeKey(); assert.ok(setupRows().includes('only a Tinfoil enclave can read them'));",
        )
        foot = _js_block('draw("setup-foot"', ";\n")
        self.assertEqual(re.findall(r'act\("(\w+)"\)', foot), ["customize", "start"])
        self.assertIn('class="btn-primary"\' + act("start") + ">Start using Privacy Shield<', foot)

    def test_setup_opens_and_closes_in_every_agreed_way(self) -> None:
        start = _DASHBOARD_JS[_DASHBOARD_JS.index("  // ---- Start ----"):]
        self.assertIn('if (location.hash === "#setup") openSetup();', start)
        self.assertIn('if (LIVE && known && !folders.items.length && !U.touched && !kept("setup-dismissed")) openSetup();', start)
        self.assertIn('kept("setup-dismissed", "1");', _js_block("function closeSetup() {", "\n  }\n"))
        acts = _js_block("var ACTS = {", "  // ---- Forms ----")
        self.assertIn("setup: openSetup, close: closeSetup,", acts)
        for name in ("start", "customize"):
            self.assertIn(f"{name}: function () {{ closeSetup();", acts)
        listeners = _js_block("// ---- Listeners", "// ---- Start ----")
        self.assertIn('if (e.target === byId("veil")) closeSetup();', listeners)
        self.assertIn("else if (U.modal) { e.preventDefault(); closeSetup(); }", listeners)

    def test_agent_prompt_is_the_published_one(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8").replace("**", "")
        self._views(
            self.demo,
            f"assert.strictEqual(REPO, {json.dumps(PROJECT_URL)});",
            f"assert.ok({json.dumps(readme)}.includes(AGENT_PROMPT), 'the README does not hold this prompt');",
            "assert.ok(AGENT_PROMPT.includes(REPO) && AGENT_PROMPT.includes('llms-install.md'));",
            # One short, human request. The commands are in the guide, not in the prompt.
            f"assert.strictEqual(AGENT_PROMPT, {json.dumps(AGENT_PROMPT)});",
            "assert.ok(!/--|privacy-kit (setup|init|doctor|selftest)|\\[recommended\\]/.test(AGENT_PROMPT));",
        )

    def test_source_names_no_owner_or_private_connector(self) -> None:
        source = (REPO_ROOT / "gateway/core/dashboard.py").read_text(encoding="utf-8").lower()
        owner = PROJECT_URL.split("/")[3].lower()
        for name in {owner, "edwindoit", "omnilord"}:
            self.assertNotIn(name, source)
        self.assertIn('["comms", "comms_connector", "personal_chats"].filter(', _DASHBOARD_JS)

    def test_project_page_comes_from_the_package_metadata(self) -> None:
        def found(*urls: str) -> str:
            meta = Message()
            for url in urls:
                meta["Project-URL"] = url
            with mock.patch("importlib.metadata.metadata", return_value=meta):
                return _resolve_repo_url()

        home, repo = "https://code.example/team/home", "https://code.example/team/ai-privacy-kit"
        self.assertEqual(found(f"Homepage, {home}", f"Repository, {repo}/"), repo)
        self.assertEqual(found(f"Homepage, {home}", f"Issues, {repo}/issues"), home)
        self.assertEqual(found("Repository, http://code.example/x", f"Homepage, {home}"), home)
        self.assertEqual(found(), "")
        for bad in (
            "http://code.example/x", "javascript:alert(1)", "https://", "https:///x", "https://user:pw@code.example/x", "https://user@code.example/x",
            "https://code.example/x?a=1", "https://code.example/x#a", "https://code.example/x y", "https://code.example/x\ty", "https://code.example/x\x7f",
            "https://code.example/$(id)", "https://code.example/`id`", 'https://code.example/"x', "https://code.example/<b>",
        ):
            self.assertEqual(found(f"Repository, {bad}"), "", bad)
        with mock.patch("importlib.metadata.metadata", side_effect=importlib.metadata.PackageNotFoundError("ai-privacy-kit")):
            # When package metadata is absent (e.g. `.pth` dev link), fall back cleanly to local pyproject.toml.
            self.assertEqual(_resolve_repo_url(), PROJECT_URL)
            with tempfile.TemporaryDirectory(prefix="dash-pyproject-") as td:
                missing_pp = Path(td) / "pyproject.toml"
                with mock.patch("gateway.core.dashboard._PYPROJECT_FALLBACK_PATH", missing_pp):
                    self.assertEqual(_resolve_repo_url(), "")
                bad_pp = Path(td) / "bad.toml"
                bad_pp.write_text('[project.urls]\nRepository = "http://code.example/insecure"\n', encoding="utf-8")
                with mock.patch("gateway.core.dashboard._PYPROJECT_FALLBACK_PATH", bad_pp):
                    self.assertEqual(_resolve_repo_url(), "")
                good_pp = Path(td) / "good.toml"
                good_pp.write_text(f'[project.urls]\nHomepage = "{home}"\n', encoding="utf-8")
                with mock.patch("gateway.core.dashboard._PYPROJECT_FALLBACK_PATH", good_pp):
                    self.assertEqual(_resolve_repo_url(), home)

    def test_remote_hostname_switches_copy_to_host_mac(self) -> None:
        page = render_dashboard_html(build_synthetic_demo_entries(), is_demo=True)
        payload_json = json.dumps(json.dumps(_page_payload(page)))
        js_views = _js_block("var ICONS = {", "  // ---- Drawing.")

        # Local view (127.0.0.1 / localhost): says "on this Mac", never "on the host Mac"
        for local_host in ("127.0.0.1", "localhost", "::1", "[::1]", ""):
            self._node(
                f"const location = {{ hostname: {json.dumps(local_host)} }};",
                f"const PAYLOAD = {payload_json};",
                "const document = { getElementById: () => ({ textContent: PAYLOAD }), querySelector: () => null };",
                js_views,
                "assert.strictEqual(REMOTE, false);",
                "U.guide = 'newmean|s1'; const s1 = stage1();",
                "assert.ok(s1.includes('on this Mac'), 'local stage1 should say on this Mac');",
                "assert.ok(!s1.includes('on the host Mac'), 'local stage1 must not say on the host Mac');",
                "assert.ok(!s1.includes('Run on the host Mac running Privacy Shield'));",
                "C.settings.private_files_mode = 'tee_or_zdr'; C.settings.tee_provider = 'tinfoil'; U.tee = 'ok|' + teeKey();",
                "const localS2 = stage2(); const localSetup = setupRows();",
                "assert.ok(localS2.includes('This Mac encrypts sensitive files first'), 'local stage2 TEE should say This Mac');",
                "assert.ok(localSetup.includes('This Mac encrypts them first'), 'local setup TEE should say This Mac');",
            )

        # Remote Tailscale view: says "on the host Mac" + "Run on the host Mac running Privacy Shield" + "The host Mac encrypts"
        self._node(
            'const location = { hostname: "host.tailnet.example" };',
            f"const PAYLOAD = {payload_json};",
            "const document = { getElementById: () => ({ textContent: PAYLOAD }), querySelector: () => null };",
            js_views,
            "assert.strictEqual(REMOTE, true);",
            "U.guide = 'newmean|s1'; const s1 = stage1();",
            "assert.ok(s1.includes('on the host Mac'), 'remote stage1 should say on the host Mac');",
            "assert.ok(s1.includes('Run on the host Mac running Privacy Shield'), 'remote guide should clarify host execution');",
            "assert.ok(!s1.includes('on this Mac'), 'remote stage1 should not say on this Mac');",
            "C.settings.private_files_mode = 'tee_or_zdr'; C.settings.tee_provider = 'tinfoil'; U.tee = 'ok|' + teeKey();",
            "const remoteS2 = stage2(); const setupHtml = setupRows();",
            "assert.ok(setupHtml.includes('on the host Mac') && !setupHtml.includes('on this Mac'));",
            "assert.ok(activityRail().includes('kept on the host Mac') && !activityRail().includes('on this Mac'));",
            "assert.ok(remoteS2.includes('The host Mac encrypts sensitive files first') && !remoteS2.includes('This Mac encrypts'), 'remote stage2 TEE should say The host Mac');",
            "assert.ok(setupHtml.includes('The host Mac encrypts them first') && !setupHtml.includes('This Mac encrypts'), 'remote setup TEE should say The host Mac');",
        )

    def test_a_checkout_without_metadata_gets_general_install_text(self) -> None:
        for value in ("", "javascript:alert(1)", "http://code.example/x"):
            self.repo_url.return_value = value
            self._views(
                render_dashboard_html([], **self.LIVE, control_state={"settings": control_center.ControlCenterSettings().to_dict()}),
                "assert.strictEqual(REPO, ''); const html = every();",
                "assert.ok(AGENT_PROMPT.includes('`llms-install.md` in the `ai-privacy-kit` folder') && !/https?:/.test(AGENT_PROMPT));",
                "assert.ok(!/git\\+|javascript:|code\\.example|\\/blob\\/main/.test(html) && html.includes('docs/custom-tools.md'));",
                # The command installs the local copy, never a package with the same name from a public index.
                "U.guide = 'newmean|s1'; for (const c of ['pip install', 'uv tool install']) assert.ok(stage1().includes(c + ' &#34;./ai-privacy-kit[recommended]&#34;'), c);",
            )

    # ---- Configuration ----

    def test_configuration_has_five_stages_and_only_scroll_links(self) -> None:
        self._views(
            self.demo,
            "const html = clean('config', config());",
            "const nav = html.slice(html.indexOf('id=\"stage-nav\"'), html.indexOf('</nav>'));",
            "assert.strictEqual(nav.split('<span class=\"num\">').length, 6); assert.strictEqual(nav.split('<a ').length, 6, 'only the five stages');",
            "assert.deepStrictEqual([...nav.replace(/<\\/?span[^>]*>/g, '').matchAll(/>(\\d [^<]+)<\\/a>/g)].map(m => m[1]), ['1 Masking', '2 Folders', '3 Safe Tools', '4 Agents &#38; Guard', '5 Review &#38; Apply']);",
            "assert.strictEqual(html.split('<section class=\"stage\"').length, 6);",
            "assert.strictEqual((configRail().match(/<g class=\"node[^>]*data-act=\"stage\"/g) || []).length, 5); assert.ok(!html.includes('<g class=\"node'));",
            "assert.ok(!/data-v=\"models\"|Fold all|Code repo|Notes vault|Read-only link/.test(configRail() + html));",
            # Stage 4 only reports, and its last part is a checklist for your AI accounts. These choices are not part of the page.
            "const four = stage4(); assert.ok(!/role=\"switch\"|class=\"seg/.test(four));",
            "assert.ok(!/Ask before the Sandbox|Allow subagents|Default Engine|Execution Lane/i.test(four));",
        )

    def test_only_the_active_stage_has_a_solid_badge(self) -> None:
        self._views(
            self.demo,
            "for (const n of [1, 3, 5]) {",
            " U.spy = n; const html = config(), map = configRail();",
            " assert.deepStrictEqual([...html.matchAll(/<span class=\"num now\" aria-hidden=\"true\">(\\d)</g)].map(m => Number(m[1])), [n]);",
            " assert.deepStrictEqual([...html.matchAll(/data-v=\"(\\d)\" aria-current=\"true\"><span class=\"num\">/g)].map(m => Number(m[1])), [n]);",
            " assert.deepStrictEqual([...map.matchAll(/<g class=\"node now\"[^>]*data-v=\"(\\d)\"/g)].map(m => Number(m[1])), [n]);",
            "}",
        )
        self.assertRegex(_DASHBOARD_CSS, r"\n\.num \{[^}]*border: 1px solid var\(--wire\);[^}]*background: var\(--surface\); color: var\(--muted\);")
        self.assertIn(".num.now, .sr.next .num { background: var(--accent); border-color: var(--accent); color: var(--accent-ink); }", _DASHBOARD_CSS)
        # In the stage bar the active stage is a solid pill, so its number is inverted.
        self.assertIn('.stage-nav a[aria-current="true"], .stage-nav a[aria-current="true"]:hover { background: var(--accent); color: var(--accent-ink); }', _DASHBOARD_CSS)
        self.assertIn('.stage-nav a[aria-current="true"] .num { background: var(--accent-ink); border-color: transparent; color: var(--accent); }', _DASHBOARD_CSS)

    def test_palette_is_readable_in_both_themes_and_each_hue_has_one_meaning(self) -> None:
        def tokens(selector: str) -> dict[str, str]:
            block = _DASHBOARD_CSS.split(selector + " {", 1)[1].split("\n}", 1)[0]
            return dict(re.findall(r"(--[a-z0-9-]+): (#[0-9a-f]{6});", block))

        def rgb(color: str) -> list[float]:
            return [int(color[i:i + 2], 16) / 255 for i in (1, 3, 5)]

        def contrast(one: list[float], two: list[float]) -> float:
            light = [
                sum(w * (c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4) for w, c in zip((0.2126, 0.7152, 0.0722), color))
                for color in (one, two)
            ]
            return (max(light) + 0.05) / (min(light) + 0.05)

        light = tokens(":root")
        dark = {**light, **tokens(':root[data-theme="dark"]')}
        names = ("--bg", "--surface", "--surface-2", "--border", "--wire", "--text", "--muted", "--faint", "--accent")
        self.assertEqual([light[n] for n in names], ["#f7f7f9", "#ffffff", "#f2f2f5", "#e4e4e8", "#d4d4d8", "#111114", "#52525b", "#71717a", "#5b21b6"])
        self.assertEqual([dark[n] for n in names], ["#0d0d10", "#16161b", "#1f1f26", "#2c2c35", "#3f3f4a", "#f4f4f6", "#a1a1aa", "#8e8e99", "#a78bfa"])
        status = ("--green", "--yellow", "--orange", "--green-dot", "--yellow-dot", "--orange-dot")
        self.assertEqual([light[n] for n in status], ["#15803d", "#a16207", "#c2410c", "#16a34a", "#eab308", "#ea580c"])
        self.assertEqual([dark[n] for n in status], ["#4ade80", "#facc15", "#fb923c"] * 2)
        for theme in (light, dark):
            for name in names[:-1]:  # Gray is gray: no lavender in the page, the cards, the lines or the text.
                channels = rgb(theme[name])
                self.assertLessEqual(max(channels) - min(channels), 12 / 255, name)
            pairs = [(ink, paper, 6.3) for ink in ("--text", "--muted") for paper in ("--bg", "--surface", "--surface-2")]
            pairs += [(ink, paper, 4.5) for ink in ("--faint", "--accent", "--green", "--yellow", "--orange", "--danger") for paper in ("--bg", "--surface")]
            pairs += [("--accent-ink", "--accent", 4.5), ("--accent-ink", "--accent-hover", 4.5), ("--surface", "--text", 7), ("--surface", "--danger", 4.5), ("--tape-ink", "--tape", 7)]
            # A status in a model button is on the soft gray. The word is bold, and its dot and its text say the same.
            pairs += [(ink, "--surface-2", 4.4) for ink in ("--green", "--yellow", "--orange")]
            # Borders of a choice and switches are not text.
            pairs += [("--edge", "--surface", 3), ("--off", "--surface", 3), ("--knob", "--off", 3), ("--knob-on", "--accent", 3)]
            for ink, paper, least in pairs:
                self.assertGreaterEqual(contrast(rgb(theme[ink]), rgb(theme[paper])), least, f"{theme[ink]} {ink} on {paper}")
        rules = re.findall(r"([^{}]+)\{([^{}]*)\}", re.sub(r"/\*.*?\*/", "", _DASHBOARD_CSS, flags=re.S))
        def users(token: str) -> set[str]:
            return {s.strip() for s, body in rules if f"var({token})" in body}
        # Purple is only for what is active, for progress, and for the one main action. Red is only for a button that you cannot undo.
        self.assertEqual(users("--accent"), {
            ".btn-agent", '.stage-nav a[aria-current="true"], .stage-nav a[aria-current="true"]:hover', '.stage-nav a[aria-current="true"] .num', ".num.now, .sr.next .num", ".sr.next .sr-l",
            ".node.now .nb", ".node.now .bx, .node.now .frame, .node.now .jail", '.switch[aria-checked="true"]', '[aria-checked="true"] > .radio',
            '.routes[role="radiogroup"] .route.on', '.mode[aria-checked="true"]', ".bar i",
        })
        self.assertEqual(users("--danger"), {".btn-danger, .btn-danger:hover", ".diff .del"})
        # In a diff, red and green are only a soft tint behind a changed line.
        for line in ("add", "del"):
            self.assertRegex(_DASHBOARD_CSS, r"\.diff \." + line + r" \{ background: color-mix\(in srgb, var\(--[a-z-]+\) 1\d%, transparent\); \}")
        # Green and yellow words are only a live status or the result of a check. A quiet tag has no color.
        self.assertEqual(users("--green"), {".lv.green b"})
        self.assertEqual(users("--green-dot"), {".lv.green .dot", ".dg-g", ".diff .add"})
        self.assertEqual(users("--yellow"), {".lv.yellow b", ".checks .maybe .i"})
        self.assertRegex(_DASHBOARD_CSS, r"\n\.badge \{[^}]*background: var\(--surface-2\); color: var\(--muted\);")
        self.assertRegex(_DASHBOARD_CSS, r"\.btn-primary \{ background: var\(--text\); color: var\(--surface\);")
        for gone in ("--accent-soft", "--good", "--info", "--ask", "#3b1782", "#e3dbf6", "#eeeaf8", "#f7f5fc"):
            self.assertNotIn(gone, _DASHBOARD_CSS)
        # The kinds of secrets are plain chips in the normal state.
        self._views(self.demo, "for (const t of ['Passwords', 'API keys', 'Encoded secrets', 'IBANs', 'National IDs', 'Cards']) assert.ok(stage1().includes('<span class=\"etag \">' + t + '</span>'), t);")
        self.assertRegex(_DASHBOARD_CSS, r"\n\.etag \{[^}]*border: 1px solid var\(--line\); border-radius: 6px; background: var\(--surface\); color: var\(--muted\); \}")

    # A live status in some markup, as [tone, text], in page order.
    STATUS = "const live = html => [...html.matchAll(/<span class=\"lv (\\w+)\"[^>]*><i class=\"dot\"><\\/i><span>(.*?)<\\/span><\\/span>/g)].map(m => [m[1], m[2].replace(/<[^>]*>/g, '')]);"

    def test_a_live_status_is_a_dot_and_a_rule_is_a_quiet_tag(self) -> None:
        page = render_dashboard_html([], **self.LIVE, control_state={
            "settings": control_center.ControlCenterSettings.from_dict({"browser_interaction_mode": "read_only", "desktop_control_mode": "inspect", "local_chat_model": "gemma4:12b", "local_vision_model": "gemma4:12b"}).to_dict(),
            "capabilities": {"browser_driver": {"available": True, "name": "Example Browser"}, "desktop_driver": {"available": False}},
            "model_health": {k: {"status": "online"} for k in ("local_chat", "local_vision")},
        })
        self._views(
            page,
            self.STATUS,
            "const tool = k => live(stage3().split('data-tool=').find(x => x.startsWith('\"' + k + '\"')));",
            "assert.deepStrictEqual(tool('browser'), [['green', 'Live \u00b7 Example Browser'], ['green', 'Running \u00b7 gemma4:12b']]); assert.deepStrictEqual(tool('desktop')[1], ['orange', 'Permission needed \u00b7 macOS']);",
            "assert.ok(/<circle class=\"dg-g\"[^>]*><\\/circle><text[^>]*>Browser: live</.test(mapSvg()) && /<circle class=\"dg-o\"[^>]*><\\/circle><text[^>]*>Desktop: needs OK</.test(mapSvg()));",
            "assert.deepStrictEqual(live(configRail()), [['green', 'Local AI: running']]);",
            "for (const [s, tone, text] of [['loading', 'yellow', 'Loading'], ['offline', 'orange', 'Not running'], ['', 'idle', 'Not checked yet']]) { C.model_health.local_vision.status = s; assert.deepStrictEqual(tool('image'), [[tone, text + ' \u00b7 gemma4:12b']]); }",
            # What you set, and what always holds, never has a dot.
            "for (const text of ['Always blocked', 'Always on', 'Full Sandbox', 'Recommended', 'Optional']) { const html = every(); assert.ok(new RegExp('<span class=\"badge b-\\\\w+\">(<svg.*?</svg>)?' + text + '</span>').test(html), text); assert.ok(!live(html).some(l => l[1].startsWith(text)), text); }",
            "assert.ok(!/class=\"badge[^>]*>[^<]*<i class=\"dot\"/.test(every()));",
        )

    def test_each_detector_shows_if_it_is_there_and_if_it_works(self) -> None:
        self._views(
            self.demo,
            self.STATUS,
            "const det = id => live(stage1().split('data-item=').find(x => x.startsWith('\"' + id + '\"'))), both = () => [det('newmean'), det('gliner')];",
            "assert.deepStrictEqual(both(), [[['green', 'Active']], [['green', 'Active']]]);",
            # Off, but the check found it on the disk. In the setup too.
            "C.settings.newmean_pii_enabled = false; C.settings.gliner_auto_learn_enabled = false; assert.deepStrictEqual(both(), [[['green', 'Installed']], [['green', 'Installed']]]);",
            "C.settings.newmean_pii_enabled = true; C.settings.gliner_auto_learn_enabled = true; assert.ok(live(setupRows()).some(l => l[1] === 'Active'));",
            # With auto-mask off nothing scans, so the page never says that a detector is active.
            "C.settings.mask_third_party_details = false; assert.deepStrictEqual(both(), [[['green', 'Installed']], [['green', 'Installed']]]); C.settings.mask_third_party_details = true;",
            # A scan from this page, or one that the gateway reports.
            "U.busy.gliner = true; assert.deepStrictEqual(both(), [[['green', 'Active']], [['yellow', 'Scanning\u2026']]]); delete U.busy.gliner;",
            "C.capabilities.gliner_learner.status = 'running'; assert.deepStrictEqual(det('gliner'), [['yellow', 'Scanning\u2026']]);",
            "C.capabilities.ner_backends = { stdlib: true, newmean_pii: false, gliner: false }; C.capabilities.gliner_learner = {}; assert.deepStrictEqual(both(), [[['orange', 'Not installed']], [['orange', 'Not installed']]]);",
            "assert.ok(stage1().includes('>Install 11 MB</button>') && stage1().includes('>Install ~1 GB</button>'));",
        )

    def test_name_detectors_are_two_independent_switches(self) -> None:
        self._views(
            self.demo,
            "const on = id => new RegExp('data-act=\"det:' + id + '\" data-v=\"on\" aria-pressed=\"true\"').test(stage1());",
            "assert.ok(on('newmean') && on('gliner'));",
            "C.settings.newmean_pii_enabled = false; assert.ok(!on('newmean') && on('gliner'));",
            "C.settings.newmean_pii_enabled = true; C.settings.gliner_auto_learn_enabled = false; assert.ok(on('newmean') && !on('gliner'));",
            # Not installed: the command shows in the same place, not on another tab.
            "C.capabilities.ner_backends = { stdlib: true, newmean_pii: false, gliner: false }; C.capabilities.gliner_learner = {};",
            "assert.ok(!stage1().includes('det:newmean') && stage1().includes('Not installed')); U.guide = 'newmean|s1';",
            "for (const c of ['pip install', 'uv tool install']) assert.ok(stage1().includes(c + ' &#34;ai-privacy-kit[recommended] @ git+' + REPO + '.git&#34;'), c);",
        )

    def test_masking_has_three_rows_and_the_detectors_belong_to_auto_mask(self) -> None:
        self._views(
            self.demo,
            "const rows = () => stage1().split('<div class=\"row ').slice(1), title = r => /<h3>([^<]+)</.exec(r)[1];",
            "assert.deepStrictEqual(rows().map(title), ['Secrets', 'Auto-mask names, companies &#38; contacts', 'Personal blocklist']);",
            "const [secrets, auto, words] = rows(); assert.ok(secrets.includes('Always blocked'));",
            "for (const id of ['newmean', 'gliner']) assert.ok(auto.includes('data-item=\"' + id + '\"') && !words.includes('data-item=\"' + id + '\"'), id);",
            "assert.ok(auto.indexOf('data-act=\"flip\" data-v=\"mask_third_party_details\"') < auto.indexOf('class=\"nest\"'));",
            "assert.ok(auto.includes('Optional \u2014 boosts built-in rules on this Mac to catch unlabeled people, companies, and places.'));",
            "assert.ok(auto.includes('11 MB \u00b7 catches unlabeled names, companies &amp; places') && auto.includes('451 names learned \u00b7 nightly local scan'));",
            "const run = () => /<button[^>]*data-act=\"gliner\"[^>]*>/.exec(stage1())[0]; assert.ok(!run().includes('disabled'));",
            "assert.ok(!/Always on|Built-in rules<|Name detector|Auto-detect/.test(stage1() + setupRows()));",
            # Off: only secrets and the blocklist are masked, and no text says more than that.
            "assert.ok(setupRows().includes('IBANs, emails, and names are blocked'));",
            "C.settings.mask_third_party_details = false; const off = rows()[1], setup = setupRows();",
            "assert.ok(off.includes('Masked: Blocklist only') && off.includes('Auto-mask is off, so extra local detectors are paused.') && !off.includes('boosts built-in rules'));",
            "assert.ok(run().includes('disabled')); assert.ok(rows()[2].includes('Always masked, even when auto-mask is off.'));",
            "assert.ok(setup.includes('IBANs, and entries on your blocklist are blocked') && setup.includes('Auto-mask is off, so only secrets and your blocklist are masked.'));",
            "assert.ok(setup.includes('Installed. This also turns on auto-mask.') && !/emails/.test(setup.slice(0, setup.indexOf('data-step=\"2\"'))));",
        )

    def test_folders_show_a_plain_sensitive_count_until_a_model_is_ready(self) -> None:
        self._views(
            self.demo,
            "folders.items = D.demo_lists.mirrors;",
            "const label = () => /Sensitive <b>9<\\/b>([^<]*)</.exec(folderBlock(folders.items[0]))[1];",
            "assert.strictEqual(label(), ' · Local AI');",
            "C.model_health.local_chat.status = 'offline'; assert.strictEqual(label(), '');",
            "assert.ok(stage2().includes('Sensitive files stay blocked from cloud until you connect Private Cloud AI (TEE) or Local AI.'));",
            "C.settings.private_files_mode = 'tee_or_zdr'; assert.strictEqual(label(), '');",
            "U.tee = 'ok|' + teeKey(); assert.strictEqual(label(), ' · Private Cloud AI');",
            # The old OpenRouter choice is never called verified, whatever Doctor says.
            "C.settings.tee_provider = 'openrouter_tee'; U.tee = 'ok|' + teeKey(); assert.strictEqual(label(), '');",
            "assert.ok(stage2().includes('Not verified E2EE') && !stage2().includes('>Verified E2EE'));",
        )

    def test_file_explorer_marks_files_with_the_two_lists(self) -> None:
        self._views(
            self.demo,
            "folders.items = D.demo_lists.mirrors; const m = folders.items[0]; m.strict_excluded_files = Object.keys(m.strict_reasons);",
            "files['demo-notes'] = { show: 'all', q: '', state: 'ready', files: [{ path: 'toString', is_sensitive: false }, { path: 'inbox/ideas.md', is_sensitive: false }] };",
            "const now = p => markedAs({ path: p, is_sensitive: false });",
            "C.settings.mirror_strict_additions = ['inbox/ideas.md']; assert.strictEqual(now('inbox/ideas.md'), 'sensitive');",
            "C.settings.mirror_strict_allowlist = ['inbox/ideas.md']; assert.strictEqual(now('inbox/ideas.md'), 'sensitive', 'Sensitive wins a tie');",
            "C.settings.mirror_strict_additions = []; assert.strictEqual(markedAs({ path: 'inbox/ideas.md', is_sensitive: true }), 'normal');",
            "assert.strictEqual(now('toString'), 'normal'); assert.ok(explorer(m).includes('file:demo-notes\\ninbox/ideas.md'));",
            # The gateway lists the sensitive files too, also when the first page of files does not hold them.
            "assert.ok(explorer(m).includes('health/annual-blood-panel.md'));",
        )
        mark = _js_block("function markFile(id, path, to) {", "\n  }\n")
        self.assertIn("save({ mirror_strict_additions: add, mirror_strict_allowlist: ok }", mark)
        self.assertIn('BASE + "/mirrors/files?limit=200&project=" + encodeURIComponent(id)', _DASHBOARD_JS)
        self.assertIn('{ source_path: path, profile: "auto", background: true }', _DASHBOARD_JS)

    # ---- Sensitive files and background sync ----

    # A timer of two seconds is a poll. The test keeps it in `timers`, so nothing waits and each open timer is visible.
    SYNC_JS = (
        "const real = setTimeout, timers = []; global.setTimeout = (fn, ms) => ms === 2000 ? timers.push(fn) : real(fn, ms); global.clearTimeout = id => { if (typeof id === 'number' && id) timers[id - 1] = null; };",
        "const open = () => timers.filter(Boolean).length, tick = async () => { const at = timers.findIndex(Boolean), fn = timers[at]; timers[at] = null; fn(); await settled(); };",
        "const busy = (done, total, more) => Object.assign({ schema_version: 'mirror_sync_progress.v1', state: 'syncing', phase: total ? 'masking' : 'scanning', processed_files: done, total_files: total, percent: total ? Math.floor(done * 100 / total) : 0, elapsed_s: 12.4, error_code: '' }, more);",
        "const notes = more => Object.assign({ project_id: 'notes', tracked_files: 214, strict_excluded_count: 9, locked_secret_files_count: 3, last_sync_at: '2026-01-02T03:04:05Z' }, more);",
        "let mirrors = [notes()]; const folderList = () => ({ body: JSON.parse(JSON.stringify({ configured: true, mirrors })) }), gets = () => sent.filter(s => s.path === '/v1/control/mirrors').length;",
    )

    def _live(self, **state: object) -> str:
        return render_dashboard_html([], **self.LIVE, control_state={"settings": control_center.ControlCenterSettings().to_dict(), **state})

    def test_the_words_are_sensitive_files_and_the_api_keys_stay_the_same(self) -> None:
        for name in ("gateway/core/dashboard.py", "README.md", "llms-install.md"):
            text = (REPO_ROOT / name).read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"private[ -]files?\b", text, re.IGNORECASE), name)
            self.assertRegex(text, r"Sensitive files", name)
            self.assertIn("Private Cloud AI", text, name)  # The name of the engine does not change.
        self.assertIn('private_files_mode: v === "tee" ? "tee_or_zdr" : "local_only"', _DASHBOARD_JS)
        self._views(
            self.demo,
            "folders.items = D.demo_lists.mirrors; files['demo-notes'] = { show: 'all', q: '', state: 'ready', files: [] }; const html = every();",
            "for (const t of ['Sensitive file handling', 'Folders &amp; Sensitive File Handling', '>Sensitive files</text>', 'Sensitive <b>9</b>', 'data-v=\"private\" aria-pressed=\"false\">Sensitive<']) assert.ok(html.includes(t), t);",
            "assert.ok(configRail().includes('Folders') && STAGES[2].title === 'Folders & Sensitive Files' && !/may (AI )?read (those )?/i.test(html));",
        )

    def test_private_cloud_ai_is_the_recommended_place_for_sensitive_files(self) -> None:
        self._views(
            self.demo,
            "for (const where of ['s2', 'setup']) {",
            " const html = privList(where), [tee, local] = html.split('<div class=\"route').slice(-2);",
            " assert.ok(tee.includes('Private Cloud AI (TEE)') && tee.includes('>Recommended</span>') && tee.includes('keep full quality') && tee.includes('only a Tinfoil enclave can read them. $0/mo, pay as you go.'), tee);",
            " assert.ok(local.includes('Local AI only') && !local.includes('Recommended') && local.includes('Sensitive files stay strictly on this Mac.'), local); }",
            # A recommendation is not a choice: the default stays on this Mac.
            "assert.ok(/ on\"><button[^>]*aria-checked=\"true\"[^>]*data-v=\"local\"/.test(privList('s2')));",
            "C.settings.tee_provider = 'maple'; assert.ok(privList('s2').includes('Maple Pro') && !privList('s2').includes('$0/mo'));",
            "C.settings.tee_provider = 'custom_tee_proxy'; assert.ok(privList('s2').includes('only your own enclave can read them.<') && !/\\$\\d/.test(privList('s2')));",
            "C.settings.tee_provider = 'openrouter_tee'; assert.ok(!privList('s2').includes('Recommended') && privList('s2').includes('OpenRouter can read the text first.'));",
        )

    def test_a_folder_that_syncs_shows_a_progress_bar_in_its_own_row(self) -> None:
        self._actions(
            self._live(),
            *self.SYNC_JS,
            self.STATUS,
            "const rows = m => { folders = { state: 'ready', items: [m, notes({ project_id: 'other' })], error: '' }; return { fold: folderBlock(m), dirs: setupRows().split('<ul class=\"dirs\">')[1].split('</ul>')[0], page: every() }; };",
            "const bar = html => /<div class=\"(bar[^\"]*)\" role=\"progressbar\" aria-label=\"Sync of notes\" aria-valuemin=\"0\" aria-valuemax=\"100\" aria-valuenow=\"(\\d+)\" aria-valuetext=\"([^\"]*)\"><i( style=\"width:\\d+%\")?><\\/i><\\/div>/.exec(html);",
            "const shown = (m, cls, now, text, style) => { const r = rows(m); for (const html of [r.fold, r.dirs]) { const b = bar(html); assert.ok(b, html); assert.deepStrictEqual(b.slice(1), [cls, now, text, style]); assert.deepStrictEqual(live(html), [['yellow', text]]); assert.strictEqual(html.split('role=\"progressbar\"').length, 2); } return r; };",
            "let r = shown(notes({ sync_progress: busy(620, 2064) }), 'bar at', '30', 'Syncing 30% \u00b7 620 / 2,064 files', ' style=\"width:30%\"');",
            # The rest of the row and of the page stays usable. Only this folder waits.
            "assert.ok(r.fold.includes('Sensitive <b>9</b>') && !/resync|unsync|disabled/.test(r.fold) && folderBlock(folders.items[1]).includes('>Resync</button>') && !/disabled/.test(folderBlock(folders.items[1])) && !/disabled/.test(addFolder('dash')));",
            "assert.ok(r.page.includes('You can go on with the next step.'));",
            "shown(notes({ sync_progress: busy(0, 0) }), 'bar', '0', 'Scanning folder\u2026', undefined);",
            "shown(notes({ sync_progress: busy(2064, 2064, { phase: 'committing', percent: 99 }) }), 'bar at', '99', 'Finishing 99% \u00b7 2,064 / 2,064 files', ' style=\"width:99%\"');",
            # Numbers outside the range never break the bar.
            "shown(notes({ sync_progress: busy(9e9, 10, { percent: 5000 }) }), 'bar at', '100', 'Syncing 100% \u00b7 10 / 10 files', ' style=\"width:100%\"');",
            "shown(notes({ sync_progress: busy('<b>', 10, { percent: -5 }) }), 'bar at', '0', 'Syncing 0% \u00b7 0 / 10 files', ' style=\"width:0%\"');",
            # A new folder has no numbers yet. A folder at rest has no bar and no note.
            "assert.ok(!rows(notes({ last_sync_at: '', sync_progress: busy(1, 10) })).fold.includes('class=\"cnts\"'));",
            "for (const p of [undefined, null, 'syncing', [], {}, busy(5, 5, { state: 'idle', phase: 'done', percent: 100 }), { state: '<img>' }]) { const r = rows(notes({ sync_progress: p })); assert.ok(!/progressbar|Retry|class=\"lv/.test(r.fold + r.dirs) && r.fold.includes('>Resync</button>'), JSON.stringify(p)); }",
            # An error is calm: one line in the same row, with a button that syncs again.
            "r = rows(notes({ sync_progress: busy(8, 10, { state: 'error', phase: 'error', error_code: 'mirror_onboard_io_error' }) }));",
            "for (const html of [r.fold, r.dirs]) assert.ok(html.includes('The sync stopped before it was done.') && html.includes('<code>mirror_onboard_io_error</code>') && html.includes('data-act=\"resync\" data-v=\"notes\">Retry</button>') && !/progressbar|>Resync</.test(html), html);",
            "r = rows(notes({ sync_progress: { state: 'error', error_code: '<img src=x onerror=alert(1)>' } })); assert.ok(!/<img/.test(r.page) && r.fold.includes('&#60;img'));",
            # The short list in the setup never hides a folder that syncs.
            "folders.items = [1, 2, 3, 4, 5, 6, 7].map(n => notes({ project_id: 'f' + n })); folders.items[6].sync_progress = busy(1, 2); assert.ok(setupRows().includes('Sync of f7') && setupRows().includes('and 1 more'));",
        )

    def test_the_page_asks_again_only_while_a_folder_syncs(self) -> None:
        self._actions(
            self._live(),
            *self.SYNC_JS,
            "answer = folderList;",
            "await loadFolders(); assert.strictEqual(open(), 0, 'nothing syncs, so nothing polls');",
            "mirrors = [notes({ sync_progress: busy(620, 2064) }), notes({ project_id: 'other', sync_progress: busy(0, 0) })]; await loadFolders(); assert.strictEqual(open(), 1);",
            # Several loads at once still leave one timer.
            "await Promise.all([loadFolders(), loadFolders(), loadFolders()]); assert.strictEqual(open(), 1);",
            "mirrors = [notes(), notes({ project_id: 'other', sync_progress: busy(3, 9) })]; const n = gets(); await tick(); assert.strictEqual(gets(), n + 1); assert.strictEqual(open(), 1);",
            "assert.deepStrictEqual(said, ['**notes**: 214 files masked, 9 sensitive files found']);",
            # The last folder is done or stopped: no timer stays behind. A stopped sync is not reported as done.
            "mirrors = [notes(), notes({ project_id: 'other', sync_progress: busy(3, 9, { state: 'error' }) })]; await tick(); assert.strictEqual(open(), 0); assert.strictEqual(said.length, 1);",
            # A tab that you do not see waits, and it goes on when you look again.
            "mirrors = [notes({ sync_progress: busy(1, 9) })]; document.hidden = true; await loadFolders(); assert.strictEqual(open(), 0); document.hidden = false; poll(); assert.strictEqual(open(), 1);",
            # One lost answer does not stop it. A page that is out of date and a gateway without folder sync do.
            "answer = () => ({ refuse: 'busy' }); await tick(); assert.strictEqual(open(), 1); assert.strictEqual(folders.error, 'busy');",
            "U.notice = 'Reload'; await tick(); assert.strictEqual(open(), 0); U.notice = ''; poll(); assert.strictEqual(open(), 1);",
            "answer = () => ({ refuse: 'off', status: 503 }); await tick(); assert.strictEqual(folders.state, 'off'); assert.strictEqual(open(), 0);",
        )
        listeners = _js_block("// ---- Listeners", "// ---- Start ----")
        self.assertIn('document.addEventListener("visibilitychange", function () { poll();', listeners)

    def test_an_older_folder_answer_never_undoes_a_new_sync(self) -> None:
        self._actions(
            self._live(),
            *self.SYNC_JS,
            "answer = path => path.endsWith('/sync') ? { status: 202, body: { ok: true, sync_progress: busy(0, 0) } } : folderList();",
            "await loadFolders(); const old = loadFolders(); assert.ok(goesOn({ accepted: true, sync_progress: busy(4, 8) }, 'notes')); assert.strictEqual(await old, false);",
            "assert.ok(syncing(folderBy('notes'))); assert.strictEqual(open(), 1); assert.deepStrictEqual(said, []);",
        )

    def test_add_and_resync_run_in_the_background_and_accept_both_answers(self) -> None:
        self._actions(
            self._live(),
            *self.SYNC_JS,
            "const input = { value: '~/notes' }; let reply; answer = path => /onboard|sync$/.test(path) ? reply : folderList();",
            # 202: the row shows the count at once, and the page asks again later.
            "mirrors = []; reply = { status: 202, body: { ok: true, project: { project_id: 'notes' }, sync_progress: busy(0, 0) } }; addNewFolder('~/notes', input); await settled();",
            "assert.deepStrictEqual(sent[0], { path: '/v1/control/mirrors/onboard', body: { source_path: '~/notes', profile: 'auto', background: true }, ok: true });",
            "assert.strictEqual(input.value, ''); assert.ok(!U.busy.onboard && folderBlock(folderBy('notes')).includes('Scanning folder')); assert.strictEqual(open(), 1);",
            "assert.deepStrictEqual(said, ['**notes** syncs in the background. You can keep working.']);",
            "mirrors = [notes()]; await tick(); assert.strictEqual(said[1], '**notes**: 214 files masked, 9 sensitive files found'); assert.strictEqual(open(), 0);",
            # The same answer without a name or without a count.
            "said.length = 0; mirrors = [notes(), notes({ project_id: 'new', sync_progress: busy(0, 0) })]; reply = { status: 202, body: {} }; addNewFolder('~/new', input); await settled();",
            "assert.deepStrictEqual(said, ['Your folder syncs in the background. You can keep working.']); assert.ok(syncing(folderBy('new'))); assert.strictEqual(open(), 1);",
            "mirrors = [notes()]; await tick(); assert.strictEqual(open(), 0);",
            # Resync, 202 and then 200.
            "said.length = 0; sent.length = 0; reply = { status: 202, body: { ok: true, sync_progress: busy(5, 9) } }; ACTS.resync('notes'); assert.strictEqual(work.notes, 'sync'); await settled();",
            "assert.deepStrictEqual(sent, [{ path: '/v1/control/mirrors/sync', body: { project_id: 'notes', background: true }, ok: true }]); assert.ok(!work.notes && syncing(folderBy('notes'))); assert.strictEqual(open(), 1); assert.deepStrictEqual(said, []);",
            "await tick(); assert.strictEqual(open(), 0); said.length = 0;",
            "reply = { body: { ok: true, sync_progress: busy(9, 9, { state: 'idle', phase: 'done' }) } }; ACTS.resync('notes'); await settled(); assert.deepStrictEqual(said, ['**notes** is in sync']); assert.strictEqual(open(), 0);",
            "said.length = 0; mirrors = [notes(), notes({ project_id: 'more', tracked_files: 1, strict_excluded_count: 1 })]; reply = { body: { ok: true, project: { project_id: 'more' } } }; addNewFolder('~/more', input); await settled();",
            "assert.deepStrictEqual(said, ['**more**: 1 file masked, 1 sensitive file found']); assert.strictEqual(open(), 0);",
            "reply = { refuse: 'Not this folder' }; ACTS.resync('notes'); await settled(); assert.strictEqual(U.errors['folder:notes'], 'Not this folder'); assert.ok(!work.notes); assert.strictEqual(open(), 0);",
        )

    def test_a_preview_never_shows_or_polls_a_sync(self) -> None:
        self.assertNotIn("sync_progress", json.dumps(_page_payload(self.demo)))
        for page in (self.demo, render_dashboard_html([])):
            self._actions(
                page,
                *self.SYNC_JS,
                "await loadFolders(); assert.ok(!/progressbar|Syncing|class=\"bar/.test(every())); U.busy.onboard = true; assert.ok(!/progressbar|class=\"bar/.test(every())); delete U.busy.onboard;",
                "folders.items = [notes({ sync_progress: busy(1, 2) })]; poll(); await loadFolders(); assert.strictEqual(open(), 0); assert.strictEqual(sent.length, 0);",
            )

    def test_every_reason_code_has_plain_words(self) -> None:
        block = _js_block("var REASONS = Object.assign(Object.create(null), {", "\n  });")
        words = dict(re.findall(r'(\w+): "([^"]+)"', block))
        # Files with secrets are never listed, so these two reasons have no words.
        self.assertEqual(set(words) | {"hard_secret", "hard_floor_secret_blocked"}, set(masked_mirror.VALID_SENSITIVE_REASONS))
        for mirror in _page_payload(self.demo)["demo_lists"]["mirrors"]:
            listed = [path for paths in mirror["strict_groups"].values() for path in paths]
            self.assertEqual(sorted(listed), sorted(mirror["strict_reasons"]))
            self.assertLessEqual(set(mirror["strict_reasons"].values()), set(words))
            self.assertEqual(mirror["strict_excluded_count"], len(listed))

    def test_safe_tools_offer_only_values_that_the_gateway_accepts(self) -> None:
        block = _js_block("var TOOLS = [", "\n  ];")
        offered = {key: re.findall(r'\["(\w+)", "([^"]+)"', opts) for key, opts in re.findall(r'set: "(\w+)", opts: (\[\[.*?\]\])', block)}
        self.assertEqual(offered["web_search_policy_mode"], [("off", "Off"), ("confirm_first", "Ask each time"), ("auto_minimize", "Auto")])
        self.assertEqual(offered["browser_interaction_mode"], [("off", "Off"), ("read_only", "View only"), ("interactive_confirm", "Click, ask first")])
        self.assertEqual(offered["desktop_control_mode"], [("off", "Off"), ("inspect", "View only"), ("interactive_confirm", "Use, ask first")])
        self.assertEqual(re.findall(r', t: "([^"]+)"', block), ["Public Web Search", "Image & Screenshot Reader", "Document & Archive Reader", "Safe Spreadsheets & Tables", "Browser Control", "Desktop Control"])
        cta = _js_block("safetools: function () {", "\n    },")
        self.assertIn('web_search_policy_mode: "auto_minimize", sandbox_prefer_deterministic_tables: true, browser_interaction_mode: "read_only", desktop_control_mode: "inspect"', cta)
        picks = {key: {v for v, _ in opts} for key, opts in offered.items()}
        advanced = _js_block("function advanced() {", "\n  }\n")
        for key, opts in re.findall(r'pick\(\{ k: "(\w+)".*?opts: (\[\[.*?\]\]) \}\)', advanced, re.S):
            picks[key] = {v for v, _ in re.findall(r'\["(\w+)", "([^"]+)"', opts)}
        self.assertEqual(set(picks), {
            "web_search_policy_mode", "browser_interaction_mode", "desktop_control_mode",
            "sandbox_action_approval", "sandbox_git_mode", "image_policy_mode", "comms_personal_mode",
        })
        for key, values in picks.items():
            for value in values:
                saved = control_center.ControlCenterSettings.from_dict({key: value}).to_dict()
                self.assertEqual(saved[key], value, key)
        self._views(
            self.demo,
            "const six = stage3(); assert.strictEqual(six.split('data-tool=').length, 7);",
            "assert.strictEqual(six.split('Safety rule:').length, 3);",
            # A mode that only the command line can set is still shown as it is.
            "C.settings.browser_interaction_mode = 'interactive_auto'; assert.ok(/data-v=\"interactive_auto\"[^>]*aria-pressed=\"true\"/.test(stage3()));",
        )

    def test_document_reader_is_always_on_except_in_lockdown(self) -> None:
        self._views(
            self.demo,
            self.STATUS,
            "const card = k => clean(k, '<div data-tool=' + stage3().split('data-tool=').find(x => x.startsWith('\"' + k + '\"'))), count = () => /(\\d) of 6 on/.exec(mapSvg())[1];",
            "Object.assign(C.settings, { lockdown: false, web_search_policy_mode: 'auto_minimize', enable_ocr_fallback: true, sandbox_prefer_deterministic_tables: true, browser_interaction_mode: 'read_only', desktop_control_mode: 'inspect' });",
            "const on = card('docs'); assert.ok(on.includes('Document &#38; Archive Reader') && /<span class=\"badge b-good\">(<svg.*?<\\/svg>)?Always on<\\/span>/.test(on));",
            "for (const ext of ['.pdf', '.docx', '.pptx', '.odt', '.odp', '.rtf', '.eml', '.zip', '.tar.gz']) assert.ok(on.includes(ext), ext);",
            "assert.ok(on.includes(ON_HOST) && on.includes('masked before cloud AI sees them') && on.includes('scanned PDFs'));",
            "assert.strictEqual(count(), '6'); assert.ok(!stage3().includes('class=\"tool off\" data-tool=\"docs\"'));",
            "assert.ok(card('sheets').includes('for CSV, TSV, Excel, ODS, and read-only SQLite tables. Cloud AI sees only column structure and synthetic sample rows.'));",
            "const three = setupRows(); assert.ok(three.includes('six safe replacements') && three.includes('Documents &#38; archives, masked locally'));",
            # Lockdown turns the reader off in the gateway, so the row says so.
            "C.settings.lockdown = true; const off = card('docs');",
            "assert.ok(/<span class=\"badge b-off\">(<svg.*?<\\/svg>)?Off in Lockdown<\\/span>/.test(off) && !off.includes('Always on'));",
            "assert.strictEqual(count(), '5'); assert.ok(stage3().includes('class=\"tool off\" data-tool=\"docs\"'));",
            # A rule, not a choice: no switch, no button, and no live dot in either state.
            "for (const html of [on, off]) assert.ok(!/data-act|<button|class=\"seg|role=\"switch\"/.test(html) && !live(html).length);",
        )

    def test_image_reader_switch_never_clears_the_vision_model_address(self) -> None:
        address = "http://100.64.99.88:11434"
        settings = control_center.ControlCenterSettings.from_dict({"local_vision_url": address, "local_vision_model": "my-vision"})
        self._actions(
            render_dashboard_html([], **self.LIVE, control_state={"settings": settings.to_dict(), "model_health": {"local_vision": {"status": "online"}}}),
            "const card = () => stage3().split('data-tool=').find(x => x.startsWith('\"image\"')), press = v => { const m = new RegExp('data-act=\"set:([a-z_]+)\" data-v=\"' + v + '\"').exec(card()); ACTS.set(v, m[1]); return settled(); };",
            "assert.ok(/data-v=\"on\"[^>]*aria-pressed=\"true\"/.test(card()) && card().includes('is the backup'));",
            "await press('off');",
            "assert.deepStrictEqual(sent.map(s => s.body), [{ enable_ocr_fallback: false }]);",
            f"assert.strictEqual(cfg('local_vision_url'), {json.dumps(address)});",
            # Off stops only the offline text recognition. The model keeps its status and setup, and the text says so.
            "assert.ok(/data-v=\"off\"[^>]*aria-pressed=\"true\"/.test(card()) && card().includes('The vision model still reads images.') && card().includes('my-vision') && card().includes('Running'));",
            "assert.ok(ready('vision') && !missing(TOOLS[4]).includes('vision') && !missing(TOOLS[5]).includes('vision'));",
            "C.model_health.local_vision.status = 'offline'; assert.ok(card().includes('only when the vision model runs'));",
            "U.guide = 'vision|s3-image'; assert.ok(card().includes('data-form=\"endpoint:vision\"'));",
            "await press('on'); assert.deepStrictEqual(sent[1].body, { enable_ocr_fallback: true });",
            f"assert.strictEqual(cfg('local_vision_url'), {json.dumps(address)}); assert.ok(card().includes('works now'));",
            # A refused change shows its reason in the same row.
            "answer = () => ({ refuse: 'Settings file is read-only.' }); await press('off'); assert.ok(card().includes('Settings file is read-only.') && cfg('enable_ocr_fallback') === true);",
        )
        # The gateway keeps the address too.
        for value in (False, True):
            settings = settings.apply_patch({"enable_ocr_fallback": value})
            self.assertEqual((settings.enable_ocr_fallback, settings.local_vision_url), (value, address))
        self.assertNotRegex(_DASHBOARD_JS, r'local_vision_url: ""|lastVision')

    def test_a_refused_change_keeps_the_real_error_text(self) -> None:
        self._actions(
            render_dashboard_html([], **self.LIVE, control_state={"settings": control_center.ControlCenterSettings().to_dict()}),
            "const input = v => ({ value: v, focus() {} }), refuse = text => { answer = () => ({ refuse: text }); };",
            "refuse('tee_proxy_url must target localhost'); FORMS.teeurl({ elements: { q: input('http://x') } }); await settled(); assert.strictEqual(U.errors.tee, 'tee_proxy_url must target localhost');",
            "for (const kind of ['chat', 'vision']) { const text = 'local_' + kind + '_url must target localhost'; refuse(text); FORMS.endpoint({ elements: { url: input('http://x'), model: input('m') } }, kind); await settled(); assert.strictEqual(U.errors['local_' + kind], text); }",
            # Only an error under a list says "this list" for the name of the setting.
            "refuse('custom_strip_terms exceeds 200 entries.'); const q = input('Falcon'); FORMS.list({ elements: { q } }, 'custom_strip_terms'); await settled();",
            "assert.strictEqual(U.errors.custom_strip_terms, 'this list exceeds 200 entries.'); assert.strictEqual(q.value, 'Falcon');",
            "truth.browser_blocked_domains = ['a.example']; settle(); refuse('Invalid domain in browser_blocked_domains.'); ACTS.rm('a.example', 'browser_blocked_domains'); await settled();",
            "assert.strictEqual(U.errors.browser_blocked_domains, 'Invalid domain in this list.'); assert.deepStrictEqual(terms('browser_blocked_domains'), ['a.example']);",
        )

    def test_tee_check_says_what_doctor_really_checked(self) -> None:
        self._actions(
            render_dashboard_html([], **self.LIVE, control_state={"settings": control_center.ControlCenterSettings().to_dict()}),
            "const other = { id: 'python-version', status: 'pass' }, tee = status => ({ id: 'tee-proxy-reachability', status });",
            "const check = async (...checks) => { answer = () => ({ body: { ok: true, passed: 1, failed: 0, checks } }); ACTS.teecheck(); await settled(); return U.errors.tee; };",
            # Doctor skips the proxy while private files stay on this Mac. That says nothing about the proxy.
            "assert.strictEqual(cfg('private_files_mode'), 'local_only');",
            "assert.strictEqual(await check(other, null), 'Switch Sensitive file handling to Private Cloud AI (TEE) first, then select Check again.');",
            # A quick look first. This gateway has no answer about the proxy there, so Doctor checks it.
            "assert.ok(!U.tee && !ready('tee')); assert.deepStrictEqual(sent.map(s => s.path), ['/v1/control/models/probe', '/v1/control/state?slim=1', '/v1/diagnostics/doctor']);",
            "truth.private_files_mode = 'tee_or_zdr'; settle();",
            "assert.ok(/^Doctor did not check the proxy/.test(await check(other)));",
            "assert.ok(/does not answer yet/.test(await check(other, tee('warn'))) && !ready('tee'));",
            "assert.strictEqual(await check(other, tee('pass')), undefined); assert.ok(ready('tee'));",
        )

    def _tee_page(self, **tee: object) -> str:
        health = {"tee": {"provider": "tinfoil", "url": "http://127.0.0.1:3301/v1", "model": "gemma4-31b", "status": "online", "key_configured": True, "verified": True, "detail": "", **tee}}
        settings = control_center.ControlCenterSettings.from_dict({"private_files_mode": "tee_or_zdr", "tee_provider": "tinfoil"}).to_dict()
        return render_dashboard_html([], **self.LIVE, control_state={"settings": settings, "model_health": health})

    def test_a_connected_private_cloud_is_one_live_status(self) -> None:
        self._views(
            self._tee_page(),
            self.STATUS,
            "U.probed = true; const install = /curl -fsSL|chmod 600|data-act=\"provider\"/;",
            "for (const where of ['s2', 'setup']) {",
            " const html = () => privList(where), toggle = () => new RegExp('data-act=\"guide\" data-v=\"tee\\\\|' + where + '\" aria-expanded=\"(\\\\w+)\">Setup &amp; switch provider').exec(html())[1];",
            " assert.deepStrictEqual(live(html())[0], ['green', 'Tinfoil connected \u00b7 gemma4-31b']);",
            " assert.ok(!install.test(html()) && !html().includes('data-guide')); assert.strictEqual(toggle(), 'false');",
            # The commands are one click away, with a check in the same place.
            " U.guide = 'tee|' + where; assert.ok(install.test(html()) && html().includes('data-act=\"teecheck\">Check again<')); assert.strictEqual(toggle(), 'true'); U.guide = ''; }",
            "assert.ok(ready('tee') && !every().includes('Sensitive files stay blocked') && setupRows().includes('only a Tinfoil enclave can read them'));",
            # The name of the model is only text, and it comes from the settings when the check has none.
            "C.model_health.tee.model = '<img src=x>'; assert.ok(!privList('s2').includes('<img') && live(privList('s2'))[0][1].startsWith('Tinfoil connected \u00b7 &#60;img'));",
            "C.model_health.tee.model = ''; C.settings.openweight_zdr_model = 'my-model'; assert.ok(live(privList('s2'))[0][1] === 'Tinfoil connected \u00b7 my-model');",
            "C.settings.openweight_zdr_model = ''; C.curated_tee_providers = { tinfoil: { default_model: 'gemma4-31b' } }; assert.ok(live(privList('s2'))[0][1] === 'Tinfoil connected \u00b7 gemma4-31b');",
            # An answer about another provider, or about OpenRouter, never counts as connected.
            "C.settings.tee_provider = 'maple'; assert.ok(!ready('tee') && !privList('s2').includes(' connected'));",
            "C.settings.tee_provider = 'openrouter_tee'; C.model_health.tee.provider = 'openrouter_tee'; assert.ok(!ready('tee') && !privList('s2').includes(' connected') && !shown('tee|s2'));",
        )
        # A preview has no check of its own, so the example check is enough.
        self._views(self.demo, self.STATUS, "assert.ok(!privList('s2').includes(' connected')); U.tee = 'ok|' + teeKey(); assert.ok(live(privList('s2'))[0][1] === 'Tinfoil connected \u00b7 gemma4-31b' && !privList('s2').includes('curl'));")

    def test_private_cloud_setup_opens_by_itself_only_when_a_part_is_missing(self) -> None:
        cases = (
            ({"status": "offline"}, "Not running"),
            ({"status": "unconfigured", "key_configured": False}, "Not set up yet"),
            ({"key_configured": False}, "API key missing"),
        )
        for tee, words in cases:
            with self.subTest(status=words):
                self._views(
                    self._tee_page(**tee),
                    # The page can come with an old answer, so it waits for the first look.
                    "assert.ok(!shown('tee|s2')); U.probed = true;",
                    f"for (const where of ['s2', 'setup']) {{ const html = privList(where); assert.ok(html.includes('curl -fsSL') && html.includes('>Check again<') && html.includes({json.dumps(words)}) && !html.includes(' connected'), html); }}",
                    # It stays open during a check, and closed after you close it. With Local AI it never opens by itself.
                    "U.busy.probe = true; assert.ok(shown('tee|s2') && privList('s2').includes('Checking')); delete U.busy.probe;",
                    "U.teeShut = true; assert.ok(!privList('s2').includes('curl')); U.teeShut = false; C.settings.private_files_mode = 'local_only'; assert.ok(!privList('s2').includes('curl'));",
                )
        # The toggle closes a setup that opened by itself. Closing it while the proxy works does not hide a later problem.
        self._views(
            self._tee_page(),
            _js_block("  function openGuide(key) {", "  function setTheme("),
            "function set(patch) { Object.assign(U, patch); } function all() { return []; } U.probed = true; const tee = C.model_health.tee, key = 'tee|s2';",
            "openGuide(key); assert.ok(shown(key)); openGuide(key); assert.ok(!shown(key)); tee.status = 'offline'; assert.ok(shown(key));",
            "openGuide(key); assert.ok(!shown(key)); openGuide(key); assert.ok(shown(key)); U.guide = 'vision|s3-image'; assert.ok(shown(key) && shown(U.guide));",
        )
        self._views(self._tee_page(provider="custom_tee_proxy", key_configured=False), "C.settings.tee_provider = 'custom_tee_proxy'; assert.ok(ready('tee') && privList('s2').includes('Custom proxy connected'));")

    def test_check_again_connects_and_folds_the_private_cloud_setup(self) -> None:
        self._actions(
            self._tee_page(status="offline", key_configured=False),
            "let tee = Object.assign({}, C.model_health.tee); const chat = { status: 'online' };",
            # The probe has no answer about the proxy here, and it never removes the one from the state.
            "answer = path => ({ body: /probe/.test(path) ? { local_chat: chat } : { model_health: { tee, local_chat: {} } } });",
            "const check = async () => { ACTS.teecheck(); await settled(); return U.errors.tee; };",
            "assert.ok(/does not answer yet/.test(await check())); assert.deepStrictEqual(C.model_health, { tee, local_chat: chat }); assert.ok(U.probed && shown('tee|s2'));",
            "tee = Object.assign({}, tee, { status: 'online' }); assert.strictEqual(await check(), 'The proxy runs, but it has no API key yet. Save your key in `~/.config/tinfoil/api-key`, then check again.');",
            "assert.ok(shown('tee|s2') && !ready('tee')); U.guide = 'tee|s2';",
            "tee = Object.assign({}, tee, { key_configured: true }); assert.strictEqual(await check(), undefined);",
            "assert.ok(ready('tee') && !shown('tee|s2') && U.guide === ''); assert.strictEqual(said.pop(), 'Tinfoil is connected'); assert.ok(!sent.some(s => /doctor/.test(s.path)));",
            # A gateway that puts the answer in the probe needs no second request.
            "sent.length = 0; answer = () => ({ body: { tee, local_chat: chat } }); await check(); assert.deepStrictEqual(sent.map(s => s.path), ['/v1/control/models/probe']);",
            # A new address: the old answer does not count for it.
            "answer = path => /settings/.test(path) ? {} : { refuse: 'busy' }; FORMS.teeurl({ elements: { q: { value: 'http://127.0.0.1:4000/v1' } } }); await settled(); assert.ok(!teeHealth() && !ready('tee'));",
        )

    def _desktop_page(self, **driver: object) -> str:
        return self._live(capabilities={"desktop_driver": {"available": False, "screen_recording_granted": False, "accessibility_granted": True, "grant_target_name": "Python", "can_request_permission": True, **driver}})

    def test_desktop_permission_from_another_computer_has_steps_and_no_dead_button(self) -> None:
        page = self._desktop_page(screen_recording_granted=True, accessibility_granted=False)
        steps = "Open System Settings \u2192 Privacy &#38; Security on the host Mac (for example via Screen Sharing), turn on <b>Python</b> under Screen Recording and Accessibility, then select <b>Check again</b> below."
        for host, remote in (("127.0.0.1", False), ("host.tailnet.example", True)):
            with self.subTest(host=host):
                self._node(
                    f"const location = {{ hostname: {json.dumps(host)} }}, PAYLOAD = {json.dumps(json.dumps(_page_payload(page)))};",
                    "const document = { getElementById: () => ({ textContent: PAYLOAD }), querySelector: () => null };",
                    _js_block("var ICONS = {", "  // ---- Drawing."),
                    self.STATUS,
                    f"const html = guideBox('perm'), remote = {json.dumps(remote)}; assert.strictEqual(REMOTE, remote);",
                    f"assert.strictEqual(html.includes({json.dumps(steps)}), remote, html);",
                    "assert.strictEqual(html.split('data-act=\"permit\"').length - 1, remote ? 0 : 1); assert.strictEqual(html.includes('Allow in macOS'), !remote); assert.ok(!/ disabled/.test(html));",
                    # Both show which permission is still missing, and both can check again.
                    "assert.ok(html.includes('data-act=\"recheck\" data-v=\"perm\"')); assert.deepStrictEqual(live(html), [['green', 'Allowed']].concat(remote ? [['orange', 'Permission needed']] : []));",
                    # No commands for the terminal, in the guide, on the page or in the setup.
                    "C.capabilities.desktop_driver.screen_recording_granted = false; U.guide = 'perm|s3-desktop'; U.tools = true;",
                    "for (const part of [guideBox('perm'), stage3(), setupRows()]) { assert.ok(part.includes('Allow Desktop Control in macOS')); assert.ok(!/launchctl|kickstart|quick restart/.test(part), part); } assert.ok(!guideBox('perm').includes('class=\"cmd\"'));",
                )
        self.assertNotRegex(_DASHBOARD_JS, "launchctl|kickstart")

    # The page around a check: short waits that a test can count, a page that can load again, and the two places that show the guide.
    CHECK_JS = (
        "const waits = [], real = setTimeout; global.setTimeout = (fn, ms) => ms >= 500 ? (waits.push(ms), real(fn, 0)) : real(fn, ms); let loadedAgain = 0; const store = {};",
        "globalThis.location = { reload() { loadedAgain += 1; } }; globalThis.history = { replaceState: (a, b, to) => { store.hash = to; } }; globalThis.localStorage = { getItem: k => store[k], setItem: (k, v) => { store[k] = v; } };",
        "const paths = () => sent.map(s => (s.body ? 'POST ' : 'GET ') + s.path.replace('/v1/control/', '')), driver = more => ({ body: { desktop_driver: Object.assign({ available: true, screen_recording_granted: true, accessibility_granted: true }, more) } });",
        "const none = driver({ available: false, screen_recording_granted: false }), look = 'GET capabilities?refresh=1', check = async () => { sent.length = said.length = waits.length = 0; ACTS.recheck('perm'); await new Promise(done => real(done, 60)); };",
        "const pill = () => live(stage3().split('data-tool=\"desktop\"')[1])[1]; U.guide = 'perm|s3-desktop';",
    )

    def test_check_again_waits_for_the_restart_and_turns_green(self) -> None:
        self._actions(
            self._desktop_page(),
            self.STATUS,
            *self.CHECK_JS,
            # The gateway is away twice, and then it is back with the permission.
            "let n = 0, during; answer = path => { if (/desktop.check/.test(path)) return { body: { ok: true, restarting: true, restart_required: true } }; if (/activity/.test(path)) return { body: { threads: [] } }; n += 1; if (n === 1) during = [pill(), guideBox('perm')]; return n < 3 ? { refuse: 'away', status: 502 } : driver(); };",
            "assert.deepStrictEqual(pill(), ['orange', 'Permission needed \u00b7 macOS']); await check();",
            "assert.deepStrictEqual(sent[0], { path: '/v1/control/desktop/check', body: {}, ok: true }); assert.deepStrictEqual(paths(), ['POST desktop/check', look, look, look, 'GET activity?limit=100']); assert.deepStrictEqual(waits, [700, 500, 500]);",
            "assert.deepStrictEqual(during[0], ['yellow', 'Applying permission\u2026 \u00b7 macOS']); assert.ok(/role=\"status\"><i class=\"dot\"><\\/i><span><b>Applying permission\u2026/.test(during[1]) && /data-act=\"recheck\" data-v=\"perm\" disabled/.test(during[1]));",
            "assert.deepStrictEqual(pill(), ['green', 'Allowed \u00b7 macOS']); assert.deepStrictEqual(said, ['Ready']); assert.ok(U.guide === '' && !Object.keys(U.busy).length && loadedAgain === 0);",
        )

    def test_check_again_loads_the_page_again_when_the_restart_changed_the_token(self) -> None:
        old = "{ refuse: 'Bad token', status: 403 }"
        for where, refused in (("this Mac", "activity"), ("another computer", "activity|capabilities")):
            for modal in (False, True):
                with self.subTest(where=where, modal=modal):
                    self._actions(
                        self._desktop_page(),
                        self.STATUS,
                        *self.CHECK_JS,
                        # The words of the gateway for an old token.
                        "const plainFetch = fetch; fetch = (path, opts) => plainFetch(path, opts).then(r => r.status === 403 ? Object.assign(r, { json: () => Promise.resolve({ error: { message: 'Bad token', code: 'invalid_control_token' } }) }) : r);",
                        f"U.modal = {json.dumps(modal)}; answer = path => /desktop.check/.test(path) ? {{ body: {{ restarting: true }} }} : /{refused}/.test(path) ? {old} : driver();",
                        "await check(); assert.strictEqual(loadedAgain, 1); assert.ok(sent.length <= 3 && !U.notice); assert.deepStrictEqual(said, []);",
                        f"assert.deepStrictEqual([store['privacy-shield-resume'], store.hash], {json.dumps(['setup', '#setup'] if modal else ['perm|s3-desktop', None])}.map(x => x === null ? undefined : x));",
                    )
        start = _DASHBOARD_JS[_DASHBOARD_JS.index("  // ---- Start ----"):]
        self.assertIn('if (back) { kept("resume", "");', start)
        self.assertLess(start.index('kept("resume")'), start.index("  render();\n"))

    def test_check_again_stops_after_six_looks(self) -> None:
        self._actions(
            self._desktop_page(),
            self.STATUS,
            *self.CHECK_JS,
            "answer = path => /desktop.check/.test(path) ? { body: { restarting: true } } : { refuse: 'away', status: 502 }; await check();",
            "assert.strictEqual(paths().filter(p => p === look).length, 6); assert.deepStrictEqual(waits, [700, 500, 500, 500, 500, 500]);",
            "assert.deepStrictEqual(said, ['Privacy Shield is still starting. Wait a moment, then select **Check again**.']); assert.ok(!U.perm && !Object.keys(U.busy).length && !/ disabled/.test(guideBox('perm'))); assert.deepStrictEqual(pill()[0], 'orange');",
            # It came back, but without the permission: the guide stays open.
            "answer = path => /desktop.check/.test(path) ? { body: { restarting: true } } : /activity/.test(path) ? { body: { threads: [] } } : none; await check();",
            "assert.strictEqual(paths().filter(p => p === look).length, 6); assert.ok(/^Not found yet/.test(said[0]) && U.guide === 'perm|s3-desktop' && !U.perm);",
        )

    def test_check_again_without_a_restart(self) -> None:
        self._actions(
            self._desktop_page(),
            self.STATUS,
            *self.CHECK_JS,
            # Started by hand in a terminal: one plain sentence, and no green before the restart.
            "answer = path => /desktop.check/.test(path) ? { body: { restarting: false, restart_required: true } } : driver(); await check(); const box = guideBox('perm');",
            "assert.deepStrictEqual(paths(), ['POST desktop/check', look]); assert.ok(box.includes('Screen Recording is allowed \u2014 restart <code>privacy-kit serve</code> once to activate it.') && !/launchctl|class=\"cmd\"/.test(box)); assert.deepStrictEqual([said, waits, loadedAgain], [[], [], 0]);",
            "assert.deepStrictEqual(live(box)[0], ['yellow', 'Restart needed']); assert.deepStrictEqual(pill(), ['yellow', 'Restart needed \u00b7 macOS']); assert.ok(!ready('perm'));",
            # A new check forgets the old answer.
            "answer = path => /desktop.check/.test(path) ? { body: { ok: true, restarting: false } } : driver(); await check(); assert.ok(ready('perm') && U.guide === ''); assert.deepStrictEqual(said, ['Ready']);",
            # An older gateway only looks.
            "for (const status of [404, 405]) { U.guide = 'perm|s3-desktop'; answer = path => /desktop.check/.test(path) ? { refuse: 'Not found', status } : none; await check(); assert.deepStrictEqual(paths(), ['POST desktop/check', look]); assert.ok(/^Not found yet/.test(said[0]) && !ready('perm') && U.guide); }",
            # Any other error keeps its own words.
            "answer = () => ({ refuse: 'Not from here', status: 403 }); await check(); assert.deepStrictEqual([paths(), said], [['POST desktop/check'], ['Not from here']]);",
            # The other checks do not ask for a restart.
            "answer = () => none; sent.length = 0; ACTS.recheck('browser'); await settled(); assert.deepStrictEqual(paths(), ['GET capabilities']);",
        )
        self._actions(self.demo, *self.CHECK_JS[:1], "ACTS.recheck('perm'); await new Promise(done => real(done, 30)); assert.deepStrictEqual([sent, said], [[], ['A preview cannot check your Mac.']]);")

    def test_a_message_stays_above_the_buttons_of_the_setup_dialog(self) -> None:
        self._node(
            "const box = { style: {}, classList: { add() {}, remove() {} } }, window = { innerHeight: 900 }; let top = 820;",
            "const byId = id => id === 'toast' ? box : { getBoundingClientRect: () => ({ top }) }, U = { modal: true }; let toastTimer; function draw() {} function rich(t) { return t; }",
            _js_block("  function toast(text) {", "  function kept("),
            # `bottom` counts from the lower edge of the window: 80 px of footer, and 12 px of space.
            "toast('x'); assert.strictEqual(box.style.bottom, '92px'); top = 640; toast('x'); assert.strictEqual(box.style.bottom, '272px');",
            "U.modal = false; toast('x'); assert.strictEqual(box.style.bottom, ''); clearTimeout(toastTimer);",
        )
        self.assertIn('<div class="setup-f" id="setup-foot"></div>', self.demo)
        self.assertRegex(self.demo, r"\.toast \{ position: fixed; [^}]*pointer-events: none")

    def test_odd_names_and_empty_items_never_break_a_view(self) -> None:
        self._views(
            render_dashboard_html([], **self.LIVE, control_state={"settings": control_center.ControlCenterSettings().to_dict()}),
            "for (const odd of ['toString', 'constructor', '__proto__', 'hasOwnProperty']) {",
            " for (const k of ['comms_personal_mode', 'web_search_policy_mode', 'browser_interaction_mode', 'desktop_control_mode', 'tee_provider', 'private_files_mode', 'reconciler_review_mode']) C.settings[k] = odd;",
            " C.settings.encrypt_pseudonym_maps = true; C.capabilities.pseudonym_security = { encryption_available: true, keystore_backend: odd };",
            " C.model_health = { local_chat: { status: 'online' }, local_vision: { status: 'online' } }; C.capabilities.browser_driver_available = true; C.capabilities.desktop_driver = { available: true };",
            " diags.doctor = { passed: 1, failed: 0, checks: [{ status: odd, summary: 'Odd' }] };",
            " assert.ok(!/native code|function |\\[object/.test(every()), odd); }",
            "assert.ok(advanced().includes('The key stays in your system keychain.'));",
            "const items = [null, 7, 'x', { label: 'PERSON', placeholder: '[PERSON_1]', action: 'masked' }];",
            "assert.strictEqual(hiddenOf({ hidden: items, events: [{ hidden_items: items }] }).length, 1);",
            "D.shield_events = [{ event_id: 'e1', timestamp: '2026-12-22T10:00:00Z', hidden_items: items }]; assert.strictEqual(sum(fromPage()[0].reversibly_masked), 1);",
        )

    def test_safety_scan_is_on_or_off_and_older_always_counts_as_on(self) -> None:
        self._views(
            self.demo,
            "const on = () => /data-act=\"scan\" data-v=\"on\" aria-pressed=\"true\">On \\(Recommended\\)/.test(stage5());",
            "for (const v of ['auto', 'always', undefined]) { C.settings.reconciler_review_mode = v; assert.ok(on(), String(v)); }",
            "C.settings.reconciler_review_mode = 'off'; assert.ok(!on());",
            "assert.strictEqual(stage5().split('data-act=\"scan\"').length, 3);",
            "assert.ok(stage5().includes('hidden prompt injections'));",
        )
        self.assertIn('scan: function (v) { save({ reconciler_review_mode: v === "on" ? "auto" : "off" }); }', _DASHBOARD_JS)

    # ---- Activity ----

    def test_activity_tells_outcomes_and_links_only_to_safe_addresses(self) -> None:
        self._views(
            render_dashboard_html([], **self.LIVE),
            "const at = new Date().toISOString();",
            "const thread = (key, more) => Object.assign({ thread_key: key, label: 'Question ' + key, last_at: at }, more);",
            "feed = { state: 'ready', error: '', threads: ["
            "thread('a', { permanently_removed: { SECRET: 1 }, reversibly_masked: { PERSON: 2 }, sent_turns: 1, thread_url: 'https://chat.example.com/t/1',"
            " events: [{ timestamp: at, verdict: 'airlock_cloud', items_protected: 3, hidden_items: [{ label: 'PERSON', original: 'Casey Sample', placeholder: '[PERSON_1]', action: 'masked' }] }] }),"
            "thread('b', { blocked_turns: 1, thread_url: 'javascript:alert(1)' }),"
            "thread('c', { kept_local_turns: 1, thread_url: 't3-thread://env/thread-1' }),"
            "thread('d', { last_at: '2026-01-02T10:00:00Z', reversibly_masked: { toString: 4 } })] };",
            "const html = clean('activity', activity());",
            "assert.ok(activityRail().includes('>Protected today</h2>') && html.includes('1 secret blocked') && html.includes('2 names masked'));",
            "assert.deepStrictEqual(today(), { threads: 3, items: 3, local: 1, blocked: 1 });",
            "assert.strictEqual(html.split('Open thread \\u2197').length, 3); assert.ok(html.includes('href=\"t3-thread://env/thread-1\"') && !html.includes('javascript:'));",
            "assert.ok(html.includes('[PERSON_1]') && !html.includes('Casey Sample'), 'the feed shows stand-ins, never the real value');",
            "for (const [f, n] of [['blocked', 1], ['masked', 2], ['local', 1]]) { U.filter = f; assert.strictEqual(activity().split('data-key=\"t-').length - 1, n, f); }",
            "feed.threads = []; U.filter = 'all'; assert.ok(activity().includes('Nothing to show yet'));",
        )

    def test_link_addresses_are_checked(self) -> None:
        self._node(
            _js_block("function escHtml(s)", "  function rich(s)"), _js_block("function safeUrl(raw)", "  function link("),
            "for (const ok of ['https://example.com/a?b=1', 'http://127.0.0.1:3000/t', 't3-thread://env/id']) assert.ok(safeUrl(ok), ok);",
            "for (const bad of ['javascript:alert(1)', 'JAVASCRIPT://x%0aalert(1)', ' java\\nscript:alert(1)', 'data:text/html,x', 'data://x', '//example.com', '/local', 'vbscript://x', 'file:///x', 'https://user:pw@example.com', 'https://a b', 'https://', '', null, 7, {}]) assert.strictEqual(safeUrl(bad), '', String(bad));",
            "assert.strictEqual(escHtml('<a href=\"x\" title=\\'y\\'>&'), '&#60;a href=&#34;x&#34; title=&#39;y&#39;&#62;&#38;');",
        )

    # ---- Advanced ----

    def test_every_setting_has_a_control_or_is_command_line_only(self) -> None:
        # The lock list, the preview answers and the readers `cfg(...)` only name a setting. They do not change it.
        code = _DASHBOARD_JS.replace(_js_block("var LOCKED = [", "];"), "").replace(_js_block("function pretend(patch) {", "\n  }\n"), "")
        code = re.sub(r'(?:cfg|terms|held)\("\w+"\)', "", code)
        for key in control_center.ControlCenterSettings().to_dict():
            if key in ("schema_version", "updated_at"):
                continue
            service = re.fullmatch(r"local_(?:chat|vision)_(url|model)", key)
            named = re.search(rf'"(?:set:|num:)?{key}"|\b{key}: ', code) or (service and f'patch[key + "_{service[1]}"]' in code)
            if key in self.CLI_ONLY_SETTINGS:
                self.assertIsNone(named, f"{key} has a control now, so it is no longer command line only")
            else:
                self.assertTrue(named, f"{key} has no control in the dashboard")

    def test_every_advanced_setting_explains_itself_and_its_trade_off(self) -> None:
        self._views(
            self.demo,
            "const html = clean('advanced', advanced());",
            "const heads = [...html.matchAll(/<h[34](?: id=\"diag-\\w+\")?>([^<]+)(.{0,60})/g)].map(m => [m[1], m[2]]);",
            "const want = ['What your AI may open', 'Always blocked apps', 'Blocked websites', 'Allowed websites', 'Allowed apps', 'Allow subagents', 'Read-only mode', 'Lock all prompts to Local AI / TEE', 'Auto-mirror new folders', 'Mark files by pattern', 'Let your AI run code &#38; tests', 'Built-in actions', 'Git inside sandbox', 'Image cloud fallback', 'Personal Chats', 'Safe Spreadsheets column aliasing', 'Encrypt saved maps (AES-256-GCM)', 'Self-test', 'Doctor', 'Safe bug report'];",
            "assert.deepStrictEqual(heads.map(h => h[0]), want); heads.forEach(h => assert.ok(h[1].includes('class=\"info\"'), h[0] + ' has no (i)'));",
            "const pops = html.split('class=\"pop\"').slice(1); assert.strictEqual(pops.length, want.length + 1);",
            "pops.forEach(p => assert.ok(p.slice(0, 900).includes('Trade-off:'), p.slice(0, 80)));",
            "assert.ok(/turns on automatically with <code>ai-privacy-kit\\[recommended\\]/.test(html) && html.includes('secret-tool'));",
            "assert.ok(html.includes('<details class=\"card more-card\" id=\"adv-endpoints\"><summary>') && html.includes('/blob/main/docs/custom-tools.md'));",
            "for (const n of ['local_chat_url', 'local_chat_model', 'local_vision_url', 'local_vision_model', 'tee_provider', 'tee_proxy_url', 'openweight_zdr_model', 'web_search_backend', 'searxng_url']) assert.ok(html.includes('name=\"' + n + '\"'), n);",
            # Personal Chats needs a connector or a saved setting.
            "C.capabilities.comms_connector = false; assert.ok(!advanced().includes('Personal Chats'));",
            "delete C.capabilities.comms_connector; delete C.settings.comms_personal_mode; assert.ok(!advanced().includes('Personal Chats'));",
        )

    def test_blocked_apps_match_the_gateway_and_core_apps_ask_first(self) -> None:
        core = json.loads("[" + _js_block("var CORE_APPS = [", "];").split("[", 1)[1] + "]")
        defaults = list(control_center.DEFAULT_DESKTOP_BLOCKED_APPS)
        for page in (self.demo, render_dashboard_html([]), render_dashboard_html([], **self.LIVE)):
            self.assertEqual(_page_payload(page)["default_desktop_blocked_apps"], defaults)
        self._views(
            self.demo,
            f"assert.deepStrictEqual(DEFAULT_APPS, {json.dumps(defaults)});",
            "assert.ok(permanent('obsidian') && permanent('Finder') && !permanent('Mail'));",
        )
        self.assertEqual(set(core), {"Bitwarden", "1Password", "Keychain Access", "Passwords", "Terminal", "System Settings"})
        self.assertLessEqual(set(core), set(defaults))
        remove = _js_block("rm: function (word, key) {", "\n    },")
        self.assertIn('if (key !== "desktop_blocked_apps" || !CORE_APPS.some(function (a) { return same(a, word); })) { go(); return; }', remove)
        self.assertIn('ask("Remove " + word + " from Always blocked?"', remove)
        self.assertIn('byId("ask-no").focus();', _js_block("function ask(title", "\n  }\n"))
        self.assertEqual(_page_payload(self.demo)["control_state"]["settings"]["desktop_blocked_apps"], defaults)

    def test_lock_holds_the_same_settings_as_the_gateway(self) -> None:
        start = {
            "browser_interaction_mode": "read_only", "desktop_control_mode": "inspect", "comms_personal_mode": "on_demand",
            "sandbox_action_approval": "auto_safe", "image_policy_mode": "ask", "mask_third_party_details": False, "private_files_mode": "tee_or_zdr",
        }
        before = control_center.ControlCenterSettings.from_dict(start)
        after = before.apply_patch({"lockdown": True}).to_dict()
        changed = {k for k, v in before.to_dict().items() if after[k] != v} - {"lockdown", "updated_at"} - self.CLI_ONLY_SETTINGS
        locked = set(re.findall(r'"(\w+)"', _js_block("var LOCKED = [", "];")))
        self.assertLessEqual(changed, locked)
        for key in locked - {"sandbox_subagent_max_parallel"}:
            self.assertIn(key, changed)
        # The preview gives the same answer as the gateway.
        self._node(
            f"var truth = {json.dumps(before.to_dict())};", _js_block("function pretend(patch) {", "\n  }\n") + "\n}",
            f"const want = {json.dumps({k: after[k] for k in changed | {'default_engine'}})};",
            "pretend({ lockdown: true }).then(r => { for (const k in want) assert.deepStrictEqual(r.settings[k], want[k], k); }).catch(e => { console.error(e); process.exit(1); });",
        )

    def test_diagnostics_show_a_result_or_an_error_in_place(self) -> None:
        self._views(
            self.demo,
            "assert.ok(advanced().includes('privacy-kit selftest') && advanced().includes('privacy-kit doctor'));",
            "diags.selftest = { passed: 7, failed: 1, checks: [{ status: 'fail', summary: '<b>Canary</b> got out' }, { status: 'toString', summary: 'Odd' }] };",
            "diags.doctor = { passed: 14, failed: 0, warn: 2, checks: [] }; U.errors.bug = 'Already running';",
            "const html = clean('advanced', advanced()); assert.ok(html.includes('1 check failed') && html.includes('&#60;b&#62;Canary') && html.includes('14 passed, 2 warnings') && html.includes('Already running'));",
            "U.bug = { markdown: '# Report <i>', url: 'https://github.com/example/example/issues/new' }; assert.ok(advanced().includes('Open GitHub Issue \\u2197') && advanced().includes('# Report &#60;i&#62;'));",
            "U.bug.url = 'javascript:alert(1)'; assert.ok(!advanced().includes('Open GitHub Issue')); U.bug.url = null; assert.ok(!advanced().includes('Open GitHub Issue'));",
        )
        for route in ('DIAG + "/" + id, {}', 'DIAG + "/bug-report", {}'):
            self.assertIn(route, _DASHBOARD_JS)

    # ---- Minimal Cloud Data Retention ----

    def _retention(self, checked: tuple[str, ...] = (), *, connected: bool = True) -> dict:
        """The real detector on an empty home folder, or on one with Claude, Codex and Gemini and an OpenRouter key."""
        with tempfile.TemporaryDirectory() as td:
            home = Path(td).resolve()
            if connected:
                for name in (".claude", ".codex", ".gemini"):
                    (home / name).mkdir()
            env = {"OPENROUTER_API_KEY": "sk-or-synthetic"} if connected else {}
            return detect_cloud_retention_status(home_dir=home, env=env, checked_providers=checked, which_fn=lambda _: None)

    def _live_retention(self, checked: tuple[str, ...] = (), **kwargs: bool) -> str:
        state = {"settings": {"cloud_retention_checked_providers": list(checked)}, "cloud_retention": self._retention(checked, **kwargs)}
        return render_dashboard_html([], **self.LIVE, control_state=state)

    def test_demo_retention_texts_match_the_real_catalog(self) -> None:
        catalog = {p["id"]: p for p in CLOUD_RETENTION_PROVIDERS}
        demo = SYNTHETIC_DEMO_CLOUD_RETENTION
        for shown in demo["providers"]:
            real = catalog[shown["id"]]
            for key in ("name", "auto_enforced", "impact_level", "default_retention_summary", "recommended_summary"):
                self.assertEqual(shown[key], real[key], (shown["id"], key))
            for key in ("links", "steps", "proxy_auto_enforced"):
                self.assertEqual(shown[key], list(real[key]), (shown["id"], key))
        mine = [p for p in demo["providers"] if p["connected"]]
        fix = [p for p in mine if p["cli_check"]["can_auto_fix"] and p["cli_check"]["status"] == "needs_fix"]
        self.assertEqual(demo["connected_provider_ids"], [p["id"] for p in mine])
        self.assertEqual(demo["summary"], {"connected_total": len(mine), "connected_done": sum(p["checked"] for p in mine), "cli_needs_fix_count": len(fix)})
        self.assertEqual(set(demo), set(self._retention()))

    # One provider from a list, by its ID, and what its checklist shows: [box, text] for each row.
    CHECKLIST = (
        "const of = id => { const part = retList().split(/(?=<(?:div|details) class=\"(?:ret|ret-more|note)[ \"])/).filter(x => x.includes(' data-key=\"ret-' + id + '\"')); assert.strictEqual(part.length, 1, id); return part[0]; };",
        "const words = h => h.replace(/<(?=a |button|h4|\\/h4|span class=\"(?:ok|ret-x|d hint)\")/g, ' <').replace(/<[^>]*>/g, '').replace(/&#(\\d+);/g, (m, c) => String.fromCharCode(c)).replace(/[\\s\\u00a0]+/g, ' ').trim();",
        "const rows = id => [...of(id).split('</ul>')[0].matchAll(/<li>(.*?)<\\/li>/g)].map(m => [/aria-label=\"Checked\"|aria-checked=\"true\"/.test(m[1]), words(m[1])]);",
    )

    def test_quick_start_shows_what_is_set_up_and_what_is_left(self) -> None:
        self._views(
            self.demo,
            "{ const plain = h => h.replace(/<svg.*?<\\/svg>/g, '\u2713 ').replace(/<[^>]*>/g, ''), top = () => plain(setupSummary());",
            "const heads = () => [...setupRows().matchAll(/<div class=\"sr-h\">.*?<\\/h3>(.*?)<\\/div>/g)].map(m => m[1]), pills = () => heads().map(h => plain(h.split('<span class=\"d\">')[0]));",
            "let state = [false, false, false, false, false]; stepsDone = () => state;",
            "assert.strictEqual(top(), '5 quick steps'); assert.deepStrictEqual(pills(), ['Do this next', 'Left to do', 'Left to do', 'Left to do', 'Left to do']);",
            "state = [true, false, true, true, false]; assert.strictEqual(top(), '3 of 5 set up \u00b7 2 left to finish');",
            "assert.deepStrictEqual(pills(), ['\u2713 Set up', 'Do this next', '\u2713 Set up', '\u2713 Set up', 'Left to do']);",
            "state = [true, true, true, true, false]; assert.strictEqual(top(), '4 of 5 set up \u00b7 1 left to finish'); assert.strictEqual(pills()[4], 'Do this next');",
            "state = [true, true, true, true, true]; assert.strictEqual(top(), '\u2713 All 5 steps set up'); assert.ok(setupSummary().includes('b-good'));",
            # The last activity stays as plain text next to the one pill.
            "feed.threads = [{ last_at: new Date().toISOString() }]; assert.ok(heads()[4].includes('<span class=\"d\">Last active '));",
            "assert.ok(heads().every(h => h.split('class=\"badge').length === 2 && h.includes('b-good')));",
            # A skipped step is not set up, and the page says so.
            "U.skip = true; C.settings.web_search_policy_mode = 'off'; assert.strictEqual(top(), '\u2713 4 of 5 set up \u00b7 1 skipped'); assert.strictEqual(pills()[2], 'Skipped');",
            "state = [true, true, true, true, false]; assert.strictEqual(top(), '3 of 5 set up \u00b7 1 skipped \u00b7 1 left to finish'); }",
        )

    def test_cloud_privacy_is_a_part_of_stage_four_and_of_step_five(self) -> None:
        self._views(
            self._live_retention(("openrouter",)),
            *self.CHECKLIST,
            "const page = clean('config', config()), four = page.slice(page.indexOf('id=\"stage-4\"'), page.indexOf('id=\"stage-5\"')), setup = clean('setup', setupRows()), five = setup.slice(setup.indexOf('data-step=\"5\"'));",
            # One place on the page, after the Final Outbound Guard, and nothing below stage 5.
            "assert.strictEqual(page.split('id=\"retention\"').length, 2); assert.ok(four.indexOf('Final Outbound Guard') < four.indexOf('id=\"retention\"'));",
            "assert.ok(page.trim().endsWith('</section>') && !/data-step=\"6\"|Minimal Cloud Data Retention/.test(page + setup));",
            "for (const part of [four, five]) {",
            " assert.ok(part.includes('Cloud provider privacy<') && part.includes(retList()) && part.includes('<b>3 settings left</b>'));",
            " assert.strictEqual(part.split('data-act=\"retcheck\"').length, 2, 'one Recheck for all providers');",
            " const cut = part.indexOf('class=\"ret-more\"'), ids = t => [...t.matchAll(/class=\"ret\" data-key=\"ret-(\\w+)\"/g)].map(m => m[1]);",
            " assert.deepStrictEqual(ids(part.slice(0, cut)), ['claude', 'openai', 'google', 'openrouter']); assert.deepStrictEqual(ids(part.slice(cut)), ['cursor', 'grok']);",
            " assert.ok(part.includes('Show 2 other providers') && !/<details[^>]* open/.test(part) && !/ disabled/.test(part));",
            " assert.strictEqual(part.split('Short-term abuse logs still apply; masking your details first stays important.').length, 2);",
            "}",
            # Step 5 is done when an agent works and each account is done.
            "assert.ok(!stepsDone()[4]); feed.threads = [{ last_at: '2026-12-22T10:00:00Z' }]; assert.ok(!stepsDone()[4] && stepsDone().length === 5);",
            "C.settings.cloud_retention_checked_providers = ['claude', 'openai', 'google', 'openrouter']; assert.ok(!stepsDone()[4]);",
            "C.cloud_retention.providers.forEach(p => { if (p.cli_check.supported) p.cli_check.status = 'verified'; }); assert.ok(stepsDone()[4]);",
        )

    def test_each_provider_is_a_short_checklist(self) -> None:
        self._views(
            self._live_retention(("openrouter",)),
            *self.CHECKLIST,
            # A box that Privacy Shield ticks, then the one setting that you change yourself.
            "assert.deepStrictEqual(rows('claude'), [[false, 'Local CLI telemetry off Fix'], [false, 'Turn off \"Help improve Claude\" Open setting \u2197']]);",
            "assert.deepStrictEqual(rows('openai'), [[true, 'API log opt-out (store: false) \u00b7 Automatic'], [true, 'Local CLI prompt telemetry off \u00b7 Auto-checked'], [false, 'Turn off \"Improve the model for everyone\" Open setting \u2197']]);",
            "assert.deepStrictEqual(rows('cursor'), [[false, 'Turn on \"Privacy Mode\" Open setting \u2197']]);",
            "assert.ok(of('claude').includes('data-act=\"retfix\" data-v=\"claude\" title=\"Changes ~/.claude/settings.json\">Fix<') && !of('openai').includes('retfix'));",
            "assert.ok(of('claude').includes('<button type=\"button\" class=\"ck-b\" role=\"checkbox\" aria-checked=\"false\" data-act=\"retdone\" data-v=\"claude\">'));",
            "assert.ok(of('claude').includes('<a class=\"btn sm go\" href=\"https://claude.ai/settings/data-privacy-controls\" target=\"_blank\" rel=\"noopener noreferrer\">Open setting \u2197</a>'));",
            # A check that passed is quiet, and nothing repeats an address or a summary.
            "assert.ok(!/~\\/\\.codex|log_user_prompt/.test(retList()) && !/retention impact|Mark done|By default:|<ol/.test(retList()) && !/https?:|\\.com/.test(words(retList())));",
            # Stage 4 and step 5 hold no hidden extras: one setting and one link for each provider.
            "for (const p of C.cloud_retention.providers) { assert.ok(!of(p.id).includes('ret-d')); assert.strictEqual(of(p.id).split('<a ').length, 2, p.id); }",
            "assert.ok(!/Stronger privacy|Antigravity IDE|AI Studio API|by default/.test(stage4() + setupRows()));",
            # A greyed-out switch of a work account needs no action, and only Google has it.
            "const calm = 'Workspace accounts may show this greyed out as Off \u2014 that means it is already off.';",
            "assert.deepStrictEqual(rows('google').pop(), [false, 'Turn off \"Gemini Apps Activity\" (or \"Gemini History\") Open setting \u2197' + calm]); assert.strictEqual(retList().split(calm).length, 2);",
            # The optional links for API keys and developer tools are one folded note in Advanced, with each extra link of the catalog.
            "const api = apiCard(); assert.ok(api.startsWith('<details class=\"card more-card\" id=\"adv-api\"><summary>') && advanced().includes(api) && !/<details[^>]* open/.test(api));",
            "assert.deepStrictEqual([...api.matchAll(/<a [^>]*href=\"([^\"]+)\"[^>]*>([^<]+)</g)].map(m => [m[1], words(m[2])]).sort(), C.cloud_retention.providers.flatMap(p => p.links.slice(1)).map(l => [safeUrl(l.url), words(escHtml(l.label)) + ' \u2197']).sort());",
            "assert.ok(api.includes('Antigravity IDE') && api.includes('The API does not train on your data by default.') && !api.includes('OpenRouter'));",
            "for (const a of retList().match(/<a [^>]*>/g)) assert.ok(/href=\"https:/.test(a) && a.includes('target=\"_blank\" rel=\"noopener noreferrer\"'), a);",
        )
        # The words for each provider: all known providers, and the same setting as in the guide for AI agents.
        guide = (REPO_ROOT / "llms-install.md").read_text(encoding="utf-8")
        switches = dict(re.findall(r"^\| `(\w+)` \| https://[^|]+ \| (.+) \|$", guide, re.M))
        self.assertEqual(set(switches), {p["id"] for p in CLOUD_RETENTION_PROVIDERS})
        self._views(self.demo, f"assert.deepStrictEqual(Object.fromEntries(Object.keys(RET).map(k => [k, RET[k].todo])), {json.dumps(switches)});")

    def test_a_provider_that_is_done_is_one_line(self) -> None:
        self._views(
            self._live_retention(("openrouter", "claude")),
            *self.CHECKLIST,
            "const line = id => words(of(id).split('</summary>')[0]);",
            "assert.ok(of('openrouter').startsWith('<details class=\"ret\" data-key=\"ret-openrouter\"><summary>')); assert.strictEqual(line('openrouter'), 'OpenRouter ZDR All set Details');",
            "assert.deepStrictEqual(rows('openrouter'), [[true, 'Zero-data-retention flag (zdr: true) \u00b7 Automatic'], [true, 'Turn on \"Zero Data Retention endpoints only\", and turn off both logging options Open setting \u2197']]);",
            # Your own tick is not enough while the local tool still sends telemetry.
            "assert.ok(of('claude').startsWith('<div class=\"ret\"') && rows('claude')[1][0] && retention().done === 1);",
            "retention().mine[0].cli_check.status = 'verified'; assert.ok(of('claude').startsWith('<details class=\"ret\"') && retention().done === 2);",
            "assert.deepStrictEqual(rows('claude').map(r => r[0]), [true, true]);",
            # A tool that you do not have needs no check.
            "retention().mine[0].cli_check.status = 'not_installed'; assert.deepStrictEqual([rows('claude').length, retention().done], [1, 2]);",
            "C.settings.cloud_retention_checked_providers = ['openrouter']; assert.ok(of('claude').startsWith('<div class=\"ret\"'));",
            "C.settings.cloud_retention_checked_providers = ['claude', 'openai', 'google', 'openrouter']; assert.ok(!retReady() && retBadge().includes('1 setting left'));",
            "retention().mine[2].cli_check.status = 'verified'; assert.ok(retReady() && retBadge().includes('b-good') && retBadge().includes('All set') && !/Fix<|class=\"ck need\"/.test(retList()));",
            "assert.strictEqual(retList().split('class=\"ret-more\"')[0].split('<details class=\"ret\"').length, 5);",
        )

    def test_retention_without_providers_and_with_other_tool_states(self) -> None:
        self._views(
            self._live_retention(connected=False),
            *self.CHECKLIST,
            "const html = retList(); assert.ok(html.includes('class=\"note good gap\"') && html.includes('No cloud AI providers found on this Mac. Nothing to do.') && html.includes('Show 6 other providers') && retReady());",
            "assert.ok(!/retcheck|b-good|b-ask/.test(retCheck() + retBadge()) && !html.includes('Short-term abuse logs'));",
            # A failed look is not the same as a clean result.
            "C.cloud_retention = { providers: [], summary: { connected_total: 0 } }; const none = retList(); assert.ok(none.includes('could not look for your AI providers') && none.includes('data-act=\"retcheck\"') && !none.includes('Nothing to do') && !retReady());",
            "delete C.cloud_retention; assert.strictEqual(retList(), none);",
            # What you must change yourself is one line, and only when the check did not pass.
            "const tool = check => cliRow({ id: 'x', cli_check: Object.assign({ supported: true, can_auto_fix: false, summary: 'Reason' }, check) }, {});",
            "assert.strictEqual(tool({ supported: false }) + tool({ status: 'not_installed' }), ''); assert.ok(!tool({ status: 'verified' }).includes('Reason'));",
            "for (const status of ['needs_review', 'invalid_config', 'needs_fix', 'toString', undefined]) { const t = tool({ status }); assert.ok(t.includes('class=\"ck need\" role=\"img\" aria-label=\"Not done yet\"') && t.includes('<span class=\"d hint\">Reason</span>') && !t.includes('retfix'), status); }",
            "assert.ok(!retOk({ id: 'x', checked: true, cli_check: { supported: true, status: 'invalid_config' } }));",
            # A provider that this page does not know keeps the words from the gateway.
            "C.cloud_retention = { providers: [{ id: 'toString', name: 'New <b>', connected: true, links: [{ url: 'https://example.com/a' }], steps: ['Open https://example.com/a -> Data', 'Turn it off.', 'Mark done.'], proxy_auto_enforced: ['One', 'Two'] }, { id: 'bare', connected: true }] };",
            "assert.deepStrictEqual(rows('toString'), [[true, 'One \u00b7 Automatic'], [true, 'Two \u00b7 Automatic'], [false, 'Turn off training and data sharing Open setting \u2197']]);",
            "assert.ok(of('toString').includes('<h4>New &#60;b&#62;</h4>') && of('toString').includes('</svg>Show the steps</summary>') && of('toString').includes('>example.com/a</a> \u203a Data') && !of('toString').includes('Mark done'));",
            "assert.deepStrictEqual(rows('bare'), [[false, 'Turn off training and data sharing']]); assert.ok(of('bare').includes('<h4>bare</h4>') && !of('bare').includes('ret-d'));",
            # Only a clean https address becomes a link.
            "for (const url of ['http://example.com', 'javascript:alert(1)', 'data:text/html,x', 't3-thread://env/id', 'https://me:pw@example.com', '//example.com', '', null, undefined, 7]) assert.strictEqual(webLink(url, 'x'), '', String(url));",
            "assert.ok(webLink('https://example.com/a', 'x').startsWith('<a ')); assert.ok(!retStep('See http://example.com and javascript:alert(1)').includes('<a '));",
            "assert.strictEqual(retStep('A <b> & https://example.com/x).'), 'A &#60;b&#62; &#38; ' + link('https://example.com/x', 'example.com/x') + ').');",
        )

    def test_the_cloud_box_on_the_map_shows_the_status_and_links_to_stage_four(self) -> None:
        parts = (
            "const box = () => (/<g class=\"node[^>]*data-act=\"retention\".*?<\\/g>/.exec(mapSvg()) || [''])[0], lines = () => [...box().matchAll(/<text[^>]*>([^<]+)</g)].map(m => m[1]), view = () => /viewBox=\"([^\"]+)\" role/.exec(mapSvg())[1];",
        )
        self._views(
            self.demo,
            *parts,
            "assert.ok(box().startsWith('<g class=\"node\" role=\"link\" tabindex=\"0\"') && /aria-label=\"Go to Cloud provider privacy in stage 4\\.[^\"]*Cloud privacy: 2 settings left\\.\"/.test(box()));",
            "assert.deepStrictEqual(lines(), ['Frontier (Masked)', 'sees stand-ins only', '2 settings left']);",
            # The box and the drawing grow for the second line, so nothing is cut off.
            "const y = Number([...box().matchAll(/<text x=\"\\d+\" y=\"(\\d+)\"/g)].pop()[1]), r = /<rect class=\"bx \" x=\"\\d+\" y=\"(\\d+)\" width=\"\\d+\" height=\"(\\d+)\"/.exec(box()), low = Number(r[1]) + Number(r[2]);",
            "assert.ok(low - y >= 8, 'text too close to the edge'); assert.strictEqual(view(), '0 0 420 ' + (low + 8));",
            # It belongs to stage 4, so it lights up with that stage.
            "U.spy = 4; assert.ok(box().startsWith('<g class=\"node now\"')); U.spy = 1;",
            # Only the cloud box that gets masked text is a link.
            "for (const e of ['local_only', 'tee_or_zdr']) { C.settings.default_engine = e; assert.ok(!box() && view() === '0 0 420 660', e); }",
        )
        self._views(
            self._live_retention(("claude", "openai", "google", "openrouter")),
            *parts,
            # Your accounts are done, but two local tools still send telemetry: that is not "all set".
            "assert.strictEqual(lines()[2], '2 settings left'); retention().mine.forEach(p => { if (p.cli_check.supported) p.cli_check.status = 'verified'; });",
            "assert.strictEqual(lines()[2], 'cloud privacy: all set \u2713');",
        )
        # No providers, or a shared copy that hides them: the link stays, without a status.
        for page in (self._live_retention(connected=False), render_dashboard_html([])):
            self._views(page, *parts, "assert.deepStrictEqual([lines(), view()], [['Frontier (Masked)', 'sees stand-ins only'], '0 0 420 660']);")

    def test_each_link_to_cloud_privacy_goes_to_stage_four_and_moves_the_focus(self) -> None:
        self._actions(
            self._live_retention(),
            "const did = [], nodes = { 'ret-t': { focus: o => did.push(['focus', o.preventScroll]) }, retention: { scrollIntoView: o => did.push(['scroll', o.block]) } };",
            "document.getElementById = id => nodes[id]; globalThis.window = { matchMedia: () => ({ matches: true }) };",
            "U.tab = 'activity'; ACTS.retention(null, '', null, { preventDefault: () => did.push('prevent') });",
            "assert.ok(U.tab === 'config' && U.spy === 4); assert.deepStrictEqual(did, ['prevent', ['focus', true], ['scroll', 'start']]); assert.deepStrictEqual(sent, []);",
            "assert.ok(stage4().includes('id=\"retention\" role=\"group\" aria-labelledby=\"ret-t\"') && stage4().includes('<h3 id=\"ret-t\" tabindex=\"-1\">Cloud provider privacy</h3>'));",
        )
        listeners = _js_block("// ---- Listeners", "// ---- Start ----")
        self.assertIn('if (node && (e.key === "Enter" || e.key === " ")) { ACTS[node.getAttribute("data-act")]', listeners)
        self.assertIn('if (location.hash === "#retention") showRetention();', listeners)
        start = _DASHBOARD_JS[_DASHBOARD_JS.index("  // ---- Start ----"):]
        self.assertIn('if (location.hash === "#retention") showRetention("auto");', start)
        self.assertIn('var SPOTS = { config: ".stage", advanced: ".adv" }', _DASHBOARD_JS)
        # The bar never scrolls sideways, because a link outside the screen is a hidden link.
        self.assertNotRegex(_DASHBOARD_CSS, r"\.stage-nav \{[^}]*(?:overflow-x|nowrap)")

    def test_retention_buttons_save_check_and_fix_through_the_gateway(self) -> None:
        fixed = self._retention()
        for provider in fixed["providers"]:
            if provider["cli_check"]["status"] == "needs_fix":
                provider["cli_check"].update(status="verified", can_auto_fix=False)
        fixed["summary"]["cli_needs_fix_count"] = 0
        self._actions(
            self._live_retention(("google",)),
            f"const fixed = {json.dumps(fixed)}, last = () => sent[sent.length - 1], ids = () => C.settings.cloud_retention_checked_providers, need = () => retList().split('class=\"ck need\"').length - 1;",
            # Two quick clicks keep both marks. A second click on one provider removes only that mark. The focus stays with the provider.
            "const focus = []; focusOn = sel => focus.push(sel);",
            "ACTS.retdone('claude'); ACTS.retdone('openai'); assert.deepStrictEqual(ids(), ['google', 'claude', 'openai']); await settled();",
            "assert.deepStrictEqual(focus, ['claude', 'openai'].map(id => '#app [data-key=\"ret-' + id + '\"] > summary, #app [data-key=\"ret-' + id + '\"] [role=checkbox]'));",
            "assert.deepStrictEqual(sent.map(s => [s.path, s.body]), [['/v1/control/settings', { cloud_retention_checked_providers: ['google', 'claude'] }], ['/v1/control/settings', { cloud_retention_checked_providers: ['google', 'claude', 'openai'] }]]);",
            "ACTS.retdone('google'); await settled(); assert.deepStrictEqual(ids(), ['claude', 'openai']);",
            "answer = () => ({ refuse: 'Not allowed' }); ACTS.retdone('grok'); await settled(); assert.deepStrictEqual(ids(), ['claude', 'openai']); assert.ok(retList().includes('Not allowed'));",
            # Check and fix. The buttons wait while one of them runs.
            "answer = () => ({ body: Object.assign({ ok: true }, C.cloud_retention) }); ACTS.retcheck(); assert.ok(retCheck().includes('Checking\u2026') && / disabled/.test(retCheck()) && /retfix[^>]* disabled>/.test(retList())); await settled();",
            "assert.deepStrictEqual(last(), { path: '/v1/control/retention', body: null, ok: true }); assert.ok(!retList().includes('Not allowed') && need() === 2);",
            "answer = () => ({ refuse: 'Refusing to overwrite corrupt JSON' }); ACTS.retfix('claude'); await settled(); assert.deepStrictEqual([last().path, last().body], ['/v1/control/retention/apply-cli', { provider_id: 'claude' }]); assert.ok(retList().includes('Refusing to overwrite corrupt JSON') && need() === 2);",
            "answer = () => ({ body: { ok: true, applied: [{}], updated_status: fixed } }); ACTS.retfix('claude'); await settled();",
            "assert.ok(/off in 1 local tool\\./.test(said.pop()) && need() === 0 && !/retfix|Refusing/.test(retList()) && !Object.keys(U.busy).length);",
            # An answer without a status never empties the list.
            "answer = () => ({ body: { ok: true, applied: [], updated_status: {} } }); ACTS.retfix('claude'); await settled(); assert.strictEqual(retention().mine.length, 4); assert.strictEqual(said.pop(), 'Nothing to fix');",
        )

    def test_retention_is_read_only_in_a_preview_and_private_in_a_shared_copy(self) -> None:
        self._actions(
            self.demo,
            "for (const html of [setupRows().split('data-step=\"5\"')[1], stage4()]) {",
            " const buttons = html.match(/<button[^>]*data-act=\"ret[^>]*>/g); assert.strictEqual(buttons.length, 6);",
            " for (const b of buttons) assert.ok(/ disabled>/.test(b), b); assert.ok(html.includes('2 settings left') && html.includes('This is an example')); }",
            # The example shows each state: a fix, a passing check, and a provider that is done.
            "assert.ok(/>Fix</.test(retList()) && retList().includes('Auto-checked') && retList().split('<details class=\"ret\"').length === 2);",
            "ACTS.retdone('claude'); ACTS.retcheck(); ACTS.retfix('claude'); await settled(); assert.deepStrictEqual([sent, said], [[], []]); assert.ok(retBadge().includes('2 settings left'));",
        )
        state = {"settings": {"cloud_retention_checked_providers": ["claude"]}, "cloud_retention": self._retention(("claude",)), "nested": {"Cloud_Retention": self._retention()}}
        self.assertEqual(_page_payload(render_dashboard_html([], **self.LIVE, control_state=state))["control_state"], state)
        with tempfile.TemporaryDirectory() as td:
            out = Path(td).resolve() / "export.html"
            export_dashboard_html([], out, control_state=state, control_api_base="/v1/control", control_token="t" * 32)
            public = render_dashboard_html([], live_api_path="/v1/audit/recent", control_api_base="/v1/control", control_state=state)
            for page in (out.read_text(encoding="utf-8"), public):
                shown = _page_payload(page)["control_state"]
                self.assertEqual(shown["settings"]["cloud_retention_checked_providers"], [])
                for status in (shown["cloud_retention"], shown["nested"]["Cloud_Retention"]):
                    self.assertEqual(status["schema_version"], "cloud_retention.v1")
                    self.assertEqual((status["connected_provider_ids"], status["providers"], set(status["summary"].values())), ([], [], {0}))
                self.assertNotIn("local_cli_dir", page)
                self._views(page, "for (const html of [setupRows(), stage4()]) assert.ok(html.includes('A shared copy does not show which AI providers you use.') && !/data-act=\"ret|Nothing to do|settings? left|All set/.test(html));")
        # A demo that starts from a real state shows only the made-up providers.
        self.assertEqual(_page_payload(render_dashboard_html([], control_state=state, is_demo=True))["control_state"]["cloud_retention"], SYNTHETIC_DEMO_CLOUD_RETENTION)

    # ---- Pending edits in stage 5 ----

    @staticmethod
    def _edit(proposal_id: str = "prop_0a1b2c3d", **extra: object) -> dict:
        diff = "--- a/knowledge/example.md\n+++ b/knowledge/example.md\n@@ -1,2 +1,3 @@\n # Example\n-Old <b>line</b>\n+New line\n+Second line\n"
        file = {"project_id": "example-notes", "relpath": "knowledge/example.md", "action": "modified", "status": "ready", "file_mode_octal": "0644", "added_lines": 2, "removed_lines": 1, "has_conflict": False, "conflict_reason": None, "unified_diff": diff}
        return {
            "proposal_id": proposal_id, "project_id": "example-notes", "project_ids": ["example-notes"], "created_at": "2026-12-22T10:00:00Z", "file_count": 1, "files": [file],
            "diff_risk": {"clean": True, "risk_level": "clean", "flag_count": 0, "flags": []}, "ai_reviewed": False, "not_ai_reviewed": True, "review_status": "not_ai_reviewed", "review_summary": None, "spotlight_bullets": [], **extra,
        }

    def _live_page(self) -> str:
        return render_dashboard_html([], **self.LIVE, control_state={"settings": control_center.ControlCenterSettings().to_dict()})

    # Opens a list of edits as the gateway sends it, and finds one card, its buttons and its diff.
    EDITS = (
        "const cards = () => stage5().split(/<div class=\"ed(?= hit\"|\")/).slice(1), opened = () => cards().map(c => c.includes('class=\"diff\"'));"
        "const serve = (...items) => { answer = path => /proposals$/.test(path) ? { body: { configured: true, proposal_count: items.length, proposals: items } } : { body: { mirrors: [] } }; return loadEdits(); };"
        "const posts = () => sent.filter(s => s.body).map(s => [s.path, s.body]);"
    )

    def test_demo_shows_its_pending_edits_and_no_button_works(self) -> None:
        self._actions(
            self.demo,
            self.EDITS,
            "const html = stage5(); assert.ok(html.includes('id=\"proposals\"') && html.includes('<h3 id=\"prop-t\" tabindex=\"-1\">Pending edits</h3><span class=\"lv yellow\">') && html.includes('<b>3 waiting</b>'));",
            "assert.deepStrictEqual([...html.matchAll(/<code>(prop_demo\\d+)<\\/code>/g)].map(m => m[1]), ['prop_demo0001', 'prop_demo0002', 'prop_demo0003']); assert.deepStrictEqual(opened(), [false, false, false]);",
            "for (const id of ['prop_demo0001', 'prop_demo0002', 'prop_demo0003']) ACTS.edit(id); assert.deepStrictEqual(opened(), [true, true, true]);",
            "const [one, two, three] = cards(); assert.ok(one.includes('+Delivery: Tuesday morning') && one.includes('+2 / \u22121') && one.includes('>Clean</span>') && one.includes('Local review clean.'));",
            "assert.ok(two.includes('<b>High risk</b>') && two.includes('src/totals.py:10') && two.includes('<b>Conflict</b>') && two.includes('Your own file changed after the AI got its copy.') && two.includes('Verify rounding matches'));",
            "assert.ok(three.includes('has not reviewed this edit yet'));",
            "for (const c of [one, two, three]) assert.strictEqual((c.match(/data-act=\"(apply|discard)\"[^>]* disabled>/g) || []).length, 2);",
            "assert.ok(stage5().includes('These are examples') && /data-act=\"reload-edits\" disabled>/.test(stage5()));",
            "for (const a of ['apply', 'force', 'discard']) ACTS[a]('prop_demo0001'); ACTS['reload-edits'](); await loadEdits(); await settled(); assert.deepStrictEqual([sent, edits.items.length], [[], 3]);",
        )
        # A shared copy never claims that nothing waits.
        self._views(render_dashboard_html([]), "assert.ok(stage5().includes('Not in this copy') && !stage5().includes('None waiting') && !mapSvg().includes('waiting'));")

    def test_diff_viewer_marks_lines_and_escapes_everything(self) -> None:
        for rule in (r"\.diff \{ max-height: 420px;[^}]*overflow: auto;[^}]*font-family: var\(--mono\);[^}]*white-space: pre;", r"\.diff \.add \{", r"\.diff \.del \{", r"\.diff \.hunk \{ color: var\(--faint\); \}"):
            self.assertRegex(_DASHBOARD_CSS, rule)
        self._views(
            self._live_page(),
            f"const edit = {json.dumps(self._edit())}, file = edit.files[0], lines = f => [...diffBox(f).matchAll(/<span(?: class=\"(\\w+)\")?>(.*?)<\\/span>/g)].slice(0, 20).map(m => [m[1] || '', m[2]]);",
            "assert.deepStrictEqual(lines(file).map(l => l[0]), ['hunk', 'hunk', 'hunk', '', 'del', 'add', 'add']); assert.strictEqual(lines(file)[4][1], '-Old &#60;b&#62;line&#60;/b&#62;'); assert.ok(!diffBox(file).includes('cut off'));",
            # Inside a hunk, a line that starts with `--` or `++` is a real change and not a file header.
            "assert.deepStrictEqual(lines({ unified_diff: '--- a\\n+++ b\\n@@ -1 +1 @@\\n--- x\\n+++ y' }).map(l => l[0]), ['hunk', 'hunk', 'hunk', 'del', 'add']);",
            # The gateway shortens a long diff. The page then says so, because Apply uses the full edit.
            "assert.ok(diffBox(Object.assign({}, file, { added_lines: 90 })).includes('It shows 3 of 91 changed lines'));",
            "assert.ok(diffBox({ unified_diff: '' }).includes('no text diff'));",
            # Marks that turn the reading direction are visible.
            "assert.ok(diffBox({ unified_diff: '+a\\u202eb' }).includes('+a&#60;U+202E&#62;b'));",
            "for (const [action, word] of [['added', 'Added'], ['modified', 'Modified'], ['deleted', 'Deleted'], ['toString', 'Changed']]) assert.ok(fileBlock(Object.assign({}, file, { action })).includes('>' + word + '</span>'), action);",
            "const level = r => risk({ diff_risk: r }).replace(/<[^>]*>/g, ''); assert.deepStrictEqual([level({ risk_level: 'high' }), level({ flags: [{ severity: 'high' }] }), level({ risk_level: 'medium' }), level({ risk_level: 'clean' }), level(null)], ['High risk', 'High risk', 'Medium risk', 'Clean', 'Not scanned']);",
        )

    def test_pending_edits_load_apply_and_discard_through_the_gateway(self) -> None:
        self._actions(
            self._live_page(),
            self.EDITS,
            f"const A = {json.dumps(self._edit())}, B = {json.dumps(self._edit('prop_1a1b2c3d'))};",
            "assert.ok(stage5().includes('<b>Loading</b>')); await serve(); assert.ok(stage5().includes('<b>None waiting</b>') && !mapSvg().includes('data-act=\"proposals\"'));",
            "assert.deepStrictEqual([sent[0].path, sent[0].body], ['/v1/control/proposals', null]);",
            # One edit is open at once. With two, you choose. A name that is not valid never gets a card.
            "await serve(A); assert.deepStrictEqual(opened(), [true]); assert.ok(stage5().includes('<b>1 waiting</b>'));",
            "await serve(A, B, { proposal_id: '../x', files: [] }, null); assert.deepStrictEqual(opened(), [false, false]); ACTS.edit('prop_0a1b2c3d'); assert.deepStrictEqual(opened(), [true, false]);",
            "assert.ok(cards()[0].includes('<button type=\"button\" class=\"btn-agent\" data-act=\"apply\" data-v=\"prop_0a1b2c3d\">Apply</button>') && !cards()[0].includes('Apply anyway'));",
            "assert.ok(/data-act=\"proposals\"[^>]*2 edits waiting.*<circle class=\"dg-y\"[^>]*><\\/circle><text[^>]*>2 edits waiting</.test(mapSvg()));",
            # Apply: busy, one request, a result, and a fresh list of edits and folders.
            "sent.length = 0; answer = path => /apply$/.test(path) ? { body: { ok: true, proposal_deleted: true, applied_files: ['knowledge/example.md'], deleted_files: [], review_result: null, warnings: [] } } : /proposals$/.test(path) ? { body: { proposals: [B] } } : { body: { mirrors: [] } };",
            "ACTS.apply('prop_0a1b2c3d'); ACTS.apply('prop_0a1b2c3d'); ACTS.discard('prop_0a1b2c3d'); assert.ok(cards()[0].includes('Scanning &amp; applying\u2026') && cards()[0].split(' disabled>').length === 3); await settled();",
            "assert.deepStrictEqual(posts(), [['/v1/control/proposals/prop_0a1b2c3d/apply', { force: false }]]); assert.deepStrictEqual(sent.slice(1).map(s => s.path).sort(), ['/v1/control/mirrors', '/v1/control/proposals']);",
            "assert.ok(stage5().includes('Applied 1 file to example-notes.') && cards().length === 1 && !stage5().includes('prop_0a1b2c3d'));",
            # Discard.
            "sent.length = 0; answer = path => /reject$/.test(path) ? { body: { ok: true, deleted: true } } : { body: { proposals: [] } }; ACTS.discard('prop_1a1b2c3d'); assert.ok(cards()[0].includes('Discarding\u2026')); await settled();",
            "assert.deepStrictEqual(posts(), [['/v1/control/proposals/prop_1a1b2c3d/reject', {}]]); assert.ok(stage5().includes('Discarded prop_1a1b2c3d.') && !cards().length && stage5().includes('<b>None waiting</b>'));",
            # A warning of the scan that did not stop the edit is still shown.
            "await serve(A); answer = path => /apply$/.test(path) ? { body: { ok: true, applied_files: ['a'], review_result: { verdict: 'warnings', summary: 'Check the total.' } } } : { body: { proposals: [] } }; ACTS.apply('prop_0a1b2c3d'); await settled(); assert.ok(stage5().includes('Check the total.'));",
            # An error keeps the list and the rest of the page.
            "await serve(A); answer = () => ({ refuse: 'List is not readable', status: 500 }); await loadEdits(); assert.ok(stage5().includes('List is not readable') && cards().length === 1); ACTS.apply('prop_0a1b2c3d'); await settled(); assert.ok(cards()[0].includes('List is not readable') && !cards()[0].includes('Apply anyway')); every();",
            "clearTimeout(doneTimer);",
        )

    def test_an_older_list_never_brings_back_an_edit(self) -> None:
        self._actions(
            self._live_page(),
            self.EDITS,
            f"const A = {json.dumps(self._edit())};",
            "const waits = []; request = path => new Promise(done => waits.push([path, done]));",
            "loadEdits(); loadEdits(); waits[1][1]({ proposals: [] }); waits[0][1]({ proposals: [A] }); await settled(); assert.strictEqual(edits.items.length, 0);",
        )

    def test_a_blocked_edit_shows_why_and_only_then_offers_apply_anyway(self) -> None:
        self._actions(
            self._live_page(),
            self.EDITS,
            f"const A = {json.dumps(self._edit())}, block = data => {{ answer = path => /apply$/.test(path) ? {{ refuse: 'x', status: 409, body: data }} : /proposals$/.test(path) ? {{ body: {{ proposals: [A] }} }} : {{ body: {{ mirrors: [] }} }}; }};",
            # Without a warning there is nothing to overrule.
            "await serve(A); sent.length = 0; ACTS.force('prop_0a1b2c3d'); await settled(); assert.deepStrictEqual(sent, []);",
            "block({ ok: false, blocked_by_review: true, review_result: { verdict: 'blockers', summary: 'Sends <data> out.', findings: [{ severity: 'blocker', path: 'src/a.py', line: 4, summary: 'New upload', suggestion: 'Remove it' }], spotlight_bullets: ['src/a.py:4 looks odd'], not_ai_reviewed: false, error: null }, warnings: ['Review reported blockers'], error: { message: 'blocked', code: 'review_blocked' } });",
            "ACTS.apply('prop_0a1b2c3d'); await settled(); let card = cards()[0];",
            "for (const t of ['role=\"alert\"', 'The safety scan stopped this edit', 'Sends &#60;data&#62; out.', 'New upload', 'Remove it', 'src/a.py:4', 'looks odd', 'Review reported blockers', 'data-act=\"force\" data-v=\"prop_0a1b2c3d\">Apply anyway</button>']) assert.ok(card.includes(t), t);",
            # Conflicts, Sensitive files, and what was applied already.
            "block({ ok: false, applied_files: ['done.md'], conflict_files: ['mine.md'], strict_blocked_files: ['health/plan.md'], warnings: ['Skipped file'], review_result: null, error: { message: 'left', code: 'proposal_conflicts_remaining' } }); ACTS.force('prop_0a1b2c3d'); assert.ok(cards()[0].includes('Applying\u2026')); await settled(); card = cards()[0];",
            "assert.deepStrictEqual(posts().map(p => p[1]), [{ force: false }, { force: true }]);",
            "for (const t of ['not fully applied', '<code>done.md</code>', '<code>mine.md</code>', '<code>health/plan.md</code>', 'Sensitive files stay blocked', 'Skipped file', 'Apply anyway']) assert.ok(card.includes(t), t);",
            # An error without details shows its own text.
            "block({ error: { message: 'Folder is not onboarded', code: 'proposal_apply_conflict' } }); ACTS.apply('prop_0a1b2c3d'); await settled(); assert.ok(cards()[0].includes('Folder is not onboarded'));",
            # A new version of the edit was never checked, so the old warning and its button go away.
            "A.created_at = '2026-12-22T11:00:00Z'; await loadEdits(); assert.ok(!cards()[0].includes('Apply anyway'));",
            # Someone else applied it.
            "answer = path => /apply$/.test(path) ? { refuse: 'x', status: 404, body: { error: { message: 'gone', code: 'proposal_not_found' } } } : { body: { proposals: [] } }; ACTS.apply('prop_0a1b2c3d'); await settled(); assert.ok(stage5().includes('prop_0a1b2c3d does not wait here anymore') && !cards().length); clearTimeout(doneTimer);",
        )

    def test_edit_links_open_stage_five_and_only_accept_a_valid_name(self) -> None:
        self._actions(
            self._live_page(),
            self.EDITS,
            f"const A = {json.dumps(self._edit())}, B = {json.dumps(self._edit('prop_1a1b2c3d'))};",
            "const did = [], node = name => ({ focus: () => did.push('focus ' + name), scrollIntoView: o => did.push(name + ' ' + o.block) }), nodes = { 'prop-t': node('title'), proposals: node('part') };",
            "document.getElementById = id => nodes[id]; document.querySelectorAll = sel => sel === '#proposals .ed' ? [node('card 0'), node('card 1')] : []; globalThis.window = { matchMedia: () => ({ matches: true }) }; globalThis.location = { hash: '' };",
            "for (const [hash, want] of [['#proposals', '*'], ['#proposals/prop_0a1b2c3d', 'prop_0a1b2c3d'], ['#proposals/', ''], ['#proposals/x', ''], ['#proposals/prop_', ''], ['#proposals/prop_' + 'a'.repeat(65), ''], ['#proposals/prop_a\"><img>', ''], ['#proposals/prop_a/b', ''], ['#proposalsx', ''], ['#setup', '']]) { location.hash = hash; assert.strictEqual(editLink(), want, hash); }",
            "await serve(A, B); U.tab = 'activity'; showEdits('*'); assert.ok(U.tab === 'config' && U.spy === 5); assert.deepStrictEqual(did.splice(0), ['focus title', 'part start']); assert.deepStrictEqual(opened(), [true, false]);",
            "showEdits('prop_1a1b2c3d'); assert.deepStrictEqual(did.splice(0), ['focus title', 'card 1 start']); assert.deepStrictEqual(opened(), [false, true]); assert.ok(cards()[1].startsWith(' hit\"') && !cards()[0].startsWith(' hit'));",
            # You can close it, and the same link opens it again. The map goes to the first edit.
            "ACTS.edit('prop_1a1b2c3d'); assert.deepStrictEqual(opened(), [false, false]); showEdits('prop_1a1b2c3d'); assert.deepStrictEqual(opened(), [false, true]); ACTS.proposals(null, '', null, { preventDefault: () => did.push('prevent') }); assert.ok(did.includes('prevent')); assert.deepStrictEqual(opened(), [true, false]);",
            "showEdits('prop_9a1b2c3d'); assert.ok(stage5().includes('<code>prop_9a1b2c3d</code> does not wait here anymore'));",
            # A link closes the setup dialog first.
            "let closed = 0; closeSetup = () => { closed += 1; U.modal = false; }; U.modal = true; showEdits('*'); assert.strictEqual(closed, 1); clearTimeout(pinTimer);",
        )
        listeners = _js_block("// ---- Listeners", "// ---- Start ----")
        self.assertRegex(listeners, r'addEventListener\("hashchange", function \(\) \{[^\n]*openEditLink\(\);')
        start = _DASHBOARD_JS[_DASHBOARD_JS.index("  // ---- Start ----"):]
        self.assertIn('if (editLink()) showEdits(editLink(), "auto");', start)
        self.assertIn("loadEdits().then(editsAgain);", start)
        self.assertIn("loadEdits();", _js_block("function refresh() {", "\n  }\n"))
        # The address is only compared or matched, never used as markup or as a selector.
        for line in _DASHBOARD_JS.splitlines():
            if "location.hash" in line:
                self.assertRegex(line, r'location\.hash === "#[a-z]+"|\.exec\(location\.hash\)')

    # ---- Gateway, safety and data ----

    def test_one_request_function_sends_the_token_every_time(self) -> None:
        self.assertEqual(_DASHBOARD_JS.count("fetch("), 1)
        for other in ("XMLHttpRequest", "sendBeacon", "EventSource", "WebSocket", "setInterval", "importScripts"):
            self.assertNotIn(other, _DASHBOARD_JS)
        request = _js_block("function request(path, body) {", "\n  }\n") + "\n}"
        self._node(
            "var TOKEN = 'tok', U = {}, seen = [], next;",
            _js_block("function obj(x)", "\n"),
            "var fetch = (path, opts) => { seen.push([path, opts]); return Promise.resolve(next); };",
            "const answer = (status, data) => ({ ok: status < 400, status, json: () => data === undefined ? Promise.reject(new Error('no json')) : Promise.resolve(data) });",
            request,
            "(async () => {",
            "next = answer(200, { a: 1 }); assert.deepStrictEqual(await request('/v1/control/mirrors'), { a: 1 });",
            "assert.deepStrictEqual(seen[0][1].headers, { 'X-Privacy-Control-Token': 'tok' }); assert.strictEqual(seen[0][1].method, 'GET');",
            # 202 is a success too: the work goes on in the background.
            "next = answer(202, { ok: true }); assert.deepStrictEqual(await request('/x', {}), { ok: true, accepted: true }); seen.pop(); next = answer(200, {});",
            "await request('/v1/control/settings', { lockdown: true });",
            "assert.deepStrictEqual(seen[1][1].headers, { 'X-Privacy-Control-Token': 'tok', 'Content-Type': 'application/json' }); assert.strictEqual(seen[1][1].body, '{\"lockdown\":true}');",
            "next = answer(400, { error: { message: 'Bad value', code: 'invalid' } }); await assert.rejects(request('/x', {}), { message: 'Bad value', code: 'invalid' });",
            "next = answer(409, { error: 'already_running' }); await assert.rejects(request('/x', {}), { message: 'already_running' }); assert.ok(!U.notice);",
            "next = answer(403, { error: { message: 'Not this folder', code: 'mirror_security_error' } }); await assert.rejects(request('/x', {}), { message: 'Not this folder' }); assert.ok(!U.notice);",
            "next = answer(403, { error: { message: 'Bad token', code: 'invalid_control_token' } }); await assert.rejects(request('/x', {})); assert.ok(/Reload/.test(U.notice));",
            "next = answer(500, undefined); await assert.rejects(request('/x'), /error 500/);",
            "})().catch(e => { console.error(e); process.exit(1); });",
        )

    def test_a_preview_never_calls_the_gateway(self) -> None:
        self.assertIn("var LIVE = Boolean(TOKEN && D.control_api_base);", _DASHBOARD_JS)
        # Each call is behind LIVE: in the same statement, or because the function stops first.
        for name in ("loadFolders", "loadActivity", "loadEdits", "loadHealth", "refresh", "checkDesktop"):
            body = _js_block(f"function {name}() {{", "\n  }\n")
            self.assertLess(body.index("if (!LIVE)"), body.index("request("), name)
        files = _js_block("function loadFiles(", "\n  }\n")
        self.assertLess(files.index("render(); return;\n    }"), files.index("request("))
        send = _js_block("function sendEdit(", "\n  }\n")
        self.assertLess(send.index("if (!LIVE || "), send.index("request("))
        rest = _DASHBOARD_JS
        for name in ("function loadEdits() {", "function sendEdit(", "function request(path, body) {", "function loadFolders() {", "function loadActivity() {", "function loadHealth() {", "function refresh() {", "function checkDesktop() {", "function loadFiles("):
            rest = rest.replace(_js_block(name, "\n  }\n"), "")
        for line in rest.splitlines():
            if "request(" in line and not line.strip().startswith("//"):
                self.assertRegex(line, r"\bLIVE\b", line.strip()[:120])

    def test_script_has_one_audited_markup_sink_and_no_inline_handlers(self) -> None:
        self.assertEqual(re.findall(r"\S+\.innerHTML = \w+;", _DASHBOARD_JS), ["box.innerHTML = markup;"])
        self.assertEqual(_DASHBOARD_JS.count("innerHTML"), 1)
        for sink in ("outerHTML", "insertAdjacentHTML", "document.write", "DOMParser", "createContextualFragment", "srcdoc", "eval(", "new Function"):
            self.assertNotIn(sink, _DASHBOARD_JS)
        markup = self.demo.replace(_DASHBOARD_JS, "")
        self.assertNotRegex(markup, r"<[^>]*\son[a-z]+\s*=")
        self.assertNotRegex(_DASHBOARD_JS, r"\son(?:click|change|input|submit|load|error|key\w+|focus|blur|toggle)\s*=")
        self.assertNotIn("javascript:", self.demo)
        self.assertEqual(self.demo.count("<script"), 2)

    def test_hostile_values_never_become_markup(self) -> None:
        bad = '"><img src=x onerror=alert(1)>\'`**&'
        settings = control_center.ControlCenterSettings().to_dict()
        for key, value in settings.items():
            settings[key] = [bad] if isinstance(value, (list, tuple)) else bad if isinstance(value, str) else value
        state = {
            "settings": {**settings, "private_files_mode": "tee_or_zdr"},
            "model_health": {k: {"status": bad, "models": [bad, "holo" + bad]} for k in ("local_chat", "local_vision")},
            "capabilities": {
                "browser_driver": {"available": False, "name": bad, "install_command": bad}, "desktop_driver": {"grant_target_name": bad},
                "gliner_learner": {"installed": True, "last_run_at": bad, "learned_count": bad, "can_run_now": True},
                "pseudonym_security": {"encryption_available": True, "keystore_backend": bad},
            },
            "cloud_retention": {
                "providers": [
                    {
                        "id": bad + str(n), "name": bad, "connected": n < 3, "impact_level": level, "default_retention_summary": bad, "recommended_summary": bad,
                        "links": [{"label": bad, "url": "https://example.com/" + bad}, {"label": bad, "url": "https://example.com/ok"}, bad, None],
                        "steps": [bad, "Open https://example.com/" + bad, None, 7], "proxy_auto_enforced": [bad, None],
                        "cli_check": {"supported": True, "status": status, "can_auto_fix": True, "summary": bad, "config_display": bad},
                    }
                    for n, (level, status) in enumerate((("high", "needs_fix"), (bad, bad), ("toString", "verified"), ("low", "invalid_config")))
                ] + [
                    {"id": pid, "name": bad, "connected": True, "links": [{"label": bad, "url": "https://example.com/" + bad}] * 3, "proxy_auto_enforced": [bad], "cli_check": {"supported": True, "status": bad, "summary": bad}}
                    for pid in ("claude", "openai", "toString")
                ] + [None, bad, {"id": 7}],
                "summary": {"cli_needs_fix_count": bad},
            },
        }
        self._views(
            render_dashboard_html([], control_state=state, **self.LIVE),
            f"const bad = {json.dumps(bad)};",
            "const flag = { severity: bad, code: bad, title: bad, detail: bad, snippet: bad, path: bad, line: bad }, said = { status: bad, verdict: bad, summary: bad, error: bad, findings: [{ severity: 'blocker', path: bad, summary: bad, suggestion: bad, line: 3 }, null, bad], spotlight_bullets: [bad, null] };",
            "edits.items = [{ proposal_id: 'prop_0badbeef', project_ids: [bad], created_at: bad, files: [{ relpath: bad, action: bad, added_lines: bad, has_conflict: true, conflict_reason: bad, unified_diff: '--- a/' + bad + '\\n+++ b/' + bad + '\\n@@ ' + bad + '\\n+' + bad + '\\n-' + bad + '\\n ' + bad }, null, bad], diff_risk: { risk_level: bad, flags: [flag, null, bad] }, ai_reviewed: true, review_summary: said, spotlight_bullets: [bad] }];",
            "edits.state = 'error'; edits.error = bad; edits.want = 'prop_' + bad; edits.done = { text: bad, more: [bad] }; edits.blocks.prop_0badbeef = { sig: bad, text: bad, data: { blocked_by_review: true, review_result: said, conflict_files: [bad], strict_blocked_files: [bad], applied_files: [bad], deleted_files: [bad], warnings: [bad] } }; U.errors['edit:prop_0badbeef'] = bad;",
            "folders = { state: 'error', error: bad, items: [{ project_id: bad, tracked_files: bad, strict_excluded_count: 1, strict_excluded_files: [bad], strict_reasons: { [bad]: bad }, last_sync_at: bad }] };",
            "for (const [n, state] of ['syncing', 'error', bad].entries()) folders.items.push({ project_id: bad + n, sync_progress: { schema_version: bad, state, phase: bad, processed_files: bad, total_files: n ? bad : 7, percent: bad, started_at: bad, updated_at: bad, elapsed_s: bad, error_code: bad } });",
            "files[bad] = { show: 'all', q: bad, state: 'ready', files: [{ path: bad + '2', is_sensitive: true, reason: bad }] };",
            "feed = { state: 'error', error: bad, threads: [{ thread_key: bad, label: bad, last_at: bad, products: [bad], permanently_removed: { [bad]: 2 }, thread_url: 'https://example.com/' + bad, tool_calls: [{ tool_name: bad, blocked: true, kept_local_summary: bad }], events: [{ hidden_items: [{ label: bad, placeholder: bad, action: bad }] }] }] };",
            "for (const k of ['folder', 'gliner', 'encrypt', 'endpoints', 'selftest', 'doctor', 'bug', 'tee', 'local_chat', 'local_vision', 'custom_strip_terms', 'retention', 'folder:' + bad]) U.errors[k] = bad;",
            "U.bug = { markdown: bad, url: 'https://example.com/' + bad }; diags.doctor = { passed: bad, failed: 1, checks: [{ status: bad, summary: bad }] };",
            "let n = 0; for (const g of ['', 'chat|s2', 'tee|setup', 'vision|s3-image', 'browser|s3-browser', 'perm|s3-desktop', 'newmean|s1', 'chat|adv']) for (const a of ['', 'dash', 'modal']) {",
            " U.guide = g; U.adding = a; U.tools = true; const html = every(); n += 1;",
            " assert.ok(!/<img/i.test(html), g + ': ' + (/.{80}<img.{20}/is.exec(html) || [''])[0]);",
            " for (const tag of html.match(/<[a-z][^>]*>/gi)) assert.ok(!/\\son\\w+=/i.test(tag.replace(/\"[^\"]*\"/g, '')), tag); }",
            "assert.strictEqual(n, 24); assert.ok(stage5().includes('class=\"diff\"') && stage5().includes('Apply anyway'));",
            "delete edits.blocks.prop_0badbeef; edits.state = 'ready'; assert.ok(!/<img/i.test(stage5()) && stage5().includes('Local AI review'));",
        )

    def test_every_view_renders_without_optional_data(self) -> None:
        pages = {
            "demo": self.demo,
            "empty": render_dashboard_html([]),
            "live": render_dashboard_html([], **self.LIVE, control_state={"settings": control_center.ControlCenterSettings().to_dict()}),
            "older": render_dashboard_html([], control_state={"settings": {"posture": "balanced"}}),
            "odd": render_dashboard_html([], **self.LIVE, control_state={"settings": {"custom_strip_terms": None, "tee_provider": "toString"}, "capabilities": [], "model_health": None}),
        }
        for name, page in pages.items():
            with self.subTest(page=name):
                self._views(page, "every(); C.settings.lockdown = true; every();")
        self.assertEqual(_page_payload(pages["older"])["control_state"]["settings"], {"posture": "balanced"})

    def test_every_action_form_and_element_exists(self) -> None:
        handled = set(re.findall(r'^    "?([a-z-]+)"?: (?:function|open)', _js_block("var ACTS = {", "  // ---- Forms ----"), re.M)) | {"close", "no", "filter"}
        used = {n.split(":")[0] for n in re.findall(r'\bact\((?:\w+ \? )?"([a-z][a-z-]*:?)', _DASHBOARD_JS)} | set(re.findall(r'data-act="([a-z]+)"', self.demo))
        used |= {"det", "set", "num", "show", "file", "agent", "provider", "scan"}  # through `seg`
        self.assertEqual(used - handled, set())
        self.assertEqual(handled - used, {"flip", "unflip", "lock"} - used)
        forms = set(re.findall(r'data-form="([a-z]+)', _DASHBOARD_JS))
        self.assertEqual(forms, set(re.findall(r"^    ([a-z]+): function \(f", _js_block("var FORMS = {", "\n  };"), re.M)))
        built = set(re.findall(r'id="([a-z][a-z-]*)"', self.demo))
        for name in set(re.findall(r'(?:byId|draw)\("([a-z-]+)"[,)]', _DASHBOARD_JS)):
            self.assertIn(name, built, name)

    def test_page_text_never_counts_bytes(self) -> None:
        counts = [f"0 {kind} {verb}" for kind in ("bytes", "cloud bytes") for verb in ("left", "out", "sent")] + ["0 cloud" + " bytes"]
        entries = build_synthetic_demo_entries()
        event = {"event_id": "e1", "timestamp": "2026-12-22T10:00:00Z", "summary": "", "kept_local_summary": "", "tool_name": "read_image"}
        source = (REPO_ROOT / "gateway/core/dashboard.py").read_text(encoding="utf-8")
        for phrase in counts:
            self.assertNotIn(phrase, source)
            told = [{**entries[0], "leaves_machine_summary": f"{phrase} this machine."}]
            for page in (
                self.demo,
                render_dashboard_html(told, **self.LIVE, shield_events=[{**event, "summary": phrase, "kept_local_summary": phrase}]),
                render_dashboard_html(told, control_state={"settings": {}, "note": phrase}),
            ):
                self.assertNotIn(phrase, page)
        # The ledger itself writes such a line for a request that stayed here. The live feed says it in words too.
        self._node(_js_block("function plain(text)", "\n"), f"for (const p of {json.dumps(counts)}) assert.strictEqual(plain(p), 'Nothing left');", "const some = '10 ' + 'bytes left'; assert.strictEqual(plain(some), some);")

    def test_real_shield_values_reach_only_the_live_page(self) -> None:
        real = [
            {
                "event_id": "e1",
                "timestamp": "2026-12-22T10:00:00Z",
                "product": "sandbox",
                "summary": "Synthetic question",
                "bytes_outbound": 12,
                "hidden_items": [
                    {"label": "PERSON", "original": "</script>Casey Sample", "placeholder": "[PERSON_1]", "action": "masked"},
                    "not-an-item",
                ],
            },
            "not-an-event",
        ]
        state = {"settings": {}, "shield_events": real}
        live = render_dashboard_html(
            [], live_api_path="/v1/audit/recent", control_api_base="/v1/control", control_token="t" * 32, control_state=state
        )
        payload = _page_payload(live)
        self.assertEqual(len(payload["shield_events"]), 1)
        self.assertEqual(payload["shield_events"][0]["hidden_items"][0]["original"], "</script>Casey Sample")
        self.assertNotIn("</script>Casey", live)
        self.assertNotIn("shield_events", payload["control_state"])
        self.assertIn("shield_events", state)

        for snapshot in (
            render_dashboard_html([], control_state=state),
            render_dashboard_html([], shield_events=real),
            render_dashboard_html([], control_state=state, is_demo=True),
        ):
            self.assertNotIn("Casey Sample", snapshot)
        self.assertIsNone(_page_payload(render_dashboard_html([]))["shield_events"])

        with tempfile.TemporaryDirectory() as td:
            out = Path(td).resolve() / "export.html"
            export_dashboard_html(
                [], out, control_state=state, control_api_base="/v1/control", control_token="t" * 32
            )
            self.assertNotIn("Casey Sample", out.read_text(encoding="utf-8"))

    def test_thread_link_of_a_shield_event_must_be_safe(self) -> None:
        def shown(url: object) -> dict:
            page = render_dashboard_html([], **self.LIVE, control_state={"settings": {}}, shield_events=[{"event_id": "e1", "thread_url": url}])
            return _page_payload(page)["shield_events"][0]

        for good in ("https://chat.example.com/t/1", "http://127.0.0.1:3000/t/1", "t3-thread://env/thread-1"):
            self.assertEqual(shown(good)["thread_url"], good)
        for bad in ("javascript:alert(1)", "data:text/html,x", "/local", "https://a b", "https://x\n", "https://" + "a" * 600, None, 7,
                    "https://user:pw@example.com", "t3-thread://user@env/id", 'https://example.com/"x', "https://example.com/'x", "https://example.com/<b", "https://example.com/>", "https://example.com/\x85", "https://example.com/\x9f"):
            self.assertNotIn("thread_url", shown(bad))

    def test_demo_lists_are_made_up_and_only_in_the_demo(self) -> None:
        payload = _page_payload(self.demo)
        self.assertEqual(payload["shield_events"], build_synthetic_shield_events())
        lists = payload["demo_lists"]
        self.assertTrue(all(m["project_id"].startswith("demo-") for m in lists["mirrors"]))
        self.assertTrue(all(p["proposal_id"].startswith("prop_demo") for p in lists["proposals"]))
        # `tracked_files` counts the masked files only, the same as in the live gateway.
        for mirror in lists["mirrors"]:
            self.assertEqual(mirror["tracked_files"] + mirror["strict_excluded_count"], len(lists["files"][mirror["project_id"]]))
        self.assertNotIn("demo_lists", _page_payload(render_dashboard_html([])))
        self.assertNotIn("demo_lists", _page_payload(render_dashboard_html([], **self.LIVE, is_demo=True)))

    def test_demo_capabilities_are_honest_about_trust(self) -> None:
        caps = _page_payload(self.demo)["control_state"]["capabilities"]
        self.assertEqual(SYNTHETIC_DEMO_CAPABILITIES["recommended_tee_model"], "gemma4-31b")
        self.assertEqual(caps["recommended_tee_model"], "gemma4-31b")
        self.assertEqual(caps["tee_provider"], "tinfoil")
        self.assertEqual(caps["tee_trust_level"], "verified_e2ee_proxy")
        self.assertTrue(caps["tee_verified"])
        self.assertGreaterEqual(len(caps["tee_models"]), 5)
        self.assertEqual(caps["tee_models"][0]["id"], "google/gemma-4-31b-it:tee")
        self.assertFalse(caps["tee_models"][0]["tee_verified"])
        self.assertEqual(caps["tee_models"][0]["tee_trust_level"], "provider_declared_tee")
        self.assertEqual(set(caps["ner_backends"]), {"stdlib", "newmean_pii", "gliner"})

    def test_shared_copies_hold_no_live_folders_or_edits(self) -> None:
        state = {
            "settings": {"posture": "balanced"},
            "mirrors": [{"project_id": "private-repo-beta", "strict_groups": {"health": ["health/private-beta.md"]}}],
            "strict_groups": {"tax_payroll": ["tax/private-beta.md"]},
            "proposals": [{"proposal_id": "prop_0badbeta", "files": [{"unified_diff": "+private-beta-line"}]}],
            "nested": {
                "Proposal_Reviews": {"prop_0badbeta": {"summary": "private-beta-summary"}},
                "activity": {"threads": [{"thread_key": "private-beta-thread", "label": "private-beta question"}]},
            },
            "threads": [{"thread_key": "private-beta-thread", "events": [{"hidden_items": [{"original": "private-beta"}]}]}],
            "detail": {"thread_key": "private-beta-key", "originals": ["private-beta"], "source_path": "/private-beta"},
            "csrf_token": "private-beta-token",
            "demo_lists": {"notes": {"a.md": "private-beta"}},
        }
        pages = [render_dashboard_html([], control_state=state), render_dashboard_html([], control_state=state, is_demo=True)]
        with tempfile.TemporaryDirectory() as td:
            out = Path(td).resolve() / "export.html"
            export_dashboard_html([], out, control_state=state, control_api_base="/v1/control", control_token="t" * 32)
            pages.append(out.read_text(encoding="utf-8"))
        for page in pages:
            for private in ("private-repo-beta", "private-beta", "0badbeta"):
                self.assertNotIn(private, page)

    def test_shared_copies_hide_addresses_of_your_own_network(self) -> None:
        for kept in ("http://127.0.0.1:8080", "http://127.8.9.1/v1", "https://localhost:1234/v1", "http://LOCALHOST", "http://[::1]:11434/v1", "http://[::ffff:127.0.0.1]:1"):
            self.assertTrue(_is_loopback_url(kept), kept)
        private = (
            "http://100.64.99.88:11434", "http://[fd7a:115c:a1e0::1]:8080", "https://node.example-net.ts.net/v1", "http://studio.local:1234",
            "http://10.1.2.3", "http://172.16.0.9:1", "http://192.168.1.50:8888/search", "http://[::ffff:192.168.1.50]", "https://search.example.com", "http://169.254.1.1",
        )
        odd = (
            "http://localhost.example.com", "http://127.0.0.1.example.com", "http://127.0.0.1@studio.example", "http://me:pw@127.0.0.1", "http://127.0.0.1:99999", "http://127.0.0.1/?key=abc",
            "http://127.0.0.1/#abc", "http://127.0.0.1\\@studio.example", "//127.0.0.1", "127.0.0.1:80", "studio.local:80", "ftp://127.0.0.1", "http://", "http://[::1", "http://127.0.0.1/\n",
        )
        for hidden in (*private, *odd):
            self.assertFalse(_is_loopback_url(hidden), hidden)

        fields = ("local_chat_url", "local_vision_url", "tee_proxy_url", "searxng_url", "endpoint_url")
        with tempfile.TemporaryDirectory() as td:
            out = Path(td).resolve() / "export.html"
            for address in private:
                state = {
                    "settings": {**dict.fromkeys(fields, address), "local_chat_model": "my-model"},
                    "tee_proxy_url": address,
                    "model_health": {"local_chat": {"url": address, "status": "offline"}},
                    "recommendations": [{"detail": f"Now: Local AI ({address}) is offline. Start {address}."}],
                    "capabilities": {"local_models": {"chat_url": address, "vision_url": address}, "model_roles": [{"endpoint_url": address, "tee_proxy_url": address}]},
                }
                export_dashboard_html([], out, control_state=state)
                for page in (out.read_text(encoding="utf-8"), render_dashboard_html([], control_state=state), render_dashboard_html([], control_state=state, is_demo=True)):
                    shown = _page_payload(page)["control_state"]
                    self.assertNotIn(address.split("://")[1], json.dumps(shown))
                    self.assertEqual([shown["settings"][f] for f in fields], [""] * len(fields))
                    self.assertEqual(shown["settings"]["local_chat_model"], "my-model")
                    self.assertEqual(shown["recommendations"][0]["detail"], "Now: Local AI (hidden address) is offline. Start hidden address.")
                # Your own live page still shows the real address, because you edit it there.
                self.assertEqual(_page_payload(render_dashboard_html([], **self.LIVE, control_state=state))["control_state"], state)

        local = {"settings": dict.fromkeys(fields, "http://127.0.0.1:8080/v1"), "note": "Runs on http://127.0.0.1:8080/v1 (or http://[::1]:1234)."}
        self.assertEqual(_sanitize_exported_control_state(local), local)

    def test_published_demo_page_is_current(self) -> None:
        # Live rendered demo HTML enforces strict SHA-256 CSP parity directly without a checked-in duplicate.
        page = render_dashboard_html(build_synthetic_demo_entries(), is_demo=True)
        self.assertIn(html.escape(dashboard_csp_header(), quote=True), page)
        self.assertIn(f"<script>{_DASHBOARD_JS}</script>", page)
        self.assertFalse((REPO_ROOT / "docs" / "dashboard.html").exists())

    def test_v22_live_tool_events_keep_counts_only_and_shared_copies_drop_them(self) -> None:
        event = {
            "event_id": "e1", "timestamp": "2026-12-22T10:00:00Z", "product": "safe_tool", "tool_name": "read_image", "status": "ok",
            "kept_local_summary": "Read image locally on-device (0 raw pixels sent)", "hidden_counts": {"PERSON": 2, "EMAIL": "bad"},
            "blocked": False, "model_used": "local-vision", "unknown_field": "private-gamma", "bytes_outbound": 0,
        }
        live = render_dashboard_html(
            [], live_api_path="/v1/audit/recent", control_api_base="/v1/control", control_token="t" * 32, control_state={"settings": {}}, shield_events=[event]
        )
        shown = _page_payload(live)["shield_events"][0]
        self.assertEqual((shown["tool_name"], shown["hidden_counts"]), ("read_image", {"PERSON": 2, "EMAIL": 0}))
        self.assertNotIn("private-gamma", live)
        self.assertNotIn("tool_calls", _sanitize_exported_control_state({"settings": {}, "tool_calls": [event]}))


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

    def test_public_link_never_shows_addresses_of_your_own_network(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = ProxyConfig(host="127.0.0.1", port=0, audit_ledger_path=Path(td) / "audit.v2.jsonl", control_settings_path=Path(td) / "control-center.json")
            srv = PrivacyProxyServer(cfg)
            srv.start()
            try:
                address = "http://100.64.99.88"
                patch = {"local_chat_url": f"{address}:11434", "local_vision_url": f"{address}:1234", "tee_proxy_url": f"{address}:3301/v1", "searxng_url": f"{address}:8888"}
                st, _, _ = _http_call(srv, "POST", "/v1/control/config", headers={"X-Privacy-Control-Token": srv.control_token}, body=json.dumps(patch).encode("utf-8"))
                self.assertEqual(st, 200)
                srv._state.last_model_health = {"local_chat": {"url": f"{address}:11434", "status": "offline", "models": []}}
                for path in ("/", "/dashboard"):
                    st, _, own = _http_call(srv, "GET", path)
                    self.assertEqual((st, _page_payload(own.decode("utf-8"))["control_state"]["settings"]["local_chat_url"]), (200, patch["local_chat_url"]))
                    for headers in ({"Tailscale-Funnel-Request": "?1"}, {"X-Forwarded-For": "203.0.113.5"}):
                        st, _, public = _http_call(srv, "GET", path, headers=headers)
                        self.assertEqual(st, 200)
                        self.assertNotIn("100.64.99.88", public.decode("utf-8"))
                        self.assertNotIn(".ts.net", json.dumps(_page_payload(public.decode("utf-8"))))
            finally:
                srv.shutdown()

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
        stdlib_names = set(sys.stdlib_module_names)
        for fname in ("dashboard.py", "control_center.py"):
            mod_path = REPO_ROOT / "gateway" / "core" / fname
            src = mod_path.read_text(encoding="utf-8")
            self.assertIsNone(_HOME_PATH_RE.search(src))
            self.assertIsNone(re.search(r"\.tail[a-f0-9]+\.ts\.net", src, re.IGNORECASE))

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


class PrivacyControlCenterTests(unittest.TestCase):
    def test_control_center_csrf_origin_safety_floor_sandbox_ab_and_recs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ledger_path = root / "audit.v2.jsonl"
            ctrl_path = root / "control-center.json"
            cfg = ProxyConfig(
                host="127.0.0.1",
                port=0,
                audit_ledger_path=ledger_path,
                control_settings_path=ctrl_path,
            )
            srv = PrivacyProxyServer(cfg)
            srv.start()
            try:
                tok = srv.control_token
                origin = f"http://{srv.host}:{srv.port}"
                good_hdrs = {
                    "Origin": origin,
                    "X-Privacy-Control-Token": tok,
                }

                st, _, body = _http_call(srv, "GET", "/v1/control/state")
                self.assertEqual(st, 200)
                state_data = json.loads(body.decode("utf-8"))
                self.assertEqual(state_data["settings"]["default_engine"], "frontier_masked")
                self.assertEqual(state_data["settings"]["private_files_mode"], "local_only")
                self.assertTrue(state_data["settings"]["mask_third_party_details"])
                self.assertIn("SECRET", state_data["hard_locked_entities"])
                self.assertGreaterEqual(len(state_data["locked_invariants"]), 4)

                patch_bytes = json.dumps({"custom_strip_terms": ["Project Falcon"]}).encode("utf-8")
                st_no_tok, _, _ = _http_call(srv, "POST", "/v1/control/config", body=patch_bytes)
                self.assertEqual(st_no_tok, 403)

                st_bad_tok, _, _ = _http_call(
                    srv, "POST", "/v1/control/config",
                    headers={"X-Privacy-Control-Token": "wrong-token"},
                    body=patch_bytes,
                )
                self.assertEqual(st_bad_tok, 403)

                st_bad_origin, _, _ = _http_call(
                    srv, "POST", "/v1/control/config",
                    headers={"Origin": "https://evil.example", "X-Privacy-Control-Token": tok},
                    body=patch_bytes,
                )
                self.assertEqual(st_bad_origin, 403)

                st_cross_site, _, _ = _http_call(
                    srv, "POST", "/v1/control/config",
                    headers={"Sec-Fetch-Site": "cross-site", "X-Privacy-Control-Token": tok},
                    body=patch_bytes,
                )
                self.assertEqual(st_cross_site, 403)

                for locked_cat in ("SECRET", "IBAN", "NATIONAL_ID", "CARD", "LOCAL_PATH"):
                    bad_floor = json.dumps({"entity_policies": {locked_cat: "allow"}}).encode("utf-8")
                    st_fl, _, _ = _http_call(
                        srv, "POST", "/v1/control/config", headers=good_hdrs, body=bad_floor
                    )
                    self.assertEqual(st_fl, 400, f"Safety floor allowed weakening {locked_cat}")

                for bad_unsafe in (
                    {"sandbox_edit_approval": "auto_apply"},
                    {"sandbox_git_mode": "auto_commit"},
                    {"sandbox_git_mode": "auto_commit_and_push"},
                    {"image_policy_mode": "balanced"},
                    {"image_policy_mode": "permissive"},
                    {"private_files_mode": "allow_masked"},
                ):
                    st_u, _, _ = _http_call(
                        srv, "POST", "/v1/control/config",
                        headers=good_hdrs,
                        body=json.dumps(bad_unsafe).encode("utf-8"),
                    )
                    self.assertEqual(st_u, 400, f"Unsafe setting {bad_unsafe} must fail with 400")

                bad_url = json.dumps({"local_chat_url": "https://public.evil.example/v1"}).encode("utf-8")
                st_ssrf, _, _ = _http_call(
                    srv, "POST", "/v1/control/config", headers=good_hdrs, body=bad_url
                )
                self.assertEqual(st_ssrf, 400)

                valid_patch = json.dumps({
                    "default_engine": "tee_or_zdr",
                    "private_files_mode": "tee_or_zdr",
                    "custom_strip_terms": ["KestrelNine", "Northstar"],
                    "extra_system_prompt": "Keep health and legal notes strictly local.",
                    "sandbox_max_turns": 6,
                }).encode("utf-8")
                st_ok, _, body_ok = _http_call(
                    srv, "POST", "/v1/control/config", headers=good_hdrs, body=valid_patch
                )
                self.assertEqual(st_ok, 200)
                saved = json.loads(body_ok.decode("utf-8"))
                self.assertEqual(saved["settings"]["default_engine"], "tee_or_zdr")
                self.assertEqual(saved["settings"]["private_files_mode"], "tee_or_zdr")
                self.assertEqual(saved["settings"]["sandbox_max_turns"], 6)
                self.assertIn("KestrelNine", saved["settings"]["custom_strip_terms"])
                self.assertTrue(ctrl_path.exists())
                self.assertEqual(stat.S_IMODE(os.lstat(ctrl_path).st_mode), 0o600)

                sb_req = json.dumps({
                    "text": (
                        "Elena Lindqvist (elena@clinic.example) wired EUR 4500 to IBAN "
                        "NL91ABNA0417164300 for KestrelNine using key sk-proj-syntheticKey1234567890abcd."
                    ),
                    "preset": "safe-frontier",
                }).encode("utf-8")
                st_sb, _, body_sb = _http_call(
                    srv, "POST", "/v1/control/sandbox", headers=good_hdrs, body=sb_req
                )
                self.assertEqual(st_sb, 200)
                sb = json.loads(body_sb.decode("utf-8"))
                self.assertTrue(sb["local_only_simulation"])
                self.assertNotIn("NL91ABNA0417164300", sb["airlock_masked_text"])
                self.assertNotIn("sk-proj-syntheticKey1234567890abcd", sb["airlock_masked_text"])
                self.assertNotIn("KestrelNine", sb["airlock_masked_text"])
                self.assertNotIn("elena@clinic.example", sb["airlock_masked_text"])
                self.assertGreaterEqual(sb["custom_strip_hits"], 1)
                self.assertIn("IBAN", sb["permanently_removed_counts"])
                self.assertIn("SECRET", sb["permanently_removed_counts"])

                ab_req = json.dumps({"candidate_posture": "lockdown"}).encode("utf-8")
                st_ab, _, body_ab = _http_call(
                    srv, "POST", "/v1/control/ab-test", headers=good_hdrs, body=ab_req
                )
                self.assertEqual(st_ab, 200)
                ab = json.loads(body_ab.decode("utf-8"))
                self.assertTrue(ab["local_only_simulation"])
                self.assertEqual(ab["a"]["scenarios_run"], 12)
                self.assertEqual(ab["b"]["scenarios_run"], 12)
                self.assertEqual(ab["b"]["local_only_pct"], 100.0)
                self.assertNotIn("privacy_score", ab["b"])
                self.assertEqual(ab["b"]["avg_outbound_bytes"], 0.0)
                self.assertEqual(ab["a"]["hard_secrets_blocked_pct"], 100.0)
                self.assertEqual(ab["b"]["hard_secrets_blocked_pct"], 100.0)

                rec_apply = json.dumps({"patch": {"default_engine": "frontier_masked"}}).encode("utf-8")
                st_ra, _, body_ra = _http_call(
                    srv, "POST", "/v1/control/recommendations/apply", headers=good_hdrs, body=rec_apply
                )
                self.assertEqual(st_ra, 200)
                self.assertEqual(json.loads(body_ra.decode("utf-8"))["settings"]["default_engine"], "frontier_masked")

                st_rb, _, body_rb = _http_call(
                    srv, "POST", "/v1/control/config/rollback", headers=good_hdrs, body=b"{}"
                )
                self.assertEqual(st_rb, 200)
                self.assertEqual(json.loads(body_rb.decode("utf-8"))["settings"]["default_engine"], "tee_or_zdr")

                st_rs, _, body_rs = _http_call(
                    srv, "POST", "/v1/control/config/reset", headers=good_hdrs, body=b"{}"
                )
                self.assertEqual(st_rs, 200)
                self.assertEqual(json.loads(body_rs.decode("utf-8"))["settings"]["default_engine"], "frontier_masked")

                lockdown_payload = json.dumps(
                    {
                        "lockdown": True,
                        "default_engine": "frontier_masked",
                        "web_search_policy_mode": "auto_minimize",
                        "image_policy_mode": "ask",
                        "private_files_mode": "tee_or_zdr",
                    }
                ).encode("utf-8")
                st_lk, _, body_lk = _http_call(
                    srv, "POST", "/v1/control/config", headers=good_hdrs, body=lockdown_payload
                )
                self.assertEqual(st_lk, 200)
                lk_data = json.loads(body_lk.decode("utf-8"))
                lk = lk_data["settings"]
                self.assertTrue(lk["lockdown"])
                self.assertEqual(lk["default_engine"], "local_only")
                self.assertEqual(lk["private_files_mode"], "local_only")
                self.assertEqual(lk["web_search_policy_mode"], "off")
                self.assertEqual(lk["image_policy_mode"], "local_only")
                self.assertEqual(lk["browser_interaction_mode"], "off")
                self.assertEqual(lk["desktop_control_mode"], "off")
                self.assertTrue(lk["mask_third_party_details"])
                self.assertEqual(lk_data["advisor"]["active_option"], "local_only")
                self.assertEqual(len(lk_data["advisor"]["options"]), 3)
                self.assertGreaterEqual(len(lk_data["advisor"]["benchmarks"]), 6)

                # Retired keys and bogus env vars never appear in settings, live dashboard HTML, or /v1/control/models/probe
                st_pr, _, body_pr = _http_call(srv, "GET", "/v1/control/models/probe", headers=good_hdrs)
                self.assertEqual(st_pr, 200)
                probe_data = json.loads(body_pr.decode("utf-8"))
                self.assertEqual(set(probe_data.keys()), {"checked_at", "local_chat", "local_vision", "tee"})
                st_dash_live, _, body_dash_live = _http_call(srv, "GET", "/")
                self.assertEqual(st_dash_live, 200)
                dash_html = body_dash_live.decode("utf-8")
                settings_dict = control_center.ControlCenterSettings().to_dict()
                for forbidden in (*control_center.RETIRED_CONTROL_CENTER_KEYS, "AI_PRIVACY_KIT_ZDR_API_KEY"):
                    self.assertNotIn(forbidden, settings_dict)
                    self.assertNotIn(forbidden, dash_html)
                    self.assertNotIn(forbidden, probe_data)
                for dead_svc in ("local_embed", "local_rerank"):
                    self.assertNotIn(dead_svc, probe_data)
                    self.assertNotIn(dead_svc, dash_html)
            finally:
                srv.shutdown()

    def test_shield_events_endpoints_nine_new_settings_and_normie_presets_e2e(self) -> None:
        class _SyntheticAirlockDispatcher:
            def __init__(self) -> None:
                self.last_request: UpstreamRequest | None = None

            def dispatch(self, request: UpstreamRequest) -> UpstreamResult:
                self.last_request = request
                return UpstreamResult(
                    provider_id="synthetic-frontier",
                    model=request.model,
                    content=f"Reviewed: {request.messages[-1]['content']}",
                    input_tokens=40,
                    output_tokens=20,
                    actual_cost_usd=0.0,
                )

        new_nine_keys = (
            "sandbox_prefer_deterministic_tables",
            "sandbox_allow_exec",
            "sandbox_edit_approval",
            "sandbox_git_mode",
            "sandbox_action_approval",
            "mirror_auto_onboard_projects",
            "comms_personal_mode",
            "browser_interaction_mode",
            "desktop_control_mode",
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ledger_path = root / "audit.v2.jsonl"
            ctrl_path = root / "control-center.json"
            dispatcher = _SyntheticAirlockDispatcher()
            cfg = ProxyConfig(
                host="127.0.0.1",
                port=0,
                default_preset=Preset.SAFE_FRONTIER,
                audit_ledger_path=ledger_path,
                control_settings_path=ctrl_path,
            )
            avail = TierAvailability(
                local_available=True,
                frontier_available=True,
                airlock_model="frontier-airlock",
                pricing={
                    "frontier-airlock": ModelPricing(
                        model="frontier-airlock",
                        input_usd_per_1m=2.0,
                        output_usd_per_1m=8.0,
                        provider="frontier",
                    )
                },
            )
            srv = PrivacyProxyServer(cfg, availability=avail, dispatcher=dispatcher)
            srv.start()
            try:
                tok = srv.control_token
                origin = f"http://{srv.host}:{srv.port}"
                good_hdrs = {
                    "Origin": origin,
                    "X-Privacy-Control-Token": tok,
                }

                # 1. /v1/control/state returns shield_events + all 9 settings keys + 3 core settings.
                st, _, body = _http_call(srv, "GET", "/v1/control/state")
                self.assertEqual(st, 200)
                state_data = json.loads(body.decode("utf-8"))
                self.assertEqual(state_data["shield_events"], [])
                self.assertNotIn("normie_presets", state_data)
                for key in ("default_engine", "private_files_mode", "mask_third_party_details", "schema_exec_alias_columns", "execution_lane", *new_nine_keys):
                    self.assertIn(key, state_data["settings"], f"Missing setting {key} in /v1/control/state")

                # 2. Live Airlock-masked request populates local shield_events while audit.jsonl stays zero-PII.
                raw_name = "Elena Lindqvist"
                raw_email = "elena@northstar.example"
                raw_secret = "sk-proj-syntheticKey1234567890abcd"
                chat_req = json.dumps(
                    {
                        "model": "privacy:safe-frontier/frontier-airlock",
                        "messages": [
                            {
                                "role": "user",
                                "content": (
                                    f"Please email {raw_name} ({raw_email}) about rotating key {raw_secret}."
                                ),
                            }
                        ],
                    }
                ).encode("utf-8")
                st_chat, _, body_chat = _http_call(srv, "POST", "/v1/chat/completions", body=chat_req)
                self.assertEqual(st_chat, 200)
                chat_json = json.loads(body_chat.decode("utf-8"))
                self.assertIn(raw_name, chat_json["choices"][0]["message"]["content"])
                self.assertNotIn(raw_secret, chat_json["choices"][0]["message"]["content"])

                # Verify audit.jsonl NEVER contains raw PII strings or hidden_items!
                raw_audit = ledger_path.read_text(encoding="utf-8")
                for forbidden in (raw_name, raw_email, raw_secret, "hidden_items"):
                    self.assertNotIn(forbidden, raw_audit)

                # Verify /v1/control/state exposes the vivid local-only shield_events.
                st2, _, body2 = _http_call(srv, "GET", "/v1/control/state")
                self.assertEqual(st2, 200)
                events = json.loads(body2.decode("utf-8"))["shield_events"]
                self.assertEqual(len(events), 1)
                hidden_by_orig = {item["original"]: item for item in events[0]["hidden_items"]}
                self.assertIn(raw_name, hidden_by_orig)
                self.assertEqual(hidden_by_orig[raw_name]["action"], "masked")
                self.assertIn(raw_email, hidden_by_orig)
                self.assertEqual(hidden_by_orig[raw_email]["action"], "masked")
                self.assertNotIn(raw_secret, hidden_by_orig)
                self.assertIn("sk-...abcd", hidden_by_orig)
                self.assertTrue(hidden_by_orig["sk-...abcd"]["is_fingerprint"])
                self.assertEqual(hidden_by_orig["sk-...abcd"]["action"], "stripped")
                self.assertEqual(hidden_by_orig["sk-...abcd"]["placeholder"], "[SECRET_REDACTED]")

                # Live /dashboard embeds shield_events for the authenticated local page.
                st_dash, _, body_dash = _http_call(srv, "GET", "/dashboard")
                self.assertEqual(st_dash, 200)
                dash_payload = _page_payload(body_dash.decode("utf-8"))
                self.assertEqual(len(dash_payload["shield_events"]), 1)

                # 3. Clear shield_events enforces method/CSRF/origin guards and empties ring buffer.
                st_get_clr, hdrs_get_clr, _ = _http_call(srv, "GET", "/v1/control/shield-events/clear")
                self.assertEqual(st_get_clr, 405)
                self.assertEqual(hdrs_get_clr.get("allow"), "POST")

                st_no_tok, _, _ = _http_call(srv, "POST", "/v1/control/shield-events/clear", body=b"{}")
                self.assertEqual(st_no_tok, 403)

                st_bad_orig, _, _ = _http_call(
                    srv,
                    "POST",
                    "/v1/control/shield-events/clear",
                    headers={"Origin": "https://evil.example", "X-Privacy-Control-Token": tok},
                    body=b"{}",
                )
                self.assertEqual(st_bad_orig, 403)

                st_cs, _, _ = _http_call(
                    srv,
                    "POST",
                    "/v1/control/shield-events/clear",
                    headers={"Sec-Fetch-Site": "cross-site", "X-Privacy-Control-Token": tok},
                    body=b"{}",
                )
                self.assertEqual(st_cs, 403)

                st_clr, _, body_clr = _http_call(
                    srv, "POST", "/v1/control/shield-events/clear", headers=good_hdrs, body=b"{}"
                )
                self.assertEqual(st_clr, 200)
                self.assertEqual(json.loads(body_clr.decode("utf-8")), {"ok": True, "cleared": 1})

                st_after_clr, _, body_after_clr = _http_call(srv, "GET", "/v1/control/state")
                self.assertEqual(st_after_clr, 200)
                self.assertEqual(json.loads(body_after_clr.decode("utf-8"))["shield_events"], [])

                # /api/shield-events/clear alias enforces the same guard and clears cleanly.
                srv.shield_event_log.record(
                    product="sandbox",
                    summary="Protected synthetic person",
                    model="frontier-airlock",
                    bytes_outbound=64,
                    hidden_items=(LocalHiddenItem("PERSON", "Clara Vance", "<<PERSON_1>>", "masked"),),
                )
                st_alias_no_tok, _, _ = _http_call(srv, "POST", "/api/shield-events/clear", body=b"{}")
                self.assertEqual(st_alias_no_tok, 403)
                st_alias_ok, _, body_alias_ok = _http_call(
                    srv, "POST", "/api/shield-events/clear", headers=good_hdrs, body=b"{}"
                )
                self.assertEqual(st_alias_ok, 200)
                self.assertEqual(json.loads(body_alias_ok.decode("utf-8")), {"ok": True, "cleared": 1})
                st_empty, _, body_empty = _http_call(srv, "GET", "/v1/control/state")
                self.assertEqual(st_empty, 200)
                self.assertEqual(json.loads(body_empty.decode("utf-8"))["shield_events"], [])

                # Re-verify audit.jsonl remained strictly sanitized throughout.
                raw_audit_final = ledger_path.read_text(encoding="utf-8")
                for forbidden in (raw_name, raw_email, raw_secret, "Clara Vance", "hidden_items"):
                    self.assertNotIn(forbidden, raw_audit_final)

                # 4. Applying lockdown/maximum_privacy, balanced/frontier_masked, local_only, tee_or_zdr cleanly.
                st_p_no_tok, _, _ = _http_call(
                    srv, "POST", "/v1/control/presets", body=json.dumps({"preset": "maximum_privacy"}).encode("utf-8")
                )
                self.assertEqual(st_p_no_tok, 403)

                st_p_max, _, body_p_max = _http_call(
                    srv,
                    "POST",
                    "/v1/control/presets",
                    headers=good_hdrs,
                    body=json.dumps({"preset": "maximum_privacy"}).encode("utf-8"),
                )
                self.assertEqual(st_p_max, 200)
                s_max = json.loads(body_p_max.decode("utf-8"))["settings"]
                self.assertTrue(s_max["lockdown"])
                self.assertEqual(s_max["default_engine"], "local_only")
                self.assertEqual(s_max["private_files_mode"], "local_only")
                self.assertFalse(s_max["sandbox_allow_exec"])
                self.assertFalse(s_max["sandbox_allow_edits"])
                self.assertEqual(s_max["sandbox_edit_approval"], "ask")
                self.assertEqual(s_max["sandbox_git_mode"], "disabled")
                self.assertEqual(s_max["sandbox_action_approval"], "ask_always")
                self.assertEqual(s_max["comms_personal_mode"], "off")
                self.assertEqual(s_max["browser_interaction_mode"], "off")
                self.assertEqual(s_max["desktop_control_mode"], "off")
                self.assertEqual(s_max["web_search_policy_mode"], "off")
                self.assertEqual(s_max["image_policy_mode"], "local_only")

                st_p_bal, _, body_p_bal = _http_call(
                    srv,
                    "POST",
                    "/v1/control/presets",
                    headers=good_hdrs,
                    body=json.dumps({"preset": "balanced"}).encode("utf-8"),
                )
                self.assertEqual(st_p_bal, 200)
                s_bal = json.loads(body_p_bal.decode("utf-8"))["settings"]
                self.assertFalse(s_bal["lockdown"])
                self.assertEqual(s_bal["default_engine"], "frontier_masked")
                self.assertEqual(s_bal["private_files_mode"], "local_only")
                self.assertTrue(s_bal["mask_third_party_details"])
                self.assertTrue(s_bal["sandbox_prefer_deterministic_tables"])
                self.assertEqual(s_bal["sandbox_edit_approval"], "ask")
                self.assertEqual(s_bal["browser_interaction_mode"], "off")
                self.assertEqual(s_bal["desktop_control_mode"], "off")

                # Removed legacy unsafe presets fail closed with 400.
                for removed_preset in ("full_assistant", "convenience", "fast", "nonexistent_preset"):
                    st_bad_p, _, _ = _http_call(
                        srv,
                        "POST",
                        "/v1/control/presets",
                        headers=good_hdrs,
                        body=json.dumps({"preset": removed_preset}).encode("utf-8"),
                    )
                    self.assertEqual(st_bad_p, 400, f"Removed preset {removed_preset!r} must fail with 400")

                settings_patch = {
                    "sandbox_prefer_deterministic_tables": False,
                    "sandbox_allow_exec": False,
                    "sandbox_edit_approval": "ask",
                    "sandbox_git_mode": "disabled",
                    "sandbox_action_approval": "off",
                    "mirror_auto_onboard_projects": False,
                    "comms_personal_mode": "ask_first",
                    "browser_interaction_mode": "interactive_auto",
                    "desktop_control_mode": "inspect",
                    "schema_exec_alias_columns": False,
                    "execution_lane": "local_hands",
                }
                st_set, _, body_set = _http_call(
                    srv,
                    "POST",
                    "/v1/control/settings",
                    headers=good_hdrs,
                    body=json.dumps(settings_patch).encode("utf-8"),
                )
                self.assertEqual(st_set, 200)
                s_after = json.loads(body_set.decode("utf-8"))["settings"]
                for key, expected in settings_patch.items():
                    self.assertEqual(s_after[key], expected, key)
            finally:
                srv.shutdown()

            # Bearer auth also guards /v1/control/shield-events/clear when configured.
            bearer = "synthetic-shield-clear-bearer-token-9876543210-XyZ"
            srv_auth = PrivacyProxyServer(
                ProxyConfig(
                    host="127.0.0.1",
                    port=0,
                    bearer_token=bearer,
                    audit_ledger_path=ledger_path,
                )
            )
            srv_auth.start()
            try:
                st_401, _, _ = _http_call(
                    srv_auth,
                    "POST",
                    "/v1/control/shield-events/clear",
                    headers={"X-Privacy-Control-Token": srv_auth.control_token},
                    body=b"{}",
                )
                self.assertEqual(st_401, 401)
                st_200, _, body_200 = _http_call(
                    srv_auth,
                    "POST",
                    "/v1/control/shield-events/clear",
                    headers={
                        "Authorization": f"Bearer {bearer}",
                        "X-Privacy-Control-Token": srv_auth.control_token,
                    },
                    body=b"{}",
                )
                self.assertEqual(st_200, 200)
                self.assertEqual(json.loads(body_200.decode("utf-8")), {"ok": True, "cleared": 0})
            finally:
                srv_auth.shutdown()

    def test_lockdown_blocks_cloud_preset_overrides_remote_shield_originals_and_export_sanitization(self) -> None:
        cloud_dispatches = {"n": 0}

        class _CountingDispatcher:
            def dispatch(self, request: UpstreamRequest) -> UpstreamResult:
                if request.decision.tier != Tier.TIER_1_LOCAL:
                    cloud_dispatches["n"] += 1
                return UpstreamResult(
                    provider_id="local-llm" if request.decision.tier == Tier.TIER_1_LOCAL else "cloud-llm",
                    model=request.model,
                    content="ok",
                    input_tokens=10,
                    output_tokens=5,
                    actual_cost_usd=0.0,
                )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ledger_path = root / "audit.v2.jsonl"
            ctrl_path = root / "control-center.json"
            avail = TierAvailability(
                local_available=True,
                frontier_available=True,
                local_model="local-reader",
                airlock_model="frontier-airlock",
                pricing={
                    "frontier-airlock": ModelPricing(
                        model="frontier-airlock",
                        input_usd_per_1m=2.0,
                        output_usd_per_1m=8.0,
                        provider="frontier",
                    )
                },
            )
            bearer = "synthetic-remote-shield-bearer-token-9876543210-AbC"
            cfg = ProxyConfig(
                host="127.0.0.1",
                port=0,
                bearer_token=bearer,
                allowed_host_headers=("demo.example.ts.net:8445",),
                audit_ledger_path=ledger_path,
                control_settings_path=ctrl_path,
            )
            srv = PrivacyProxyServer(cfg, availability=avail, dispatcher=_CountingDispatcher())
            srv.start()
            try:
                tok = srv.control_token
                auth_hdrs = {
                    "Authorization": f"Bearer {bearer}",
                    "Origin": f"http://{srv.host}:{srv.port}",
                    "X-Privacy-Control-Token": tok,
                }
                # 1. Lockdown / Maximum Privacy rejects per-request cloud preset overrides (403, 0 cloud dispatches).
                st_lk, _, _ = _http_call(
                    srv,
                    "POST",
                    "/v1/control/presets",
                    headers=auth_hdrs,
                    body=json.dumps({"preset": "maximum_privacy"}).encode("utf-8"),
                )
                self.assertEqual(st_lk, 200)

                for req_body, extra_hdrs in (
                    ({"model": "privacy:safe-frontier/frontier-airlock", "messages": [{"role": "user", "content": "hi"}]}, {}),
                    ({"model": "privacy/auto/frontier-airlock", "messages": [{"role": "user", "content": "hi"}]}, {}),
                    ({"model": "frontier-airlock", "messages": [{"role": "user", "content": "hi"}]}, {"X-Privacy-Preset": "safe-frontier"}),
                ):
                    hdrs = {"Authorization": f"Bearer {bearer}", **extra_hdrs}
                    st_blk, _, body_blk = _http_call(
                        srv,
                        "POST",
                        "/v1/chat/completions",
                        headers=hdrs,
                        body=json.dumps(req_body).encode("utf-8"),
                    )
                    self.assertEqual(st_blk, 403)
                    self.assertEqual(json.loads(body_blk.decode("utf-8"))["error"]["code"], "local_only_lockdown")

                # default_engine='local_only' without lockdown ALSO blocks cloud overrides!
                st_pref, _, _ = _http_call(
                    srv,
                    "POST",
                    "/v1/control/config",
                    headers=auth_hdrs,
                    body=json.dumps({"lockdown": False, "default_engine": "local_only"}).encode("utf-8"),
                )
                self.assertEqual(st_pref, 200)
                st_blk2, _, body_blk2 = _http_call(
                    srv,
                    "POST",
                    "/v1/chat/completions",
                    headers={"Authorization": f"Bearer {bearer}", "X-Privacy-Preset": "safe-frontier"},
                    body=json.dumps({"model": "frontier-airlock", "messages": [{"role": "user", "content": "hi"}]}).encode("utf-8"),
                )
                self.assertEqual(st_blk2, 403)
                self.assertEqual(json.loads(body_blk2.decode("utf-8"))["error"]["code"], "local_only_lockdown")
                self.assertEqual(cloud_dispatches["n"], 0)

                # Local request without override still succeeds locally (0 cloud dispatches).
                st_loc, _, _ = _http_call(
                    srv,
                    "POST",
                    "/v1/chat/completions",
                    headers={"Authorization": f"Bearer {bearer}"},
                    body=json.dumps({"model": "local-reader", "messages": [{"role": "user", "content": "hi"}]}).encode("utf-8"),
                )
                self.assertEqual(st_loc, 200)
                self.assertEqual(cloud_dispatches["n"], 0)

                # 2. Remote shield_events omit raw `original` strings by default; loopback includes them.
                srv.shield_event_log.record(
                    product="sandbox",
                    summary="Protected synthetic identity",
                    model="frontier-airlock",
                    bytes_outbound=128,
                    hidden_items=(LocalHiddenItem("PERSON", "Nora Lindqvist", "<<PERSON_1>>", "masked"),),
                )
                st_local_st, _, body_local_st = _http_call(
                    srv,
                    "GET",
                    "/v1/control/state",
                    headers={"Authorization": f"Bearer {bearer}"},
                )
                self.assertEqual(st_local_st, 200)
                local_items = json.loads(body_local_st.decode("utf-8"))["shield_events"][0]["hidden_items"]
                self.assertEqual(local_items[0]["original"], "Nora Lindqvist")

                # Tailnet client without X-Privacy-Control-Token is rejected fail-closed (403).
                st_rem_notok, _, body_rem_notok = _http_call(
                    srv,
                    "GET",
                    "/v1/control/state",
                    headers={
                        "Authorization": f"Bearer {bearer}",
                        "Host": "demo.example.ts.net:8445",
                        "X-Forwarded-For": "100.64.10.20",
                    },
                )
                self.assertEqual(st_rem_notok, 403)
                self.assertEqual(
                    json.loads(body_rem_notok.decode("utf-8"))["error"]["code"],
                    "invalid_control_token",
                )

                # Authenticated tailnet client (via X-Forwarded-For / remote Host + control token)
                # MUST NOT receive raw `original` by default!
                st_rem_st, _, body_rem_st = _http_call(
                    srv,
                    "GET",
                    "/v1/control/state",
                    headers={
                        "Authorization": f"Bearer {bearer}",
                        "Host": "demo.example.ts.net:8445",
                        "X-Forwarded-For": "100.64.10.20",
                        "X-Privacy-Control-Token": srv.control_token,
                    },
                )
                self.assertEqual(st_rem_st, 200)
                rem_items = json.loads(body_rem_st.decode("utf-8"))["shield_events"][0]["hidden_items"]
                self.assertNotIn("original", rem_items[0])
                self.assertEqual(rem_items[0]["label"], "PERSON")
                self.assertEqual(rem_items[0]["placeholder"], "<<PERSON_1>>")
                self.assertEqual(rem_items[0]["action"], "masked")
                self.assertNotIn("Nora Lindqvist", body_rem_st.decode("utf-8"))
            finally:
                srv.shutdown()

            # Explicit expose_local_shield_originals=True opts into returning originals to authenticated remote clients.
            srv_opt = PrivacyProxyServer(
                cfg,
                availability=avail,
                dispatcher=_CountingDispatcher(),
                expose_local_shield_originals=True,
            )
            srv_opt.shield_event_log.record(
                product="sandbox",
                summary="Protected synthetic identity",
                model="frontier-airlock",
                bytes_outbound=128,
                hidden_items=(LocalHiddenItem("PERSON", "Nora Lindqvist", "<<PERSON_1>>", "masked"),),
            )
            srv_opt.start()
            try:
                st_opt, _, body_opt = _http_call(
                    srv_opt,
                    "GET",
                    "/v1/control/state",
                    headers={
                        "Authorization": f"Bearer {bearer}",
                        "Host": "demo.example.ts.net:8445",
                        "X-Forwarded-For": "100.64.10.20",
                        "X-Privacy-Control-Token": srv_opt.control_token,
                    },
                )
                self.assertEqual(st_opt, 200)
                opt_items = json.loads(body_opt.decode("utf-8"))["shield_events"][0]["hidden_items"]
                self.assertEqual(opt_items[0]["original"], "Nora Lindqvist")
            finally:
                srv_opt.shutdown()

            # 3. export_dashboard_html and offline render_dashboard_html strip custom_strip_terms,
            #    control/auth tokens, and raw shield_events originals.
            poisoned_state = {
                "control_token": "leaked-ctrl-token-999",
                "bearer_token": "leaked-bearer-token-888",
                "settings": {
                    "posture": "balanced",
                    "custom_strip_terms": ["SecretClientAlpha", "SecretCodenameBeta"],
                    "mirror_strict_allowlist": ["health/private-client-note.md", "journal/secret-diary.md"],
                    "mirror_strict_additions": ["clients/secret-merger-plan.md"],
                    "extra_system_prompt": "Private user instruction for SecretClientAlpha",
                },
                "strict_excluded_files": ["health/private-blood-work.md", "tax/2026-return.md"],
                "shield_events": [
                    {
                        "event_id": "e1",
                        "timestamp": "2026-12-22T10:00:00Z",
                        "product": "sandbox",
                        "summary": "Synthetic",
                        "hidden_items": [
                            {"label": "PERSON", "original": "Nora Lindqvist", "placeholder": "<<PERSON_1>>", "action": "masked"}
                        ],
                    }
                ],
            }
            out_export = root / "exported-sanitized.html"
            export_dashboard_html(
                [],
                out_export,
                control_api_base="/v1/control",
                control_token="live-csrf-token-should-strip-123456",
                control_state=poisoned_state,
            )
            exp_text = out_export.read_text(encoding="utf-8")
            exp_payload = _page_payload(exp_text)
            self.assertIsNone(exp_payload["control_token"])
            self.assertIsNone(exp_payload["shield_events"])
            self.assertEqual(exp_payload["control_state"]["settings"]["custom_strip_terms"], [])
            self.assertEqual(exp_payload["control_state"]["settings"]["mirror_strict_allowlist"], [])
            self.assertEqual(exp_payload["control_state"]["settings"]["mirror_strict_additions"], [])
            self.assertNotIn("secret-merger-plan", exp_text)
            self.assertEqual(exp_payload["control_state"]["strict_excluded_files"], [])
            for forbidden in (
                "SecretClientAlpha",
                "SecretCodenameBeta",
                "private-client-note.md",
                "secret-diary.md",
                "private-blood-work.md",
                "2026-return.md",
                "live-csrf-token-should-strip-123456",
                "leaked-ctrl-token-999",
                "leaked-bearer-token-888",
                "Nora Lindqvist",
            ):
                self.assertNotIn(forbidden, exp_text, f"Exported HTML leaked {forbidden}")

    def test_admin_panel_strict_allowlist_wall_clock_controls_and_proxy_provider(self) -> None:
        # 1. Static demo page exposes synthetic strict_excluded_files + Sandbox controls + strict CSP parity.
        demo_html = render_dashboard_html(build_synthetic_demo_entries(), is_demo=True)
        demo_payload = _page_payload(demo_html)
        self.assertGreaterEqual(len(demo_payload["control_state"]["strict_excluded_files"]), 2)
        self.assertIn("health/annual-blood-panel.md", demo_payload["control_state"]["strict_excluded_files"])
        self.assertEqual(demo_payload["control_state"]["settings"]["default_engine"], "frontier_masked")
        self.assertEqual(demo_payload["control_state"]["settings"]["private_files_mode"], "local_only")
        self.assertTrue(demo_payload["control_state"]["settings"]["mask_third_party_details"])
        self.assertTrue(demo_payload["control_state"]["settings"]["schema_exec_alias_columns"])
        self.assertEqual(demo_payload["control_state"]["settings"]["execution_lane"], "masked_mirror")
        self.assertEqual(demo_payload["control_state"]["settings"]["reconciler_review_mode"], "auto")
        self.assertEqual(demo_payload["control_state"]["settings"]["sandbox_max_wall_seconds"], 900)
        self.assertEqual(demo_payload["control_state"]["settings"]["sandbox_harness_mode"], "portable")
        self.assertEqual(demo_payload["control_state"]["settings"]["mirror_strict_allowlist"], [])
        for label in (
            "Sensitive file handling",
            "Local AI only",
            "Private Cloud AI (TEE)",
            "Frontier (Masked)",
            "Review & Apply",
            "Safety scan before you apply",
            "Always blocked",
            "Sensitive",
            "Normal",
            "Max parallel subagents",
        ):
            self.assertIn(label, _DASHBOARD_JS, f"Missing dashboard control label: {label}")

        # 2. Live PrivacyProxyServer supports strict_excluded_files_provider (sanitizing unsafe paths)
        #    and persists private_files_mode, mirror_strict_allowlist, and sandbox_max_wall_seconds.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            srv = PrivacyProxyServer(
                ProxyConfig(
                    host="127.0.0.1",
                    port=0,
                    audit_ledger_path=root / "audit.v2.jsonl",
                    control_settings_path=root / "control.json",
                ),
                strict_excluded_files_provider=lambda: [
                    "health/annual-labs.md",
                    "diary/2026-11.md",
                    "../traversal-must-drop.md",
                    "/etc/passwd",
                    ".git/config",
                    "health/bad\x00name.md",
                ],
            )
            srv.start()
            try:
                st, _, body = _http_call(srv, "GET", "/v1/control/state")
                self.assertEqual(st, 200)
                data = json.loads(body.decode("utf-8"))
                self.assertEqual(
                    data["strict_excluded_files"],
                    ["diary/2026-11.md", "health/annual-labs.md"],
                )

                good_hdrs = {
                    "Origin": f"http://{srv.host}:{srv.port}",
                    "X-Privacy-Control-Token": srv.control_token,
                }
                patch = {
                    "private_files_mode": "tee_or_zdr",
                    "mirror_strict_allowlist": ["health/annual-labs.md", "journal/*.md"],
                    "sandbox_max_wall_seconds": 300,
                    "sandbox_harness_mode": "native_antigravity",
                }
                st_upd, _, body_upd = _http_call(
                    srv,
                    "POST",
                    "/v1/control/settings",
                    headers=good_hdrs,
                    body=json.dumps(patch).encode("utf-8"),
                )
                self.assertEqual(st_upd, 200)
                upd_settings = json.loads(body_upd.decode("utf-8"))["settings"]
                self.assertEqual(upd_settings["private_files_mode"], "tee_or_zdr")
                self.assertEqual(
                    upd_settings["mirror_strict_allowlist"],
                    ["health/annual-labs.md", "journal/*.md"],
                )
                self.assertEqual(upd_settings["sandbox_max_wall_seconds"], 300)
                self.assertEqual(upd_settings["sandbox_harness_mode"], "native_antigravity")

                # Invalid wall-clock / allowlist patch fails closed with 400
                for bad_patch in (
                    {"mirror_strict_allowlist": ["../escape.md"]},
                    {"sandbox_max_wall_seconds": 29},
                    {"sandbox_max_wall_seconds": 901},
                ):
                    st_bad, _, _ = _http_call(
                        srv,
                        "POST",
                        "/v1/control/settings",
                        headers=good_hdrs,
                        body=json.dumps(bad_patch).encode("utf-8"),
                    )
                    self.assertEqual(st_bad, 400)
            finally:
                srv.shutdown()

    def test_single_url_dashboard_and_legacy_redirects_csp_and_hygiene(self) -> None:
        self.assertFalse((REPO_ROOT / "docs" / "architecture-guide.html").exists())
        self.assertFalse((REPO_ROOT / "gateway" / "assets" / "architecture-guide.html").exists())
        self.assertFalse((REPO_ROOT / "docs" / "dashboard.html").exists())

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            srv = PrivacyProxyServer(
                ProxyConfig(
                    host="127.0.0.1",
                    port=0,
                    audit_ledger_path=root / "audit.v2.jsonl",
                    control_settings_path=root / "control.json",
                )
            )
            srv.start()
            try:
                # 1. Both GET / and GET /dashboard serve the live Dashboard HTML + strict SHA-256 CSP + meta control token
                for route in ("/", "/dashboard"):
                    st, hdrs, body = _http_call(srv, "GET", route)
                    self.assertEqual(st, 200, f"GET {route} must return 200")
                    self.assertIn("text/html", hdrs.get("content-type", ""))
                    self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
                    self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")
                    self.assertEqual(hdrs.get("cache-control"), "no-store")
                    self.assertEqual(hdrs.get("x-frame-options"), "DENY")

                    html_doc = body.decode("utf-8")
                    self.assertIn("<!DOCTYPE html>", html_doc)
                    scripts = re.findall(r'<script(?![^>]*type="application/json")>([\s\S]*?)</script>', html_doc)
                    self.assertEqual(len(scripts), 1)
                    expected_hash = base64.b64encode(
                        hashlib.sha256(scripts[0].encode("utf-8")).digest()
                    ).decode("ascii")
                    csp = hdrs.get("content-security-policy", "")
                    self.assertIn("default-src 'none'", csp)
                    self.assertIn(f"script-src 'sha256-{expected_hash}'", csp)
                    expected_meta = f'<meta name="privacy-control-token" content="{srv.control_token}">\n</head>'
                    self.assertIn(expected_meta, html_doc)

                    st_post, hdrs_post, _ = _http_call(srv, "POST", route, body=b"{}")
                    self.assertEqual(st_post, 405, f"POST {route} must return 405")
                    self.assertEqual(hdrs_post.get("allow"), "GET")

                # 2. Legacy /setup, /guide, /architecture, /architecture-guide redirect 302 -> /#setup
                for route in ("/setup", "/guide", "/architecture", "/architecture-guide"):
                    st_r, hdrs_r, body_r = _http_call(srv, "GET", route)
                    self.assertEqual(st_r, 302, f"GET {route} must redirect 302")
                    self.assertEqual(hdrs_r.get("location"), "/#setup")
                    self.assertEqual(hdrs_r.get("cache-control"), "no-store")
                    self.assertEqual(body_r, b"")

                    st_post, hdrs_post, _ = _http_call(srv, "POST", route, body=b"{}")
                    self.assertEqual(st_post, 405, f"POST {route} must return 405")
                    self.assertEqual(hdrs_post.get("allow"), "GET")
            finally:
                srv.shutdown()

    def test_sanitize_exported_control_state_strips_mirror_status(self) -> None:
        raw_state = {
            "settings": {
                "posture": "balanced",
                "custom_strip_terms": ["SecretClientAlpha"],
                "mirror_strict_allowlist": ["health/annual-labs.md"],
                "mirror_strict_additions": ["clients/merger-plan.md", "reports/**"],
            },
            "mirror_status": {
                "last_sync_at": "2026-12-24T10:00:00Z",
                "project_count": 1,
                "projects": [
                    {"name": "private-vault-alpha", "project_id": "private-vault-alpha", "status": "ready", "files": 12}
                ],
            },
            "nested": {
                "Mirror_Status": {"projects": [{"name": "nested-secret-repo"}]},
                "safe_key": "ok",
            },
            "strict_excluded_files": ["health/private-note.md"],
            "labels": {"strict_reasons": {"clients/merger-plan.md": "manual_sensitive"}, "strict_groups": {"other": ["clients/merger-plan.md"]}},
        }
        cleaned = _sanitize_exported_control_state(raw_state)
        self.assertNotIn("mirror_status", cleaned)
        self.assertNotIn("Mirror_Status", cleaned["nested"])
        self.assertEqual(cleaned["nested"]["safe_key"], "ok")
        self.assertEqual(cleaned["settings"]["posture"], "balanced")
        self.assertEqual(cleaned["settings"]["custom_strip_terms"], [])
        self.assertEqual(cleaned["settings"]["mirror_strict_allowlist"], [])
        self.assertEqual(cleaned["strict_excluded_files"], [])
        self.assertEqual(cleaned["settings"]["mirror_strict_additions"], [])
        self.assertEqual(cleaned["labels"], {"strict_reasons": {}})
        serialized = json.dumps(cleaned)
        self.assertNotIn("merger-plan", serialized)
        self.assertNotIn("private-vault-alpha", serialized)
        self.assertNotIn("nested-secret-repo", serialized)

    def test_tool_call_and_local_image_kpis_activity_ui_and_docs_csp_node_check(self) -> None:
        # 1. compute_dashboard_analytics aggregates tool-call & local-image KPIs cleanly.
        entries = [
            {
                "schema_version": AUDIT_SCHEMA_VERSION,
                "trace_id": "tr_tool_ui_1",
                "timestamp": "2026-12-25T10:00:00Z",
                "status": "ok",
                "selected_tier": "tier3a_airlock",
                "preset": "safe-frontier",
                "sensitivity": "high",
                "bytes_outbound": 640,
                "leak_guard_passed": True,
                "entities_masked_counts": {"PERSON": 2},
                "tool_calls_total": 3,
                "tool_calls_restored": 2,
                "tool_calls_kept_masked": 1,
                "tool_sink_decisions": {"restored": 2, "kept_masked_network_guard": 1},
                "images_processed_local": 1,
                "tool_decisions": [
                    {
                        "tool_name": "Read",
                        "canonical_tool_name": "read",
                        "sink_policy": "full",
                        "decision": "restored",
                        "restored_count": 1,
                        "blocked_count": 0,
                        "arguments": "MUST_BE_STRIPPED_FROM_DASHBOARD",
                    },
                    {
                        "tool_name": "WebFetch",
                        "canonical_tool_name": "webfetch",
                        "sink_policy": "none",
                        "decision": "kept_masked_network_guard",
                        "restored_count": 0,
                        "blocked_count": 1,
                    },
                ],
            }
        ]
        analytics = compute_dashboard_analytics(entries)
        kpis = analytics["kpis"]
        self.assertEqual(kpis["tool_calls_total"], 3)
        self.assertEqual(kpis["tool_calls_restored"], 2)
        self.assertEqual(kpis["tool_calls_kept_masked"], 1)
        self.assertEqual(kpis["images_processed_local"], 1)
        self.assertEqual(
            analytics["tool_sink_decisions"],
            {"restored": 2, "kept_masked_network_guard": 1},
        )
        ev0 = analytics["recent_events"][0]
        self.assertEqual(ev0["tool_calls_restored"], 2)
        self.assertEqual(ev0["tool_calls_kept_masked"], 1)
        self.assertEqual(ev0["images_processed_local"], 1)
        self.assertEqual(len(ev0["tool_decisions"]), 2)
        self.assertNotIn("MUST_BE_STRIPPED_FROM_DASHBOARD", json.dumps(analytics))

        # 2. The page builds markup in one place, from views that escape every value (see PrivacyShieldInterfaceTests).
        self.assertEqual(_DASHBOARD_JS.count("innerHTML"), 1)

        # 3. Live rendered dashboard CSP SHA-256 parity + `node --check` on extracted inline script!
        published = render_dashboard_html(build_synthetic_demo_entries(), is_demo=True)
        expected_csp = dashboard_csp_header()
        self.assertIn(html.escape(expected_csp, quote=True), published)
        m = re.search(r"<script>([\s\S]*)</script>\s*</body>", published)
        self.assertIsNotNone(m)
        assert m is not None
        inline_js = m.group(1)
        actual_hash = base64.b64encode(hashlib.sha256(inline_js.encode("utf-8")).digest()).decode("ascii")
        self.assertIn(f"'sha256-{actual_hash}'", expected_csp)
        if shutil.which("node"):
            with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=True) as tf:
                tf.write(inline_js)
                tf.flush()
                chk = subprocess.run(["node", "--check", tf.name], capture_output=True, text=True, check=False)
                self.assertEqual(chk.returncode, 0, chk.stderr)

    def test_stream_b_compact_inline_stages_3_layer_review_fingerprints_and_zero_banned_copy(self) -> None:
        # 1. Zero "0 (cloud )?bytes (out|sent)" across dashboard.py (and dead duplicate HTML files removed).
        banned_re = re.compile(r"0 (?:cloud )?bytes (?:out|sent)", re.IGNORECASE)
        text = (REPO_ROOT / "gateway/core/dashboard.py").read_text(encoding="utf-8")
        self.assertIsNone(banned_re.search(text), "Banned phrase found in gateway/core/dashboard.py")
        self.assertFalse((REPO_ROOT / "docs/dashboard.html").exists())
        self.assertFalse((REPO_ROOT / "docs/architecture-guide.html").exists())
        self.assertFalse((REPO_ROOT / "gateway/assets/architecture-guide.html").exists())

        # 2. The page opens with the stages. It has no second summary of the same settings.
        demo_html = render_dashboard_html(build_synthetic_demo_entries(), is_demo=True)

        # 3. Demo proposals showcase all 3 Layer-1/2/3 Review & Apply states (clean, flagged, not_ai_reviewed).
        demo_props = _page_payload(demo_html)["demo_lists"]["proposals"]
        by_id = {p["proposal_id"]: p for p in demo_props}
        self.assertEqual(set(by_id.keys()), {"prop_demo0001", "prop_demo0002", "prop_demo0003"})
        self.assertTrue(by_id["prop_demo0001"]["ai_reviewed"])
        self.assertEqual(by_id["prop_demo0001"]["diff_risk"]["flag_count"], 0)
        self.assertGreaterEqual(by_id["prop_demo0002"]["diff_risk"]["flag_count"], 1)
        demo_flag = by_id["prop_demo0002"]["diff_risk"]["flags"][0]
        for canonical_key in ("code", "severity", "path", "line", "title", "detail"):
            self.assertIn(canonical_key, demo_flag)
        self.assertGreaterEqual(len(by_id["prop_demo0002"]["spotlight_bullets"]), 1)
        self.assertTrue(by_id["prop_demo0003"]["not_ai_reviewed"])
        self.assertFalse(by_id["prop_demo0003"]["ai_reviewed"])

        # 4. The page gives facts, never star ratings or scores.
        self.assertNotIn("out of 10", _DASHBOARD_JS)
        self.assertNotIn("\u2605", _DASHBOARD_JS)

    def test_brief7_tee_provider_picker_honest_labels_and_docs_lulu_tip(self) -> None:
        # 1. Live rendered dashboard matches CSP SHA-256 parity and includes 3-choice provider picker
        dash_html = render_dashboard_html(build_synthetic_demo_entries(), is_demo=True)
        self.assertIn(html.escape(dashboard_csp_header(), quote=True), dash_html)
        for token in (
            "tinfoil-proxy",
            "~/.config/tinfoil/api-key",
            "maple-proxy",
            "~/.config/maple/api-key",
            "http://127.0.0.1:3301/v1",
            "OpenRouter :tee (not verified E2EE)",
            "OpenRouter can read the text before it reaches the enclave.",
            "Not verified E2EE",
            '["", "Verified E2EE"]',
        ):
            self.assertIn(token, _DASHBOARD_JS)

        # 2. Zero banned "0 (cloud )?bytes (out|sent)" strings in dashboard.py and zero "out|sent|left" in public docs
        self.assertIsNone(
            re.search(r"0 (?:cloud )?bytes (?:out|sent)", (REPO_ROOT / "gateway/core/dashboard.py").read_text(encoding="utf-8"), re.IGNORECASE),
            "gateway/core/dashboard.py",
        )
        banned_docs_re = re.compile(r"0 (?:cloud )?bytes (?:out|sent|left)", re.IGNORECASE)
        for rel in (
            "README.md",
            "llms-install.md",
            "AGENT-GUIDE.md",
            "docs/custom-tools.md",
        ):
            self.assertIsNone(banned_docs_re.search((REPO_ROOT / rel).read_text(encoding="utf-8")), rel)

        # 3. README.md and llms-install.md both document LuLu, tinfoil-proxy, maple-proxy, and NEAR AI Cloud
        for doc_rel in ("README.md", "llms-install.md"):
            doc_text = (REPO_ROOT / doc_rel).read_text(encoding="utf-8")
            for required in (
                "LuLu",
                "Little Snitch",
                "tinfoil-proxy",
                "maple-proxy",
                "NEAR AI Cloud",
                "127.0.0.1:3301/v1",
                "127.0.0.1:8080/v1",
            ):
                self.assertIn(required, doc_text, f"{doc_rel} missing {required!r}")


if __name__ == "__main__":
    unittest.main()
