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
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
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
    _DASHBOARD_JS,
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

        # The page itself loads nothing from outside. The only outside addresses are the project links
        # in the engine windows plus the inert copy-box CLI install command for tinfoil-proxy.
        inert_cli_urls = ["https://github.com/tinfoilsh/tinfoil-proxy/raw/main/install.sh"]
        non_local_urls = [
            u for u in re.findall(r"https?://[^\s\"'<>]+", html_doc)
            if not u.startswith(("http://www.w3.org/", "http://127.0.0.1", "http://localhost"))
        ]
        self.assertEqual(sorted(non_local_urls), sorted([*ENGINE_PROJECT_URLS.values(), *inert_cli_urls]))
        markup = html_doc.replace(_DASHBOARD_JS, "")
        self.assertEqual([u for u in non_local_urls if u in markup], [])
        self.assertNotIn('href: "https://github.com/tinfoilsh/', _DASHBOARD_JS)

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


# The project page of each engine. They are links that you select yourself, never something the page loads.
ENGINE_PROJECT_URLS = {
    "gliner": "https://github.com/urchade/GLiNER",
    "gemma": "https://ai.google.dev/gemma",
    "qwen": "https://github.com/QwenLM/Qwen3",
    "holo": "https://huggingface.co/Hcompany",
    "duck": "https://duckduckgo.com",
    "opencode": "https://github.com/anomalyco/opencode",
    "macos": "https://support.apple.com/guide/mac-help/mh40612/mac",
}


def _page_payload(html_doc: str) -> dict:
    match = re.search(r'<script id="dashboard-data" type="application/json">(.*?)</script>', html_doc, re.S)
    assert match is not None
    return json.loads(match.group(1))


def _js_block(start: str, end: str) -> str:
    begin = _DASHBOARD_JS.index(start)
    return _DASHBOARD_JS[begin:_DASHBOARD_JS.index(end, begin)]


class PrivacyShieldInterfaceTests(unittest.TestCase):
    """Structure and contract of the Overview / Models / Activity / Advanced interface."""

    # Every choice control, with the values it offers.
    EXPECTED_SEGMENTS = {
        "comms_personal_mode": {"off", "on_demand", "ask_first"},
        "web_search_policy_mode": {"off", "auto_minimize", "confirm_first", "always_ask"},
        "browser_interaction_mode": {"off", "read_only", "interactive_confirm", "interactive_auto"},
        "desktop_control_mode": {"off", "inspect", "interactive_confirm"},
        "image_policy_mode": {"strict", "local_only", "ask"},
        "execution_lane": {"masked_mirror", "local_hands", "single_target_cloud"},
        "sandbox_allow_edits": {True, False},
        "sandbox_git_mode": {"ask", "disabled"},
        "sandbox_action_approval": {"auto_safe", "ask_always", "off"},
        "sandbox_harness_mode": {"portable", "native_antigravity", "auto"},
        "reconciler_review_mode": {"auto", "always", "off"},
    }
    EXPECTED_SWITCHES = {
        "sandbox_prefer_deterministic_tables",
        "schema_exec_alias_columns",
        "mirror_auto_onboard_projects",
        "sandbox_allow_exec",
        "sandbox_inherit_workspace_rules",
        "sandbox_preflight_approval",
        "sandbox_allow_subagents",
    }

    def setUp(self) -> None:
        self.demo = render_dashboard_html(build_synthetic_demo_entries(), is_demo=True)

    def test_four_tabs_with_the_loop_first(self) -> None:
        self.assertEqual(
            re.findall(r'role="tab"[^>]*data-tab="([a-z]+)"', self.demo), ["overview", "models", "activity", "advanced"]
        )
        panels = re.findall(r'<div class="tab-panel[^"]*"[^>]*data-panel="([a-z]+)"( hidden)?>', self.demo)
        self.assertEqual(panels, [("overview", ""), ("models", " hidden"), ("activity", " hidden"), ("advanced", " hidden")])
        order = ['id="level-chip"', 'id="todo"', 'role="tablist"', 'id="loop-svg"', 'id="stage-nav"', 'data-stage="1"', 'id="panel-activity"']
        places = [self.demo.index(part) for part in order]
        self.assertEqual(places, sorted(places))
        self.assertIn('id="agent-btn" class="btn" type="button">Edit with AI agent</button>', self.demo)
        # The raw JSON is in Advanced, under Safety & history, and no longer on the Overview.
        self.assertNotIn("raw-config", self.demo)
        self.assertIn('section("raw", "Raw config JSON", "Read-only", el("pre", {', _js_block('["Safety & history", [', "groups.forEach("))
        for old in ("Never-Send Words", "Maximum Privacy", "Danger Zone"):
            self.assertNotIn(old, self.demo)
        # The tour of the design proposal is not part of the real page.
        self.assertNotIn("What changed", self.demo)

    def test_loop_has_the_seven_stages_and_each_opens_its_settings(self) -> None:
        self.assertEqual(re.findall(r'<section class="stage" data-stage="(\d)"', self.demo), list("1234567"))
        stages = _js_block("var STAGES = [", "];")
        self.assertEqual(
            re.findall(r'\{ short: "([^"]+)"', stages),
            [
                "Masking & Always Blocked", "Masked Folders & Private Files", "Masked Mirror & Sandbox", "Safe Tools",
                "Routing & Private Files", "Agents, Tools & Optional Local Add-ons", "Review & Apply",
            ],
        )
        loop = _js_block("function drawLoop() {", "function markLoop() {")
        for number in range(1, 8):
            self.assertIn(f"svg.appendChild(node({number}, ", loop)
        self.assertIn('role: "button", tabindex: "0"', loop)
        self.assertIn('"keydown"', loop)
        self.assertIn('text: n ? n + " " + s.chip : "All"', _DASHBOARD_JS)

    def test_page_uses_the_same_plain_terms_as_setup(self) -> None:
        markup = self.demo[: self.demo.index('<script id="dashboard-data"')]
        markup = re.sub(r"<style>.*?</style>", "", markup, flags=re.S)
        visible = html.unescape(re.sub(r"<[^>]+>", " ", markup))
        # Text the script writes: string literals with a space or a capital letter, not keys or class names.
        code = re.sub(r"^\s*//.*$", "", _DASHBOARD_JS, flags=re.M)
        code = code.replace(_js_block("var PLAIN_TERMS = [", "];"), "")
        spoken = [t for t in re.findall(r'"((?:[^"\\\n]|\\.)*)"', code) if re.search(r"[A-Z ]", t)]
        payload = _page_payload(self.demo)
        spoken += [ev["summary"] for ev in payload["analytics"]["recent_events"]]
        spoken += [ev["selected_model"] for ev in payload["analytics"]["recent_events"]]
        spoken += [reason["label"] for reason in payload["analytics"]["block_reasons"]]
        spoken += [rec[key] for rec in payload["control_state"]["recommendations"] for key in ("title", "detail", "impact")]
        retired = re.compile(
            r"airlock|control center|reconciler|hard safety floor|always stripped|name scorer|clean room|masked sandbox|"
            r"privacy mcp|sidecar|mirror diff|staged proposal|egress|re-?hydrat|\b(?:your|the|this|own) gateway\b|"
            r"STRICT (?:notes?|work|routing|files?)", re.I
        )
        for text in [visible, *spoken]:
            self.assertNotRegex(text, retired)
        for term in ("Privacy Shield", "Masked Mirror", "Sandbox", "Safe Tools", "Review & Apply", "Masking & Always Blocked", "Private Files", "Masked folders"):
            self.assertIn(term, visible)
        # Locked plain-English dashboard vocabulary: plain labels, zero "0 bytes out" / "0 cloud bytes", zero "X/10" scores.
        for label in ("Local AI", "Private Cloud AI (TEE)", "Frontier AI (Masked)", "People & Clients", "Optional Local Add-ons", "Not AI-reviewed"):
            self.assertIn(label, _DASHBOARD_JS)
        banned = re.compile(r"0 (?:cloud )?bytes (?:out|sent)|extra sensitive|protected folders?|zero-data-retention|\bZDR API\b|nightly name learning|STRICT\)|out of 10|\bTEE or ZDR\b", re.I)
        for text in [visible, *spoken]:
            self.assertNotRegex(text, banned)

    def test_stage_buttons_wrap_so_none_is_cut_off(self) -> None:
        rules = re.findall(r"\.stage-nav \{([^}]*)\}", self.demo)
        self.assertIn("flex-wrap: wrap", rules[0])
        self.assertIn("grid-template-columns: repeat(4, minmax(0, 1fr))", rules[1])
        for rule in rules:
            self.assertNotIn("overflow", rule)

    def test_every_element_the_script_needs_exists_once(self) -> None:
        markup = self.demo[: self.demo.index('<script id="dashboard-data"')]
        ids = re.findall(r'\bid="([^"]+)"', markup)
        self.assertEqual(len(ids), len(set(ids)))
        built_by_script = set(re.findall(r'\bid: "([^"]+)"', _DASHBOARD_JS)) | {"refresh-btn"}
        built_by_script |= {f"adv-{name}" for name in re.findall(r'section\("(\w+)", ', _DASHBOARD_JS)}
        for needed in set(re.findall(r'byId\("([^"]+)"\)', _DASHBOARD_JS)):
            self.assertTrue(needed in ids or needed in built_by_script, needed)

    def test_presets_exist_only_in_the_danger_zone_and_ask_first(self) -> None:
        # Overlapping presets are gone; Safety & Lockdown holds only the Lockdown kill-switch and Reset defaults.
        self.assertNotIn("var PRESETS = [", _DASHBOARD_JS)
        self.assertNotIn("How private should your AI be?", self.demo)
        overview = self.demo[self.demo.index('id="panel-overview"'): self.demo.index('id="panel-activity"')]
        self.assertNotIn("preset", overview.lower())
        self.assertGreater(self.demo.index('id="danger-root"'), self.demo.index('id="panel-advanced"'))

        # Both actions run only from the confirm panel, and reset has one single call.
        danger = _js_block("function buildDanger() {", "function openAdvanced(")
        self.assertIn('"Yes, reset all settings", resetDefaults, reset)', danger)
        self.assertIn("save({ lockdown: turningOn }", danger)
        self.assertEqual(_DASHBOARD_JS.count("resetDefaults"), 2)
        self.assertEqual(_DASHBOARD_JS.count('"/config/reset"'), 1)
        self.assertIn('text: "Reset defaults"', danger)
        self.assertIn('id: "lockdown-btn"', danger)
        self.assertNotRegex(_DASHBOARD_JS, r"\b(?:confirm|alert|prompt)\(")

    def test_tips_never_change_a_protection_level_or_replace_a_list(self) -> None:
        tips = _js_block("// ---- To do ----", "// ---- Protection level in the top bar ----")
        unsafe = set(re.findall(r'"(\w+)"', tips[tips.index("var UNSAFE_TIP_KEYS"): tips.index("];")]))
        self.assertLessEqual(
            {
                "lockdown", "default_engine", "private_files_mode", "execution_lane",
                "posture", "default_preset", "preset", "custom_strip_terms",
                "mirror_strict_allowlist", "mirror_strict_additions", "extra_system_prompt",
                "browser_allowed_domains", "desktop_allowed_apps",
            },
            unsafe,
        )
        self.assertNotIn("/recommendations/apply", _DASHBOARD_JS)
        self.assertIn("save(safePatch(rec.patch)", tips)
        for text in ('" waiting", "Preview"', '" your review", "Review"', '" needs a sync"', '"Local AI is offline"', '"Desktop Control needs permission"'):
            self.assertIn(text, tips)

    def test_each_choice_explains_itself_without_dot_meters(self) -> None:
        cards = _js_block("var CARDS = {", "var TEE_WORDS = ")
        options = re.findall(r"\{ values: \[.*?\}(?=,?\n)", cards)
        self.assertGreaterEqual(len(options), 28)
        for option in options:
            self.assertRegex(option, r'trade: "[^"]{10,}"')
            self.assertNotRegex(option, r"\b[pc]: \d")
        for key in (
            "sandbox_action_approval", "comms_personal_mode",
            "web_search_policy_mode", "browser_interaction_mode", "desktop_control_mode",
            "reconciler_review_mode", "execution_lane",
        ):
            chunk = cards[cards.index(f'key: "{key}"'):]
            self.assertGreaterEqual(len(re.findall(r"\{ values: ", chunk[: chunk.index("] }")])), 3, key)
        # The text of each choice is in the (i) next to the name of the setting.
        self.assertIn("return [o.label, o.trade]; })]", _js_block("function buildSettingCards(", "// One choice from a short list"))
        for old in ("\\u25cf", "\\u25cb", "\u25cf\u25cf", "Convenience"):
            self.assertNotIn(old, _DASHBOARD_JS)
        for name in ("run_tests", "run_verify", "create_task", "update_task"):
            self.assertIn(f'"{name}"', cards)

    def test_one_amber_line_shows_only_for_a_choice_that_can_send_or_change_more(self) -> None:
        cards = _js_block("var CARDS = {", "var TEE_WORDS = ")
        risky = {v: text for v, text in re.findall(r'\{ values: \["(\w+)"[^\]]*\][^\n]*?risk: "([^"]+)"', cards)}
        self.assertEqual(set(risky), {"interactive_auto", "single_target_cloud"})
        # Removed unsafe values must never reappear in CARDS.
        for removed in ("auto_apply", "auto_commit", "auto_commit_and_push", "permissive", "allow_masked"):
            self.assertNotIn(f'"{removed}"', cards)
        # Each choice that you start with is quiet.
        self.assertFalse(set(risky) & {str(v) for v in control_center.ControlCenterSettings().to_dict().values()})
        self.assertIn("if (risk) risk.set(!on && !reason && c.offRisk ? c.offRisk : \"\");", _DASHBOARD_JS)
        self.assertEqual(re.findall(r'type: "switch", label: "([^"]+)", offRisk:', cards), ["Local Math"])

    def test_connector_and_sandbox_controls_match_the_settings_contract(self) -> None:
        cards = _js_block("var CARDS = {", "var TEE_WORDS = ")
        chunks = re.split(r'\{ key: "', cards)[1:]
        segments: dict[str, set[object]] = {}
        switches: set[str] = set()
        for chunk in chunks:
            key = chunk[: chunk.index('"')]
            if 'type: "switch"' in chunk:
                switches.add(key)
            else:
                vals: set[object] = set()
                for group in re.findall(r"values: \[(.*?)\]", chunk):
                    for tok in re.findall(r'"(\w+)"|(\d+)|\b(true|false)\b', group):
                        if tok[0]:
                            vals.add(tok[0])
                        elif tok[1]:
                            vals.add(int(tok[1]))
                        elif tok[2]:
                            vals.add(tok[2] == "true")
                segments[key] = vals
        self.assertEqual(segments, self.EXPECTED_SEGMENTS)
        self.assertEqual(switches, self.EXPECTED_SWITCHES)

        # The value sent first must be one the gateway validates, for every key it already knows.
        base = control_center.ControlCenterSettings()
        for chunk in chunks:
            key = chunk[: chunk.index('"')]
            if key not in base.to_dict() or key in switches:
                continue
            for m_opt in re.finditer(r'\{ values: \[(?:"(\w+)"|(\d+)|(true|false))', chunk):
                if m_opt.group(1):
                    option: object = m_opt.group(1)
                elif m_opt.group(2):
                    option = int(m_opt.group(2))
                else:
                    option = m_opt.group(3) == "true"
                self.assertEqual(base.apply_patch({key: option}).to_dict()[key], option)

    def test_original_image_is_never_described_as_masked(self) -> None:
        img_card = _js_block('title: "Images & Screenshots"', "    addons: [")
        # Locked Decision #4: ONLY local_only and ask exist (no balanced auto-fallback, no permissive).
        self.assertIn('values: ["local_only", "strict"], label: "Local only"', img_card)
        self.assertIn('values: ["ask"], label: "Local first, ask before cloud"', img_card)
        self.assertNotIn('"balanced"', img_card)
        self.assertNotIn('"permissive"', img_card)
        self.assertIn("Raw pixels are never auto-forwarded to the cloud.", img_card)

    def test_sensitive_files_policy_has_four_choices_from_strict_to_open(self) -> None:
        # Stage 5 holds Default Engine (3 plain choices) and Private Files (2 choices: Local AI only vs Private Cloud AI (TEE), NO allow_masked).
        eng = _js_block("var DEFAULT_ENGINE_CHOICES = [", "\n  ];")
        self.assertEqual(
            re.findall(r'\{ id: "(\w+)", label: "([^"]+)", badge: "([^"]+)"', eng),
            [
                ("local_only", "Local AI", "Local only"),
                ("tee_or_zdr", "Private Cloud AI (TEE)", "Private Cloud (TEE)"),
                ("frontier_masked", "Frontier AI (Masked)", "Frontier (Masked)"),
            ],
        )
        priv = _js_block("var PRIVATE_FILES_CHOICES = [", "\n  ];")
        self.assertEqual(
            re.findall(r'\{ id: "(\w+)", label: "([^"]+)", badge: "([^"]+)"', priv),
            [
                ("local_only", "Local AI only", "Local only"),
                ("tee_or_zdr", "Private Cloud AI (TEE)", "Private Cloud (TEE)"),
            ],
        )
        self.assertNotIn("allow_masked", priv)
        self.assertNotIn("auto_send", priv)
        card = _js_block("function buildStrictPolicy() {", "// ---- Stage 6:")
        self.assertIn('info("Private Cloud AI (TEE)", TEE_INFO)', card)
        self.assertIn("Hardware TEE vs Policy ZDR", _DASHBOARD_JS)
        self.assertIn("Python does not verify cryptographic remote attestation quotes.", _DASHBOARD_JS)

    def test_extra_sensitive_policy_saves_both_settings_in_one_request(self) -> None:
        # Each Stage 5 setting saves cleanly and validates directly against ControlCenterSettings.
        for eng_val in ("local_only", "tee_or_zdr", "frontier_masked"):
            for priv_val in ("local_only", "tee_or_zdr"):
                after = control_center.ControlCenterSettings().apply_patch(
                    {"default_engine": eng_val, "private_files_mode": priv_val}
                ).to_dict()
                self.assertEqual(after["default_engine"], eng_val)
                self.assertEqual(after["private_files_mode"], priv_val)
        card = _js_block("function buildStrictPolicy() {", "// ---- Stage 6:")
        self.assertIn("save({ default_engine: c.id }", card)
        self.assertIn("save({ private_files_mode: c.id }", card)

    def test_extra_sensitive_policy_locks_every_cloud_choice_in_maximum_privacy(self) -> None:
        locks = _js_block("var LOCKED_IN_LOCKDOWN = {", "};")
        self.assertIn("default_engine: true, private_files_mode: true, mask_third_party_details: true, execution_lane: true,", locks)
        card = _js_block("function buildStrictPolicy() {", "// ---- Stage 6:")
        self.assertIn('lockReason("default_engine")', card)
        self.assertIn('lockReason("private_files_mode")', card)
        self.assertIn("b.disabled = engLocked;", card)
        self.assertIn("b.disabled = privLocked;", card)

    def test_sensitive_files_policy_is_in_stage_5_and_links_to_the_labels(self) -> None:
        stage_5 = self.demo[self.demo.index('data-stage="5" aria-labelledby'): self.demo.index('data-stage="6" aria-labelledby')]
        self.assertLess(stage_5.index('id="strict-policy-root"'), stage_5.index('id="gate-cards"'))
        self.assertIn('title: "Default Engine", id: "default-engine-title"', _DASHBOARD_JS)
        self.assertIn('title: "Private Files", id: "strict-policy-title"', _DASHBOARD_JS)
        policy = _js_block("function buildStrictPolicy() {", "// ---- Stage 6:")
        self.assertIn('button("Label files in Stage 2", "link-btn", function () { goTo(2, "strict-title"); })', policy)
        self.assertIn("privateFilesMode()", _js_block("function maskingChoices() {", "function choicesChanged("))
        loop = _js_block("function drawLoop() {", "function markLoop() {")
        self.assertIn('pill(L.rule, "Private Files", r[1]', loop)
        self.assertIn('pill(L.pill, "Default Engine", last[0]', loop)
        self.assertIn('"Private File", "Private Files"', _js_block("function loopFacts(", "function drawLoop() {"))

    def test_zero_retention_model_settings(self) -> None:
        self.assertIn('modelList("openweight_zdr_model", teeOptions, {', _DASHBOARD_JS)
        self.assertIn("onChange(key, name);", _js_block("function modelList(key, options, add) {", "// Lists the models that your model app reports"))
        self.assertIn('function teeActive() { return defaultEngine() === "tee_or_zdr" || privateFilesMode() === "tee_or_zdr"; }', _DASHBOARD_JS)
        self.assertIn("Private Cloud AI (TEE)", _DASHBOARD_JS)

    def test_advanced_tab_keeps_every_technical_setting(self) -> None:
        advanced = _js_block("// ---- Advanced settings ----", "// ---- Demo data ----")
        services = _js_block("var SERVICES = [", "];")
        for key in (
            "lockdown",
            "extra_system_prompt",
            "sandbox_max_turns", "sandbox_max_wall_seconds", "sandbox_subagent_max_parallel", "mirror_mode", "default_cloud_target",
            "browser_allowed_domains", "desktop_allowed_apps",
            "encrypt_pseudonym_maps",
        ):
            self.assertIn(f'"{key}"', advanced)
        # Three groups, and the search engine is now in the window of its pill.
        self.assertEqual(re.findall(r'^      \["([^"]+)", \[$', advanced, re.M), ["Tune", "Test", "Safety & history"])
        self.assertEqual(
            re.findall(r'section\("(\w+)", "', advanced),
            ["routing", "prompt", "engine", "web", "simulator", "ab", "quality", "keys", "floor", "rollback", "raw"],
        )
        search = _js_block("function searchParts() {", "function browserParts() {")
        for key in ("web_search_backend", "searxng_url"):
            self.assertIn(f'"{key}"', search)
        for key in ("local_chat", "local_vision"):
            self.assertIn(f'"{key}_url"', services)
            self.assertIn(f'"{key}_model"', services)
        for retired in ("local_embed", "local_rerank", "local_digest"):
            self.assertNotIn(retired, services)
        for route in ("/sandbox", "/ab-test", "/config/reset", "/config/rollback"):
            self.assertIn(f'controlApiBase + "{route}"', _DASHBOARD_JS)

    def test_no_setting_is_unreachable(self) -> None:
        # The lock list and the safety lists only name settings. They are not controls, so they do not count here.
        code = _DASHBOARD_JS.replace(_js_block("var LOCKED_IN_LOCKDOWN = {", "};"), "")
        code = code.replace(_js_block("var UNSAFE_TIP_KEYS = [", "];"), "")
        for key in control_center.ControlCenterSettings().to_dict():
            if key in ("schema_version", "updated_at"):
                continue
            self.assertIn(key, _DASHBOARD_JS, f"{key} has no control in the dashboard")
            # Something on the page also writes it: a control with this key, or a patch that holds it.
            writes = (
                f'key: "{key}"', f"save({{ {key}:", f"{key}: ", f'", "{key}"', f'"{key}", function', f'onChange("{key}"', f'"{key}", [',
                f'modelList("{key}"', f'key = "{key}"', f'ocr = "{key}"',
            )
            service = re.fullmatch(r"(local_chat|local_vision)_(url|model)", key)
            if service:
                self.assertIn(f'modelParts("{service[1]}"', code)
                self.assertIn('var key = service + "_model"', code)
                self.assertIn('service + "_url", [', code)
                continue
            self.assertTrue(any(w in code for w in writes), f"{key} is named, but nothing changes it")

    def test_demo_shield_feed_is_synthetic_with_blur_and_clear(self) -> None:
        events = _page_payload(self.demo)["shield_events"]
        self.assertEqual(events, build_synthetic_shield_events())
        pairs = {(i["original"], i["placeholder"]) for e in events for i in e["hidden_items"]}
        self.assertIn(("Alex Rivera", "[PERSON_1]"), pairs)
        self.assertIn(("alex@example.com", "[EMAIL_1]"), pairs)
        self.assertIn("Kept on your device (never sent to cloud):", _DASHBOARD_JS)
        # Real values start hidden on every visit, and while hidden they are not in the page at all.
        self.assertIn("var revealed = false;", _DASHBOARD_JS)
        self.assertIn("else if (revealed) original = ", _DASHBOARD_JS)
        self.assertIn('id="blur-btn"', self.demo)
        self.assertIn('id="clear-shield-btn"', self.demo)
        self.assertIn('"/shield-events/clear"', _DASHBOARD_JS)
        self.assertIn('"/api/shield-events/clear"', _DASHBOARD_JS)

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

    def test_older_settings_without_new_keys_still_render(self) -> None:
        payload = _page_payload(render_dashboard_html([], control_state={"settings": {"posture": "balanced"}}))
        self.assertEqual(payload["control_state"]["settings"], {"posture": "balanced"})
        self.assertIn("Your Privacy Shield version does not offer this yet.", _DASHBOARD_JS)

    def test_setup_wizard_link_follows_the_page_kind(self) -> None:
        live = render_dashboard_html([], live_api_path="/v1/audit/recent", control_api_base="/v1/control", control_token="t" * 32)
        self.assertIn('href="/setup">Setup Wizard (/setup)</a>', live)
        # The published demo has no gateway behind it, so it links to the guide file next to it.
        self.assertIn('href="architecture-guide.html">Setup Wizard (/setup)</a>', self.demo)
        self.assertTrue((REPO_ROOT / "docs" / "architecture-guide.html").is_file())
        self.assertNotIn("Setup Wizard", render_dashboard_html([]))

    def test_each_stage_holds_its_own_settings(self) -> None:
        masker = _js_block("function buildMasking() {", "// ---- Models ----")
        self.assertIn('setting: "custom_strip_terms"', masker)
        self.assertIn('setting: "mask_third_party_details"', masker)
        self.assertIn("Plain: Dates, Amounts", masker)
        self.assertNotIn('el("select"', masker)
        self.assertIn("save({ custom_strip_terms: list }", masker)
        for client in ("Claude Code", "Codex", "OpenCode", "T3 Code"):
            self.assertIn(f'name: "{client}"', _DASHBOARD_JS)
        for command in ("show", "set ", "strip ", "strict ", "schema"):
            self.assertIn(f"privacy-gateway-v2 config {command}", _DASHBOARD_JS)

        starts = [self.demo.index(f'<section class="stage" data-stage="{n}"') for n in range(1, 8)]
        starts.append(self.demo.index('id="panel-models"'))
        for number, roots in enumerate(
            (
                ("masking-root",), ("folders-root", "folder-cards", "strict-allowlist-root"), ("mirror-cards",),
                ("connector-cards", "tool-cards"), ("strict-policy-root", "gate-cards"), ("apps-root",),
                ("pending-root", "review-cards"),
            )
        ):
            for root in roots:
                self.assertIn(f'id="{root}"', self.demo[starts[number]: starts[number + 1]])

    def test_pending_edits_ask_before_they_force(self) -> None:
        block = _js_block("// ---- Pending edits ----", "// ---- Folders ----")
        self.assertIn('force ? { force: true } : {}', block)
        self.assertEqual(block.count('decideEdit(id, "apply", true)'), 1)
        self.assertIn('text: "Force Apply Anyway"', block)
        self.assertIn("err.status === 409 && !forced", block)
        self.assertIn("0 pending edits", block)

    def test_live_reads_send_the_control_token_and_previews_send_nothing(self) -> None:
        lists = _js_block("// ---- Live lists", "// ---- Pending edits ----")
        self.assertIn('request(controlApiBase + "/" + kind + query)', lists)
        self.assertIn('if (!liveWritable) first = controlApiBase && !ON_THIS_COMPUTER ? "remote" : "preview";', lists)
        # The gateway decides who may read the lists, so a page on a private Tailscale address asks too.
        self.assertNotIn('else if (!ON_THIS_COMPUTER) first = "remote";', lists)
        self.assertIn('else if (code === "loopback_only") list.state = "remote";', lists)
        self.assertIn('show only on this computer or over your private Tailscale network (not on public links)."', lists)
        self.assertNotIn("show only on the computer that runs Privacy Shield", _DASHBOARD_JS)
        self.assertIn("if (NO_LIST[list.state] || list.busy) return Promise.resolve();", lists)
        self.assertRegex(_DASHBOARD_JS, r'/mirrors/preview\?project=.*encodeURIComponent\(path\)\)')
        for route in ("/mirrors/onboard", "/mirrors/sync", "/mirrors/remove"):
            self.assertIn(f'controlApiBase + "{route}"', _DASHBOARD_JS)
        self.assertIn('if (controlToken) opts.headers = { "X-Privacy-Control-Token": controlToken };', _DASHBOARD_JS)

    def test_request_attaches_control_token_automatically_to_all_get_reads(self) -> None:
        req_fn = _js_block("function request(", "function postFirst(")
        self.assertIn("function request(url, body) {", req_fn)
        self.assertNotIn("guarded", req_fn)
        self.assertEqual(_DASHBOARD_JS.count("fetch("), 1)
        self.assertEqual(req_fn.count("fetch("), 1)
        header_line = 'if (controlToken) opts.headers = { "X-Privacy-Control-Token": controlToken };'
        self.assertIn(header_line, req_fn)
        # Token header for GET reads is attached before the POST branch and is not gated on liveWritable.
        token_pos = req_fn.index(header_line)
        post_pos = req_fn.index("if (body !== undefined) {")
        self.assertLess(token_pos, post_pos)
        self.assertNotIn("liveWritable", req_fn[:post_pos])
        self.assertNotIn("undefined, true", _DASHBOARD_JS)
        # All same-origin GET reads (/v1/control/models/probe, /v1/control/state?slim=1, /v1/audit/recent,
        # /v1/control/capabilities, /v1/control/mirrors, /v1/control/proposals, /v1/control/mirrors/preview,
        # and /v1/control/activity) flow through request().
        self.assertIn('var STATE_URL = controlApiBase + (usesApiBase ? "/dashboard" : "/state");', _DASHBOARD_JS)
        for call in (
            'request(controlApiBase + "/models/probe")',
            'request(controlApiBase ? STATE_URL + (slim && !usesApiBase ? "?slim=1" : "") : state.live_api_path + "?limit=500")',
            'request(controlApiBase + "/capabilities")',
            'request(controlApiBase + "/" + kind + query)',
            'request(controlApiBase + "/mirrors/preview?project=" + encodeURIComponent(folder) + "&path=" + encodeURIComponent(path))',
            'request(controlApiBase + ACTIVITY_ROUTE)',
        ):
            self.assertIn(call, _DASHBOARD_JS)
        live_payload = _page_payload(
            render_dashboard_html([], live_api_path="/v1/audit/recent", control_api_base="/v1/control", control_token="t" * 32)
        )
        self.assertEqual(live_payload["live_api_path"], "/v1/audit/recent")
        self.assertEqual(live_payload["control_api_base"], "/v1/control")
        self.assertEqual(live_payload["control_token"], "t" * 32)
        self.assertIn("Private Files stay blocked on this computer", _js_block("function healthHelp(service) {", "function chatSetup() {"))

    def test_activity_uses_the_gateway_threads_or_groups_its_own_log(self) -> None:
        threads = _js_block("// ---- Activity: threads ----", "// ---- Activity: numbers")
        self.assertIn('var ACTIVITY_ROUTE = "/activity?limit=50";', threads)
        self.assertIn("request(controlApiBase + ACTIVITY_ROUTE)", threads)
        self.assertIn('err.status === 404 || err.status === 403 ? "embedded"', threads)
        self.assertIn("if (activity.threads) {", threads)
        self.assertIn('["thread_key", "thread_id", "session_id"]', threads)
        self.assertIn('"Sent with details hidden" : "Local only"', _DASHBOARD_JS)
        self.assertNotIn("masked egress", self.demo.lower())
        for part in ("thread-search", "thread-list", "thread-detail", "timeline-box", "block-reasons", "log-body"):
            self.assertIn(f'id="{part}"', self.demo)

    def test_first_paint_does_not_wait_for_the_gateway(self) -> None:
        start = _DASHBOARD_JS[_DASHBOARD_JS.index("  // First paint uses only the data in this page."):]
        self.assertLess(start.index("renderAll();"), start.index("setTimeout(function () {"))
        self.assertGreater(start.index("loadLists();"), start.index("setTimeout(function () {"))
        self.assertNotIn("request(", start)

    def test_demo_lists_are_made_up_and_only_in_the_demo(self) -> None:
        lists = _page_payload(self.demo)["demo_lists"]
        self.assertTrue(all(m["project_id"].startswith("demo-") for m in lists["mirrors"]))
        self.assertTrue(all(p["proposal_id"].startswith("prop_demo") for p in lists["proposals"]))
        self.assertNotIn("demo_lists", _page_payload(render_dashboard_html([])))
        live = render_dashboard_html(
            [], live_api_path="/v1/audit/recent", control_api_base="/v1/control", control_token="t" * 32, is_demo=True
        )
        self.assertNotIn("demo_lists", _page_payload(live))

    def test_agents_stage_has_no_apps_and_no_subagent_number(self) -> None:
        self.assertIn('{ short: "Agents, Tools & Optional Local Add-ons", chip: "Agents"', _DASHBOARD_JS)
        self.assertIn(">Agents, Tools &amp; Optional Local Add-ons</h2>", self.demo)
        self.assertNotIn("AI Apps", self.demo)
        agents = _js_block("    apps: [", "    addons: [")
        self.assertNotIn("sandbox_subagent_max_parallel", agents)
        self.assertIn('label: "Allow subagents"', agents)
        for client in ("claude", "codex", "opencode", "t3"):
            self.assertIn(f'{{ id: "{client}", name: "', _js_block("var APPS = [", "\n  ];"))
        self.assertIn("adjustable in Advanced", agents)
        advanced = _js_block("function buildAdvanced() {", "function rollbackView() {")
        self.assertIn('liveRange("Max parallel subagents", "sandbox_subagent_max_parallel", 1, 5, 1', advanced)

    def test_work_limits_are_only_in_advanced(self) -> None:
        cards = _js_block("var CARDS = {", "var TEE_WORDS = ")
        for key in ("sandbox_max_wall_seconds", "sandbox_max_turns", "Work limits"):
            self.assertNotIn(key, cards)
        self.assertIn('{ key: "sandbox_allow_exec", type: "switch", label: "Let your AI run code and tests" }', cards)

    def test_masker_uses_two_columns_and_one_on_a_phone(self) -> None:
        # Stage 1 collapsed per-entity matrix into Locked Always Blocked + single mask_third_party_details switch (Dates & Amounts plain).
        masker = _js_block("function buildMasking() {", "// Optional local model")
        self.assertIn('title: "Always Blocked"', masker)
        self.assertIn('title: "Third-party names, contacts & places"', masker)
        self.assertIn('title: "People & Clients"', masker)
        self.assertIn("Plain: Dates, Amounts", masker)

    def test_sensitive_files_only_get_a_label_in_stage_2(self) -> None:
        block = _js_block("function buildStrictAllowlist() {", "// ---- Note preview ----")
        self.assertNotIn("save({ mirror_exclude_strict", _DASHBOARD_JS)
        self.assertNotIn("mirror_exclude_strict", block)
        self.assertIn('[["strict", "Sensitive"], ["allow", "Normal"]]', _js_block("function labelToggle(", "function whyLabel("))
        self.assertIn("Label soft-detected Private Files. Choose where Private Files run in ", block)
        self.assertIn("Mark Normal applies only to soft-detected notes", block)
        self.assertIn('text: "Stage 5", onclick: function () { goTo(5, "strict-policy-title"); }', block)
        # One save holds both lists, so a file is never in the two of them halfway.
        self.assertIn(
            "save(supportedPatch({ mirror_strict_allowlist: allow, mirror_strict_additions: extra })",
            _js_block("function setLabels(", "function dropRule("),
        )
        self.assertEqual(re.findall(r"var MAX_LABELS = (\d+);", _DASHBOARD_JS), ["1000"])

    def test_folder_switcher_is_tabs_or_one_dropdown(self) -> None:
        block = _js_block("function buildStrictAllowlist() {", "// ---- Note preview ----")
        self.assertIn("if (folders.length >= 5) {", block)
        self.assertIn('f.id + (f.hidden ? "" : " \\u2014 " + count(f) + " sensitive")', block)
        self.assertIn('role: "tablist"', block)
        self.assertIn('"aria-selected": String(f === now)', block)
        self.assertIn("Number(b.extra > 0) - Number(a.extra > 0) || a.id.localeCompare(b.id)", block)
        # First the folder you chose, then the first one with files, then the first one.
        chosen = _js_block("function currentFolder(folders) {", "function groupSection(")
        self.assertLess(chosen.index("f.id === strictFolder"), chosen.index("f.rows.length"))
        self.assertIn("return first || folders[0];", chosen)
        self.assertIn('"0 Sensitive Files found in " + now.id + "."', block)
        tab = re.search(r"\.folder-tab \{([^}]*)\}", self.demo)
        assert tab is not None
        self.assertIn("border-bottom: 3px solid transparent", tab.group(1))
        self.assertNotIn("border-radius", tab.group(1))
        self.assertGreater(len(_page_payload(self.demo)["demo_lists"]["mirrors"]), 1)

    def test_file_rows_keep_two_columns_and_say_why(self) -> None:
        row_css = re.search(r"\.strict-row \{([^}]*)\}", self.demo)
        assert row_css is not None
        for rule in ("display: grid", "grid-template-columns: minmax(0, 1fr) auto", "align-items: center", "gap: 12px"):
            self.assertIn(rule, row_css.group(1))
        path_css = re.search(r"\.strict-row \.strict-path \{([^}]*)\}", self.demo)
        assert path_css is not None
        for rule in ("overflow: hidden", "text-overflow: ellipsis", "white-space: nowrap"):
            self.assertIn(rule, path_css.group(1))
        self.assertNotRegex(self.demo, r"\.strict-row \.seg \{ width: 100%")
        row = _js_block("function fileRow(", "// ---- Folder and file explorer ----")
        self.assertEqual(row.count("title: row.path"), 2)
        self.assertIn("openNote(folder, row.path, why)", row)
        self.assertIn('class: "file-why"', row)

    def test_every_reason_code_has_plain_words(self) -> None:
        block = _js_block("var REASON_WORDS = Object.assign(Object.create(null), {", "\n  });")
        words = dict(re.findall(r'(\w+): "([^"]+)"', block))
        self.assertEqual(words, {
            "blood_dosage": "Blood panel / dosage", "clinical_terms": "Health terms", "iban": "Bank account (IBAN)", "national_id": "National ID (BSN)",
            "payment_card": "Payment card", "tax_finance": "Tax & finance", "hard_secret": "Secret / key pattern",
            "hard_floor_secret_blocked": "Secret / ID / card (locked)", "legal_hr": "Legal & HR",
            "personal_note": "Personal / diary", "strict_folder": "Sensitive folder", "explicit_strict_tag": "Tagged STRICT",
            "manual_sensitive": "Marked by you", "sensitive_content": "Sensitive content",
        })
        known = getattr(masked_mirror, "VALID_SENSITIVE_REASONS", None)
        if known is not None:
            self.assertEqual(set(words), set(known))
        # The demo shows a reason for each Sensitive File, also in the group "Other".
        for mirror in _page_payload(self.demo)["demo_lists"]["mirrors"]:
            listed = [path for paths in mirror["strict_groups"].values() for path in paths]
            self.assertEqual(sorted(listed), sorted(mirror["strict_reasons"]))
            self.assertLessEqual(set(mirror["strict_reasons"].values()), set(words))
            self.assertEqual(mirror["strict_excluded_count"], len(listed))

    def test_manual_labels_and_file_explorer(self) -> None:
        block = _js_block("// ---- Sensitive Files ----", "// ---- Note preview ----")
        for part in (
            "Manually select sensitive files", "For example reports/** or notes/plan.md", 'text: "Mark Sensitive"', 'text: "Mark Normal"',
            '"/mirrors/files?project=" + encodeURIComponent(ex.folder) + "&q=" + encodeURIComponent(query.q) + "&prefix=" + encodeURIComponent(query.prefix) + "&limit="',
            "var FILES_LIMIT = 60;", '"data-explorer-folder": path', '"Folder rule: " + (now === "strict"', "mine.filter(isRule)", "err.status === 404",
        ):
            self.assertIn(part, block)
        # Only a wildcard makes a rule chip. A single file keeps its label in the list.
        self.assertIn(r"function isRule(entry) { return /[*?\[]/.test(entry); }", block)
        self.assertNotIn('class: "word-chip"', block)
        # The most precise label wins, and Sensitive wins a tie, the same as in the gateway.
        self.assertIn("var best = extra.score >= normal.score ? extra : normal;", block)
        self.assertIn('if (path === "/mirrors/files") return ok(demoFiles(url));', _DASHBOARD_JS)
        demo_lists = _page_payload(self.demo)["demo_lists"]
        for mirror in demo_lists["mirrors"]:
            self.assertEqual(mirror["tracked_files"], len(demo_lists["files"][mirror["project_id"]]))

    def test_folder_form_and_cards_have_no_folder_type(self) -> None:
        self.assertIn('{ source_path: path, profile: "auto" }', _DASHBOARD_JS)
        for old in ("folder-kind", "Find the type for me", '"Notes" : "Code"'):
            self.assertNotIn(old, _DASHBOARD_JS)

    def test_models_tab_has_one_row_of_engines_for_each_job(self) -> None:
        panel = self.demo[self.demo.index('id="panel-models"'): self.demo.index('id="panel-activity"')]
        self.assertIn('id="models-root"', panel)
        self.assertIn('id="models-tools"', panel)
        build = _js_block("function buildModels() {", "// ---- Stage 5:")
        self.assertEqual(
            re.findall(r'role: "(\w+)", id: "[\w-]+", icon: "\w+", title: ("[^"]+"|LEARNER_TITLE \+ " \(GLiNER\)"), pills: \[([^\]]+)\]', build),
            [
                ("local_vision_ocr", '"Local Vision & OCR"', '"vision"'),
                ("local_browser_desktop", '"Optional Local Browser & Desktop"', '"holo", "browse", "desktop"'),
                ("local_chat_sensitive", '"Local AI Chat"', '"chat"'),
                ("auto_improve_entity_masker", 'LEARNER_TITLE + " (GLiNER)"', '"gliner"'),
                ("private_ai_tee", '"Private Cloud AI (TEE)"', '"tee"'),
            ],
        )
        self.assertIn('ocr = "enable_ocr_fallback"', build)
        for old in ("Frontier AI)", "frontier_agents_subagents", "agentControls", "modelLine(", "modelPicker("):
            self.assertNotIn(old, _DASHBOARD_JS)
        for control in ('modelParts("local_chat"', 'modelParts("local_vision"', 'modelList("openweight_zdr_model"', 'liveText("Address", service + "_url"'):
            self.assertEqual(_DASHBOARD_JS.count(control), 1, control)
        self.assertIn("models|activity|advanced", _DASHBOARD_JS)

    def test_only_tee_models_are_offered_and_a_custom_model_gets_an_honest_label(self) -> None:
        providers = _js_block("var TEE_PROVIDERS = [", "var TEE_MODELS = [")
        prov_ids = re.findall(r'id: "(tinfoil|maple|openrouter_tee)"', providers)
        self.assertEqual(prov_ids, ["tinfoil", "maple", "openrouter_tee"])
        models = _js_block("var TEE_MODELS = [", "\n  ];")
        ids = re.findall(r'\{ id: "([^"]+)"', models)
        self.assertEqual(ids, ["google/gemma-4-31b-it:tee", "deepseek/deepseek-v4.1-flash-1214:tee"])
        options = _js_block("function teeOptions(saved) {", "function teeControls() {")
        self.assertIn("teeTrustLevel(prov, m.id)", options)
        self.assertIn("Recommended \\u00b7 Verified E2EE", options)
        self.assertIn("Recommended \\u00b7 Provider-declared TEE", options)
        self.assertIn("Policy ZDR", options)
        controls = _js_block("function teeControls() {", "// One row for each job")
        self.assertIn('text: "Use custom model\\u2026"', controls)
        self.assertIn("function inTee(id) { return /:tee$/i.test(", _DASHBOARD_JS)
        # Factual Hardware TEE vs Policy ZDR tooltip — never claims Python verifies remote attestation.
        self.assertIn("Hardware TEE vs Policy ZDR", _DASHBOARD_JS)
        self.assertIn("Python does not verify cryptographic remote attestation quotes.", _DASHBOARD_JS)

    def test_stage_4_holds_safe_tools_and_stage_5_the_final_gate(self) -> None:
        cards = _js_block("var CARDS = {", "var TEE_WORDS = ")
        tools = cards[cards.index("    tools: ["): cards.index("    gate: [")]
        self.assertEqual(
            re.findall(r'^        title: "([^"]+)"', tools, re.M),
            ["Personal Chats", "Built-in actions", "Local Math", "Alias table column names (col_1, col_2)"],
        )
        gate = cards[cards.index("    gate: ["): cards.index("    apps: [")]
        self.assertIn('label: "Ask before the Sandbox starts"', gate)
        guard = _js_block('title: "Outbound Leak Guard"', "}));")
        self.assertIn('text: "Always on"', guard)
        self.assertNotIn("buildSwitch", guard)
        self.assertIn(
            '"Local first, ask before cloud"', _js_block('title: "Images & Screenshots"', "    addons: [")
        )
        self.assertNotIn("strict_file_policy", cards)

    def test_personal_chats_go_from_strict_to_open(self) -> None:
        self.assertEqual(
            [(value, label) for value, label, _ in self._options("comms_personal_mode")],
            [("off", "Never"), ("ask_first", "Ask each time"), ("on_demand", "Allow (masked)")],
        )

    def test_desktop_control_copy_matches_what_the_safety_gate_asks(self) -> None:
        card = _js_block('title: "Desktop Control (Optional Add-on)"', "    review: [")
        self.assertIn('label: "Use, with approval"', card)
        self.assertIn("Terminal, Finder, password managers, Keychain, System Settings, Obsidian, Activity Monitor, Disk Utility, and Console are always blocked.", card)
        self.assertFalse(DesktopAgentConfig().confirm_all_mutations)
        self.assertIn("always asks before pay, send, submit, delete, or upload", card)
        self.assertNotIn("every click", card)

    def test_desktop_driver_window_has_two_steps_and_a_live_check(self) -> None:
        status = _js_block('name: function () { return "macOS Desktop Driver"; }', "function engineStatus(")
        self.assertIn("screen_recording_granted", status)
        self.assertIn("accessibility_granted", status)
        self.assertIn('["Ready", "good"] : ["Needs permission", "ask"]', status)
        self.assertNotIn("Not installed", status)
        window_js = _js_block("var DESKTOP_STEPS = [", "// ---- ")
        self.assertEqual(
            re.findall(r'key: "([^"]+)", field: "([^"]+)", title: "([^"]+)", grantLabel: "([^"]+)", desc: "[^"]+", pane: "(\w+)"', window_js),
            [
                ("screen_recording", "screen_recording_granted", "Screen Recording", "Grant Screen Recording", "Privacy_ScreenCapture"),
                ("accessibility", "accessibility_granted", "Accessibility", "Grant Accessibility", "Privacy_Accessibility"),
            ],
        )
        self.assertIn("grant_target_name", window_js)
        self.assertIn('request(controlApiBase + "/desktop/request-permission", { permission: step.key })', window_js)
        self.assertIn('"Granted"', window_js)
        self.assertIn('"Missing"', window_js)
        self.assertIn('"Unknown"', window_js)
        self.assertIn('"Open Settings"', window_js)
        self.assertIn('"Manual Terminal commands"', window_js)
        self.assertIn('copyBox(\'open "x-apple.systempreferences:com.apple.preference.security?\' + step.pane', window_js)
        self.assertIn('checkButton("Re-check status"', window_js)
        self.assertIn("macOS update", window_js)
        self.assertIn("from another device", window_js)
        for forbidden_dom in ("innerHTML", "outerHTML", "insertAdjacentHTML"):
            self.assertNotIn(forbidden_dom, window_js)
        self.assertIn("loadCapabilities().catch(showError)", _js_block("function checkButton(", "// ---- Desktop driver"))
        self.assertIn('request(controlApiBase + "/capabilities")', _js_block("function loadCapabilities() {", "function projectLink("))

    def test_private_ai_model_setup_steps(self) -> None:
        guide = _js_block("function teeControls() {", "// One row for each job")
        for part in (
            "tinfoil-proxy",
            "http://127.0.0.1:3301/v1",
            "chmod 600 ~/.config/tinfoil/api-key",
            "maple-proxy",
            "http://127.0.0.1:8080/v1",
            "chmod 600 ~/.config/maple/api-key",
            "OpenRouter",
            "chmod 600 ~/.config/openrouter/api-key",
            "OpenRouter terminates HTTPS and sees plaintext before forwarding to the enclave.",
            "Stage 5",
        ):
            self.assertIn(part, guide)
        self.assertNotIn("AI_PRIVACY_KIT_ZDR_API_KEY", _DASHBOARD_JS)

    def test_kept_local_threads_say_what_stayed(self) -> None:
        threads = _js_block("// ---- What stayed on this computer ----", "function narrow() {")
        self.assertIn("Kept 100% on your device \\u00b7 Stays on this Mac", threads)
        self.assertIn("kept ? keptBox(t) :", threads)
        for part in ("stayed local", "kept local", "private details", "Handled by", "Sensitivity", "Why it stayed local: "):
            self.assertIn(part, threads)
        # The AI agent reads the masked result of a Privacy Shield tool, so those threads get other words.
        self.assertIn("Your AI agent got only the masked result.", threads)
        self.assertIn(f'"{PRIVACY_MCP_SERVER_NAME}"', threads)
        turns = _js_block("function normalizeTurn(", "function buildThreads() {")
        for key in ("permanently_removed_counts", "reversibly_masked_counts", "table_rows_kept_local", "private_messages_filtered", "items_protected"):
            self.assertIn(f'"{key}"' if key != "items_protected" else "ev.items_protected", turns)
        self.assertIn('title = plain(firstOf(given, ["label", "title"]))', turns)

    def test_tips_show_now_and_the_upgrade_and_skip_old_notes(self) -> None:
        tips = _js_block("// ---- To do ----", "// ---- Protection level in the top bar ----")
        for part in ('[["Now", tip.now], ["With this change", tip.then]]', "With this upgrade", "tighten_strict_pruning", "leak_guard_stopped", "leak guard stopped"):
            self.assertIn(part, tips)
        for label in ("Preview", "Review", "Sync now", "Fix", "Check", "Set up", "Show"):
            self.assertIn(f'"{label}"', tips)
        recs = control_center.compute_recommendations(
            {
                "kpis": {"strict_total": 9, "strict_zero_egress_pct": 10.0},
                "block_reasons": [{"code": "outbound_leak_blocked", "count": 3}],
            },
            control_center.ControlCenterSettings(),
        )
        words = set(re.findall(r"^    (\w+): \[", _js_block("var TIP_WORDS = {", "\n  };"), re.M))
        skipped = re.compile(r"^(?:" + re.search(r"NOT_A_TIP = /\^\(\?:([^)]*)\)/", tips).group(1) + ")")
        for rec in recs:
            self.assertTrue(rec["id"] in words or skipped.match(rec["id"]), rec["id"])

    def test_refresh_forces_a_mirror_scan_and_activity_polls_the_slim_state(self) -> None:
        self.assertIn('list.rescan ? "?refresh=1" : ""', _DASHBOARD_JS)
        self.assertIn('loadList("mirrors", true);', _js_block('refreshBtn.addEventListener("click"', "setInterval("))
        poll = _js_block("setInterval(function () {", "}, 15000);")
        self.assertIn('var slim = activeTab === "activity" && activity.state === "ready";', poll)
        self.assertIn("refreshLive(slim)", poll)
        self.assertIn('slim && !usesApiBase ? "?slim=1" : ""', _DASHBOARD_JS)
        # The totals then come from the activity answer.
        self.assertIn("state.analytics = mergeAnalytics(data.analytics)", _DASHBOARD_JS)

    def test_script_never_writes_markup(self) -> None:
        self.assertNotRegex(self.demo[: self.demo.index('<script id="dashboard-data"')], r"<[^>]*\son[a-z]+\s*=")
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "DOMParser", "createContextualFragment", "srcdoc", "eval("):
            self.assertNotIn(sink, _DASHBOARD_JS)

    def test_strict_groups_match_the_gateway(self) -> None:
        block = _js_block("var STRICT_GROUPS = [", "];")
        groups = {g: set(w.split()) for g, w in re.findall(r'id: "(\w+)", title: "[^"]+", words: "([^"]*)"', block)}
        self.assertEqual(tuple(groups), proxy_module._STRICT_GROUP_ORDER)
        for name, tokens in proxy_module._STRICT_GROUP_TOKENS.items():
            self.assertEqual(groups[name], set(tokens), name)
        self.assertEqual(
            re.findall(r'title: "([^"]+)"', block), ["Health", "Tax & Payroll", "Legal & HR", "Personal", "Other"]
        )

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

    def test_published_demo_page_is_current(self) -> None:
        page = (REPO_ROOT / "docs" / "dashboard.html").read_text(encoding="utf-8")
        self.assertIn(html.escape(dashboard_csp_header(), quote=True), page)
        self.assertIn(f"<script>{_DASHBOARD_JS}</script>", page)

        def without_time(doc: str) -> str:
            return re.sub(r'"generated_at":"[^"]*"', "", doc)

        self.assertEqual(without_time(page), without_time(self.demo))

    def test_v21_polish_csp_parity_tip_now_stripping_thread_arrays_and_gpt_oss(self) -> None:
        # 1. docs/dashboard.html inline <script> SHA-256 matches dashboard_csp_header() verbatim.
        page = (REPO_ROOT / "docs" / "dashboard.html").read_text(encoding="utf-8")
        scripts = re.findall(r'<script(?![^>]*type="application/json")>([\s\S]*?)</script>', page)
        self.assertEqual(len(scripts), 1)
        script_hash = base64.b64encode(hashlib.sha256(scripts[0].encode("utf-8")).digest()).decode("ascii")
        csp = dashboard_csp_header()
        self.assertIn(f"script-src 'sha256-{script_hash}'", csp)
        self.assertIn(html.escape(csp, quote=True), page)

        # 2. adviceOf() fallback splits "Now: ... ->/→ With this upgrade: ..." and strips leading "Now:".
        tips = _js_block("function adviceOf(rec) {", "function openAdvice(rec) {")
        split_m = re.search(r"var split = /(.*)/i\.exec\(rawNow\);", tips)
        self.assertIsNotNone(split_m)
        assert split_m is not None
        split_re = re.compile(split_m.group(1).replace(r"\u2192", "\u2192"), re.I)
        for arrow in ("->", "\u2192"):
            m = split_re.match(f"Now: Unmasked drafts go out. {arrow} With this upgrade: Drafts stay local.")
            self.assertIsNotNone(m)
            assert m is not None
            self.assertEqual(m.group(1).strip(), "Unmasked drafts go out.")
            self.assertEqual(m.group(2).strip(), "Drafts stay local.")
        self.assertIn(r'.replace(/^\s*Now:\s*/i, "")', tips)
        self.assertEqual(re.sub(r"^\s*Now:\s*", "", "Now: Plain fallback sentence.", flags=re.I), "Plain fallback sentence.")

        # 3. threadFrom() honors thread-level given.products and given.sensitivities arrays.
        thread_fn = _js_block("function threadFrom(", "function buildThreads() {")
        self.assertIn("textList(given.products)[0]", thread_fn)
        self.assertIn("textList(given.sensitivities)", thread_fn)
        self.assertIn('["strict", "high", "medium", "low"]', thread_fn)

        # 4. keptBox() cloud-model regex does not misclassify local gpt-oss models as cloud.
        kept_fn = _js_block("function keptBox(", "function noDetails(")
        cloud_m = re.search(r"!/([^/]+)/i\.test\(x\.model\)", kept_fn)
        self.assertIsNotNone(cloud_m)
        assert cloud_m is not None
        cloud_re = re.compile(cloud_m.group(1), re.I)
        for local_model in ("gpt-oss", "gpt-oss:20b", "gpt-oss-20b", "gpt-oss_20b", "ollama/gpt-oss:20b", "qwen3:8b"):
            self.assertIsNone(cloud_re.search(local_model), local_model)
        for cloud_model in ("gpt-4o", "gpt-5.4", "openai/gpt-5", "claude-sonnet-4", "gemini-2.5-pro", "none"):
            self.assertIsNotNone(cloud_re.search(cloud_model), cloud_model)


    def _options(self, key: str) -> list[tuple[str, ...]]:
        block = _js_block(f'{{ key: "{key}"', "] }]")
        return re.findall(r'values: \["(\w+)"[^\]]*\], label: "([^"]+)".*?trade: "([^"]*)"', block)

    def test_v22_web_search_goes_from_strict_to_open(self) -> None:
        self.assertEqual(
            self._options("web_search_policy_mode"),
            [
                ("off", "Off", "No web search."),
                ("confirm_first", "Ask each time", "You see the cleaned query and approve it first."),
                ("auto_minimize", "Auto", "Names and private details leave the query first. Searches without cookies."),
            ],
        )

    def test_v22_browser_goes_from_strict_to_open(self) -> None:
        self.assertEqual(
            [(value, label) for value, label, _ in self._options("browser_interaction_mode")],
            [("off", "Off"), ("read_only", "Read only"), ("interactive_confirm", "Click, ask writes"), ("interactive_auto", "Click, auto")],
        )

    def test_v22_browser_and_desktop_share_one_block_with_their_engines(self) -> None:
        # Browser, Desktop, and Lane 3 live in the collapsed off-by-default Optional Local Add-ons section in Stage 6.
        apps_fn = _js_block("function buildApps() {", "var AGENT_COMMANDS = [")
        self.assertIn('id: "optional-addons"', apps_fn)
        self.assertIn("Zero Screen Recording or Accessibility permissions needed during core setup", apps_fn)
        self.assertIn('text: "Off by default"', apps_fn)
        addons = _js_block("    addons: [", "    review: [")
        self.assertEqual(
            re.findall(r'title: "([^"]+)"', addons),
            ["Execution Lane", "Private Web Browser (Optional Add-on)", "Desktop Control (Optional Add-on)"],
        )
        self.assertNotIn("browser_canvas_handoff_mode", _DASHBOARD_JS)

    def test_v22_each_tool_shows_its_engine_and_setup_and_care_is_gone(self) -> None:
        self.assertNotIn("Setup and care", self.demo)
        self.assertNotIn("careNote", _DASHBOARD_JS)
        cards = _js_block("var CARDS = {", "var TEE_WORDS = ")
        self.assertEqual(
            re.findall(r'title: "([^"]+)"[^\n]*pills: \[([^\]]+)\]', cards),
            [
                ("Web Search (Logged-Out Public)", '"search"'), ("Images & Screenshots", '"vision"'),
                ("Private Web Browser (Optional Add-on)", '"browse", "holo"'), ("Desktop Control (Optional Add-on)", '"desktop"'),
                ("Local Review Agent", '"chat"'),
            ],
        )
        engines = _js_block("// ---- Engine pills", "// ---- Desktop driver")
        for part in (
            '["duckduckgo", "DuckDuckGo", "Built in. No key needed"]', '["searxng", "SearXNG", "Your own search server"]', '["brave", "Brave Search", "Needs your own API key"]',
            'capability("browser_driver")', 'capability("desktop_driver")', "install_command", 'controlApiBase + "/capabilities"', "Use another model",
        ):
            self.assertIn(part, engines)

    def test_local_math_and_auto_improve_entity_masker_cards(self) -> None:
        self.assertIn('title: "Local Math", icon: "table"', _DASHBOARD_JS)
        self.assertIn("using only schema metadata and fake sample rows", _DASHBOARD_JS)
        self.assertIn('title: "Alias table column names (col_1, col_2)"', _DASHBOARD_JS)
        self.assertNotIn("Spreadsheets & Data", _DASHBOARD_JS)
        card = _js_block("var LEARNER_TITLE =", "// ---- Models ----")
        for part in (
            '"Auto-improve Entity Masker"', '"Never run"', '"Runs every night."', '" learned"', '"Run now"', "g.can_run_now === true",
            "save({ gliner_auto_learn_enabled: next }",
            "A pre-installed local AI detector (GLiNER) does this on this computer (0 bytes leave).",
            'request(controlApiBase + "/gliner/run", {})', "err.status === 409", ".then(loadCapabilities)",
        ):
            self.assertIn(part, card)
        # Stage 1, the Models tab and the GLiNER window use the same controls, so they never disagree.
        self.assertEqual(len(re.findall(r"= learnerParts\(\)", _DASHBOARD_JS)), 3)
        # An empty answer is not a success, and a slow run is not a failure.
        self.assertIn("if (!data || data.ok === false) throw", card)
        self.assertIn(
            'else if (err.status === 504) showToast("Still running in the background. Refresh in a minute to see newly learned names.", false);', card
        )

    def test_v22_threads_list_safe_tool_calls(self) -> None:
        calls = [c for e in build_synthetic_shield_events() for c in e["tool_calls"]]
        self.assertEqual(
            {c["tool_name"] for c in calls},
            {"read_image", "analyze_table", "search_comms", "web_search", "web_browse", "desktop_act", "spawn_subagent"},
        )
        self.assertTrue(any(c["blocked"] for c in calls))
        detail = _js_block("var PUBLIC_WEB = ", "function narrow() {")
        for part in ("Safe Tools & what stayed hidden", '"Local only"', '"Blocked"', "if (!t.calls.length)"):
            self.assertIn(part, detail)
        self.assertIn("kept: plain(c.kept_local_summary)", _DASHBOARD_JS)
        # A tool name or a label from the log never finds a built-in object property, and a size is never negative.
        rows = _js_block("function callList(raw) {", "function threadFrom(")
        self.assertIn("counts: Object.create(null)", rows)
        self.assertIn("Math.max(0, Number(c.bytes_outbound) || 0)", rows)
        self.assertIn("!has(PUBLIC_WEB, c.name)", detail)
        self.assertIn("has(TOOL_SOURCES, c.name) ? TOOL_SOURCES[c.name]", detail)
        self.assertIn("Math.max(0, Number(b) || 0)", _js_block("function fmtBytes(b) {", "function fmtNum("))
        # The demo opens on the newest thread with hidden items, and that one has tool calls.
        newest = max(
            [(e["timestamp"], bool(e["tool_calls"])) for e in build_synthetic_shield_events()]
            + [(e["timestamp"], False) for e in _page_payload(self.demo)["analytics"]["recent_events"] if e["items_protected"]]
        )
        self.assertTrue(newest[1])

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

    def test_v23_round1_prototype_safety_tee_case_recommended_grammar_and_csp(self) -> None:
        # 1. Prototype-safe maps and own-property guards in strict_reasons / REASON_* / demoFiles / demoLabels.
        self.assertIn("var REASON_WORDS = Object.assign(Object.create(null), {", _DASHBOARD_JS)
        self.assertIn("var REASON_GROUPS = Object.assign(Object.create(null), {", _DASHBOARD_JS)
        folder_rows_fn = _js_block("function folderRows(", "function unlisted(")
        self.assertIn("has(reasons, p) && reasons[p]", folder_rows_fn)
        demo_labels_fn = _js_block("function demoLabels(", "function demoFiles(")
        self.assertIn("groups = Object.create(null), reasons = Object.create(null)", demo_labels_fn)
        demo_files_fn = _js_block("function demoFiles(", "function demoAnswer(")
        self.assertIn("dirs = Object.create(null)", demo_files_fn)
        self.assertIn("has(reasons, f.path) && reasons[f.path]", demo_files_fn)

        # 2. Case-insensitive :tee suffix check.
        in_tee_fn = _js_block("function inTee(", "function brandOf(")
        self.assertIn("/:tee$/i.test(", in_tee_fn)

        # 3. recommended_tee_model capability override + SYNTHETIC_DEMO_CAPABILITIES parity (Brief #7 honest trust levels).
        tee_options_fn = _js_block("function teeOptions(saved) {", "function teeControls() {")
        self.assertIn("teeTrustLevel(prov, m.id)", tee_options_fn)
        demo_caps = _page_payload(self.demo)["control_state"]["capabilities"]
        self.assertEqual(SYNTHETIC_DEMO_CAPABILITIES["recommended_tee_model"], "gemma4-31b")
        self.assertEqual(demo_caps["recommended_tee_model"], "gemma4-31b")
        self.assertEqual(demo_caps["tee_provider"], "tinfoil")
        self.assertEqual(demo_caps["tee_trust_level"], "verified_e2ee_proxy")
        self.assertTrue(demo_caps["tee_verified"])
        self.assertGreaterEqual(len(demo_caps["tee_models"]), 5)
        self.assertEqual(demo_caps["tee_models"][0]["id"], "google/gemma-4-31b-it:tee")
        self.assertFalse(demo_caps["tee_models"][0]["tee_verified"])
        self.assertEqual(demo_caps["tee_models"][0]["tee_trust_level"], "provider_declared_tee")

        # 4. Singular/plural grammar for kept Sensitive labels.
        set_labels_fn = _js_block("function setLabels(", "function dropRule(")
        self.assertIn(
            'plural(kept, "label inside it stays", "labels inside it stay") + " Sensitive"',
            set_labels_fn,
        )

        # 5. Shared basic slash/trim normalization between normalizePattern() and explorerQuery().
        norm_fn = _js_block("function cleanPath(", "function setLabels(")
        self.assertIn("var s = cleanPath(raw);", norm_fn)
        explorer_fn = _js_block("function explorerQuery(", "function buildExplorer(")
        self.assertIn("cleanPath(raw)", explorer_fn)

        # 6. Published docs/dashboard.html CSP SHA-256 parity with dashboard_csp_header().
        page = (REPO_ROOT / "docs" / "dashboard.html").read_text(encoding="utf-8")
        scripts = re.findall(r'<script(?![^>]*type="application/json")>([\s\S]*?)</script>', page)
        self.assertEqual(len(scripts), 1)
        script_hash = base64.b64encode(hashlib.sha256(scripts[0].encode("utf-8")).digest()).decode("ascii")
        csp = dashboard_csp_header()
        self.assertIn(f"script-src 'sha256-{script_hash}'", csp)
        self.assertIn(f'content="{html.escape(csp, quote=True)}"', page)

        # 7. Runtime JS verification (when node is available) for prototype keys, :TEE, recommended override, grammar.
        node_bin = shutil.which("node")
        if node_bin:
            harness = "\n".join([
                'const assert = require("assert");',
                _js_block("function has(obj, key)", "function all("),
                _js_block("function fmtNum(", "function fmtTime("),
                _js_block("function textList(", "function sum("),
                "var ctrl = { settings: { tee_provider: 'openrouter_tee', mirror_strict_allowlist: [], mirror_strict_additions: [], mirror_exclude_strict: true, openweight_zdr_model: 'vendor/custom-enclave:TEE' }, capabilities: { recommended_tee_model: 'vendor/custom-enclave:TEE', tee_models: [{ id: 'vendor/custom-enclave:TEE', tee_verified: false, recommended: false, summary: 'Custom TEE' }, { id: 'vendor/other-enclave:tee', tee_verified: false, recommended: false, summary: 'Other TEE' }, { id: 'vendor/promise-only', tee_verified: false, summary: 'No enclave' }, null, { id: 7 }] } };",
                "var live = { mirrors: { items: [] } };",
                "var syncers = [];",
                "function choicesChanged() { return false; }",
                "function lockReason() { return ''; }",
                "function strictRoute() { return 'auto_local'; }",
                _js_block("function teeProvider()", "var ICONS = {"),
                _js_block("function inTee(", "function brandOf("),
                _js_block("var STRICT_GROUPS = [", "// Labels files, folders or rules"),
                _js_block("function explorerQuery(", "function buildExplorer("),
                _js_block("var TEE_PROVIDERS = [", "function teeControls() {"),
                "var demoLists = { mirrors: [{ project_id: 'p1', profile: 'vault', strict_reasons: {} }], files: { p1: [{ path: 'toString/note.md', reason: '' }, { path: 'constructor/doc.md', reason: '' }, { path: 'toString', reason: '' }, { path: 'constructor', reason: '' }] } };",
                _js_block("function demoLabels(", "function demoAnswer("),
                # Prototype-safe REASON_WORDS and REASON_GROUPS
                'assert.strictEqual(reasonWords("toString"), "Sensitive content");',
                'assert.strictEqual(reasonWords("constructor"), "Sensitive content");',
                'assert.strictEqual(REASON_GROUPS["toString"], undefined);',
                'assert.strictEqual(REASON_GROUPS["constructor"], undefined);',
                # Prototype-safe folderRows with plain-object strict_reasons
                'var rows = folderRows({ project_id: "p1", strict_groups: { other: ["toString", "constructor"] }, strict_reasons: {} }, readLabels([], []));',
                'assert.deepStrictEqual(rows.map(r => [r.path, r.reason]), [["constructor", "sensitive_content"], ["toString", "sensitive_content"]]);',
                # Prototype-safe demoFiles with toString/constructor directories & paths and plain {} strict_reasons
                'var df = demoFiles("/mirrors/files?project=p1");',
                'assert.strictEqual(df.folders.length, 2);',
                'assert.deepStrictEqual(df.folders.map(f => [f.path, f.count, f.sensitive_count]).sort(), [["constructor/**", 1, 0], ["toString/**", 1, 0]]);',
                'assert.ok(df.files.every(f => f.is_sensitive === false && f.reason === null));',
                'var dfProtoId = demoFiles("/mirrors/files?project=toString");',
                'assert.strictEqual(dfProtoId.total_files, 0);',
                'assert.deepStrictEqual(dfProtoId.files, []);',
                # Prototype-safe demoLabels with prototype key paths & unknown prototype reason codes
                'demoLists.files.p2 = [{ path: "toString", reason: "constructor" }, { path: "constructor/a.md", reason: "toString" }];',
                'var m2 = { project_id: "p2", profile: "vault" };',
                'demoLabels(m2);',
                'assert.strictEqual(Object.getPrototypeOf(m2.strict_groups), null);',
                'assert.strictEqual(Object.getPrototypeOf(m2.strict_reasons), null);',
                'assert.strictEqual(m2.strict_excluded_count, 2);',
                # Case-insensitive inTee()
                'assert.strictEqual(inTee("google/gemma-4-31b-it:tee"), true);',
                'assert.strictEqual(inTee("google/gemma-4-31b-it:TEE"), true);',
                'assert.strictEqual(inTee("google/gemma-4-31b-it:Tee"), true);',
                'assert.strictEqual(inTee("z-ai/glm-5.3"), false);',
                # Real teeOptions() gives truthful trust-level badges (NEVER Verified E2EE for openrouter_tee!)
                'var badges = Object.fromEntries(teeOptions(ctrl.settings.openweight_zdr_model).map(function (m) { return [m.id, m.badge]; }));',
                'assert.strictEqual(badges["vendor/custom-enclave:TEE"], "Recommended \\u00b7 Provider-declared TEE");',
                'assert.strictEqual(badges["vendor/other-enclave:tee"], "Provider-declared TEE");',
                'assert.strictEqual(badges["vendor/promise-only"], "Policy ZDR");',
                'assert.strictEqual(teeOptions("toString").filter(function (m) { return m.id === "toString"; })[0].badge, "Policy ZDR");',
                'assert.strictEqual(teeOptions("vendor/mine:tee").filter(function (m) { return m.id === "vendor/mine:tee"; })[0].badge, "Provider-declared TEE");',
                # Switching to tinfoil yields Verified E2EE badges
                'ctrl.settings.tee_provider = "tinfoil";',
                'var tfBadges = Object.fromEntries(teeOptions("gemma4-31b").map(function (m) { return [m.id, m.badge]; }));',
                'assert.strictEqual(tfBadges["gemma4-31b"], "Recommended \\u00b7 Verified E2EE");',
                'assert.strictEqual(tfBadges["deepseek-v4-1-flash"], "Verified E2EE");',
                # Singular/plural grammar
                'assert.strictEqual(plural(1, "label inside it stays", "labels inside it stay") + " Sensitive", "1 label inside it stays Sensitive");',
                'assert.strictEqual(plural(3, "label inside it stays", "labels inside it stay") + " Sensitive", "3 labels inside it stay Sensitive");',
                # Shared cleanPath normalization across normalizePattern and explorerQuery
                'assert.strictEqual(normalizePattern("  reports\\\\2026\\\\**  "), "reports/2026/**");',
                'assert.strictEqual(explorerQuery("  reports\\\\2026\\\\**  ").prefix, "reports/2026");',
            ])
            proc = subprocess.run([node_bin, "-e", harness], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, f"JS runtime check failed:\n{proc.stderr}\n{proc.stdout}")

    # ---- Compact design: engine pills, windows, folds, to-do strip ----

    def _node(self, *parts: str) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node is not installed")
        source = "\n".join(('const assert = require("assert");', *parts))
        proc = subprocess.run([node_bin, "-e", source], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, f"JS runtime check failed:\n{proc.stderr}\n{proc.stdout}")

    def test_engine_pills_name_their_engine_and_open_one_window(self) -> None:
        engines = _js_block("  var ENG = {", "function engineStatus(")
        ids = re.findall(r"^    (\w+): \{$", engines, re.M)
        self.assertEqual(ids, ["chat", "vision", "holo", "gliner", "search", "browse", "tee", "desktop"])
        used = set(re.findall(r'enginePill\("(\w+)"', _DASHBOARD_JS))
        for group in re.findall(r"pills: \[([^\]]+)\]", _DASHBOARD_JS):
            used |= set(re.findall(r'"(\w+)"', group))
        self.assertEqual(used, set(ids))
        pill = _js_block("function enginePill(id, small) {", "function syncPills(root) {")
        for part in ('"data-eng": id', '"aria-haspopup": "dialog"', "openEngine(id)"):
            self.assertIn(part, pill)
        sync = _js_block("function syncPills(root) {", "function loadCapabilities() {")
        self.assertIn('b.setAttribute("aria-label", name + ", " + s[0] + ". Open details");', sync)
        # Name and status come from your live settings and the gateway, never from a fixed text.
        for part in ("ctrl.settings.local_chat_model", "ctrl.settings.local_vision_model", "ctrl.settings.openweight_zdr_model", 'capability("gliner_learner")', "searchEngine()[1]"):
            self.assertIn(part, engines)

    def test_each_engine_has_its_own_inline_mark_and_a_link_that_only_you_open(self) -> None:
        projects = _js_block("var PROJECTS = Object.assign(Object.create(null), {", "\n  });")
        self.assertEqual(dict(re.findall(r'^    (\w+): \["[^"]+", "([^"]+)"\]', projects, re.M)), ENGINE_PROJECT_URLS)
        marks = dict(re.findall(r'^    (\w+): (\["[^"]*", "[^"]*"\])', _js_block("var MARKS = {", "\n  };"), re.M))
        self.assertEqual(set(marks), set(ENGINE_PROJECT_URLS))
        self.assertEqual(len(set(marks.values())), len(marks))
        for drawing in marks.values():
            self.assertRegex(drawing, r'^\["[MmLlHhVvCcSsAaZz0-9 .,-]*", "[MmLlHhVvCcSsAaZz0-9 .,-]*"\]$')
        # One place makes the link, it opens in a new tab, and the new page learns nothing about this one.
        link = _js_block("function projectLink(brand) {", "function factList(")
        self.assertIn('el("a", { class: "link-btn", href: p[1], target: "_blank", rel: "noopener noreferrer"', link)
        self.assertEqual(_DASHBOARD_JS.count("href:"), 1)
        self.assertEqual(_DASHBOARD_JS.count("PROJECTS["), 2)
        self.assertNotRegex(_DASHBOARD_JS, r'el\("(?:img|script|link|iframe|object|embed|source|video|audio|style)"')
        self.assertNotRegex(_DASHBOARD_JS, r"new Image\(|\.src\s*=|sendBeacon|XMLHttpRequest|EventSource|WebSocket|window\.open\(|\.location\s*=|import\(")
        self.assertNotIn("javascript:", self.demo)
        styles = self.demo[self.demo.index("<style>"): self.demo.index("</style>")]
        self.assertNotRegex(styles, r"@import|@font-face|url\(")
        for part in ("default-src 'none'", "img-src 'self' data:", "connect-src 'self'"):
            self.assertIn(part, dashboard_csp_header())
        # A model name from your settings only picks a mark. It never becomes part of an address.
        self._node(
            _js_block("function brandOf(", "function shortModel("),
            'assert.strictEqual(brandOf("qwen4-q4"), "qwen");',
            'assert.strictEqual(brandOf("google/Gemma-4-31b-it:tee"), "gemma");',
            'assert.strictEqual(brandOf("holo-3.1-9b"), "holo");',
            'for (const other of ["", null, undefined, "constructor", "__proto__", "llama-4"]) assert.strictEqual(brandOf(other), "");',
        )

    def test_masked_folders_is_a_table_with_blocked_menu_and_add_row(self) -> None:
        table = _js_block("function buildFolderTable() {", "syncFolderForm = function () {")
        self.assertEqual(re.findall(r'head\("([^"]+)"', table), ["Folder", "Tracked", "Sensitive", "Last sync"])
        # The same word and the same lock as Always Blocked in Stage 1.
        self.assertIn('[icon("lock"), "Blocked", info("Blocked files", BLOCKED_INFO)]', table)
        self.assertIn("The same rule as Always Blocked in Stage 1.", _DASHBOARD_JS)
        self.assertNotIn('"Locked"', _DASHBOARD_JS)
        # The last row of the table adds a folder.
        self.assertIn('el("tfoot", null, el("tr", null, foot))', table)
        self.assertIn('id: "folder-open"', table)
        self.assertIn('[icon("plus"), "Add folder"]', table)
        row = _js_block("function folderRow(m) {", "function renderFolders() {")
        self.assertIn('menuButton("Actions for " + id, [', row)
        self.assertEqual(re.findall(r'\{ icon: "\w+", text: "([^"]+)"', row), ["Sync mirror", "Remove"])
        self.assertIn('sure: "Really remove?"', row)
        self.assertIn("fmtNum(m.locked_secret_files_count)", row)
        # Remove runs only on the second click.
        menu = _js_block("function menuButton(", "// ---- Windows over the page")
        self.assertLess(menu.index("if (it.sure && !armed) { armed = true;"), menu.index("it.run();"))
        # Auto-mirror is directly below the table, and Sensitive Files comes after it.
        stage_2 = self.demo[self.demo.index('data-stage="2" aria-labelledby'): self.demo.index('data-stage="3" aria-labelledby')]
        places = [stage_2.index(f'id="{part}"') for part in ("folders-root", "folder-cards", "strict-allowlist-root")]
        self.assertEqual(places, sorted(places))
        self.assertIn('title: "Auto-mirror new folders when you start a chat in them"', _DASHBOARD_JS)

    def test_auto_improve_entity_masker_has_two_clean_lines(self) -> None:
        masker = _js_block("function buildMasking() {", "syncers.push(function () {")
        card = masker[masker.index("title: LEARNER_TITLE"):]
        # Line 1: name, (i) and switch. Line 2: engine, result and Run now.
        self.assertIn('cls: "auto", setting: "gliner_auto_learn_enabled", info: [LEARNER_HELP], control: learner.toggle,', card)
        self.assertIn('below: el("div", { class: "sub-line" }, [enginePill("gliner"), learner.facts, learner.run])', card)
        self.assertIn('plural(Number(g.learned_count || 0), "name", "names") + " learned"', _DASHBOARD_JS)
        self.assertRegex(self.demo, r"\.sub-line \{ grid-column: 1 / -1;")
        self.assertRegex(self.demo, r"\.row\.auto \{ grid-template-columns: minmax\(0, 1fr\) auto;")

    def test_sensitive_files_has_its_own_icon_and_browse_opens_one_window(self) -> None:
        icons = dict(re.findall(r'^    (\w+): "([^"]+)"', _js_block("var ICONS = {", "\n  };"), re.M))
        self.assertEqual(len({icons[n] for n in ("filelock", "folder", "note", "lock")}), 4)
        block = _js_block("function buildStrictAllowlist() {", "// ---- Note preview ----")
        self.assertIn('title: "Private Files", id: "strict-title", icon: "filelock"', block)
        self.assertNotIn("Normal files go into the Masked Mirror", _DASHBOARD_JS)
        self.assertNotIn('floor: "values"', block)
        self.assertIn('el("div", { class: "with-btn grow" }, [patInput, browse])', block)
        self.assertIn('id: "browse-files", "aria-haspopup": "dialog", onclick: function () { openBrowse(patInput.value.trim()); }', block)
        window_js = _js_block("function openBrowse(text) {", "function buildStrictAllowlist() {")
        self.assertIn('title: "Browse Folders & Files"', window_js)
        self.assertIn("explorer.sync(folder);", window_js)
        self.assertIn('request(controlApiBase + "/mirrors/files?project=" + encodeURIComponent(ex.folder)', _js_block("function buildExplorer(input) {", "// The folder names of a masked copy"))
        self.assertEqual(_DASHBOARD_JS.count("mirror_strict_additions: extra })"), 1)

    def test_protection_level_is_in_the_top_bar_and_opens_safety_and_posture(self) -> None:
        self.assertLess(self.demo.index('id="level-chip"'), self.demo.index('role="tablist"'))
        level = _js_block("function syncLevel() {", "// ---- Activity: threads ----")
        self.assertIn('ctrl.settings.lockdown === true', level)
        self.assertIn('"Local AI"', level)
        self.assertIn('"Private Cloud (TEE)"', level)
        self.assertIn('"Frontier (Masked)"', level)
        self.assertNotIn("save(", level)
        self.assertIn('byId("level-chip").addEventListener("click", function () { openAdvanced("danger"); });', _DASHBOARD_JS)
        self.assertRegex(self.demo, r'<h[23] id="danger-title"[^>]*>Safety &amp; Lockdown</h[23]>')

    def test_todo_strip_is_empty_until_something_waits(self) -> None:
        self.assertIn('<section id="todo" class="todo" aria-label="To do" hidden></section>', self.demo)
        self.assertNotIn('id="tips"', self.demo)
        self.assertNotIn("Tips &", self.demo)
        strip = _js_block("function renderTodo() {", "// ---- Protection level in the top bar ----")
        self.assertIn("box.hidden = !items.length;", strip)
        window_js = _js_block("function openSafeEdits() {", "// Each item says what waits")
        # You see each change first. Apply runs the normal checks, and this window can never force.
        self.assertIn("diffBox(f)", window_js)
        self.assertIn('decideEdit(id, "apply", false)', window_js)
        self.assertNotIn("true); }", window_js)
        self.assertIn("{ canForce: false }", window_js)
        self.assertIn("live.proposals.items.filter(safeEdit)", window_js)

    def test_only_a_simple_edit_that_shows_in_full_counts_as_safe(self) -> None:
        self._node(
            _js_block("function proposalReviewState(p) {", "  function renderEdit("),
            _js_block("function safeEdit(p) {", "// Shows the changes of the safe edits"),
            'const f = (more) => Object.assign({ relpath: "a.md", action: "modified", file_mode: 0o644, has_conflict: false, unified_diff: "+one" }, more);',
            'const cleanRev = { ai_reviewed: true, not_ai_reviewed: false, diff_risk: { flag_count: 0, flags: [] }, review_summary: { verdict: "clean", ai_reviewed: true } };',
            "const safe = (...files) => safeEdit(Object.assign({ files: files }, cleanRev));",
            "assert.strictEqual(safe(f()), true);",
            'assert.strictEqual(safe(f(), f({ action: "added" })), true);',
            "assert.strictEqual(safe(f(), f({ has_conflict: true })), false);",
            'assert.strictEqual(safe(f({ action: "deleted" })), false);',
            "assert.strictEqual(safe(f({ file_mode: 0o755 })), false);",
            'assert.strictEqual(safe(f({ action: "renamed" })), false);',
            'assert.strictEqual(safe(f({ file_mode: "0644" })), false);',
            "assert.strictEqual(safe(f({ file_mode: null })), false);",
            "assert.strictEqual(safe(f({ file_mode: undefined })), false);",
            'assert.strictEqual(safe(f({ unified_diff: "" })), false);',
            'assert.strictEqual(safe(f({ unified_diff: "+".repeat(16384) })), false);',
            "assert.strictEqual(safe(null), false);",
            "assert.strictEqual(safeEdit({ files: [] }), false);",
            "assert.strictEqual(safeEdit({}), false);",
            # Layer 1 risk flags or missing AI review MUST disqualify 1-click safe apply.
            "assert.strictEqual(safeEdit(Object.assign({ files: [f()] }, cleanRev, { diff_risk: { flag_count: 1, flags: [{ severity: 'high' }] } })), false);",
            "assert.strictEqual(safeEdit({ files: [f()], ai_reviewed: false, not_ai_reviewed: true, diff_risk: { flag_count: 0, flags: [] } }), false);",
        )
        self.assertEqual(proxy_module.DEFAULT_MAX_PROPOSAL_DIFF_CHARS, 16384)

    def test_stages_fold_and_keep_a_one_line_status(self) -> None:
        for number in range(1, 8):
            self.assertIn(f'aria-expanded="true" aria-controls="stage-{number}-body"', self.demo)
            self.assertIn(f'<span id="stage-{number}-sum" class="stage-sum"></span>', self.demo)
        self.assertIn('id="fold-all" class="btn-quiet" type="button">Fold all</button>', self.demo)
        folds = _js_block("// ---- Folded stages and the map ----", "// On a phone the map starts closed")
        self.assertIn('writePref("privacy-shield-folds"', folds)
        self.assertIn('"Expand all" : "Fold all"', folds)
        # A browser that blocks storage must not stop the page, and a broken value folds nothing.
        self.assertEqual(_DASHBOARD_JS.count("window.localStorage"), 2)
        prefs = _js_block("function readPref(key) {", "// Children can be nodes")
        self.assertEqual(prefs.count("try {"), 2)
        load = folds[folds.index("var folded = Object.create(null);"): folds.index("function fold(list, shut) {")]
        for saved, expected in (("null", "[]"), ('"[2,5]"', '["2","5"]'), ('"{broken"', "[]"), ('"[0,9,\\"constructor\\",\\"__proto__\\",3]"', '["3"]')):
            self._node(
                "var STAGES = [null, {}, {}, {}, {}, {}, {}, {}];", f"function readPref() {{ return {saved}; }}", load,
                f"assert.deepStrictEqual(Object.keys(folded), {expected});",
            )

    def test_overview_rail_is_wider_and_the_page_is_one_column_on_a_phone(self) -> None:
        rails = re.findall(r"\.workbench \{ (?:display: grid; )?grid-template-columns: ([^;]+);", self.demo)
        width = re.fullmatch(r"(\d+)px minmax\(0, 1fr\)", rails[0])
        assert width is not None
        self.assertTrue(420 <= int(width[1]) <= 440, rails[0])
        self.assertEqual(rails[-1], "minmax(0, 1fr)")

    def test_activity_shows_one_view_at_a_time(self) -> None:
        self.assertEqual(re.findall(r'data-view="(\w+)" type="button">([^<]+)<', self.demo), [("threads", "Threads"), ("charts", "Charts"), ("log", "Audit log")])
        self.assertEqual(re.findall(r'data-view-panel="(\w+)"[^>]*?( hidden)?>', self.demo), [("threads", ""), ("charts", " hidden"), ("log", " hidden")])
        self.assertIn('p.hidden = p.getAttribute("data-view-panel") !== activityView;', _DASHBOARD_JS)

    def test_demo_shows_the_desktop_driver_before_and_after_setup(self) -> None:
        caps = _page_payload(self.demo)["control_state"]["capabilities"]
        dd = caps["desktop_driver"]
        self.assertFalse(dd["available"])
        self.assertFalse(dd["screen_recording_granted"])
        self.assertFalse(dd["accessibility_granted"])
        self.assertEqual(dd["grant_target_name"], "Python")
        self.assertTrue(dd["can_request_permission"])
        demo_js = _js_block("function demoAnswer(", "// ---- Page ----")
        self.assertIn("desktop_driver", demo_js)
        self.assertIn('"/desktop/request-permission"', demo_js)

    def test_phase2_phase3_controls_and_v24_polish_invariants(self) -> None:
        # 1. Advanced -> Safety & history has the pseudonym map encryption control
        keys_block = _js_block('section("keys",', 'section("floor",')
        self.assertIn("encryptPseudonymControl()", keys_block)

        enc_fn = _js_block("function encryptPseudonymControl() {", "function rollbackView() {")
        self.assertIn('controlApiBase + "/mirrors/encrypt"', enc_fn)
        self.assertIn("pip install cryptography", enc_fn)
        self.assertIn("AES-256-GCM", enc_fn)
        self.assertIn("NIST PQ Level 5", enc_fn)

        # 2. Stage 2 Masked folders has Encrypted badge
        self.assertIn('id="folders-enc-badge"', self.demo)

        # 2b. S2: syncFoldersEncryptionBadge() is truthful (never shows badge when listed mirrors are plaintext)
        badge_js = _js_block("function syncFoldersEncryptionBadge() {", "  function openLabels(")
        self._node(
            "var badge = { hidden: true };",
            'function byId(id) { return id === "folders-enc-badge" ? badge : null; }',
            "var ctrl = { settings: { encrypt_pseudonym_maps: true } };",
            "var live = { mirrors: { items: [{ project_id: 'plain', encrypted: false }] } };",
            badge_js,
            # Listed mirrors are all plaintext -> badge stays hidden even if global flag is true
            "syncFoldersEncryptionBadge();",
            "assert.strictEqual(badge.hidden, true);",
            # At least one listed mirror is encrypted -> badge shown even if global flag is false
            "ctrl.settings.encrypt_pseudonym_maps = false;",
            "live.mirrors.items = [{ project_id: 'plain', encrypted: false }, { project_id: 'enc', encrypted: true }];",
            "syncFoldersEncryptionBadge();",
            "assert.strictEqual(badge.hidden, false);",
            # Zero mirrors + global flag true -> badge shown
            "ctrl.settings.encrypt_pseudonym_maps = true;",
            "live.mirrors.items = [];",
            "syncFoldersEncryptionBadge();",
            "assert.strictEqual(badge.hidden, false);",
            # Zero mirrors + global flag false -> badge hidden
            "ctrl.settings.encrypt_pseudonym_maps = false;",
            "syncFoldersEncryptionBadge();",
            "assert.strictEqual(badge.hidden, true);",
        )

        # 3. Null-prototype lookup maps (S1 polish) reject prototype keys cleanly
        for map_name in ("VERDICT_META", "EDIT_WORDS", "CONFLICT_WORDS", "HEALTH_WORDS"):
            self.assertIn(f"var {map_name} = Object.assign(Object.create(null),", _DASHBOARD_JS)
        self._node(
            "function has(obj, key) { return Object.prototype.hasOwnProperty.call(obj || {}, key); }",
            _js_block("var VERDICT_META = Object.assign(", "  // Plain words"),
            _js_block("var EDIT_WORDS = Object.assign(", "  function editState("),
            _js_block("function conflictText(file) {", "  function editFile("),
            "assert.strictEqual(Object.getPrototypeOf(VERDICT_META), null);",
            "assert.strictEqual(Object.getPrototypeOf(EDIT_WORDS), null);",
            "assert.strictEqual(Object.getPrototypeOf(CONFLICT_WORDS), null);",
            'assert.strictEqual(conflictText({ conflict_reason: "toString", status: "constructor" }), "toString");',
            'assert.strictEqual(conflictText({ conflict_reason: "strict_excluded_file" }), "This is a Sensitive File. The Sandbox can never change it.");',
        )

        # 4. P2 polish: renderPending calls syncWindows() and openSafeEdits retains 409 conflict results
        render_pending_js = _js_block("function renderPending() {", "// ---- Folders ----")
        self.assertIn("syncWindows();", render_pending_js)
        safe_edits_js = _js_block("function openSafeEdits() {", "// Each item says what waits")
        self.assertIn("editUi[id] && editUi[id].result", safe_edits_js)
        self.assertIn("Review in Stage 7", safe_edits_js)

        # 5. Published docs/dashboard.html has exact CSP SHA-256 parity with dashboard_csp_header()
        published = (REPO_ROOT / "docs" / "dashboard.html").read_text(encoding="utf-8")
        expected_csp = dashboard_csp_header()
        self.assertIn(html.escape(expected_csp, quote=True), published)
        m = re.search(r"<script>([\s\S]*)</script>\s*</body>", published)
        self.assertIsNotNone(m)
        assert m is not None
        actual_hash = base64.b64encode(hashlib.sha256(m.group(1).encode("utf-8")).digest()).decode("ascii")
        self.assertIn(f"'sha256-{actual_hash}'", expected_csp)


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

                # Retired keys and bogus env vars never appear in settings, docs/dashboard.html, or /v1/control/models/probe
                st_pr, _, body_pr = _http_call(srv, "GET", "/v1/control/models/probe", headers=good_hdrs)
                self.assertEqual(st_pr, 200)
                probe_data = json.loads(body_pr.decode("utf-8"))
                self.assertEqual(set(probe_data.keys()), {"checked_at", "local_chat", "local_vision"})
                dash_html = (REPO_ROOT / "docs" / "dashboard.html").read_text(encoding="utf-8")
                guide_html = (REPO_ROOT / "docs" / "architecture-guide.html").read_text(encoding="utf-8")
                settings_dict = control_center.ControlCenterSettings().to_dict()
                for forbidden in (*control_center.RETIRED_CONTROL_CENTER_KEYS, "AI_PRIVACY_KIT_ZDR_API_KEY"):
                    self.assertNotIn(forbidden, settings_dict)
                    self.assertNotIn(forbidden, dash_html)
                    self.assertNotIn(forbidden, guide_html)
                    self.assertNotIn(forbidden, probe_data)
                for dead_svc in ("local_embed", "local_rerank"):
                    self.assertNotIn(dead_svc, probe_data)
                    self.assertNotIn(dead_svc, dash_html)
                    self.assertNotIn(dead_svc, guide_html)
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
            "Agent Engine",
            "Portable Loop",
            "Native Antigravity",
            "Default Engine",
            "Private Files",
            "Local AI",
            "Private Cloud AI (TEE)",
            "Frontier AI (Masked)",
            "Review & Apply",
            "Local Review Agent",
            "Always Blocked",
            "Sensitive",
            "Normal",
            "Time for each task",
            "Turns for each task",
            "Max parallel subagents",
        ):
            self.assertIn(label, _DASHBOARD_JS, f"Missing Sandbox UI control label: {label}")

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

    def test_architecture_guide_dual_mode_static_contract(self) -> None:
        raw = (REPO_ROOT / "docs" / "architecture-guide.html").read_bytes()
        pkg_raw = (REPO_ROOT / "gateway" / "assets" / "architecture-guide.html").read_bytes()
        self.assertEqual(raw, pkg_raw)
        self.assertLess(len(raw), 200 * 1024)
        html_doc = raw.decode("utf-8")
        scripts = re.findall(r"<script\b[^>]*>([\s\S]*?)</script>", html_doc, re.IGNORECASE)
        self.assertEqual(len(scripts), 1)
        script = scripts[0]
        markup = html_doc.replace(script, "")
        self.assertIsNone(re.search(r"<[^>]*\son[a-z]+\s*=", markup, re.IGNORECASE))
        # Static guide must NEVER contain an embedded control-token meta tag.
        self.assertIsNone(
            re.search(r'<meta\b[^>]*privacy-control-token', markup, re.IGNORECASE),
            "Static architecture-guide.html must contain zero embedded control token",
        )
        allowed_inert_guide_urls = {
            "https://github.com/tinfoilsh/tinfoil-proxy/raw/main/install.sh",
        }
        for url in re.findall(r"https?://[^\s\"'<>)]+", html_doc):
            self.assertTrue(
                url.startswith("http://127.0.0.1:") or url in allowed_inert_guide_urls,
                f"External URL in guide: {url}",
            )
        for inert_u in allowed_inert_guide_urls:
            self.assertNotIn(inert_u, markup, "Inert CLI install URL must not appear in HTML markup")
            self.assertNotIn(f'href="{inert_u}"', html_doc)
            self.assertNotIn(f'src="{inert_u}"', html_doc)
        # Live mode reads the proxy-injected meta token into memory only; every live call is same-origin.
        self.assertIn('meta[name="privacy-control-token"]', script)
        self.assertEqual(re.findall(r"\bfetch\(([^,]+),", script), ['"/v1/control/" + path'])
        for forbidden in ("localStorage", "sessionStorage", "document.cookie", "insertAdjacentHTML", "eval("):
            self.assertNotIn(forbidden, script)
        # MCP tool reference reflects all 23 modules & 12 tools including diff_risk.py and spawn_subagent.
        self.assertIn("23 modules, 12 tools", html_doc)
        self.assertIn("12 Local Privacy MCP tools", script)
        self.assertIn('"spawn_subagent"', script)
        self.assertIn('"diff_risk.py"', script)
        # Stream B 3 Core Settings, 3 Execution Lanes, and locked vocabulary.
        for key in ("default_engine", "private_files_mode", "mask_third_party_details", "execution_lane", "schema_exec_alias_columns"):
            self.assertIn(key, script)
        for engine_val in ("local_only", "tee_or_zdr", "frontier_masked"):
            self.assertIn(f'default_engine: "{engine_val}"', script)
        for lane_val in ("masked_mirror", "local_hands", "single_target_cloud"):
            self.assertIn(f'"{lane_val}"', script)
        for review_mode in ("auto", "always", "off"):
            self.assertIn(f'reconciler_review_mode: "{review_mode}"', script)
        # Zero banned "0 (cloud )?bytes (out|sent)" copy anywhere in /setup.
        self.assertIsNone(re.search(r"0 (?:cloud )?bytes (?:out|sent)", html_doc, re.IGNORECASE))

    def test_architecture_guide_endpoints_csp_and_hygiene(self) -> None:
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
                for route in ("/guide", "/architecture", "/setup"):
                    st, hdrs, body = _http_call(srv, "GET", route)
                    self.assertEqual(st, 200, f"GET {route} must return 200")
                    self.assertIn("text/html", hdrs.get("content-type", ""))
                    self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
                    self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")
                    self.assertEqual(hdrs.get("cache-control"), "no-store")
                    self.assertEqual(hdrs.get("x-frame-options"), "SAMEORIGIN")

                    html_doc = body.decode("utf-8")
                    self.assertIn("<!DOCTYPE html>", html_doc)
                    self.assertIn('<meta name="referrer" content="no-referrer">', html_doc)
                    self.assertIn("html, body { background: transparent; }", html_doc)
                    self.assertIn(
                        "html.standalone, html.standalone body { background: var(--page); }",
                        html_doc,
                    )

                    scripts = re.findall(r"<script\b[^>]*>([\s\S]*?)</script>", html_doc, re.IGNORECASE)
                    self.assertEqual(len(scripts), 1)
                    expected_hash = base64.b64encode(
                        hashlib.sha256(scripts[0].encode("utf-8")).digest()
                    ).decode("ascii")
                    csp = hdrs.get("content-security-policy", "")
                    self.assertIn("default-src 'none'", csp)
                    self.assertIn("connect-src 'self'", csp)
                    self.assertIn(f"script-src 'sha256-{expected_hash}'", csp)
                    self.assertIn("style-src 'unsafe-inline'", csp)
                    self.assertIn("base-uri 'none'", csp)
                    self.assertIn("form-action 'none'", csp)
                    self.assertIn("frame-ancestors 'self'", csp)
                    expected_meta = f'<meta name="privacy-control-token" content="{srv.control_token}">\n</head>'
                    self.assertIn(expected_meta, html_doc)
                    self.assertEqual(
                        len(re.findall(r'<meta\b[^>]*name="privacy-control-token"', html_doc)),
                        1,
                    )

                    st_post, hdrs_post, _ = _http_call(
                        srv,
                        "POST",
                        route,
                        body=b"{}",
                    )
                    self.assertEqual(st_post, 405, f"POST {route} must return 405")
                    self.assertEqual(hdrs_post.get("allow"), "GET")

                # Missing file in a stripped install returns clean 404 JSON
                self.assertIsNone(_load_architecture_guide_html(root / "does-not-exist.html"))
                real_file = root / "real.html"
                real_file.write_text("<html><body>ok</body></html>", encoding="utf-8")
                sym_file = root / "sym.html"
                sym_file.symlink_to(real_file)
                self.assertIsNone(_load_architecture_guide_html(sym_file))

                with mock.patch("gateway.core.proxy._load_architecture_guide_html", return_value=None):
                    st_404, hdrs_404, body_404 = _http_call(srv, "GET", "/guide")
                    self.assertEqual(st_404, 404)
                    self.assertIn("application/json", hdrs_404.get("content-type", ""))
                    err_obj = json.loads(body_404.decode("utf-8"))
                    self.assertEqual(err_obj["error"]["code"], "not_found")

                # Packaged wheel asset matches docs/architecture-guide.html byte-for-byte
                # and serves cleanly when docs/ is absent (simulated wheel install).
                docs_guide = (REPO_ROOT / "docs" / "architecture-guide.html").read_bytes()
                pkg_guide = (REPO_ROOT / "gateway" / "assets" / "architecture-guide.html").read_bytes()
                self.assertEqual(pkg_guide, docs_guide)
                with mock.patch(
                    "gateway.core.proxy._default_docs_guide_path",
                    return_value=root / "nonexistent-docs" / "architecture-guide.html",
                ):
                    loaded_pkg = _load_architecture_guide_html()
                    self.assertIsNotNone(loaded_pkg)
                    assert loaded_pkg is not None
                    self.assertEqual(loaded_pkg[0].encode("utf-8"), pkg_guide)
                    st_setup, hdrs_setup, body_setup = _http_call(srv, "GET", "/setup")
                    self.assertEqual(st_setup, 200)
                    expected_meta = f'<meta name="privacy-control-token" content="{srv.control_token}">\n'
                    self.assertIn(expected_meta + "</head>", body_setup.decode("utf-8"))
                    self.assertEqual(
                        body_setup.decode("utf-8").replace(expected_meta, "", 1).encode("utf-8"),
                        pkg_guide,
                    )
                    self.assertIn("connect-src 'self'", hdrs_setup.get("content-security-policy", ""))
                    self.assertIn("script-src 'sha256-", hdrs_setup.get("content-security-policy", ""))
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

        # 2. Activity UI JS helpers format crisp pills & safe per-tool badges via el()/textContent only.
        self.assertNotIn("innerHTML", _DASHBOARD_JS)
        if shutil.which("node"):
            helper_js = _js_block("var TOOL_DECISION_WORDS =", "// One request in one shape")
            script = "\n".join(
                [
                    'const assert = require("assert");',
                    "function has(obj, key) { return Object.prototype.hasOwnProperty.call(obj || {}, key); }",
                    "function fmtNum(n) { return String(Number(n || 0)); }",
                    "function plural(n, one, many) { return fmtNum(n) + ' ' + (Number(n) === 1 ? one : many); }",
                    "function el(tag, attrs, kids) { return { tag, attrs: attrs || {}, kids: kids || [] }; }",
                    helper_js,
                    'assert.strictEqual(toolRestoreSummary({ toolCallsTotal: 3, toolCallsRestored: 2, toolCallsKeptMasked: 1 }), "2 tool calls restored \\u00b7 1 kept masked");',
                    'assert.strictEqual(toolRestoreSummary({ tool_calls_total: 1, tool_calls_kept_masked: 1 }), "1 tool call kept masked");',
                    'assert.strictEqual(localImageSummary(1), "1 local image OCR");',
                    'assert.strictEqual(localImageSummary(2), "2 local images OCR");',
                    'assert.strictEqual(toolDecisionLabel("kept_masked_network_guard"), "kept masked (network guard)");',
                    'assert.strictEqual(toolDecisionLabel("toString"), "toString");',
                    'const tags = toolDecisionTags([{ tool_name: "WebFetch", decision: "kept_masked_network_guard" }, { tool_name: "Read", decision: "restored" }]);',
                    'assert.strictEqual(tags[0].attrs.text, "WebFetch: kept masked (network guard)");',
                    'assert.strictEqual(tags[0].attrs.class, "etag perm");',
                    'assert.strictEqual(tags[1].attrs.text, "Read: restored");',
                    'assert.strictEqual(tags[1].attrs.class, "etag rev");',
                ]
            )
            res = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stderr)

        # 3. Published docs/dashboard.html CSP SHA-256 parity + `node --check` on extracted inline script!
        published = (REPO_ROOT / "docs" / "dashboard.html").read_text(encoding="utf-8")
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
        # 1. Zero "0 (cloud )?bytes (out|sent)" across dashboard.py, docs/dashboard.html, and both architecture guides,
        #    and both architecture guides are byte-identical!
        banned_re = re.compile(r"0 (?:cloud )?bytes (?:out|sent)", re.IGNORECASE)
        for rel in (
            "gateway/core/dashboard.py",
            "docs/dashboard.html",
            "docs/architecture-guide.html",
            "gateway/assets/architecture-guide.html",
        ):
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIsNone(banned_re.search(text), f"Banned phrase found in {rel}")
        self.assertEqual(
            (REPO_ROOT / "docs" / "architecture-guide.html").read_bytes(),
            (REPO_ROOT / "gateway" / "assets" / "architecture-guide.html").read_bytes(),
        )
        # jumpToLine uses safe DOM attribute lookup (zero CSS selector string interpolation).
        jump_js = _js_block("function jumpToLine(id, path, line) {", "function lineCounts(files) {")
        self.assertIn("Array.prototype.find.call(document.querySelectorAll(", jump_js)
        self.assertIn('getAttribute("data-proposal") === String(id)', jump_js)
        self.assertNotIn('article[data-proposal="\'', jump_js)

        # 2. Compact v2.4 Overview has NO stacked duplicate 3-settings summary card above Stage 1.
        demo_html = render_dashboard_html(build_synthetic_demo_entries(), is_demo=True)
        overview_head = demo_html[demo_html.index('id="stages"'): demo_html.index('data-stage="1"')]
        self.assertNotIn("default-engine-title", overview_head)
        self.assertNotIn("strict-policy-title", overview_head)
        self.assertNotIn("mask-third-party-title", overview_head)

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
        render_edit_js = _js_block("function renderEdit(p) {", "  function renderPending() {")
        self.assertIn("fl.title || fl.message || fl.code", render_edit_js)
        self.assertIn("fl.detail", render_edit_js)

        # 4. Runtime Node check: proposalReviewState + swapRow fingerprint protection (never exposes raw secrets even when revealed=true).
        if shutil.which("node"):
            script = "\n".join([
                'const assert = require("assert");',
                "function has(obj, key) { return Object.prototype.hasOwnProperty.call(obj || {}, key); }",
                "function words(l) { return String(l); }",
                "function el(tag, attrs, kids) { return { tag, attrs: attrs || {}, kids: kids || [] }; }",
                "var revealed = true;",
                _js_block("function proposalReviewState(p) {", "  function renderEdit("),
                _js_block("var HARD_FLOOR_LABELS = Object.assign(", "  function uniqueItems("),
                # Clean AI-reviewed card
                f"var r1 = proposalReviewState({json.dumps(by_id['prop_demo0001'])});",
                "assert.strictEqual(r1.clean, true); assert.strictEqual(r1.flagged, false); assert.strictEqual(r1.notAiReviewed, false);",
                # Flagged card with spotlight bullets
                f"var r2 = proposalReviewState({json.dumps(by_id['prop_demo0002'])});",
                "assert.strictEqual(r2.clean, false); assert.strictEqual(r2.flagged, true); assert.strictEqual(r2.bullets.length, 1);",
                # Offline/disabled reviewer -> honest Not AI-reviewed (never silently clean!)
                f"var r3 = proposalReviewState({json.dumps(by_id['prop_demo0003'])});",
                "assert.strictEqual(r3.clean, false); assert.strictEqual(r3.notAiReviewed, true);",
                # Hard-floor secret row ALWAYS shows masked fingerprint + 'blocked', NEVER raw secret even with revealed=true
                'var s1 = swapRow({ label: "SECRET", original: "sk-proj-RAWSECRET1234569f2a", placeholder: "[SECRET_REDACTED]", action: "stripped" });',
                'assert.strictEqual(s1.kids[0].attrs.text, "API Key");',
                'assert.strictEqual(s1.kids[1].attrs.text.includes("RAWSECRET"), false);',
                'assert.strictEqual(s1.kids[1].attrs.text.endsWith("9f2a"), true);',
                'assert.strictEqual(s1.kids[2].attrs.text, "blocked");',
                # Pre-fingerprinted IBAN passes through intact
                'var s2 = swapRow({ label: "IBAN", original: "NL91\\u2022\\u2022\\u2022\\u20224300", placeholder: "[IBAN_REDACTED]", action: "stripped" });',
                'assert.strictEqual(s2.kids[0].attrs.text, "IBAN");',
                'assert.strictEqual(s2.kids[1].attrs.text, "NL91\\u2022\\u2022\\u2022\\u20224300");',
                'assert.strictEqual(s2.kids[2].attrs.text, "blocked");',
            ])
            res = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stderr)

        # 5. Quality tab has zero star ratings or X/10 scores.
        quality_fn = _js_block("function renderQuality() {", "function simulatorView() {")
        self.assertNotIn("out of 10", quality_fn)
        self.assertNotIn("/10", quality_fn)
        self.assertNotIn("\u2605", _DASHBOARD_JS)

    def test_brief7_tee_provider_picker_honest_labels_and_docs_lulu_tip(self) -> None:
        # 1. Published dashboard.html matches CSP SHA-256 parity and includes 3-choice provider picker
        dash_html = (REPO_ROOT / "docs" / "dashboard.html").read_text(encoding="utf-8")
        self.assertIn(html.escape(dashboard_csp_header(), quote=True), dash_html)
        for token in (
            "tinfoil-proxy",
            "http://127.0.0.1:3301/v1",
            "~/.config/tinfoil/api-key",
            "maple-proxy",
            "http://127.0.0.1:8080/v1",
            "~/.config/maple/api-key",
            "OpenRouter :tee",
            "OpenRouter terminates HTTPS and sees plaintext before forwarding to the enclave.",
            "Provider-declared TEE",
            "Verified E2EE",
            "teeProviderPicker()",
        ):
            self.assertIn(token, _DASHBOARD_JS)

        # 2. Both architecture-guide.html copies are byte-identical and include 3-choice provider picker
        docs_guide = (REPO_ROOT / "docs" / "architecture-guide.html").read_bytes()
        pkg_guide = (REPO_ROOT / "gateway" / "assets" / "architecture-guide.html").read_bytes()
        self.assertEqual(docs_guide, pkg_guide)
        guide_txt = docs_guide.decode("utf-8")
        for token in (
            "tinfoil-proxy",
            "http://127.0.0.1:3301/v1",
            "~/.config/tinfoil/api-key",
            "maple-proxy",
            "http://127.0.0.1:8080/v1",
            "~/.config/maple/api-key",
            "OpenRouter :tee",
            "OpenRouter terminates HTTPS and sees plaintext before forwarding to the enclave.",
            "tee_provider",
            "tee_proxy_url",
        ):
            self.assertIn(token, guide_txt)

        # 3. Zero banned "0 (cloud )?bytes (out|sent)" strings across all 4 UI files
        banned_re = re.compile(r"0 (?:cloud )?bytes (?:out|sent)", re.IGNORECASE)
        for rel in (
            "gateway/core/dashboard.py",
            "docs/dashboard.html",
            "docs/architecture-guide.html",
            "gateway/assets/architecture-guide.html",
        ):
            self.assertIsNone(banned_re.search((REPO_ROOT / rel).read_text(encoding="utf-8")), rel)

        # 4. README.md and llms-install.md both document LuLu, tinfoil-proxy, maple-proxy, and NEAR AI Cloud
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
