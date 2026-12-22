"""Tests for the ai-privacy-kit interactive Architecture & Component Atlas."""

from __future__ import annotations

import ast
import base64
import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.atlas import (  # noqa: E402
    ATLAS_SCHEMA_VERSION,
    CSP_POLICY,
    build_atlas_snapshot,
    check_catalog_coverage,
    default_package_root,
    introspect_package,
    main as atlas_main,
    render_html,
    script_sha256_source,
)

_RESERVED_EMAIL_TLDS = (".example", ".invalid", ".test", ".localhost")
_RESERVED_EMAIL_DOMAINS = frozenset({"example.com", "example.org", "example.net"})
_GENERIC_OS_USERS = frozenset({"root", "user", "admin", "runner", "ci", "dev"})
_HOME_PATH_RE = re.compile(r"/" + r"(?:Users|home)/", re.I)


class GatewayAtlasTests(unittest.TestCase):
    def test_ast_introspection_on_live_package(self) -> None:
        root = default_package_root()
        result = introspect_package(root)
        mods = result["modules"]

        self.assertEqual(result["parse_errors"], [])
        self.assertGreaterEqual(len(mods), 35)
        for expected in (
            "config.py",
            "models.py",
            "policy.py",
            "redactor.py",
            "llm_client.py",
            "mode_a.py",
            "mode_b.py",
            "pipeline.py",
            "cli.py",
            "v2_cli.py",
            "sources/jsonl_source.py",
            "core/contracts.py",
            "core/egress.py",
            "core/router.py",
            "core/schema_exec.py",
            "core/airlock.py",
            "core/vault_index.py",
            "core/vault_gate.py",
            "core/telemetry.py",
            "core/proxy.py",
            "privacy_bench/auditor.py",
            "privacy_bench/pipelines.py",
            "atlas/introspect.py",
            "atlas/model.py",
            "atlas/render.py",
        ):
            self.assertIn(expected, mods, f"missing introspected module {expected}")
            self.assertGreater(mods[expected]["loc"], 0)
            self.assertNotIn("docstring", mods[expected])
            self.assertNotIn("constants", mods[expected])

        redactor_fns = {f["name"] for f in mods["redactor.py"]["functions"]}
        self.assertIn("redact_pii_and_secrets", redactor_fns)
        mode_a_fns = {f["name"] for f in mods["mode_a.py"]["functions"]}
        self.assertIn("run_daily", mode_a_fns)
        mode_b_fns = {f["name"] for f in mods["mode_b.py"]["functions"]}
        self.assertIn("run_query", mode_b_fns)

        # Intra-package import edges
        self.assertIn("pipeline.py", mods["mode_a.py"]["imports"])
        self.assertIn("redactor.py", mods["privacy_bench/pipelines.py"]["imports"])
        self.assertIn("atlas/render.py", mods["atlas/cli.py"]["imports"])

    def test_introspector_strips_docstrings_constants_literals_and_owner_symbols(self) -> None:
        fake_home = "/" + "Users" + "/fakeuser"
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "fake_pkg"
            pkg.mkdir()
            (pkg / "policy.py").write_text(
                f'"""Module docstring mentioning Jane Synthetic at {fake_home}/private '
                'and secret@private-corp.example."""\n'
                'from typing import Literal\n'
                'JANE_MAILBOX_LABELS = {"Inbox", "Private"}\n'
                'API_SECRET_TOKEN = "sk-synthetic-secret-999"\n'
                'raise RuntimeError("AST introspector must never execute module code")\n'
                'class PublicPolicy:\n'
                f'    """Class docstring with Jane Synthetic and {fake_home}/cls."""\n'
                '    def check_policy(self) -> bool:\n'
                '        """Method docstring with ConfidentialLiteral."""\n'
                '        return True\n'
                '    def read_mailbox_labels(self) -> list:\n'
                '        return []\n'
                'def safe_fn(client_secret_arg: Literal["Jane Synthetic"]) -> str:\n'
                f'    """Function docstring with {fake_home}/fn."""\n'
                '    return "ConfidentialBodyLiteral"\n'
                'def load_mailbox_config() -> dict:\n'
                '    return {}\n'
                'def load_owner_profile() -> dict:\n'
                '    return {}\n',
                encoding="utf-8",
            )

            res = introspect_package(pkg, package_name="fake_pkg")
            self.assertEqual(res["parse_errors"], [])
            mod = res["modules"]["policy.py"]
            self.assertNotIn("docstring", mod)
            self.assertNotIn("constants", mod)
            self.assertEqual([c["name"] for c in mod["classes"]], ["PublicPolicy"])
            self.assertEqual(mod["classes"][0]["methods"], ["check_policy"])
            self.assertNotIn("doc", mod["classes"][0])
            self.assertEqual([f["name"] for f in mod["functions"]], ["safe_fn"])
            self.assertNotIn("doc", mod["functions"][0])
            self.assertNotIn("signature", mod["functions"][0])

            snap = build_atlas_snapshot(pkg)
            html = render_html(snap)
            serialized = json.dumps(res) + "\n" + json.dumps(snap) + "\n" + html

            for forbidden in (
                "Jane Synthetic",
                fake_home,
                "secret@private-corp.example",
                "JANE_MAILBOX_LABELS",
                "API_SECRET_TOKEN",
                "sk-synthetic-secret-999",
                "ConfidentialLiteral",
                "ConfidentialBodyLiteral",
                "client_secret_arg",
                "read_mailbox_labels",
                "load_mailbox_config",
                "load_owner_profile",
            ):
                self.assertNotIn(
                    forbidden,
                    serialized,
                    f"synthetic private AST content leaked: {forbidden!r}",
                )

    def test_fail_closed_on_unreadable_unparseable_and_escaping_symlink_modules(self) -> None:
        fake_home = "/" + "Users" + "/fakeuser"
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "gateway"
            pkg.mkdir()
            (pkg / "policy.py").write_text("def ok_fn():\n    return 1\n", encoding="utf-8")
            (pkg / "mode_a.py").write_text("def broken(:\n", encoding="utf-8")
            (pkg / "mode_b.py").write_bytes(b"\xff\xfe\x00invalid-utf8")

            outside = Path(tmp) / "outside_secret.py"
            outside.write_text("SECRET_OUTSIDE = 1\n", encoding="utf-8")
            (pkg / "escape.py").symlink_to(outside)

            real_read_text = Path.read_text
            fake_abs = f"{fake_home}/private/gateway/redactor.py"
            (pkg / "redactor.py").write_text("def hidden():\n    return 0\n", encoding="utf-8")

            def _flaky_read_text(self_path: Path, *args: object, **kwargs: object) -> str:
                if self_path.name == "redactor.py":
                    raise PermissionError(13, "Permission denied", fake_abs)
                return real_read_text(self_path, *args, **kwargs)

            with mock.patch.object(Path, "read_text", _flaky_read_text):
                res = introspect_package(pkg)
                self.assertIn("policy.py", res["modules"])
                for bad_rel in ("mode_a.py", "mode_b.py", "redactor.py", "escape.py"):
                    self.assertNotIn(bad_rel, res["modules"])

                err_by_rel = {e["rel_path"]: e["error"] for e in res["parse_errors"]}
                self.assertEqual(
                    set(err_by_rel.keys()),
                    {"mode_a.py", "mode_b.py", "redactor.py", "escape.py"},
                )
                self.assertIn("SyntaxError", err_by_rel["mode_a.py"])
                self.assertIn("UnicodeDecodeError", err_by_rel["mode_b.py"])
                self.assertIn("PermissionError", err_by_rel["redactor.py"])
                self.assertIn("SymlinkError", err_by_rel["escape.py"])

                ok, _, live_paths = check_catalog_coverage(pkg)
                self.assertFalse(ok)
                self.assertEqual(live_paths, ["policy.py"])

                snap = build_atlas_snapshot(pkg)
                self.assertFalse(snap["stats"]["coverage_ok"])
                self.assertEqual(snap["stats"]["parse_error_count"], 4)

                err_buf = io.StringIO()
                with redirect_stderr(err_buf):
                    rc = atlas_main(["--root", str(pkg), "--check"])
                self.assertEqual(rc, 1)

                combined_out = json.dumps(res) + "\n" + json.dumps(snap) + "\n" + err_buf.getvalue()
                self.assertNotIn(str(tmp), combined_out)
                self.assertNotIn(fake_home, combined_out)
                self.assertNotIn("outside_secret.py", combined_out)
                for err in res["parse_errors"]:
                    self.assertFalse(err["rel_path"].startswith("/"))

    def test_check_passes_on_live_package_and_fails_on_uncovered_module(self) -> None:
        ok, uncovered, live_paths = check_catalog_coverage()
        self.assertTrue(ok, f"uncovered live modules: {uncovered}")
        self.assertEqual(uncovered, [])
        self.assertGreaterEqual(len(live_paths), 40)

        rc = atlas_main(["--check"])
        self.assertEqual(rc, 0)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_pkg = Path(tmp) / "gateway"
            tmp_pkg.mkdir()
            (tmp_pkg / "policy.py").write_text("def ok_fn():\n    return 1\n", encoding="utf-8")
            (tmp_pkg / "rogue_unlisted.py").write_text("def rogue():\n    return 2\n", encoding="utf-8")

            ok2, uncovered2, _ = check_catalog_coverage(tmp_pkg)
            self.assertFalse(ok2)
            self.assertEqual(uncovered2, ["rogue_unlisted.py"])
            self.assertEqual(atlas_main(["--root", str(tmp_pkg), "--check"]), 1)

    def test_snapshot_model_integrity_flows_and_security_descriptions(self) -> None:
        snap = build_atlas_snapshot()
        self.assertEqual(snap["schema_version"], ATLAS_SCHEMA_VERSION)
        self.assertTrue(snap["stats"]["coverage_ok"])
        self.assertEqual(snap["stats"]["parse_error_count"], 0)
        self.assertGreaterEqual(snap["stats"]["live_modules"], 40)

        layer_ids = {layer["id"] for layer in snap["layers"]}
        self.assertEqual(
            layer_ids,
            {"private_connector", "private_ops", "vault_airlock", "local_engine", "bench_cli"},
        )
        self.assertEqual(snap["stats"]["planned_modules"], 0)

        comp_by_id = {c["id"]: c for c in snap["components"]}
        self.assertEqual(len(snap["flows"]), 5)
        for flow in snap["flows"]:
            self.assertTrue(flow["steps"], f"flow {flow['id']} has no steps")
            for hop in flow["steps"]:
                self.assertIn(
                    hop["component"],
                    comp_by_id,
                    f"unknown component in flow {flow['id']}: {hop['component']}",
                )
                self.assertIn(hop["layer"], layer_ids, f"unknown layer in flow {flow['id']}: {hop['layer']}")
                self.assertTrue(hop["stays_local"])
                self.assertTrue(hop["leaves_machine"])

        tier_ids = {t["id"] for t in snap["tier_comparison"]}
        self.assertEqual(tier_ids, {"tier0_schema_exec", "tier1_local", "tier3a_airlock"})
        for row in snap["threat_matrix"]:
            self.assertEqual(set(row["cells"].keys()), tier_ids)

        schema_exec_text = json.dumps(comp_by_id["core/schema_exec.py"]).lower()
        self.assertIn("declarative", schema_exec_text)
        self.assertIn("sqlite", schema_exec_text)
        self.assertIn("placeholder", schema_exec_text)
        self.assertIn(".xlsx", schema_exec_text)
        self.assertNotIn("unless explicitly overridden", schema_exec_text)
        self.assertNotIn("python runs under ast", schema_exec_text)

        llm_client_text = json.dumps(comp_by_id["llm_client.py"]).lower()
        self.assertIn('fallback=\\"none\\"', llm_client_text)

        vault_idx_text = json.dumps(comp_by_id["core/vault_index.py"]).lower()
        self.assertIn("fts5", vault_idx_text)
        self.assertIn("reranker", vault_idx_text)

        vault_gate_text = json.dumps(comp_by_id["core/vault_gate.py"]).lower()
        self.assertIn("departure manifest", vault_gate_text)
        self.assertIn("schema-only", vault_gate_text)

    def test_exported_html_csp_hash_self_contained_safe_and_privacy_clean(self) -> None:
        snap = build_atlas_snapshot()
        html = render_html(snap)

        # Layout safety: max-height 760px, never 100vh
        self.assertIn("max-height: 760px", html)
        self.assertNotIn("100vh", html)

        # Extract CSP meta tag and verify SHA-256 script hash with zero 'unsafe-inline' in script-src
        csp_match = re.search(
            r'<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"',
            html,
        )
        self.assertIsNotNone(csp_match, "missing Content-Security-Policy meta tag")
        csp_value = csp_match.group(1)
        self.assertEqual(csp_value, CSP_POLICY)

        script_src_match = re.search(r"script-src\s+([^;]+)", csp_value)
        self.assertIsNotNone(script_src_match, "missing script-src directive in CSP")
        script_src = script_src_match.group(1).strip()
        self.assertNotIn("unsafe-inline", script_src)
        self.assertRegex(script_src, r"^'sha256-[A-Za-z0-9+/]+=*'$")

        self.assertIn('<meta name="referrer" content="no-referrer">', html)
        self.assertIsNone(
            re.search(r"<(?:script|link|img|iframe)\b[^>]*\b(?:src|href)\s*=\s*['\"]?https?://", html, re.I),
            "exported HTML must contain zero external http/https resources",
        )

        scripts = re.findall(r"<script(?:\s+[^>]*)?>(.*?)</script>", html, flags=re.S)
        self.assertEqual(len(scripts), 2, "expected exactly 2 <script> tags (JSON data + app JS)")
        self.assertIn('<script id="atlas-data" type="application/json">', html)

        embedded_json = json.loads(scripts[0])
        self.assertEqual(embedded_json["schema_version"], ATLAS_SCHEMA_VERSION)
        self.assertTrue(embedded_json["stats"]["coverage_ok"])
        for comp in embedded_json["components"]:
            self.assertNotIn("docstring", comp)
            self.assertNotIn("constants", comp)
            for cls in comp.get("classes", []):
                self.assertNotIn("doc", cls)
            for fn in comp.get("functions", []):
                self.assertNotIn("doc", fn)
                self.assertNotIn("signature", fn)

        inline_js = scripts[1]
        expected_hash_src = (
            "'sha256-"
            + base64.b64encode(hashlib.sha256(inline_js.encode("utf-8")).digest()).decode("ascii")
            + "'"
        )
        self.assertEqual(script_src, expected_hash_src)
        self.assertEqual(script_src, script_sha256_source(inline_js))

        for forbidden_sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
            code_lines = [
                ln for ln in inline_js.splitlines()
                if not ln.lstrip().startswith(("*", "//", "/*"))
            ]
            self.assertNotIn(
                forbidden_sink,
                "\n".join(code_lines),
                f"unsafe DOM/eval sink found in inline JS: {forbidden_sink}",
            )

        self.assertIsNone(_HOME_PATH_RE.search(html), "absolute home directory path leaked into exported HTML")
        # Allow only generic RFC 6598 CIDR base 100.64.0.0; block all other 100.x.y.z IPs
        for ip in re.findall(r"\b100\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", html):
            self.assertEqual(ip, "100.64.0.0", f"Unexpected CGNAT/Tailscale IP in Atlas HTML: {ip!r}")
        self.assertIsNone(
            re.search(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[0-1]))\.\d{1,3}\.\d{1,3}\b", html),
            "private RFC1918 IPv4 address leaked into exported HTML",
        )
        self.assertIsNone(
            re.search(r"\b[A-Z0-9_]*MAILBOX[A-Z0-9_]*\b", html),
            "mailbox constant leaked into exported HTML",
        )

        for email in re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", html):
            domain = email.rsplit("@", 1)[1].lower()
            is_reserved = domain in _RESERVED_EMAIL_DOMAINS or domain.endswith(_RESERVED_EMAIL_TLDS)
            self.assertTrue(is_reserved, f"non-reserved email leaked into exported HTML: {email!r}")

        local_user = re.sub(r"[^a-z0-9]", "", Path.home().name.lower())
        if len(local_user) >= 3 and local_user not in _GENERIC_OS_USERS:
            self.assertNotIn(local_user, html.lower(), "local OS username leaked into exported Atlas HTML")

        node_bin = shutil.which("node")
        if node_bin:
            with tempfile.TemporaryDirectory() as tmp:
                js_path = Path(tmp) / "atlas.js"
                js_path.write_text(inline_js, encoding="utf-8")
                proc = subprocess.run([node_bin, "--check", str(js_path)], capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, 0, f"inline JS syntax error:\n{proc.stderr}")

    def test_script_tag_breakout_escaping(self) -> None:
        snap = build_atlas_snapshot()
        snap["components"][0]["summary"] = "Hostile </script><img src=x onerror=alert(1)>"
        html = render_html(snap)
        scripts = re.findall(r"<script(?:\s+[^>]*)?>(.*?)</script>", html, flags=re.S)
        self.assertEqual(len(scripts), 2)
        parsed = json.loads(scripts[0])
        self.assertEqual(parsed["components"][0]["summary"], "Hostile </script><img src=x onerror=alert(1)>")

    def test_cli_export_and_json_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html_out = Path(tmp) / "sub" / "atlas.html"
            html_out_alias = Path(tmp) / "sub" / "atlas_alias.html"
            json_out = Path(tmp) / "sub" / "atlas.json"
            rc = atlas_main(["--check", "--export", str(html_out), "--json", str(json_out)])
            self.assertEqual(rc, 0)
            self.assertTrue(html_out.is_file())
            self.assertTrue(json_out.is_file())
            data = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(data["schema_version"], ATLAS_SCHEMA_VERSION)
            self.assertTrue(data["stats"]["coverage_ok"])
            self.assertIn("<!doctype html>", html_out.read_text(encoding="utf-8").lower())

            # --out alias also works cleanly.
            rc2 = atlas_main(["--out", str(html_out_alias)])
            self.assertEqual(rc2, 0)
            self.assertTrue(html_out_alias.is_file())

    def test_parse_errors_never_leak_source_identifiers_or_os_paths(self) -> None:
        fake_home = "/" + "Users" + "/fakeuser"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_pkg = Path(tmp) / "gateway"
            tmp_pkg.mkdir()
            (tmp_pkg / "bad_syntax.py").write_text(
                "match obj:\n    case Box(SECRET_IDENT_TOKEN=1, SECRET_IDENT_TOKEN=2):\n        pass\n",
                encoding="utf-8",
            )
            (tmp_pkg / "unreadable.py").write_text("x = 1\n", encoding="utf-8")

            orig_read_text = Path.read_text
            orig_parse = ast.parse

            def fake_read_text(path_self: Path, *args: Any, **kwargs: Any) -> str:
                if path_self.name == "unreadable.py":
                    raise OSError(13, f"denied at {fake_home}/private/unreadable.py")
                return orig_read_text(path_self, *args, **kwargs)

            def fake_parse(src: str, filename: str = "<unknown>", *args: Any, **kwargs: Any) -> ast.Module:
                if filename.endswith("bad_syntax.py"):
                    raise SyntaxError("attribute name repeated in class pattern: SECRET_IDENT_TOKEN")
                return orig_parse(src, filename=filename, *args, **kwargs)

            with (
                mock.patch.object(Path, "read_text", fake_read_text),
                mock.patch.object(ast, "parse", fake_parse),
            ):
                res = introspect_package(tmp_pkg)

            err_blob = json.dumps(res["parse_errors"])
            self.assertEqual(len(res["parse_errors"]), 2)
            self.assertNotIn("SECRET_IDENT_TOKEN", err_blob)
            self.assertIsNone(_HOME_PATH_RE.search(err_blob))
            self.assertNotIn("fakeuser", err_blob)


if __name__ == "__main__":
    unittest.main()
