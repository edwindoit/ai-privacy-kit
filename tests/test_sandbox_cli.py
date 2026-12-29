"""Unit tests for 1-Command Full-Seatbelt CLI Sandbox Launcher (`gateway/core/sandbox_cli.py`)."""

from __future__ import annotations

import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core.control_center import ControlCenterStore
from gateway.core.masked_mirror import (
    MirrorProjectRegistry,
    StagedProposalStore,
    onboard_project_mirror,
    sync_project_mirror,
)
from gateway.core.sandbox_cli import (
    CLAUDE_SUBCOMMANDS,
    CODEX_DISABLED_FEATURES,
    CODEX_SUBCOMMANDS,
    SandboxCliConfig,
    SandboxCliError,
    SandboxCliSecurityError,
    build_sandbox_cli_plan,
    launch_sandbox_cli,
    render_claude_mirror_guard_script,
    sweep_stale_sandbox_sessions,
    validate_cli_effort,
    validate_cli_model,
    validate_extra_args,
)


def _create_onboarded_fixture(
    tmp: Path,
    *,
    project_id: str = "demo-repo",
    settings_kwargs: dict | None = None,
) -> dict[str, Path]:
    source_dir = tmp / f"src_{project_id}"
    source_dir.mkdir(parents=True, exist_ok=True)
    (source_dir / "README.md").write_text("# Demo Repo\nSynthetic docs for Clara Vance.\n", encoding="utf-8")
    (source_dir / "app.py").write_text("def greet():\n    return 'hello'\n", encoding="utf-8")
    (source_dir / "metrics.csv").write_text("col_a,col_b\n1,2\n", encoding="utf-8")

    mirrors_root = tmp / "mirrors"
    proposals_dir = tmp / "proposals"
    audit_log = tmp / "state" / "audit.v2.jsonl"
    settings_path = tmp / "state" / "control-center.json"

    store = ControlCenterStore(path=settings_path)
    if settings_kwargs:
        store.update(settings_kwargs)
    else:
        store.update({"default_engine": "frontier_masked"})

    onboard_project_mirror(
        source_dir,
        mirrors_root=mirrors_root,
        project_id=project_id,
        profile="code",
        verify_sandbox=False,
        encrypt_at_rest=False,
        seed_entities=False,
    )
    return {
        "source_dir": source_dir,
        "mirrors_root": mirrors_root,
        "proposals_dir": proposals_dir,
        "audit_log": audit_log,
        "settings_path": settings_path,
        "mirror_root": mirrors_root / "worktrees" / project_id,
    }


def _make_fake_seatbelt(tmp: Path) -> Path:
    fake_sb = tmp / "fake-sandbox-exec"
    fd = os.open(str(fake_sb), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
    try:
        os.write(fd, b"#!/bin/sh\nexit 0\n")
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)
    return fake_sb


class SandboxCliDryRunAndPolicyTests(unittest.TestCase):
    def test_claude_dry_run_read_only_and_allow_edits_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            fx = _create_onboarded_fixture(tmp)
            fake_sb = _make_fake_seatbelt(tmp)
            fake_home = tmp / "fake_home"
            fake_home.mkdir()

            # Read-only default
            cfg_ro = SandboxCliConfig(
                cli="claude",
                model="opus",
                effort="high",
                dry_run=True,
                settings_path=fx["settings_path"],
                mirrors_root=fx["mirrors_root"],
                proposals_dir=fx["proposals_dir"],
                audit_log_path=fx["audit_log"],
                extra_args=("--", "-n", "sandbox-session"),
            )
            res_ro = launch_sandbox_cli(
                cfg_ro,
                platform_name="darwin",
                sandbox_exec_path=str(fake_sb),
                home_dir=fake_home,
                which_fn=lambda name: f"/opt/homebrew/bin/{name}",
            )
            self.assertTrue(res_ro.ok)
            self.assertTrue(res_ro.dry_run)
            plan = res_ro.plan
            self.assertTrue(plan.seatbelt_available)
            self.assertEqual(plan.projects, ("demo-repo",))
            self.assertEqual(plan.mounted_mirrors, (os.path.realpath(str(fx["mirror_root"])),))
            # Never mounts raw source folder
            self.assertNotIn(os.path.realpath(str(fx["source_dir"])), plan.mounted_mirrors)

            cs = plan.claude_settings
            assert cs is not None
            self.assertIn("Read", cs["permissions"]["allow"])
            self.assertIn("mcp__privacy_shield__read_image", cs["permissions"]["allow"])
            self.assertNotIn("Edit", cs["permissions"]["allow"])
            self.assertNotIn("Bash", cs["permissions"]["allow"])

            # P2-1: MultiEdit must NOT appear in Claude permissions.deny or --disallowedTools
            self.assertNotIn("MultiEdit", cs["permissions"]["deny"])
            disallowed_idx = plan.argv.index("--disallowedTools") + 1
            self.assertNotIn("MultiEdit", plan.argv[disallowed_idx].split(","))

            m0 = plan.mounted_mirrors[0]
            for denied in (
                "WebSearch",
                "WebFetch",
                "Agent",
                "Task",
                "NotebookEdit",
                "Edit",
                "Write",
                "Bash",
                "mcp__claude_ai_*",
                "mcp__plugin_*",
                "Read(_live/**)",
                "Grep(_live/**)",
                f"Read(/{m0}/_live/**)",
                f"Grep(/{m0}/_live/**)",
                f"Read(/{m0}/.git/**)",
                f"Grep(/{m0}/.git/**)",
                f"Read(/{m0}/.agents/**)",
                f"Grep(/{m0}/.agents/**)",
                "Read(**/*.csv)",
                "Grep(**/*.csv)",
                f"Read(/{m0}/**/*.csv)",
                f"Grep(/{m0}/**/*.csv)",
            ):
                self.assertIn(denied, cs["permissions"]["deny"])

            sb = cs["sandbox"]
            self.assertTrue(sb["enabled"])
            self.assertFalse(sb["allowUnsandboxedCommands"])
            self.assertEqual(sb["network"]["allowedDomains"], [])
            fs = sb["filesystem"]
            # P0-3: /Users, session_dir, _live, tabular/media/doc globs in denyRead; NOT global /tmp
            self.assertIn("/Users", fs["denyRead"])
            self.assertIn(str(fake_home), fs["denyRead"])
            self.assertIn("/Volumes", fs["denyRead"])
            self.assertIn("/private/var/folders", fs["denyRead"])
            self.assertNotIn("/tmp", fs["denyRead"])
            self.assertNotIn("/private/var", fs["denyRead"])
            self.assertIn(os.path.realpath(str(fx["mirrors_root"] / "state")), fs["denyRead"])
            self.assertIn(os.path.realpath(str(fx["proposals_dir"])), fs["denyRead"])
            self.assertIn(os.path.realpath(str(fx["audit_log"].parent)), fs["denyRead"])
            self.assertIn(os.path.join(m0, ".git"), fs["denyRead"])
            self.assertIn(os.path.join(m0, "_live"), fs["denyRead"])
            self.assertIn(os.path.join(m0, ".agents"), fs["denyRead"])
            self.assertIn(os.path.join(m0, "*.csv"), fs["denyRead"])
            self.assertIn(os.path.join(m0, "**/*.csv"), fs["denyRead"])
            self.assertIn(os.path.join(m0, "*.png"), fs["denyRead"])
            self.assertIn(os.path.join(m0, "**/*.pdf"), fs["denyRead"])
            self.assertEqual(fs["allowRead"], [m0])
            self.assertEqual(fs["allowWrite"], [])
            self.assertIn(m0, fs["denyWrite"])
            self.assertIn(os.path.join(m0, "_live"), fs["denyWrite"])
            self.assertIn(os.path.join(m0, ".git"), fs["denyWrite"])
            self.assertIn(os.path.join(m0, ".agents"), fs["denyWrite"])

            # Strict MCP config registers ONLY privacy_shield
            mcp_cfg = plan.claude_mcp_config
            assert mcp_cfg is not None
            self.assertEqual(list(mcp_cfg["mcpServers"].keys()), ["privacy_shield"])
            mcp_args = mcp_cfg["mcpServers"]["privacy_shield"]["args"]
            self.assertIn("--project-id", mcp_args)
            self.assertIn("demo-repo", mcp_args)
            self.assertNotIn("--allow-edits", mcp_args)

            # Real verified Claude CLI flags present
            for flag in (
                "--strict-mcp-config",
                "--mcp-config",
                "--settings",
                "--setting-sources",
                "--no-chrome",
                "--tools",
                "--disallowedTools",
                "--append-system-prompt",
                "--model",
                "opus",
                "--effort",
                "high",
                "-n",
                "sandbox-session",
            ):
                self.assertIn(flag, plan.argv)

            # With --allow-edits + --allow-exec
            cfg_rw = SandboxCliConfig(
                cli="claude",
                allow_edits=True,
                allow_exec=True,
                dry_run=True,
                settings_path=fx["settings_path"],
                mirrors_root=fx["mirrors_root"],
                proposals_dir=fx["proposals_dir"],
                audit_log_path=fx["audit_log"],
            )
            plan_rw = build_sandbox_cli_plan(
                cfg_rw,
                platform_name="darwin",
                sandbox_exec_path=str(fake_sb),
                home_dir=fake_home,
                which_fn=lambda name: f"/opt/homebrew/bin/{name}",
            )
            assert plan_rw.claude_settings is not None
            assert plan_rw.claude_mcp_config is not None
            self.assertIn("Edit", plan_rw.claude_settings["permissions"]["allow"])
            self.assertIn("Write", plan_rw.claude_settings["permissions"]["allow"])
            self.assertIn("Bash", plan_rw.claude_settings["permissions"]["allow"])
            self.assertNotIn("Bash", plan_rw.claude_settings["permissions"]["deny"])
            self.assertEqual(
                plan_rw.claude_settings["sandbox"]["filesystem"]["allowWrite"],
                list(plan_rw.mounted_mirrors),
            )
            self.assertIn("--allow-edits", plan_rw.claude_mcp_config["mcpServers"]["privacy_shield"]["args"])

    def test_codex_dry_run_toml_media_doc_tabular_denials_and_features(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            fx = _create_onboarded_fixture(tmp)
            fake_sb = _make_fake_seatbelt(tmp)
            fake_home = tmp / "fake_home"
            fake_home.mkdir()

            cfg = SandboxCliConfig(
                cli="codex",
                model="gpt-5",
                effort="medium",
                dry_run=True,
                settings_path=fx["settings_path"],
                mirrors_root=fx["mirrors_root"],
                proposals_dir=fx["proposals_dir"],
                audit_log_path=fx["audit_log"],
            )
            plan = build_sandbox_cli_plan(
                cfg,
                platform_name="darwin",
                sandbox_exec_path=str(fake_sb),
                home_dir=fake_home,
                which_fn=lambda name: f"/opt/homebrew/bin/{name}",
            )
            assert plan.codex_config_toml is not None
            parsed = tomllib.loads(plan.codex_config_toml)
            self.assertEqual(parsed["default_permissions"], "mirror_only")
            self.assertEqual(parsed["web_search"], "disabled")
            self.assertEqual(parsed["model_reasoning_effort"], "medium")
            self.assertFalse(parsed["permissions"]["mirror_only"]["network"]["enabled"])

            fs_map = parsed["permissions"]["mirror_only"]["filesystem"]
            self.assertEqual(fs_map[":minimal"], "read")
            self.assertEqual(fs_map["/opt/homebrew"], "read")
            self.assertEqual(fs_map["/usr/local"], "read")
            self.assertEqual(fs_map["/tmp"], "none")
            self.assertEqual(fs_map["/private/tmp"], "none")
            # NEVER allow $HOME or root user dir
            self.assertNotIn(str(fake_home), fs_map)

            m_key = plan.mounted_mirrors[0]
            m_rules = fs_map[m_key]
            self.assertEqual(m_rules["."], "read")
            self.assertEqual(m_rules[".git"], "none")
            self.assertEqual(m_rules["_live"], "none")
            self.assertEqual(m_rules[".agents"], "none")
            # P0-4: tabular, media, document, and archive globs (top-level + nested, lower + upper)
            for glob_pat in (
                "*.csv", "**/*.csv", "*.CSV", "**/*.CSV",
                "*.xlsx", "**/*.xlsx", "*.XLSX", "**/*.XLSX",
                "*.sqlite", "**/*.sqlite", "*.DB", "**/*.DB",
                "*.png", "**/*.png", "*.PNG", "**/*.PNG",
                "*.jpg", "**/*.JPG", "*.heic", "**/*.HEIC",
                "*.pdf", "**/*.pdf", "*.PDF", "**/*.PDF",
                "*.docx", "**/*.DOCX", "*.pptx", "*.odt", "*.odp", "*.rtf", "*.eml",
                "*.zip", "**/*.ZIP", "*.tar", "*.gz", "*.tgz",
            ):
                self.assertEqual(m_rules.get(glob_pat), "none", f"Missing Seatbelt deny for {glob_pat}")

            self.assertEqual(list(parsed["mcp_servers"].keys()), ["privacy_shield"])
            self.assertIn("--strict-config", plan.argv)
            self.assertIn("--no-daemon", plan.argv)
            self.assertIn("-C", plan.argv)
            self.assertIn("-m", plan.argv)
            self.assertIn("gpt-5", plan.argv)
            # P0-4: shell_tool stays enabled inside kernel mirror_only Seatbelt; excess features disabled
            self.assertNotIn("shell_tool", plan.argv)
            for feat in CODEX_DISABLED_FEATURES:
                self.assertIn(feat, plan.argv)

            # When prefer_deterministic_tables=False, text tabular globs (.csv/.tsv) are omitted
            # while binary tabular + media + doc + archive remain denied!
            ControlCenterStore(path=fx["settings_path"]).update(
                {"sandbox_prefer_deterministic_tables": False}
            )
            plan_no_tbl = build_sandbox_cli_plan(
                cfg,
                platform_name="darwin",
                sandbox_exec_path=str(fake_sb),
                home_dir=fake_home,
                which_fn=lambda name: f"/opt/homebrew/bin/{name}",
            )
            assert plan_no_tbl.codex_config_toml is not None
            parsed_no_tbl = tomllib.loads(plan_no_tbl.codex_config_toml)
            m_no_tbl = parsed_no_tbl["permissions"]["mirror_only"]["filesystem"][m_key]
            self.assertNotIn("**/*.csv", m_no_tbl)
            self.assertEqual(m_no_tbl["**/*.xlsx"], "none")
            self.assertEqual(m_no_tbl["**/*.png"], "none")
            self.assertEqual(m_no_tbl["**/*.pdf"], "none")

    def test_strict_extra_args_allowlist_and_subcommand_rejection(self) -> None:
        # Allowed Claude extra args (flags separated before single prompt)
        self.assertEqual(
            validate_extra_args("claude", ["--", "-n", "my-session", "--verbose", "--ax-screen-reader", "Summarize README.md"]),
            ("-n", "my-session", "--verbose", "--ax-screen-reader", "Summarize README.md"),
        )
        self.assertEqual(
            validate_extra_args("claude", ["--", "--name=review-1", "Check app.py"]),
            ("--name=review-1", "Check app.py"),
        )
        self.assertEqual(
            validate_extra_args("claude", ["--", "Summarize README.md", "--verbose"]),
            ("--verbose", "Summarize README.md"),
        )

        # Allowed Codex extra args (flags separated before single prompt)
        self.assertEqual(
            validate_extra_args("codex", ["--", "--no-alt-screen", "Summarize README.md"]),
            ("--no-alt-screen", "Summarize README.md"),
        )
        self.assertEqual(
            validate_extra_args("codex", ["--", "Summarize README.md", "--no-alt-screen"]),
            ("--no-alt-screen", "Summarize README.md"),
        )

        # P0-R2-2: Reject empty/whitespace-only positionals, multi-positionals, and padded/mixed-case subcommands
        for bad_pos in (
            [""],
            ["   "],
            ["hello", "world"],
            ["hello", "mcp"],
            ["", "mcp"],
            ["   ", "hello"],
            ["  MCP  "],
            ["Doctor"],
        ):
            with self.subTest(claude_bad_pos=bad_pos):
                with self.assertRaises(SandboxCliSecurityError):
                    validate_extra_args("claude", ["--"] + bad_pos)

        for bad_pos in (
            [""],
            ["   "],
            ["hello", "world"],
            ["hello", "exec"],
            ["", "exec"],
            ["   ", "exec"],
            ["  EXEC  "],
            ["Review"],
        ):
            with self.subTest(codex_bad_pos=bad_pos):
                with self.assertRaises(SandboxCliSecurityError):
                    validate_extra_args("codex", ["--"] + bad_pos)

        # Disallowed Claude flags (P0-2)
        for bad_args in (
            ["--settings", "/tmp/evil.json"],
            ["--settings=/tmp/evil.json"],
            ["--mcp-config", "/tmp/evil.json"],
            ["--strict-mcp-config"],
            ["--setting-sources", "user"],
            ["--dangerously-skip-permissions"],
            ["--permission-mode=bypassPermissions"],
            ["--tools=Bash"],
            ["--disallowedTools="],
            ["--add-dir", "/tmp"],
            ["--chrome"],
            ["-r", "sess-1"],
            ["--resume", "sess-1"],
            ["-c"],
            ["--continue"],
            ["-p", "hi"],
            ["--print", "hi"],
            ["--fork-session"],
            ["--from-pr", "123"],
            ["--teleport"],
            ["--session-id", "abc"],
            ["--system-prompt-snapshot"],
            ["--debug-file", "/tmp/dbg"],
            ["--agent", "foo"],
            ["--agents", "{}"],
            ["--environment", "prod"],
            ["--brief"],
            ["--tmux"],
            ["--permission-prompts"],
            ["-wfoo"],
            ["-r123"],
            ["-nfoo"],
            ["-n"],
            ["-n", "-evil"],
            ["--name="],
            ["--name=-evil"],
            ["--", "mcp"],
        ):
            with self.subTest(claude_bad=bad_args):
                with self.assertRaises(SandboxCliSecurityError):
                    validate_extra_args("claude", ["--"] + bad_args)

        # Disallowed Claude subcommands (P0-2)
        for sub in sorted(CLAUDE_SUBCOMMANDS):
            with self.subTest(claude_subcommand=sub):
                with self.assertRaises(SandboxCliSecurityError):
                    validate_extra_args("claude", ["--", sub])
                with self.assertRaises(SandboxCliSecurityError):
                    validate_extra_args("claude", ["--", "--verbose", sub])

        # Disallowed Codex flags (P0-1)
        for bad_args in (
            ["-c", "x=1"],
            ["-cfoo=bar"],
            ["--config=x=1"],
            ["-s", "danger-full-access"],
            ["-sdanger-full-access"],
            ["--sandbox=danger-full-access"],
            ["--dangerously-bypass-approvals-and-sandbox"],
            ["--add-dir", "/tmp"],
            ["-C", "/tmp"],
            ["--search"],
            ["--disable=view_image"],
            ["--enable=apps"],
            ["-i", "photo.png"],
            ["--image", "photo.png"],
            ["--no-alt-screen=1"],
            ["--unknown-flag"],
            ["--", "exec"],
        ):
            with self.subTest(codex_bad=bad_args):
                with self.assertRaises(SandboxCliSecurityError):
                    validate_extra_args("codex", ["--"] + bad_args)

        # Disallowed Codex subcommands (P0-1)
        for sub in sorted(CODEX_SUBCOMMANDS):
            with self.subTest(codex_subcommand=sub):
                with self.assertRaises(SandboxCliSecurityError):
                    validate_extra_args("codex", ["--", sub])
                with self.assertRaises(SandboxCliSecurityError):
                    validate_extra_args("codex", ["--", "--no-alt-screen", sub])

        with self.assertRaises(SandboxCliSecurityError):
            validate_cli_model("--dangerously-skip-permissions")
        with self.assertRaises(SandboxCliSecurityError):
            validate_cli_effort("claude", "invalid-level")

    def test_fail_closed_preconditions_lockdown_local_only_empty_mirrors_non_macos(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            fx = _create_onboarded_fixture(tmp)
            fake_sb = _make_fake_seatbelt(tmp)

            # 1. Non-macOS live launch refuses (never downgrades), while dry-run reports seatbelt_available=False
            cfg_live = SandboxCliConfig(
                cli="claude",
                dry_run=False,
                settings_path=fx["settings_path"],
                mirrors_root=fx["mirrors_root"],
                proposals_dir=fx["proposals_dir"],
                audit_log_path=fx["audit_log"],
            )
            with self.assertRaises(SandboxCliError):
                launch_sandbox_cli(cfg_live, platform_name="linux", sandbox_exec_path=str(fake_sb))

            cfg_dry = SandboxCliConfig(
                cli="claude",
                dry_run=True,
                settings_path=fx["settings_path"],
                mirrors_root=fx["mirrors_root"],
                proposals_dir=fx["proposals_dir"],
                audit_log_path=fx["audit_log"],
            )
            res_linux_dry = launch_sandbox_cli(cfg_dry, platform_name="linux", sandbox_exec_path=str(fake_sb))
            self.assertTrue(res_linux_dry.ok)
            self.assertFalse(res_linux_dry.plan.seatbelt_available)
            self.assertEqual(res_linux_dry.plan.platform, "linux")

            # 2. Lockdown refusal
            ControlCenterStore(path=fx["settings_path"]).update({"lockdown": True})
            with self.assertRaises(SandboxCliError):
                launch_sandbox_cli(cfg_dry, platform_name="darwin", sandbox_exec_path=str(fake_sb))

            # 3. default_engine == "local_only" refusal
            ControlCenterStore(path=fx["settings_path"]).update(
                {"lockdown": False, "default_engine": "local_only"}
            )
            with self.assertRaises(SandboxCliError):
                launch_sandbox_cli(cfg_dry, platform_name="darwin", sandbox_exec_path=str(fake_sb))

            # Restore frontier_masked
            ControlCenterStore(path=fx["settings_path"]).update({"default_engine": "frontier_masked"})

            # 4. Missing requested --project refusal
            cfg_missing_proj = SandboxCliConfig(
                cli="codex",
                projects=("nonexistent-proj",),
                dry_run=True,
                settings_path=fx["settings_path"],
                mirrors_root=fx["mirrors_root"],
                proposals_dir=fx["proposals_dir"],
                audit_log_path=fx["audit_log"],
            )
            with self.assertRaises(SandboxCliError):
                launch_sandbox_cli(cfg_missing_proj, platform_name="darwin", sandbox_exec_path=str(fake_sb))

            # 5. Zero onboarded mirrors refusal
            empty_mirrors = tmp / "empty_mirrors"
            empty_mirrors.mkdir()
            cfg_empty = SandboxCliConfig(
                cli="claude",
                dry_run=True,
                settings_path=fx["settings_path"],
                mirrors_root=empty_mirrors,
                proposals_dir=fx["proposals_dir"],
                audit_log_path=fx["audit_log"],
            )
            with self.assertRaises(SandboxCliError):
                launch_sandbox_cli(cfg_empty, platform_name="darwin", sandbox_exec_path=str(fake_sb))


class ClaudeMirrorGuardSubprocessTests(unittest.TestCase):
    def _run_guard(self, guard_path: Path, payload: dict, *, cwd: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(guard_path)],
            input=json.dumps(payload),
            cwd=str(cwd),
            capture_output=True,
            text=True,
            check=False,
            shell=False,
        )

    def test_generated_mirror_guard_subprocess_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            mirror = tmp / "mirror"
            mirror.mkdir()
            (mirror / "README.md").write_text("# Safe\n", encoding="utf-8")
            (mirror / "photo.png").write_bytes(b"\x89PNG\r\n\x1a\n")
            (mirror / "report.pdf").write_bytes(b"%PDF-1.4\n")
            (mirror / "archive.zip").write_bytes(b"PK\x03\x04")
            (mirror / "sheet.csv").write_text("a,b\n1,2\n", encoding="utf-8")
            (mirror / "real_sub").mkdir()
            (mirror / "real_sub" / "note.md").write_text("hi\n", encoding="utf-8")
            (mirror / ".git").mkdir()
            (mirror / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (mirror / "_live").mkdir()
            (mirror / "_live" / "snap.md").write_text("live\n", encoding="utf-8")
            (mirror / ".agents").mkdir()
            (mirror / ".agents" / "rule.md").write_text("rule\n", encoding="utf-8")
            outside = tmp / "outside.txt"
            outside.write_text("secret\n", encoding="utf-8")
            (mirror / "escape_link.txt").symlink_to(outside)
            (mirror / "internal_dir_link").symlink_to(mirror / "real_sub")

            guard_ro = tmp / "mirror_guard_ro.py"
            guard_ro.write_text(
                render_claude_mirror_guard_script(
                    allowed_roots=[str(mirror)],
                    allow_edits=False,
                    allow_exec=False,
                    prefer_deterministic_tables=True,
                ),
                encoding="utf-8",
            )

            # Allowed cases (read-only)
            allow_cases = [
                ("valid_read", {"tool_name": "Read", "tool_input": {"file_path": str(mirror / "README.md")}, "cwd": str(mirror)}),
                ("valid_grep", {"tool_name": "Grep", "tool_input": {"pattern": "Safe", "path": str(mirror), "glob": "*.md"}, "cwd": str(mirror)}),
                ("valid_glob_braces", {"tool_name": "Glob", "tool_input": {"pattern": "**/*.{md,py}", "path": str(mirror)}, "cwd": str(mirror)}),
                ("allowlisted_mcp", {"tool_name": "mcp__privacy_shield__read_image", "tool_input": {"path": "photo.png"}, "cwd": str(mirror)}),
            ]
            for label, payload in allow_cases:
                with self.subTest(allow=label):
                    proc = self._run_guard(guard_ro, payload, cwd=mirror)
                    self.assertEqual(proc.returncode, 0, f"Expected allow for {label}, stderr={proc.stderr}")

            # Denied cases (P0-3: strict allowlist, trailing-slash & intermediate symlinks, hardened globs, unfiltered Grep)
            deny_cases = [
                ("unknown_tool_default_deny", {"tool_name": "BrandNewClaudeTool", "tool_input": {}, "cwd": str(mirror)}),
                ("multiedit_blocked", {"tool_name": "MultiEdit", "tool_input": {"file_path": str(mirror / "README.md")}, "cwd": str(mirror)}),
                ("unknown_privacy_mcp_tool", {"tool_name": "mcp__privacy_shield__nonexistent", "tool_input": {}, "cwd": str(mirror)}),
                ("outside_mirror", {"tool_name": "Read", "tool_input": {"file_path": str(outside)}, "cwd": str(mirror)}),
                ("symlink_escape", {"tool_name": "Read", "tool_input": {"file_path": str(mirror / "escape_link.txt")}, "cwd": str(mirror)}),
                ("trailing_slash_dir_symlink", {"tool_name": "Grep", "tool_input": {"pattern": "hi", "path": str(mirror / "internal_dir_link") + "/", "glob": "*.md"}, "cwd": str(mirror)}),
                ("intermediate_dir_symlink", {"tool_name": "Read", "tool_input": {"file_path": str(mirror / "internal_dir_link" / "note.md")}, "cwd": str(mirror)}),
                ("dotdot_traversal", {"tool_name": "Read", "tool_input": {"file_path": str(mirror / "real_sub" / ".." / "README.md")}, "cwd": str(mirror)}),
                ("dot_git", {"tool_name": "Read", "tool_input": {"file_path": str(mirror / ".git" / "HEAD")}, "cwd": str(mirror)}),
                ("live_dir", {"tool_name": "Read", "tool_input": {"file_path": str(mirror / "_live" / "snap.md")}, "cwd": str(mirror)}),
                ("agents_dir", {"tool_name": "Read", "tool_input": {"file_path": str(mirror / ".agents" / "rule.md")}, "cwd": str(mirror)}),
                ("media_read", {"tool_name": "Read", "tool_input": {"file_path": str(mirror / "photo.png")}, "cwd": str(mirror)}),
                ("pdf_read", {"tool_name": "Read", "tool_input": {"file_path": str(mirror / "report.pdf")}, "cwd": str(mirror)}),
                ("csv_read", {"tool_name": "Read", "tool_input": {"file_path": str(mirror / "sheet.csv")}, "cwd": str(mirror)}),
                ("grep_unfiltered", {"tool_name": "Grep", "tool_input": {"pattern": "1", "path": str(mirror)}, "cwd": str(mirror)}),
                ("grep_type_bypass", {"tool_name": "Grep", "tool_input": {"pattern": "1", "path": str(mirror), "glob": "*.md", "type": "py"}, "cwd": str(mirror)}),
                ("grep_qmark_bypass", {"tool_name": "Grep", "tool_input": {"pattern": "1", "path": str(mirror), "glob": "*.?sv"}, "cwd": str(mirror)}),
                ("grep_bracket_bypass", {"tool_name": "Grep", "tool_input": {"pattern": "1", "path": str(mirror), "glob": "*.[c]sv"}, "cwd": str(mirror)}),
                ("grep_ext_wildcard_bypass", {"tool_name": "Grep", "tool_input": {"pattern": "1", "path": str(mirror), "glob": "*.c*"}, "cwd": str(mirror)}),
                ("grep_star_dot_star", {"tool_name": "Grep", "tool_input": {"pattern": "1", "path": str(mirror), "glob": "*.*"}, "cwd": str(mirror)}),
                ("grep_no_ext", {"tool_name": "Grep", "tool_input": {"pattern": "1", "path": str(mirror), "glob": "**/*"}, "cwd": str(mirror)}),
                ("grep_whitespace_bypass", {"tool_name": "Grep", "tool_input": {"pattern": "1", "path": str(mirror), "glob": "*.md *.csv"}, "cwd": str(mirror)}),
                ("grep_bare_comma_bypass", {"tool_name": "Grep", "tool_input": {"pattern": "1", "path": str(mirror), "glob": "*.md,*.csv"}, "cwd": str(mirror)}),
                ("grep_posix_class_bypass", {"tool_name": "Grep", "tool_input": {"pattern": "1", "path": str(mirror), "glob": "*.[[:alpha:]]sv"}, "cwd": str(mirror)}),
                ("grep_negated_class_bypass", {"tool_name": "Grep", "tool_input": {"pattern": "1", "path": str(mirror), "glob": "*.[^a]sv"}, "cwd": str(mirror)}),
                ("grep_leading_bang_bypass", {"tool_name": "Grep", "tool_input": {"pattern": "1", "path": str(mirror), "glob": "!*.md"}, "cwd": str(mirror)}),
                ("grep_live_target", {"tool_name": "Grep", "tool_input": {"pattern": "live", "path": str(mirror / "_live"), "glob": "*.md"}, "cwd": str(mirror)}),
                ("glob_git_pattern", {"tool_name": "Glob", "tool_input": {"pattern": "**/.git/*.md", "path": str(mirror)}, "cwd": str(mirror)}),
                ("glob_agents_pattern", {"tool_name": "Glob", "tool_input": {"pattern": ".agents/*.md", "path": str(mirror)}, "cwd": str(mirror)}),
                ("glob_csv_brace", {"tool_name": "Glob", "tool_input": {"pattern": "*.{md,csv}", "path": str(mirror)}, "cwd": str(mirror)}),
                ("glob_wildcard_ext", {"tool_name": "Glob", "tool_input": {"pattern": "**/*", "path": str(mirror)}, "cwd": str(mirror)}),
                ("edit_readonly", {"tool_name": "Edit", "tool_input": {"file_path": str(mirror / "README.md")}, "cwd": str(mirror)}),
                ("bash_disabled", {"tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": str(mirror)}),
                ("non_allowlisted_mcp", {"tool_name": "mcp__other__tool", "tool_input": {}, "cwd": str(mirror)}),
            ]
            for label, payload in deny_cases:
                with self.subTest(deny=label):
                    proc = self._run_guard(guard_ro, payload, cwd=mirror)
                    self.assertEqual(proc.returncode, 2, f"Expected deny (rc=2) for {label}, got rc={proc.returncode}")
                    self.assertIn("mirror_guard", proc.stderr)

            # Even with allow_edits=True, Edit/Write on tabular/media/doc/archive and MultiEdit stay blocked!
            guard_rw = tmp / "mirror_guard_rw.py"
            guard_rw.write_text(
                render_claude_mirror_guard_script(
                    allowed_roots=[str(mirror)],
                    allow_edits=True,
                    allow_exec=False,
                    prefer_deterministic_tables=True,
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                self._run_guard(
                    guard_rw,
                    {"tool_name": "Edit", "tool_input": {"file_path": str(mirror / "README.md")}, "cwd": str(mirror)},
                    cwd=mirror,
                ).returncode,
                0,
            )
            for tool_name in ("Edit", "Write"):
                for fname in ("sheet.csv", "photo.png", "report.pdf", "archive.zip"):
                    with self.subTest(rw_blocked=(tool_name, fname)):
                        proc = self._run_guard(
                            guard_rw,
                            {"tool_name": tool_name, "tool_input": {"file_path": str(mirror / fname)}, "cwd": str(mirror)},
                            cwd=mirror,
                        )
                        self.assertEqual(proc.returncode, 2)
            self.assertEqual(
                self._run_guard(
                    guard_rw,
                    {"tool_name": "MultiEdit", "tool_input": {"file_path": str(mirror / "README.md")}, "cwd": str(mirror)},
                    cwd=mirror,
                ).returncode,
                2,
            )


class CowEditStagingAndCleanupTests(unittest.TestCase):
    def test_claude_allow_edits_stages_only_session_edited_files_under_sync_lock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            fx = _create_onboarded_fixture(tmp)
            fake_sb = _make_fake_seatbelt(tmp)
            fake_home = tmp / "fake_home"
            fake_home.mkdir()
            session_base = tmp / "cli_sessions"

            observed: dict[str, object] = {}
            lock_calls: list[Path] = []
            from gateway.core import sandbox_cli as scli_mod
            real_lock = scli_mod._mirror_sync_lock

            def _tracking_lock(state_dir: Path):
                lock_calls.append(Path(state_dir))
                return real_lock(state_dir)

            def _fake_runner(argv, *, cwd, env, check, shell):
                self.assertFalse(shell)
                observed["cwd"] = Path(cwd)
                observed["argv"] = list(argv)
                observed["env"] = dict(env)
                settings_idx = argv.index("--settings") + 1
                settings_file = Path(argv[settings_idx])
                mcp_file = Path(argv[argv.index("--mcp-config") + 1])
                session_dir = settings_file.parent
                guard_file = session_dir / "mirror_guard.py"
                observed["session_dir"] = session_dir
                self.assertEqual(stat.S_IMODE(settings_file.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(mcp_file.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(guard_file.stat().st_mode), 0o500)
                self.assertTrue((session_dir / ".pid").is_file())
                self.assertNotIn("HTTP_PROXY", env)
                self.assertNotIn("CLAUDE_CODE_DISABLE_SANDBOX", env)

                # Simulate a concurrent background mirror sync updating README.md while session runs!
                (fx["source_dir"] / "README.md").write_text(
                    "# Demo Repo\nBackground sync updated untouched file.\n",
                    encoding="utf-8",
                )
                reg = MirrorProjectRegistry.load_or_create(fx["mirrors_root"])
                entry = reg.get("demo-repo")
                assert entry is not None
                sync_project_mirror(entry.to_config())

                # Mutate ONLY app.py inside the CoW clone (NOT README.md!)
                app_py = Path(cwd) / "app.py"
                app_py.write_text("def greet():\n    return 'hello sandbox'\n", encoding="utf-8")
                return SimpleNamespace(returncode=0)

            cfg = SandboxCliConfig(
                cli="claude",
                allow_edits=True,
                dry_run=False,
                settings_path=fx["settings_path"],
                mirrors_root=fx["mirrors_root"],
                proposals_dir=fx["proposals_dir"],
                audit_log_path=fx["audit_log"],
            )
            with mock.patch.object(scli_mod, "_mirror_sync_lock", side_effect=_tracking_lock):
                res = launch_sandbox_cli(
                    cfg,
                    platform_name="darwin",
                    sandbox_exec_path=str(fake_sb),
                    home_dir=fake_home,
                    env={**os.environ, "HTTP_PROXY": "http://127.0.0.1:9999", "CLAUDE_CODE_DISABLE_SANDBOX": "1"},
                    which_fn=lambda name: f"/opt/homebrew/bin/{name}",
                    runner=_fake_runner,
                    session_base_dir=session_base,
                )

            self.assertTrue(res.ok)
            self.assertEqual(res.returncode, 0)
            self.assertIsNotNone(res.staged_proposal_id)
            assert res.staged_proposal_id is not None
            self.assertTrue(res.staged_proposal_id.startswith("prop_"))
            # P1-2: ONLY app.py staged (background-synced README.md is NOT staged as a spurious revert!)
            self.assertEqual(res.staged_files_count, 1)
            self.assertEqual(res.staged_projects, ("demo-repo",))
            # P1-2: _mirror_sync_lock acquired at BOTH CoW clone creation AND staging
            self.assertEqual(len(lock_calls), 2)

            prop = StagedProposalStore(fx["proposals_dir"]).load(res.staged_proposal_id)
            self.assertIsNotNone(prop)
            assert prop is not None
            self.assertEqual([f.real_relpath for f in prop.files], ["app.py"])
            self.assertIn("hello sandbox", prop.files[0].restored_content or "")

            # Original mirror and real source remain untouched for app.py
            self.assertIn("'hello'", (fx["source_dir"] / "app.py").read_text(encoding="utf-8"))
            self.assertIn("'hello'", (fx["mirror_root"] / "app.py").read_text(encoding="utf-8"))

            # Isolated session dir (and CoW clone) cleaned up completely on exit
            session_dir = observed["session_dir"]
            assert isinstance(session_dir, Path)
            self.assertFalse(session_dir.exists())

    def test_codex_isolated_home_auth_copy_signal_cleanup_and_stale_sweep(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            fx = _create_onboarded_fixture(tmp)
            fake_sb = _make_fake_seatbelt(tmp)
            fake_home = tmp / "fake_home"
            (fake_home / ".codex").mkdir(parents=True)
            auth_src = fake_home / ".codex" / "auth.json"
            auth_src.write_text('{"token":"synthetic-only"}\n', encoding="utf-8")
            session_base = tmp / "codex_sessions"
            session_base.mkdir()

            # P1-1: Pre-populate a dead-PID orphaned session dir + a live-PID dir + a symlink
            dead_dir = session_base / "codex-dead0000"
            dead_dir.mkdir()
            (dead_dir / ".pid").write_text("99999999\n", encoding="utf-8")
            (dead_dir / "auth.json").write_text('{"stale":true}\n', encoding="utf-8")
            live_dir = session_base / "codex-live0000"
            live_dir.mkdir()
            (live_dir / ".pid").write_text(f"{os.getpid()}\n", encoding="utf-8")
            outside_target = tmp / "do_not_delete"
            outside_target.mkdir()
            (session_base / "codex-symlink0").symlink_to(outside_target)

            observed: dict[str, Path] = {}

            def _fake_runner_sigterm(argv, *, cwd, env, check, shell):
                codex_home = Path(env["CODEX_HOME"])
                iso_home = Path(env["HOME"])
                observed["codex_home"] = codex_home
                observed["iso_home"] = iso_home
                self.assertEqual(stat.S_IMODE((codex_home / "config.toml").stat().st_mode), 0o400)
                self.assertEqual(stat.S_IMODE((codex_home / "auth.json").stat().st_mode), 0o600)
                # Startup sweep must already have removed dead_dir while keeping live_dir & outside_target
                self.assertFalse(dead_dir.exists())
                self.assertTrue(live_dir.exists())
                self.assertTrue(outside_target.exists())
                # Trigger SIGTERM during live session to verify scoped signal handler cleans up auth.json!
                os.kill(os.getpid(), signal.SIGTERM)
                return SimpleNamespace(returncode=0)

            cfg = SandboxCliConfig(
                cli="codex",
                allow_edits=False,
                dry_run=False,
                settings_path=fx["settings_path"],
                mirrors_root=fx["mirrors_root"],
                proposals_dir=fx["proposals_dir"],
                audit_log_path=fx["audit_log"],
            )
            prev_term = signal.getsignal(signal.SIGTERM)
            res = launch_sandbox_cli(
                cfg,
                platform_name="darwin",
                sandbox_exec_path=str(fake_sb),
                home_dir=fake_home,
                env={**os.environ, "HTTPS_PROXY": "http://127.0.0.1:9999", "CODEX_UNSAFE_ALLOW_NO_SANDBOX": "1"},
                which_fn=lambda name: f"/opt/homebrew/bin/{name}",
                runner=_fake_runner_sigterm,
                session_base_dir=session_base,
            )
            # Scoped SIGTERM handler restored cleanly and session dir + auth.json deleted!
            self.assertEqual(signal.getsignal(signal.SIGTERM), prev_term)
            self.assertFalse(res.ok)
            self.assertEqual(res.returncode, 128 + int(signal.SIGTERM))
            self.assertFalse(observed["codex_home"].exists())
            self.assertFalse(observed["iso_home"].exists())

            # Expired directory with missing .pid is swept when max_age_seconds=0
            expired_dir = session_base / "claude-expired0"
            expired_dir.mkdir()
            self.assertEqual(sweep_stale_sandbox_sessions(session_base, max_age_seconds=0.0), 1)
            self.assertFalse(expired_dir.exists())
            self.assertTrue(live_dir.exists())
            self.assertTrue(outside_target.exists())

            # Symlink ~/.codex/auth.json is refused fail-closed
            real_target = tmp / "other_auth.json"
            real_target.write_text('{"token":"x"}\n', encoding="utf-8")
            auth_src.unlink()
            auth_src.symlink_to(real_target)
            with self.assertRaises(SandboxCliSecurityError):
                launch_sandbox_cli(
                    cfg,
                    platform_name="darwin",
                    sandbox_exec_path=str(fake_sb),
                    home_dir=fake_home,
                    which_fn=lambda name: f"/opt/homebrew/bin/{name}",
                    runner=lambda *a, **kw: SimpleNamespace(returncode=0),
                    session_base_dir=session_base,
                )

    def test_claude_multi_mirror_add_dir_order_and_double_dash_prompt_separator(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            mirrors_root = tmp / "mirrors"
            proposals_dir = tmp / "proposals"
            audit_log = tmp / "state" / "audit.v2.jsonl"
            settings_path = tmp / "state" / "control-center.json"
            outside_dir = tmp / "outside_dir"
            outside_dir.mkdir()

            ControlCenterStore(path=settings_path).update({"default_engine": "frontier_masked"})
            for pid in ("repo-a", "repo-b"):
                src = tmp / f"src_{pid}"
                src.mkdir()
                (src / "README.md").write_text(f"# {pid}\n", encoding="utf-8")
                onboard_project_mirror(
                    src,
                    mirrors_root=mirrors_root,
                    project_id=pid,
                    profile="code",
                    verify_sandbox=False,
                    encrypt_at_rest=False,
                    seed_entities=False,
                )
            fake_sb = _make_fake_seatbelt(tmp)
            fake_home = tmp / "fake_home"
            fake_home.mkdir()

            # P0-R2-1: With 2 mirrors + extra_args=("--", str(outside_dir)) and no --model/--effort,
            # `--add-dir` MUST precede `--append-system-prompt`, and `"--"` MUST precede the prompt.
            cfg_claude = SandboxCliConfig(
                cli="claude",
                allow_edits=False,
                allow_exec=True,
                dry_run=True,
                settings_path=settings_path,
                mirrors_root=mirrors_root,
                proposals_dir=proposals_dir,
                audit_log_path=audit_log,
                extra_args=("--", "-n", "two-mirror", str(outside_dir)),
            )
            plan_claude = build_sandbox_cli_plan(
                cfg_claude,
                platform_name="darwin",
                sandbox_exec_path=str(fake_sb),
                home_dir=fake_home,
                which_fn=lambda name: f"/opt/homebrew/bin/{name}",
            )
            add_idx = plan_claude.argv.index("--add-dir")
            sys_idx = plan_claude.argv.index("--append-system-prompt")
            sep_idx = plan_claude.argv.index("--")
            self.assertLess(add_idx, sys_idx)
            self.assertLess(sys_idx, sep_idx)
            self.assertEqual(plan_claude.argv[add_idx + 1 : sys_idx], (plan_claude.mounted_mirrors[1],))
            self.assertEqual(plan_claude.argv[sep_idx - 2 : sep_idx], ("-n", "two-mirror"))
            self.assertEqual(plan_claude.argv[sep_idx:], ("--", str(outside_dir)))

            # P0-R2-2: Codex places allowed extra flags first, then `"--"`, then the single prompt.
            cfg_codex = SandboxCliConfig(
                cli="codex",
                dry_run=True,
                settings_path=settings_path,
                mirrors_root=mirrors_root,
                proposals_dir=proposals_dir,
                audit_log_path=audit_log,
                extra_args=("--", "Summarize README.md", "--no-alt-screen"),
            )
            plan_codex = build_sandbox_cli_plan(
                cfg_codex,
                platform_name="darwin",
                sandbox_exec_path=str(fake_sb),
                home_dir=fake_home,
                which_fn=lambda name: f"/opt/homebrew/bin/{name}",
            )
            self.assertEqual(plan_codex.argv[-3:], ("--no-alt-screen", "--", "Summarize README.md"))

    def test_signal_reentrancy_and_interactive_sigint_preserve_session_dir(self) -> None:
        from gateway.core import sandbox_cli as scli_mod

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            fx = _create_onboarded_fixture(tmp)
            fake_sb = _make_fake_seatbelt(tmp)
            fake_home = tmp / "fake_home"
            fake_home.mkdir()
            session_base = tmp / "sig_sessions"
            cfg = SandboxCliConfig(
                cli="claude",
                allow_edits=False,
                dry_run=False,
                settings_path=fx["settings_path"],
                mirrors_root=fx["mirrors_root"],
                proposals_dir=fx["proposals_dir"],
                audit_log_path=fx["audit_log"],
            )

            # 1. Interactive SIGINT (runner=None): Popen inherits original SIGINT before parent
            # ignores SIGINT, KeyboardInterrupt during wait() does NOT tear down session_dir while
            # child is still running, and SIGINT handler is restored on exit.
            prev_sigint = signal.getsignal(signal.SIGINT)
            sigint_at_spawn: list[object] = []
            session_dirs_seen: list[Path] = []

            class _FakeInteractiveProc:
                def __init__(self, argv, *, cwd, env, shell):
                    self.returncode = None
                    self._waits = 0
                    sigint_at_spawn.append(signal.getsignal(signal.SIGINT))
                    settings_file = Path(argv[argv.index("--settings") + 1])
                    session_dirs_seen.append(settings_file.parent)

                def poll(self):
                    return self.returncode

                def wait(self, timeout=None):
                    self._waits += 1
                    if self._waits == 1:
                        # Session dir and mirror_guard.py must still exist when Ctrl-C arrives
                        self.assert_guard_alive = (session_dirs_seen[-1] / "mirror_guard.py").is_file()
                        raise KeyboardInterrupt()
                    self.assert_still_alive = (session_dirs_seen[-1] / "mirror_guard.py").is_file()
                    self.returncode = 0
                    return 0

                def terminate(self):
                    self.returncode = -15

                def kill(self):
                    self.returncode = -9

            procs_created: list[_FakeInteractiveProc] = []

            def _make_interactive_proc(*a, **kw):
                p = _FakeInteractiveProc(*a, **kw)
                procs_created.append(p)
                return p

            with mock.patch.object(scli_mod.subprocess, "Popen", side_effect=_make_interactive_proc):
                res_int = launch_sandbox_cli(
                    cfg,
                    platform_name="darwin",
                    sandbox_exec_path=str(fake_sb),
                    home_dir=fake_home,
                    which_fn=lambda name: f"/opt/homebrew/bin/{name}",
                    runner=None,
                    session_base_dir=session_base,
                )
            self.assertTrue(res_int.ok)
            self.assertEqual(res_int.returncode, 0)
            self.assertEqual(sigint_at_spawn, [prev_sigint])
            self.assertEqual(signal.getsignal(signal.SIGINT), prev_sigint)
            self.assertTrue(procs_created[0].assert_guard_alive)
            self.assertTrue(procs_created[0].assert_still_alive)
            self.assertFalse(session_dirs_seen[-1].exists())

            # 2. Re-entrant SIGTERM: a second SIGTERM arriving during proc.wait(timeout=2.0)
            # is ignored so proc.kill() runs cleanly after timeout and session_dir is cleaned up.
            prev_sigterm = signal.getsignal(signal.SIGTERM)
            kill_called: list[bool] = []

            class _StubbornProc:
                def __init__(self, argv, *, cwd, env, shell):
                    self.returncode = None
                    self._wait_calls = 0

                def poll(self):
                    return self.returncode

                def wait(self, timeout=None):
                    self._wait_calls += 1
                    if self._wait_calls == 1:
                        os.kill(os.getpid(), signal.SIGTERM)
                        return 0
                    if self._wait_calls == 2:
                        # Second SIGTERM arrives while draining child — must be ignored, not re-raise!
                        os.kill(os.getpid(), signal.SIGTERM)
                        raise subprocess.TimeoutExpired(["claude"], timeout or 2.0)
                    self.returncode = -9
                    return -9

                def terminate(self):
                    pass

                def kill(self):
                    kill_called.append(True)
                    self.returncode = -9

            with mock.patch.object(scli_mod.subprocess, "Popen", side_effect=_StubbornProc):
                res_term = launch_sandbox_cli(
                    cfg,
                    platform_name="darwin",
                    sandbox_exec_path=str(fake_sb),
                    home_dir=fake_home,
                    which_fn=lambda name: f"/opt/homebrew/bin/{name}",
                    runner=None,
                    session_base_dir=session_base,
                )
            self.assertFalse(res_term.ok)
            self.assertEqual(res_term.returncode, 128 + int(signal.SIGTERM))
            self.assertEqual(kill_called, [True])
            self.assertEqual(signal.getsignal(signal.SIGTERM), prev_sigterm)

    def test_round1_codex_approval_policy_child_env_and_agy_guard_hardening(self) -> None:
        from gateway.core.sandbox_cli import (
            build_codex_config_toml,
            build_sandbox_child_env,
            render_antigravity_mirror_guard_script,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            mirror = root / "mirror"
            mirror.mkdir()
            (mirror / "readme.md").write_text("hello\n", encoding="utf-8")

            # 1. Codex approval_policy="never" emits valid TOML and rejects invalid values
            toml_text = build_codex_config_toml(
                mounted_mirrors=[str(mirror)],
                allow_edits=False,
                prefer_deterministic_tables=True,
                mcp_command=(sys.executable, "-m", "gateway.v2_cli", "mcp"),
                boundary_prompt="Boundary",
                approval_policy="never",
            )
            parsed = tomllib.loads(toml_text)
            self.assertEqual(parsed["approval_policy"], "never")
            with self.assertRaises(SandboxCliSecurityError):
                build_codex_config_toml(
                    mounted_mirrors=[str(mirror)],
                    allow_edits=False,
                    prefer_deterministic_tables=True,
                    mcp_command=(sys.executable, "-m", "gateway.v2_cli", "mcp"),
                    boundary_prompt="Boundary",
                    approval_policy="always-allow-unsafe",
                )

            # 2. Child env hygiene (GIT_OPTIONAL_LOCKS, PYTHONDONTWRITEBYTECODE, AGY_CLI_DISABLE_AUTO_UPDATE, scrubbed vars)
            dirty_env = {
                "PATH": "/usr/bin:/bin",
                "PYTHONSTARTUP": "/tmp/evil.py",
                "AGY_LLM_GATEWAY_API_KEY": "secret",
                "AGY_LLM_GATEWAY_HEADERS": "X-Bad: 1",
                "JETSKI_ALLOW_SANDBOX": "0",
            }
            iso_home = root / "iso_home"
            agy_env = build_sandbox_child_env(dirty_env, cli="antigravity", isolated_home=iso_home)
            self.assertEqual(agy_env["GIT_OPTIONAL_LOCKS"], "0")
            self.assertEqual(agy_env["PYTHONDONTWRITEBYTECODE"], "1")
            self.assertEqual(agy_env["AGY_CLI_DISABLE_AUTO_UPDATE"], "1")
            self.assertEqual(agy_env["HOME"], str(iso_home))
            for k in ("PYTHONSTARTUP", "AGY_LLM_GATEWAY_API_KEY", "AGY_LLM_GATEWAY_HEADERS", "JETSKI_ALLOW_SANDBOX"):
                self.assertNotIn(k, agy_env)

            # 3. Antigravity mirror_guard:
            #    - denies run_command when allow_exec=True & allow_edits=False
            #    - validates grep_search Includes even when prefer_deterministic_tables=False
            #    - validates find_by_name Extensions against tabular/media/doc/archive exts
            #    - validates call_mcp_tool ServerName/ToolName strictly
            guard_path = root / "agy_guard.py"
            guard_path.write_text(
                render_antigravity_mirror_guard_script(
                    allowed_roots=[str(mirror)],
                    allow_edits=False,
                    allow_exec=True,
                    prefer_deterministic_tables=False,
                ),
                encoding="utf-8",
            )
            fd = os.open(str(guard_path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                os.fchmod(fd, 0o500)
            finally:
                os.close(fd)

            def _run_guard(tool_name: str, args: dict[str, Any]) -> str:
                p = subprocess.run(
                    [sys.executable, str(guard_path)],
                    input=json.dumps({"toolCall": {"id": "1", "name": tool_name, "args": args}, "cwd": str(mirror)}),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p.returncode, 0, p.stderr)
                return str(json.loads(p.stdout)["decision"])

            self.assertEqual(_run_guard("run_command", {"CommandLine": "ls"}), "deny")
            self.assertEqual(_run_guard("grep_search", {"SearchPath": str(mirror), "Includes": [".git/**"]}), "deny")
            self.assertEqual(_run_guard("grep_search", {"SearchPath": str(mirror), "glob": "_live/**"}), "deny")
            self.assertEqual(_run_guard("grep_search", {"SearchPath": str(mirror), "Includes": ["*.md"]}), "allow")
            self.assertEqual(_run_guard("find_by_name", {"SearchDirectory": str(mirror), "Extensions": ["xlsx"]}), "deny")
            self.assertEqual(_run_guard("find_by_name", {"SearchDirectory": str(mirror), "Extensions": ["pdf"]}), "deny")
            self.assertEqual(_run_guard("find_by_name", {"SearchDirectory": str(mirror), "Extensions": ["png"]}), "deny")
            self.assertEqual(_run_guard("find_by_name", {"SearchDirectory": str(mirror), "Extensions": ["md", "py"]}), "allow")
            self.assertEqual(_run_guard("call_mcp_tool", {"ServerName": "privacy-kit_privacy_shield", "ToolName": "web_search"}), "allow")
            self.assertEqual(_run_guard("call_mcp_tool", {"ServerName": "evil_server", "ToolName": "web_search"}), "deny")
            self.assertEqual(_run_guard("call_mcp_tool", {"ServerName": "privacy-kit_privacy_shield", "ToolName": "evil_tool"}), "deny")

    def test_antigravity_mirror_guard_blocks_parameter_shadowing_bypasses(self) -> None:
        from gateway.core.sandbox_cli import render_antigravity_mirror_guard_script

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            mirror = root / "mirror"
            mirror.mkdir()
            (mirror / "readme.md").write_text("hello\n", encoding="utf-8")
            (mirror / "data.csv").write_text("a,b\n1,2\n", encoding="utf-8")
            outside = root / "outside.txt"
            outside.write_text("secret\n", encoding="utf-8")

            def _make_guard(name: str, *, prefer_deterministic_tables: bool) -> Path:
                gp = root / name
                gp.write_text(
                    render_antigravity_mirror_guard_script(
                        allowed_roots=[str(mirror)],
                        allow_edits=False,
                        allow_exec=False,
                        prefer_deterministic_tables=prefer_deterministic_tables,
                    ),
                    encoding="utf-8",
                )
                fd = os.open(str(gp), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                try:
                    os.fchmod(fd, 0o500)
                finally:
                    os.close(fd)
                return gp

            def _run(guard: Path, tool_name: str, args: dict[str, Any]) -> str:
                p = subprocess.run(
                    [sys.executable, str(guard)],
                    input=json.dumps({"toolCall": {"id": "1", "name": tool_name, "args": args}, "cwd": str(mirror)}),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p.returncode, 0, p.stderr)
                return str(json.loads(p.stdout)["decision"])

            # Strict deterministic-table mode: decoy Path + blocked secondary path keys
            guard_strict = _make_guard("agy_guard_strict.py", prefer_deterministic_tables=True)
            readme = str(mirror / "readme.md")
            csv_file = str(mirror / "data.csv")
            self.assertEqual(_run(guard_strict, "view_file", {"AbsolutePath": readme}), "allow")
            self.assertEqual(_run(guard_strict, "view_file", {"Path": readme, "AbsolutePath": csv_file}), "deny")
            self.assertEqual(_run(guard_strict, "view_file", {"Path": readme, "TargetFile": csv_file}), "deny")
            self.assertEqual(_run(guard_strict, "view_file", {"Path": readme, "File": csv_file}), "deny")
            self.assertEqual(_run(guard_strict, "view_file", {"Path": readme, "SearchPath": csv_file}), "deny")
            self.assertEqual(_run(guard_strict, "view_file", {"Path": readme, "AbsolutePath": str(outside)}), "deny")
            self.assertEqual(_run(guard_strict, "view_file", {"Path": readme, "TargetFile": str(outside)}), "deny")
            self.assertEqual(_run(guard_strict, "view_file", {"Path": readme, "AbsolutePath": 123}), "deny")
            self.assertEqual(_run(guard_strict, "view_file", {"Path": None}), "deny")
            self.assertEqual(_run(guard_strict, "view_file", {}), "deny")
            self.assertEqual(
                _run(guard_strict, "grep_search", {"Path": readme, "SearchPath": csv_file, "Includes": ["*.md"]}),
                "deny",
            )
            self.assertEqual(
                _run(guard_strict, "grep_search", {"Path": readme, "SearchPath": str(outside), "Includes": ["*.md"]}),
                "deny",
            )

            # Relaxed deterministic-table mode: None or valid primary filter + blocked alias filter
            guard_relaxed = _make_guard("agy_guard_relaxed.py", prefer_deterministic_tables=False)
            self.assertEqual(
                _run(guard_relaxed, "grep_search", {"SearchPath": str(mirror), "Includes": None, "glob": ".git/**"}),
                "deny",
            )
            self.assertEqual(
                _run(guard_relaxed, "grep_search", {"SearchPath": str(mirror), "Includes": ["*.md"], "glob": ".git/**"}),
                "deny",
            )
            self.assertEqual(
                _run(guard_relaxed, "find_by_name", {"SearchDirectory": str(mirror), "Extensions": None, "extensions": ["xlsx"]}),
                "deny",
            )
            self.assertEqual(
                _run(guard_relaxed, "find_by_name", {"SearchDirectory": str(mirror), "Extensions": ["md"], "extensions": ["xlsx"]}),
                "deny",
            )
            self.assertEqual(
                _run(guard_relaxed, "find_by_name", {"SearchDirectory": str(mirror), "Pattern": "*.md", "pattern": ".git/**"}),
                "deny",
            )
            self.assertEqual(
                _run(guard_relaxed, "find_by_name", {"SearchDirectory": str(mirror), "Pattern": None, "pattern": ".git/**"}),
                "deny",
            )
            self.assertEqual(
                _run(guard_relaxed, "find_by_name", {"SearchDirectory": str(mirror), "Extensions": ["md"], "Pattern": "*.md"}),
                "allow",
            )


class SandboxCliCustomMcpCommandTests(unittest.TestCase):
    def _write_exec(self, path: Path, mode: int) -> Path:
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        try:
            os.write(fd, b"#!/bin/sh\necho ok\n")
            os.fchmod(fd, mode)
        finally:
            os.close(fd)
        return path

    def test_sandbox_cli_honors_valid_custom_mcp_command_and_sets_path_env(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            fx = _create_onboarded_fixture(tmp)
            fake_sb = _make_fake_seatbelt(tmp)
            fake_home = tmp / "fake_home"
            fake_home.mkdir()
            custom_mcp = self._write_exec(tmp / "custom_mcp.sh", 0o700)
            resolved_mcp = str(custom_mcp.resolve())

            expected_env = {
                "AI_PRIVACY_KIT_SETTINGS_PATH": str(fx["settings_path"]),
                "AI_PRIVACY_KIT_MIRRORS_ROOT": str(fx["mirrors_root"]),
                "AI_PRIVACY_KIT_PROPOSALS_DIR": str(fx["proposals_dir"]),
                "AI_PRIVACY_KIT_AUDIT_LOG_PATH": str(fx["audit_log"]),
                "HOME": str(fake_home),
            }

            # 1. Claude read-only + --allow-edits via os.environ
            with mock.patch.dict(os.environ, {"AI_PRIVACY_KIT_MCP_COMMAND": resolved_mcp}):
                cfg_ro = SandboxCliConfig(
                    cli="claude",
                    dry_run=True,
                    settings_path=fx["settings_path"],
                    mirrors_root=fx["mirrors_root"],
                    proposals_dir=fx["proposals_dir"],
                    audit_log_path=fx["audit_log"],
                )
                plan_ro = build_sandbox_cli_plan(
                    cfg_ro,
                    platform_name="darwin",
                    sandbox_exec_path=str(fake_sb),
                    home_dir=fake_home,
                    which_fn=lambda name: f"/opt/homebrew/bin/{name}",
                )
                self.assertEqual(plan_ro.mcp_command, (resolved_mcp,))
                assert plan_ro.claude_mcp_config is not None
                srv_ro = plan_ro.claude_mcp_config["mcpServers"]["privacy_shield"]
                self.assertEqual(srv_ro["command"], resolved_mcp)
                self.assertEqual(srv_ro["args"], [])
                self.assertEqual(srv_ro["env"], expected_env)

                cfg_rw = SandboxCliConfig(
                    cli="claude",
                    allow_edits=True,
                    dry_run=True,
                    settings_path=fx["settings_path"],
                    mirrors_root=fx["mirrors_root"],
                    proposals_dir=fx["proposals_dir"],
                    audit_log_path=fx["audit_log"],
                )
                plan_rw = build_sandbox_cli_plan(
                    cfg_rw,
                    platform_name="darwin",
                    sandbox_exec_path=str(fake_sb),
                    home_dir=fake_home,
                    which_fn=lambda name: f"/opt/homebrew/bin/{name}",
                )
                self.assertEqual(plan_rw.mcp_command, (resolved_mcp, "--allow-edits"))
                assert plan_rw.claude_mcp_config is not None
                srv_rw = plan_rw.claude_mcp_config["mcpServers"]["privacy_shield"]
                self.assertEqual(srv_rw["command"], resolved_mcp)
                self.assertEqual(srv_rw["args"], ["--allow-edits"])
                self.assertEqual(srv_rw["env"], expected_env)

            # 2. Codex via explicit env= in launch_sandbox_cli dry_run
            cfg_codex = SandboxCliConfig(
                cli="codex",
                allow_edits=True,
                dry_run=True,
                settings_path=fx["settings_path"],
                mirrors_root=fx["mirrors_root"],
                proposals_dir=fx["proposals_dir"],
                audit_log_path=fx["audit_log"],
            )
            res_codex = launch_sandbox_cli(
                cfg_codex,
                platform_name="darwin",
                sandbox_exec_path=str(fake_sb),
                home_dir=fake_home,
                env={"AI_PRIVACY_KIT_MCP_COMMAND": resolved_mcp},
                which_fn=lambda name: f"/opt/homebrew/bin/{name}",
            )
            self.assertEqual(res_codex.plan.mcp_command, (resolved_mcp, "--allow-edits"))
            assert res_codex.plan.codex_config_toml is not None
            parsed = tomllib.loads(res_codex.plan.codex_config_toml)
            codex_srv = parsed["mcp_servers"]["privacy_shield"]
            self.assertEqual(codex_srv["command"], resolved_mcp)
            self.assertEqual(codex_srv["args"], ["--allow-edits"])
            self.assertEqual(codex_srv["env"], expected_env)

    def test_sandbox_cli_fails_closed_on_invalid_custom_mcp_command(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            fx = _create_onboarded_fixture(tmp)
            fake_sb = _make_fake_seatbelt(tmp)
            fake_home = tmp / "fake_home"
            fake_home.mkdir()
            good = self._write_exec(tmp / "good.sh", 0o700)
            sym = tmp / "sym.sh"
            sym.symlink_to(good)
            ww = self._write_exec(tmp / "ww.sh", 0o777)
            gw = self._write_exec(tmp / "gw.sh", 0o770)
            noexec = self._write_exec(tmp / "noexec.sh", 0o600)

            cfg = SandboxCliConfig(
                cli="claude",
                dry_run=True,
                settings_path=fx["settings_path"],
                mirrors_root=fx["mirrors_root"],
                proposals_dir=fx["proposals_dir"],
                audit_log_path=fx["audit_log"],
            )

            for bad_cmd in (
                "relative/mcp.sh",
                str(tmp / "missing.sh"),
                str(sym),
                str(ww),
                str(gw),
                str(noexec),
                f" {good}",
                f"{good} --extra",
                f"{good};id",
                f"{good}|cat",
                f"{good}$(id)",
                "   ",
            ):
                with self.subTest(bad_cmd=bad_cmd):
                    with self.assertRaises(SandboxCliSecurityError):
                        build_sandbox_cli_plan(
                            cfg,
                            platform_name="darwin",
                            sandbox_exec_path=str(fake_sb),
                            home_dir=fake_home,
                            env={"AI_PRIVACY_KIT_MCP_COMMAND": bad_cmd},
                            which_fn=lambda name: f"/opt/homebrew/bin/{name}",
                        )

    def test_mcp_env_preserves_host_home_while_codex_child_stays_isolated(self) -> None:
        from gateway.core.sandbox_cli import _build_mcp_env

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            fx = _create_onboarded_fixture(tmp)
            fake_sb = _make_fake_seatbelt(tmp)
            fake_home = tmp / "host_home"
            fake_home.mkdir()
            session_base = tmp / "codex_home_sessions"

            # 1. _build_mcp_env accepts explicit Path/str host_home
            env_from_path = _build_mcp_env(
                settings_path=fx["settings_path"],
                mirrors_root=fx["mirrors_root"],
                proposals_dir=fx["proposals_dir"],
                audit_log_path=fx["audit_log"],
                host_home=fake_home,
            )
            self.assertEqual(env_from_path["HOME"], str(fake_home))

            # 2. _build_mcp_env defaults to os.environ["HOME"] when host_home is omitted
            with mock.patch.dict(os.environ, {"HOME": str(fake_home)}):
                env_default = _build_mcp_env(
                    settings_path=fx["settings_path"],
                    mirrors_root=fx["mirrors_root"],
                    proposals_dir=fx["proposals_dir"],
                    audit_log_path=fx["audit_log"],
                )
                self.assertEqual(env_default["HOME"], str(fake_home))

            # 3. Invalid host_home values are rejected (omitted from mcp_env)
            for bad_home in (
                "",
                "relative/home",
                "~/home",
                f"{fake_home}/../escape",
                f"{fake_home}\nEVIL=1",
                f"{fake_home}\r",
                f"{fake_home}\x00",
            ):
                with self.subTest(bad_home=bad_home):
                    env_bad = _build_mcp_env(
                        settings_path=fx["settings_path"],
                        mirrors_root=fx["mirrors_root"],
                        proposals_dir=fx["proposals_dir"],
                        audit_log_path=fx["audit_log"],
                        host_home=bad_home,
                    )
                    self.assertNotIn("HOME", env_bad)

            # 4. Live Codex launch writes host HOME inside [mcp_servers.privacy_shield.env]
            #    while Codex's own child env["HOME"] remains isolated_home (0500, != host_home).
            observed: dict[str, Any] = {}

            def _codex_runner(argv, *, cwd, env, check, shell):
                codex_home = Path(env["CODEX_HOME"])
                iso_home = Path(env["HOME"])
                observed["child_home"] = str(iso_home)
                observed["child_home_mode"] = stat.S_IMODE(os.lstat(iso_home).st_mode)
                observed["parsed_toml"] = tomllib.loads((codex_home / "config.toml").read_text(encoding="utf-8"))
                return SimpleNamespace(returncode=0)

            cfg_codex = SandboxCliConfig(
                cli="codex",
                allow_edits=False,
                dry_run=False,
                settings_path=fx["settings_path"],
                mirrors_root=fx["mirrors_root"],
                proposals_dir=fx["proposals_dir"],
                audit_log_path=fx["audit_log"],
            )
            res = launch_sandbox_cli(
                cfg_codex,
                platform_name="darwin",
                sandbox_exec_path=str(fake_sb),
                home_dir=fake_home,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(fake_home)},
                which_fn=lambda name: f"/opt/homebrew/bin/{name}",
                runner=_codex_runner,
                session_base_dir=session_base,
            )
            self.assertTrue(res.ok)
            self.assertEqual(
                observed["parsed_toml"]["mcp_servers"]["privacy_shield"]["env"]["HOME"],
                str(fake_home),
            )
            self.assertNotEqual(observed["child_home"], str(fake_home))
            self.assertEqual(observed["child_home_mode"], 0o500)

    def test_build_sandbox_child_env_scrubs_public_url_and_allowed_host_headers(self) -> None:
        from gateway.core.sandbox_cli import SCRUBBED_ENV_VARS, build_sandbox_child_env

        self.assertIn("AI_PRIVACY_KIT_PUBLIC_URL", SCRUBBED_ENV_VARS)
        self.assertIn("AI_PRIVACY_KIT_ALLOWED_HOST_HEADERS", SCRUBBED_ENV_VARS)

        dirty_env = {
            "PATH": "/usr/bin:/bin",
            "AI_PRIVACY_KIT_PUBLIC_URL": "https://demo-host.tailnet.example:8445",
            "AI_PRIVACY_KIT_ALLOWED_HOST_HEADERS": "demo-host.tailnet.example:8445,other.tailnet.example",
            "BENIGN_VAR": "kept",
        }
        with tempfile.TemporaryDirectory() as td:
            iso_home = Path(td).resolve() / "iso_home"
            for cli in ("claude", "codex", "antigravity"):
                with self.subTest(cli=cli):
                    cleaned = build_sandbox_child_env(
                        dirty_env,
                        cli=cli,  # type: ignore[arg-type]
                        isolated_home=iso_home,
                    )
                    self.assertNotIn("AI_PRIVACY_KIT_PUBLIC_URL", cleaned)
                    self.assertNotIn("AI_PRIVACY_KIT_ALLOWED_HOST_HEADERS", cleaned)
                    self.assertEqual(cleaned["BENIGN_VAR"], "kept")


if __name__ == "__main__":
    unittest.main()
