"""Unit tests for 1-Command Full-Seatbelt CLI Sandbox Launcher (`gateway/core/sandbox_cli.py`)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core.control_center import ControlCenterSettings, ControlCenterStore
from gateway.core.masked_mirror import StagedProposalStore, onboard_project_mirror
from gateway.core.sandbox_cli import (
    CLAUDE_FORBIDDEN_EXTRA_FLAGS,
    CODEX_FORBIDDEN_EXTRA_FLAGS,
    SandboxCliConfig,
    SandboxCliError,
    SandboxCliSecurityError,
    build_sandbox_cli_plan,
    launch_sandbox_cli,
    render_claude_mirror_guard_script,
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
            for denied in ("WebSearch", "WebFetch", "Agent", "Task", "NotebookEdit", "Edit", "Write", "MultiEdit", "Bash", "mcp__claude_ai_*", "mcp__plugin_*"):
                self.assertIn(denied, cs["permissions"]["deny"])

            sb = cs["sandbox"]
            self.assertTrue(sb["enabled"])
            self.assertFalse(sb["allowUnsandboxedCommands"])
            self.assertEqual(sb["network"]["allowedDomains"], [])
            fs = sb["filesystem"]
            self.assertIn(str(fake_home), fs["denyRead"])
            self.assertIn("/Volumes", fs["denyRead"])
            self.assertIn(os.path.realpath(str(fx["mirrors_root"] / "state")), fs["denyRead"])
            self.assertIn(os.path.realpath(str(fx["proposals_dir"])), fs["denyRead"])
            self.assertIn(os.path.realpath(str(fx["audit_log"].parent)), fs["denyRead"])
            self.assertIn(os.path.join(plan.mounted_mirrors[0], ".git"), fs["denyRead"])
            self.assertIn(os.path.join(plan.mounted_mirrors[0], ".agents"), fs["denyRead"])
            self.assertEqual(fs["allowRead"], [plan.mounted_mirrors[0]])
            self.assertEqual(fs["allowWrite"], [])
            self.assertIn(plan.mounted_mirrors[0], fs["denyWrite"])
            self.assertIn(os.path.join(plan.mounted_mirrors[0], "_live"), fs["denyWrite"])
            self.assertIn(os.path.join(plan.mounted_mirrors[0], ".git"), fs["denyWrite"])
            self.assertIn(os.path.join(plan.mounted_mirrors[0], ".agents"), fs["denyWrite"])

            # Strict MCP config registers ONLY privacy_shield
            mcp_cfg = plan.claude_mcp_config
            assert mcp_cfg is not None
            self.assertEqual(list(mcp_cfg["mcpServers"].keys()), ["privacy_shield"])
            mcp_args = mcp_cfg["mcpServers"]["privacy_shield"]["args"]
            self.assertIn("--project-id", mcp_args)
            self.assertIn("demo-repo", mcp_args)
            self.assertNotIn("--allow-edits", mcp_args)

            # Real verified Claude CLI flags present
            for flag in ("--strict-mcp-config", "--mcp-config", "--settings", "--setting-sources", "--no-chrome", "--tools", "--disallowedTools", "--append-system-prompt", "--model", "opus", "--effort", "high", "-n", "sandbox-session"):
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
            self.assertEqual(plan_rw.claude_settings["sandbox"]["filesystem"]["allowWrite"], list(plan_rw.mounted_mirrors))
            self.assertIn("--allow-edits", plan_rw.claude_mcp_config["mcpServers"]["privacy_shield"]["args"])

    def test_codex_dry_run_toml_and_tabular_denials(self) -> None:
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
            # NEVER allow $HOME or root user dir
            self.assertNotIn(str(fake_home), fs_map)

            m_key = plan.mounted_mirrors[0]
            self.assertEqual(fs_map[m_key]["."], "read")
            self.assertEqual(fs_map[m_key][".git"], "none")
            self.assertEqual(fs_map[m_key]["_live"], "none")
            self.assertEqual(fs_map[m_key][".agents"], "none")
            self.assertEqual(fs_map[m_key]["**/*.csv"], "none")
            self.assertEqual(fs_map[m_key]["**/*.CSV"], "none")
            self.assertEqual(fs_map[m_key]["**/*.xlsx"], "none")
            self.assertEqual(fs_map[m_key]["**/*.XLSX"], "none")
            self.assertEqual(fs_map[m_key]["**/*.sqlite"], "none")
            self.assertEqual(fs_map[m_key]["**/*.DB"], "none")

            self.assertEqual(list(parsed["mcp_servers"].keys()), ["privacy_shield"])
            self.assertIn("--strict-config", plan.argv)
            self.assertIn("--no-daemon", plan.argv)
            self.assertIn("-C", plan.argv)
            self.assertIn("view_image", plan.argv)
            self.assertIn("memories", plan.argv)
            self.assertIn("shell_tool", plan.argv)
            self.assertIn("-m", plan.argv)
            self.assertIn("gpt-5", plan.argv)

            # When prefer_deterministic_tables=False, tabular globs are omitted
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
            self.assertNotIn("**/*.csv", parsed_no_tbl["permissions"]["mirror_only"]["filesystem"][m_key])

    def test_security_flag_override_and_injection_rejected(self) -> None:
        for bad_flag in (
            "--settings",
            "--settings=/tmp/evil.json",
            "--mcp-config",
            "--strict-mcp-config",
            "--setting-sources",
            "--dangerously-skip-permissions",
            "--permission-mode=bypassPermissions",
            "--tools=Bash",
            "--disallowedTools=",
            "--add-dir",
            "--chrome",
        ):
            with self.subTest(claude_flag=bad_flag):
                with self.assertRaises(SandboxCliSecurityError):
                    validate_extra_args("claude", ["--", bad_flag])

        for bad_flag in (
            "-c",
            "-cfoo=bar",
            "--config=x=1",
            "-s",
            "-sdanger-full-access",
            "--sandbox=danger-full-access",
            "--dangerously-bypass-approvals-and-sandbox",
            "--add-dir",
            "-C",
            "--search",
            "--disable=view_image",
        ):
            with self.subTest(codex_flag=bad_flag):
                with self.assertRaises(SandboxCliSecurityError):
                    validate_extra_args("codex", ["--", bad_flag])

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
            (mirror / "sheet.csv").write_text("a,b\n1,2\n", encoding="utf-8")
            (mirror / ".git").mkdir()
            (mirror / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (mirror / "_live").mkdir()
            (mirror / "_live" / "snap.md").write_text("live\n", encoding="utf-8")
            (mirror / ".agents").mkdir()
            (mirror / ".agents" / "rule.md").write_text("rule\n", encoding="utf-8")
            outside = tmp / "outside.txt"
            outside.write_text("secret\n", encoding="utf-8")
            (mirror / "escape_link.txt").symlink_to(outside)

            guard_path = tmp / "mirror_guard.py"
            guard_src = render_claude_mirror_guard_script(
                allowed_roots=[str(mirror)],
                allow_edits=False,
                allow_exec=False,
                prefer_deterministic_tables=True,
            )
            guard_path.write_text(guard_src, encoding="utf-8")

            # Allowed cases
            allow_cases = [
                ("valid_read", {"tool_name": "Read", "tool_input": {"file_path": str(mirror / "README.md")}, "cwd": str(mirror)}),
                ("valid_grep", {"tool_name": "Grep", "tool_input": {"pattern": "Safe", "path": str(mirror), "glob": "*.md"}, "cwd": str(mirror)}),
                ("valid_glob_braces", {"tool_name": "Glob", "tool_input": {"pattern": "**/*.{md,py}", "path": str(mirror)}, "cwd": str(mirror)}),
                ("allowlisted_mcp", {"tool_name": "mcp__privacy_shield__read_image", "tool_input": {"path": "photo.png"}, "cwd": str(mirror)}),
            ]
            for label, payload in allow_cases:
                with self.subTest(allow=label):
                    proc = self._run_guard(guard_path, payload, cwd=mirror)
                    self.assertEqual(proc.returncode, 0, f"Expected allow for {label}, stderr={proc.stderr}")

            # Denied cases
            deny_cases = [
                ("outside_mirror", {"tool_name": "Read", "tool_input": {"file_path": str(outside)}, "cwd": str(mirror)}),
                ("symlink_escape", {"tool_name": "Read", "tool_input": {"file_path": str(mirror / "escape_link.txt")}, "cwd": str(mirror)}),
                ("dot_git", {"tool_name": "Read", "tool_input": {"file_path": str(mirror / ".git" / "HEAD")}, "cwd": str(mirror)}),
                ("live_dir", {"tool_name": "Read", "tool_input": {"file_path": str(mirror / "_live" / "snap.md")}, "cwd": str(mirror)}),
                ("agents_dir", {"tool_name": "Read", "tool_input": {"file_path": str(mirror / ".agents" / "rule.md")}, "cwd": str(mirror)}),
                ("media_read", {"tool_name": "Read", "tool_input": {"file_path": str(mirror / "photo.png")}, "cwd": str(mirror)}),
                ("pdf_read", {"tool_name": "Read", "tool_input": {"file_path": str(mirror / "report.pdf")}, "cwd": str(mirror)}),
                ("csv_read", {"tool_name": "Read", "tool_input": {"file_path": str(mirror / "sheet.csv")}, "cwd": str(mirror)}),
                ("grep_whitespace_bypass", {"tool_name": "Grep", "tool_input": {"pattern": "1", "path": str(mirror), "glob": "*.md *.csv"}, "cwd": str(mirror)}),
                ("grep_bare_comma_bypass", {"tool_name": "Grep", "tool_input": {"pattern": "1", "path": str(mirror), "glob": "*.md,*.csv"}, "cwd": str(mirror)}),
                ("grep_posix_class_bypass", {"tool_name": "Grep", "tool_input": {"pattern": "1", "path": str(mirror), "glob": "*.[[:alpha:]]sv"}, "cwd": str(mirror)}),
                ("grep_negated_class_bypass", {"tool_name": "Grep", "tool_input": {"pattern": "1", "path": str(mirror), "glob": "*.[^a]sv"}, "cwd": str(mirror)}),
                ("grep_leading_bang_bypass", {"tool_name": "Grep", "tool_input": {"pattern": "1", "path": str(mirror), "glob": "!*.md"}, "cwd": str(mirror)}),
                ("glob_git_pattern", {"tool_name": "Glob", "tool_input": {"pattern": "**/.git/**", "path": str(mirror)}, "cwd": str(mirror)}),
                ("glob_agents_pattern", {"tool_name": "Glob", "tool_input": {"pattern": ".agents/*", "path": str(mirror)}, "cwd": str(mirror)}),
                ("glob_csv_brace", {"tool_name": "Glob", "tool_input": {"pattern": "*.{md,csv}", "path": str(mirror)}, "cwd": str(mirror)}),
                ("edit_readonly", {"tool_name": "Edit", "tool_input": {"file_path": str(mirror / "README.md")}, "cwd": str(mirror)}),
                ("bash_disabled", {"tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": str(mirror)}),
                ("non_allowlisted_mcp", {"tool_name": "mcp__other__tool", "tool_input": {}, "cwd": str(mirror)}),
            ]
            for label, payload in deny_cases:
                with self.subTest(deny=label):
                    proc = self._run_guard(guard_path, payload, cwd=mirror)
                    self.assertEqual(proc.returncode, 2, f"Expected deny (rc=2) for {label}, got rc={proc.returncode}")
                    self.assertIn("mirror_guard", proc.stderr)


class CowEditStagingAndCleanupTests(unittest.TestCase):
    def test_claude_allow_edits_stages_cow_proposal_and_cleans_temp_session(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            fx = _create_onboarded_fixture(tmp)
            fake_sb = _make_fake_seatbelt(tmp)
            fake_home = tmp / "fake_home"
            fake_home.mkdir()
            session_base = tmp / "cli_sessions"

            observed: dict[str, object] = {}

            def _fake_runner(argv, *, cwd, env, check, shell):
                self.assertFalse(shell)
                observed["cwd"] = Path(cwd)
                observed["argv"] = list(argv)
                observed["env"] = dict(env)
                # Verify generated session files and strict permissions
                settings_idx = argv.index("--settings") + 1
                settings_file = Path(argv[settings_idx])
                mcp_file = Path(argv[argv.index("--mcp-config") + 1])
                session_dir = settings_file.parent
                guard_file = session_dir / "mirror_guard.py"
                observed["session_dir"] = session_dir
                self.assertEqual(stat.S_IMODE(settings_file.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(mcp_file.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(guard_file.stat().st_mode), 0o500)
                self.assertNotIn("HTTP_PROXY", env)
                self.assertNotIn("CLAUDE_CODE_DISABLE_SANDBOX", env)

                # Mutate a file inside the CoW clone (NOT the original mirror or source!)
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
            self.assertEqual(res.staged_files_count, 1)
            self.assertEqual(res.staged_projects, ("demo-repo",))
            self.assertEqual(res.review_command, f"privacy-kit proposals review {res.staged_proposal_id}")
            self.assertIn("#proposals", res.dashboard_url or "")

            # Proposal persisted in StagedProposalStore
            prop = StagedProposalStore(fx["proposals_dir"]).load(res.staged_proposal_id)
            self.assertIsNotNone(prop)
            assert prop is not None
            self.assertEqual(len(prop.files), 1)
            self.assertEqual(prop.files[0].real_relpath, "app.py")
            self.assertIn("hello sandbox", prop.files[0].restored_content or "")

            # Original mirror and real source remain untouched
            self.assertIn("'hello'", (fx["source_dir"] / "app.py").read_text(encoding="utf-8"))
            self.assertIn("'hello'", (fx["mirror_root"] / "app.py").read_text(encoding="utf-8"))

            # Isolated session dir (and CoW clone) cleaned up completely on exit
            session_dir = observed["session_dir"]
            assert isinstance(session_dir, Path)
            self.assertFalse(session_dir.exists())

    def test_codex_isolated_home_auth_copy_permissions_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            fx = _create_onboarded_fixture(tmp)
            fake_sb = _make_fake_seatbelt(tmp)
            fake_home = tmp / "fake_home"
            (fake_home / ".codex").mkdir(parents=True)
            auth_src = fake_home / ".codex" / "auth.json"
            auth_src.write_text('{"token":"synthetic-only"}\n', encoding="utf-8")
            session_base = tmp / "codex_sessions"

            observed: dict[str, Path] = {}

            def _fake_runner(argv, *, cwd, env, check, shell):
                self.assertFalse(shell)
                codex_home = Path(env["CODEX_HOME"])
                iso_home = Path(env["HOME"])
                observed["codex_home"] = codex_home
                observed["iso_home"] = iso_home
                self.assertNotEqual(iso_home.resolve(), fake_home.resolve())
                self.assertEqual(stat.S_IMODE(codex_home.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(iso_home.stat().st_mode), 0o500)
                self.assertEqual(stat.S_IMODE((codex_home / "config.toml").stat().st_mode), 0o400)
                self.assertEqual(stat.S_IMODE((codex_home / "auth.json").stat().st_mode), 0o600)
                self.assertNotIn("HTTPS_PROXY", env)
                self.assertNotIn("CODEX_UNSAFE_ALLOW_NO_SANDBOX", env)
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
            res = launch_sandbox_cli(
                cfg,
                platform_name="darwin",
                sandbox_exec_path=str(fake_sb),
                home_dir=fake_home,
                env={**os.environ, "HTTPS_PROXY": "http://127.0.0.1:9999", "CODEX_UNSAFE_ALLOW_NO_SANDBOX": "1"},
                which_fn=lambda name: f"/opt/homebrew/bin/{name}",
                runner=_fake_runner,
                session_base_dir=session_base,
            )
            self.assertTrue(res.ok)
            self.assertIsNone(res.staged_proposal_id)
            self.assertFalse(observed["codex_home"].exists())
            self.assertFalse(observed["iso_home"].exists())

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
                    runner=_fake_runner,
                    session_base_dir=session_base,
                )


if __name__ == "__main__":
    unittest.main()
