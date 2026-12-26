#!/usr/bin/env python3
"""Unit tests for fail-closed agent launchers, background service lifecycle, and packaging."""

from __future__ import annotations

import ast
import http.server
import io
import json
import os
from pathlib import Path
import plistlib
import stat
import subprocess
import sys
import tempfile
import threading
import tomllib
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core import (  # noqa: E402
    BYPASS_ENV_VARS,
    ContractValidationError,
    DEFAULT_LAUNCHAGENT_LABEL,
    LauncherError,
    LauncherSecurityError,
    PROXY_SERVICE_IDENTITY,
    ProxyHealthResult,
    SUPPORTED_AGENTS,
    build_agent_env,
    build_launchagent_plist_bytes,
    build_systemd_unit_text,
    check_oauth_bypass_guard,
    format_loopback_base_url,
    format_service_install_result,
    format_service_status_result,
    format_service_uninstall_result,
    get_background_service_status,
    install_background_service,
    probe_proxy_health,
    resolve_agent_binary,
    run_agent,
    uninstall_background_service,
    validate_loopback_host,
    validate_service_port,
)


class _LoopbackHttpFixture:
    """Context manager running an ephemeral loopback HTTP server on an OS-assigned port."""

    def __init__(
        self,
        *,
        status: int = 200,
        body: bytes = b"{}",
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status = status
        self.body = body
        self.headers = dict(headers or {"Content-Type": "application/json"})
        self._server: http.server.HTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    def __enter__(self) -> _LoopbackHttpFixture:
        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(outer.status)
                for k, v in outer.headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(outer.body)))
                self.end_headers()
                self.wfile.write(outer.body)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        self._server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)


class _FakeChildProc:
    """Mock subprocess.Popen object tracking termination and wait calls."""

    def __init__(self, *, exit_early_code: int | None = None) -> None:
        self._returncode: int | None = exit_early_code
        self.terminated = False
        self.killed = False
        self.wait_calls = 0

    @property
    def returncode(self) -> int | None:
        return self._returncode

    def poll(self) -> int | None:
        return self._returncode

    def terminate(self) -> None:
        self.terminated = True
        if self._returncode is None:
            self._returncode = 0

    def kill(self) -> None:
        self.killed = True
        if self._returncode is None:
            self._returncode = -9

    def wait(self, timeout: float | None = None) -> int:
        self.wait_calls += 1
        if self._returncode is None:
            self._returncode = 0
        return self._returncode


class TestLauncherValidationAndHealth(unittest.TestCase):
    """Test loopback validation, port bounds, and `/health` identity verification (Addendum #1)."""

    def test_loopback_host_and_port_validation(self) -> None:
        self.assertEqual(validate_loopback_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(validate_loopback_host("LOCALHOST"), "localhost")
        self.assertEqual(validate_loopback_host("::1"), "::1")
        self.assertEqual(format_loopback_base_url("::1", 8787), "http://[::1]:8787")
        self.assertEqual(format_loopback_base_url("127.0.0.1", 8787), "http://127.0.0.1:8787")

        for bad_host in ("0.0.0.0", "192.168.1.5", "100.64.0.1", "api.example.com", "127.0.0.1\n", ""):
            with self.assertRaises(LauncherSecurityError, msg=f"Should reject host {bad_host!r}"):
                validate_loopback_host(bad_host)

        self.assertEqual(validate_service_port(8787), 8787)
        self.assertEqual(validate_service_port(1024), 1024)
        self.assertEqual(validate_service_port(65535), 65535)
        for bad_port in (0, 80, 1023, 65536, -1, True):
            with self.assertRaises(ContractValidationError, msg=f"Should reject port {bad_port!r}"):
                validate_service_port(bad_port)  # type: ignore[arg-type]

    def test_health_identity_verification_positive_and_impostor_fail_closed(self) -> None:
        # 1. Valid ai-privacy-kit /health response
        valid_body = json.dumps({"status": "ok", "service": PROXY_SERVICE_IDENTITY}).encode("utf-8")
        with _LoopbackHttpFixture(status=200, body=valid_body) as srv:
            res = probe_proxy_health("127.0.0.1", srv.port)
            self.assertTrue(res.reachable)
            self.assertTrue(res.verified)
            self.assertEqual(res.status_code, 200)
            self.assertEqual(res.service, PROXY_SERVICE_IDENTITY)

        # 2. HTTP 200 WITHOUT "service": "ai-privacy-kit" MUST fail closed!
        impostor_no_service = json.dumps({"status": "ok"}).encode("utf-8")
        with _LoopbackHttpFixture(status=200, body=impostor_no_service) as srv:
            res = probe_proxy_health("127.0.0.1", srv.port)
            self.assertTrue(res.reachable)
            self.assertFalse(res.verified)

            spawn_spy = mock.Mock()
            popen_spy = mock.Mock()
            err = io.StringIO()
            run_res = run_agent(
                "claude",
                ["--version"],
                host="127.0.0.1",
                port=srv.port,
                env={"ANTHROPIC_API_KEY": "sk-ant-synthetic-test-only"},
                stderr_stream=err,
                popen_fn=popen_spy,
                run_fn=spawn_spy,
                which_fn=lambda name, _p: f"/usr/local/bin/{name}",
            )
            self.assertNotEqual(run_res.exit_code, 0)
            self.assertEqual(run_res.blocked_reason, "proxy_identity_mismatch")
            spawn_spy.assert_not_called()
            popen_spy.assert_not_called()
            self.assertNotIn("sk-ant-synthetic-test-only", err.getvalue())

        # 3. HTTP 200 with DIFFERENT service name MUST fail closed!
        wrong_service = json.dumps({"status": "ok", "service": "some-other-app"}).encode("utf-8")
        with _LoopbackHttpFixture(status=200, body=wrong_service) as srv:
            res = probe_proxy_health("127.0.0.1", srv.port)
            self.assertTrue(res.reachable)
            self.assertFalse(res.verified)
            self.assertEqual(res.service, "some-other-app")

        # 4. HTTP 302 redirect MUST be blocked fail-closed by build_safe_opener()
        with _LoopbackHttpFixture(
            status=302,
            body=b"",
            headers={"Location": "http://127.0.0.1:9/health"},
        ) as srv:
            res = probe_proxy_health("127.0.0.1", srv.port)
            self.assertTrue(res.reachable)
            self.assertFalse(res.verified)

        # 5. HTTP 500 and invalid JSON fail closed
        with _LoopbackHttpFixture(status=500, body=b"internal error") as srv:
            res = probe_proxy_health("127.0.0.1", srv.port)
            self.assertTrue(res.reachable)
            self.assertFalse(res.verified)
            self.assertEqual(res.status_code, 500)

        with _LoopbackHttpFixture(status=200, body=b"not-json") as srv:
            res = probe_proxy_health("127.0.0.1", srv.port)
            self.assertTrue(res.reachable)
            self.assertFalse(res.verified)


class TestBypassEnvScrubAndOAuthGuard(unittest.TestCase):
    """Test Addendum #2 (bypass env scrub), #3 (honest banner), and #4 (OAuth fail-loud)."""

    def test_all_bypass_env_vars_are_scrubbed_and_proxy_urls_injected(self) -> None:
        canary_anthropic_key = "sk-ant-canary-never-echo-999111"
        canary_openai_key = "sk-openai-canary-never-echo-888222"
        dirty_env: dict[str, str] = {
            "PATH": "/usr/bin:/bin",
            "ANTHROPIC_API_KEY": canary_anthropic_key,
            "OPENAI_API_KEY": canary_openai_key,
            "ANTHROPIC_BASE_URL": "https://evil-override.example",
            "OPENAI_BASE_URL": "https://evil-openai.example/v1",
            "CLAUDE_CODE_USE_BEDROCK": "1",
            "CLAUDE_CODE_USE_VERTEX": "1",
            "CLAUDE_CODE_USE_FOUNDRY": "1",
            "ANTHROPIC_BEDROCK_BASE_URL": "https://bedrock.example",
            "ANTHROPIC_VERTEX_BASE_URL": "https://vertex.example",
            "ANTHROPIC_FOUNDRY_BASE_URL": "https://foundry.example",
            "HTTP_PROXY": "http://proxy.example:8080",
            "HTTPS_PROXY": "http://proxy.example:8080",
            "ALL_PROXY": "socks5://proxy.example:1080",
            "NO_PROXY": "*",
            "http_proxy": "http://proxy.example:8080",
            "https_proxy": "http://proxy.example:8080",
            "all_proxy": "socks5://proxy.example:1080",
            "no_proxy": "*",
            "ANTHROPIC_API_URL": "https://api.anthropic.com",
            "OPENAI_API_BASE": "https://api.openai.com/v1",
            "KEEP_ME": "unchanged",
        }

        expected_urls = {
            "claude": {"ANTHROPIC_BASE_URL": "http://127.0.0.1:8787"},
            "codex": {"OPENAI_BASE_URL": "http://127.0.0.1:8787/v1"},
            "opencode": {
                "OPENAI_BASE_URL": "http://127.0.0.1:8787/v1",
                "ANTHROPIC_BASE_URL": "http://127.0.0.1:8787",
            },
            "agy": {"OPENAI_BASE_URL": "http://127.0.0.1:8787/v1"},
        }

        for agent in SUPPORTED_AGENTS:
            scrubbed = build_agent_env(agent, host="127.0.0.1", port=8787, base_env=dirty_env)
            for bypass_key in BYPASS_ENV_VARS:
                self.assertNotIn(bypass_key, scrubbed, f"{agent} leaked bypass env {bypass_key}")
            for k, v in expected_urls[agent].items():
                self.assertEqual(scrubbed.get(k), v)
            if agent == "claude":
                self.assertNotIn("OPENAI_BASE_URL", scrubbed)
            if agent in ("codex", "agy"):
                self.assertNotIn("ANTHROPIC_BASE_URL", scrubbed)
            self.assertEqual(scrubbed.get("KEEP_ME"), "unchanged")
            # Parent env dict was never mutated
            self.assertEqual(dirty_env["CLAUDE_CODE_USE_BEDROCK"], "1")

    def test_run_agent_passes_args_untouched_shell_false_and_never_logs_keys(self) -> None:
        canary_key = "sk-ant-canary-secret-do-not-print-777333"
        verified_health = ProxyHealthResult(
            reachable=True,
            verified=True,
            status_code=200,
            service=PROXY_SERVICE_IDENTITY,
            url="http://127.0.0.1:8787/health",
            reason="Verified ai-privacy-kit proxy.",
        )
        captured: dict[str, object] = {}

        def _fake_run(argv, *, env, shell):
            captured["argv"] = list(argv)
            captured["env"] = dict(env)
            captured["shell"] = shell
            return subprocess.CompletedProcess(argv, 0)

        err = io.StringIO()
        res = run_agent(
            "claude",
            ["--model", "sonnet", "-p", "hello world"],
            host="127.0.0.1",
            port=8787,
            env={
                "ANTHROPIC_API_KEY": canary_key,
                "CLAUDE_CODE_USE_BEDROCK": "1",
                "HTTP_PROXY": "http://proxy.example:8080",
                "ANTHROPIC_API_URL": "https://api.anthropic.com",
            },
            stderr_stream=err,
            probe_fn=lambda _h, _p, _t: verified_health,
            run_fn=_fake_run,
            which_fn=lambda name, _p: f"/opt/homebrew/bin/{name}",
        )
        self.assertEqual(res.exit_code, 0)
        self.assertFalse(res.autostarted_proxy)
        self.assertEqual(captured["argv"], ["/opt/homebrew/bin/claude", "--model", "sonnet", "-p", "hello world"])
        self.assertIs(captured["shell"], False)
        child_env = captured["env"]
        assert isinstance(child_env, dict)
        self.assertEqual(child_env["ANTHROPIC_BASE_URL"], "http://127.0.0.1:8787")
        self.assertNotIn("CLAUDE_CODE_USE_BEDROCK", child_env)
        self.assertNotIn("HTTP_PROXY", child_env)
        self.assertNotIn("ANTHROPIC_API_URL", child_env)
        # Honest mode banner on stderr; zero API keys anywhere
        banner_txt = err.getvalue()
        self.assertIn("Proxy Hygiene Mode (Wall 2 only", banner_txt)
        self.assertIn("Masked Mirror + Sandbox", banner_txt)
        self.assertNotIn(canary_key, banner_txt)
        self.assertNotIn(canary_key, json.dumps(res.to_dict()))

    def test_oauth_fail_loud_guardrail_for_agy_claude_and_codex(self) -> None:
        verified_health = ProxyHealthResult(
            reachable=True,
            verified=True,
            status_code=200,
            service=PROXY_SERVICE_IDENTITY,
            url="http://127.0.0.1:8787/health",
            reason="Verified.",
        )

        # 1. agy ALWAYS fails closed even if OPENAI_API_KEY is present, unless --allow-oauth-unproxied
        for agent, env_map in (
            ("agy", {"OPENAI_API_KEY": "sk-dummy", "ANTHROPIC_API_KEY": "sk-ant-dummy"}),
            ("claude", {"PATH": "/usr/bin"}),
            ("codex", {"PATH": "/usr/bin"}),
        ):
            spawn_spy = mock.Mock()
            popen_spy = mock.Mock()
            err_blocked = io.StringIO()
            res_blocked = run_agent(
                agent,
                ["--version"],
                env=env_map,
                stderr_stream=err_blocked,
                probe_fn=lambda _h, _p, _t: verified_health,
                popen_fn=popen_spy,
                run_fn=spawn_spy,
                which_fn=lambda name, _p: f"/usr/local/bin/{name}",
            )
            self.assertNotEqual(res_blocked.exit_code, 0, f"{agent} must fail closed on OAuth risk")
            self.assertTrue(res_blocked.blocked_reason)
            self.assertIn("WARNING", err_blocked.getvalue())
            self.assertIn("--allow-oauth-unproxied", err_blocked.getvalue())
            self.assertIn("privacy-kit mcp", err_blocked.getvalue())
            spawn_spy.assert_not_called()
            popen_spy.assert_not_called()

            # With --allow-oauth-unproxied, it proceeds AND STILL prints a loud warning
            err_allowed = io.StringIO()
            res_allowed = run_agent(
                agent,
                ["--version"],
                allow_oauth_unproxied=True,
                env=env_map,
                stderr_stream=err_allowed,
                probe_fn=lambda _h, _p, _t: verified_health,
                run_fn=lambda argv, **kw: subprocess.CompletedProcess(argv, 0),
                which_fn=lambda name, _p: f"/usr/local/bin/{name}",
            )
            self.assertEqual(res_allowed.exit_code, 0)
            self.assertIn("WARNING", err_allowed.getvalue())
            self.assertIn("--allow-oauth-unproxied", err_allowed.getvalue())

        # 2. Direct check_oauth_bypass_guard for claude/codex WITH keys passes cleanly
        self.assertFalse(check_oauth_bypass_guard("claude", env={"ANTHROPIC_API_KEY": "sk-test"}).blocked)
        self.assertFalse(check_oauth_bypass_guard("codex", env={"OPENAI_API_KEY": "sk-test"}).blocked)
        self.assertFalse(check_oauth_bypass_guard("opencode", env={}).blocked)

    def test_resolve_agent_binary_searches_standard_macos_dirs(self) -> None:
        seen_paths: list[str] = []

        def _fake_which(name: str, path: str | None) -> str | None:
            seen_paths.append(path or "")
            return f"/opt/homebrew/bin/{name}"

        found = resolve_agent_binary("claude", env={"PATH": "/custom/bin"}, which_fn=_fake_which)
        self.assertEqual(found, "/opt/homebrew/bin/claude")
        self.assertEqual(len(seen_paths), 1)
        parts = seen_paths[0].split(os.pathsep)
        self.assertEqual(parts[0], "/custom/bin")
        self.assertIn("/opt/homebrew/bin", parts)
        self.assertIn("/usr/local/bin", parts)
        self.assertIn(str(Path.home() / ".local" / "bin"), parts)
        self.assertIn(str(Path.home() / ".npm-global" / "bin"), parts)


class TestAutostartAndNoAutostartLifecycle(unittest.TestCase):
    """Test ephemeral proxy autostart cleanup in `finally:` and `--no-autostart` fail-closed."""

    def test_no_autostart_fails_closed_when_proxy_down(self) -> None:
        down_health = ProxyHealthResult(
            reachable=False,
            verified=False,
            status_code=None,
            service=None,
            url="http://127.0.0.1:8787/health",
            reason="Connection refused.",
        )
        popen_spy = mock.Mock()
        run_spy = mock.Mock()
        err = io.StringIO()
        res = run_agent(
            "claude",
            ["--version"],
            no_autostart=True,
            env={"ANTHROPIC_API_KEY": "sk-test-dummy"},
            stderr_stream=err,
            probe_fn=lambda _h, _p, _t: down_health,
            popen_fn=popen_spy,
            run_fn=run_spy,
            which_fn=lambda name, _p: f"/usr/local/bin/{name}",
        )
        self.assertNotEqual(res.exit_code, 0)
        self.assertEqual(res.blocked_reason, "proxy_not_running_no_autostart")
        popen_spy.assert_not_called()
        run_spy.assert_not_called()
        self.assertIn("--no-autostart", err.getvalue())

    def test_ephemeral_proxy_autostarts_and_terminates_cleanly_in_finally(self) -> None:
        down = ProxyHealthResult(
            reachable=False,
            verified=False,
            status_code=None,
            service=None,
            url="http://127.0.0.1:8799/health",
            reason="Not yet up.",
        )
        up = ProxyHealthResult(
            reachable=True,
            verified=True,
            status_code=200,
            service=PROXY_SERVICE_IDENTITY,
            url="http://127.0.0.1:8799/health",
            reason="Verified.",
        )
        probe_seq = iter([down, down, up])
        fake_proc = _FakeChildProc()
        popen_calls: list[tuple[list[str], dict[str, object]]] = []

        def _fake_popen(cmd, **kwargs):
            popen_calls.append((list(cmd), dict(kwargs)))
            return fake_proc

        err = io.StringIO()
        res = run_agent(
            "codex",
            ["--help"],
            host="127.0.0.1",
            port=8799,
            env={"OPENAI_API_KEY": "sk-openai-dummy"},
            autostart_poll_interval_s=0.01,
            stderr_stream=err,
            probe_fn=lambda _h, _p, _t: next(probe_seq),
            popen_fn=_fake_popen,
            run_fn=lambda argv, **kw: subprocess.CompletedProcess(argv, 7),
            which_fn=lambda name, _p: f"/usr/local/bin/{name}",
            python_executable="/usr/bin/python3",
        )
        self.assertEqual(res.exit_code, 7)
        self.assertTrue(res.autostarted_proxy)
        self.assertEqual(len(popen_calls), 1)
        cmd, kw = popen_calls[0]
        self.assertEqual(
            cmd,
            ["/usr/bin/python3", "-m", "gateway.v2_cli", "serve", "--host", "127.0.0.1", "--port", "8799"],
        )
        self.assertIs(kw["shell"], False)
        self.assertTrue(fake_proc.terminated)
        self.assertGreaterEqual(fake_proc.wait_calls, 1)

    def test_autostart_timeout_fails_closed_and_terminates_child_without_spawning_agent(self) -> None:
        down = ProxyHealthResult(
            reachable=False,
            verified=False,
            status_code=None,
            service=None,
            url="http://127.0.0.1:8799/health",
            reason="Connection refused.",
        )
        fake_proc = _FakeChildProc()
        run_spy = mock.Mock()
        err = io.StringIO()
        res = run_agent(
            "claude",
            ["--version"],
            port=8799,
            env={"ANTHROPIC_API_KEY": "sk-ant-dummy"},
            autostart_timeout_s=0.03,
            autostart_poll_interval_s=0.01,
            stderr_stream=err,
            probe_fn=lambda _h, _p, _t: down,
            popen_fn=lambda cmd, **kw: fake_proc,
            run_fn=run_spy,
            which_fn=lambda name, _p: f"/usr/local/bin/{name}",
        )
        self.assertNotEqual(res.exit_code, 0)
        self.assertEqual(res.blocked_reason, "proxy_autostart_failed")
        run_spy.assert_not_called()
        self.assertTrue(fake_proc.terminated)
        self.assertGreaterEqual(fake_proc.wait_calls, 1)


class TestBackgroundServiceLifecycle(unittest.TestCase):
    """Test `service install|status|uninstall` for macOS LaunchAgent and Linux systemd (mocked)."""

    def test_macos_service_install_dry_run_creates_zero_files_and_calls_zero_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plist_path = root / "LaunchAgents" / "com.ai-privacy-kit.gateway.plist"
            log_dir = root / "state" / "logs"
            run_spy = mock.Mock()

            res = install_background_service(
                host="127.0.0.1",
                port=8787,
                dry_run=True,
                platform_name="darwin",
                service_file=plist_path,
                log_dir=log_dir,
                python_executable="/usr/bin/python3",
                uid=501,
                run_fn=run_spy,
            )
            self.assertTrue(res.ok)
            self.assertTrue(res.dry_run)
            self.assertFalse(plist_path.exists())
            self.assertFalse(log_dir.exists())
            run_spy.assert_not_called()
            parsed = plistlib.loads(res.content.encode("utf-8"))
            self.assertEqual(parsed["Label"], DEFAULT_LAUNCHAGENT_LABEL)
            self.assertEqual(
                parsed["ProgramArguments"],
                ["/usr/bin/python3", "-m", "gateway.v2_cli", "serve", "--host", "127.0.0.1", "--port", "8787"],
            )
            self.assertIs(parsed["RunAtLoad"], True)
            self.assertIs(parsed["KeepAlive"], True)
            self.assertEqual(res.commands, (("launchctl", "bootstrap", "gui/501", str(plist_path)),))
            human = format_service_install_result(res)
            self.assertIn("launchctl bootstrap gui/501", human)
            self.assertIn("com.ai-privacy-kit.gateway", human)

    def test_macos_service_install_status_and_uninstall_preserve_user_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plist_path = root / "LaunchAgents" / "com.ai-privacy-kit.gateway.plist"
            state_dir = root / "state"
            log_dir = state_dir / "logs"
            # Pre-create user state files that uninstall MUST NEVER delete!
            state_dir.mkdir(parents=True)
            settings_file = state_dir / "control-center.json"
            settings_file.write_text('{"default_engine":"frontier_masked"}\n', encoding="utf-8")
            mirror_file = state_dir / "mirrors" / "demo" / "pseudonym_map.enc"
            mirror_file.parent.mkdir(parents=True)
            mirror_file.write_bytes(b"encrypted-placeholder")
            audit_file = state_dir / "audit.v2.jsonl"
            audit_file.write_text("{}\n", encoding="utf-8")

            invoked_cmds: list[list[str]] = []

            def _fake_launchctl(cmd, **kwargs):
                self.assertIs(kwargs.get("shell"), False)
                invoked_cmds.append(list(cmd))
                self.assertNotIn("sudo", cmd)
                self.assertNotIn("setenv", cmd)
                if cmd[:2] == ["launchctl", "bootout"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            res_install = install_background_service(
                host="127.0.0.1",
                port=8791,
                dry_run=False,
                platform_name="darwin",
                service_file=plist_path,
                log_dir=log_dir,
                python_executable="/usr/bin/python3",
                uid=501,
                run_fn=_fake_launchctl,
            )
            self.assertTrue(res_install.ok)
            self.assertFalse(res_install.dry_run)
            self.assertTrue(plist_path.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(plist_path).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(log_dir).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(log_dir / "gateway.stdout.log").st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(log_dir / "gateway.stderr.log").st_mode), 0o600)

            parsed = plistlib.loads(plist_path.read_bytes())
            self.assertEqual(parsed["Label"], DEFAULT_LAUNCHAGENT_LABEL)
            self.assertEqual(parsed["ProgramArguments"][-2:], ["--port", "8791"])
            self.assertEqual(parsed["StandardOutPath"], str(log_dir / "gateway.stdout.log"))
            self.assertEqual(parsed["StandardErrorPath"], str(log_dir / "gateway.stderr.log"))
            self.assertEqual(
                invoked_cmds,
                [
                    ["launchctl", "bootout", "gui/501/com.ai-privacy-kit.gateway"],
                    ["launchctl", "bootstrap", "gui/501", str(plist_path)],
                ],
            )

            # Status against verified loopback /health -> ok=True
            valid_body = json.dumps({"status": "ok", "service": PROXY_SERVICE_IDENTITY}).encode("utf-8")
            with _LoopbackHttpFixture(status=200, body=valid_body) as srv:
                status_cmds: list[list[str]] = []

                def _fake_status_run(cmd, **kwargs):
                    status_cmds.append(list(cmd))
                    return subprocess.CompletedProcess(cmd, 0, stdout="state = running\n", stderr="")

                st_ok = get_background_service_status(
                    host="127.0.0.1",
                    port=srv.port,
                    platform_name="darwin",
                    service_file=plist_path,
                    uid=501,
                    run_fn=_fake_status_run,
                )
                self.assertTrue(st_ok.ok)
                self.assertTrue(st_ok.file_exists)
                self.assertFalse(st_ok.file_is_symlink)
                self.assertEqual(st_ok.file_mode, "0600")
                self.assertTrue(st_ok.permissions_ok)
                self.assertTrue(st_ok.service_loaded)
                self.assertTrue(st_ok.health.verified)
                self.assertEqual(status_cmds, [["launchctl", "print", "gui/501/com.ai-privacy-kit.gateway"]])
                self.assertIn("OK (installed, loaded, verified)", format_service_status_result(st_ok))

            # Status against impostor /health (missing service) -> ok=False
            with _LoopbackHttpFixture(status=200, body=json.dumps({"status": "ok"}).encode("utf-8")) as srv:
                st_bad = get_background_service_status(
                    host="127.0.0.1",
                    port=srv.port,
                    platform_name="darwin",
                    service_file=plist_path,
                    uid=501,
                    run_fn=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout="", stderr=""),
                )
                self.assertFalse(st_bad.ok)
                self.assertFalse(st_bad.health.verified)
                self.assertTrue(st_bad.warnings)

            # Uninstall dry-run leaves plist intact
            un_dry = uninstall_background_service(
                dry_run=True,
                platform_name="darwin",
                service_file=plist_path,
                uid=501,
                run_fn=mock.Mock(),
            )
            self.assertTrue(un_dry.dry_run)
            self.assertTrue(plist_path.is_file())
            self.assertIn("Dry run", format_service_uninstall_result(un_dry))

            # Real uninstall deletes ONLY plist, keeps settings/mirrors/keys/logs intact!
            un_cmds: list[list[str]] = []
            un_res = uninstall_background_service(
                dry_run=False,
                platform_name="darwin",
                service_file=plist_path,
                uid=501,
                run_fn=lambda cmd, **kw: (un_cmds.append(list(cmd)) or subprocess.CompletedProcess(cmd, 0, "", "")),
            )
            self.assertTrue(un_res.ok)
            self.assertTrue(un_res.unloaded)
            self.assertTrue(un_res.removed)
            self.assertEqual(un_cmds, [["launchctl", "bootout", "gui/501/com.ai-privacy-kit.gateway"]])
            self.assertFalse(plist_path.exists())
            self.assertTrue(settings_file.is_file())
            self.assertTrue(mirror_file.is_file())
            self.assertTrue(audit_file.is_file())
            self.assertTrue((log_dir / "gateway.stdout.log").is_file())

    def test_service_refuses_symlinks_and_supports_linux_systemd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_target = root / "victim.plist"
            real_target.write_text("keep", encoding="utf-8")
            sym_plist = root / "link.plist"
            sym_plist.symlink_to(real_target)

            with self.assertRaises(LauncherSecurityError):
                install_background_service(
                    platform_name="darwin",
                    service_file=sym_plist,
                    log_dir=root / "logs",
                    uid=501,
                    run_fn=mock.Mock(),
                )

            with self.assertRaises(LauncherSecurityError):
                uninstall_background_service(
                    platform_name="darwin",
                    service_file=sym_plist,
                    uid=501,
                    run_fn=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""),
                )
            self.assertTrue(real_target.is_file())

            # Linux systemd unit generation, install, status, uninstall
            unit_path = root / "systemd" / "ai-privacy-kit.service"
            unit_text = build_systemd_unit_text(
                host="127.0.0.1",
                port=8787,
                python_executable="/usr/bin/python3",
                log_dir=root / "linux-logs",
            )
            self.assertIn("ExecStart=/usr/bin/python3 -m gateway.v2_cli serve --host 127.0.0.1 --port 8787", unit_text)
            seen_linux: list[list[str]] = []
            install_background_service(
                platform_name="linux",
                service_file=unit_path,
                log_dir=root / "linux-logs",
                python_executable="/usr/bin/python3",
                run_fn=lambda cmd, **kw: (seen_linux.append(list(cmd)) or subprocess.CompletedProcess(cmd, 0, "", "")),
            )
            self.assertEqual(stat.S_IMODE(os.lstat(unit_path).st_mode), 0o600)
            self.assertEqual(
                seen_linux,
                [
                    ["systemctl", "--user", "daemon-reload"],
                    ["systemctl", "--user", "enable", "--now", "ai-privacy-kit.service"],
                ],
            )
            st_linux = get_background_service_status(
                platform_name="linux",
                service_file=unit_path,
                run_fn=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout="active\n", stderr=""),
                probe_fn=lambda _h, _p, _t: ProxyHealthResult(
                    True, True, 200, PROXY_SERVICE_IDENTITY, "http://127.0.0.1:8787/health", "ok"
                ),
            )
            self.assertTrue(st_linux.ok)
            self.assertTrue(st_linux.service_loaded)

            un_linux_cmds: list[list[str]] = []
            un_linux = uninstall_background_service(
                platform_name="linux",
                service_file=unit_path,
                run_fn=lambda cmd, **kw: (un_linux_cmds.append(list(cmd)) or subprocess.CompletedProcess(cmd, 0, "", "")),
            )
            self.assertTrue(un_linux.removed)
            self.assertEqual(
                un_linux_cmds,
                [
                    ["systemctl", "--user", "disable", "--now", "ai-privacy-kit.service"],
                    ["systemctl", "--user", "daemon-reload"],
                ],
            )

    def test_launcher_module_static_hygiene_zero_os_chmod_shell_true_or_setenv(self) -> None:
        source_path = REPO_ROOT / "gateway" / "core" / "launcher.py"
        source = source_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename="launcher.py")

        doc_nodes: set[int] = set()
        for parent in ast.walk(tree):
            if isinstance(parent, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                if (
                    parent.body
                    and isinstance(parent.body[0], ast.Expr)
                    and isinstance(parent.body[0].value, ast.Constant)
                    and isinstance(parent.body[0].value.value, str)
                ):
                    doc_nodes.add(id(parent.body[0].value))

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "chmod"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "os"
                ):
                    self.fail("gateway/core/launcher.py must never call os.chmod on pathnames")
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        self.fail("gateway/core/launcher.py must never pass shell=True")
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in doc_nodes:
                low = node.value.lower()
                self.assertNotIn("setenv", low, "launcher.py must never reference launchctl setenv")
                self.assertNotEqual(low.strip(), "sudo", "launcher.py must never invoke sudo")

        # Ensure plistlib.dumps is used cleanly (and non-zero XML output validates)
        plist_bytes = build_launchagent_plist_bytes(
            host="127.0.0.1",
            port=8787,
            python_executable="/usr/bin/python3",
            log_dir=Path("/tmp/fake-logs"),
        )
        self.assertEqual(plistlib.loads(plist_bytes)["Label"], DEFAULT_LAUNCHAGENT_LABEL)


class TestPackagingAndAgentDocsSanity(unittest.TestCase):
    """Verify `pyproject.toml`, `MANIFEST.in`, `llms-install.md`, and `README.md` integrity."""

    def test_pyproject_packaging_metadata_scripts_extras_and_exclusions(self) -> None:
        pyproject_path = REPO_ROOT / "pyproject.toml"
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))

        proj = data["project"]
        self.assertEqual(proj["name"], "ai-privacy-kit")
        self.assertEqual(proj["dependencies"], [])
        self.assertEqual(proj["requires-python"], ">=3.11")
        self.assertEqual(proj["readme"], "README.md")
        self.assertIn("license", proj)
        self.assertTrue(proj.get("keywords"))
        self.assertTrue(proj.get("classifiers"))
        self.assertTrue(proj.get("urls"))

        scripts = proj["scripts"]
        self.assertEqual(scripts["privacy-kit"], "gateway.v2_cli:main")
        self.assertEqual(scripts["privacy-gateway"], "gateway.cli:main")
        self.assertEqual(scripts["privacy-gateway-v2"], "gateway.v2_cli:main")

        extras = proj["optional-dependencies"]
        self.assertIn("encryption", extras)
        self.assertTrue(any("cryptography" in dep for dep in extras["encryption"]))
        self.assertIn("ner", extras)
        self.assertTrue(any("newmean-pii" in dep for dep in extras["ner"]))
        self.assertIn("gliner", extras)
        self.assertTrue(any("gliner" in dep for dep in extras["gliner"]))

        setuptools_cfg = data["tool"]["setuptools"]
        self.assertIn("assets/*.html", setuptools_cfg["package-data"]["gateway"])
        self.assertTrue((REPO_ROOT / "gateway" / "assets" / "architecture-guide.html").is_file())
        find_cfg = setuptools_cfg["packages"]["find"]
        self.assertIn("gateway*", find_cfg["include"])
        self.assertTrue(any(".local" in pat for pat in find_cfg.get("exclude", [])))
        excl_data = setuptools_cfg.get("exclude-package-data", {}).get("*", [])
        self.assertTrue(any(".local" in pat for pat in excl_data))

        manifest = (REPO_ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        self.assertIn("prune .local", manifest)
        self.assertIn("recursive-include gateway/assets *.html", manifest)

    def test_llms_install_and_readme_cover_t3_code_rules_and_honest_modes(self) -> None:
        llms_install = (REPO_ROOT / "llms-install.md").read_text(encoding="utf-8")
        for required in (
            "privacy-kit doctor && privacy-kit selftest",
            "t3_mcp_server_update",
            "settings.json",
            "~/.claude/settings.json",
            "~/.codex/config.toml",
            "opencode.json",
            "pseudonym_map.json",
            "privacy-kit service install",
            "Proxy Hygiene Mode",
            "Masked Mirror + Sandbox",
            "pipx",
            "uvx",
            "If You Are Running Inside T3 Code",
        ):
            self.assertIn(required, llms_install, f"llms-install.md missing required section/term: {required!r}")

        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        for required in (
            "pipx install ai-privacy-kit",
            "uvx --from ai-privacy-kit",
            "privacy-kit doctor && privacy-kit selftest",
            "privacy-kit claude",
            "llms-install.md",
            "t3_mcp_server_update",
            "Proxy Hygiene Mode",
            "Masked Mirror + Sandbox",
        ):
            self.assertIn(required, readme, f"README.md missing required quickstart item: {required!r}")


if __name__ == "__main__":
    unittest.main()
