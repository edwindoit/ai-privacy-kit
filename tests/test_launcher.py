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
import socket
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
    write_launchagent_plist,
)
from gateway.core import launcher as launcher_mod  # noqa: E402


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


class _RawLoopbackTcpFixture:
    """Ephemeral loopback TCP listener sending arbitrary raw bytes (e.g. an SSH banner)."""

    def __init__(self, payload: bytes, *, drain_request: bool = False) -> None:
        self.payload = payload
        self.drain_request = drain_request
        self._sock: socket.socket | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.port: int = 0

    def __enter__(self) -> _RawLoopbackTcpFixture:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(5)
        sock.settimeout(0.2)
        self._sock = sock
        self.port = int(sock.getsockname()[1])

        def _serve() -> None:
            while not self._stop.is_set():
                try:
                    conn, _addr = sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with conn:
                    try:
                        conn.settimeout(0.2)
                        if self.drain_request:
                            try:
                                conn.recv(4096)
                            except OSError:
                                pass
                        if self.payload:
                            conn.sendall(self.payload)
                    except OSError:
                        pass

        self._thread = threading.Thread(target=_serve, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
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

    def test_probe_proxy_health_non_http_tcp_listener_and_finite_timeout_validation(self) -> None:
        # 1. Live non-HTTP loopback TCP listener (SSH banner) must NOT crash probe_proxy_health()
        with _RawLoopbackTcpFixture(b"SSH-2.0-OpenSSH_9.6\r\n") as raw_srv:
            res = probe_proxy_health("127.0.0.1", raw_srv.port)
            self.assertTrue(res.reachable)
            self.assertFalse(res.verified)
            self.assertIsNone(res.status_code)
            self.assertIsNone(res.service)

            popen_spy = mock.Mock()
            run_spy = mock.Mock()
            err = io.StringIO()
            run_res = run_agent(
                "claude",
                ["--version"],
                host="127.0.0.1",
                port=raw_srv.port,
                env={"ANTHROPIC_API_KEY": "sk-ant-synthetic-only"},
                stderr_stream=err,
                popen_fn=popen_spy,
                run_fn=run_spy,
                which_fn=lambda name, _p: f"/usr/local/bin/{name}",
            )
            self.assertEqual(run_res.exit_code, 2)
            self.assertEqual(run_res.blocked_reason, "proxy_identity_mismatch")
            popen_spy.assert_not_called()
            run_spy.assert_not_called()

        # 2. Immediate RST and clean-FIN EOF TCP listeners -> reachable=True, verified=False
        with _RawLoopbackTcpFixture(b"", drain_request=False) as rst_srv:
            res_rst = probe_proxy_health("127.0.0.1", rst_srv.port)
            self.assertTrue(res_rst.reachable)
            self.assertFalse(res_rst.verified)
            self.assertIsNone(res_rst.status_code)

        with _RawLoopbackTcpFixture(b"", drain_request=True) as eof_srv:
            res_eof = probe_proxy_health("127.0.0.1", eof_srv.port)
            self.assertTrue(res_eof.reachable)
            self.assertFalse(res_eof.verified)
            self.assertIsNone(res_eof.status_code)

        # Unbound closed loopback port -> reachable=False, verified=False
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as unused_sock:
            unused_sock.bind(("127.0.0.1", 0))
            closed_port = int(unused_sock.getsockname()[1])
        res_closed = probe_proxy_health("127.0.0.1", closed_port)
        self.assertFalse(res_closed.reachable)
        self.assertFalse(res_closed.verified)

        # 3. Non-finite and invalid timeout values fail cleanly with ContractValidationError
        for bad_timeout in (float("nan"), float("inf"), float("-inf"), 0, -0.5, True, False, "1.0"):
            with self.assertRaises(
                ContractValidationError, msg=f"Should reject timeout_s={bad_timeout!r}"
            ):
                probe_proxy_health("127.0.0.1", 8787, timeout_s=bad_timeout)  # type: ignore[arg-type]

        with self.assertRaises(ContractValidationError):
            run_agent(
                "claude",
                env={"ANTHROPIC_API_KEY": "sk-ant-test"},
                health_timeout_s=float("nan"),
            )
        with self.assertRaises(ContractValidationError):
            run_agent(
                "claude",
                env={"ANTHROPIC_API_KEY": "sk-ant-test"},
                autostart_timeout_s=float("inf"),
            )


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
            "ANTHROPIC_FOUNDRY_RESOURCE": "my-foundry-resource",
            "Anthropic_Foundry_Resource": "mixed-case-foundry-resource",
            "HTTP_PROXY": "http://proxy.example:8080",
            "HTTPS_PROXY": "http://proxy.example:8080",
            "ALL_PROXY": "socks5://proxy.example:1080",
            "NO_PROXY": "*",
            "http_proxy": "http://proxy.example:8080",
            "https_proxy": "http://proxy.example:8080",
            "all_proxy": "socks5://proxy.example:1080",
            "no_proxy": "*",
            "Http_Proxy": "http://mixed-proxy.example:8080",
            "Https_Proxy": "http://mixed-proxy.example:8080",
            "All_Proxy": "socks5://mixed-proxy.example:1080",
            "No_Proxy": "example.com",
            "Claude_Code_Use_Bedrock": "1",
            "Anthropic_Base_Url": "https://mixed-evil.example",
            "Openai_Base_Url": "https://mixed-evil-openai.example/v1",
            "ANTHROPIC_API_URL": "https://api.anthropic.com",
            "OPENAI_API_BASE": "https://api.openai.com/v1",
            "KEEP_ME": "unchanged",
        }

        self.assertIn("ANTHROPIC_FOUNDRY_RESOURCE", BYPASS_ENV_VARS)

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
            scrubbed_lower = {k.lower() for k in scrubbed}
            for bypass_key in BYPASS_ENV_VARS:
                self.assertNotIn(bypass_key, scrubbed, f"{agent} leaked bypass env {bypass_key}")
                self.assertNotIn(
                    bypass_key.lower(),
                    scrubbed_lower,
                    f"{agent} leaked mixed-case bypass env matching {bypass_key}",
                )
            for mixed_key in (
                "Http_Proxy",
                "Https_Proxy",
                "All_Proxy",
                "No_Proxy",
                "Claude_Code_Use_Bedrock",
                "Anthropic_Foundry_Resource",
                "Anthropic_Base_Url",
                "Openai_Base_Url",
            ):
                self.assertNotIn(mixed_key, scrubbed, f"{agent} leaked mixed-case env {mixed_key}")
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

        # 3. claude with CLAUDE_CODE_OAUTH_TOKEN set MUST fail closed EVEN IF ANTHROPIC_API_KEY is also set
        oauth_canary = "oauth-tok-canary-never-print-664422"
        oauth_env = {
            "ANTHROPIC_API_KEY": "sk-ant-dummy",
            "CLAUDE_CODE_OAUTH_TOKEN": oauth_canary,
        }
        chk_oauth = check_oauth_bypass_guard("claude", env=oauth_env)
        self.assertTrue(chk_oauth.blocked)
        self.assertEqual(chk_oauth.reason, "claude_oauth_token_set_oauth_risk")
        self.assertIn("CLAUDE_CODE_OAUTH_TOKEN", chk_oauth.warning)
        self.assertNotIn(oauth_canary, chk_oauth.warning)

        err_oauth = io.StringIO()
        popen_spy = mock.Mock()
        run_spy = mock.Mock()
        res_oauth = run_agent(
            "claude",
            ["--version"],
            env=oauth_env,
            stderr_stream=err_oauth,
            probe_fn=lambda _h, _p, _t: verified_health,
            popen_fn=popen_spy,
            run_fn=run_spy,
            which_fn=lambda name, _p: f"/usr/local/bin/{name}",
        )
        self.assertEqual(res_oauth.exit_code, 2)
        self.assertEqual(res_oauth.blocked_reason, "claude_oauth_token_set_oauth_risk")
        self.assertNotIn(oauth_canary, err_oauth.getvalue())
        popen_spy.assert_not_called()
        run_spy.assert_not_called()

        # With --allow-oauth-unproxied, it proceeds and still prints warning (never token value)
        err_oauth_ok = io.StringIO()
        res_oauth_ok = run_agent(
            "claude",
            ["--version"],
            allow_oauth_unproxied=True,
            env=oauth_env,
            stderr_stream=err_oauth_ok,
            probe_fn=lambda _h, _p, _t: verified_health,
            run_fn=lambda argv, **kw: subprocess.CompletedProcess(argv, 0),
            which_fn=lambda name, _p: f"/usr/local/bin/{name}",
        )
        self.assertEqual(res_oauth_ok.exit_code, 0)
        self.assertIn("CLAUDE_CODE_OAUTH_TOKEN", err_oauth_ok.getvalue())
        self.assertNotIn(oauth_canary, err_oauth_ok.getvalue())

    def test_resolve_agent_binary_searches_standard_macos_dirs(self) -> None:
        seen_paths: list[str] = []

        def _fake_which(name: str, path: str | None) -> str | None:
            seen_paths.append(path or "")
            return f"/opt/homebrew/bin/{name}"

        found = resolve_agent_binary(
            "claude", env={"PATH": ".:relative/bin:/custom/bin"}, which_fn=_fake_which
        )
        self.assertEqual(found, "/opt/homebrew/bin/claude")
        self.assertEqual(len(seen_paths), 1)
        parts = seen_paths[0].split(os.pathsep)
        self.assertEqual(parts[0], "/custom/bin")
        self.assertNotIn(".", parts)
        self.assertNotIn("relative/bin", parts)
        self.assertIn("/opt/homebrew/bin", parts)
        self.assertIn("/usr/local/bin", parts)
        self.assertIn(str(Path.home() / ".local" / "bin"), parts)
        self.assertIn(str(Path.home() / ".npm-global" / "bin"), parts)

        # Relative paths returned by which_fn are also rejected
        self.assertIsNone(
            resolve_agent_binary("claude", env={"PATH": "/custom/bin"}, which_fn=lambda _n, _p: "./claude")
        )

    def test_resolve_agent_binary_rejects_relative_path_dir_nonexec_and_fifo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. Untrusted repo cwd with executable `./claude` and `./bin/claude`
            untrusted = root / "untrusted"
            untrusted.mkdir()
            rel_exe = untrusted / "claude"
            rel_exe.write_text("#!/bin/sh\necho hijacked\n", encoding="utf-8")
            os.chmod(rel_exe, 0o755)
            rel_bin = untrusted / "bin"
            rel_bin.mkdir()
            rel_bin_exe = rel_bin / "claude"
            rel_bin_exe.write_text("#!/bin/sh\necho hijacked\n", encoding="utf-8")
            os.chmod(rel_bin_exe, 0o755)

            # 2. Directory named `claude` (0755)
            dir_holder = root / "dir_holder"
            (dir_holder / "claude").mkdir(parents=True)
            os.chmod(dir_holder / "claude", 0o755)

            # 3. Non-executable regular file named `claude` (0644)
            nonexec_holder = root / "nonexec_holder"
            nonexec_holder.mkdir()
            nonexec_file = nonexec_holder / "claude"
            nonexec_file.write_text("#!/bin/sh\necho noexec\n", encoding="utf-8")
            os.chmod(nonexec_file, 0o644)

            # 4. Executable 0755 FIFO named `claude`
            fifo_holder = root / "fifo_holder"
            fifo_holder.mkdir()
            fifo_path = fifo_holder / "claude"
            os.mkfifo(fifo_path, 0o755)
            os.chmod(fifo_path, 0o755)
            self.assertTrue(stat.S_ISFIFO(os.lstat(fifo_path).st_mode))

            # 5. Legitimate executable regular file in a later absolute directory
            good_holder = root / "good_holder"
            good_holder.mkdir()
            good_bin = good_holder / "claude"
            good_bin.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            os.chmod(good_bin, 0o755)

            old_cwd = os.getcwd()
            try:
                os.chdir(untrusted)
                with mock.patch.object(launcher_mod, "_extra_agent_search_dirs", return_value=()):
                    # Relative `.` and `bin` alone MUST NOT match `./claude` or `./bin/claude`
                    self.assertIsNone(resolve_agent_binary("claude", env={"PATH": ".:bin:./bin"}))
                    # Directory named `claude` MUST be rejected
                    self.assertIsNone(resolve_agent_binary("claude", env={"PATH": str(dir_holder)}))
                    # Non-executable file MUST be rejected
                    self.assertIsNone(resolve_agent_binary("claude", env={"PATH": str(nonexec_holder)}))
                    # 0755 FIFO MUST be rejected
                    self.assertIsNone(resolve_agent_binary("claude", env={"PATH": str(fifo_holder)}))
                    # Combined PATH skips `.`, dir, non-exec, and FIFO and finds the real executable
                    combined = os.pathsep.join(
                        [".", "bin", str(fifo_holder), str(dir_holder), str(nonexec_holder), str(good_holder)]
                    )
                    resolved = resolve_agent_binary("claude", env={"PATH": combined})
                    self.assertEqual(resolved, str(good_bin))
            finally:
                os.chdir(old_cwd)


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
        if os.name == "posix":
            self.assertIs(kw.get("start_new_session"), True)
        self.assertTrue(fake_proc.terminated)
        self.assertGreaterEqual(fake_proc.wait_calls, 1)

    def test_missing_agent_binary_exits_127_before_autostarting_proxy(self) -> None:
        probe_spy = mock.Mock()
        popen_spy = mock.Mock()
        run_spy = mock.Mock()
        err = io.StringIO()
        res = run_agent(
            "claude",
            ["--version"],
            host="127.0.0.1",
            port=8799,
            env={"ANTHROPIC_API_KEY": "sk-ant-dummy"},
            stderr_stream=err,
            probe_fn=probe_spy,
            popen_fn=popen_spy,
            run_fn=run_spy,
            which_fn=lambda _n, _p: None,
        )
        self.assertEqual(res.exit_code, 127)
        self.assertEqual(res.blocked_reason, "agent_binary_not_found")
        self.assertFalse(res.autostarted_proxy)
        probe_spy.assert_not_called()
        popen_spy.assert_not_called()
        run_spy.assert_not_called()

    def test_double_ctrl_c_teardown_and_foreground_agent_sigint_handling(self) -> None:
        # 1. _terminate_child_process still kills & reaps child_proxy even when wait() raises KeyboardInterrupt
        class _InterruptingProxyProc:
            def __init__(self) -> None:
                self._rc: int | None = None
                self.terminated = False
                self.killed = False
                self.wait_calls = 0

            def poll(self) -> int | None:
                return self._rc

            def terminate(self) -> None:
                self.terminated = True

            def kill(self) -> None:
                self.killed = True
                self._rc = -9

            def wait(self, timeout: float | None = None) -> int:
                self.wait_calls += 1
                if self.wait_calls <= 2:
                    raise KeyboardInterrupt()
                return self._rc if self._rc is not None else -9

        stubborn = _InterruptingProxyProc()
        launcher_mod._terminate_child_process(stubborn)
        self.assertTrue(stubborn.terminated)
        self.assertTrue(stubborn.killed)
        self.assertEqual(stubborn.wait_calls, 3)

        # 2. _run_foreground_agent lets interactive child handle SIGINT without SIGKILLing it
        class _InteractiveAgentProc:
            def __init__(self) -> None:
                self.killed = False
                self.terminated = False
                self.wait_calls = 0

            def kill(self) -> None:
                self.killed = True

            def terminate(self) -> None:
                self.terminated = True

            def wait(self, timeout: float | None = None) -> int:
                self.wait_calls += 1
                if self.wait_calls == 1:
                    raise KeyboardInterrupt()
                return 0

        fake_agent = _InteractiveAgentProc()
        seen_agent_kwargs: dict[str, object] = {}

        def _fake_agent_popen(cmd, **kwargs):
            seen_agent_kwargs.update(kwargs)
            return fake_agent

        completed = launcher_mod._run_foreground_agent(
            ["/usr/local/bin/claude", "--model", "sonnet"],
            env={"ANTHROPIC_BASE_URL": "http://127.0.0.1:8787"},
            shell=False,
            popen_fn=_fake_agent_popen,
        )
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(fake_agent.wait_calls, 2)
        self.assertFalse(fake_agent.killed)
        self.assertFalse(fake_agent.terminated)
        self.assertIs(seen_agent_kwargs.get("shell"), False)
        self.assertNotIn("start_new_session", seen_agent_kwargs)

        # Negative POSIX signal returncode (-2 -> 130) is normalized cleanly
        class _SigintDeadProc:
            def wait(self) -> int:
                return -2

        sig_completed = launcher_mod._run_foreground_agent(
            ["/usr/local/bin/claude"],
            env={},
            shell=False,
            popen_fn=lambda cmd, **kw: _SigintDeadProc(),
        )
        self.assertEqual(sig_completed.returncode, 130)

        # Real short Python child via _run_foreground_agent preserves exact exit code
        real_completed = launcher_mod._run_foreground_agent(
            [sys.executable, "-c", "import sys; sys.exit(42)"],
            env=dict(os.environ),
            shell=False,
        )
        self.assertEqual(real_completed.returncode, 42)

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
                    ["systemctl", "--user", "enable", "--now", "--", "ai-privacy-kit.service"],
                ],
            )
            st_linux_cmds: list[list[str]] = []
            st_linux = get_background_service_status(
                platform_name="linux",
                service_file=unit_path,
                run_fn=lambda cmd, **kw: (
                    st_linux_cmds.append(list(cmd))
                    or subprocess.CompletedProcess(cmd, 0, stdout="active\n", stderr="")
                ),
                probe_fn=lambda _h, _p, _t: ProxyHealthResult(
                    True, True, 200, PROXY_SERVICE_IDENTITY, "http://127.0.0.1:8787/health", "ok"
                ),
            )
            self.assertTrue(st_linux.ok)
            self.assertTrue(st_linux.service_loaded)
            self.assertEqual(
                st_linux_cmds,
                [["systemctl", "--user", "is-active", "--", "ai-privacy-kit.service"]],
            )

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
                    ["systemctl", "--user", "disable", "--now", "--", "ai-privacy-kit.service"],
                    ["systemctl", "--user", "daemon-reload"],
                ],
            )

    def test_systemd_escaping_relative_log_dir_labels_timeouts_and_shared_plist_writer(self) -> None:
        # 1. systemd $ -> $$ escaping and ';' quoting
        self.assertEqual(launcher_mod._systemd_quote("/opt/$HOME/py"), '"/opt/$$HOME/py"')
        self.assertEqual(launcher_mod._systemd_quote("/opt/a;b/py"), '"/opt/a;b/py"')
        self.assertEqual(
            launcher_mod._systemd_quote(r'/opt/$HOME/"x";%i\py'),
            r'"/opt/$$HOME/\"x\";%%i\\py"',
        )
        unit_special = build_systemd_unit_text(
            host="127.0.0.1",
            port=8787,
            python_executable="/opt/$HOME/a;b/python3",
            log_dir=Path("relative/logs/dir"),
        )
        self.assertIn('ExecStart="/opt/$$HOME/a;b/python3" -m gateway.v2_cli serve', unit_special)
        expected_abs_logs = os.path.abspath("relative/logs/dir")
        self.assertIn(f"StandardOutput=append:{expected_abs_logs}/gateway.stdout.log", unit_special)
        self.assertIn(f"StandardError=append:{expected_abs_logs}/gateway.stderr.log", unit_special)

        # 2. launchd normalizes relative log_dir to absolute path
        plist_rel = plistlib.loads(
            build_launchagent_plist_bytes(
                host="127.0.0.1",
                port=8787,
                python_executable="/usr/bin/python3",
                log_dir=Path("relative/launchd-logs"),
            )
        )
        expected_launchd_logs = os.path.abspath("relative/launchd-logs")
        self.assertTrue(os.path.isabs(plist_rel["StandardOutPath"]))
        self.assertEqual(plist_rel["StandardOutPath"], f"{expected_launchd_logs}/gateway.stdout.log")
        self.assertEqual(plist_rel["StandardErrorPath"], f"{expected_launchd_logs}/gateway.stderr.log")

        # 3. Leading '-' and '.' labels are rejected on BOTH macOS and Linux
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for bad_label in ("-bad", "--now", ".hidden"):
                with self.assertRaises(ContractValidationError):
                    build_launchagent_plist_bytes(label=bad_label)
                with self.assertRaises(ContractValidationError):
                    install_background_service(
                        platform_name="darwin", label=bad_label, dry_run=True, uid=501
                    )
                with self.assertRaises(ContractValidationError):
                    install_background_service(
                        platform_name="linux",
                        service_file=root / f"{bad_label}.service",
                        dry_run=True,
                    )
                with self.assertRaises(ContractValidationError):
                    get_background_service_status(
                        platform_name="linux",
                        service_file=root / f"{bad_label}.service",
                    )
                with self.assertRaises(ContractValidationError):
                    uninstall_background_service(
                        platform_name="linux",
                        service_file=root / f"{bad_label}.service",
                        dry_run=True,
                    )

            # 4. subprocess.TimeoutExpired is handled cleanly across install/status/uninstall
            def _raise_timeout(cmd, **kw):
                raise subprocess.TimeoutExpired(cmd, kw.get("timeout", 10.0))

            plist_to = root / "to.plist"
            with self.assertRaises(LauncherError):
                install_background_service(
                    platform_name="darwin",
                    service_file=plist_to,
                    log_dir=root / "to-logs",
                    uid=501,
                    run_fn=_raise_timeout,
                )

            st_to = get_background_service_status(
                platform_name="darwin",
                service_file=plist_to,
                uid=501,
                run_fn=_raise_timeout,
                probe_fn=lambda _h, _p, _t: ProxyHealthResult(
                    True, True, 200, PROXY_SERVICE_IDENTITY, "http://127.0.0.1:8787/health", "ok"
                ),
            )
            self.assertFalse(st_to.ok)
            self.assertFalse(st_to.service_loaded)
            self.assertTrue(any("launchctl" in w for w in st_to.warnings))

            with self.assertRaises(LauncherError):
                uninstall_background_service(
                    platform_name="darwin",
                    service_file=plist_to,
                    uid=501,
                    run_fn=_raise_timeout,
                )

            # Linux uninstall swallows timeout on best-effort post-unlink daemon-reload
            unit_to = root / "ai-privacy-kit.service"
            unit_to.write_text("[Unit]\n", encoding="utf-8")
            os.chmod(unit_to, 0o600)

            def _linux_timeout_on_reload(cmd, **kw):
                if "daemon-reload" in cmd:
                    raise subprocess.TimeoutExpired(cmd, kw.get("timeout", 10.0))
                return subprocess.CompletedProcess(cmd, 0, "", "")

            un_to = uninstall_background_service(
                platform_name="linux",
                service_file=unit_to,
                run_fn=_linux_timeout_on_reload,
            )
            self.assertTrue(un_to.ok)
            self.assertTrue(un_to.removed)

            # 5. Shared write_launchagent_plist writes 0600 plist + 0700 log dir + 0600 logs
            shared_plist = root / "agents & shared" / "com.ai-privacy-kit.gateway.plist"
            shared_logs = root / "logs & dir"
            written = write_launchagent_plist(
                shared_plist,
                program_arguments=["/usr/bin/python3", "-m", "gateway.v2_cli", "serve", "--port", "8787"],
                log_dir=shared_logs,
            )
            self.assertEqual(written, shared_plist)
            self.assertEqual(stat.S_IMODE(os.lstat(shared_plist).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(shared_logs).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(shared_logs / "gateway.stdout.log").st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(shared_logs / "gateway.stderr.log").st_mode), 0o600)
            parsed_shared = plistlib.loads(shared_plist.read_bytes())
            self.assertEqual(parsed_shared["StandardOutPath"], str(shared_logs / "gateway.stdout.log"))

            sym_shared = root / "sym-shared.plist"
            sym_shared.symlink_to(shared_plist)
            with self.assertRaises(LauncherSecurityError):
                write_launchagent_plist(
                    sym_shared,
                    program_arguments=["/usr/bin/python3", "-m", "gateway.v2_cli", "serve"],
                    log_dir=shared_logs,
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
