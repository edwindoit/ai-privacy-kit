#!/usr/bin/env python3
"""Unit tests for loopback proxy health probes, background service lifecycle, and packaging."""

from __future__ import annotations

import ast
import contextlib
import http.server
import io
import json
import os
from pathlib import Path
import plistlib
import re
import shlex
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
    AI_PRIVACY_KIT_MCP_COMMAND_ENV,
    ContractValidationError,
    DEFAULT_INSTALL_HEALTH_POLL_INTERVAL_S,
    DEFAULT_INSTALL_HEALTH_WAIT_S,
    DEFAULT_LAUNCHAGENT_LABEL,
    DEFAULT_SERVICE_PATH_TAIL,
    LauncherError,
    LauncherSecurityError,
    PROXY_SERVICE_IDENTITY,
    ProxyHealthResult,
    build_launchagent_plist_bytes,
    build_safe_service_path,
    build_systemd_unit_text,
    default_service_path_entries,
    format_loopback_base_url,
    format_service_install_result,
    format_service_status_result,
    format_service_uninstall_result,
    get_background_service_status,
    install_background_service,
    probe_proxy_health,
    uninstall_background_service,
    validate_loopback_host,
    validate_service_mcp_command,
    validate_service_port,
    write_launchagent_plist,
)
from gateway.core import launcher as launcher_mod  # noqa: E402
from gateway.core.diagnostics import CLOUD_RETENTION_PROVIDERS  # noqa: E402
from gateway import v2_cli  # noqa: E402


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
            self.assertEqual(
                res.commands,
                (
                    ("launchctl", "enable", "gui/501/com.ai-privacy-kit.gateway"),
                    ("launchctl", "bootstrap", "gui/501", str(plist_path)),
                ),
            )
            human = format_service_install_result(res)
            self.assertIn("launchctl enable gui/501/com.ai-privacy-kit.gateway", human)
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
                    ["launchctl", "enable", "gui/501/com.ai-privacy-kit.gateway"],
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

    def test_macos_service_install_re_enables_previously_disabled_launchagent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plist_path = root / "LaunchAgents" / "com.ai-privacy-kit.gateway.plist"
            log_dir = root / "state" / "logs"

            # 1. Previously disabled in macOS Login Items / `launchctl disable`:
            #    bootstrap fails with exit 5 unless `launchctl enable` runs first.
            disabled_state = {"disabled": True}
            seen_cmds: list[list[str]] = []

            def _disabled_launchctl(cmd, **kwargs):
                self.assertIs(kwargs.get("shell"), False)
                self.assertEqual(kwargs.get("timeout"), 10.0)
                seen_cmds.append(list(cmd))
                if cmd[:2] == ["launchctl", "bootout"]:
                    return subprocess.CompletedProcess(cmd, 5, stdout="", stderr="Boot-out failed: 5: Input/output error")
                if cmd == ["launchctl", "enable", "gui/501/com.ai-privacy-kit.gateway"]:
                    disabled_state["disabled"] = False
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if cmd[:2] == ["launchctl", "bootstrap"]:
                    if disabled_state["disabled"]:
                        return subprocess.CompletedProcess(cmd, 5, stdout="", stderr="Bootstrap failed: 5: Input/output error")
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            res = install_background_service(
                host="127.0.0.1",
                port=8787,
                dry_run=False,
                platform_name="darwin",
                service_file=plist_path,
                log_dir=log_dir,
                python_executable="/usr/bin/python3",
                uid=501,
                run_fn=_disabled_launchctl,
            )
            self.assertTrue(res.ok)
            self.assertFalse(disabled_state["disabled"])
            self.assertEqual(
                seen_cmds,
                [
                    ["launchctl", "bootout", "gui/501/com.ai-privacy-kit.gateway"],
                    ["launchctl", "enable", "gui/501/com.ai-privacy-kit.gateway"],
                    ["launchctl", "bootstrap", "gui/501", str(plist_path)],
                ],
            )

            # 2. Best-effort `launchctl enable` ignores non-zero return codes so bootstrap still runs.
            seen_cmds2: list[list[str]] = []

            def _enable_nonzero_launchctl(cmd, **kwargs):
                seen_cmds2.append(list(cmd))
                if cmd[:2] == ["launchctl", "enable"]:
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="transient warning")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            res2 = install_background_service(
                host="127.0.0.1",
                port=8787,
                dry_run=False,
                platform_name="darwin",
                service_file=plist_path,
                log_dir=log_dir,
                python_executable="/usr/bin/python3",
                uid=501,
                run_fn=_enable_nonzero_launchctl,
            )
            self.assertTrue(res2.ok)
            self.assertEqual(seen_cmds2[1], ["launchctl", "enable", "gui/501/com.ai-privacy-kit.gateway"])
            self.assertEqual(seen_cmds2[2], ["launchctl", "bootstrap", "gui/501", str(plist_path)])

    def test_macos_service_install_refuses_to_displace_airlock_bridge_or_loaded_sibling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            la_dir = root / "LaunchAgents"
            la_dir.mkdir(parents=True)
            log_dir = root / "state" / "logs"
            plist_path = la_dir / "com.ai-privacy-kit.gateway.plist"

            sibling = la_dir / "com.example.airlock-bridge.plist"
            sibling.write_bytes(
                plistlib.dumps(
                    {
                        "Label": "com.example.airlock-bridge",
                        "ProgramArguments": [
                            "/usr/bin/python3",
                            "-m",
                            "example_bridge.server",
                            "--airlock-bridge",
                            "--host",
                            "127.0.0.1",
                            "--port",
                            "8787",
                        ],
                    }
                )
            )

            # 1. Actively loaded sibling LaunchAgent claiming port 8787 blocks install before writing or bootstrapping.
            loaded_cmds: list[list[str]] = []

            def _loaded_run(cmd, **kw):
                loaded_cmds.append(list(cmd))
                if cmd[:2] == ["launchctl", "print"] and cmd[2].endswith("/com.example.airlock-bridge"):
                    return subprocess.CompletedProcess(cmd, 0, stdout="state = running", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with self.assertRaises(LauncherError) as cm_plist:
                install_background_service(
                    host="127.0.0.1",
                    port=8787,
                    dry_run=False,
                    platform_name="darwin",
                    service_file=plist_path,
                    log_dir=log_dir,
                    python_executable="/usr/bin/python3",
                    uid=501,
                    run_fn=_loaded_run,
                )
            self.assertIn("com.example.airlock-bridge", str(cm_plist.exception))
            self.assertFalse(plist_path.exists())
            self.assertEqual(loaded_cmds, [["launchctl", "print", "gui/501/com.example.airlock-bridge"]])

            # 2. Intentionally paused/unloaded sibling plist does NOT block install on port 8787.
            def _unloaded_run(cmd, **kw):
                if cmd[:2] == ["launchctl", "print"]:
                    return subprocess.CompletedProcess(cmd, 113, stdout="", stderr="Could not find service")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            paused_ok = install_background_service(
                host="127.0.0.1",
                port=8787,
                dry_run=False,
                platform_name="darwin",
                service_file=plist_path,
                log_dir=log_dir,
                python_executable="/usr/bin/python3",
                uid=501,
                run_fn=_unloaded_run,
            )
            self.assertTrue(paused_ok.ok)
            plist_path.unlink()

            # 3. Loaded sibling on 8787 still allows installing on a different port.
            alt_ok = install_background_service(
                host="127.0.0.1",
                port=8789,
                dry_run=False,
                platform_name="darwin",
                service_file=plist_path,
                log_dir=log_dir,
                python_executable="/usr/bin/python3",
                uid=501,
                run_fn=_loaded_run,
            )
            self.assertTrue(alt_ok.ok)
            plist_path.unlink()
            sibling.unlink()

            # 4. Live /health advertising airlock_bridge=True blocks install even without a sibling plist.
            def _bridge_probe(host: str, port: int) -> ProxyHealthResult:
                return ProxyHealthResult(
                    reachable=True,
                    verified=True,
                    status_code=200,
                    service=PROXY_SERVICE_IDENTITY,
                    url=f"http://{host}:{port}/health",
                    reason="Verified ai-privacy-kit proxy.",
                    payload={"status": "ok", "service": PROXY_SERVICE_IDENTITY, "airlock_bridge": True, "mode": "airlock-bridge"},
                )

            run_spy = mock.Mock()
            with self.assertRaises(LauncherError) as cm_live:
                install_background_service(
                    host="127.0.0.1",
                    port=8787,
                    dry_run=False,
                    platform_name="darwin",
                    service_file=plist_path,
                    log_dir=log_dir,
                    python_executable="/usr/bin/python3",
                    uid=501,
                    run_fn=run_spy,
                    conflict_probe_fn=_bridge_probe,
                )
            self.assertIn("Airlock bridge", str(cm_live.exception))
            self.assertFalse(plist_path.exists())
            run_spy.assert_not_called()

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

    def test_service_opt_in_allowed_hosts_cors_and_tokenless_desktop_args(self) -> None:
        # 1. Default omits all opt-in flags (fail-closed)
        default_plist = plistlib.loads(
            build_launchagent_plist_bytes(
                host="127.0.0.1",
                port=8787,
                python_executable="/usr/bin/python3",
                log_dir=Path("/tmp/fake-logs"),
            )
        )
        self.assertNotIn("--allowed-host", default_plist["ProgramArguments"])
        self.assertNotIn("--control-cors-origin", default_plist["ProgramArguments"])
        self.assertNotIn("--control-cors-allow-tokenless-desktop", default_plist["ProgramArguments"])

        default_unit = build_systemd_unit_text(
            host="127.0.0.1",
            port=8787,
            python_executable="/usr/bin/python3",
            log_dir=Path("/tmp/fake-logs"),
        )
        self.assertNotIn("--allowed-host", default_unit)
        self.assertNotIn("--control-cors-origin", default_unit)
        self.assertNotIn("--control-cors-allow-tokenless-desktop", default_unit)

        # 2. Explicit opt-in flags normalize, deduplicate, and forward cleanly on macOS & Linux
        plist_opt = plistlib.loads(
            build_launchagent_plist_bytes(
                host="127.0.0.1",
                port=8787,
                python_executable="/usr/bin/python3",
                log_dir=Path("/tmp/fake-logs"),
                allowed_host_headers=("BOX.DEMO.TS.NET:8445", "box.demo.ts.net:8445", "100.64.0.1:8445"),
                control_cors_allowed_origins=("DESKAPP://APP", "deskapp://app", "http://localhost:5173"),
                control_cors_allow_tokenless_desktop=True,
            )
        )
        self.assertEqual(
            plist_opt["ProgramArguments"],
            [
                "/usr/bin/python3",
                "-m",
                "gateway.v2_cli",
                "serve",
                "--host",
                "127.0.0.1",
                "--port",
                "8787",
                "--allowed-host",
                "box.demo.ts.net:8445",
                "--allowed-host",
                "100.64.0.1:8445",
                "--control-cors-origin",
                "deskapp://app",
                "--control-cors-origin",
                "http://localhost:5173",
                "--control-cors-allow-tokenless-desktop",
            ],
        )

        unit_opt = build_systemd_unit_text(
            host="127.0.0.1",
            port=8787,
            python_executable="/usr/bin/python3",
            log_dir=Path("/tmp/fake-logs"),
            allowed_host_headers=("BOX.DEMO.TS.NET:8445",),
            control_cors_allowed_origins=("deskapp://app",),
            control_cors_allow_tokenless_desktop=True,
        )
        self.assertIn(
            "ExecStart=/usr/bin/python3 -m gateway.v2_cli serve --host 127.0.0.1 --port 8787 "
            "--allowed-host box.demo.ts.net:8445 --control-cors-origin deskapp://app "
            "--control-cors-allow-tokenless-desktop",
            unit_opt,
        )

        # 3. install_background_service forwards opt-in flags on both platforms
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            res_mac = install_background_service(
                platform_name="darwin",
                service_file=root / "test.plist",
                log_dir=root / "logs",
                python_executable="/usr/bin/python3",
                dry_run=True,
                uid=501,
                allowed_host_headers=("box.demo.ts.net:8445",),
                control_cors_allowed_origins=("deskapp://app",),
                control_cors_allow_tokenless_desktop=True,
            )
            parsed_mac = plistlib.loads(res_mac.content.encode("utf-8"))
            self.assertIn("--allowed-host", parsed_mac["ProgramArguments"])
            self.assertIn("box.demo.ts.net:8445", parsed_mac["ProgramArguments"])
            self.assertIn("--control-cors-origin", parsed_mac["ProgramArguments"])
            self.assertIn("deskapp://app", parsed_mac["ProgramArguments"])
            self.assertIn("--control-cors-allow-tokenless-desktop", parsed_mac["ProgramArguments"])

        # 4. Adversarial inputs & ambiguous program_arguments + flags fail closed
        for bad_host in ("*.ts.net", "http://box.demo.ts.net", "box.demo.ts.net/api", "box\r\n.ts.net"):
            with self.assertRaises(ContractValidationError):
                build_launchagent_plist_bytes(allowed_host_headers=(bad_host,))
            with self.assertRaises(ContractValidationError):
                build_systemd_unit_text(allowed_host_headers=(bad_host,))
        with self.assertRaises(ContractValidationError):
            build_launchagent_plist_bytes(control_cors_allowed_origins=("*",))
        with self.assertRaises(ContractValidationError):
            build_launchagent_plist_bytes(control_cors_allow_tokenless_desktop="true")  # type: ignore[arg-type]
        with self.assertRaises(ContractValidationError):
            build_launchagent_plist_bytes(
                program_arguments=["/usr/bin/python3", "-m", "gateway.v2_cli", "serve"],
                allowed_host_headers=("box.demo.ts.net:8445",),
            )

    def test_service_public_url_flag_in_launchagent_and_systemd(self) -> None:
        # 1. Default omits --public-url on both platforms
        default_plist = plistlib.loads(
            build_launchagent_plist_bytes(
                host="127.0.0.1",
                port=8787,
                python_executable="/usr/bin/python3",
                log_dir=Path("/tmp/fake-logs"),
            )
        )
        self.assertNotIn("--public-url", default_plist["ProgramArguments"])

        default_unit = build_systemd_unit_text(
            host="127.0.0.1",
            port=8787,
            python_executable="/usr/bin/python3",
            log_dir=Path("/tmp/fake-logs"),
        )
        self.assertNotIn("--public-url", default_unit)

        # 2. Explicit public_url normalizes and appears in ProgramArguments and ExecStart
        plist_pub = plistlib.loads(
            build_launchagent_plist_bytes(
                host="127.0.0.1",
                port=8787,
                python_executable="/usr/bin/python3",
                log_dir=Path("/tmp/fake-logs"),
                allowed_host_headers=("demo-host.tailnet.example:8445",),
                public_url="https://DEMO-HOST.TAILNET.EXAMPLE:8445/",
            )
        )
        self.assertEqual(
            plist_pub["ProgramArguments"],
            [
                "/usr/bin/python3",
                "-m",
                "gateway.v2_cli",
                "serve",
                "--host",
                "127.0.0.1",
                "--port",
                "8787",
                "--allowed-host",
                "demo-host.tailnet.example:8445",
                "--public-url",
                "https://demo-host.tailnet.example:8445",
            ],
        )

        unit_pub = build_systemd_unit_text(
            host="127.0.0.1",
            port=8787,
            python_executable="/usr/bin/python3",
            log_dir=Path("/tmp/fake-logs"),
            public_url="https://DEMO-HOST.TAILNET.EXAMPLE:8445/",
        )
        self.assertIn(
            "ExecStart=/usr/bin/python3 -m gateway.v2_cli serve --host 127.0.0.1 --port 8787 "
            "--public-url https://demo-host.tailnet.example:8445",
            unit_pub,
        )

        # 3. install_background_service dry-run wires public_url on both macOS & Linux
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            res_mac = install_background_service(
                platform_name="darwin",
                service_file=root / "test.plist",
                log_dir=root / "logs",
                python_executable="/usr/bin/python3",
                dry_run=True,
                uid=501,
                public_url="https://demo-host.tailnet.example:8445/",
            )
            parsed_mac = plistlib.loads(res_mac.content.encode("utf-8"))
            self.assertIn("--public-url", parsed_mac["ProgramArguments"])
            self.assertIn("https://demo-host.tailnet.example:8445", parsed_mac["ProgramArguments"])

            res_lin = install_background_service(
                platform_name="linux",
                service_file=root / "ai-privacy-kit.service",
                log_dir=root / "logs",
                python_executable="/usr/bin/python3",
                dry_run=True,
                public_url="https://demo-host.tailnet.example:8445/",
            )
            self.assertIn("--public-url https://demo-host.tailnet.example:8445", res_lin.content)

        # 4. Adversarial public_url and ambiguous program_arguments + public_url fail closed
        for bad_url in (
            "javascript:alert(1)",
            "file:///etc/passwd",
            "https://user@demo-host.tailnet.example:8445",
            "https://demo-host.tailnet.example:8445?a=1",
            "https://demo-host.tailnet.example:8445#frag",
            "https://demo-host.tailnet.example:8445/a/../b",
            "https://demo-host.tailnet.example:8445\n",
        ):
            with self.subTest(bad_public_url=bad_url):
                with self.assertRaises(ContractValidationError):
                    build_launchagent_plist_bytes(public_url=bad_url)
                with self.assertRaises(ContractValidationError):
                    build_systemd_unit_text(public_url=bad_url)
                with self.assertRaises(ContractValidationError):
                    install_background_service(
                        platform_name="darwin",
                        dry_run=True,
                        uid=501,
                        public_url=bad_url,
                    )

        with self.assertRaises(ContractValidationError):
            build_launchagent_plist_bytes(
                program_arguments=["/usr/bin/python3", "-m", "gateway.v2_cli", "serve"],
                public_url="https://demo-host.tailnet.example:8445",
            )

    def test_deterministic_safe_service_path_in_launchagent_and_systemd(self) -> None:
        expected_entries = default_service_path_entries()
        self.assertEqual(expected_entries[0], str(Path.home() / ".local" / "bin"))
        self.assertEqual(expected_entries[1:], DEFAULT_SERVICE_PATH_TAIL)
        expected_path = ":".join(expected_entries)

        # Ambient untrusted PATH (e.g. '.' or attacker dir) MUST NEVER leak into generated files
        with mock.patch.dict(os.environ, {"PATH": ".:/tmp/untrusted-injected-bin:/usr/bin"}):
            plist_parsed = plistlib.loads(
                build_launchagent_plist_bytes(
                    host="127.0.0.1",
                    port=8787,
                    python_executable="/usr/bin/python3",
                    log_dir=Path("/tmp/fake-logs"),
                )
            )
            self.assertEqual(plist_parsed["EnvironmentVariables"], {"PATH": expected_path})
            self.assertNotIn("untrusted-injected-bin", plist_parsed["EnvironmentVariables"]["PATH"])

            unit_text = build_systemd_unit_text(
                host="127.0.0.1",
                port=8787,
                python_executable="/usr/bin/python3",
                log_dir=Path("/tmp/fake-logs"),
            )
            self.assertIn(f'Environment="PATH={expected_path}"', unit_text)
            self.assertNotIn("untrusted-injected-bin", unit_text)

            # Backwards-compatible write_launchagent_plist also includes deterministic safe PATH
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp) / "compat.plist"
                write_launchagent_plist(
                    p,
                    program_arguments=["/usr/bin/python3", "-m", "gateway.v2_cli", "serve"],
                    log_dir=Path(tmp) / "logs",
                )
                written_parsed = plistlib.loads(p.read_bytes())
                self.assertEqual(written_parsed["EnvironmentVariables"], {"PATH": expected_path})

        # Deduplication preserves order
        self.assertEqual(
            build_safe_service_path(["/opt/homebrew/bin", "/usr/bin", "/opt/homebrew/bin"]),
            "/opt/homebrew/bin:/usr/bin",
        )

        # Systemd Environment= escapes %, ", \ safely
        unit_esc = build_systemd_unit_text(
            host="127.0.0.1",
            port=8787,
            python_executable="/usr/bin/python3",
            log_dir=Path("/tmp/fake-logs"),
            path_entries=['/opt/a%b"c\\d/bin', "/usr/bin"],
        )
        self.assertIn(r'Environment="PATH=/opt/a%%b\"c\\d/bin:/usr/bin"', unit_esc)

        # Adversarial PATH entries fail closed
        for bad_entries in (
            (),
            "/usr/bin:/bin",
            (".",),
            ("./bin",),
            ("../bin",),
            ("usr/bin",),
            ("/usr/bin/..",),
            ("/usr/./bin",),
            ("/usr/bin:/tmp/evil",),
            ("/usr/bin\nExecStart=/tmp/evil",),
            ("/usr/bin\r",),
            ("/usr/bin\x00",),
            ("/usr/bin ",),
            ("",),
            (123,),
        ):
            with self.assertRaises(ContractValidationError, msg=f"Should reject path_entries={bad_entries!r}"):
                build_safe_service_path(bad_entries)  # type: ignore[arg-type]

    def test_install_background_service_bounded_health_readiness_wait(self) -> None:
        unverified = ProxyHealthResult(
            False, False, None, None, "http://127.0.0.1:8793/health", "No proxy listening on 127.0.0.1:8793."
        )
        verified = ProxyHealthResult(
            True, True, 200, PROXY_SERVICE_IDENTITY, "http://127.0.0.1:8793/health", "Verified ai-privacy-kit proxy."
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plist_path = root / "wait.plist"
            log_dir = root / "logs"

            # 1. Mocked run_fn with default wait_for_health_s=None -> 0.0s (zero probe calls!)
            with mock.patch.object(launcher_mod, "probe_proxy_health") as probe_spy:
                res_mock = install_background_service(
                    host="127.0.0.1",
                    port=8793,
                    dry_run=False,
                    platform_name="darwin",
                    service_file=plist_path,
                    log_dir=log_dir,
                    python_executable="/usr/bin/python3",
                    uid=501,
                    run_fn=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""),
                )
            self.assertTrue(res_mock.ok)
            probe_spy.assert_not_called()

            # 2. Real run_fn=None (subprocess.run patched) defaults wait_for_health_s to 3.0s and verifies /health
            with (
                mock.patch.object(
                    subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess(["launchctl"], 0, "", ""),
                ),
                mock.patch.object(launcher_mod, "probe_proxy_health", return_value=verified) as live_probe_spy,
            ):
                res_live = install_background_service(
                    host="127.0.0.1",
                    port=8793,
                    dry_run=False,
                    platform_name="darwin",
                    service_file=plist_path,
                    log_dir=log_dir,
                    python_executable="/usr/bin/python3",
                    uid=501,
                )
            self.assertTrue(res_live.ok)
            live_probe_spy.assert_called_once_with("127.0.0.1", 8793)
            self.assertIn("verified", res_live.detail.lower())
            self.assertIn("Status:", format_service_install_result(res_live))

            # 3. Explicit wait_for_health_s > 0 polls every 0.15s until verified=True
            probe_results = iter([unverified, unverified, verified])
            probe_calls: list[tuple[str, int]] = []
            sleep_calls: list[float] = []
            now_box = [100.0]

            def _fake_monotonic() -> float:
                return now_box[0]

            def _fake_sleep(secs: float) -> None:
                sleep_calls.append(secs)
                now_box[0] += secs

            def _flaky_probe(h: str, p: int) -> ProxyHealthResult:
                probe_calls.append((h, p))
                return next(probe_results)

            with (
                mock.patch.object(launcher_mod.time, "monotonic", side_effect=_fake_monotonic),
                mock.patch.object(launcher_mod.time, "sleep", side_effect=_fake_sleep),
            ):
                res_poll = install_background_service(
                    host="127.0.0.1",
                    port=8793,
                    dry_run=False,
                    platform_name="darwin",
                    service_file=plist_path,
                    log_dir=log_dir,
                    python_executable="/usr/bin/python3",
                    uid=501,
                    run_fn=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""),
                    wait_for_health_s=DEFAULT_INSTALL_HEALTH_WAIT_S,
                    health_probe_fn=_flaky_probe,
                )
            self.assertTrue(res_poll.ok)
            self.assertEqual(probe_calls, [("127.0.0.1", 8793)] * 3)
            self.assertEqual(sleep_calls, [DEFAULT_INSTALL_HEALTH_POLL_INTERVAL_S] * 2)
            self.assertIn("Proxy /health verified", res_poll.detail)

            # 4. Slow start hits deadline: install STILL returns ok=True and detail notes still starting
            slow_calls = 0
            slow_sleeps: list[float] = []
            now_box2 = [200.0]

            def _slow_sleep(secs: float) -> None:
                slow_sleeps.append(secs)
                now_box2[0] += secs

            def _always_unverified(_h: str, _p: int) -> ProxyHealthResult:
                nonlocal slow_calls
                slow_calls += 1
                return unverified

            with (
                mock.patch.object(launcher_mod.time, "monotonic", side_effect=lambda: now_box2[0]),
                mock.patch.object(launcher_mod.time, "sleep", side_effect=_slow_sleep),
            ):
                res_slow = install_background_service(
                    host="127.0.0.1",
                    port=8793,
                    dry_run=False,
                    platform_name="linux",
                    service_file=root / "ai-privacy-kit.service",
                    log_dir=log_dir,
                    python_executable="/usr/bin/python3",
                    run_fn=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""),
                    wait_for_health_s=0.4,
                    health_probe_fn=_always_unverified,
                )
            self.assertTrue(res_slow.ok)
            self.assertGreaterEqual(slow_calls, 3)
            self.assertAlmostEqual(sum(slow_sleeps), 0.4, places=6)
            self.assertIn("still starting", res_slow.detail)
            self.assertIn("privacy-kit service status", res_slow.detail)

            # 5. dry_run never probes even with wait_for_health_s > 0
            dry_probe_spy = mock.Mock(return_value=verified)
            res_dry = install_background_service(
                host="127.0.0.1",
                port=8793,
                dry_run=True,
                platform_name="darwin",
                service_file=plist_path,
                log_dir=log_dir,
                uid=501,
                wait_for_health_s=2.0,
                health_probe_fn=dry_probe_spy,
            )
            self.assertTrue(res_dry.ok)
            dry_probe_spy.assert_not_called()

            # 6. Invalid wait_for_health_s or non-callable health_probe_fn fail closed
            for bad_wait in (-0.1, float("nan"), float("inf"), float("-inf"), True, False, "1.0"):
                with self.assertRaises(ContractValidationError, msg=f"Should reject wait={bad_wait!r}"):
                    install_background_service(
                        dry_run=True,
                        platform_name="darwin",
                        uid=501,
                        wait_for_health_s=bad_wait,  # type: ignore[arg-type]
                    )
            with self.assertRaises(ContractValidationError):
                install_background_service(
                    dry_run=True,
                    platform_name="darwin",
                    uid=501,
                    health_probe_fn="not-callable",  # type: ignore[arg-type]
                )

    def test_validate_service_mcp_command_and_service_definition_wiring(self) -> None:
        def _write_exec(path: Path, mode: int) -> Path:
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
            try:
                os.write(fd, b"#!/bin/sh\necho ok\n")
                os.fchmod(fd, mode)
            finally:
                os.close(fd)
            return path

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            good = _write_exec(root / "custom_mcp.sh", 0o700)
            self.assertEqual(validate_service_mcp_command(str(good)), str(good))

            # Reject relative path, missing file, directory, tilde, empty, non-str, traversal
            for bad in (
                "",
                "   ",
                "relative/custom_mcp.sh",
                "~/custom_mcp.sh",
                str(root / "does_not_exist.sh"),
                str(root),
                f"{good}/",
                f"{root}/../{root.name}/custom_mcp.sh",
                None,
            ):
                with self.subTest(bad_mcp=bad):
                    with self.assertRaises(LauncherSecurityError):
                        validate_service_mcp_command(bad)  # type: ignore[arg-type]

            # Reject symlink (leaf and ancestor)
            leaf_sym = root / "mcp_link.sh"
            leaf_sym.symlink_to(good)
            with self.assertRaises(LauncherSecurityError):
                validate_service_mcp_command(str(leaf_sym))

            anc_dir = root / "real_dir"
            anc_dir.mkdir()
            anc_script = _write_exec(anc_dir / "tool.sh", 0o700)
            anc_sym = root / "dir_link"
            anc_sym.symlink_to(anc_dir)
            with self.assertRaises(LauncherSecurityError):
                validate_service_mcp_command(str(anc_sym / "tool.sh"))
            self.assertEqual(validate_service_mcp_command(str(anc_script)), str(anc_script))

            # Reject world-writable (0777), group-writable (0770), and non-executable (0600)
            ww = _write_exec(root / "ww.sh", 0o777)
            gw = _write_exec(root / "gw.sh", 0o770)
            noexec = _write_exec(root / "noexec.sh", 0o600)
            for bad_perm in (ww, gw, noexec):
                with self.subTest(bad_perm=bad_perm.name):
                    with self.assertRaises(LauncherSecurityError):
                        validate_service_mcp_command(str(bad_perm))

            # Reject leading/trailing/internal whitespace, control chars, and shell metacharacters
            for bad_syntax in (
                f" {good}",
                f"{good} ",
                f"{good} --extra",
                f"{good}\n--extra",
                f"{good}\r",
                f"{good}\x00",
                f"{good};id",
                f"{good}|cat",
                f"{good}&",
                f"{good}$(id)",
                f"{good}`id`",
                f"{good}'",
                f'{good}"',
                f"{good}(x)",
                f"{good}<x",
                f"{good}>x",
                f"{good}*",
                f"{good}?",
                f"{good}[0]",
                f"{good}\\x",
            ):
                with self.subTest(bad_syntax=bad_syntax):
                    with self.assertRaises(LauncherSecurityError):
                        validate_service_mcp_command(bad_syntax)

            # Reject wrong non-root UID, accept root UID (0) with 0755 (preserve real ancestor dir fstat)
            real_fstat = os.fstat
            st_real = os.lstat(good)
            wrong_uid = (os.geteuid() + 1000) if hasattr(os, "geteuid") else 99999

            def _leaf_fstat_override(mode: int, uid: int, gid: int):
                def _fake(fd: int) -> os.stat_result:
                    st = real_fstat(fd)
                    if stat.S_ISREG(st.st_mode):
                        return os.stat_result(
                            (
                                mode,
                                st.st_ino,
                                st.st_dev,
                                st.st_nlink,
                                uid,
                                gid,
                                st.st_size,
                                st.st_atime,
                                st.st_mtime,
                                st.st_ctime,
                            )
                        )
                    return st

                return _fake

            with mock.patch(
                "gateway.core.telemetry.os.fstat",
                side_effect=_leaf_fstat_override(st_real.st_mode, wrong_uid, st_real.st_gid),
            ):
                with self.assertRaises(LauncherSecurityError):
                    validate_service_mcp_command(str(good))

            with mock.patch(
                "gateway.core.telemetry.os.fstat",
                side_effect=_leaf_fstat_override(stat.S_IFREG | 0o755, 0, 0),
            ):
                self.assertEqual(validate_service_mcp_command(str(good)), str(good))
            self.assertIs(os.fstat, real_fstat)

            # LaunchAgent plist includes AI_PRIVACY_KIT_MCP_COMMAND when provided, omits when None
            plist_none = plistlib.loads(
                build_launchagent_plist_bytes(
                    python_executable="/usr/bin/python3",
                    log_dir=root / "logs",
                )
            )
            self.assertNotIn(AI_PRIVACY_KIT_MCP_COMMAND_ENV, plist_none["EnvironmentVariables"])

            plist_with = plistlib.loads(
                build_launchagent_plist_bytes(
                    python_executable="/usr/bin/python3",
                    log_dir=root / "logs",
                    mcp_command=str(good),
                )
            )
            self.assertEqual(
                plist_with["EnvironmentVariables"][AI_PRIVACY_KIT_MCP_COMMAND_ENV],
                str(good),
            )

            # systemd unit includes Environment="AI_PRIVACY_KIT_MCP_COMMAND=..." when provided, omits when None
            unit_none = build_systemd_unit_text(
                python_executable="/usr/bin/python3",
                log_dir=root / "logs",
            )
            self.assertNotIn(AI_PRIVACY_KIT_MCP_COMMAND_ENV, unit_none)

            unit_with = build_systemd_unit_text(
                python_executable="/usr/bin/python3",
                log_dir=root / "logs",
                mcp_command=str(good),
            )
            self.assertIn(
                f'Environment="{AI_PRIVACY_KIT_MCP_COMMAND_ENV}={good}"',
                unit_with,
            )

            # install_background_service dry-run wires mcp_command on macOS & Linux and fails closed on invalid path
            res_mac = install_background_service(
                dry_run=True,
                platform_name="darwin",
                service_file=root / "com.ai-privacy-kit.gateway.plist",
                log_dir=root / "logs",
                python_executable="/usr/bin/python3",
                uid=501,
                mcp_command=str(good),
            )
            parsed_mac = plistlib.loads(res_mac.content.encode("utf-8"))
            self.assertEqual(
                parsed_mac["EnvironmentVariables"][AI_PRIVACY_KIT_MCP_COMMAND_ENV],
                str(good),
            )

            res_lin = install_background_service(
                dry_run=True,
                platform_name="linux",
                service_file=root / "ai-privacy-kit.service",
                log_dir=root / "logs",
                python_executable="/usr/bin/python3",
                mcp_command=str(good),
            )
            self.assertIn(
                f'Environment="{AI_PRIVACY_KIT_MCP_COMMAND_ENV}={good}"',
                res_lin.content,
            )

            with self.assertRaises(LauncherSecurityError):
                install_background_service(
                    dry_run=True,
                    platform_name="darwin",
                    uid=501,
                    mcp_command=str(root / "missing.sh"),
                )

    def test_validate_service_mcp_command_ancestor_trust_suid_and_macos_var_canonicalization(self) -> None:
        def _write_exec(path: Path, mode: int) -> Path:
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(path), flags, mode)
            try:
                os.write(fd, b"#!/bin/sh\necho ok\n")
                os.fchmod(fd, mode)
            finally:
                os.close(fd)
            return path

        def _fchmod_dir(path: Path, mode: int) -> None:
            dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(path), dir_flags)
            try:
                os.fchmod(fd, mode)
            finally:
                os.close(fd)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()

            # 1. World-writable immediate parent rejected (both 0777 and sticky 1777)
            ww_parent = root / "ww_parent"
            ww_parent.mkdir(mode=0o700)
            ww_script = _write_exec(ww_parent / "wrapper.sh", 0o700)
            try:
                _fchmod_dir(ww_parent, 0o777)
                with self.assertRaises(LauncherSecurityError):
                    validate_service_mcp_command(str(ww_script))

                _fchmod_dir(ww_parent, 0o1777)
                with self.assertRaises(LauncherSecurityError):
                    validate_service_mcp_command(str(ww_script))

                # User-owned 0775 immediate parent (e.g. Homebrew bin) is allowed
                _fchmod_dir(ww_parent, 0o775)
                self.assertEqual(validate_service_mcp_command(str(ww_script)), str(ww_script))
            finally:
                _fchmod_dir(ww_parent, 0o700)

            # 2. Non-sticky world-writable ancestor (0777) with 0700 child dir rejected;
            #    sticky world-writable ancestor (1777, like /tmp) with 0700 child dir allowed.
            anc_parent = root / "anc_parent"
            anc_parent.mkdir(mode=0o700)
            safe_child = anc_parent / "safe_child"
            safe_child.mkdir(mode=0o700)
            _fchmod_dir(safe_child, 0o700)
            nested_script = _write_exec(safe_child / "wrapper.sh", 0o700)
            try:
                _fchmod_dir(anc_parent, 0o777)
                with self.assertRaises(LauncherSecurityError):
                    validate_service_mcp_command(str(nested_script))

                _fchmod_dir(anc_parent, 0o1777)
                self.assertEqual(validate_service_mcp_command(str(nested_script)), str(nested_script))
            finally:
                _fchmod_dir(anc_parent, 0o700)

            # 3. Untrusted ancestor UID (non-root, non-geteuid) rejected
            real_fstat = os.fstat
            anc_st = os.lstat(anc_parent)
            wrong_uid = (os.geteuid() + 1000) if hasattr(os, "geteuid") else 99999
            seen_target_anc = False

            def _untrusted_ancestor_fstat(fd: int) -> os.stat_result:
                nonlocal seen_target_anc
                st = real_fstat(fd)
                if (st.st_dev, st.st_ino) == (anc_st.st_dev, anc_st.st_ino):
                    seen_target_anc = True
                    return os.stat_result(
                        (
                            st.st_mode,
                            st.st_ino,
                            st.st_dev,
                            st.st_nlink,
                            wrong_uid,
                            st.st_gid,
                            st.st_size,
                            st.st_atime,
                            st.st_mtime,
                            st.st_ctime,
                        )
                    )
                return st

            with mock.patch(
                "gateway.core.telemetry.os.fstat",
                side_effect=_untrusted_ancestor_fstat,
            ):
                with self.assertRaises(LauncherSecurityError):
                    validate_service_mcp_command(str(nested_script))
            self.assertTrue(seen_target_anc)

            # 4. SUID (04755) and SGID (02755) binaries rejected; mode & 0o111 (e.g. 0455 root) accepted
            good = _write_exec(root / "suid_check.sh", 0o755)

            def _leaf_mode_fstat(mode: int, uid: int = 0):
                def _fake(fd: int) -> os.stat_result:
                    st = real_fstat(fd)
                    if stat.S_ISREG(st.st_mode):
                        return os.stat_result(
                            (
                                stat.S_IFREG | mode,
                                st.st_ino,
                                st.st_dev,
                                st.st_nlink,
                                uid,
                                0,
                                st.st_size,
                                st.st_atime,
                                st.st_mtime,
                                st.st_ctime,
                            )
                        )
                    return st

                return _fake

            for privileged_mode in (0o4755, 0o2755):
                with self.subTest(mode=oct(privileged_mode)):
                    with mock.patch(
                        "gateway.core.telemetry.os.fstat",
                        side_effect=_leaf_mode_fstat(privileged_mode),
                    ):
                        with self.assertRaises(LauncherSecurityError):
                            validate_service_mcp_command(str(good))

            # Root-owned binary executable via group/other bit (0o455) passes mode & 0o111 + dir_fd access
            real_access = os.access
            access_calls: list[tuple[tuple[object, ...], dict[str, object]]] = []

            def _spy_access(*args: object, **kwargs: object) -> bool:
                access_calls.append((args, dict(kwargs)))
                return real_access(*args, **kwargs)

            if real_access in os.supports_dir_fd:
                with (
                    mock.patch("gateway.core.telemetry.os.fstat", side_effect=_leaf_mode_fstat(0o455, 0)),
                    mock.patch("gateway.core.telemetry.os.access", new=_spy_access),
                    mock.patch("gateway.core.telemetry.os.supports_dir_fd", {_spy_access}),
                ):
                    self.assertEqual(validate_service_mcp_command(str(good)), str(good))
                self.assertEqual(len(access_calls), 1)
                self.assertEqual(access_calls[0][0], ("suid_check.sh", os.X_OK))
                self.assertIsInstance(access_calls[0][1].get("dir_fd"), int)
            else:
                with (
                    mock.patch("gateway.core.telemetry.os.fstat", side_effect=_leaf_mode_fstat(0o455, 0)),
                    mock.patch("gateway.core.telemetry.os.access", new=_spy_access),
                ):
                    self.assertEqual(validate_service_mcp_command(str(good)), str(good))
                self.assertEqual(access_calls, [((str(good), os.X_OK), {})])

            # Fallback when os.supports_dir_fd excludes os.access
            access_calls.clear()
            with (
                mock.patch("gateway.core.telemetry.os.supports_dir_fd", set()),
                mock.patch("gateway.core.telemetry.os.access", new=_spy_access),
            ):
                self.assertEqual(validate_service_mcp_command(str(good)), str(good))
            self.assertEqual(access_calls, [((str(good), os.X_OK), {})])

            # 5. Un-resolved macOS /var/... path canonicalizes cleanly to /private/var/...
            if sys.platform == "darwin" and os.path.islink("/var") and os.readlink("/var") == "private/var":
                with tempfile.TemporaryDirectory(dir="/private/var/tmp") as var_tmp:
                    var_subdir = Path(var_tmp)
                    _fchmod_dir(var_subdir, 0o700)
                    var_script = _write_exec(var_subdir / "mcp_var.sh", 0o700)
                    canonical_var = str(var_script.resolve())
                    self.assertTrue(canonical_var.startswith("/private/var/"))
                    unresolved_var = "/var/" + canonical_var.removeprefix("/private/var/")
                    self.assertEqual(validate_service_mcp_command(unresolved_var), canonical_var)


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
        self.assertEqual(scripts, {"privacy-kit": "gateway.v2_cli:main"})

        extras = proj["optional-dependencies"]
        self.assertIn("recommended", extras)
        self.assertTrue(any("cryptography" in dep for dep in extras["recommended"]))
        self.assertTrue(any("newmean-pii" in dep for dep in extras["recommended"]))
        self.assertIn("encryption", extras)
        self.assertTrue(any("cryptography" in dep for dep in extras["encryption"]))
        self.assertIn("ner", extras)
        self.assertTrue(any("newmean-pii" in dep for dep in extras["ner"]))
        self.assertIn("gliner", extras)
        self.assertTrue(any("gliner" in dep for dep in extras["gliner"]))

        setuptools_cfg = data["tool"]["setuptools"]
        self.assertNotIn("package-data", setuptools_cfg)
        self.assertFalse((REPO_ROOT / "gateway" / "assets" / "architecture-guide.html").exists())
        self.assertFalse((REPO_ROOT / "docs" / "architecture-guide.html").exists())
        self.assertFalse((REPO_ROOT / "docs" / "dashboard.html").exists())
        find_cfg = setuptools_cfg["packages"]["find"]
        self.assertIn("gateway*", find_cfg["include"])
        self.assertTrue(any(".local" in pat for pat in find_cfg.get("exclude", [])))
        excl_data = setuptools_cfg.get("exclude-package-data", {}).get("*", [])
        self.assertTrue(any(".local" in pat for pat in excl_data))

        manifest = (REPO_ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        self.assertIn("prune .local", manifest)
        self.assertIn("recursive-include docs *.md", manifest)
        self.assertNotIn("gateway/assets", manifest)

    def test_llms_install_and_readme_cover_t3_code_rules_and_full_sandbox(self) -> None:
        llms_install = (REPO_ROOT / "llms-install.md").read_text(encoding="utf-8")
        for required in (
            "privacy-kit doctor && privacy-kit selftest",
            "privacy-kit setup",
            "t3_mcp_server_update",
            "settings.json",
            "~/.claude/settings.json",
            "~/.codex/config.toml",
            "opencode.json",
            "pseudonym_map.json",
            "privacy-kit service install",
            "privacy-kit mirror onboard",
            "privacy-kit mcp",
            "Masked Mirror + Sandbox",
            "uv tool install",
            "pipx",
            "If You Are Running Inside T3 Code",
            "http://127.0.0.1:8787/#retention",
            "request_secret",
            "claude mcp add",
            "codex mcp add",
            "gemma4-31b",
            "View \u2192 Use Custom Frontend",
            "/v1/models",
            "tailscale serve status",
            "--control-cors-origin t3code://app --control-cors-allow-tokenless-desktop",
            "[recommended,gliner]",
            "https://<host>.<tailnet>.ts.net:<port>/",
            "CGPreflightScreenCaptureAccess()",
            "launchctl kickstart -k gui/$(id -u)/com.ai-privacy-kit.gateway",
            "POST /v1/control/desktop/check",
            "http://127.0.0.1:8787/#safe-tools",
            "sandbox-airlock-*",
            "--mcp-command",
            "AI_PRIVACY_KIT_MCP_COMMAND",
        ):
            self.assertIn(required, llms_install, f"llms-install.md missing required section/term: {required!r}")
        # The rules come before the first step.
        rules = [llms_install.index(h) for h in ("## Strict Safety Rules", "## How to Talk to the User", "### Step 1 ")]
        self.assertEqual(rules, sorted(rules))
        banned_terms = (" ".join(("Proxy", "Hygiene")), "-".join(("allow", "oauth", "unproxied")))
        for term in banned_terms:
            self.assertNotIn(term, llms_install)

        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        for required in (
            'uv tool install "ai-privacy-kit[recommended] @ git+https://github.com/edwindoit/ai-privacy-kit.git"',
            "privacy-kit setup",
            "pipx install",
            "privacy-kit doctor && privacy-kit selftest",
            "privacy-kit mirror onboard",
            "privacy-kit mcp",
            "privacy-kit service install",
            "llms-install.md",
            "docs/custom-tools.md",
            "t3_mcp_server_update",
            "Masked Mirror + Sandbox",
            "Copy safe bug report",
            "bwrap --unshare-net",
            "--control-cors-origin t3code://app --control-cors-allow-tokenless-desktop",
            "[recommended,gliner]",
            "docs/assets/dashboard-preview.png",
            "14 read-only / staged MCP tools",
            "read_document",
            "ask_private_files",
            "sandbox-airlock-*",
            "--mcp-command",
            "AI_PRIVACY_KIT_MCP_COMMAND",
        ):
            self.assertIn(required, readme, f"README.md missing required quickstart item: {required!r}")
        for term in banned_terms:
            self.assertNotIn(term, readme)
        self.assertTrue((REPO_ROOT / "docs" / "custom-tools.md").is_file())
        self.assertTrue((REPO_ROOT / "docs" / "assets" / "dashboard-preview.png").is_file())

    def test_llms_install_is_one_setup_message_and_one_finish_message(self) -> None:
        guide = (REPO_ROOT / "llms-install.md").read_text(encoding="utf-8")
        steps, reference = guide.split("# Technical Reference (For You, the Agent)")
        self.assertEqual(re.findall(r"^### Step (\d) ", steps, re.M), list("123"))
        # The four rules. Starting Privacy Shield is part of what the user asked for, so it needs no extra question.
        rules = steps[steps.index("## Strict Safety Rules"):steps.index("## How to Talk to the User")]
        self.assertEqual(re.findall(r"^(\d)\. \*\*", rules, re.M), list("1234"))
        for rule in (
            "before you download a model or a program, protect a folder, connect an AI app",
            '"go" approves only what your checklist marks (Recommended), and nothing else.',
            "NEVER change an AI app without approval", "hand-edit agent dotfiles", "read, print, log, or copy credentials",
            # After the "go", the agent connects the apps itself. It does not refuse, and it gives no homework.
            "AFTER the user's explicit approval, you are allowed and expected to connect each approved AI app yourself", "`t3_mcp_server_update`, `claude mcp add`, `codex mcp add`, or the safe OpenCode update", "Do not refuse this", "pseudonym_map.enc", "Stop on any error",
        ):
            self.assertIn(rule, rules)
        install = steps[steps.index("### Step 1 "):steps.index("### Step 2 ")]
        for command in ("bash scripts/install.sh --non-interactive", "privacy-kit setup --yes --no-open --no-service", "privacy-kit service install\n", "tinfoil-proxy ollama tesseract browse playwright"):
            self.assertIn(command, install)
        self.assertNotRegex(install, r"(?m)^>")  # Step 1 says nothing to the user.
        self.assertIn("If `browse` is ready, never mention Playwright.", install)
        self.assertLess(guide.index("OpenCode Browse"), guide.index("Playwright"))

        # What the agent says: one setup message and one finish message, in plain words.
        turns = [re.sub(r"^> ?", "", b, flags=re.M) for b in re.findall(r"(?:^>.*\n?)+", steps, re.M)]
        self.assertEqual(len(turns), 2)
        jargon = re.compile(r"(?<!`)--\w|Seatbelt|LaunchAgent|\bMCP\b|\bWall [123]\b|t3_mcp|pseudonym|\bdoctor\b|\bselftest\b|\bport\b|\bTEE\b|\benclave\b", re.IGNORECASE)
        for turn in turns:
            spoken = re.sub(r"`[^`]*`|https?://[^\s)]+", "", turn)  # A command to paste and a link may hold technical words.
            self.assertIsNone(jargon.search(spoken), turn)
            self.assertNotIn("?", spoken)  # A checklist to answer, not a list of questions.
        setup, finish = turns
        self.assertTrue(setup.startswith("**1. Installed & running \u2713  \u2192  2. Pick what to download & wire  \u2192  3. Fine-tune in Dashboard**"))
        parts = [setup.index(p) for p in ("**How it works**", "This setup chat is a normal chat", 'reply "go"', "**A. Folders to protect**", "**B. Sensitive files & Image Reader**", "**C. Local AI for safety scans**", "**D. Safe Tools**", "**E. Your AI apps**")]
        self.assertEqual(parts, sorted(parts))
        how = setup[parts[0]:parts[1]]
        self.assertEqual(how.count("\n- "), 3)
        for fact in ("offline sandbox", "no internet, screen, or raw files", "masked first", "wait for your approval"):
            self.assertIn(fact, how)
        for choice in (
            "in the background with a live progress bar", "**(Recommended) Private Cloud AI via Tinfoil:** one strong model, `gemma4-31b`", "both your Sensitive files (health, tax, banking) and your images", "$0/mo",
            "**Local AI only:** everything stays strictly on this Mac", "**(Recommended) Ollama with `gemma4:12b`**", "strictly on your Mac, never in the cloud",
            "Web Search, Image Reader, Safe Spreadsheets, and Document Reader", "**Browser Control** with OpenCode Browse", "**Desktop Control**, view only", "Screen Recording and Accessibility", "T3 Code, Claude Code, Codex, and OpenCode **(Recommended)**", "like mail or chats",
        ):
            self.assertIn(choice, setup)
        self.assertNotIn("Playwright", setup)
        self.assertGreaterEqual(setup.count("(Recommended"), 5)
        # T3 Code Custom Frontend stays an explicit opt-in so plain "go" never enables tokenless desktop CORS for stock T3 Code users.
        custom_fe_lines = [line for line in setup.splitlines() if "T3 Code Custom Frontend" in line]
        self.assertEqual(len(custom_fe_lines), 1)
        self.assertNotIn("Recommended", custom_fe_lines[0])
        # Exact CORS/allowed-host flag lists live in one place under Background service.
        bg_section = reference[reference.index("## Background service"):reference.index("## Connect the AI apps")]
        self.assertIn("--control-cors-origin t3code://app --control-cors-allow-tokenless-desktop", bg_section)
        self.assertNotIn("--control-cors-origin", steps)
        self.assertNotIn("--control-cors-origin", reference.replace(bg_section, ""))
        # Step 1 parses multi-line `doctor --json` via python3 instead of single-line grep.
        self.assertIn("json.load(sys.stdin)", install)
        self.assertNotIn("grep -E \"capability-ner-backends", install)
        # No pointless question, no odd single setting, no awkward words.
        for never in (r"background service", r"usage data|telemetry", r"may (AI )?read", r"private files"):
            self.assertNotRegex(setup, re.compile(never, re.IGNORECASE))

        # The Dashboard has nothing to do before the big setup is done, so its link comes only in the finish message.
        self.assertIn("**Hold the Dashboard link until the finish message.**", steps)
        self.assertNotIn("8787", setup)
        self.assertNotIn("8787", steps[:steps.index(finish.splitlines()[0])].replace("listens only on this computer", ""))
        # The finish message hands over to the Dashboard, with exactly two things to do there, and is honest about what is protected.
        left = finish[finish.index("**What's left in the [Dashboard](http://127.0.0.1:8787/) (~1 min)**"):finish.index("**How to start a protected chat**")]
        self.assertEqual(re.findall(r"^(\d)\. \*\*(.+?)\*\*", left, re.M), [("1", "Check your Sensitive files list"), ("2", "Tick off [Cloud provider privacy](http://127.0.0.1:8787/#retention)")])
        for fact in (
            "(stage 2)",
            "(stage 4)",
            "toggle **Python** on under Screen Recording and Accessibility (I opened the page on your Mac), then select **Check again** \u2014 Privacy Shield detects the new permission and refreshes automatically.",
        ):
            self.assertIn(fact, left)
        # Never ask the user to paste `launchctl kickstart` in Step 3 or Desktop permission notes.
        self.assertNotIn("launchctl kickstart", steps)
        self.assertNotIn("launchctl kickstart", finish)
        helpers_section = reference[reference.index("## Local helpers"):reference.index("## Private Cloud AI")]
        self.assertNotIn("launchctl kickstart", helpers_section)
        self.assertIn("http://127.0.0.1:8787/#safe-tools", helpers_section)
        reload_section = reference[reference.index("### Reload after a settings change"):reference.index("## Connect the AI apps")]
        self.assertIn("launchctl kickstart -k gui/$(id -u)/com.ai-privacy-kit.gateway", reload_section)
        self.assertIn("POST /v1/control/desktop/check", reload_section)
        for fact in ("syncs in the background", "it is not a full sandbox", "Privacy Shield Custom Frontend", "the whole AI agent runs inside the sandbox"):
            self.assertIn(fact, finish)
        self.assertNotRegex(finish, r"(claude|codex|opencode) mcp add|pbpaste")  # The agent did this itself.
        self.assertIn('privacy-kit mirror onboard "/path/to/folder" --background', steps)
        self.assertIn("What `privacy-kit mcp --allow-edits` does:", steps)

        # Real names never go into the chat, and the safe copy is usable after connecting.
        self.assertIn("Never run `privacy-kit mirror diff`, `privacy-kit mirror apply`, `privacy-kit proposals show`, or `privacy-kit proposals apply` yourself.", steps)
        self.assertEqual(reference.count("privacy-kit mcp --allow-edits\n"), 3)
        key = reference[reference.index("### The Tinfoil key"):reference.index("## Cloud provider privacy")]
        self.assertLess(key.index("**`request_secret`**"), key.index("pbpaste"))
        self.assertIn("never ask for the key in the chat", key)
        # The local model for safety scans never moves the Sensitive files.
        settings = dict(re.findall(r"^\| ([BCD]\. [^|]+) \| `([^`]+)` \|$", reference, re.M))
        self.assertEqual(settings["B. Private Cloud AI via Tinfoil"], "private_files_mode=tee_or_zdr tee_provider=tinfoil openweight_zdr_model=gemma4-31b")
        self.assertNotIn("private_files_mode", settings["C. Ollama with `gemma4:12b`"])
        for note in ("Skip reload if the background service is not installed yet.", "the offline sandbox works only on a Mac today", "privacy-kit retention --apply-cli"):
            self.assertIn(note, reference)
        # Each link to a part of this page goes to a real heading.
        anchors = {re.sub(r"[^\w\- ]", "", h.lower()).replace(" ", "-") for h in re.findall(r"^#+ (.+)$", guide, re.M)}
        self.assertLessEqual(set(re.findall(r"\]\(#([^)]+)\)", guide)), anchors)

    def test_llms_install_settings_are_accepted_by_the_gateway(self) -> None:
        guide = (REPO_ROOT / "llms-install.md").read_text(encoding="utf-8")
        choices = re.findall(r"^\| [BCD]\. .+ \| `([^`]+)` \|$", guide, re.M)
        self.assertEqual(len(choices), 5)
        with tempfile.TemporaryDirectory() as td:
            for n, choice in enumerate(choices):
                path = Path(td).resolve() / str(n) / "settings.json"
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(v2_cli.main(["config", "set", "--settings-path", str(path), *choice.split()]), 0, choice)

    def test_opencode_update_adds_one_entry_and_keeps_the_rest(self) -> None:
        guide = (REPO_ROOT / "llms-install.md").read_text(encoding="utf-8")
        (code,) = re.findall(r"```python\n(.*?)```", guide, re.S)
        entry = {"type": "local", "command": ["privacy-kit", "mcp", "--allow-edits"], "enabled": True}
        with tempfile.TemporaryDirectory() as td:
            folder = Path(td).resolve() / "opencode"
            path = folder / "opencode.json"

            def update() -> subprocess.CompletedProcess[str]:
                env = {**os.environ, "XDG_CONFIG_HOME": td, "HOME": td}
                proc = subprocess.run([sys.executable, "-I", "-c", code], env=env, capture_output=True, text=True, check=False)
                self.assertNotIn("sk-synthetic", proc.stdout + proc.stderr)
                return proc

            # A new file, then a file with other settings and a key. A second run changes nothing.
            self.assertEqual(update().returncode, 0)
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), {"mcp": {"ai-privacy-kit": entry}})
            mine = {"theme": "caf\u00e9", "provider": {"x": {"options": {"apiKey": "sk-synthetic"}}}, "mcp": {"other": {"type": "remote", "url": "https://example.com"}}}
            path.write_text(json.dumps(mine), encoding="utf-8")
            for _ in range(2):
                self.assertEqual(update().returncode, 0)
                self.assertEqual(json.loads(path.read_text(encoding="utf-8")), {**mine, "mcp": {**mine["mcp"], "ai-privacy-kit": entry}})
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertEqual([p.name for p in folder.iterdir()], ["opencode.json"])

            # Comments, an unknown shape, a link, or a second file: it stops and changes nothing.
            for text in ('{ // sk-synthetic\n "mcp": {} }', '["sk-synthetic"]', '{"mcp": ["sk-synthetic"]}'):
                path.write_text(text, encoding="utf-8")
                proc = update()
                self.assertEqual((proc.returncode, path.read_text(encoding="utf-8")), (1, text))
                self.assertTrue(proc.stderr.startswith("STOP: nothing changed."), proc.stderr)
            real = folder / "real.json"
            path.rename(real)
            path.symlink_to(real)
            self.assertEqual(update().returncode, 1)
            self.assertTrue(path.is_symlink())
            path.unlink()
            (folder / "opencode.jsonc").write_text("{}", encoding="utf-8")
            self.assertEqual(update().returncode, 1)
            self.assertFalse(path.exists())

    def test_llms_install_commands_and_provider_links_exist(self) -> None:
        guide = (REPO_ROOT / "llms-install.md").read_text(encoding="utf-8")
        parser = v2_cli.build_v2_parser()
        lines = {m.strip() for m in re.findall(r"privacy-kit [a-z][^`\n|]*", guide)}
        with contextlib.redirect_stdout(io.StringIO()) as onboard_help, contextlib.suppress(SystemExit):
            parser.parse_args(["mirror", "onboard", "--help"])
        knows_background = "--background" in onboard_help.getvalue()
        checked = 0
        for line in sorted(lines):
            argv = shlex.split(line.split("#")[0].split("&&")[0])[1:]
            if not argv or argv[0] not in ("setup", "service", "mirror", "retention", "config", "proposals", "mcp", "doctor", "selftest", "serve"):
                continue
            argv = ["prop_1" if a == "<proposal_id>" else "folder" if a == "<dir>" else a for a in argv]
            with self.subTest(line=line), contextlib.redirect_stderr(io.StringIO()) as err:
                if argv in (["config", "set"], ["mirror", "apply"], ["mirror", "diff"], ["proposals", "show"], ["proposals", "apply"]):
                    continue  # Named in a sentence, without its arguments.
                if argv[:2] == ["mirror", "onboard"] and "--background" in argv and not knows_background:
                    argv.remove("--background")  # The rest of the command must be right in each version.
                try:
                    parser.parse_args(argv)
                except SystemExit:
                    self.fail(f"`{line}` is not a valid command: {err.getvalue()}")
                checked += 1
        self.assertGreaterEqual(checked, 12)

        rows = dict(re.findall(r"^\| `(\w+)` \| (https://[^\s|]+)", guide, re.M))
        self.assertEqual(set(rows), {p["id"] for p in CLOUD_RETENTION_PROVIDERS})
        for provider in CLOUD_RETENTION_PROVIDERS:
            self.assertEqual(rows[provider["id"]], provider["links"][0]["url"])


if __name__ == "__main__":
    unittest.main()
