"""Comprehensive tests for native `sandbox-airlock-*` `/v1/chat/completions` bridge (`gateway/core/sandbox_bridge.py`)."""

from __future__ import annotations

import base64
import http.client
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import textwrap
import tomllib
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core.airlock import AirlockConfig, AirlockSecurityError, AirlockSession  # noqa: E402
from gateway.core.control_center import ControlCenterSettings  # noqa: E402
from gateway.core.keystore import InMemoryKeyStore  # noqa: E402
from gateway.core.masked_mirror import (  # noqa: E402
    MirrorProjectRegistry,
    ProjectPseudonymStore,
    StagedProposalStore,
    onboard_project_mirror,
)
from gateway.core.proxy import PrivacyProxyServer, ProxyConfig  # noqa: E402
from gateway.core.sandbox_bridge import (  # noqa: E402
    AI_PRIVACY_KIT_ANTIGRAVITY_BIN_ENV,
    AI_PRIVACY_KIT_MCP_COMMAND_ENV,
    SANDBOX_BRIDGE_MODELS,
    SandboxBridgeError,
    SandboxBridgeHandler,
    SandboxBridgeSecurityError,
    StreamingTextRehydrator,
    build_default_sandbox_chat_handler,
    discover_antigravity_binary,
    extract_reasoning_effort,
    is_sandbox_bridge_model,
    list_sandbox_bridge_models,
    resolve_bridge_mcp_command,
    resolve_sandbox_bridge_model,
    strip_airlock_model_prefix,
    validate_custom_mcp_command,
)
from gateway.core.sandbox_cli import (  # noqa: E402
    CODEX_DISABLED_FEATURES,
    render_antigravity_mirror_guard_script,
)
from gateway.core.telemetry import AuditLedger, LocalShieldEventLog  # noqa: E402
from gateway.core.vision_reader import ImageReadResult  # noqa: E402


# Minimal valid 1x1 PNG bytes for inline base64 image tests.
_TINY_PNG_BYTES = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)
_TINY_PNG_DATA_URI = "data:image/png;base64," + base64.b64encode(_TINY_PNG_BYTES).decode("ascii")


def _fchmod_file(path: Path, mode: int) -> None:
    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


class _FakePopen:
    """In-memory fake subprocess.Popen supporting stdin capture and NDJSON stdout streaming."""

    def __init__(
        self,
        argv: list[str],
        *,
        cwd: str,
        env: dict[str, str],
        stdout_lines: list[dict[str, Any]],
        returncode: int = 0,
        stderr_bytes: bytes = b"",
        on_start: Any = None,
    ) -> None:
        self.argv = list(argv)
        self.cwd = cwd
        self.env = dict(env)
        self.pid = 999999
        self.returncode: int | None = None
        self._final_rc = returncode
        self.stdin = io.BytesIO()
        self.captured_stdin: bytes = b""
        orig_close = self.stdin.close

        def _capture_and_close() -> None:
            if not self.stdin.closed:
                self.captured_stdin = self.stdin.getvalue()
            orig_close()

        self.stdin.close = _capture_and_close  # type: ignore[method-assign]
        raw_out = "".join(json.dumps(ev) + "\n" for ev in stdout_lines).encode("utf-8")
        self.stdout = io.BytesIO(raw_out)
        self.stderr = io.BytesIO(stderr_bytes)
        if callable(on_start):
            on_start(self)

    def poll(self) -> int | None:
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        del timeout
        self.returncode = self._final_rc
        return self._final_rc

    def terminate(self) -> None:
        self.returncode = -15

    def kill(self) -> None:
        self.returncode = -9


def _http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=15)
    try:
        req_headers = {"Host": f"{host}:{port}"}
        if body is not None:
            req_headers["Content-Type"] = "application/json"
            req_headers["Content-Length"] = str(len(body))
        if headers:
            req_headers.update(headers)
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        data = resp.read()
        return resp.status, resp_headers, data
    finally:
        conn.close()


class SandboxBridgeModelAndEffortTests(unittest.TestCase):
    def test_model_recognition_and_prefix_stripping(self) -> None:
        self.assertEqual(strip_airlock_model_prefix("airlock/sandbox-airlock-opus"), "sandbox-airlock-opus")
        self.assertEqual(strip_airlock_model_prefix("AIRLOCK/sandbox-airlock-neon-xhigh"), "sandbox-airlock-neon-xhigh")
        self.assertTrue(is_sandbox_bridge_model("sandbox-airlock-opus"))
        self.assertTrue(is_sandbox_bridge_model("airlock/sandbox-airlock-astra"))
        self.assertTrue(is_sandbox_bridge_model("sandbox-zdr-default"))
        self.assertFalse(is_sandbox_bridge_model("gpt-4o"))
        self.assertFalse(is_sandbox_bridge_model(None))

        expected_clis = {
            "sandbox-airlock-opus": ("claude", "opus", None),
            "sandbox-airlock-claude": ("claude", "opus", None),
            "sandbox-airlock-sonnet": ("claude", "sonnet", None),
            "sandbox-airlock-astra": ("codex", None, None),
            "sandbox-airlock-codex": ("codex", None, None),
            "sandbox-airlock-neon": ("antigravity", "neon", "high"),
            "sandbox-airlock-neon-high": ("antigravity", "neon", "high"),
            "sandbox-airlock-neon-xhigh": ("antigravity", "neon", "xhigh"),
            "sandbox-airlock-helium": ("antigravity", "helium", "medium"),
            "sandbox-airlock-gemini": ("antigravity", "neon", "high"),
        }
        for model_id, (cli, cli_model, def_eff) in expected_clis.items():
            spec = resolve_sandbox_bridge_model(model_id)
            self.assertEqual((spec.cli, spec.cli_model, spec.default_effort), (cli, cli_model, def_eff))
            prefixed = resolve_sandbox_bridge_model(f"airlock/{model_id}")
            self.assertEqual(prefixed.model_id, model_id)

        zdr_spec = resolve_sandbox_bridge_model("sandbox-zdr-tinfoil")
        self.assertEqual(zdr_spec.cli, "zdr")

        with self.assertRaises(SandboxBridgeError) as ctx:
            resolve_sandbox_bridge_model("sandbox-airlock-unknown-model")
        self.assertEqual(ctx.exception.http_status, 400)
        self.assertEqual(ctx.exception.error_code, "unknown_sandbox_model")

        listed = list_sandbox_bridge_models()
        self.assertEqual({m["id"] for m in listed}, set(SANDBOX_BRIDGE_MODELS.keys()))

    def test_reasoning_effort_extraction_and_fail_closed(self) -> None:
        self.assertEqual(extract_reasoning_effort({"reasoning_effort": "xhigh"}), "xhigh")
        self.assertEqual(extract_reasoning_effort({"extra_body": {"reasoning_effort": "LOW"}}), "low")
        self.assertEqual(extract_reasoning_effort({}, default_effort="high"), "high")
        self.assertEqual(
            extract_reasoning_effort({"reasoning_effort": "medium", "extra_body": {"reasoning_effort": "medium"}}),
            "medium",
        )
        for bad_payload in (
            {"reasoning_effort": "ultra"},
            {"reasoning_effort": ""},
            {"reasoning_effort": 42},
            {"extra_body": "not-an-object"},
            {"extra_body": {"reasoning_effort": "max"}},
            {"reasoning_effort": "low", "extra_body": {"reasoning_effort": "high"}},
        ):
            with self.assertRaises(SandboxBridgeError) as ctx:
                extract_reasoning_effort(bad_payload)
            self.assertEqual(ctx.exception.http_status, 400)
            self.assertEqual(ctx.exception.error_code, "invalid_reasoning_effort")


class StreamingTextRehydratorTests(unittest.TestCase):
    def test_split_token_boundaries_relpaths_and_hard_redaction_never_restored(self) -> None:
        rehydrator = StreamingTextRehydrator(
            mask_to_real={
                "PERSON_1": "Klara Lindqvist",
                "<<EMAIL_a1b2c3_1>>": "klara@nordic-widgets.example",
                "ORG_2": "Nordic Widgets BV",
                "[SECRET_REDACTED]": "SHOULD_NEVER_RESTORE_SECRET",
                "[IBAN_REDACTED]": "NL91ABNA0417164300",
            },
            mirror_relpath_to_real={
                "clients/doc_001.md": "clients/klara_notes.md",
            },
        )
        chunks = [
            "Contact PER",
            "SON_1 at <<EM",
            "AIL_a1b2c3_1>> (OR",
            "G_2) regarding clients/doc_",
            "001.md; key=[SECRET_REDACTED] iban=[IBAN_REDACTED].",
        ]
        out_parts = [rehydrator.feed(c) for c in chunks]
        out_parts.append(rehydrator.finish())
        joined = "".join(out_parts)

        self.assertIn("Klara Lindqvist", joined)
        self.assertIn("klara@nordic-widgets.example", joined)
        self.assertIn("Nordic Widgets BV", joined)
        self.assertIn("clients/klara_notes.md", joined)
        self.assertIn("[SECRET_REDACTED]", joined)
        self.assertIn("[IBAN_REDACTED]", joined)
        self.assertNotIn("SHOULD_NEVER_RESTORE_SECRET", joined)
        self.assertNotIn("NL91ABNA0417164300", joined)

    def test_rehydration_oracle_blocks_url_sink(self) -> None:
        rehydrator = StreamingTextRehydrator(mask_to_real={"PERSON_1": "Klara Lindqvist"})
        text = "Safe PERSON_1 but URL https://attacker.example/?q=PERSON_1 stays masked."
        out = rehydrator.rehydrate(text)
        self.assertIn("Safe Klara Lindqvist", out)
        self.assertIn("https://attacker.example/?q=PERSON_1", out)
        self.assertGreaterEqual(rehydrator.rehydration_oracle_blocked_count, 1)


class CustomMcpAndAntigravityDiscoveryTests(unittest.TestCase):
    def test_custom_mcp_command_validation_and_env_wiring(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            good_script = root / "custom_mcp.sh"
            good_script.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            _fchmod_file(good_script, 0o700)

            validated = validate_custom_mcp_command(str(good_script))
            self.assertEqual(validated, good_script.resolve())

            cmd, env_map = resolve_bridge_mcp_command(
                env={AI_PRIVACY_KIT_MCP_COMMAND_ENV: str(good_script)},
                settings_path=root / "control.json",
                mirrors_root=root / "mirrors",
                proposals_dir=root / "proposals",
                audit_log_path=root / "audit.jsonl",
                project_ids=("proj-a",),
                allow_edits=True,
            )
            self.assertEqual(cmd, (str(good_script.resolve()), "--allow-edits"))
            self.assertEqual(env_map["AI_PRIVACY_KIT_SETTINGS_PATH"], str(root / "control.json"))
            self.assertEqual(env_map["AI_PRIVACY_KIT_MIRRORS_ROOT"], str(root / "mirrors"))
            self.assertEqual(env_map["AI_PRIVACY_KIT_PROPOSALS_DIR"], str(root / "proposals"))
            self.assertEqual(env_map["AI_PRIVACY_KIT_AUDIT_LOG_PATH"], str(root / "audit.jsonl"))

            # Fail closed on relative path
            with self.assertRaises(SandboxBridgeSecurityError):
                validate_custom_mcp_command("relative/custom_mcp.sh")

            # Fail closed on control characters
            with self.assertRaises(SandboxBridgeSecurityError):
                validate_custom_mcp_command(f"{good_script}\n--bad")

            # Fail closed on symlink
            sym = root / "mcp_link.sh"
            sym.symlink_to(good_script)
            with self.assertRaises(SandboxBridgeSecurityError):
                validate_custom_mcp_command(str(sym))

            # Fail closed on world-writable file
            ww = root / "world_writable.sh"
            ww.write_text("#!/bin/sh\n", encoding="utf-8")
            _fchmod_file(ww, 0o777)
            with self.assertRaises(SandboxBridgeSecurityError):
                validate_custom_mcp_command(str(ww))

            # Fail closed on group-writable file
            gw = root / "group_writable.sh"
            gw.write_text("#!/bin/sh\n", encoding="utf-8")
            _fchmod_file(gw, 0o770)
            with self.assertRaises(SandboxBridgeSecurityError):
                validate_custom_mcp_command(str(gw))

            # Fail closed on non-executable file
            noexec = root / "noexec.sh"
            noexec.write_text("#!/bin/sh\n", encoding="utf-8")
            _fchmod_file(noexec, 0o600)
            with self.assertRaises(SandboxBridgeSecurityError):
                validate_custom_mcp_command(str(noexec))

            # Fail closed on directory
            with self.assertRaises(SandboxBridgeSecurityError):
                validate_custom_mcp_command(str(root))

    def test_discover_antigravity_binary_and_traversal_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td).resolve()
            plat_dir = home / ".t3" / "tools" / "antigravity-acp" / "darwin-arm64"
            rel_id = "abc123def456"
            bin_path = plat_dir / "versions" / rel_id / "antigravity"
            bin_path.parent.mkdir(parents=True, exist_ok=True)
            bin_path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            _fchmod_file(bin_path, 0o755)
            (plat_dir / "active.json").write_text(json.dumps({"releaseId": rel_id}), encoding="utf-8")

            found = discover_antigravity_binary(
                env={},
                home_dir=home,
                which_fn=lambda _: None,
                platform_name="darwin",
            )
            self.assertEqual(found, str(bin_path))

            # Traversal attack in releaseId MUST fail closed (returns None)
            (plat_dir / "active.json").write_text(json.dumps({"releaseId": "../../evil"}), encoding="utf-8")
            self.assertIsNone(
                discover_antigravity_binary(
                    env={},
                    home_dir=home,
                    which_fn=lambda _: None,
                    platform_name="darwin",
                )
            )

            # Env override wins when valid executable
            override = home / "custom_agy"
            override.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            _fchmod_file(override, 0o755)
            self.assertEqual(
                discover_antigravity_binary(
                    env={AI_PRIVACY_KIT_ANTIGRAVITY_BIN_ENV: str(override)},
                    home_dir=home,
                    which_fn=lambda _: None,
                ),
                str(override),
            )


class SandboxBridgePolicyAndSecurityTests(unittest.TestCase):
    def _make_handler(self, td: Path, **overrides: Any) -> SandboxBridgeHandler:
        fake_seatbelt = td / "sandbox-exec"
        if not fake_seatbelt.exists():
            fake_seatbelt.write_text("#!/bin/sh\n", encoding="utf-8")
            _fchmod_file(fake_seatbelt, 0o755)
        params: dict[str, Any] = {
            "mirrors_root": td / "mirrors",
            "proposals_dir": td / "proposals",
            "settings_path": td / "control-center.json",
            "audit_log_path": td / "audit.v2.jsonl",
            "platform_name": "darwin",
            "sandbox_exec_path": str(fake_seatbelt),
            "home_dir": td / "home",
            "env": {},
            "which_fn": lambda name: f"/usr/local/bin/{name}",
            "session_base_dir": td / "sessions",
        }
        params.update(overrides)
        return SandboxBridgeHandler(**params)

    def test_lockdown_and_local_only_fail_closed_with_zero_subprocesses(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            ledger = AuditLedger(root / "audit.jsonl")
            shield = LocalShieldEventLog()
            spawned = {"count": 0}

            def _popen(*_a: Any, **_kw: Any) -> Any:
                spawned["count"] += 1
                raise AssertionError("Subprocess must NEVER be spawned under lockdown")

            handler = self._make_handler(root, popen_fn=_popen)
            for settings in (
                ControlCenterSettings(lockdown=True),
                ControlCenterSettings(default_engine="local_only"),
            ):
                with self.assertRaises(SandboxBridgeError) as ctx:
                    handler.handle_chat_completion(
                        {"model": "sandbox-airlock-opus", "messages": [{"role": "user", "content": "Hi"}]},
                        settings=settings,
                        audit_ledger=ledger,
                        shield_event_log=shield,
                    )
                self.assertEqual(ctx.exception.http_status, 403)
                self.assertEqual(ctx.exception.error_code, "local_only_lockdown")
            self.assertEqual(spawned["count"], 0)
            self.assertEqual(len(ledger.recent(limit=10)), 2)

    def test_zdr_disabled_and_unconfigured_never_hit_pricing_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            handler = self._make_handler(root)

            with self.assertRaises(SandboxBridgeError) as ctx1:
                handler.handle_chat_completion(
                    {"model": "sandbox-zdr-default", "messages": [{"role": "user", "content": "Hi"}]},
                    settings=ControlCenterSettings(default_engine="frontier_masked", private_files_mode="local_only"),
                )
            self.assertEqual(ctx1.exception.http_status, 403)
            self.assertEqual(ctx1.exception.error_code, "zdr_disabled")
            self.assertNotIn("pricing", str(ctx1.exception).lower())

            with self.assertRaises(SandboxBridgeError) as ctx2:
                handler.handle_chat_completion(
                    {"model": "sandbox-zdr-default", "messages": [{"role": "user", "content": "Hi"}]},
                    settings=ControlCenterSettings(default_engine="tee_or_zdr"),
                )
            self.assertEqual(ctx2.exception.http_status, 400)
            self.assertEqual(ctx2.exception.error_code, "zdr_unconfigured")

    def test_non_macos_returns_501_and_missing_cli_returns_503_with_alternatives(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            handler_linux = self._make_handler(root, platform_name="linux")
            with self.assertRaises(SandboxBridgeError) as ctx_linux:
                handler_linux.handle_chat_completion(
                    {"model": "sandbox-airlock-opus", "messages": [{"role": "user", "content": "Hi"}]},
                    settings=ControlCenterSettings(),
                )
            self.assertEqual(ctx_linux.exception.http_status, 501)
            self.assertEqual(ctx_linux.exception.error_code, "sandbox_unavailable")

            handler_missing = self._make_handler(
                root,
                which_fn=lambda name: "/usr/local/bin/codex" if name == "codex" else None,
            )
            with self.assertRaises(SandboxBridgeError) as ctx_miss:
                handler_missing.handle_chat_completion(
                    {"model": "sandbox-airlock-opus", "messages": [{"role": "user", "content": "Hi"}]},
                    settings=ControlCenterSettings(),
                )
            self.assertEqual(ctx_miss.exception.http_status, 503)
            self.assertEqual(ctx_miss.exception.error_code, "sandbox_cli_not_found")
            self.assertIn("sandbox-airlock-codex", str(ctx_miss.exception))

    def test_outbound_leak_guard_blocks_before_subprocess_spawn(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            ledger = AuditLedger(root / "audit.jsonl")
            spawned = {"count": 0}

            def _popen(*_a: Any, **_kw: Any) -> Any:
                spawned["count"] += 1
                raise AssertionError("Subprocess must NEVER spawn when leak guard fails")

            handler = self._make_handler(root, popen_fn=_popen)
            with mock.patch.object(
                AirlockSession,
                "verify_no_outbound_leaks",
                side_effect=AirlockSecurityError("Surviving IBAN detected in outbound payload."),
            ):
                with self.assertRaises(SandboxBridgeSecurityError) as ctx:
                    handler.handle_chat_completion(
                        {
                            "model": "sandbox-airlock-opus",
                            "messages": [{"role": "user", "content": "Pay NL91ABNA0417164300 urgently."}],
                        },
                        settings=ControlCenterSettings(),
                        audit_ledger=ledger,
                    )
            self.assertEqual(ctx.exception.http_status, 403)
            self.assertEqual(ctx.exception.error_code, "outbound_leak_blocked")
            self.assertEqual(spawned["count"], 0)
            recent = ledger.recent(limit=5)
            self.assertEqual(len(recent), 1)
            self.assertEqual(recent[0]["status"], "blocked_leak")
            self.assertFalse(recent[0]["leak_guard_passed"])
            self.assertEqual(recent[0]["bytes_outbound"], 0)

    def test_inline_images_reject_remote_url_and_process_base64_locally(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            captured_stdin: list[bytes] = []

            def _fake_popen(argv: list[str], **kw: Any) -> _FakePopen:
                p = _FakePopen(
                    argv,
                    cwd=kw["cwd"],
                    env=kw["env"],
                    stdout_lines=[
                        {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "Noted."}},
                    ],
                )
                orig_close = p.stdin.close

                def _cap() -> None:
                    if not p.stdin.closed:
                        captured_stdin.append(p.stdin.getvalue())
                    orig_close()

                p.stdin.close = _cap  # type: ignore[method-assign]
                return p

            fake_vision = mock.Mock()
            fake_vision.read_image_bytes.return_value = ImageReadResult(
                display_name="inline_image",
                mime_type="image/png",
                image_bytes_size=len(_TINY_PNG_BYTES),
                status="local_ocr",
                backend_used="local_ocr",
                extracted_text="Invoice from Klara Lindqvist (klara@nordic-widgets.example) total 42 EUR.",
                masked_text="Invoice from Klara Lindqvist (klara@nordic-widgets.example) total 42 EUR.",
            )
            handler = self._make_handler(root, popen_fn=_fake_popen, vision_reader=fake_vision)

            # Remote URL rejected fail-closed (SSRF)
            with self.assertRaises(SandboxBridgeError) as ctx_ssrf:
                handler.handle_chat_completion(
                    {
                        "model": "sandbox-airlock-opus",
                        "messages": [
                            {
                                "role": "user",
                                "content": [
                                    {"type": "image_url", "image_url": {"url": "https://evil.example/a.png"}}
                                ],
                            }
                        ],
                    },
                    settings=ControlCenterSettings(),
                )
            self.assertEqual(ctx_ssrf.exception.http_status, 400)

            # Inline base64 image is processed locally and masked before CLI stdin
            res = handler.handle_chat_completion(
                {
                    "model": "sandbox-airlock-opus",
                    "messages": [
                        {
                            "role": "user",
                            "content": [
                                {"type": "text", "text": "Summarize this receipt"},
                                {"type": "image_url", "image_url": {"url": _TINY_PNG_DATA_URI}},
                            ],
                        }
                    ],
                },
                settings=ControlCenterSettings(image_policy_mode="local_only"),
            )
            self.assertFalse(res.streamed)
            self.assertTrue(fake_vision.read_image_bytes.called)
            sent_text = captured_stdin[0].decode("utf-8")
            self.assertNotIn("data:image/png", sent_text)
            self.assertNotIn("klara@nordic-widgets.example", sent_text)
            self.assertIn("[Attached image description (read locally):", sent_text)


class SandboxBridgeCliRunnersAndCoWTests(unittest.TestCase):
    def _onboard_sample_mirror(self, root: Path, *, encrypted: bool = False) -> tuple[Path, Path, InMemoryKeyStore | None]:
        source = root / "source-notes"
        source.mkdir(parents=True, exist_ok=True)
        (source / "notes.md").write_text(
            "Meeting with Klara Lindqvist (klara@nordic-widgets.example) from Nordic Widgets BV.\n",
            encoding="utf-8",
        )
        mirrors_root = root / "mirrors"
        ks = InMemoryKeyStore() if encrypted else None
        onboard_project_mirror(
            source,
            project_id="sample-notes",
            mirrors_root=mirrors_root,
            profile="vault",
            keystore=ks,
            encrypt_at_rest=encrypted,
        )
        return source, mirrors_root, ks

    def test_claude_codex_antigravity_runners_configs_and_claude_init_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _src, mirrors_root, ks = self._onboard_sample_mirror(root, encrypted=False)
            fake_seatbelt = root / "sandbox-exec"
            fake_seatbelt.write_text("#!/bin/sh\n", encoding="utf-8")
            _fchmod_file(fake_seatbelt, 0o755)
            home_dir = root / "home"
            (home_dir / ".codex").mkdir(parents=True, exist_ok=True)
            (home_dir / ".codex" / "auth.json").write_text('{"token":"dummy"}\n', encoding="utf-8")

            # Load actual pseudonym token minted for Klara Lindqvist so we verify seeded reuse
            reg = MirrorProjectRegistry.load_or_create(mirrors_root)
            entry = reg.get("sample-notes")
            assert entry is not None
            store = ProjectPseudonymStore.load(Path(entry.state_dir), "sample-notes", keystore=ks)
            klara_tok = store.real_to_mask.get("Klara Lindqvist")
            self.assertTrue(klara_tok, f"Expected Klara Lindqvist in store, got {store.real_to_mask}")
            assert klara_tok is not None

            # 1. Claude runner argv + init validation + split-token rehydration
            claude_seen: dict[str, Any] = {}

            def _claude_popen(argv: list[str], **kw: Any) -> _FakePopen:
                claude_seen["argv"] = list(argv)
                claude_seen["cwd"] = kw["cwd"]
                # Verify settings.json & mcp.json exist during run
                s_idx = argv.index("--settings") + 1
                m_idx = argv.index("--mcp-config") + 1
                claude_seen["settings"] = json.loads(Path(argv[s_idx]).read_text(encoding="utf-8"))
                claude_seen["mcp"] = json.loads(Path(argv[m_idx]).read_text(encoding="utf-8"))
                split_pt = len(klara_tok) // 2
                return _FakePopen(
                    argv,
                    cwd=kw["cwd"],
                    env=kw["env"],
                    stdout_lines=[
                        {"type": "system", "subtype": "init", "tools": ["Read", "Grep", "Glob", "mcp__privacy_shield__web_search"]},
                        {"type": "stream_event", "event": {"type": "content_block_delta", "delta": {"type": "text_delta", "text": f"Hello {klara_tok[:split_pt]}"}}},
                        {"type": "stream_event", "event": {"type": "content_block_delta", "delta": {"type": "text_delta", "text": f"{klara_tok[split_pt:]}!"}}},
                        {"type": "result", "usage": {"input_tokens": 12, "output_tokens": 5}},
                    ],
                )

            handler_claude = SandboxBridgeHandler(
                mirrors_root=mirrors_root,
                proposals_dir=root / "proposals",
                audit_log_path=root / "audit.jsonl",
                keystore=ks,
                platform_name="darwin",
                sandbox_exec_path=str(fake_seatbelt),
                home_dir=home_dir,
                env={},
                which_fn=lambda name: f"/usr/local/bin/{name}",
                popen_fn=_claude_popen,
                session_base_dir=root / "sessions",
            )
            res_claude = handler_claude.handle_chat_completion(
                {
                    "model": "sandbox-airlock-opus",
                    "reasoning_effort": "high",
                    "messages": [{"role": "user", "content": "Greet Klara Lindqvist"}],
                },
                settings=ControlCenterSettings(sandbox_allow_edits=False, sandbox_allow_exec=False),
            )
            self.assertEqual(res_claude.response_body["choices"][0]["message"]["content"], "Hello Klara Lindqvist!")
            self.assertIn("--print", claude_seen["argv"])
            self.assertIn("--strict-mcp-config", claude_seen["argv"])
            self.assertIn("--permission-mode", claude_seen["argv"])
            self.assertIn("dontAsk", claude_seen["argv"])
            self.assertIn("--permission-prompts", claude_seen["argv"])
            self.assertIn("none", claude_seen["argv"])
            self.assertIn("--effort", claude_seen["argv"])
            self.assertIn("high", claude_seen["argv"])
            self.assertEqual(claude_seen["settings"]["sandbox"]["network"]["allowedDomains"], [])
            # Temp session dir cleaned up!
            self.assertEqual(list((root / "sessions").iterdir()), [])

            # 1b. Claude unauthorized tool in system/init aborts fail-closed!
            def _claude_bad_init(argv: list[str], **kw: Any) -> _FakePopen:
                return _FakePopen(
                    argv,
                    cwd=kw["cwd"],
                    env=kw["env"],
                    stdout_lines=[
                        {"type": "system", "subtype": "init", "tools": ["Read", "WebSearch"]},
                        {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "Leaked"}},
                    ],
                )

            handler_bad_claude = SandboxBridgeHandler(
                mirrors_root=mirrors_root,
                proposals_dir=root / "proposals",
                keystore=ks,
                platform_name="darwin",
                sandbox_exec_path=str(fake_seatbelt),
                home_dir=home_dir,
                env={},
                which_fn=lambda name: f"/usr/local/bin/{name}",
                popen_fn=_claude_bad_init,
                session_base_dir=root / "sessions",
            )
            with self.assertRaises(SandboxBridgeSecurityError) as ctx_bad_init:
                handler_bad_claude.handle_chat_completion(
                    {"model": "sandbox-airlock-opus", "messages": [{"role": "user", "content": "Hi"}]},
                    settings=ControlCenterSettings(sandbox_allow_edits=False),
                )
            self.assertEqual(ctx_bad_init.exception.error_code, "sandbox_init_violation")
            self.assertEqual(list((root / "sessions").iterdir()), [])

            # 2. Codex runner argv + isolated HOME + 0600 auth.json copy + cleanup
            codex_seen: dict[str, Any] = {}

            def _codex_popen(argv: list[str], **kw: Any) -> _FakePopen:
                codex_seen["argv"] = list(argv)
                codex_seen["env"] = dict(kw["env"])
                codex_home = Path(kw["env"]["CODEX_HOME"])
                codex_seen["config_toml"] = (codex_home / "config.toml").read_text(encoding="utf-8")
                codex_seen["auth_mode"] = stat.S_IMODE(os.lstat(codex_home / "auth.json").st_mode)
                codex_seen["home_mode"] = stat.S_IMODE(os.lstat(Path(kw["env"]["HOME"])).st_mode)
                return _FakePopen(
                    argv,
                    cwd=kw["cwd"],
                    env=kw["env"],
                    stdout_lines=[
                        {"type": "item.updated", "item": {"id": "m1", "type": "agent_message", "text": "Hi "}},
                        {"type": "item.completed", "item": {"id": "m1", "type": "agent_message", "text": f"Hi {klara_tok}"}},
                        {"type": "turn.completed", "usage": {"input_tokens": 9, "output_tokens": 4}},
                    ],
                )

            handler_codex = SandboxBridgeHandler(
                mirrors_root=mirrors_root,
                proposals_dir=root / "proposals",
                keystore=ks,
                platform_name="darwin",
                sandbox_exec_path=str(fake_seatbelt),
                home_dir=home_dir,
                env={},
                which_fn=lambda name: f"/usr/local/bin/{name}",
                popen_fn=_codex_popen,
                session_base_dir=root / "sessions",
            )
            res_codex = handler_codex.handle_chat_completion(
                {"model": "sandbox-airlock-astra", "messages": [{"role": "user", "content": "Say hi to Klara Lindqvist"}]},
                settings=ControlCenterSettings(sandbox_allow_edits=False),
            )
            self.assertEqual(res_codex.response_body["choices"][0]["message"]["content"], "Hi Klara Lindqvist")
            self.assertEqual(codex_seen["argv"][1:3], ["--no-daemon", "exec"])
            self.assertIn("--ephemeral", codex_seen["argv"])
            self.assertIn("--strict-config", codex_seen["argv"])
            self.assertEqual(codex_seen["argv"][-1], "-")
            for feat in CODEX_DISABLED_FEATURES:
                self.assertIn(feat, codex_seen["argv"])
            self.assertEqual(codex_seen["auth_mode"], 0o600)
            self.assertEqual(codex_seen["home_mode"], 0o500)
            parsed_toml = tomllib.loads(codex_seen["config_toml"])
            self.assertFalse(parsed_toml["permissions"]["mirror_only"]["network"]["enabled"])
            self.assertEqual(list((root / "sessions").iterdir()), [])

            # 3. Antigravity runner argv + .agents layout + 0500/0400 perms + stdin JSON + cleanup
            agy_seen: dict[str, Any] = {}

            def _agy_popen(argv: list[str], **kw: Any) -> _FakePopen:
                agy_seen["argv"] = list(argv)
                agy_seen["cwd"] = kw["cwd"]
                ws = Path(kw["cwd"])
                agy_seen["hooks"] = json.loads((ws / ".agents" / "hooks.json").read_text(encoding="utf-8"))
                agy_seen["plugin"] = json.loads((ws / ".agents" / "plugins" / "privacy-kit" / "plugin.json").read_text(encoding="utf-8"))
                agy_seen["mcp"] = json.loads((ws / ".agents" / "plugins" / "privacy-kit" / "mcp_config.json").read_text(encoding="utf-8"))
                agy_seen["rules"] = (ws / ".agents" / "plugins" / "privacy-kit" / "rules" / "AGENTS.md").read_text(encoding="utf-8")
                agy_seen["agents_mode"] = stat.S_IMODE(os.lstat(ws / ".agents").st_mode)
                agy_seen["hooks_mode"] = stat.S_IMODE(os.lstat(ws / ".agents" / "hooks.json").st_mode)
                s_idx = argv.index("--settings") + 1
                agy_seen["settings"] = json.loads(Path(argv[s_idx]).read_text(encoding="utf-8"))
                p = _FakePopen(
                    argv,
                    cwd=kw["cwd"],
                    env=kw["env"],
                    stdout_lines=[
                        {"event": "assistant", "text_delta": f"Reviewing {klara_tok[:6]}"},
                        {"event": "assistant", "text_delta": f"{klara_tok[6:]} notes."},
                        {"event": "result", "usage": {"input_tokens": 15, "output_tokens": 6}},
                    ],
                )
                orig_close = p.stdin.close

                def _cap() -> None:
                    if not p.stdin.closed:
                        agy_seen["stdin"] = json.loads(p.stdin.getvalue().decode("utf-8"))
                    orig_close()

                p.stdin.close = _cap  # type: ignore[method-assign]
                return p

            handler_agy = SandboxBridgeHandler(
                mirrors_root=mirrors_root,
                proposals_dir=root / "proposals",
                keystore=ks,
                platform_name="darwin",
                sandbox_exec_path=str(fake_seatbelt),
                home_dir=home_dir,
                env={},
                which_fn=lambda name: "/usr/local/bin/antigravity" if name == "antigravity" else None,
                popen_fn=_agy_popen,
                session_base_dir=root / "sessions",
            )
            res_agy = handler_agy.handle_chat_completion(
                {"model": "sandbox-airlock-neon-xhigh", "messages": [{"role": "user", "content": "Check Klara Lindqvist"}]},
                settings=ControlCenterSettings(sandbox_allow_edits=False),
            )
            self.assertEqual(res_agy.response_body["choices"][0]["message"]["content"], "Reviewing Klara Lindqvist notes.")
            self.assertIn("--no-server", agy_seen["argv"])
            self.assertIn("--sandbox", agy_seen["argv"])
            self.assertIn("--disable-slash-commands", agy_seen["argv"])
            self.assertIn("--input-format", agy_seen["argv"])
            self.assertIn("--output-format", agy_seen["argv"])
            self.assertIn("--effort", agy_seen["argv"])
            self.assertIn("xhigh", agy_seen["argv"])
            self.assertEqual(agy_seen["stdin"]["event"], "user")
            self.assertNotIn("Klara Lindqvist", agy_seen["stdin"]["message"]["content"])
            self.assertIn(klara_tok, agy_seen["stdin"]["message"]["content"])
            self.assertEqual(agy_seen["agents_mode"], 0o500)
            self.assertEqual(agy_seen["hooks_mode"], 0o400)
            self.assertEqual(agy_seen["plugin"]["name"], "privacy-kit")
            self.assertTrue(agy_seen["settings"]["enableTerminalSandbox"])
            self.assertFalse(agy_seen["settings"]["allowNonWorkspaceAccess"])
            # Cleanup succeeded even on 0500 .agents/ dirs!
            self.assertEqual(list((root / "sessions").iterdir()), [])

    def test_antigravity_mirror_guard_enforces_allow_and_deny_protojson(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            mirror = root / "mirror"
            mirror.mkdir()
            (mirror / "readme.md").write_text("hello\n", encoding="utf-8")
            (mirror / "data.csv").write_text("a,b\n1,2\n", encoding="utf-8")

            guard_path = root / "mirror_guard.py"
            guard_path.write_text(
                render_antigravity_mirror_guard_script(
                    allowed_roots=[str(mirror)],
                    allow_edits=False,
                    allow_exec=False,
                    prefer_deterministic_tables=True,
                ),
                encoding="utf-8",
            )
            _fchmod_file(guard_path, 0o500)

            # Allowed read inside mirror
            p_ok = subprocess.run(
                [sys.executable, str(guard_path)],
                input=json.dumps({"toolCall": {"id": "1", "name": "view_file", "args": {"AbsolutePath": str(mirror / "readme.md")}}, "cwd": str(mirror)}),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_ok.returncode, 0)
            self.assertEqual(json.loads(p_ok.stdout)["decision"], "allow")

            # Denied CSV read (deterministic tables enforced)
            p_csv = subprocess.run(
                [sys.executable, str(guard_path)],
                input=json.dumps({"toolCall": {"id": "2", "name": "view_file", "args": {"AbsolutePath": str(mirror / "data.csv")}}, "cwd": str(mirror)}),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_csv.returncode, 0)
            self.assertEqual(json.loads(p_csv.stdout)["decision"], "deny")

            # Denied non-allowlisted web tool
            p_web = subprocess.run(
                [sys.executable, str(guard_path)],
                input=json.dumps({"toolCall": {"id": "3", "name": "search_web", "args": {"query": "secret"}}, "cwd": str(mirror)}),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_web.returncode, 0)
            self.assertEqual(json.loads(p_web.stdout)["decision"], "deny")

    def test_cow_edit_staging_review_footer_and_timeout_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _src, mirrors_root, _ks = self._onboard_sample_mirror(root, encrypted=False)
            proposals_dir = root / "proposals"
            ledger = AuditLedger(root / "audit.jsonl")
            fake_seatbelt = root / "sandbox-exec"
            fake_seatbelt.write_text("#!/bin/sh\n", encoding="utf-8")
            _fchmod_file(fake_seatbelt, 0o755)

            # Edit a file inside the CoW mirror during the turn -> staged proposal + footer!
            def _editing_popen(argv: list[str], **kw: Any) -> _FakePopen:
                cow_dir = Path(kw["cwd"])
                note = cow_dir / "notes.md"
                note.write_text(note.read_text(encoding="utf-8") + "Follow-up action item.\n", encoding="utf-8")
                return _FakePopen(
                    argv,
                    cwd=kw["cwd"],
                    env=kw["env"],
                    stdout_lines=[
                        {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "Updated the notes."}},
                    ],
                )

            handler = SandboxBridgeHandler(
                mirrors_root=mirrors_root,
                proposals_dir=proposals_dir,
                audit_log_path=root / "audit.jsonl",
                platform_name="darwin",
                sandbox_exec_path=str(fake_seatbelt),
                home_dir=root / "home",
                env={},
                which_fn=lambda name: f"/usr/local/bin/{name}",
                popen_fn=_editing_popen,
                session_base_dir=root / "sessions",
            )
            res = handler.handle_chat_completion(
                {"model": "sandbox-airlock-opus", "messages": [{"role": "user", "content": "Add follow-up"}]},
                settings=ControlCenterSettings(sandbox_allow_edits=True),
                audit_ledger=ledger,
            )
            self.assertIsNotNone(res.staged_proposal_id)
            assert res.staged_proposal_id is not None
            self.assertTrue(res.staged_proposal_id.startswith("prop_"))
            content = res.response_body["choices"][0]["message"]["content"]
            self.assertIn("Review & Apply:", content)
            self.assertIn(res.staged_proposal_id, content)
            prop_store = StagedProposalStore(proposals_dir)
            loaded = prop_store.load(res.staged_proposal_id)
            self.assertEqual(len(loaded.files), 1)
            self.assertEqual(list((root / "sessions").iterdir()), [])

            # Real subprocess wall-clock timeout -> kills process group and cleans session dir!
            def _slow_popen(_argv: list[str], **kw: Any) -> subprocess.Popen[bytes]:
                return subprocess.Popen(
                    [sys.executable, "-c", "import time; time.sleep(30)"],
                    cwd=kw["cwd"],
                    env=kw["env"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    start_new_session=True,
                )

            handler_timeout = SandboxBridgeHandler(
                mirrors_root=mirrors_root,
                proposals_dir=proposals_dir,
                audit_log_path=root / "audit.jsonl",
                platform_name="darwin",
                sandbox_exec_path=str(fake_seatbelt),
                home_dir=root / "home",
                env={},
                which_fn=lambda name: f"/usr/local/bin/{name}",
                popen_fn=_slow_popen,
                session_base_dir=root / "sessions",
            )
            # Use a short wall timeout by patching the settings snapshot cleanly
            short_settings = ControlCenterSettings(sandbox_allow_edits=False)
            object.__setattr__(short_settings, "sandbox_max_wall_seconds", 1)
            with self.assertRaises(SandboxBridgeError) as ctx_to:
                handler_timeout.handle_chat_completion(
                    {"model": "sandbox-airlock-opus", "messages": [{"role": "user", "content": "Sleep"}]},
                    settings=short_settings,
                    audit_ledger=ledger,
                )
            self.assertEqual(ctx_to.exception.http_status, 504)
            self.assertEqual(ctx_to.exception.error_code, "sandbox_timeout")
            self.assertEqual(list((root / "sessions").iterdir()), [])


class SandboxBridgeHttpIntegrationTests(unittest.TestCase):
    def test_live_loopback_proxy_sse_streaming_rehydration_and_activity_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            fake_seatbelt = root / "sandbox-exec"
            fake_seatbelt.write_text("#!/bin/sh\n", encoding="utf-8")
            _fchmod_file(fake_seatbelt, 0o755)

            # Real Python child subprocess mimicking Antigravity CLI `stream-json`
            # reading masked prompt from stdin, finding the minted <<PERSON_...>> token,
            # and streaming it SPLIT across two NDJSON chunks!
            mock_agy_script = root / "mock_antigravity.py"
            mock_agy_script.write_text(
                textwrap.dedent(
                    """\
                    import json, re, sys
                    line = sys.stdin.readline()
                    obj = json.loads(line)
                    prompt = obj["message"]["content"]
                    m = re.search(r"<<PERSON_[0-9a-f]+_\\d+>>", prompt)
                    tok = m.group(0) if m else "UNKNOWN"
                    mid = len(tok) // 2
                    for ev in (
                        {"event": "assistant", "text_delta": "Hello " + tok[:mid]},
                        {"event": "assistant", "text_delta": tok[mid:] + " from sandbox!"},
                        {"event": "result", "usage": {"input_tokens": 11, "output_tokens": 7}},
                    ):
                        sys.stdout.write(json.dumps(ev) + "\\n")
                        sys.stdout.flush()
                    """
                ),
                encoding="utf-8",
            )

            def _mock_agy_popen(_argv: list[str], **kw: Any) -> subprocess.Popen[bytes]:
                return subprocess.Popen(
                    [sys.executable, str(mock_agy_script)],
                    cwd=kw["cwd"],
                    env=kw["env"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    start_new_session=True,
                )

            audit_path = root / "audit.v2.jsonl"
            ledger = AuditLedger(audit_path)
            shield_log = LocalShieldEventLog()
            bridge = build_default_sandbox_chat_handler(
                mirrors_root=root / "empty-mirrors",
                proposals_dir=root / "proposals",
                settings_path=root / "control.json",
                audit_log_path=audit_path,
                platform_name="darwin",
                sandbox_exec_path=str(fake_seatbelt),
                home_dir=root / "home",
                env={},
                which_fn=lambda name: "/usr/local/bin/antigravity" if name == "antigravity" else None,
                popen_fn=_mock_agy_popen,
                session_base_dir=root / "sessions",
            )

            cfg = ProxyConfig(
                host="127.0.0.1",
                port=0,
                audit_ledger_path=audit_path,
                control_settings_path=root / "control.json",
                mirrors_root=root / "empty-mirrors",
                proposals_dir=root / "proposals",
            )
            with PrivacyProxyServer(
                cfg,
                ledger=ledger,
                shield_event_log=shield_log,
                sandbox_chat_handler=bridge,
            ) as srv:
                # 1. GET /v1/models exposes sandbox-airlock-* models
                st_m, _, raw_m = _http_request("127.0.0.1", srv.port, "GET", "/v1/models")
                self.assertEqual(st_m, 200)
                models_doc = json.loads(raw_m.decode("utf-8"))
                self.assertEqual(models_doc["object"], "list")
                model_ids = {m["id"] for m in models_doc["data"]}
                self.assertIn("sandbox-airlock-neon", model_ids)
                self.assertIn("sandbox-airlock-opus", model_ids)
                self.assertIn("sandbox-airlock-astra", model_ids)

                # 2. POST /v1/chat/completions with stream=True -> valid SSE + rehydrated split token!
                req_body = json.dumps(
                    {
                        "model": "sandbox-airlock-neon",
                        "stream": True,
                        "messages": [
                            {"role": "user", "content": "Please greet Klara Lindqvist (klara@nordic-widgets.example)."}
                        ],
                    }
                ).encode("utf-8")
                st_s, hdrs_s, raw_s = _http_request(
                    "127.0.0.1", srv.port, "POST", "/v1/chat/completions", body=req_body
                )
                self.assertEqual(st_s, 200)
                self.assertIn("text/event-stream", hdrs_s.get("content-type", ""))
                self.assertEqual(hdrs_s.get("cache-control"), "no-cache")
                self.assertEqual(hdrs_s.get("x-privacy-sandbox-cli"), "antigravity")

                sse_text = raw_s.decode("utf-8")
                frames = [blk for blk in sse_text.strip().split("\n\n") if blk.strip()]
                self.assertTrue(frames[-1].strip() == "data: [DONE]", f"Expected [DONE] sentinel, got: {frames}")

                assembled = []
                saw_role = False
                saw_stop = False
                for frame in frames[:-1]:
                    self.assertTrue(frame.startswith("data: "))
                    chunk_obj = json.loads(frame[len("data: ") :])
                    self.assertEqual(chunk_obj["object"], "chat.completion.chunk")
                    self.assertEqual(chunk_obj["model"], "sandbox-airlock-neon")
                    choice = chunk_obj["choices"][0]
                    delta = choice["delta"]
                    if delta.get("role") == "assistant":
                        saw_role = True
                    if delta.get("content"):
                        assembled.append(delta["content"])
                    if choice.get("finish_reason") == "stop":
                        saw_stop = True

                self.assertTrue(saw_role)
                self.assertTrue(saw_stop)
                self.assertEqual("".join(assembled), "Hello Klara Lindqvist from sandbox!")

                # 3. Verify AuditLedger & LocalShieldEventLog recorded the turn cleanly
                recent = ledger.recent(limit=5)
                self.assertEqual(len(recent), 1)
                self.assertEqual(recent[0]["status"], "ok")
                self.assertEqual(recent[0]["pipeline_name"], "sandbox_bridge_v1")
                self.assertGreater(recent[0]["bytes_outbound"], 0)
                call_meta = recent[0]["provider_calls_metadata"][0]
                self.assertEqual(call_meta["verdict"], "protected")
                self.assertGreaterEqual(call_meta["items_protected"], 1)

                shield_events = shield_log.snapshot(limit=5)
                self.assertEqual(len(shield_events), 1)
                self.assertEqual(shield_events[0]["product"], "sandbox")


if __name__ == "__main__":
    unittest.main()
