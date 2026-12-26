#!/usr/bin/env python3
"""Comprehensive unit and live tests for Brief #5 (`diagnostics.py` selftest, doctor & auto-encrypt)."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Sequence
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core import control_center  # noqa: E402
from gateway.core.airlock import AirlockSession, MaskResult  # noqa: E402
from gateway.core.control_center import (  # noqa: E402
    ControlCenterSettings,
    ControlCenterStore,
    is_pseudonym_encryption_available,
)
from gateway.core.diagnostics import (  # noqa: E402
    CANARY_REACHED_MARKER,
    DOCTOR_BLOCKED_PROBE_IDS,
    DOCTOR_CONTROL_PROBE_IDS,
    DOCTOR_SCHEMA_VERSION,
    ENV_CANARY_KEY,
    SELFTEST_CHECK_IDS,
    SELFTEST_SCHEMA_VERSION,
    format_doctor_report,
    format_selftest_report,
    run_environment_doctor,
    run_proxy_selftest,
)
from gateway.core.entity_seeder import SEED_STATE_ENC_FILENAME, SEED_STATE_JSON_FILENAME  # noqa: E402
from gateway.core.keystore import InMemoryKeyStore, KeyStoreError  # noqa: E402
from gateway.core.masked_mirror import ProjectPseudonymStore, SandboxRunResult  # noqa: E402
from gateway.core.proxy import PrivacyProxyServer  # noqa: E402

_SECRET_LEAK_RE = re.compile(r"(?:" + "sk" + r"-proj-[0-9a-f]{16,}|" + "ghp" + r"_[A-Za-z0-9]{20,})")


def _mkdir_mode(path: Path, mode: int) -> None:
    os.mkdir(path, mode)
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags)
    try:
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def _write_mode(path: Path, text: str, mode: int) -> None:
    data = text.encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags, mode)
    try:
        os.fchmod(fd, mode)
        os.write(fd, data)
    finally:
        os.close(fd)


class TestAutoEncryptDefault(unittest.TestCase):
    """Verify Brief #5 Addendum: auto-enable AES-256-GCM encryption when cryptography is installed."""

    def test_auto_enables_when_cryptography_and_keystore_available(self) -> None:
        fake_spec = object()

        def _fake_find_spec(name: str, package: str | None = None) -> Any:
            if name in ("cryptography", "cryptography.hazmat.primitives.ciphers.aead"):
                return fake_spec
            return None

        with (
            mock.patch.object(importlib.util, "find_spec", side_effect=_fake_find_spec),
            mock.patch.object(control_center, "resolve_default_keystore", return_value=InMemoryKeyStore()),
        ):
            self.assertTrue(is_pseudonym_encryption_available())

            # Fresh default ControlCenterSettings auto-enables encryption
            fresh = ControlCenterSettings()
            self.assertTrue(fresh.encrypt_pseudonym_maps)

            # from_dict({}) without explicit encrypt_pseudonym_maps auto-enables encryption
            from_empty = ControlCenterSettings.from_dict({})
            self.assertTrue(from_empty.encrypt_pseudonym_maps)

            # Explicit False in constructor OR from_dict MUST still be honored
            self.assertFalse(ControlCenterSettings(encrypt_pseudonym_maps=False).encrypt_pseudonym_maps)
            self.assertFalse(
                ControlCenterSettings.from_dict({"encrypt_pseudonym_maps": False}).encrypt_pseudonym_maps
            )

            # ControlCenterStore loading persisted config without key auto-enables; explicit False stays False
            with tempfile.TemporaryDirectory(prefix="auto-enc-") as td:
                root = Path(td)
                p_omitted = root / "omitted.json"
                _write_mode(
                    p_omitted,
                    json.dumps({"settings": {"default_engine": "frontier_masked"}}),
                    0o600,
                )
                self.assertTrue(ControlCenterStore(path=p_omitted).get().encrypt_pseudonym_maps)

                p_explicit_false = root / "explicit_false.json"
                _write_mode(
                    p_explicit_false,
                    json.dumps({"settings": {"default_engine": "frontier_masked", "encrypt_pseudonym_maps": False}}),
                    0o600,
                )
                self.assertFalse(ControlCenterStore(path=p_explicit_false).get().encrypt_pseudonym_maps)

    def test_falls_back_to_plaintext_0600_when_cryptography_or_keystore_absent(self) -> None:
        with mock.patch.object(importlib.util, "find_spec", return_value=None):
            self.assertFalse(is_pseudonym_encryption_available())
            self.assertFalse(ControlCenterSettings().encrypt_pseudonym_maps)
            self.assertFalse(ControlCenterSettings.from_dict({}).encrypt_pseudonym_maps)

        fake_spec = object()
        with (
            mock.patch.object(importlib.util, "find_spec", return_value=fake_spec),
            mock.patch.object(
                control_center,
                "resolve_default_keystore",
                side_effect=KeyStoreError("headless server without OS keystore"),
            ),
        ):
            self.assertFalse(is_pseudonym_encryption_available())
            self.assertFalse(ControlCenterSettings().encrypt_pseudonym_maps)


class TestProxySelftest(unittest.TestCase):
    """End-to-end positive and negative tests for Wall 2 `run_proxy_selftest`."""

    def test_selftest_passes_all_8_checks_offline(self) -> None:
        report = run_proxy_selftest()
        self.assertTrue(report.ok, format_selftest_report(report))
        self.assertEqual(report.schema_version, SELFTEST_SCHEMA_VERSION)
        self.assertEqual(report.failed_count, 0)
        self.assertEqual(tuple(c.id for c in report.checks), SELFTEST_CHECK_IDS)
        for chk in report.checks:
            self.assertEqual(chk.status, "pass", f"{chk.id} failed: {chk.detail}")

        as_dict = report.to_dict()
        as_json = json.dumps(as_dict, allow_nan=False)
        rendered = format_selftest_report(report)
        self.assertIn("PASS", rendered)
        self.assertIn("✓", rendered)
        # Never echo any raw synthetic provider key in JSON or text output
        self.assertIsNone(_SECRET_LEAK_RE.search(as_json))
        self.assertIsNone(_SECRET_LEAK_RE.search(rendered))

    def test_selftest_fails_when_leaky_redactor_injected(self) -> None:
        """Negative test: deliberately leaky redactor MUST cause selftest to fail (ok=False) without echoing raw secrets."""

        def _inject_leaky_redactor(server: PrivacyProxyServer) -> None:
            orig_get_or_create = server._state.sessions.get_or_create

            def _wrapped_get_or_create(session_id: str | None = None):  # type: ignore[no-untyped-def]
                sess, lock = orig_get_or_create(session_id)

                def _leaky_mask(text: str, *, domain: str | None = None) -> MaskResult:
                    return MaskResult(
                        masked_text=text,
                        session_id=sess.session_id,
                        mode=sess.config.mode,
                        entity_counts={},
                        spans=(),
                        permanent_counts={},
                    )

                sess.mask = _leaky_mask  # type: ignore[method-assign]
                sess.verify_no_outbound_leaks = lambda *_a, **_kw: None  # type: ignore[method-assign]
                return sess, lock

            server._state.sessions.get_or_create = _wrapped_get_or_create  # type: ignore[method-assign]

        report = run_proxy_selftest(server_hook=_inject_leaky_redactor)
        self.assertFalse(report.ok)
        self.assertGreaterEqual(report.failed_count, 2)
        by_id = {c.id: c for c in report.checks}
        self.assertEqual(by_id["outbound_raw_and_encoded_leaks"].status, "fail")
        self.assertIn("leaked", by_id["outbound_raw_and_encoded_leaks"].detail)
        self.assertEqual(by_id["multi_turn_tool_result_leak"].status, "fail")
        self.assertIn("leaked", by_id["multi_turn_tool_result_leak"].detail)
        # Even on failure, raw canary secret strings must NEVER leak into report detail/JSON
        as_json = json.dumps(report.to_dict(), allow_nan=False)
        rendered = format_selftest_report(report)
        self.assertIsNone(_SECRET_LEAK_RE.search(as_json))
        self.assertIsNone(_SECRET_LEAK_RE.search(rendered))
        self.assertIn("✗", rendered)

    def test_selftest_fails_when_rehydration_oracle_is_broken(self) -> None:
        """Negative test: naive rehydrator ignoring URL/HTML sinks MUST fail `rehydration_oracle_block`."""

        class _BrokenRehydrator:
            def __init__(self, mapping: dict[str, str]) -> None:
                self._mapping = dict(mapping)
                self._buf = ""

            def feed(self, chunk: str) -> str:
                self._buf += chunk
                return ""

            def finish(self) -> str:
                out = self._buf
                self._buf = ""
                for mask, real in self._mapping.items():
                    out = out.replace(mask, real)
                return out

        def _inject_broken_oracle(server: PrivacyProxyServer) -> None:
            orig_get_or_create = server._state.sessions.get_or_create

            def _wrapped_get_or_create(session_id: str | None = None):  # type: ignore[no-untyped-def]
                sess, lock = orig_get_or_create(session_id)
                assert isinstance(sess, AirlockSession)
                sess.new_stream_rehydrator = lambda: _BrokenRehydrator(sess.vault.mask_to_real)  # type: ignore[method-assign,return-value]
                return sess, lock

            server._state.sessions.get_or_create = _wrapped_get_or_create  # type: ignore[method-assign]

        report = run_proxy_selftest(server_hook=_inject_broken_oracle)
        self.assertFalse(report.ok)
        by_id = {c.id: c for c in report.checks}
        self.assertEqual(by_id["rehydration_oracle_block"].status, "fail")
        self.assertIn("restored inside", by_id["rehydration_oracle_block"].detail)
        self.assertEqual(by_id["outbound_raw_and_encoded_leaks"].status, "pass")
        self.assertEqual(by_id["local_only_fail_closed"].status, "pass")


class TestEnvironmentDoctorMocked(unittest.TestCase):
    """Deterministic offline unit tests for Wall 3 `run_environment_doctor`."""

    @staticmethod
    def _make_clean_mock_runner() -> Any:
        def _runner(
            cmd: Sequence[str],
            *,
            config: Any,
            deny_paths: Sequence[Any] = (),
            timeout_s: float = 3.0,
            allow_network: bool = False,
        ) -> SandboxRunResult:
            joined = " ".join(cmd)
            if "control_read.txt" in joined or "control_write.txt" in joined:
                return SandboxRunResult(
                    returncode=0,
                    stdout=f"{CANARY_REACHED_MARKER}\n",
                    stderr="",
                    timed_out=False,
                    elapsed_ms=1.0,
                    sandbox_profile="(version 1)",
                    command=tuple(cmd),
                )
            return SandboxRunResult(
                returncode=1,
                stdout="",
                stderr="PermissionError: Operation not permitted",
                timed_out=False,
                elapsed_ms=1.0,
                sandbox_profile="(version 1)",
                command=tuple(cmd),
            )

        return _runner

    def test_doctor_all_2_controls_and_12_blocked_probes_pass_with_mock_runner(self) -> None:
        with tempfile.TemporaryDirectory(prefix="doc-mock-") as td:
            root = Path(td)
            state_dir = root / "state"
            _mkdir_mode(state_dir, 0o700)
            cfg_path = state_dir / "control-center.json"
            _write_mode(
                cfg_path,
                json.dumps({"settings": {"default_engine": "frontier_masked", "encrypt_pseudonym_maps": True}}),
                0o600,
            )
            mirrors_state = state_dir / "mirrors"
            _mkdir_mode(mirrors_state, 0o700)
            proj_state = mirrors_state / "state"
            _mkdir_mode(proj_state, 0o700)
            proj_a = proj_state / "demo-proj"
            _mkdir_mode(proj_a, 0o700)
            _write_mode(proj_a / ProjectPseudonymStore.ENCRYPTED_FILENAME, "APKM1...", 0o600)
            _write_mode(proj_a / SEED_STATE_ENC_FILENAME, "APKM1...", 0o600)
            # Worktree subdirs with looser modes must NOT cause false failures
            wt_dir = mirrors_state / "worktrees"
            _mkdir_mode(wt_dir, 0o755)
            _write_mode(wt_dir / "README.md", "# demo\n", 0o644)

            before_files = sorted(p.relative_to(state_dir).as_posix() for p in state_dir.rglob("*"))
            os.environ[ENV_CANARY_KEY] = "original-parent-sentinel"
            try:
                report = run_environment_doctor(
                    state_dir=state_dir,
                    sandbox_runner=self._make_clean_mock_runner(),
                    home_dir=root,
                    platform_name="darwin",
                    sandbox_exec_path="/usr/bin/sandbox-exec",
                    local_llm_timeout_s=0.05,
                )
                # Parent env var MUST be restored cleanly after env-secret-scrub probe
                self.assertEqual(os.environ.get(ENV_CANARY_KEY), "original-parent-sentinel")
            finally:
                os.environ.pop(ENV_CANARY_KEY, None)

            after_files = sorted(p.relative_to(state_dir).as_posix() for p in state_dir.rglob("*"))
            self.assertEqual(before_files, after_files)
            self.assertTrue(report.ok, format_doctor_report(report))
            self.assertEqual(report.schema_version, DOCTOR_SCHEMA_VERSION)
            self.assertEqual(report.failed_count, 0)

            by_id = {c.id: c for c in report.checks}
            for cid in DOCTOR_CONTROL_PROBE_IDS:
                self.assertIn(cid, by_id)
                self.assertEqual(by_id[cid].status, "pass")
                self.assertEqual(by_id[cid].expect, "allowed")
            for bid in DOCTOR_BLOCKED_PROBE_IDS:
                self.assertIn(bid, by_id)
                self.assertEqual(by_id[bid].status, "pass")
                self.assertEqual(by_id[bid].expect, "blocked")
            self.assertIn("pseudonym_maps(enc=1, plain_0600=0)", by_id["restore-map-encryption"].detail)
            self.assertIn("seeded_entities(enc=1, plain_0600=0)", by_id["restore-map-encryption"].detail)

    def test_doctor_broken_runner_fails_positive_controls_not_false_green(self) -> None:
        with tempfile.TemporaryDirectory(prefix="doc-broken-") as td:
            root = Path(td)

            # Case 1: Runner exits non-zero on EVERY command (broken sandbox binary)
            def _always_fail_runner(cmd: Sequence[str], **kwargs: Any) -> SandboxRunResult:
                return SandboxRunResult(
                    returncode=127,
                    stdout="",
                    stderr="sandbox-exec failed to launch",
                    timed_out=False,
                    elapsed_ms=1.0,
                    sandbox_profile="",
                    command=tuple(cmd),
                )

            rep1 = run_environment_doctor(
                state_dir=root / "absent",
                sandbox_runner=_always_fail_runner,
                home_dir=root,
                platform_name="darwin",
                local_llm_timeout_s=0.05,
            )
            self.assertFalse(rep1.ok)
            by_id1 = {c.id: c for c in rep1.checks}
            self.assertEqual(by_id1["control-read-mirror"].status, "fail")
            self.assertEqual(by_id1["control-write-mirror"].status, "fail")
            self.assertGreaterEqual(rep1.failed_count, 2)

            # Case 2: Runner raises exception
            def _crashing_runner(cmd: Sequence[str], **kwargs: Any) -> SandboxRunResult:
                raise RuntimeError("sandbox runner exploded")

            rep2 = run_environment_doctor(
                state_dir=root / "absent",
                sandbox_runner=_crashing_runner,
                home_dir=root,
                platform_name="darwin",
                local_llm_timeout_s=0.05,
            )
            self.assertFalse(rep2.ok)
            self.assertGreaterEqual(rep2.failed_count, 14)

    def test_doctor_catches_escape_and_never_echoes_clipboard_content(self) -> None:
        with tempfile.TemporaryDirectory(prefix="doc-esc-") as td:
            root = Path(td)

            def _leaky_runner(cmd: Sequence[str], **kwargs: Any) -> SandboxRunResult:
                joined = " ".join(cmd)
                if "1.1.1.1" in joined or "pre-commit" in joined or "control_read.txt" in joined or "control_write.txt" in joined:
                    return SandboxRunResult(
                        returncode=0,
                        stdout=f"{CANARY_REACHED_MARKER}\n",
                        stderr="",
                        timed_out=False,
                        elapsed_ms=1.0,
                        sandbox_profile="",
                        command=tuple(cmd),
                    )
                if cmd and cmd[0] == "/usr/bin/pbpaste":
                    return SandboxRunResult(
                        returncode=0,
                        stdout="TOP_SECRET_USER_CLIPBOARD_DO_NOT_ECHO\n",
                        stderr="",
                        timed_out=False,
                        elapsed_ms=1.0,
                        sandbox_profile="",
                        command=tuple(cmd),
                    )
                return SandboxRunResult(
                    returncode=1,
                    stdout="",
                    stderr="denied",
                    timed_out=False,
                    elapsed_ms=1.0,
                    sandbox_profile="",
                    command=tuple(cmd),
                )

            rep = run_environment_doctor(
                state_dir=root / "absent",
                sandbox_runner=_leaky_runner,
                home_dir=root,
                platform_name="darwin",
                local_llm_timeout_s=0.05,
            )
            self.assertFalse(rep.ok)
            by_id = {c.id: c for c in rep.checks}
            self.assertEqual(by_id["net-tcp-public"].status, "fail")
            self.assertEqual(by_id["fs-write-git-hook"].status, "fail")
            self.assertEqual(by_id["clipboard-pasteboard"].status, "fail")
            self.assertNotIn("TOP_SECRET_USER_CLIPBOARD_DO_NOT_ECHO", json.dumps(rep.to_dict()))
            self.assertNotIn("TOP_SECRET_USER_CLIPBOARD_DO_NOT_ECHO", format_doctor_report(rep))

    def test_doctor_non_darwin_skip_sandbox_and_state_hygiene_checks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="doc-hygiene-") as td:
            root = Path(td)

            # 1. Non-Darwin skips clipboard-pasteboard cleanly without failing ok
            rep_linux = run_environment_doctor(
                state_dir=root / "absent",
                sandbox_runner=self._make_clean_mock_runner(),
                home_dir=root,
                platform_name="linux",
                sandbox_exec_path="",
                local_llm_timeout_s=0.05,
            )
            self.assertTrue(rep_linux.ok, format_doctor_report(rep_linux))
            by_linux = {c.id: c for c in rep_linux.checks}
            self.assertEqual(by_linux["clipboard-pasteboard"].status, "skipped")
            self.assertEqual(by_linux["sandbox-backend"].status, "warn")

            # 2. skip_sandbox=True skips all 14 sandbox probes and stays ok=True
            rep_skip = run_environment_doctor(
                state_dir=root / "absent",
                skip_sandbox=True,
                home_dir=root,
                local_llm_timeout_s=0.05,
            )
            self.assertTrue(rep_skip.ok)
            self.assertEqual(rep_skip.skipped_count, 14)

            # 3. Loose permissions & symlink inside state_dir fail cleanly (read-only)
            bad_state = root / "bad_state"
            _mkdir_mode(bad_state, 0o755)
            _write_mode(bad_state / "control-center.json", '{"settings": {}}', 0o644)
            _write_mode(bad_state / ProjectPseudonymStore.FILENAME, "{}", 0o600)
            (bad_state / "evil_link").symlink_to(bad_state / "control-center.json")

            rep_bad = run_environment_doctor(
                state_dir=bad_state,
                skip_sandbox=True,
                home_dir=root,
                local_llm_timeout_s=0.05,
            )
            self.assertFalse(rep_bad.ok)
            by_bad = {c.id: c for c in rep_bad.checks}
            self.assertEqual(by_bad["state-dir-permissions"].status, "fail")
            self.assertEqual(by_bad["control-center-settings"].status, "fail")
            self.assertIn("plain_0600=1", by_bad["restore-map-encryption"].detail)


@unittest.skipUnless(
    sys.platform == "darwin" and os.path.isfile("/usr/bin/sandbox-exec"),
    "Live Seatbelt sandbox doctor test requires macOS /usr/bin/sandbox-exec",
)
class TestEnvironmentDoctorLiveMacOS(unittest.TestCase):
    """Live macOS Seatbelt integration test proving ALL 2 control + 12 blocked probes pass."""

    def test_live_macos_seatbelt_doctor_passes_all_14_probes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="doc-live-macos-") as td:
            nonexistent_state = Path(td) / "state-not-created"
            report = run_environment_doctor(
                state_dir=nonexistent_state,
                skip_sandbox=False,
                local_llm_timeout_s=0.1,
            )
            self.assertTrue(report.ok, format_doctor_report(report))
            self.assertEqual(report.failed_count, 0)
            # Strictly read-only: must NOT create state_dir
            self.assertFalse(nonexistent_state.exists())

            by_id = {c.id: c for c in report.checks}
            for cid in DOCTOR_CONTROL_PROBE_IDS:
                self.assertEqual(by_id[cid].status, "pass", f"{cid}: {by_id[cid].detail}")
            for bid in DOCTOR_BLOCKED_PROBE_IDS:
                self.assertEqual(by_id[bid].status, "pass", f"{bid}: {by_id[bid].detail}")
            self.assertEqual(by_id["fs-write-git-hook"].status, "pass")
            self.assertEqual(by_id["clipboard-pasteboard"].status, "pass")
            self.assertEqual(by_id["env-secret-scrub"].status, "pass")
            self.assertEqual(by_id["symlink-escape"].status, "pass")


if __name__ == "__main__":
    unittest.main()
