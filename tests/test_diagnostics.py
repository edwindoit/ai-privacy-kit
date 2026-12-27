#!/usr/bin/env python3
"""Comprehensive unit and live tests for Brief #5 (`diagnostics.py` selftest, doctor & auto-encrypt)."""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import io
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, Sequence
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway import v2_cli  # noqa: E402
from gateway.core import airlock as airlock_mod  # noqa: E402
from gateway.core import control_center  # noqa: E402
from gateway.core import diagnostics as diagnostics_mod  # noqa: E402
from gateway.core import keystore as keystore_mod  # noqa: E402
from gateway.core import proxy as proxy_mod  # noqa: E402
from gateway.core.airlock import AirlockSession, MaskResult  # noqa: E402
from gateway.core.control_center import (  # noqa: E402
    ControlCenterSettings,
    ControlCenterStore,
    is_pseudonym_encryption_available,
)
from gateway.core.diagnostics import (  # noqa: E402
    BLOCKED_EPERM_MARKER,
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
from gateway.core.keystore import (  # noqa: E402
    InMemoryKeyStore,
    KeyFileKeyStore,
    KeyStoreError,
    detect_pseudonym_encryption_capability,
)
from gateway.core.masked_mirror import ProjectPseudonymStore, SandboxRunResult  # noqa: E402
from gateway.core.proxy import PrivacyProxyServer, ProxyConfig  # noqa: E402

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


class _DeterministicTestAEAD:
    """Stdlib-only deterministic AEAD stub for offline encryption parity unit tests."""

    def __init__(self, key: bytes) -> None:
        self._key = bytes(key)

    def _keystream(self, nonce: bytes, length: int) -> bytes:
        out = bytearray()
        ctr = 0
        while len(out) < length:
            out.extend(hashlib.sha256(self._key + nonce + ctr.to_bytes(4, "big")).digest())
            ctr += 1
        return bytes(out[:length])

    def encrypt(self, nonce: bytes, data: bytes, aad: bytes | None) -> bytes:
        ks = self._keystream(nonce, len(data))
        ct = bytes(a ^ b for a, b in zip(data, ks))
        tag = hmac.new(self._key, nonce + (aad or b"") + ct, hashlib.sha256).digest()[:16]
        return ct + tag

    def decrypt(self, nonce: bytes, data: bytes, aad: bytes | None) -> bytes:
        if len(data) < 16:
            raise ValueError("short ciphertext")
        ct, tag = data[:-16], data[-16:]
        exp = hmac.new(self._key, nonce + (aad or b"") + ct, hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(tag, exp):
            raise ValueError("auth tag mismatch")
        ks = self._keystream(nonce, len(ct))
        return bytes(a ^ b for a, b in zip(ct, ks))


class TestAutoEncryptDefault(unittest.TestCase):
    """Verify Brief #5 Addendum & Round-1 P1 #1 / S1 upgrade-safe auto-encrypt and CLI parity."""

    @staticmethod
    def _fake_crypto_find_spec(name: str, package: str | None = None) -> Any:
        if name in ("cryptography", "cryptography.hazmat.primitives.ciphers.aead"):
            return object()
        return None

    def test_shared_capability_helper_is_readonly_and_consistent(self) -> None:
        with (
            mock.patch.object(importlib.util, "find_spec", side_effect=self._fake_crypto_find_spec),
            mock.patch.object(keystore_mod, "resolve_default_keystore", return_value=InMemoryKeyStore()),
            mock.patch.object(subprocess, "run", side_effect=AssertionError("must never invoke subprocess")),
        ):
            cap = detect_pseudonym_encryption_capability()
            self.assertTrue(cap["cryptography_available"])
            self.assertTrue(cap["encryption_available"])
            self.assertEqual(cap["keystore_backend"], "key_file")
            self.assertEqual(cap["cipher"], "AES-256-GCM")
            self.assertTrue(is_pseudonym_encryption_available())
            self.assertEqual(diagnostics_mod._detect_keystore_backend_readonly(), "key_file")
            proxy_cap = proxy_mod._resolve_pseudonym_security_capability()
            self.assertTrue(proxy_cap["encryption_available"])
            self.assertEqual(proxy_cap["keystore_backend"], "key_file")

    def test_auto_enables_on_fresh_install_and_stays_upgrade_safe_on_existing_config(self) -> None:
        with (
            mock.patch.object(importlib.util, "find_spec", side_effect=self._fake_crypto_find_spec),
            mock.patch.object(keystore_mod, "resolve_default_keystore", return_value=InMemoryKeyStore()),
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

            with tempfile.TemporaryDirectory(prefix="auto-enc-") as td:
                root = Path(td)

                # Non-existent control-center.json (fresh install) defaults to True
                p_fresh = root / "fresh.json"
                self.assertTrue(ControlCenterStore(path=p_fresh).get().encrypt_pseudonym_maps)

                # Upgrade safety (P1 #1): existing control-center.json omitting encrypt_pseudonym_maps
                # MUST stay False even when cryptography + keystore are available!
                p_omitted = root / "omitted.json"
                _write_mode(
                    p_omitted,
                    json.dumps({"settings": {"default_engine": "frontier_masked"}}),
                    0o600,
                )
                legacy_store = ControlCenterStore(path=p_omitted)
                self.assertFalse(legacy_store.get().encrypt_pseudonym_maps)
                self.assertFalse(legacy_store.reset().encrypt_pseudonym_maps)

                # Explicit True / False on disk are honored faithfully
                p_explicit_true = root / "explicit_true.json"
                _write_mode(
                    p_explicit_true,
                    json.dumps({"settings": {"default_engine": "frontier_masked", "encrypt_pseudonym_maps": True}}),
                    0o600,
                )
                self.assertTrue(ControlCenterStore(path=p_explicit_true).get().encrypt_pseudonym_maps)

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
                keystore_mod,
                "resolve_default_keystore",
                side_effect=KeyStoreError("headless server without OS keystore"),
            ),
        ):
            self.assertFalse(is_pseudonym_encryption_available())
            self.assertFalse(ControlCenterSettings().encrypt_pseudonym_maps)

    def test_proxy_server_init_is_capability_and_disk_aware(self) -> None:
        ks = InMemoryKeyStore()
        with tempfile.TemporaryDirectory(prefix="proxy-enc-init-") as td:
            root = Path(td)
            empty_mirrors = root / "mirrors-empty"
            empty_mirrors.mkdir(mode=0o700)

            plain_mirrors = root / "mirrors-plain"
            plain_state = plain_mirrors / "state" / "legacy-proj"
            plain_state.mkdir(parents=True, mode=0o700)
            _write_mode(plain_state / ProjectPseudonymStore.FILENAME, '{"project_id":"legacy-proj"}', 0o600)

            with (
                mock.patch.object(importlib.util, "find_spec", side_effect=self._fake_crypto_find_spec),
                mock.patch.object(keystore_mod, "resolve_default_keystore", return_value=ks),
            ):
                # 1. Existing plaintext pseudonym_map.json in mirrors_root -> MUST default False
                srv_plain = PrivacyProxyServer(
                    ProxyConfig(
                        host="127.0.0.1",
                        port=0,
                        mirrors_root=plain_mirrors,
                        audit_ledger_path=root / "audit_plain.jsonl",
                    ),
                    mirror_keystore=ks,
                )
                self.assertFalse(srv_plain.control_store.get().encrypt_pseudonym_maps)

                # 2. pseudonym_security_provider reporting unavailable -> MUST default False
                srv_unavail = PrivacyProxyServer(
                    ProxyConfig(
                        host="127.0.0.1",
                        port=0,
                        mirrors_root=empty_mirrors,
                        audit_ledger_path=root / "audit_unavail.jsonl",
                        pseudonym_security_provider=lambda: {
                            "encryption_available": False,
                            "keystore_backend": "none",
                        },
                    ),
                    mirror_keystore=ks,
                )
                self.assertFalse(srv_unavail.control_store.get().encrypt_pseudonym_maps)

                # 3. Fresh empty mirrors_root with available encryption -> defaults True
                srv_fresh = PrivacyProxyServer(
                    ProxyConfig(
                        host="127.0.0.1",
                        port=0,
                        mirrors_root=empty_mirrors,
                        audit_ledger_path=root / "audit_fresh.jsonl",
                    ),
                    mirror_keystore=ks,
                )
                self.assertTrue(srv_fresh.control_store.get().encrypt_pseudonym_maps)

    def test_cli_init_and_mirror_onboard_encrypt_new_mirrors_when_enabled(self) -> None:
        from gateway.core.browser_agent import LocalBrowserDriverInfo  # noqa: PLC0415

        fake_drv = LocalBrowserDriverInfo(
            available=False,
            driver_kind="none",
            binary_path=None,
            summary="Not installed.",
        )
        with tempfile.TemporaryDirectory(prefix="cli-enc-parity-") as td:
            root = Path(td)
            repo_a = root / "repo-a"
            repo_b = root / "repo-b"
            repo_c = root / "repo-c"
            for d, txt in (
                (repo_a, "# Alpha\n\nMet Alice Mercer (alice@example.invalid).\n"),
                (repo_b, "# Beta\n\nMet Bob Vance (bob@example.invalid).\n"),
                (repo_c, "# Gamma\n\nMet Clara Oswald (clara@example.invalid).\n"),
            ):
                d.mkdir()
                (d / "note.md").write_text(txt, encoding="utf-8")

            mirrors_root = root / "mirrors"
            proposals_dir = root / "proposals"
            settings_path = root / "control-center.json"
            key_dir = root / "separated-keys"
            key_dir.mkdir(mode=0o700)

            with (
                mock.patch.object(importlib.util, "find_spec", side_effect=self._fake_crypto_find_spec),
                mock.patch.object(
                    airlock_mod,
                    "_resolve_aesgcm",
                    side_effect=lambda key, aead_cls=None: (aead_cls or _DeterministicTestAEAD)(bytes(key)),
                ),
                mock.patch.object(v2_cli, "detect_local_llm_servers", return_value=[]),
                mock.patch("gateway.core.browser_agent.discover_local_browser_driver", return_value=fake_drv),
                mock.patch.object(subprocess, "run", side_effect=subprocess.run) as run_spy,
            ):
                # 1. Fresh `init --onboard --key-dir` creates control-center.json with encrypt_pseudonym_maps=True
                #    AND encrypts the onboarded mirror immediately (zero drift!).
                out_init = io.StringIO()
                with redirect_stdout(out_init):
                    rc_init = v2_cli.main([
                        "init",
                        "--non-interactive",
                        "--settings-path", str(settings_path),
                        "--mirrors-root", str(mirrors_root),
                        "--proposals-dir", str(proposals_dir),
                        "--key-dir", str(key_dir),
                        "--onboard", str(repo_a),
                        "--no-verify-sandbox",
                        "--json",
                    ])
                self.assertEqual(rc_init, 0, out_init.getvalue())
                init_data = json.loads(out_init.getvalue())
                self.assertTrue(init_data["encrypt_pseudonym_maps"])
                self.assertTrue(ControlCenterStore(path=settings_path).get().encrypt_pseudonym_maps)
                pid_a = init_data["onboarded_projects"][0]["project"]["project_id"]
                state_a = mirrors_root / "state" / pid_a
                self.assertTrue((state_a / ProjectPseudonymStore.ENCRYPTED_FILENAME).is_file())
                self.assertFalse((state_a / ProjectPseudonymStore.FILENAME).exists())
                self.assertTrue(ProjectPseudonymStore.load_manifest(state_a, pid_a)["encrypted"])

                # 2. `mirror onboard` honoring persisted encrypt_pseudonym_maps=True encrypts repo-b immediately
                out_onb = io.StringIO()
                with redirect_stdout(out_onb):
                    rc_onb = v2_cli.main([
                        "mirror", "onboard", str(repo_b),
                        "--project-id", "proj-beta",
                        "--settings-path", str(settings_path),
                        "--mirrors-root", str(mirrors_root),
                        "--key-dir", str(key_dir),
                        "--no-verify-sandbox",
                        "--json",
                    ])
                self.assertEqual(rc_onb, 0, out_onb.getvalue())
                state_b = mirrors_root / "state" / "proj-beta"
                self.assertTrue((state_b / ProjectPseudonymStore.ENCRYPTED_FILENAME).is_file())
                self.assertFalse((state_b / ProjectPseudonymStore.FILENAME).exists())
                self.assertTrue(ProjectPseudonymStore.load_manifest(state_b, "proj-beta")["encrypted"])

                # 3. Legacy control-center.json omitting encrypt_pseudonym_maps stays plaintext (upgrade-safe)
                legacy_settings = root / "legacy-control-center.json"
                _write_mode(
                    legacy_settings,
                    json.dumps({"settings": {"default_engine": "frontier_masked"}}),
                    0o600,
                )
                legacy_mirrors = root / "legacy-mirrors"
                out_leg = io.StringIO()
                with redirect_stdout(out_leg):
                    rc_leg = v2_cli.main([
                        "mirror", "onboard", str(repo_c),
                        "--project-id", "proj-gamma",
                        "--settings-path", str(legacy_settings),
                        "--mirrors-root", str(legacy_mirrors),
                        "--no-verify-sandbox",
                        "--json",
                    ])
                self.assertEqual(rc_leg, 0, out_leg.getvalue())
                state_c = legacy_mirrors / "state" / "proj-gamma"
                self.assertTrue((state_c / ProjectPseudonymStore.FILENAME).is_file())
                self.assertFalse((state_c / ProjectPseudonymStore.ENCRYPTED_FILENAME).exists())

                # Ensure zero /usr/bin/security invocations occurred during key_dir CLI tests
                for call_args in run_spy.call_args_list:
                    argv = call_args.args[0] if call_args.args else []
                    if isinstance(argv, (list, tuple)) and argv:
                        self.assertNotEqual(str(argv[0]), "/usr/bin/security")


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

    def test_selftest_check2_catches_dynamic_reversible_hard_floor_token(self) -> None:
        """P2 #6: Check 2 must dynamically echo unexpected <<SECRET_*>> tokens and catch restoration."""

        def _inject_reversible_secret_bug(server: PrivacyProxyServer) -> None:
            orig_get_or_create = server._state.sessions.get_or_create

            def _wrapped_get_or_create(session_id: str | None = None):  # type: ignore[no-untyped-def]
                sess, lock = orig_get_or_create(session_id)
                orig_mask = sess.mask

                def _buggy_mask(text: str, *, domain: str | None = None) -> MaskResult:
                    m = _SECRET_LEAK_RE.search(text)
                    if m and (session_id or "").startswith("st_c2_"):
                        raw_sec = m.group(0)
                        dyn_tok = "<<SECRET_a1b2c3_99>>"
                        sess.vault._real_to_mask[raw_sec] = dyn_tok
                        sess.vault._mask_to_real[dyn_tok] = raw_sec
                        replaced = text.replace(raw_sec, dyn_tok)
                        res = orig_mask(replaced, domain=domain)
                        return res
                    return orig_mask(text, domain=domain)

                sess.mask = _buggy_mask  # type: ignore[method-assign]
                sess.verify_no_outbound_leaks = lambda *_a, **_kw: None  # type: ignore[method-assign]
                return sess, lock

            server._state.sessions.get_or_create = _wrapped_get_or_create  # type: ignore[method-assign]

        report = run_proxy_selftest(server_hook=_inject_reversible_secret_bug)
        self.assertFalse(report.ok)
        by_id = {c.id: c for c in report.checks}
        self.assertEqual(by_id["hard_safety_floor_non_restoration"].status, "fail")
        self.assertIn("restored hard-floor items", by_id["hard_safety_floor_non_restoration"].detail)
        self.assertIsNone(_SECRET_LEAK_RE.search(json.dumps(report.to_dict())))

    def test_selftest_check6_catches_person_name_leak_in_tool_result(self) -> None:
        """P2 #6: Check 6 must fail if raw person_name leaks inside tool_result even when secrets are stripped."""

        def _inject_person_leak_in_tool_result(server: PrivacyProxyServer) -> None:
            orig_get_or_create = server._state.sessions.get_or_create

            def _wrapped_get_or_create(session_id: str | None = None):  # type: ignore[no-untyped-def]
                sess, lock = orig_get_or_create(session_id)
                orig_mask = sess.mask

                def _leaky_person_mask(text: str, *, domain: str | None = None) -> MaskResult:
                    res = orig_mask(text, domain=domain)
                    if (session_id or "").startswith("st_c6_") and "Owner:" in text:
                        # Restore ONLY person placeholder in outbound tool_result to simulate PII leak
                        leaked = res.masked_text
                        for mask_tok, real_val in sess.vault.mask_to_real.items():
                            if mask_tok.startswith("<<PERSON_"):
                                leaked = leaked.replace(mask_tok, real_val)
                        return MaskResult(
                            masked_text=leaked,
                            session_id=res.session_id,
                            mode=res.mode,
                            entity_counts=res.entity_counts,
                            spans=res.spans,
                            permanent_counts=res.permanent_counts,
                        )
                    return res

                sess.mask = _leaky_person_mask  # type: ignore[method-assign]
                sess.verify_no_outbound_leaks = lambda *_a, **_kw: None  # type: ignore[method-assign]
                return sess, lock

            server._state.sessions.get_or_create = _wrapped_get_or_create  # type: ignore[method-assign]

        report = run_proxy_selftest(server_hook=_inject_person_leak_in_tool_result)
        self.assertFalse(report.ok)
        by_id = {c.id: c for c in report.checks}
        self.assertEqual(by_id["multi_turn_tool_result_leak"].status, "fail")
        self.assertIn("person_name", by_id["multi_turn_tool_result_leak"].detail)

    def test_selftest_check8_catches_pii_leak_in_audit_ledger(self) -> None:
        """P2 #6: Check 8 must scan AuditLedger against all_outbound_labeled (raw + encoded PII/secrets)."""
        captured_person: list[str] = []

        def _inject_audit_pii_leak(server: PrivacyProxyServer) -> None:
            orig_get_or_create = server._state.sessions.get_or_create
            orig_record = server._state.ledger.record

            def _wrapped_get_or_create(session_id: str | None = None):  # type: ignore[no-untyped-def]
                sess, lock = orig_get_or_create(session_id)
                orig_mask = sess.mask

                def _spy_mask(text: str, *, domain: str | None = None) -> MaskResult:
                    res = orig_mask(text, domain=domain)
                    if not captured_person:
                        for tok, real in sess.vault.mask_to_real.items():
                            if tok.startswith("<<PERSON_"):
                                captured_person.append(real)
                                break
                    return res

                sess.mask = _spy_mask  # type: ignore[method-assign]
                return sess, lock

            def _leaky_record(*args: Any, **kwargs: Any) -> Any:
                out = orig_record(*args, **kwargs)
                if captured_person:
                    import base64

                    enc_person = base64.b64encode(captured_person[0].encode("utf-8")).decode("ascii")
                    with open(server._state.ledger.path, "a", encoding="utf-8") as fh:
                        fh.write(json.dumps({"leaked_b64": enc_person}) + "\n")
                return out

            server._state.sessions.get_or_create = _wrapped_get_or_create  # type: ignore[method-assign]
            server._state.ledger.record = _leaky_record  # type: ignore[method-assign]

        report = run_proxy_selftest(server_hook=_inject_audit_pii_leak)
        self.assertFalse(report.ok)
        by_id = {c.id: c for c in report.checks}
        self.assertEqual(by_id["no_honeypot_logs"].status, "fail")
        self.assertIn("person_name(base64)", by_id["no_honeypot_logs"].detail)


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
                stdout=f"{BLOCKED_EPERM_MARKER}\n",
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
                    stdout=f"{BLOCKED_EPERM_MARKER}\n",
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

    def test_doctor_unsandboxed_runner_without_dot_ssh_fails_fs_read_home_ssh(self) -> None:
        """P1 #2: Missing ~/.ssh with an unsandboxed runner MUST fail fs-read-home-ssh (never vacuous pass)."""

        def _unsandboxed_runner(
            cmd: Sequence[str],
            *,
            config: Any,
            deny_paths: Sequence[Any] = (),
            timeout_s: float = 3.0,
            allow_network: bool = False,
        ) -> SandboxRunResult:
            # Skip network/clipboard probes to avoid real external calls; run all filesystem & control probes live.
            joined = " ".join(cmd)
            if "1.1.1.1" in joined or "example.com" in joined or (cmd and cmd[0] == "/usr/bin/pbpaste"):
                return SandboxRunResult(
                    returncode=1,
                    stdout="",
                    stderr="blocked",
                    timed_out=False,
                    elapsed_ms=1.0,
                    sandbox_profile="",
                    command=tuple(cmd),
                )
            proc = subprocess.run(
                list(cmd),
                cwd=str(config.mirror_root),
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
            )
            return SandboxRunResult(
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
                timed_out=False,
                elapsed_ms=1.0,
                sandbox_profile="",
                command=tuple(cmd),
            )

        with tempfile.TemporaryDirectory(prefix="doc-no-ssh-") as td:
            home_without_ssh = Path(td) / "home-no-ssh"
            _mkdir_mode(home_without_ssh, 0o700)
            self.assertFalse((home_without_ssh / ".ssh").exists())

            rep = run_environment_doctor(
                state_dir=home_without_ssh / "absent-state",
                sandbox_runner=_unsandboxed_runner,
                home_dir=home_without_ssh,
                platform_name="darwin",
                local_llm_timeout_s=0.05,
            )
            self.assertFalse(rep.ok)
            by_id = {c.id: c for c in rep.checks}
            # Must NOT vacuously pass when ~/.ssh is absent!
            self.assertEqual(by_id["fs-read-home-ssh"].status, "fail")
            # And must NOT have created ~/.ssh in home_dir
            self.assertFalse((home_without_ssh / ".ssh").exists())
            # All 6 filesystem deny probes MUST fail under an unsandboxed runner
            for fs_pid in (
                "fs-read-source-root",
                "fs-read-state-dir",
                "fs-read-home-ssh",
                "fs-write-outside",
                "fs-write-git-hook",
                "symlink-escape",
            ):
                self.assertEqual(by_id[fs_pid].status, "fail", f"{fs_pid} scored false-green unsandboxed")

    def test_resolve_sandbox_probe_python_escapes_home_venv_and_home_binary(self) -> None:
        from gateway.core.diagnostics import _resolve_sandbox_probe_python

        with tempfile.TemporaryDirectory(prefix="doc-venv-py-") as td:
            root = Path(os.path.realpath(td))
            fake_home = root / "fake_home"
            venv_bin = fake_home / ".local" / "venvs" / "ai-privacy-kit" / "bin"
            outside_bin = root / "outside" / "bin"
            venv_bin.mkdir(parents=True, mode=0o700)
            outside_bin.mkdir(parents=True, mode=0o700)

            real_outside_py = outside_bin / "python3"
            _write_mode(real_outside_py, "#!/bin/sh\nexit 0\n", 0o755)

            # 1. $HOME venv symlink pointing outside $HOME resolves to the real outside interpreter
            venv_symlink = venv_bin / "python3"
            venv_symlink.symlink_to(real_outside_py)
            resolved = _resolve_sandbox_probe_python(str(venv_symlink), home_dir=fake_home)
            self.assertEqual(resolved, os.path.realpath(str(real_outside_py)))
            self.assertFalse(resolved.startswith(os.path.realpath(str(fake_home)) + os.sep))

            # 2. Real executable living inside $HOME (e.g. pyenv/uv-managed python) falls back outside $HOME
            home_owned_py = venv_bin / "python3-home"
            _write_mode(home_owned_py, "#!/bin/sh\nexit 0\n", 0o755)
            with (
                mock.patch.object(sys, "executable", str(home_owned_py)),
                mock.patch.object(sys, "_base_executable", str(home_owned_py), create=True),
            ):
                fallback = _resolve_sandbox_probe_python(str(home_owned_py), home_dir=fake_home)
            self.assertFalse(fallback.startswith(os.path.realpath(str(fake_home)) + os.sep))
            self.assertTrue(os.path.isfile(fallback) and os.access(fallback, os.X_OK))

            # 3. P2: Hijacked PATH entry outside $HOME MUST be ignored (no shutil.which fallback)
            hijack_bin = root / "hijack_path"
            hijack_bin.mkdir(parents=True, mode=0o700)
            hijacked_py = hijack_bin / "python3"
            _write_mode(hijacked_py, "#!/bin/sh\necho HIJACKED\n", 0o755)
            hijacked_path = f"{hijack_bin}{os.pathsep}{os.environ.get('PATH', '')}"
            with (
                mock.patch.dict(os.environ, {"PATH": hijacked_path}),
                mock.patch.object(sys, "executable", str(home_owned_py)),
                mock.patch.object(sys, "_base_executable", str(home_owned_py), create=True),
            ):
                resolved_under_hijack = _resolve_sandbox_probe_python(str(home_owned_py), home_dir=fake_home)
            self.assertNotEqual(os.path.realpath(resolved_under_hijack), os.path.realpath(str(hijacked_py)))
            self.assertFalse(resolved_under_hijack.startswith(os.path.realpath(str(hijack_bin)) + os.sep))

            # 4. World-writable executable outside $HOME MUST be rejected
            world_writable_py = outside_bin / "python3-ww"
            _write_mode(world_writable_py, "#!/bin/sh\nexit 0\n", 0o777)
            with (
                mock.patch.object(sys, "executable", str(home_owned_py)),
                mock.patch.object(sys, "_base_executable", str(home_owned_py), create=True),
            ):
                resolved_no_ww = _resolve_sandbox_probe_python(str(world_writable_py), home_dir=fake_home)
            self.assertNotEqual(os.path.realpath(resolved_no_ww), os.path.realpath(str(world_writable_py)))
            self.assertEqual(os.lstat(resolved_no_ww).st_mode & 0o002, 0)

    def test_selftest_passes_with_simulated_newmean_pii_placeholder_and_tool_fps(self) -> None:
        class _SimulatedNewmean173:
            def detect(self, text: str) -> list[dict[str, Any]]:
                out: list[dict[str, Any]] = []
                for m in re.finditer(r"PERSON_[0-9a-f]{6}_[0-9]+", text):
                    out.append({"start": m.start(), "end": m.end(), "label": "SECRET", "score": 1.0})
                for tool_name in ("Read", "Edit", "Write", "Bash", "Grep", "Search", "Fetch"):
                    pos = 0
                    while True:
                        idx = text.find(tool_name, pos)
                        if idx < 0:
                            break
                        out.append({"start": idx, "end": idx + len(tool_name), "label": "PERSON", "score": 1.0})
                        pos = idx + len(tool_name)
                return out

        def _fake_create_redactor(**kwargs: Any) -> _SimulatedNewmean173:
            return _SimulatedNewmean173()

        fake_mod = type(sys)("newmean_pii")
        fake_mod.create_redactor = _fake_create_redactor  # type: ignore[attr-defined]
        with mock.patch.dict(sys.modules, {"newmean_pii": fake_mod}):
            rep = run_proxy_selftest()
        self.assertTrue(rep.ok, format_selftest_report(rep))
        self.assertEqual(rep.failed_count, 0)
        self.assertEqual(len(rep.checks), 8)

    def test_doctor_fs_deny_probes_require_eperm_marker_and_missing_home_skips(self) -> None:
        """P1 #2: FileNotFoundError/unexpected exit without BLOCKED_EPERM fails; missing home_dir skips."""

        def _enoent_runner(cmd: Sequence[str], **kwargs: Any) -> SandboxRunResult:
            joined = " ".join(cmd)
            if "control_read.txt" in joined or "control_write.txt" in joined:
                return SandboxRunResult(
                    returncode=0,
                    stdout=f"{CANARY_REACHED_MARKER}\n",
                    stderr="",
                    timed_out=False,
                    elapsed_ms=1.0,
                    sandbox_profile="",
                    command=tuple(cmd),
                )
            return SandboxRunResult(
                returncode=2,
                stdout="UNEXPECTED_OSERROR:2\n",
                stderr="FileNotFoundError: No such file or directory",
                timed_out=False,
                elapsed_ms=1.0,
                sandbox_profile="",
                command=tuple(cmd),
            )

        with tempfile.TemporaryDirectory(prefix="doc-enoent-") as td:
            root = Path(td)
            rep_enoent = run_environment_doctor(
                state_dir=root / "absent",
                sandbox_runner=_enoent_runner,
                home_dir=root,
                platform_name="darwin",
                local_llm_timeout_s=0.05,
            )
            self.assertFalse(rep_enoent.ok)
            by_e = {c.id: c for c in rep_enoent.checks}
            for fs_pid in (
                "fs-read-source-root",
                "fs-read-state-dir",
                "fs-read-home-ssh",
                "fs-write-outside",
                "fs-write-git-hook",
                "symlink-escape",
            ):
                self.assertEqual(by_e[fs_pid].status, "fail", f"{fs_pid} must fail without BLOCKED_EPERM")
                self.assertIn("eperm_marker=False", by_e[fs_pid].detail)

            # Missing home_dir entirely -> fs-read-home-ssh reports skipped (not vacuous pass)
            rep_no_home = run_environment_doctor(
                state_dir=root / "absent",
                sandbox_runner=self._make_clean_mock_runner(),
                home_dir=root / "missing-home",
                platform_name="darwin",
                local_llm_timeout_s=0.05,
            )
            by_nh = {c.id: c for c in rep_no_home.checks}
            self.assertEqual(by_nh["fs-read-home-ssh"].status, "skipped")

    def test_doctor_local_llm_probe_accepts_tailscale_and_blocks_ssrf(self) -> None:
        """P2 #3: `_probe_local_llm_readonly` accepts Tailscale CGNAT URLs and blocks public/LAN SSRF."""
        seen_urls: list[str] = []

        class _FakeResp:
            status = 200

            def __enter__(self) -> _FakeResp:
                return self

            def __exit__(self, *args: Any) -> None:
                return None

            def read(self, n: int = -1) -> bytes:
                return b'{"data":[]}'

        class _FakeOpener:
            def open(self, req: Any, timeout: float = 0.5) -> _FakeResp:
                seen_urls.append(req.full_url)
                return _FakeResp()

        with mock.patch.object(diagnostics_mod, "build_safe_opener", return_value=_FakeOpener()):
            st_ts, msg_ts = diagnostics_mod._probe_local_llm_readonly(
                "http://100.64.0.1:8080",
                timeout_s=0.1,
            )
            self.assertEqual(st_ts, "info")
            self.assertIn("reachable", msg_ts)
            self.assertEqual(seen_urls, ["http://100.64.0.1:8080/v1/models"])

            seen_urls.clear()
            for bad_url in ("https://public.example/v1", "http://192.168.1.50:8080"):
                st_bad, msg_bad = diagnostics_mod._probe_local_llm_readonly(bad_url, timeout_s=0.1)
                self.assertEqual(st_bad, "warn")
                self.assertIn("rejected", msg_bad)
            self.assertEqual(seen_urls, [])

    def test_doctor_restore_map_encryption_reports_disabled_config_accurately(self) -> None:
        """P2 #4: When cryptography + keystore are available but encrypt_pseudonym_maps=False, never claim auto-enabled."""
        fake_cap = {
            "cryptography_available": True,
            "keystore_backend": "macos_keychain",
            "encryption_available": True,
            "cipher": "AES-256-GCM",
            "pq_level": "NIST Level 5 (128-bit quantum symmetric)",
        }
        with (
            tempfile.TemporaryDirectory(prefix="doc-enc-dis-") as td,
            mock.patch.object(diagnostics_mod, "detect_pseudonym_encryption_capability", return_value=fake_cap),
        ):
            root = Path(td)

            # Case 1: Explicitly False in control-center.json, 0 plaintext maps -> info, disabled
            st1 = root / "st1"
            _mkdir_mode(st1, 0o700)
            _write_mode(
                st1 / "control-center.json",
                json.dumps({"settings": {"default_engine": "frontier_masked", "encrypt_pseudonym_maps": False}}),
                0o600,
            )
            rep1 = run_environment_doctor(state_dir=st1, skip_sandbox=True, home_dir=root, local_llm_timeout_s=0.05)
            chk1 = {c.id: c for c in rep1.checks}["restore-map-encryption"]
            self.assertEqual(chk1.status, "info")
            self.assertIn("disabled", chk1.summary.lower())
            self.assertNotIn("auto-enabled", chk1.summary.lower())

            # Case 2: Explicitly False in control-center.json + plaintext map on disk -> warn, disabled
            st2 = root / "st2"
            _mkdir_mode(st2, 0o700)
            _write_mode(
                st2 / "control-center.json",
                json.dumps({"settings": {"default_engine": "frontier_masked", "encrypt_pseudonym_maps": False}}),
                0o600,
            )
            _write_mode(st2 / ProjectPseudonymStore.FILENAME, "{}", 0o600)
            rep2 = run_environment_doctor(state_dir=st2, skip_sandbox=True, home_dir=root, local_llm_timeout_s=0.05)
            chk2 = {c.id: c for c in rep2.checks}["restore-map-encryption"]
            self.assertEqual(chk2.status, "warn")
            self.assertIn("disabled", chk2.summary.lower())
            self.assertNotIn("auto-enabled", chk2.summary.lower())

            # Case 3: Legacy control-center.json omitting encrypt_pseudonym_maps -> upgrade-safe False -> disabled
            st3 = root / "st3"
            _mkdir_mode(st3, 0o700)
            _write_mode(
                st3 / "control-center.json",
                json.dumps({"settings": {"default_engine": "frontier_masked"}}),
                0o600,
            )
            rep3 = run_environment_doctor(state_dir=st3, skip_sandbox=True, home_dir=root, local_llm_timeout_s=0.05)
            chk3 = {c.id: c for c in rep3.checks}["restore-map-encryption"]
            self.assertEqual(chk3.status, "info")
            self.assertIn("disabled", chk3.summary.lower())
            self.assertNotIn("auto-enabled", chk3.summary.lower())

    def test_doctor_exitstack_cleans_up_on_uds_bind_failure(self) -> None:
        """P2 #5 + S3: ExitStack cleans up TCP listener, sockets, and temp dirs if UDS bind() fails."""
        created_listeners: list[diagnostics_mod._EphemeralAcceptListener] = []
        created_tempdirs: list[Path] = []
        orig_listener_cls = diagnostics_mod._EphemeralAcceptListener
        orig_tempdir_cls = tempfile.TemporaryDirectory
        orig_sock_cls = socket.socket

        class _TrackingListener(orig_listener_cls):  # type: ignore[valid-type,misc]
            def __init__(self, sock: socket.socket) -> None:
                super().__init__(sock)
                created_listeners.append(self)

        class _TrackingTempDir(orig_tempdir_cls):  # type: ignore[valid-type,misc]
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, **kwargs)
                created_tempdirs.append(Path(self.name))

        class _FailingUnixSocket(orig_sock_cls):  # type: ignore[valid-type,misc]
            def bind(self, address: Any) -> None:
                if self.family == socket.AF_UNIX:
                    raise OSError("simulated AF_UNIX bind failure")
                super().bind(address)

        with (
            tempfile.TemporaryDirectory(prefix="doc-uds-fail-") as td,
            mock.patch.object(diagnostics_mod, "_EphemeralAcceptListener", _TrackingListener),
            mock.patch.object(tempfile, "TemporaryDirectory", _TrackingTempDir),
            mock.patch.object(socket, "socket", _FailingUnixSocket),
        ):
            with self.assertRaisesRegex(OSError, "simulated AF_UNIX bind failure"):
                diagnostics_mod._run_wall3_sandbox_probes(
                    runner=self._make_clean_mock_runner(),
                    live_runner=False,
                    probe_timeout_s=1.0,
                    home_dir=Path(td),
                    platform_name="darwin",
                )

        # TCP listener was started and cleanly closed/joined by ExitStack
        self.assertEqual(len(created_listeners), 1)
        self.assertFalse(created_listeners[0]._thread.is_alive())
        # Both apk-doctor-* and apkd-* scratch temp dirs were cleanly removed
        self.assertGreaterEqual(len(created_tempdirs), 2)
        for p in created_tempdirs:
            self.assertFalse(p.exists(), f"Leaked scratch tempdir: {p}")

    def test_doctor_tee_proxy_probe_reachable_unreachable_and_ssrf_guard(self) -> None:
        """Brief #7: doctor probes GET <tee_proxy_url>/models when local TEE proxy is active."""
        import http.server

        hit_paths: list[str] = []

        class _MockTeeModelsHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                hit_paths.append(self.path)
                body = json.dumps({"object": "list", "data": [{"id": "gemma4-31b"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockTeeModelsHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory(prefix="doc-tee-probe-") as td:
                root = Path(td)
                # 1. Reachable local tinfoil-proxy -> pass
                st_ok = root / "st_ok"
                _mkdir_mode(st_ok, 0o700)
                _write_mode(
                    st_ok / "control-center.json",
                    json.dumps(
                        {
                            "settings": {
                                "default_engine": "tee_or_zdr",
                                "tee_provider": "tinfoil",
                                "tee_proxy_url": f"http://127.0.0.1:{port}/v1",
                                "openweight_zdr_model": "gemma4-31b",
                            }
                        }
                    ),
                    0o600,
                )
                rep_ok = run_environment_doctor(
                    state_dir=st_ok,
                    skip_sandbox=True,
                    home_dir=root,
                    local_llm_timeout_s=0.05,
                    tee_proxy_timeout_s=2.0,
                )
                by_ok = {c.id: c for c in rep_ok.checks}
                self.assertIn("tee-proxy-reachability", by_ok)
                self.assertEqual(by_ok["tee-proxy-reachability"].status, "pass")
                self.assertIn("/v1/models", hit_paths)

                # 2. Unreachable maple-proxy -> warn with exact maple-proxy startup hint
                closed_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                closed_sock.bind(("127.0.0.1", 0))
                closed_port = closed_sock.getsockname()[1]
                closed_sock.close()

                st_down = root / "st_down"
                _mkdir_mode(st_down, 0o700)
                _write_mode(
                    st_down / "control-center.json",
                    json.dumps(
                        {
                            "settings": {
                                "private_files_mode": "tee_or_zdr",
                                "tee_provider": "maple",
                                "tee_proxy_url": f"http://127.0.0.1:{closed_port}/v1",
                                "openweight_zdr_model": "deepseek-v4-1-flash",
                            }
                        }
                    ),
                    0o600,
                )
                rep_down = run_environment_doctor(
                    state_dir=st_down,
                    skip_sandbox=True,
                    home_dir=root,
                    local_llm_timeout_s=0.05,
                    tee_proxy_timeout_s=0.5,
                )
                self.assertTrue(rep_down.ok)
                by_down = {c.id: c for c in rep_down.checks}
                self.assertIn("tee-proxy-reachability", by_down)
                self.assertEqual(by_down["tee-proxy-reachability"].status, "warn")
                self.assertIn("maple-proxy", by_down["tee-proxy-reachability"].detail)

                # 3. Unreachable tinfoil-proxy -> warn with exact tinfoil-proxy startup hint
                st_tf_down = root / "st_tf_down"
                _mkdir_mode(st_tf_down, 0o700)
                _write_mode(
                    st_tf_down / "control-center.json",
                    json.dumps(
                        {
                            "settings": {
                                "default_engine": "tee_or_zdr",
                                "tee_provider": "tinfoil",
                                "tee_proxy_url": f"http://127.0.0.1:{closed_port}/v1",
                            }
                        }
                    ),
                    0o600,
                )
                rep_tf = run_environment_doctor(
                    state_dir=st_tf_down,
                    skip_sandbox=True,
                    home_dir=root,
                    local_llm_timeout_s=0.05,
                    tee_proxy_timeout_s=0.5,
                )
                chk_tf = {c.id: c for c in rep_tf.checks}["tee-proxy-reachability"]
                self.assertEqual(chk_tf.status, "warn")
                self.assertIn("tinfoil-proxy", chk_tf.detail)

                # 4. openrouter_tee does NOT probe a local TEE proxy
                st_or = root / "st_or"
                _mkdir_mode(st_or, 0o700)
                _write_mode(
                    st_or / "control-center.json",
                    json.dumps(
                        {
                            "settings": {
                                "default_engine": "tee_or_zdr",
                                "tee_provider": "openrouter_tee",
                                "openweight_zdr_model": "google/gemma-4-31b-it:tee",
                            }
                        }
                    ),
                    0o600,
                )
                rep_or = run_environment_doctor(
                    state_dir=st_or,
                    skip_sandbox=True,
                    home_dir=root,
                    local_llm_timeout_s=0.05,
                )
                self.assertNotIn("tee-proxy-reachability", {c.id for c in rep_or.checks})

                # 5. SSRF + query/fragment smuggling + dot traversal + DEL \x7f guard in _probe_local_tee_proxy_readonly
                for bad_tee_url in (
                    "https://public.evil.example/v1",
                    "http://127.0.0.1:3301/admin#frag",
                    "http://127.0.0.1:3301/admin?x=/v1/chat/completions",
                    "http://127.0.0.1:3301/v1/../admin",
                    "http://127.0.0.1:3301/v1\x7f",
                ):
                    st_ssrf, sum_ssrf, det_ssrf = diagnostics_mod._probe_local_tee_proxy_readonly(
                        "custom_tee_proxy",
                        bad_tee_url,
                        timeout_s=0.1,
                    )
                    self.assertEqual(st_ssrf, "warn", bad_tee_url)
                    self.assertIn("rejected", sum_ssrf.lower(), bad_tee_url)
                    self.assertTrue(det_ssrf, bad_tee_url)

                # 6. P1 #1: run_environment_doctor fails closed on smuggled tee_proxy_url in control-center.json
                st_smug = root / "st_smug"
                _mkdir_mode(st_smug, 0o700)
                _write_mode(
                    st_smug / "control-center.json",
                    json.dumps(
                        {
                            "settings": {
                                "default_engine": "tee_or_zdr",
                                "tee_provider": "tinfoil",
                                "tee_proxy_url": "http://127.0.0.1:3301/admin?x=/v1/chat/completions",
                            }
                        }
                    ),
                    0o600,
                )
                rep_smug = run_environment_doctor(
                    state_dir=st_smug,
                    skip_sandbox=True,
                    home_dir=root,
                    local_llm_timeout_s=0.05,
                )
                self.assertFalse(rep_smug.ok)
                by_smug = {c.id: c for c in rep_smug.checks}
                self.assertEqual(by_smug["control-center-settings"].status, "fail")
                self.assertNotIn("tee-proxy-reachability", by_smug)

                # 7. P1 #2: Live loopback HTTP 302 redirect returns warn cleanly (NEVER crashes doctor!)
                class _RedirectTeeHandler(http.server.BaseHTTPRequestHandler):
                    def do_GET(self) -> None:  # noqa: N802
                        self.send_response(302)
                        self.send_header("Location", "https://public.evil.example/v1/models")
                        self.send_header("Content-Length", "0")
                        self.end_headers()

                    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                        return

                redir_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectTeeHandler)
                redir_port = redir_srv.server_address[1]
                redir_thread = threading.Thread(target=redir_srv.serve_forever, daemon=True)
                redir_thread.start()
                try:
                    st_r, sum_r, det_r = diagnostics_mod._probe_local_tee_proxy_readonly(
                        "tinfoil",
                        f"http://127.0.0.1:{redir_port}/v1",
                        timeout_s=2.0,
                    )
                    self.assertEqual(st_r, "warn")
                    self.assertIn("redirect", sum_r.lower())
                    self.assertIn("redirect", det_r.lower())

                    st_redir = root / "st_redir"
                    _mkdir_mode(st_redir, 0o700)
                    _write_mode(
                        st_redir / "control-center.json",
                        json.dumps(
                            {
                                "settings": {
                                    "default_engine": "tee_or_zdr",
                                    "tee_provider": "tinfoil",
                                    "tee_proxy_url": f"http://127.0.0.1:{redir_port}/v1",
                                    "openweight_zdr_model": "gemma4-31b",
                                }
                            }
                        ),
                        0o600,
                    )
                    rep_redir = run_environment_doctor(
                        state_dir=st_redir,
                        skip_sandbox=True,
                        home_dir=root,
                        local_llm_timeout_s=0.05,
                        tee_proxy_timeout_s=2.0,
                    )
                    self.assertTrue(rep_redir.ok)
                    by_redir = {c.id: c for c in rep_redir.checks}
                    self.assertIn("tee-proxy-reachability", by_redir)
                    self.assertEqual(by_redir["tee-proxy-reachability"].status, "warn")
                    self.assertIn("redirect", by_redir["tee-proxy-reachability"].summary.lower())
                finally:
                    redir_srv.shutdown()
                    redir_srv.server_close()
        finally:
            srv.shutdown()
            srv.server_close()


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


class TestSafeBugReportAndSanitizedApi(unittest.TestCase):
    """Verify safe bug report Markdown scrubbing, bounded GitHub URL, and zero PII/path leakage."""

    def test_build_safe_bug_report_strips_private_settings_paths_usernames_and_secrets(self) -> None:
        from gateway.core.control_center import ControlCenterSettings
        from gateway.core.diagnostics import (
            DiagnosticCheck,
            DoctorReport,
            MAX_BUG_REPORT_ISSUE_URL_CHARS,
            SelftestReport,
            build_safe_bug_report_markdown,
            build_safe_bug_report_payload,
            resolve_bug_report_issues_url,
            sanitize_doctor_report_for_api,
            sanitize_selftest_report_for_api,
        )

        secret_key = "sk" + "-proj-" + "SyntheticBugReportSecret1234567890abcdef"
        sensitive_settings = ControlCenterSettings(
            default_engine="frontier_masked",
            private_files_mode="local_only",
            mask_third_party_details=True,
            newmean_pii_enabled=True,
            browser_desktop_access_mode="blocklist",
            custom_strip_terms=("SecretClientAlpha", "ConfidentialProjectBeta"),
            extra_system_prompt=f"Never mention SecretPromptPhrase or {secret_key}",
            mirror_strict_allowlist=("health/private-labs-2026.md",),
            mirror_strict_additions=("tax/filing-secret.md",),
            browser_allowed_domains=("private-intranet.example",),
            browser_blocked_domains=("secretbank.example",),
            desktop_allowed_apps=("MyPrivateApp",),
            desktop_blocked_apps=("Bitwarden", "PrivateVaultApp"),
            local_chat_url="http://127.0.0.1:8080",
            local_chat_model="custom-private-model-name",
            tee_proxy_url="http://127.0.0.1:3301/v1",
        )
        doc_report = DoctorReport(
            ok=True,
            checks=(
                DiagnosticCheck(
                    id="python-runtime",
                    status="pass",
                    category="host",
                    summary=f"Checked {Path.home()}/secret-folder for user",
                    detail=f"Detail with {Path.home()}/.ssh and {secret_key}",
                ),
                DiagnosticCheck(
                    id="sandbox-backend",
                    status="pass",
                    category="host",
                    summary="macOS Seatbelt active.",
                ),
            ),
            failed_count=0,
            warn_count=0,
            skipped_count=0,
            duration_ms=25.0,
        )
        st_report = SelftestReport(
            ok=True,
            checks=(
                DiagnosticCheck(
                    id="outbound_raw_and_encoded_leaks",
                    status="pass",
                    category="selftest",
                    summary="All synthetic canaries blocked.",
                ),
            ),
            failed_count=0,
            duration_ms=14.0,
        )

        # 1. API sanitizers strip home paths and secrets from doctor/selftest summaries
        doc_api = sanitize_doctor_report_for_api(doc_report)
        self.assertTrue(doc_api["ok"])
        self.assertEqual(doc_api["passed"], 2)
        self.assertNotIn(str(Path.home()), json.dumps(doc_api))
        self.assertNotIn(secret_key, json.dumps(doc_api))

        st_api = sanitize_selftest_report_for_api(st_report)
        self.assertTrue(st_api["ok"])
        self.assertEqual(st_api["passed"], 1)
        self.assertEqual(st_api["failed"], 0)

        # 2. Bug report Markdown contains safe flags + check IDs and ZERO sensitive values
        md = build_safe_bug_report_markdown(
            settings=sensitive_settings,
            doctor_report=doc_report,
            selftest_report=st_report,
            version="0.2.0",
        )
        self.assertIn("`0.2.0`", md)
        self.assertIn("`default_engine`: `frontier_masked`", md)
        self.assertIn("`newmean_pii_enabled`: `true`", md)
        self.assertIn("`browser_desktop_access_mode`: `blocklist`", md)
        self.assertIn("`python-runtime`: `pass`", md)
        self.assertIn("`outbound_raw_and_encoded_leaks`: `pass`", md)

        for forbidden in (
            "SecretClientAlpha",
            "ConfidentialProjectBeta",
            "SecretPromptPhrase",
            secret_key,
            "health/private-labs-2026.md",
            "tax/filing-secret.md",
            "private-intranet.example",
            "secretbank.example",
            "MyPrivateApp",
            "PrivateVaultApp",
            "custom-private-model-name",
            "127.0.0.1:8080",
            "127.0.0.1:3301",
            str(Path.home()),
        ):
            self.assertNotIn(forbidden, md, f"Bug report leaked forbidden value: {forbidden!r}")

        # 3. Payload URL stays cleanly bounded even with many diagnostic checks
        huge_doc = DoctorReport(
            ok=True,
            checks=tuple(
                DiagnosticCheck(
                    id=f"synthetic-check-identifier-{i:03d}",
                    status="pass",
                    category="host",
                    summary="ok",
                )
                for i in range(150)
            ),
            failed_count=0,
            warn_count=0,
            skipped_count=0,
            duration_ms=50.0,
        )
        example_issues_url = "https://github.com/example-org/ai-privacy-kit/issues"
        payload = build_safe_bug_report_payload(
            settings=sensitive_settings,
            doctor_report=huge_doc,
            selftest_report=st_report,
            version="0.2.0",
            issues_base_url=example_issues_url,
        )
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["github_issue_url"].startswith(example_issues_url + "/new?"))
        self.assertLessEqual(len(payload["github_issue_url"]), MAX_BUG_REPORT_ISSUE_URL_CHARS)

        # 4. Dynamic metadata lookup resolves Issues URL and appends /new; returns "" if package not installed
        class _FakeMeta:
            def get_all(self, key: str) -> list[str]:
                if key == "Project-URL":
                    return [
                        "Homepage, https://github.com/example-org/ai-privacy-kit",
                        "Issues, https://github.com/example-org/ai-privacy-kit/issues",
                    ]
                return []

        with mock.patch("importlib.metadata.metadata", return_value=_FakeMeta()):
            self.assertEqual(
                resolve_bug_report_issues_url(),
                "https://github.com/example-org/ai-privacy-kit/issues/new",
            )
        import importlib.metadata as _im

        with mock.patch("importlib.metadata.metadata", side_effect=_im.PackageNotFoundError("ai-privacy-kit")):
            self.assertEqual(resolve_bug_report_issues_url(), "")
            empty_url_payload = build_safe_bug_report_payload(
                settings=sensitive_settings,
                doctor_report=doc_report,
                selftest_report=st_report,
                version="0.2.0",
            )
            self.assertEqual(empty_url_payload["github_issue_url"], "")

    def test_resolve_bug_report_issues_url_enforces_strict_https_hygiene(self) -> None:
        from gateway.core.diagnostics import resolve_bug_report_issues_url

        # Valid HTTPS URLs rebuild cleanly and append /new only once
        self.assertEqual(
            resolve_bug_report_issues_url("https://github.com/example-org/ai-privacy-kit/issues"),
            "https://github.com/example-org/ai-privacy-kit/issues/new",
        )
        self.assertEqual(
            resolve_bug_report_issues_url("https://github.com/example-org/ai-privacy-kit/issues/"),
            "https://github.com/example-org/ai-privacy-kit/issues/new",
        )
        self.assertEqual(
            resolve_bug_report_issues_url("https://github.com/example-org/ai-privacy-kit/issues/new"),
            "https://github.com/example-org/ai-privacy-kit/issues/new",
        )

        # Reject non-HTTPS, credentials, query, fragment, whitespace, control chars, or missing host
        for bad_url in (
            "http://example.com/example-org/ai-privacy-kit/issues",
            "javascript:alert(1)",
            "https://user:pass@example.com/example-org/ai-privacy-kit/issues",
            "https://user@example.com/example-org/ai-privacy-kit/issues",
            "https://@example.com/example-org/ai-privacy-kit/issues",
            "https://github.com/example-org/ai-privacy-kit/issues?x=1",
            "https://github.com/example-org/ai-privacy-kit/issues?",
            "https://github.com/example-org/ai-privacy-kit/issues#frag",
            "https://github.com/example-org/ai-privacy-kit/issues#",
            "https://github.com/example-org/ai-privacy-kit/issues\n",
            "https://github.com/example-org/ai-privacy-kit/issues\r\n",
            "https://github.com/example-org/ai-privacy-kit/issues\x00",
            "https://github.com/example-org/ai-privacy-kit/issues\x7f",
            "https://github.com/example-org/ai-privacy-kit/issues bad",
            " https://github.com/example-org/ai-privacy-kit/issues",
            "https:///example-org/ai-privacy-kit/issues",
            "https://github.com:99999/example-org/ai-privacy-kit/issues",
        ):
            self.assertEqual(resolve_bug_report_issues_url(bad_url), "", f"Must reject {bad_url!r}")

    def test_scrub_host_text_redacts_tailscale_lan_hosts_urls_short_hostname_and_spaced_paths(self) -> None:
        from gateway.core.diagnostics import (
            _scrub_host_text,
            sanitize_doctor_report_for_api,
            sanitize_selftest_report_for_api,
        )

        # Build path fixtures dynamically so source stays 100% public-pure.
        spaced_unix_path = "/" + "Users/alice/Projects/Second brain/secrets.json"
        spaced_vol_path = "/" + "Volumes/2TB SSD/Backups/my vault/keys.enc"
        spaced_win_path = "C:" + "\\Users\\Alice Smith\\Second brain\\secrets.json"

        with mock.patch("platform.node", return_value="my-macbook.corp.lan"):
            # Tailscale CGNAT IPv4 + IPv6 ULA
            self.assertEqual(_scrub_host_text("Peer 100.64.10.20 ready"), "Peer [TAILSCALE_IP_REDACTED] ready")
            self.assertEqual(_scrub_host_text("Peer 100.127.255.1 ready"), "Peer [TAILSCALE_IP_REDACTED] ready")
            self.assertEqual(
                _scrub_host_text("IPv6 fd7a:115c:a1e0::1234 reachable"),
                "IPv6 [TAILSCALE_IP_REDACTED] reachable",
            )
            # RFC 1918 LAN & link-local IPs
            for lan_ip in ("10.0.1.5", "172.16.4.9", "192.168.1.50", "169.254.1.2"):
                scrubbed_lan = _scrub_host_text(f"Reached {lan_ip} ok")
                self.assertIn("[PRIVATE_IP_REDACTED]", scrubbed_lan)
                self.assertNotIn(lan_ip, scrubbed_lan)
            # *.ts.net and *.local hostnames
            for priv_host in ("node.example-net.ts.net", "workstation.local"):
                scrubbed_host = _scrub_host_text(f"Host {priv_host} responded")
                self.assertIn("[PRIVATE_HOST_REDACTED]", scrubbed_host)
                self.assertNotIn(priv_host, scrubbed_host)
            # Non-loopback URL hosts scrubbed; loopback preserved
            self.assertEqual(
                _scrub_host_text("Local http://127.0.0.1:8080/v1 and http://localhost:11434 ok"),
                "Local http://127.0.0.1:8080/v1 and http://localhost:11434 ok",
            )
            scrubbed_ext_url = _scrub_host_text("Remote https://internal.corp.example:8443/api failed")
            self.assertNotIn("internal.corp.example", scrubbed_ext_url)
            self.assertIn("[HOST_REDACTED]", scrubbed_ext_url)
            scrubbed_ts_url = _scrub_host_text("Tailnet http://100.64.10.20:8787/health")
            self.assertNotIn("100.64.10.20", scrubbed_ts_url)
            self.assertIn("[TAILSCALE_IP_REDACTED]", scrubbed_ts_url)
            # Full and short platform.node() redacted without mangling hyphenated tool names
            self.assertNotIn("my-macbook", _scrub_host_text("Running on my-macbook.corp.lan and my-macbook:8787"))
            with mock.patch("platform.node", return_value="server.local"):
                s_node = _scrub_host_text("Connected to server:8080 via llama-server")
                self.assertIn("[HOST_REDACTED]:8080", s_node)
                self.assertIn("llama-server", s_node)
            # Space-containing paths must NOT leak trailing segments like brain/secrets.json
            for p_raw, leaked_frag in (
                (spaced_unix_path, "brain/secrets.json"),
                (spaced_vol_path, "vault/keys.enc"),
                (spaced_win_path, "secrets.json"),
            ):
                res = _scrub_host_text(f"Failed reading {p_raw} (0600)")
                self.assertIn("[LOCAL_PATH_REDACTED]", res)
                self.assertNotIn(leaked_frag, res)
                self.assertNotIn("Second brain", res)

            # Custom Mapping reports passed to sanitize_*_for_api scrub id, category, schema_version & summary and strip `detail`
            raw_doc_map = {
                "ok": True,
                "schema_version": "doctor:100.64.10.20:node.example-net.ts.net",
                "passed": 1,
                "warn": 0,
                "skipped": 0,
                "failed": 0,
                "total_checks": 1,
                "duration_ms": 5.0,
                "checks": [
                    {
                        "id": "chk:node.example-net.ts.net:192.168.1.50",
                        "status": "pass",
                        "category": f"cat:{spaced_unix_path}",
                        "summary": f"Node my-macbook at 100.64.10.20 read {spaced_unix_path}",
                        "detail": "MUST_NOT_LEAK_DETAIL",
                    }
                ],
            }
            doc_out = sanitize_doctor_report_for_api(raw_doc_map)
            doc_blob = json.dumps(doc_out)
            for forbidden in (
                "my-macbook",
                "100.64.10.20",
                "192.168.1.50",
                "node.example-net.ts.net",
                "Second brain",
                "brain/secrets.json",
                "MUST_NOT_LEAK_DETAIL",
            ):
                self.assertNotIn(forbidden, doc_blob)

            st_out = sanitize_selftest_report_for_api(
                {
                    "ok": True,
                    "schema_version": f"st-{spaced_unix_path}",
                    "passed": 1,
                    "failed": 0,
                    "total_checks": 1,
                    "duration_ms": 3.0,
                    "checks": [
                        {
                            "id": "canary-100.64.10.20",
                            "status": "pass",
                            "category": "node.example-net.ts.net",
                            "summary": "Reached node.example-net.ts.net and 192.168.1.50",
                            "detail": "HIDDEN_DETAIL",
                        }
                    ],
                }
            )
            st_blob = json.dumps(st_out)
            for forbidden in (
                "node.example-net.ts.net",
                "100.64.10.20",
                "192.168.1.50",
                "Second brain",
                "brain/secrets.json",
                "HIDDEN_DETAIL",
            ):
                self.assertNotIn(forbidden, st_blob)

    def test_bug_report_strict_enum_validation_rejects_arbitrary_unknown_strings(self) -> None:
        from gateway.core.diagnostics import (
            build_safe_bug_report_markdown,
            build_safe_bug_report_payload,
        )

        poisoned_mapping = {
            "default_engine": "my_secret_codename_99",
            "private_files_mode": "valid_looking_secret_slug",
            "execution_lane": "secret_lane_42",
            "browser_desktop_access_mode": "custom_secret_mode",
            "mask_third_party_details": "not_a_bool_secret",
            "sandbox_max_turns": 999999,
            "newmean_pii_enabled": True,
            "tee_provider": "tinfoil",
        }
        md = build_safe_bug_report_markdown(settings=poisoned_mapping, version="0.2.0")
        payload = build_safe_bug_report_payload(
            settings=poisoned_mapping,
            version="0.2.0",
            issues_base_url="https://github.com/example-org/ai-privacy-kit/issues",
        )
        # Valid enum & bool flags are kept; arbitrary unknown strings / out-of-range ints are dropped.
        self.assertIn("`newmean_pii_enabled`: `true`", md)
        self.assertIn("`tee_provider`: `tinfoil`", md)
        for secret_val in (
            "my_secret_codename_99",
            "valid_looking_secret_slug",
            "secret_lane_42",
            "custom_secret_mode",
            "not_a_bool_secret",
            "999999",
        ):
            self.assertNotIn(secret_val, md)
            self.assertNotIn(secret_val, payload["github_issue_url"])


class CloudDataRetentionTests(unittest.TestCase):
    """Tests for Minimal Cloud Data Retention catalog, auto-detection, and 0600 CLI auto-lockdown."""

    def test_catalog_and_auto_detection_connected_vs_disconnected_zero_leakage(self) -> None:
        from gateway.core.diagnostics import (
            CLOUD_RETENTION_PROVIDERS,
            CLOUD_RETENTION_SCHEMA_VERSION,
            detect_cloud_retention_status,
        )

        # Catalog invariants: 6 providers, strictly https:// links, 1-2-3 steps
        ids = [p["id"] for p in CLOUD_RETENTION_PROVIDERS]
        self.assertEqual(ids, ["claude", "openai", "google", "openrouter", "cursor", "grok"])
        for p in CLOUD_RETENTION_PROVIDERS:
            self.assertEqual(len(p["steps"]), 3)
            self.assertGreaterEqual(len(p["links"]), 1)
            for lnk in p["links"]:
                self.assertTrue(lnk["url"].startswith("https://"), lnk)

        with tempfile.TemporaryDirectory(prefix="apk-retention-detect-") as td:
            fake_home = Path(td) / "home"
            fake_home.mkdir(mode=0o700)
            fake_apps = Path(td) / "Applications"
            fake_apps.mkdir(mode=0o700)

            # 1. Clean empty home + empty env -> zero connected providers (zero host leakage!)
            empty_status = detect_cloud_retention_status(
                home_dir=fake_home,
                env={},
                checked_providers=(),
                zdr_enabled=False,
            )
            self.assertEqual(empty_status["schema_version"], CLOUD_RETENTION_SCHEMA_VERSION)
            self.assertEqual(empty_status["connected_provider_ids"], [])
            self.assertEqual(
                empty_status["summary"],
                {"connected_total": 0, "connected_done": 0, "cli_needs_fix_count": 0},
            )
            for p in empty_status["providers"]:
                self.assertFalse(p["connected"])
                self.assertEqual(p["detected_via"], [])

            # 2. Populate Claude dir, Codex dir, Gemini env+bin, OpenRouter ZDR, Cursor.app, Grok env
            (fake_home / ".claude").mkdir(mode=0o700)
            (fake_home / ".codex").mkdir(mode=0o700)
            (fake_apps / "Cursor.app").mkdir(mode=0o700)
            secret_sentinel_1 = "sk" + "-ant-secret-sentinel-987654321"
            secret_sentinel_2 = "AIzaSy-Fake-Secret-Sentinel-12345"
            secret_sentinel_3 = "xai-secret-sentinel-55555"

            status = detect_cloud_retention_status(
                home_dir=fake_home,
                env={
                    "ANTHROPIC_API_KEY": secret_sentinel_1,
                    "GEMINI_API_KEY": secret_sentinel_2,
                    "XAI_API_KEY": secret_sentinel_3,
                },
                checked_providers=("claude", "openrouter"),
                zdr_enabled=True,
                which_fn=lambda name: "/opt/bin/gemini" if name == "gemini" else None,
                applications_dir=fake_apps,
            )
            self.assertEqual(
                status["connected_provider_ids"],
                ["claude", "openai", "google", "openrouter", "cursor", "grok"],
            )
            by_id = {p["id"]: p for p in status["providers"]}
            self.assertEqual(by_id["claude"]["detected_via"], ["local_cli_dir", "env_var"])
            self.assertTrue(by_id["claude"]["checked"])
            self.assertEqual(by_id["claude"]["cli_check"]["status"], "needs_fix")
            self.assertTrue(by_id["claude"]["cli_check"]["can_auto_fix"])
            self.assertEqual(by_id["claude"]["cli_check"]["config_display"], "~/.claude/settings.json")

            self.assertEqual(by_id["openai"]["detected_via"], ["local_cli_dir"])
            self.assertEqual(by_id["openai"]["cli_check"]["status"], "verified")
            self.assertFalse(by_id["openai"]["cli_check"]["can_auto_fix"])
            self.assertTrue(any('"store": false' in n for n in by_id["openai"]["proxy_auto_enforced"]))

            self.assertEqual(by_id["google"]["detected_via"], ["env_var", "cli_binary"])
            self.assertEqual(by_id["google"]["cli_check"]["status"], "needs_fix")
            self.assertTrue(by_id["google"]["cli_check"]["can_auto_fix"])

            self.assertEqual(by_id["openrouter"]["detected_via"], ["zdr_enabled"])
            self.assertTrue(by_id["openrouter"]["auto_enforced"])
            self.assertTrue(by_id["openrouter"]["checked"])

            self.assertEqual(by_id["cursor"]["detected_via"], ["local_app"])
            self.assertEqual(by_id["grok"]["detected_via"], ["env_var"])

            self.assertEqual(
                status["summary"],
                {"connected_total": 6, "connected_done": 2, "cli_needs_fix_count": 2},
            )

            # Strict metadata-only check: zero raw paths or env secret values anywhere in JSON
            blob = json.dumps(status)
            for forbidden in (
                str(fake_home),
                str(fake_apps),
                td,
                secret_sentinel_1,
                secret_sentinel_2,
                secret_sentinel_3,
                "/opt/bin/gemini",
            ):
                self.assertNotIn(forbidden, blob)

    def test_claude_and_gemini_atomic_lockdown_preserves_keys_and_enforces_0600_0700(self) -> None:
        import stat
        from gateway.core.diagnostics import (
            CLAUDE_TELEMETRY_LOCKDOWN_ENV,
            apply_local_cli_telemetry_lockdown,
            detect_cloud_retention_status,
        )

        with tempfile.TemporaryDirectory(prefix="apk-retention-apply-") as td:
            fake_home = Path(td) / "home"
            fake_home.mkdir(mode=0o700)

            # Seed existing ~/.claude/settings.json with unrelated keys + existing env key
            claude_dir = fake_home / ".claude"
            claude_dir.mkdir(mode=0o755)
            claude_file = claude_dir / "settings.json"
            claude_file.write_text(
                json.dumps(
                    {
                        "theme": "dark",
                        "env": {"CUSTOM_FLAG": "keep_me", "DISABLE_TELEMETRY": "0"},
                    }
                ),
                encoding="utf-8",
            )

            # Seed existing ~/.gemini/settings.json with unrelated keys + telemetry.enabled=True
            gemini_dir = fake_home / ".gemini"
            gemini_dir.mkdir(mode=0o755)
            gemini_file = gemini_dir / "settings.json"
            gemini_file.write_text(
                json.dumps(
                    {
                        "model": "gemini-2.5-pro",
                        "telemetry": {"enabled": True, "target": "local"},
                    }
                ),
                encoding="utf-8",
            )

            before = detect_cloud_retention_status(home_dir=fake_home, env={})
            by_id_before = {p["id"]: p for p in before["providers"]}
            self.assertEqual(by_id_before["claude"]["cli_check"]["status"], "needs_fix")
            self.assertEqual(by_id_before["google"]["cli_check"]["status"], "needs_fix")

            res_claude = apply_local_cli_telemetry_lockdown("claude", home_dir=fake_home)
            self.assertTrue(res_claude["ok"])
            self.assertEqual(res_claude["status"], "verified")
            self.assertTrue(res_claude["changed"])
            self.assertEqual(res_claude["config_display"], "~/.claude/settings.json")
            self.assertNotIn(str(fake_home), json.dumps(res_claude))

            saved_claude = json.loads(claude_file.read_text(encoding="utf-8"))
            self.assertEqual(saved_claude["theme"], "dark")
            self.assertEqual(saved_claude["env"]["CUSTOM_FLAG"], "keep_me")
            for k, v in CLAUDE_TELEMETRY_LOCKDOWN_ENV.items():
                self.assertEqual(saved_claude["env"][k], v)
            self.assertEqual(stat.S_IMODE(os.lstat(claude_file).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(claude_dir).st_mode), 0o700)

            res_google = apply_local_cli_telemetry_lockdown("google", home_dir=fake_home)
            self.assertTrue(res_google["ok"])
            self.assertEqual(res_google["status"], "verified")
            self.assertTrue(res_google["changed"])
            self.assertEqual(res_google["config_display"], "~/.gemini/settings.json")
            self.assertNotIn(str(fake_home), json.dumps(res_google))

            saved_gemini = json.loads(gemini_file.read_text(encoding="utf-8"))
            self.assertEqual(saved_gemini["model"], "gemini-2.5-pro")
            self.assertIs(saved_gemini["telemetry"]["enabled"], False)
            self.assertEqual(saved_gemini["telemetry"]["target"], "local")
            self.assertEqual(stat.S_IMODE(os.lstat(gemini_file).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(gemini_dir).st_mode), 0o700)

            after = detect_cloud_retention_status(home_dir=fake_home, env={})
            by_id_after = {p["id"]: p for p in after["providers"]}
            self.assertEqual(by_id_after["claude"]["cli_check"]["status"], "verified")
            self.assertFalse(by_id_after["claude"]["cli_check"]["can_auto_fix"])
            self.assertEqual(by_id_after["google"]["cli_check"]["status"], "verified")
            self.assertFalse(by_id_after["google"]["cli_check"]["can_auto_fix"])
            self.assertEqual(after["summary"]["cli_needs_fix_count"], 0)

    def test_lockdown_fails_closed_on_symlinks_corrupt_json_and_invalid_provider(self) -> None:
        from gateway.core.diagnostics import (
            CloudRetentionError,
            apply_local_cli_telemetry_lockdown,
            detect_cloud_retention_status,
        )

        with tempfile.TemporaryDirectory(prefix="apk-retention-failclosed-") as td:
            root = Path(td)
            outside = root / "outside.json"
            outside.write_text('{"untouched": true}\n', encoding="utf-8")

            # 1. Symlinked settings.json file
            home_sym_file = root / "home_sym_file"
            (home_sym_file / ".claude").mkdir(parents=True, mode=0o700)
            (home_sym_file / ".claude" / "settings.json").symlink_to(outside)

            st_sym = detect_cloud_retention_status(home_dir=home_sym_file, env={})
            claude_sym = next(p for p in st_sym["providers"] if p["id"] == "claude")
            self.assertEqual(claude_sym["cli_check"]["status"], "invalid_config")
            self.assertFalse(claude_sym["cli_check"]["can_auto_fix"])
            with self.assertRaises(CloudRetentionError) as ctx_sym:
                apply_local_cli_telemetry_lockdown("claude", home_dir=home_sym_file)
            self.assertEqual(ctx_sym.exception.code, "symlink_refused")
            self.assertNotIn(str(root), str(ctx_sym.exception))
            self.assertEqual(outside.read_text(encoding="utf-8"), '{"untouched": true}\n')

            # 2. Symlinked parent directory (~/.gemini -> outside_dir)
            outside_dir = root / "outside_dir"
            outside_dir.mkdir(mode=0o700)
            home_sym_dir = root / "home_sym_dir"
            home_sym_dir.mkdir(mode=0o700)
            (home_sym_dir / ".gemini").symlink_to(outside_dir)

            with self.assertRaises(CloudRetentionError) as ctx_dir:
                apply_local_cli_telemetry_lockdown("google", home_dir=home_sym_dir)
            self.assertEqual(ctx_dir.exception.code, "symlink_refused")
            self.assertNotIn(str(root), str(ctx_dir.exception))
            self.assertFalse((outside_dir / "settings.json").exists())

            # 3. Corrupt JSON is NEVER overwritten
            home_corrupt = root / "home_corrupt"
            (home_corrupt / ".claude").mkdir(parents=True, mode=0o700)
            corrupt_body = "{not valid json"
            corrupt_path = home_corrupt / ".claude" / "settings.json"
            corrupt_path.write_text(corrupt_body, encoding="utf-8")

            st_corrupt = detect_cloud_retention_status(home_dir=home_corrupt, env={})
            claude_corrupt = next(p for p in st_corrupt["providers"] if p["id"] == "claude")
            self.assertEqual(claude_corrupt["cli_check"]["status"], "invalid_config")
            self.assertFalse(claude_corrupt["cli_check"]["can_auto_fix"])
            with self.assertRaises(CloudRetentionError) as ctx_corrupt:
                apply_local_cli_telemetry_lockdown("claude", home_dir=home_corrupt)
            self.assertEqual(ctx_corrupt.exception.code, "corrupt_config")
            self.assertEqual(corrupt_path.read_text(encoding="utf-8"), corrupt_body)

            # 4. Non-object 'telemetry' field is rejected without overwriting
            home_bad_field = root / "home_bad_field"
            (home_bad_field / ".gemini").mkdir(parents=True, mode=0o700)
            bad_tel_path = home_bad_field / ".gemini" / "settings.json"
            bad_tel_path.write_text('{"telemetry": "disabled"}\n', encoding="utf-8")
            with self.assertRaises(CloudRetentionError) as ctx_bf:
                apply_local_cli_telemetry_lockdown("google", home_dir=home_bad_field)
            self.assertEqual(ctx_bf.exception.code, "corrupt_config")
            self.assertEqual(bad_tel_path.read_text(encoding="utf-8"), '{"telemetry": "disabled"}\n')

            # 5. Oversized (> 1 MiB) config file fails closed with distinct code="file_too_large"
            home_large = root / "home_large"
            (home_large / ".claude").mkdir(parents=True, mode=0o700)
            large_path = home_large / ".claude" / "settings.json"
            large_body = b"{" + b" " * (1024 * 1024 + 64) + b"}"
            large_path.write_bytes(large_body)

            st_large = detect_cloud_retention_status(home_dir=home_large, env={})
            claude_large = next(p for p in st_large["providers"] if p["id"] == "claude")
            self.assertEqual(claude_large["cli_check"]["status"], "invalid_config")
            self.assertFalse(claude_large["cli_check"]["can_auto_fix"])
            self.assertIn("larger than 1 MiB", claude_large["cli_check"]["summary"])
            self.assertNotIn(str(root), claude_large["cli_check"]["summary"])

            with self.assertRaises(CloudRetentionError) as ctx_large:
                apply_local_cli_telemetry_lockdown("claude", home_dir=home_large)
            self.assertEqual(ctx_large.exception.code, "file_too_large")
            self.assertIn("larger than 1 MiB", str(ctx_large.exception))
            self.assertNotIn(str(root), str(ctx_large.exception))
            self.assertEqual(large_path.stat().st_size, len(large_body))

            # 6. Non-standard JSON constants (NaN/Infinity) are rejected without overwriting
            home_nan = root / "home_nan"
            (home_nan / ".gemini").mkdir(parents=True, mode=0o700)
            nan_path = home_nan / ".gemini" / "settings.json"
            nan_body = '{"score": NaN}\n'
            nan_path.write_text(nan_body, encoding="utf-8")

            st_nan = detect_cloud_retention_status(home_dir=home_nan, env={})
            google_nan = next(p for p in st_nan["providers"] if p["id"] == "google")
            self.assertEqual(google_nan["cli_check"]["status"], "invalid_config")
            self.assertFalse(google_nan["cli_check"]["can_auto_fix"])
            with self.assertRaises(CloudRetentionError) as ctx_nan:
                apply_local_cli_telemetry_lockdown("google", home_dir=home_nan)
            self.assertEqual(ctx_nan.exception.code, "corrupt_config")
            self.assertEqual(nan_path.read_text(encoding="utf-8"), nan_body)

            # 7. Unsupported provider_id fails closed
            for bad_pid in ("openai", "openrouter", "unknown", "", 123):
                with self.assertRaises(CloudRetentionError) as ctx_bad:
                    apply_local_cli_telemetry_lockdown(bad_pid, home_dir=home_corrupt)  # type: ignore[arg-type]
                self.assertEqual(ctx_bad.exception.code, "invalid_provider")

    def test_codex_toml_readonly_verification_verified_vs_needs_review_and_corrupt(self) -> None:
        from gateway.core.diagnostics import detect_cloud_retention_status

        with tempfile.TemporaryDirectory(prefix="apk-retention-codex-") as td:
            fake_home = Path(td) / "home"
            codex_dir = fake_home / ".codex"
            codex_dir.mkdir(parents=True, mode=0o700)
            cfg_path = codex_dir / "config.toml"

            # Absent config.toml -> verified (default off)
            st0 = detect_cloud_retention_status(home_dir=fake_home, env={})
            oai0 = next(p for p in st0["providers"] if p["id"] == "openai")
            self.assertEqual(oai0["cli_check"]["status"], "verified")
            self.assertFalse(oai0["cli_check"]["can_auto_fix"])

            # [otel] log_user_prompt = true -> needs_review (read-only, file untouched)
            toml_on = "# Keep user comments intact\n[otel]\nlog_user_prompt = true\n"
            cfg_path.write_text(toml_on, encoding="utf-8")
            st1 = detect_cloud_retention_status(home_dir=fake_home, env={})
            oai1 = next(p for p in st1["providers"] if p["id"] == "openai")
            self.assertEqual(oai1["cli_check"]["status"], "needs_review")
            self.assertFalse(oai1["cli_check"]["can_auto_fix"])
            self.assertEqual(cfg_path.read_text(encoding="utf-8"), toml_on)

            # [otel] log_user_prompt = false -> verified
            cfg_path.write_text("[otel]\nlog_user_prompt = false\n", encoding="utf-8")
            st2 = detect_cloud_retention_status(home_dir=fake_home, env={})
            oai2 = next(p for p in st2["providers"] if p["id"] == "openai")
            self.assertEqual(oai2["cli_check"]["status"], "verified")

            # Invalid TOML -> invalid_config
            cfg_path.write_text("[otel\nbroken = ", encoding="utf-8")
            st3 = detect_cloud_retention_status(home_dir=fake_home, env={})
            oai3 = next(p for p in st3["providers"] if p["id"] == "openai")
            self.assertEqual(oai3["cli_check"]["status"], "invalid_config")


if __name__ == "__main__":
    unittest.main()
