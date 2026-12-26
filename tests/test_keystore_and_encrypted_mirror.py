#!/usr/bin/env python3
"""Unit tests for separated OS keystore, AES-256-GCM encrypted pseudonym maps, manifest separation, and Phase 2 hard-floor fixes."""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway import redactor  # noqa: E402
from gateway import v2_cli  # noqa: E402
from gateway.core import airlock as airlock_mod  # noqa: E402
from gateway.core import masked_mirror as masked_mirror_mod  # noqa: E402
from gateway.core.airlock import (  # noqa: E402
    AirlockConfig,
    AirlockSecurityError,
    AirlockSession,
    MIRROR_AEAD_MAGIC,
    OptionalDependencyError,
    decrypt_aead_payload,
    encrypt_aead_payload,
)
from gateway.core.keystore import (  # noqa: E402
    DEFAULT_KEYCHAIN_SERVICE,
    InMemoryKeyStore,
    KEY_BYTES,
    KeyFileKeyStore,
    KeyStoreError,
    KeyStoreValidationError,
    LinuxSecretServiceKeyStore,
    MacOSKeychainKeyStore,
    MirrorKeyStore,
    resolve_default_keystore,
    validate_key_bytes,
    validate_project_id,
)
from gateway.core.masked_mirror import (  # noqa: E402
    MIRROR_MANIFEST_SCHEMA_VERSION,
    MIRROR_STORE_SCHEMA_VERSION,
    MirrorConflictError,
    MirrorProjectRegistry,
    MirrorSecurityError,
    ProjectMirrorConfig,
    ProjectPseudonymStore,
    apply_mirror_diff,
    hard_redact_mirror_text,
    inspect_mirror_diff,
    migrate_pseudonym_store_encryption,
    sync_project_mirror,
)


class _DeterministicTestAEAD:
    """Stdlib-only authenticated stream cipher (HMAC-SHA256 + SHA256 CTR) mimicking AESGCM API for CI tests."""

    def __init__(self, key: bytes) -> None:
        if len(key) != 32:
            raise ValueError("key must be 32 bytes")
        self._key = bytes(key)

    def _keystream(self, nonce: bytes, length: int) -> bytes:
        out = bytearray()
        counter = 0
        while len(out) < length:
            block = hashlib.sha256(self._key + nonce + counter.to_bytes(4, "big")).digest()
            out.extend(block)
            counter += 1
        return bytes(out[:length])

    def _tag(self, nonce: bytes, aad: bytes, ct: bytes) -> bytes:
        mac = hmac.new(self._key, b"TAG|" + nonce + b"|" + aad + b"|" + ct, hashlib.sha256).digest()
        return mac[:16]

    def encrypt(self, nonce: bytes, data: bytes, associated_data: bytes | None) -> bytes:
        if len(nonce) != 12:
            raise ValueError("nonce must be 12 bytes")
        aad = associated_data or b""
        ks = self._keystream(nonce, len(data))
        ct = bytes(a ^ b for a, b in zip(data, ks))
        return ct + self._tag(nonce, aad, ct)

    def decrypt(self, nonce: bytes, data: bytes, associated_data: bytes | None) -> bytes:
        if len(nonce) != 12 or len(data) < 16:
            raise ValueError("invalid ciphertext")
        aad = associated_data or b""
        ct, tag = data[:-16], data[-16:]
        expected = self._tag(nonce, aad, ct)
        if not hmac.compare_digest(tag, expected):
            raise ValueError("authentication tag mismatch")
        ks = self._keystream(nonce, len(ct))
        return bytes(a ^ b for a, b in zip(ct, ks))


class KeyStoreValidationAndInMemoryTests(unittest.TestCase):
    def test_project_id_and_key_validation(self) -> None:
        self.assertEqual(validate_project_id("demo-proj_1.0"), "demo-proj_1.0")
        for bad in ("", " ", "bad id", "../escape", "a..b", ".hidden", "proj'quote", 'proj"q', "a/b", "a\nb", "a\x00b"):
            with self.assertRaises(KeyStoreValidationError):
                validate_project_id(bad)

        good_key = b"\xab" * 32
        self.assertEqual(validate_key_bytes(good_key), good_key)
        for bad_key in (b"", b"short", b"x" * 31, b"x" * 33, "not-bytes"):
            with self.assertRaises(KeyStoreValidationError) as ctx:
                validate_key_bytes(bad_key)  # type: ignore[arg-type]
            # Never leak key material in exceptions.
            self.assertNotIn("xxxx", str(ctx.exception))

    def test_in_memory_keystore_roundtrip(self) -> None:
        ks = InMemoryKeyStore()
        self.assertIsInstance(ks, MirrorKeyStore)
        self.assertEqual(ks.backend_name, "in_memory")
        self.assertIsNone(ks.get_key("proj-1"))

        k1 = ks.get_or_create_key("proj-1")
        self.assertEqual(len(k1), KEY_BYTES)
        self.assertEqual(ks.get_key("proj-1"), k1)
        self.assertEqual(ks.get_or_create_key("proj-1"), k1)

        k2 = os.urandom(32)
        ks.set_key("proj-1", k2)
        self.assertEqual(ks.get_key("proj-1"), k2)
        self.assertTrue(ks.delete_key("proj-1"))
        self.assertFalse(ks.delete_key("proj-1"))
        self.assertIsNone(ks.get_key("proj-1"))


class KeyFileKeyStoreTests(unittest.TestCase):
    def test_permissions_roundtrip_and_separation_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            key_dir = root / "keys"
            state_dir = root / "state" / "proj-a"
            state_dir.mkdir(parents=True)

            ks = KeyFileKeyStore(key_dir)
            self.assertEqual(ks.backend_name, "key_file")
            ks.validate_separated_from(state_dir)

            self.assertIsNone(ks.get_key("proj-a"))
            k1 = ks.get_or_create_key("proj-a")
            self.assertEqual(len(k1), 32)
            self.assertEqual(ks.get_key("proj-a"), k1)

            # Verify strict 0700 dir and 0600 key file permissions.
            self.assertEqual(stat.S_IMODE(os.lstat(key_dir).st_mode), 0o700)
            key_file = ks.key_path("proj-a")
            self.assertEqual(stat.S_IMODE(os.lstat(key_file).st_mode), 0o600)

            # Refuse co-located or nested key directories relative to state_dir.
            with self.assertRaises(KeyStoreError):
                KeyFileKeyStore(state_dir).validate_separated_from(state_dir)
            with self.assertRaises(KeyStoreError):
                KeyFileKeyStore(state_dir / "nested-keys").validate_separated_from(state_dir)
            with self.assertRaises(KeyStoreError):
                KeyFileKeyStore(root / "state").validate_separated_from(state_dir)

            self.assertTrue(ks.delete_key("proj-a"))
            self.assertFalse(ks.delete_key("proj-a"))
            self.assertIsNone(ks.get_key("proj-a"))

    def test_refuses_symlinks_fifo_loose_perms_and_corrupt_key(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            real_dir = root / "real_keys"
            real_dir.mkdir(mode=0o700)
            link_dir = root / "link_keys"
            os.symlink(real_dir, link_dir)

            with self.assertRaises(KeyStoreError):
                KeyFileKeyStore(link_dir)

            ks = KeyFileKeyStore(real_dir)

            # 1. Symlink key file refused on read, write, and delete.
            decoy = root / "decoy.key"
            decoy.write_text(("aa" * 32) + "\n", encoding="utf-8")
            os.symlink(decoy, real_dir / "sym-proj.key")
            with self.assertRaises(KeyStoreError):
                ks.get_key("sym-proj")
            with self.assertRaises(KeyStoreError):
                ks.set_key("sym-proj", os.urandom(32))
            with self.assertRaises(KeyStoreError):
                ks.delete_key("sym-proj")

            # 2. FIFO refused immediately via O_NONBLOCK + S_ISREG without blocking.
            fifo_path = real_dir / "fifo-proj.key"
            os.mkfifo(fifo_path, 0o600)
            with self.assertRaises(KeyStoreError):
                ks.get_key("fifo-proj")
            with self.assertRaises(KeyStoreError):
                ks.set_key("fifo-proj", os.urandom(32))
            with self.assertRaises(KeyStoreError):
                ks.delete_key("fifo-proj")

            # 3. Loose file permissions (0644) refused fail-closed on read.
            loose_path = real_dir / "loose-proj.key"
            fd = os.open(loose_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            try:
                os.write(fd, (("bb" * 32) + "\n").encode("ascii"))
                os.fchmod(fd, 0o644)
            finally:
                os.close(fd)
            with self.assertRaises(KeyStoreError):
                ks.get_key("loose-proj")

            # 4. Corrupted key contents refused without echoing raw content.
            bad_path = real_dir / "corrupt-proj.key"
            fd2 = os.open(bad_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd2, b"NOT_VALID_HEX_SECRET_DATA\n")
                os.fchmod(fd2, 0o600)
            finally:
                os.close(fd2)
            with self.assertRaises(KeyStoreError) as ctx:
                ks.get_key("corrupt-proj")
            self.assertNotIn("NOT_VALID_HEX_SECRET_DATA", str(ctx.exception))

            # 5. P2-2: Loose key_dir permissions (0755) refused fail-closed on get_key().
            loose_dir = root / "loose_keys"
            loose_dir.mkdir(mode=0o755)
            os.chmod(loose_dir, 0o755)  # test setup only
            ks_loose = KeyFileKeyStore(loose_dir)
            with self.assertRaises(KeyStoreError):
                ks_loose.get_key("any-proj")

    def test_keyfile_get_or_create_key_atomic_no_overwrite_on_race(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            key_dir = root / "race_keys"
            ks = KeyFileKeyStore(key_dir)
            winner_key = bytes([0x7E] * 32)

            # Simulate TOCTOU race: initial get_key sees None, then another process creates the key
            # before os.link() runs -> must NOT overwrite winner_key and must return winner_key.
            orig_get = ks.get_key
            calls = {"n": 0}

            def racing_get_key(pid: str):
                calls["n"] += 1
                if calls["n"] == 1:
                    ks.set_key(pid, winner_key)
                    return None
                return orig_get(pid)

            with mock.patch.object(ks, "get_key", side_effect=racing_get_key):
                got = ks.get_or_create_key("race-proj")
            self.assertEqual(got, winner_key)
            self.assertEqual(ks.get_key("race-proj"), winner_key)

            # Fail closed if raced FileExistsError is followed by get_key returning None.
            with (
                mock.patch.object(ks, "get_key", return_value=None),
                mock.patch("gateway.core.keystore.os.link", side_effect=FileExistsError("exists")),
            ):
                with self.assertRaises(KeyStoreError):
                    ks.get_or_create_key("race-none")

    def test_load_secret_key_nonblocking_fifo_strict_mode_and_error_cls(self) -> None:
        """P1 #3 + S1: load_secret_key refuses 0600 FIFOs without blocking, rejects 0700/0644, allows 0600/0400, defaults to VaultSecurityError, and supports custom error_cls."""
        from gateway.core.contracts import VaultSecurityError
        from gateway.core.keystore import MAX_SECRET_KEY_FILE_BYTES, load_secret_key

        def keystore_load_secret_key(*, api_key: str | None = None, api_key_file: Path | str | None = None) -> str | None:
            return load_secret_key(api_key=api_key, api_key_file=api_key_file, error_cls=KeyStoreError)

        with tempfile.TemporaryDirectory(prefix="ks-secret-") as td:
            root = Path(td).resolve()

            # 1. 0600 FIFO MUST fail closed immediately without blocking (O_NONBLOCK + S_ISREG)
            fifo_path = root / "secret.fifo"
            os.mkfifo(fifo_path, 0o600)
            t0 = time.monotonic()
            with self.assertRaises(VaultSecurityError):
                load_secret_key(api_key_file=fifo_path)
            with self.assertRaises(KeyStoreError):
                keystore_load_secret_key(api_key_file=fifo_path)
            self.assertLess(time.monotonic() - t0, 2.0, "FIFO load_secret_key must not block")

            def _write_mode(path: Path, data: bytes, mode: int) -> None:
                fd = os.open(
                    str(path),
                    os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0),
                    0o600,
                )
                try:
                    os.write(fd, data)
                    os.fchmod(fd, mode)
                finally:
                    os.close(fd)

            # 2. Strict 0600 and 0400 regular files succeed for both default and custom error_cls
            key_600 = root / "key600"
            _write_mode(key_600, b"synthetic_key_600_val\n", 0o600)
            self.assertEqual(load_secret_key(api_key_file=key_600), "synthetic_key_600_val")
            self.assertEqual(keystore_load_secret_key(api_key_file=key_600), "synthetic_key_600_val")

            key_400 = root / "key400"
            _write_mode(key_400, b"synthetic_key_400_val\n", 0o400)
            self.assertEqual(load_secret_key(api_key_file=key_400), "synthetic_key_400_val")
            self.assertEqual(keystore_load_secret_key(api_key_file=key_400), "synthetic_key_400_val")

            # 3. Execute bit (0700), loose group/world bits (0644), and oversized files fail closed
            key_700 = root / "key700"
            _write_mode(key_700, b"synthetic_key_700_val\n", 0o700)
            with self.assertRaises(VaultSecurityError):
                load_secret_key(api_key_file=key_700)
            with self.assertRaises(KeyStoreError):
                keystore_load_secret_key(api_key_file=key_700)

            key_644 = root / "key644"
            _write_mode(key_644, b"synthetic_key_644_val\n", 0o644)
            with self.assertRaises(VaultSecurityError):
                load_secret_key(api_key_file=key_644)
            with self.assertRaises(KeyStoreError):
                keystore_load_secret_key(api_key_file=key_644)

            key_big = root / "keybig"
            _write_mode(key_big, b"a" * (MAX_SECRET_KEY_FILE_BYTES + 10), 0o600)
            with self.assertRaises(VaultSecurityError):
                load_secret_key(api_key_file=key_big)
            with self.assertRaises(KeyStoreError):
                keystore_load_secret_key(api_key_file=key_big)

            # 4. Symlink fails closed
            sym_key = root / "sym.key"
            os.symlink(key_600, sym_key)
            with self.assertRaises(VaultSecurityError):
                load_secret_key(api_key_file=sym_key)
            with self.assertRaises(KeyStoreError):
                keystore_load_secret_key(api_key_file=sym_key)


class MacOSAndLinuxKeyStoreMockTests(unittest.TestCase):
    def test_macos_keychain_set_key_uses_stdin_never_argv(self) -> None:
        ks = MacOSKeychainKeyStore()
        self.assertEqual(ks.backend_name, "macos_keychain")
        secret_key = bytes(range(32))
        secret_hex = secret_key.hex()

        captured: dict[str, object] = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = list(cmd)
            captured["input"] = kwargs.get("input")
            captured["shell"] = kwargs.get("shell")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch("gateway.core.keystore.subprocess.run", side_effect=fake_run):
            ks.set_key("my-vault", secret_key)

        self.assertEqual(captured["cmd"], ["/usr/bin/security", "-i"])
        self.assertFalse(captured["shell"])
        # CRITICAL: key hex must NEVER appear in argv.
        self.assertNotIn(secret_hex, " ".join(captured["cmd"]))  # type: ignore[arg-type]
        self.assertEqual(
            captured["input"],
            f"add-generic-password -U -s {DEFAULT_KEYCHAIN_SERVICE} -a project:my-vault -w {secret_hex}\n",
        )

    def test_macos_keychain_error_scrubs_secret_and_distinguishes_44_vs_locked(self) -> None:
        ks = MacOSKeychainKeyStore()
        secret_key = bytes([0xCD] * 32)
        secret_hex = secret_key.hex()

        # Not found (exit 44) -> None
        with mock.patch(
            "gateway.core.keystore.subprocess.run",
            return_value=subprocess.CompletedProcess([], 44, stdout="", stderr="SecKeychainSearchCopyNext: not found"),
        ):
            self.assertIsNone(ks.get_key("proj-x"))

        # Locked/denied Keychain (exit 36) -> fail-closed KeyStoreError
        with mock.patch(
            "gateway.core.keystore.subprocess.run",
            return_value=subprocess.CompletedProcess([], 36, stdout="", stderr="User interaction is not allowed."),
        ):
            with self.assertRaises(KeyStoreError):
                ks.get_key("proj-x")

        # Valid read -> 32 bytes
        with mock.patch(
            "gateway.core.keystore.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0, stdout=f"{secret_hex}\n", stderr=""),
        ):
            self.assertEqual(ks.get_key("proj-x"), secret_key)

        # Corrupted value -> KeyStoreError without echoing raw value
        with mock.patch(
            "gateway.core.keystore.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0, stdout="RAW_CORRUPT_VALUE\n", stderr=""),
        ):
            with self.assertRaises(KeyStoreError) as ctx:
                ks.get_key("proj-x")
            self.assertNotIn("RAW_CORRUPT_VALUE", str(ctx.exception))

        # Write error echoing key in stderr -> scrubbed from exception
        with mock.patch(
            "gateway.core.keystore.subprocess.run",
            return_value=subprocess.CompletedProcess([], 51, stdout="", stderr=f"failed near {secret_hex}"),
        ):
            with self.assertRaises(KeyStoreError) as ctx2:
                ks.set_key("proj-x", secret_key)
            self.assertNotIn(secret_hex, str(ctx2.exception))

        # Delete exit 0 -> True, exit 44 -> False, exit 36 -> KeyStoreError
        with mock.patch(
            "gateway.core.keystore.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0, stdout="", stderr=""),
        ):
            self.assertTrue(ks.delete_key("proj-x"))
        with mock.patch(
            "gateway.core.keystore.subprocess.run",
            return_value=subprocess.CompletedProcess([], 44, stdout="", stderr=""),
        ):
            self.assertFalse(ks.delete_key("proj-x"))
        with mock.patch(
            "gateway.core.keystore.subprocess.run",
            return_value=subprocess.CompletedProcess([], 36, stdout="", stderr="denied"),
        ):
            with self.assertRaises(KeyStoreError):
                ks.delete_key("proj-x")

    def test_macos_keychain_atomic_get_or_create_from_none_and_immutable_service(self) -> None:
        ks = MacOSKeychainKeyStore()
        winner_key = bytes([0x99] * 32)
        winner_hex = winner_key.hex()
        seen_inputs: list[str | None] = []

        # P1-1: get_or_create_key must NOT pass `-U`; on exit 45 (errSecDuplicateItem), re-read.
        responses = [
            subprocess.CompletedProcess([], 44, stdout="", stderr=""),  # initial get_key -> None
            subprocess.CompletedProcess([], 45, stdout="", stderr="duplicate item"),  # add without -U -> 45
            subprocess.CompletedProcess([], 0, stdout=f"{winner_hex}\n", stderr=""),  # re-read -> winner
        ]

        def fake_race(cmd, **kwargs):
            seen_inputs.append(kwargs.get("input"))
            return responses.pop(0)

        with mock.patch("gateway.core.keystore.subprocess.run", side_effect=fake_race):
            got = ks.get_or_create_key("race-mac")
        self.assertEqual(got, winner_key)
        self.assertIsNotNone(seen_inputs[1])
        self.assertIn("add-generic-password -s ", seen_inputs[1] or "")
        self.assertNotIn(" -U ", seen_inputs[1] or "")

        # Exit 45 followed by None fails closed.
        responses_none = [
            subprocess.CompletedProcess([], 44, stdout="", stderr=""),
            subprocess.CompletedProcess([], 45, stdout="", stderr="duplicate"),
            subprocess.CompletedProcess([], 44, stdout="", stderr=""),
        ]
        with mock.patch("gateway.core.keystore.subprocess.run", side_effect=responses_none):
            with self.assertRaises(KeyStoreError):
                ks.get_or_create_key("race-mac-none")

        # P2-1: TimeoutExpired and OSError re-raise with `from None` (no __cause__ retaining buffers).
        secret_key = bytes([0xAA] * 32)
        secret_hex = secret_key.hex()
        with mock.patch(
            "gateway.core.keystore.subprocess.run",
            side_effect=subprocess.TimeoutExpired(["/usr/bin/security", "-i"], 1.0, output=secret_hex),
        ):
            with self.assertRaises(KeyStoreError) as ctx_to:
                ks.set_key("proj-to", secret_key)
            self.assertIsNone(ctx_to.exception.__cause__)
            self.assertNotIn(secret_hex, str(ctx_to.exception))

        with mock.patch(
            "gateway.core.keystore.subprocess.run",
            side_effect=OSError(f"boom {secret_hex}"),
        ):
            with self.assertRaises(KeyStoreError) as ctx_os:
                ks.set_key("proj-os", secret_key)
            self.assertIsNone(ctx_os.exception.__cause__)
            self.assertNotIn(secret_hex, str(ctx_os.exception))

        # P2-1: `service` is read-only and re-validated against newline injection.
        with self.assertRaises(AttributeError):
            ks.service = "injected\nadd-generic-password"  # type: ignore[misc]
        ks._service = "bad\ninject"
        with self.assertRaises(KeyStoreValidationError):
            ks.set_key("proj-inj", secret_key)

        # Linux backend also uses `from None` on TimeoutExpired / OSError and read-only `service`.
        lks = LinuxSecretServiceKeyStore()
        with self.assertRaises(AttributeError):
            lks.service = "injected\nfoo"  # type: ignore[misc]
        with mock.patch(
            "gateway.core.keystore.subprocess.run",
            side_effect=subprocess.TimeoutExpired(["secret-tool"], 1.0, output=secret_hex),
        ):
            with self.assertRaises(KeyStoreError) as ctx_lto:
                lks.set_key("proj-lto", secret_key)
            self.assertIsNone(ctx_lto.exception.__cause__)
            self.assertNotIn(secret_hex, str(ctx_lto.exception))

    def test_linux_secret_service_uses_stdin_never_argv_and_fails_closed(self) -> None:
        ks = LinuxSecretServiceKeyStore()
        self.assertEqual(ks.backend_name, "linux_secret_service")
        secret_key = bytes([0x42] * 32)
        secret_hex = secret_key.hex()

        captured: dict[str, object] = {}

        def fake_store(cmd, **kwargs):
            captured["cmd"] = list(cmd)
            captured["input"] = kwargs.get("input")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch("gateway.core.keystore.subprocess.run", side_effect=fake_store):
            ks.set_key("linux-proj", secret_key)

        self.assertEqual(captured["cmd"][:2], ["secret-tool", "store"])  # type: ignore[index]
        self.assertNotIn(secret_hex, " ".join(captured["cmd"]))  # type: ignore[arg-type]
        self.assertEqual(captured["input"], secret_hex)

        # Not found (rc=1, empty stderr) -> None
        with mock.patch(
            "gateway.core.keystore.subprocess.run",
            return_value=subprocess.CompletedProcess([], 1, stdout="", stderr=""),
        ):
            self.assertIsNone(ks.get_key("linux-proj"))

        # D-Bus/keyring locked error (rc=1 with stderr) -> fail-closed KeyStoreError
        with mock.patch(
            "gateway.core.keystore.subprocess.run",
            return_value=subprocess.CompletedProcess([], 1, stdout="", stderr="Cannot autolaunch D-Bus"),
        ):
            with self.assertRaises(KeyStoreError):
                ks.get_key("linux-proj")

        # Valid lookup -> 32 bytes
        with mock.patch(
            "gateway.core.keystore.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0, stdout=secret_hex, stderr=""),
        ):
            self.assertEqual(ks.get_key("linux-proj"), secret_key)

        # Delete calls lookup then clear
        calls: list[list[str]] = []

        def fake_del(cmd, **kwargs):
            calls.append(list(cmd))
            if cmd[1] == "lookup":
                return subprocess.CompletedProcess(cmd, 0, stdout=secret_hex, stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch("gateway.core.keystore.subprocess.run", side_effect=fake_del):
            self.assertTrue(ks.delete_key("linux-proj"))
        self.assertEqual([c[1] for c in calls], ["lookup", "clear"])

    def test_resolve_default_keystore_selection_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            ks_file = resolve_default_keystore(key_file_dir=root / "kdir")
            self.assertIsInstance(ks_file, KeyFileKeyStore)

        with (
            mock.patch("gateway.core.keystore.sys.platform", "darwin"),
            mock.patch("gateway.core.keystore.os.path.isfile", return_value=True),
            mock.patch("gateway.core.keystore.os.access", return_value=True),
        ):
            ks_mac = resolve_default_keystore()
            self.assertIsInstance(ks_mac, MacOSKeychainKeyStore)

        with (
            mock.patch("gateway.core.keystore.sys.platform", "linux"),
            mock.patch("gateway.core.keystore.shutil.which", return_value="/usr/bin/secret-tool"),
        ):
            ks_lin = resolve_default_keystore()
            self.assertIsInstance(ks_lin, LinuxSecretServiceKeyStore)

        with (
            mock.patch("gateway.core.keystore.sys.platform", "linux"),
            mock.patch("gateway.core.keystore.shutil.which", return_value=None),
        ):
            with self.assertRaises(KeyStoreError):
                resolve_default_keystore()


class AeadHelpersTests(unittest.TestCase):
    def test_aead_roundtrip_fresh_nonce_and_tamper_rejection(self) -> None:
        key = os.urandom(32)
        aad = b"APKM1|demo-proj|masked_mirror_store.v1"
        plaintext = b'{"secret":"Elena Vance"}'

        blob1 = encrypt_aead_payload(plaintext, key=key, aad=aad, aead_cls=_DeterministicTestAEAD)
        blob2 = encrypt_aead_payload(plaintext, key=key, aad=aad, aead_cls=_DeterministicTestAEAD)
        self.assertTrue(blob1.startswith(MIRROR_AEAD_MAGIC))
        self.assertNotEqual(blob1, blob2)  # fresh 96-bit nonce per write
        self.assertNotIn(b"Elena Vance", blob1)
        self.assertEqual(
            decrypt_aead_payload(blob1, key=key, aad=aad, aead_cls=_DeterministicTestAEAD),
            plaintext,
        )

        # Wrong key fails closed
        with self.assertRaises(AirlockSecurityError):
            decrypt_aead_payload(blob1, key=os.urandom(32), aad=aad, aead_cls=_DeterministicTestAEAD)

        # Tampered AAD fails closed
        with self.assertRaises(AirlockSecurityError):
            decrypt_aead_payload(
                blob1,
                key=key,
                aad=b"APKM1|other-proj|masked_mirror_store.v1",
                aead_cls=_DeterministicTestAEAD,
            )

        # Tampered ciphertext fails closed
        tampered = bytearray(blob1)
        tampered[-1] ^= 0x01
        with self.assertRaises(AirlockSecurityError):
            decrypt_aead_payload(bytes(tampered), key=key, aad=aad, aead_cls=_DeterministicTestAEAD)

        # Truncated blob or bad magic fails closed
        with self.assertRaises(AirlockSecurityError):
            decrypt_aead_payload(b"APKM1" + b"\x00" * 10, key=key, aad=aad, aead_cls=_DeterministicTestAEAD)
        with self.assertRaises(AirlockSecurityError):
            decrypt_aead_payload(b"BAD99" + blob1[5:], key=key, aad=aad, aead_cls=_DeterministicTestAEAD)

    def test_aead_missing_cryptography_fails_closed(self) -> None:
        key = os.urandom(32)
        with mock.patch.dict(sys.modules, {"cryptography": None, "cryptography.hazmat": None, "cryptography.hazmat.primitives": None, "cryptography.hazmat.primitives.ciphers": None, "cryptography.hazmat.primitives.ciphers.aead": None}):
            with self.assertRaises(OptionalDependencyError):
                encrypt_aead_payload(b"hello", key=key, aad=b"aad")
            with self.assertRaises(OptionalDependencyError):
                decrypt_aead_payload(MIRROR_AEAD_MAGIC + b"\x00" * 32, key=key, aad=b"aad")

    @unittest.skipIf(importlib.util.find_spec("cryptography") is None, "cryptography package not installed")
    def test_real_cryptography_aes256gcm_roundtrip(self) -> None:
        key = os.urandom(32)
        aad = b"APKM1|real-crypto|masked_mirror_store.v1"
        blob = encrypt_aead_payload(b"real-aesgcm-payload", key=key, aad=aad)
        self.assertTrue(blob.startswith(MIRROR_AEAD_MAGIC))
        self.assertEqual(decrypt_aead_payload(blob, key=key, aad=aad), b"real-aesgcm-payload")
        with self.assertRaises(AirlockSecurityError):
            decrypt_aead_payload(blob, key=os.urandom(32), aad=aad)


class EncryptedProjectPseudonymStoreAndMigrationTests(unittest.TestCase):
    def test_encrypted_store_roundtrip_manifest_separation_and_fail_closed_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            state_dir = root / "state" / "vault-enc"
            ks = InMemoryKeyStore()

            store = ProjectPseudonymStore(
                state_dir,
                "vault-enc",
                airlock_mode="typed_token",
                encrypt_at_rest=True,
                keystore=ks,
                aead_cls=_DeterministicTestAEAD,
            )
            sess = store.build_airlock_session()
            res = sess.mask("Client: Elena Vance (elena@northbridge.example).")
            self.assertNotIn("Elena Vance", res.masked_text)
            store.sync_from_vault(sess.vault)
            store.real_relpath_to_mirror_relpath["people/Elena Vance.md"] = "people/PERSON_1.md"
            store.mirror_relpath_to_real_relpath["people/PERSON_1.md"] = "people/Elena Vance.md"
            store.file_manifest["people/Elena Vance.md"] = {
                "mtime_ns": 123,
                "size": 45,
                "sha256": "a" * 64,
                "mirror_relpath": "people/PERSON_1.md",
                "sensitivity": "medium",
                "excluded_strict": False,
            }
            store.file_manifest["private/Medical_Record_Elena.md"] = {
                "mtime_ns": 124,
                "size": 88,
                "sha256": "b" * 64,
                "mirror_relpath": "",
                "sensitivity": "strict",
                "excluded_strict": True,
                "strict_reason": "clinical_terms",
            }
            store.base_commit_sha = "1" * 40
            store.policy_fingerprint = "fp-1234"
            saved_path = store.save()

            self.assertEqual(saved_path, state_dir / "pseudonym_map.enc")
            self.assertTrue(saved_path.is_file())
            self.assertFalse((state_dir / "pseudonym_map.json").exists())
            self.assertTrue((state_dir / "mirror_manifest.json").is_file())
            self.assertTrue((state_dir / ".pseudonym_store.lock").is_file())

            # Strict 0700 dir and 0600 file modes on all state files.
            self.assertEqual(stat.S_IMODE(os.lstat(state_dir).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(saved_path).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(state_dir / "mirror_manifest.json").st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(state_dir / ".pseudonym_store.lock").st_mode), 0o600)

            # Raw `.enc` blob starts with APKM1 and hides secret plaintext.
            raw_enc = saved_path.read_bytes()
            self.assertTrue(raw_enc.startswith(MIRROR_AEAD_MAGIC))
            self.assertNotIn(b"Elena Vance", raw_enc)
            self.assertNotIn(b"elena@northbridge.example", raw_enc)
            self.assertNotIn(b"Medical_Record_Elena", raw_enc)

            # P0-1: `mirror_manifest.json` MUST contain strictly path-free, PII-free summary metadata ONLY.
            raw_manifest_text = (state_dir / "mirror_manifest.json").read_text(encoding="utf-8")
            raw_manifest_obj = json.loads(raw_manifest_text)
            self.assertEqual(
                set(raw_manifest_obj.keys()),
                {
                    "schema_version",
                    "project_id",
                    "generation",
                    "encrypted",
                    "tracked_files_count",
                    "strict_excluded_count",
                    "created_at",
                    "updated_at",
                },
            )
            for forbidden in (
                "file_manifest",
                "Elena Vance",
                "people/Elena Vance.md",
                "people/PERSON_1.md",
                "Medical_Record_Elena",
                "clinical_terms",
                "mirror_relpath",
                "strict_reason",
            ):
                self.assertNotIn(forbidden, raw_manifest_text)

            # `load_manifest` works WITHOUT touching or decrypting `pseudonym_map.enc` or keystore!
            with mock.patch.object(ks, "get_key", side_effect=AssertionError("keystore must not be touched")):
                manifest = ProjectPseudonymStore.load_manifest(state_dir, "vault-enc")
            self.assertEqual(manifest["schema_version"], MIRROR_MANIFEST_SCHEMA_VERSION)
            self.assertEqual(manifest["project_id"], "vault-enc")
            self.assertTrue(manifest["encrypted"])
            self.assertEqual(manifest["generation"], 1)
            self.assertEqual(manifest["tracked_files_count"], 2)
            self.assertEqual(manifest["strict_excluded_count"], 1)
            self.assertNotIn("file_manifest", manifest)

            # Encrypted reload round-trip matches 100% including AEAD-authenticated file_manifest/metadata.
            reloaded = ProjectPseudonymStore.load(
                state_dir,
                project_id="vault-enc",
                keystore=ks,
                aead_cls=_DeterministicTestAEAD,
            )
            self.assertTrue(reloaded.encrypt_at_rest)
            self.assertEqual(reloaded.real_to_mask["Elena Vance"], store.real_to_mask["Elena Vance"])
            self.assertEqual(reloaded.real_relpath_to_mirror_relpath, store.real_relpath_to_mirror_relpath)
            self.assertEqual(reloaded.file_manifest, store.file_manifest)
            self.assertEqual(reloaded.strict_excluded_files(), ("private/Medical_Record_Elena.md",))
            self.assertEqual(reloaded.base_commit_sha, "1" * 40)
            self.assertEqual(reloaded.policy_fingerprint, "fp-1234")

            # P0-1: Tampering mirror_manifest.json CANNOT clear file_manifest or excluded_strict!
            tampered_manifest = dict(raw_manifest_obj)
            tampered_manifest["file_manifest"] = {}
            tampered_manifest["tracked_files_count"] = 0
            tampered_manifest["strict_excluded_count"] = 0
            (state_dir / "mirror_manifest.json").write_text(json.dumps(tampered_manifest), encoding="utf-8")
            reloaded_tampered = ProjectPseudonymStore.load(
                state_dir,
                project_id="vault-enc",
                keystore=ks,
                aead_cls=_DeterministicTestAEAD,
            )
            self.assertEqual(reloaded_tampered.file_manifest, store.file_manifest)
            self.assertEqual(reloaded_tampered.strict_excluded_files(), ("private/Medical_Record_Elena.md",))

            # P0-1: Deleting mirror_manifest.json CANNOT clear file_manifest or excluded_strict!
            (state_dir / "mirror_manifest.json").unlink()
            reloaded_no_manifest = ProjectPseudonymStore.load(
                state_dir,
                project_id="vault-enc",
                keystore=ks,
                aead_cls=_DeterministicTestAEAD,
            )
            self.assertEqual(reloaded_no_manifest.file_manifest, store.file_manifest)
            self.assertEqual(reloaded_no_manifest.strict_excluded_files(), ("private/Medical_Record_Elena.md",))
            (state_dir / "mirror_manifest.json").write_text(raw_manifest_text, encoding="utf-8")

            # Fail-closed 1: missing keystore on load() and load_or_create() (NEVER falls back to empty store!).
            with self.assertRaises(MirrorSecurityError):
                ProjectPseudonymStore.load(state_dir, project_id="vault-enc", aead_cls=_DeterministicTestAEAD)
            with self.assertRaises(MirrorSecurityError):
                ProjectPseudonymStore.load_or_create(state_dir, "vault-enc", aead_cls=_DeterministicTestAEAD)

            # Fail-closed 2: wrong key fails closed.
            wrong_ks = InMemoryKeyStore({"vault-enc": os.urandom(32)})
            with self.assertRaises(MirrorSecurityError):
                ProjectPseudonymStore.load(
                    state_dir,
                    project_id="vault-enc",
                    keystore=wrong_ks,
                    aead_cls=_DeterministicTestAEAD,
                )

            # Fail-closed 3: missing key in keystore fails closed.
            with self.assertRaises(MirrorSecurityError):
                ProjectPseudonymStore.load(
                    state_dir,
                    project_id="vault-enc",
                    keystore=InMemoryKeyStore(),
                    aead_cls=_DeterministicTestAEAD,
                )

            # Fail-closed 4: tampered ciphertext fails closed.
            orig_bytes = saved_path.read_bytes()
            bad_bytes = bytearray(orig_bytes)
            bad_bytes[-2] ^= 0xFF
            saved_path.write_bytes(bytes(bad_bytes))
            with self.assertRaises(MirrorSecurityError):
                ProjectPseudonymStore.load(
                    state_dir,
                    project_id="vault-enc",
                    keystore=ks,
                    aead_cls=_DeterministicTestAEAD,
                )
            saved_path.write_bytes(orig_bytes)

            # Fail-closed 5: tampered AAD (copied encrypted blob under different project_id).
            other_dir = root / "state" / "other-proj"
            other_dir.mkdir(parents=True)
            (other_dir / "pseudonym_map.enc").write_bytes(orig_bytes)
            other_ks = InMemoryKeyStore({"other-proj": ks.get_key("vault-enc")})  # type: ignore[dict-item]
            with self.assertRaises(MirrorSecurityError):
                ProjectPseudonymStore.load(
                    other_dir,
                    project_id="other-proj",
                    keystore=other_ks,
                    aead_cls=_DeterministicTestAEAD,
                )

            # Fail-closed 6: dual-file state (`pseudonym_map.enc` + `pseudonym_map.json`) fails closed!
            (state_dir / "pseudonym_map.json").write_text("{}", encoding="utf-8")
            with self.assertRaises(MirrorSecurityError):
                ProjectPseudonymStore.load(
                    state_dir,
                    project_id="vault-enc",
                    keystore=ks,
                    aead_cls=_DeterministicTestAEAD,
                )
            (state_dir / "pseudonym_map.json").unlink()

    def test_load_manifest_legacy_fallback_without_mirror_manifest_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            state_dir = root / "legacy_state"
            store = ProjectPseudonymStore(state_dir, "legacy-proj")
            store.file_manifest["notes/a.md"] = {"excluded_strict": True, "strict_reason": "personal_note"}
            store.save()
            # Simulate pre-Phase-2 state with ONLY pseudonym_map.json and no mirror_manifest.json.
            (state_dir / "mirror_manifest.json").unlink()

            manifest = ProjectPseudonymStore.load_manifest(state_dir, "legacy-proj")
            self.assertEqual(manifest["schema_version"], MIRROR_MANIFEST_SCHEMA_VERSION)
            self.assertEqual(manifest["project_id"], "legacy-proj")
            self.assertFalse(manifest["encrypted"])
            self.assertEqual(manifest["tracked_files_count"], 1)
            self.assertEqual(manifest["strict_excluded_count"], 1)
            self.assertNotIn("file_manifest", manifest)

    def test_load_or_create_encrypt_at_rest_fails_closed_on_existing_plaintext(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            state_dir = root / "plain_state"
            ks = InMemoryKeyStore()
            plain = ProjectPseudonymStore(state_dir, "plain-proj")
            plain.save()
            self.assertTrue((state_dir / "pseudonym_map.json").is_file())

            # P1-3: Never silently downgrade encrypt_at_rest=True to existing plaintext pseudonym_map.json.
            with self.assertRaises(MirrorSecurityError):
                ProjectPseudonymStore.load_or_create(
                    state_dir,
                    "plain-proj",
                    encrypt_at_rest=True,
                    keystore=ks,
                    aead_cls=_DeterministicTestAEAD,
                )

    def test_encrypted_rotate_followed_by_sync_preserves_encryption(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            st = root / "state"
            src.mkdir()
            (src / "note.md").write_text("Client: Elena Vance at Northbridge Holdings.\n", encoding="utf-8")

            ks = InMemoryKeyStore()
            cfg = ProjectMirrorConfig(
                project_id="rot-enc",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="vault",
            )
            sync_project_mirror(cfg, encrypt_at_rest=True, keystore=ks, aead_cls=_DeterministicTestAEAD)
            self.assertTrue((st / "pseudonym_map.enc").is_file())
            self.assertFalse((st / "pseudonym_map.json").exists())

            # S3: sync with default encrypt_at_rest=False must preserve encryption on existing `.enc`.
            res2 = sync_project_mirror(cfg, encrypt_at_rest=False, keystore=ks, aead_cls=_DeterministicTestAEAD)
            self.assertEqual(res2.generation, 1)
            self.assertTrue((st / "pseudonym_map.enc").is_file())
            self.assertFalse((st / "pseudonym_map.json").exists())
            reloaded = ProjectPseudonymStore.load(st, project_id="rot-enc", keystore=ks, aead_cls=_DeterministicTestAEAD)
            self.assertTrue(reloaded.encrypt_at_rest)
            self.assertEqual(reloaded.generation, 1)

    def test_atomic_migration_enable_disable_idempotency_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            state_dir = root / "state" / "mig-proj"
            key_dir = root / "separated_keys"
            ks = KeyFileKeyStore(key_dir)

            # Seed a plaintext store.
            store = ProjectPseudonymStore(state_dir, "mig-proj")
            sess = store.build_airlock_session()
            sess.mask("Contact: Clara Lind (clara@cedarline.example).")
            store.sync_from_vault(sess.vault)
            store.file_manifest["notes/contact.md"] = {"excluded_strict": False}
            store.save()
            expected_r2m = dict(store.real_to_mask)
            self.assertTrue((state_dir / "pseudonym_map.json").is_file())

            # Refuse co-located key_dir before touching anything.
            with self.assertRaises(KeyStoreError):
                migrate_pseudonym_store_encryption(
                    state_dir,
                    project_id="mig-proj",
                    enable=True,
                    keystore=KeyFileKeyStore(state_dir),
                    aead_cls=_DeterministicTestAEAD,
                )
            self.assertTrue((state_dir / "pseudonym_map.json").is_file())
            self.assertFalse((state_dir / "pseudonym_map.enc").exists())

            # Rollback safety: if decrypt verification fails mid-migration, plaintext remains intact.
            with mock.patch(
                "gateway.core.masked_mirror.decrypt_aead_payload",
                side_effect=AirlockSecurityError("simulated corruption"),
            ):
                with self.assertRaises(AirlockSecurityError):
                    migrate_pseudonym_store_encryption(
                        state_dir,
                        project_id="mig-proj",
                        enable=True,
                        keystore=ks,
                        aead_cls=_DeterministicTestAEAD,
                    )
            self.assertTrue((state_dir / "pseudonym_map.json").is_file())
            self.assertFalse((state_dir / "pseudonym_map.enc").exists())

            # Migrate plaintext -> encrypted.
            res_on = migrate_pseudonym_store_encryption(
                state_dir,
                project_id="mig-proj",
                enable=True,
                keystore=ks,
                aead_cls=_DeterministicTestAEAD,
            )
            self.assertTrue(res_on["encrypted"])
            self.assertTrue(res_on["changed"])
            self.assertEqual(res_on["backend"], "key_file")
            self.assertTrue((state_dir / "pseudonym_map.enc").is_file())
            self.assertFalse((state_dir / "pseudonym_map.json").exists())
            self.assertTrue(ProjectPseudonymStore.load_manifest(state_dir, "mig-proj")["encrypted"])

            # Idempotent second enable call.
            res_on2 = migrate_pseudonym_store_encryption(
                state_dir,
                project_id="mig-proj",
                enable=True,
                keystore=ks,
                aead_cls=_DeterministicTestAEAD,
            )
            self.assertTrue(res_on2["encrypted"])
            self.assertFalse(res_on2["changed"])

            # Reload encrypted store and verify mappings preserved 100%.
            enc_loaded = ProjectPseudonymStore.load(
                state_dir,
                project_id="mig-proj",
                keystore=ks,
                aead_cls=_DeterministicTestAEAD,
            )
            self.assertEqual(enc_loaded.real_to_mask, expected_r2m)

            # Migrate encrypted -> plaintext with delete_key_on_disable=True.
            res_off = migrate_pseudonym_store_encryption(
                state_dir,
                project_id="mig-proj",
                enable=False,
                keystore=ks,
                delete_key_on_disable=True,
                aead_cls=_DeterministicTestAEAD,
            )
            self.assertFalse(res_off["encrypted"])
            self.assertTrue(res_off["changed"])
            self.assertTrue(res_off["key_deleted"])
            self.assertTrue((state_dir / "pseudonym_map.json").is_file())
            self.assertFalse((state_dir / "pseudonym_map.enc").exists())
            self.assertFalse(ProjectPseudonymStore.load_manifest(state_dir, "mig-proj")["encrypted"])
            self.assertIsNone(ks.get_key("mig-proj"))

            plain_loaded = ProjectPseudonymStore.load(state_dir, project_id="mig-proj")
            self.assertEqual(plain_loaded.real_to_mask, expected_r2m)

    def test_encrypted_sync_diff_apply_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            st = root / "state"
            src.mkdir()
            (src / "note.md").write_text("Meeting with Elena Vance at Northbridge Holdings.\n", encoding="utf-8")

            ks = InMemoryKeyStore()
            cfg = ProjectMirrorConfig(
                project_id="e2e-enc",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="vault",
            )
            sync_res = sync_project_mirror(
                cfg,
                encrypt_at_rest=True,
                keystore=ks,
                aead_cls=_DeterministicTestAEAD,
            )
            self.assertEqual(sync_res.synced_files, 1)
            self.assertTrue((st / "pseudonym_map.enc").is_file())
            self.assertFalse((st / "pseudonym_map.json").exists())

            # Edit mirror note, inspect diff, and apply back cleanly using keystore.
            mir_note = mir / "note.md"
            mir_note.write_text(mir_note.read_text(encoding="utf-8") + "Follow-up confirmed.\n", encoding="utf-8")
            diff_rep = inspect_mirror_diff(cfg, keystore=ks, aead_cls=_DeterministicTestAEAD)
            self.assertEqual(len(diff_rep.files), 1)
            self.assertIn("Elena Vance", diff_rep.files[0].restored_content or "")

            apply_res = apply_mirror_diff(cfg, keystore=ks, aead_cls=_DeterministicTestAEAD)
            self.assertEqual(apply_res.applied_files, ("note.md",))
            self.assertIn("Follow-up confirmed.", (src / "note.md").read_text(encoding="utf-8"))
            self.assertTrue((st / "pseudonym_map.enc").is_file())
            self.assertFalse((st / "pseudonym_map.json").exists())


class CliMirrorEncryptTests(unittest.TestCase):
    def test_cli_mirror_encrypt_status_enable_disable_and_all(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            mirrors_root = root / "mirrors"
            key_dir = root / "keys"
            src = root / "repo"
            src.mkdir()
            (src / "readme.md").write_text("Contact: Jonas Mercer (jonas@oakridge.example).\n", encoding="utf-8")

            cfg = ProjectMirrorConfig(
                project_id="cli-enc-proj",
                source_root=src,
                mirror_root=mirrors_root / "worktrees" / "cli-enc-proj",
                state_dir=mirrors_root / "state" / "cli-enc-proj",
                profile="vault",
            )
            res = sync_project_mirror(cfg)
            reg = MirrorProjectRegistry.load_or_create(mirrors_root)
            reg.upsert(cfg, res)
            reg.save()

            def _run_cli(argv: list[str]) -> tuple[int, str, str]:
                out = io.StringIO()
                err = io.StringIO()
                with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
                    rc = v2_cli.main(argv)
                return rc, out.getvalue(), err.getvalue()

            # 1. --status before encryption
            rc, out, _ = _run_cli([
                "mirror", "encrypt",
                "--mirrors-root", str(mirrors_root),
                "--settings-path", ":memory:",
                "--project", "cli-enc-proj",
                "--status", "--json",
            ])
            self.assertEqual(rc, 0)
            st0 = json.loads(out)
            self.assertFalse(st0["encrypted"])
            self.assertTrue(st0["json_exists"])

            # 2. --delete-key without --disable rejected
            rc_bad, _, err_bad = _run_cli([
                "mirror", "encrypt",
                "--mirrors-root", str(mirrors_root),
                "--settings-path", ":memory:",
                "--project", "cli-enc-proj",
                "--status", "--delete-key",
            ])
            self.assertEqual(rc_bad, 2)
            self.assertIn("--delete-key", err_bad)

            # 3. --enable via CLI (inject deterministic AEAD so test runs stdlib-only without cryptography)
            orig_enc = encrypt_aead_payload
            orig_dec = decrypt_aead_payload
            with (
                mock.patch(
                    "gateway.core.masked_mirror.encrypt_aead_payload",
                    side_effect=lambda pt, *, key, aad, aead_cls=None: orig_enc(pt, key=key, aad=aad, aead_cls=_DeterministicTestAEAD),
                ),
                mock.patch(
                    "gateway.core.masked_mirror.decrypt_aead_payload",
                    side_effect=lambda blob, *, key, aad, aead_cls=None: orig_dec(blob, key=key, aad=aad, aead_cls=_DeterministicTestAEAD),
                ),
                mock.patch(
                    "gateway.core.entity_seeder.encrypt_aead_payload",
                    side_effect=lambda pt, *, key, aad, aead_cls=None: orig_enc(pt, key=key, aad=aad, aead_cls=_DeterministicTestAEAD),
                ),
                mock.patch(
                    "gateway.core.entity_seeder.decrypt_aead_payload",
                    side_effect=lambda blob, *, key, aad, aead_cls=None: orig_dec(blob, key=key, aad=aad, aead_cls=_DeterministicTestAEAD),
                ),
            ):
                rc1, out1, err1 = _run_cli([
                    "mirror", "encrypt",
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", ":memory:",
                    "--project", "cli-enc-proj",
                    "--enable",
                    "--key-dir", str(key_dir),
                    "--json",
                ])
                self.assertEqual(rc1, 0, f"stderr={err1}")
                en_payload = json.loads(out1)
                self.assertTrue(en_payload["encrypted"])
                self.assertTrue(en_payload["changed"])

                # `mirror status` works on encrypted store without touching keystore AND reports real git diff count!
                with mock.patch("gateway.core.keystore.resolve_default_keystore", side_effect=AssertionError("status must not touch keystore")):
                    rc_st, out_st, _ = _run_cli([
                        "mirror", "status",
                        "--mirrors-root", str(mirrors_root),
                        "--settings-path", ":memory:",
                        "--project", "cli-enc-proj",
                        "--json",
                    ])
                self.assertEqual(rc_st, 0)
                st_payload = json.loads(out_st)
                self.assertTrue(st_payload["initialized"])
                self.assertTrue(st_payload["encrypted"])
                self.assertEqual(st_payload["tracked_files"], 1)
                self.assertEqual(st_payload["pending_diff_files"], 0)

                # S3 + P1-4: CLI mirror sync, diff, status (real pending count=1), apply on encrypted mirror with --key-dir!
                rc_sync, out_sync, err_sync = _run_cli([
                    "mirror", "sync",
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", ":memory:",
                    "--project", "cli-enc-proj",
                    "--key-dir", str(key_dir),
                    "--json",
                ])
                self.assertEqual(rc_sync, 0, f"stderr={err_sync}")
                self.assertEqual(json.loads(out_sync)["project_id"], "cli-enc-proj")

                mir_readme = cfg.mirror_root / "readme.md"
                mir_readme.write_text(mir_readme.read_text(encoding="utf-8") + "CLI follow-up.\n", encoding="utf-8")

                # `mirror status` reports real pending_diff_files=1 on encrypted mirror without touching keystore!
                rc_st_dirty, out_st_dirty, _ = _run_cli([
                    "mirror", "status",
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", ":memory:",
                    "--project", "cli-enc-proj",
                    "--json",
                ])
                self.assertEqual(rc_st_dirty, 0)
                self.assertEqual(json.loads(out_st_dirty)["pending_diff_files"], 1)

                rc_diff, out_diff, err_diff = _run_cli([
                    "mirror", "diff",
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", ":memory:",
                    "--project", "cli-enc-proj",
                    "--key-dir", str(key_dir),
                    "--json",
                ])
                self.assertEqual(rc_diff, 0, f"stderr={err_diff}")
                diff_obj = json.loads(out_diff)
                self.assertEqual(len(diff_obj["files"]), 1)

                rc_apply, out_apply, err_apply = _run_cli([
                    "mirror", "apply",
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", ":memory:",
                    "--project", "cli-enc-proj",
                    "--key-dir", str(key_dir),
                    "--json",
                ])
                self.assertEqual(rc_apply, 0, f"stderr={err_apply}")
                self.assertEqual(json.loads(out_apply)["applied_count"], 1)
                self.assertIn("CLI follow-up.", (src / "readme.md").read_text(encoding="utf-8"))
                self.assertTrue((cfg.state_dir / "pseudonym_map.enc").is_file())
                self.assertFalse((cfg.state_dir / "pseudonym_map.json").exists())

                # P0-1: build_mirror_strict_excluded_provider resolves strict files via keystore and fails cleanly when locked.
                (src / "medical_notes.md").write_text("Patient diagnosis: HbA1c 48 mmol/mol, insulin 8 units.\n", encoding="utf-8")
                rc_sync2, _, err_sync2 = _run_cli([
                    "mirror", "sync",
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", ":memory:",
                    "--project", "cli-enc-proj",
                    "--key-dir", str(key_dir),
                    "--json",
                ])
                self.assertEqual(rc_sync2, 0, f"stderr={err_sync2}")
                # Ensure strict path is NOT in mirror_manifest.json!
                self.assertNotIn("medical_notes.md", (cfg.state_dir / "mirror_manifest.json").read_text(encoding="utf-8"))
                prov_ok = v2_cli.build_mirror_strict_excluded_provider(mirrors_root, key_file_dir=key_dir)
                self.assertEqual(prov_ok(), ["medical_notes.md"])
                # Failing cleanly when keystore is locked/unavailable returns [] without crashing.
                with mock.patch("gateway.core.keystore.resolve_default_keystore", side_effect=KeyStoreError("locked")):
                    prov_locked = v2_cli.build_mirror_strict_excluded_provider(mirrors_root)
                    self.assertEqual(prov_locked(), [])

                # `--all --status`
                rc_all, out_all, _ = _run_cli([
                    "mirror", "encrypt",
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", ":memory:",
                    "--all", "--status", "--json",
                ])
                self.assertEqual(rc_all, 0)
                all_payload = json.loads(out_all)
                self.assertEqual(len(all_payload["projects"]), 1)
                self.assertTrue(all_payload["projects"][0]["encrypted"])

                # `--disable --delete-key`
                rc2, out2, err2 = _run_cli([
                    "mirror", "encrypt",
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", ":memory:",
                    "--project", "cli-enc-proj",
                    "--disable",
                    "--key-dir", str(key_dir),
                    "--delete-key",
                    "--json",
                ])
                self.assertEqual(rc2, 0, f"stderr={err2}")
                dis_payload = json.loads(out2)
                self.assertFalse(dis_payload["encrypted"])
                self.assertTrue(dis_payload["changed"])
                self.assertTrue(dis_payload["key_deleted"])
                self.assertFalse((key_dir / "cli-enc-proj.key").exists())

                # P1-4: Plaintext mirror CLI sync/diff MUST NEVER touch resolve_default_keystore!
                with mock.patch("gateway.core.keystore.resolve_default_keystore", side_effect=AssertionError("plaintext must not touch keystore")):
                    rc_ps, _, err_ps = _run_cli([
                        "mirror", "sync",
                        "--mirrors-root", str(mirrors_root),
                        "--settings-path", ":memory:",
                        "--project", "cli-enc-proj",
                        "--json",
                    ])
                    self.assertEqual(rc_ps, 0, f"stderr={err_ps}")

                # P1-4: mirror status returns pending_diff_files=None when mirror .git is unavailable.
                shutil.rmtree(cfg.mirror_root / ".git")
                rc_nogit, out_nogit, _ = _run_cli([
                    "mirror", "status",
                    "--mirrors-root", str(mirrors_root),
                    "--settings-path", ":memory:",
                    "--project", "cli-enc-proj",
                    "--json",
                ])
                self.assertEqual(rc_nogit, 0)
                self.assertIsNone(json.loads(out_nogit)["pending_diff_files"])


class HardFloorPhase2RegressionTests(unittest.TestCase):
    def test_unquoted_parens_password_vs_outer_enclosing_parens(self) -> None:
        sess = AirlockSession("hf-parens", config=AirlockConfig(mode="typed_token", strict_outbound_leak_check=True))

        # Embedded balanced parens in unquoted password must mask completely.
        r1 = sess.mask("DB_PASSWORD=myPass(word)123")
        self.assertEqual([(s.label, s.text) for s in r1.spans], [("SECRET", "myPass(word)123")])
        self.assertNotIn("123", r1.masked_text)

        # Outer enclosing parens must NOT be swallowed into the secret.
        r2 = sess.mask("(DB_PASSWORD=secret123)")
        self.assertEqual([(s.label, s.text) for s in r2.spans], [("SECRET", "secret123")])
        self.assertTrue(r2.masked_text.startswith("(DB_PASSWORD="))
        self.assertTrue(r2.masked_text.endswith(")"))

        # Both outer enclosing AND internal balanced parens.
        r3 = sess.mask("(DB_PASSWORD=myPass(word)123)")
        self.assertEqual([(s.label, s.text) for s in r3.spans], [("SECRET", "myPass(word)123")])
        self.assertTrue(r3.masked_text.endswith(")"))

        # Standalone redactor.py parity.
        self.assertEqual(redactor.redact_pii_and_secrets("password=myPass(word)123"), "password=[SECRET_REDACTED]")
        self.assertEqual(redactor.redact_pii_and_secrets("(password=secret123)"), "(password=[SECRET_REDACTED])")

        # P2-4: hard_redact_mirror_text balanced-parens parity (no `)123` leak).
        hr1, cnt1 = hard_redact_mirror_text("password=myPass(word)123")
        self.assertEqual(hr1, "password=[SECRET_REDACTED]")
        self.assertEqual(cnt1.get("SECRET"), 1)
        hr1_code, cnt1_code = hard_redact_mirror_text("password=myPass(word)123", preserve_code_syntax=True)
        self.assertEqual(hr1_code, "password=[SECRET_REDACTED]")
        self.assertEqual(cnt1_code.get("SECRET"), 1)
        hr2, _ = hard_redact_mirror_text("(password=secret123)")
        self.assertEqual(hr2, "(password=[SECRET_REDACTED])")

    def test_url_fragment_token_stops_at_amp_without_breaking_password_amp(self) -> None:
        sess = AirlockSession("hf-url", config=AirlockConfig(mode="typed_token", strict_outbound_leak_check=True))

        r_url = sess.mask("callback = 'https://app.example.com/#/oauth?access_token=synthOAuthTok_9988776655&state=ok'")
        self.assertEqual([(s.label, s.text) for s in r_url.spans], [("SECRET", "synthOAuthTok_9988776655")])
        self.assertIn("&state=ok", r_url.masked_text)

        # Unquoted non-URL passwords containing `&` (including `&key=`) or `#` remain intact.
        for sample, expected_secret in (
            ("DB_PASSWORD=Tr0ub4dor&3!Synth", "Tr0ub4dor&3!Synth"),
            ("DB_PASSWORD=Tr0ub4dor&a=3!Synth", "Tr0ub4dor&a=3!Synth"),
            ("DB_PASSWORD=abc12&x=999", "abc12&x=999"),
            ("_DB_PASSWORD=LeadUnder#8877Synth", "LeadUnder#8877Synth"),
        ):
            r = sess.mask(sample)
            self.assertEqual([(s.label, s.text) for s in r.spans], [("SECRET", expected_secret)], sample)
            self.assertNotIn(expected_secret, r.masked_text)
            with self.assertRaises(AirlockSecurityError):
                sess.verify_no_outbound_leaks(sample)
        self.assertEqual(redactor.redact_pii_and_secrets("password=Tr0ub4dor&a=3!Synth"), "password=[SECRET_REDACTED]")
        self.assertEqual(redactor.redact_pii_and_secrets("password=abc12&x=999"), "password=[SECRET_REDACTED]")

    def test_redactor_leak_guard_parity_on_env_lookups_and_interpolations(self) -> None:
        sess = AirlockSession("hf-env", config=AirlockConfig(mode="typed_token", strict_outbound_leak_check=True))
        py_code = 'db_password = os.environ.get("DB_PASSWORD")\napi_key = settings.api_key\nclient_secret = config.client_secret'
        yaml_code = "env:\n  DB_PASSWORD: ${DB_PASSWORD}\n  API_TOKEN: $API_TOKEN\n  CLIENT_SECRET: ${CLIENT_SECRET}"

        for snippet in (py_code, yaml_code):
            res = sess.mask(snippet)
            self.assertEqual(res.spans, ())
            self.assertEqual(res.masked_text, snippet)
            self.assertEqual(redactor.redact_pii_and_secrets(snippet), snippet)

        # P1-2: Code-expression bypasses MUST be redacted & fail closed in BOTH airlock.py and redactor.py!
        for sample, secret_val in (
            ("DB_PASSWORD=my.Pass(word)", "my.Pass(word)"),
            ("DB_PASSWORD=myPass()", "myPass()"),
            ("password = my_obj.get_pw(SuperSecret99!)", "my_obj.get_pw(SuperSecret99!)"),
        ):
            res = sess.mask(sample)
            self.assertEqual([(s.label, s.text) for s in res.spans], [("SECRET", secret_val)], sample)
            self.assertNotIn(secret_val, res.masked_text)
            with self.assertRaises(AirlockSecurityError):
                sess.verify_no_outbound_leaks(sample)
            red_sample = sample.replace("DB_PASSWORD", "password")
            self.assertNotIn(secret_val, redactor.redact_pii_and_secrets(red_sample))

    def test_non_pii_id_prefix_regex_linear_no_redos(self) -> None:
        # P2-3: Ensure _NON_PII_ID_PREFIX_RE runs in linear time (<50 ms, locally <5 ms) on n=20000 spaces.
        adversarial = "order" + (" " * 20_000) + "x"
        for label, rx in (
            ("airlock", airlock_mod._NON_PII_ID_PREFIX_RE),
            ("redactor", redactor._NON_PII_ID_PREFIX_RE),
            ("masked_mirror", masked_mirror_mod._NON_PII_ID_PREFIX_RE),
        ):
            t0 = time.perf_counter()
            self.assertIsNone(rx.search(adversarial), label)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertLess(elapsed_ms, 50.0, f"{label} _NON_PII_ID_PREFIX_RE slow: {elapsed_ms:.2f} ms")

    def test_sk_hynix_slug_not_secret_and_dutch_compound_prefixes_not_bsn(self) -> None:
        sess = AirlockSession("hf-fp", config=AirlockConfig(mode="typed_token", strict_outbound_leak_check=True))

        slug_txt = "Benchmarked storage drive sk-hynix-nvme-ssd and sk-hynix-platinum-p41-2tb at 7 GB/s."
        r_slug = sess.mask(slug_txt)
        self.assertEqual(r_slug.spans, ())
        self.assertEqual(redactor.redact_pii_and_secrets(slug_txt), slug_txt)

        # Real provider sk- keys remain 100% caught.
        for real_key in (
            "sk-proj-syntheticTestKey99887766554433",
            "sk-ant-api03-syntheticKey1234567890",
            "sk-1234567890abcdef123456",
            "sk-AbCdEf1234567890GhIj",
        ):
            r_real = sess.mask(f"key {real_key}")
            self.assertEqual([(s.label, s.text) for s in r_real.spans], [("SECRET", real_key)])
            self.assertIn("[SECRET_REDACTED]", redactor.redact_pii_and_secrets(f"key {real_key}"))

        # Dutch compound prefixes (`factuurnummer`, `ordernummer`, `klantnummer`) are not BSNs.
        for prefix in ("factuurnummer", "ordernummer", "klantnummer"):
            txt = f"Betreft {prefix} 123456782."
            r_nl = sess.mask(txt)
            self.assertEqual([s for s in r_nl.spans if s.label == "NATIONAL_ID"], [])
            self.assertEqual(redactor.redact_pii_and_secrets(txt), txt)

        # Real labeled and standalone BSN remain caught.
        r_bsn = sess.mask("BSN: 123456782")
        self.assertEqual([(s.label, s.text) for s in r_bsn.spans], [("NATIONAL_ID", "123456782")])


if __name__ == "__main__":
    unittest.main()
