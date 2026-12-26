"""Separated 256-bit OS Keystore for encrypted Masked Mirror pseudonym maps (stdlib only).

Provides NIST Post-Quantum Level 5 symmetric (256-bit / 32-byte) wrapping-key
storage physically separated from `state_dir / "pseudonym_map.enc"`:

- ``MirrorKeyStore`` protocol (`get_key`, `get_or_create_key`, `set_key`,
  `delete_key`, `backend_name`).
- ``MacOSKeychainKeyStore``: uses `/usr/bin/security` and writes secrets ONLY
  via `/usr/bin/security -i` stdin piping so key material NEVER appears in
  command-line `argv` (`ps aux`). Distinguishes not-found (exit code 44) from
  locked/denied Keychain errors (fail-closed ``KeyStoreError``).
- ``LinuxSecretServiceKeyStore``: uses `secret-tool` (`lookup` / `store` via
  stdin pipe / `clear`), failing closed on D-Bus or keyring errors.
- ``KeyFileKeyStore``: explicit separated `0700` directory + `0600` regular file
  backend (`O_NOFOLLOW | O_NONBLOCK`, `S_ISREG`, atomic `O_CREAT | O_EXCL`,
  descriptor `os.fchmod`, zero pathname `os.chmod`) for headless servers.
  Enforces directory separation via `validate_separated_from(state_dir)`.
- ``InMemoryKeyStore``: deterministic thread-safe helper for unit tests.
- ``resolve_default_keystore``: explicit `KeyFileKeyStore` -> macOS Keychain ->
  Linux Secret Service -> fail-closed ``KeyStoreError`` (never falls back to
  unseparated plaintext).
"""

from __future__ import annotations

import errno
import importlib.util
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from .contracts import ContractValidationError, CoreGatewayError, VaultSecurityError
from .telemetry import (
    atomic_write_nofollow,
    open_dir_nofollow,
    open_parent_dir_nofollow,
    read_regular_file_nofollow,
    read_regular_file_stat_nofollow,
    reject_symlinks,
)

KEY_BYTES = 32
DEFAULT_KEYCHAIN_SERVICE = "ai-privacy-kit.mirror-key"
DEFAULT_KEYSTORE_TIMEOUT_S = 15.0
MAX_KEY_FILE_BYTES = 256
MAX_SECRET_KEY_FILE_BYTES = 4096
VALID_KEYSTORE_BACKENDS: frozenset[str] = frozenset(
    {"macos_keychain", "linux_secret_service", "key_file", "none"}
)
DEFAULT_PSEUDONYM_CIPHER = "AES-256-GCM"
DEFAULT_PSEUDONYM_PQ_LEVEL = "NIST Level 5 (128-bit quantum symmetric)"

_SAFE_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SAFE_SERVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_HEX_KEY_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class KeyStoreError(CoreGatewayError):
    """Raised fail-closed on keystore access, integrity, symlink, or separation failures."""


class KeyStoreValidationError(KeyStoreError):
    """Raised on invalid `project_id`, service name, or key length/type."""


def validate_project_id(project_id: str) -> str:
    """Strictly validate a mirror `project_id` slug (no traversal, quotes, whitespace, or control chars)."""
    if not isinstance(project_id, str) or not project_id:
        raise KeyStoreValidationError("project_id must be a non-empty string.")
    if project_id != project_id.strip():
        raise KeyStoreValidationError("project_id must not contain leading or trailing whitespace.")
    if ".." in project_id or not _SAFE_PROJECT_ID_RE.fullmatch(project_id):
        raise KeyStoreValidationError(
            "project_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ without '..' segments."
        )
    return project_id


def validate_key_bytes(key: bytes) -> bytes:
    """Validate a 256-bit (32-byte) symmetric key without ever echoing raw key material."""
    if not isinstance(key, (bytes, bytearray)):
        raise KeyStoreValidationError("Mirror encryption key must be bytes.")
    if len(key) != KEY_BYTES:
        raise KeyStoreValidationError(
            f"Mirror encryption key must be exactly {KEY_BYTES} bytes (256-bit)."
        )
    return bytes(key)


def _validate_service_name(service: str) -> str:
    if not isinstance(service, str) or not _SAFE_SERVICE_RE.fullmatch(service):
        raise KeyStoreValidationError(
            "Keystore service name must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$."
        )
    return service


def _decode_hex_key(raw: str, *, source: str) -> bytes:
    """Decode a 64-character hex string into exactly 32 key bytes without leaking raw text on error."""
    if not isinstance(raw, str):
        raise KeyStoreError(f"Key material from {source} is not valid text.")
    cleaned = raw.rstrip("\r\n")
    if not _HEX_KEY_RE.fullmatch(cleaned):
        raise KeyStoreError(
            f"Stored key in {source} is corrupted or not a valid 256-bit hex key."
        )
    try:
        decoded = bytes.fromhex(cleaned)
    except ValueError:
        raise KeyStoreError(f"Stored key in {source} could not be decoded as hex.") from None
    if len(decoded) != KEY_BYTES:
        raise KeyStoreError(f"Stored key in {source} has invalid length (expected {KEY_BYTES} bytes).")
    return decoded


def _scrub_key_from_message(message: str, key_hex: str) -> str:
    """Ensure raw key hex never appears in error diagnostics."""
    if not message:
        return ""
    scrubbed = message.replace(key_hex, "[KEY_REDACTED]")
    scrubbed = scrubbed.replace(key_hex.upper(), "[KEY_REDACTED]")
    scrubbed = scrubbed.replace(key_hex.lower(), "[KEY_REDACTED]")
    return scrubbed.strip()[:240]


def _is_subpath(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


@runtime_checkable
class MirrorKeyStore(Protocol):
    """Protocol for separated 256-bit per-project wrapping-key storage."""

    @property
    def backend_name(self) -> str:
        ...

    def get_key(self, project_id: str) -> bytes | None:
        ...

    def get_or_create_key(self, project_id: str) -> bytes:
        ...

    def set_key(self, project_id: str, key: bytes) -> None:
        ...

    def delete_key(self, project_id: str) -> bool:
        ...


class MacOSKeychainKeyStore:
    """macOS Keychain keystore using `/usr/bin/security` with stdin-piped secret writes.

    Security invariants:
    - Secret key hex is NEVER passed on command-line `argv`. Writes use
      `/usr/bin/security -i` and pipe `add-generic-password -U -s ... -a ... -w <hex>\\n`
      strictly over `stdin`.
    - Reads distinguish `errSecItemNotFound` (exit code 44 -> `None`) from locked
      or access-denied Keychain states (fail-closed `KeyStoreError`).
    - Raw key bytes/hex are never included in exceptions or logs.
    """

    def __init__(
        self,
        *,
        service: str = DEFAULT_KEYCHAIN_SERVICE,
        security_bin: str = "/usr/bin/security",
        timeout_s: float = DEFAULT_KEYSTORE_TIMEOUT_S,
    ) -> None:
        self._service = _validate_service_name(service)
        if not isinstance(security_bin, str) or not security_bin.strip():
            raise KeyStoreValidationError("security_bin must be a non-empty path.")
        self.security_bin = security_bin.strip()
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or timeout_s <= 0:
            raise KeyStoreValidationError("timeout_s must be a positive number.")
        self.timeout_s = float(timeout_s)

    @property
    def service(self) -> str:
        return self._service

    @property
    def backend_name(self) -> str:
        return "macos_keychain"

    @staticmethod
    def _account_for(project_id: str) -> str:
        pid = validate_project_id(project_id)
        return f"project:{pid}"

    def _run_security(
        self,
        args: list[str],
        *,
        stdin_text: str | None = None,
        secret_hex: str = "",
    ) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                [self.security_bin, *args],
                input=stdin_text,
                capture_output=True,
                text=True,
                shell=False,
                timeout=self.timeout_s,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise KeyStoreError(
                "macOS Keychain operation timed out (Keychain may be locked)."
            ) from None
        except OSError as exc:
            detail = _scrub_key_from_message(str(exc), secret_hex)
            raise KeyStoreError(f"Failed to invoke macOS Keychain CLI: {detail}") from None

    def get_key(self, project_id: str) -> bytes | None:
        account = self._account_for(project_id)
        service = _validate_service_name(self._service)
        proc = self._run_security(
            ["find-generic-password", "-s", service, "-a", account, "-w"]
        )
        if proc.returncode == 44:
            return None
        if proc.returncode != 0:
            err = (proc.stderr or "").strip()[:200]
            raise KeyStoreError(
                f"macOS Keychain denied or failed to read key (exit={proc.returncode}): "
                f"{err or 'Keychain may be locked or access denied'}."
            )
        return _decode_hex_key(proc.stdout or "", source="macOS Keychain")

    def set_key(self, project_id: str, key: bytes) -> None:
        account = self._account_for(project_id)
        service = _validate_service_name(self._service)
        raw_key = validate_key_bytes(key)
        key_hex = raw_key.hex()
        # SECURITY CRITICAL: never pass key_hex in argv; pipe command via `security -i` stdin.
        cmd_line = f"add-generic-password -U -s {service} -a {account} -w {key_hex}\n"
        proc = self._run_security(["-i"], stdin_text=cmd_line, secret_hex=key_hex)
        if proc.returncode != 0:
            err = _scrub_key_from_message(proc.stderr or "", key_hex)
            raise KeyStoreError(
                f"macOS Keychain failed to store key (exit={proc.returncode}): "
                f"{err or 'Keychain may be locked or access denied'}."
            )

    def get_or_create_key(self, project_id: str) -> bytes:
        pid = validate_project_id(project_id)
        existing = self.get_key(pid)
        if existing is not None:
            return existing
        account = self._account_for(pid)
        service = _validate_service_name(self._service)
        new_key = os.urandom(KEY_BYTES)
        key_hex = new_key.hex()
        # SECURITY CRITICAL: create without `-U` so a concurrent writer's key is never
        # silently overwritten; on errSecDuplicateItem (exit 45), re-read fail-closed.
        cmd_line = f"add-generic-password -s {service} -a {account} -w {key_hex}\n"
        proc = self._run_security(["-i"], stdin_text=cmd_line, secret_hex=key_hex)
        if proc.returncode == 0:
            return new_key
        if proc.returncode == 45:
            raced = self.get_key(pid)
            if raced is None:
                raise KeyStoreError(
                    "macOS Keychain reported duplicate item (exit=45) during key creation, "
                    "but subsequent key lookup returned None."
                )
            return raced
        err = _scrub_key_from_message(proc.stderr or "", key_hex)
        raise KeyStoreError(
            f"macOS Keychain failed to create key (exit={proc.returncode}): "
            f"{err or 'Keychain may be locked or access denied'}."
        )

    def delete_key(self, project_id: str) -> bool:
        account = self._account_for(project_id)
        service = _validate_service_name(self._service)
        proc = self._run_security(
            ["delete-generic-password", "-s", service, "-a", account]
        )
        if proc.returncode == 44:
            return False
        if proc.returncode != 0:
            err = (proc.stderr or "").strip()[:200]
            raise KeyStoreError(
                f"macOS Keychain failed to delete key (exit={proc.returncode}): {err or 'unknown error'}."
            )
        return True


class LinuxSecretServiceKeyStore:
    """Linux Secret Service keystore using `secret-tool` (`lookup` / stdin `store` / `clear`).

    Concurrency note:
    - In-process `get_or_create_key()` calls are serialized via an internal `threading.Lock()`.
    - `secret-tool store` does not provide a native create-if-absent atomic flag across separate
      OS processes; callers should hold an external per-project advisory lock (such as
      `state_dir / ".pseudonym_store.lock"`) when initializing keys concurrently across processes.
    """

    def __init__(
        self,
        *,
        service: str = DEFAULT_KEYCHAIN_SERVICE,
        secret_tool_bin: str = "secret-tool",
        timeout_s: float = DEFAULT_KEYSTORE_TIMEOUT_S,
    ) -> None:
        self._service = _validate_service_name(service)
        if not isinstance(secret_tool_bin, str) or not secret_tool_bin.strip():
            raise KeyStoreValidationError("secret_tool_bin must be a non-empty binary name or path.")
        self.secret_tool_bin = secret_tool_bin.strip()
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or timeout_s <= 0:
            raise KeyStoreValidationError("timeout_s must be a positive number.")
        self.timeout_s = float(timeout_s)
        self._lock = threading.Lock()

    @property
    def service(self) -> str:
        return self._service

    @property
    def backend_name(self) -> str:
        return "linux_secret_service"

    @staticmethod
    def _account_for(project_id: str) -> str:
        pid = validate_project_id(project_id)
        return f"project:{pid}"

    def _run_secret_tool(
        self,
        args: list[str],
        *,
        stdin_text: str | None = None,
        secret_hex: str = "",
    ) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                [self.secret_tool_bin, *args],
                input=stdin_text,
                capture_output=True,
                text=True,
                shell=False,
                timeout=self.timeout_s,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise KeyStoreError("Linux secret-tool operation timed out.") from None
        except OSError as exc:
            detail = _scrub_key_from_message(str(exc), secret_hex)
            raise KeyStoreError(f"Failed to invoke secret-tool: {detail}") from None

    def get_key(self, project_id: str) -> bytes | None:
        account = self._account_for(project_id)
        service = _validate_service_name(self._service)
        proc = self._run_secret_tool(["lookup", "service", service, "account", account])
        stdout = proc.stdout or ""
        stderr = (proc.stderr or "").strip()
        if proc.returncode == 0:
            if not stdout.strip():
                return None
            return _decode_hex_key(stdout, source="Linux Secret Service")
        # secret-tool lookup exits 1 with empty stdout/stderr when no matching secret exists.
        if proc.returncode == 1 and not stdout.strip() and not stderr:
            return None
        raise KeyStoreError(
            f"Linux Secret Service failed to read key (exit={proc.returncode}): "
            f"{stderr[:200] or 'keyring may be locked or unavailable'}."
        )

    def set_key(self, project_id: str, key: bytes) -> None:
        pid = validate_project_id(project_id)
        account = f"project:{pid}"
        service = _validate_service_name(self._service)
        raw_key = validate_key_bytes(key)
        key_hex = raw_key.hex()
        # SECURITY CRITICAL: pass secret strictly via stdin pipe, never in argv.
        proc = self._run_secret_tool(
            [
                "store",
                f"--label=ai-privacy-kit mirror key ({pid})",
                "service",
                service,
                "account",
                account,
            ],
            stdin_text=key_hex,
            secret_hex=key_hex,
        )
        if proc.returncode != 0:
            err = _scrub_key_from_message(proc.stderr or "", key_hex)
            raise KeyStoreError(
                f"Linux Secret Service failed to store key (exit={proc.returncode}): "
                f"{err or 'keyring may be locked or unavailable'}."
            )

    def get_or_create_key(self, project_id: str) -> bytes:
        """Return existing key or generate and store a new 256-bit key.

        Serialized in-process via `self._lock`; cross-process `secret-tool store` is
        not natively create-if-absent, so callers should serialize cross-process
        initialization with an advisory file lock.
        """
        pid = validate_project_id(project_id)
        with self._lock:
            existing = self.get_key(pid)
            if existing is not None:
                return existing
            new_key = os.urandom(KEY_BYTES)
            self.set_key(pid, new_key)
            return new_key

    def delete_key(self, project_id: str) -> bool:
        pid = validate_project_id(project_id)
        existing = self.get_key(pid)
        if existing is None:
            return False
        account = f"project:{pid}"
        service = _validate_service_name(self._service)
        proc = self._run_secret_tool(["clear", "service", service, "account", account])
        if proc.returncode != 0:
            err = (proc.stderr or "").strip()[:200]
            raise KeyStoreError(
                f"Linux Secret Service failed to clear key (exit={proc.returncode}): {err or 'unknown error'}."
            )
        return True


class KeyFileKeyStore:
    """Explicit separated `0700` directory + `0600` regular key-file store for headless servers.

    Security invariants:
    - Refuses symlinks on any ancestor or target component (`O_NOFOLLOW | O_NONBLOCK`).
    - Verifies `S_ISREG` and strict owner-only mode (`st_mode & 0o077 == 0`) on read.
    - Writes atomically via `O_CREAT | O_EXCL | O_NOFOLLOW`, `os.fchmod(fd, 0o600)`,
      `os.fsync(fd)`, and `os.replace` (zero pathname `os.chmod` calls).
    - `validate_separated_from(state_dir)` refuses co-located or nested key/state dirs.
    """

    def __init__(self, key_dir: Path | str) -> None:
        if not isinstance(key_dir, (Path, str)) or not str(key_dir).strip():
            raise KeyStoreValidationError("key_dir must be a non-empty Path or str.")
        self.key_dir = Path(key_dir)
        reject_symlinks(self.key_dir, error_cls=KeyStoreError, label="key_file_dir")

    @property
    def backend_name(self) -> str:
        return "key_file"

    def key_path(self, project_id: str) -> Path:
        pid = validate_project_id(project_id)
        return self.key_dir / f"{pid}.key"

    def validate_separated_from(self, state_dir: Path | str) -> None:
        """Fail closed if `key_dir` equals, resides inside, or encloses `state_dir`."""
        sdir = Path(state_dir)
        reject_symlinks(self.key_dir, error_cls=KeyStoreError, label="key_file_dir")
        reject_symlinks(sdir, error_cls=KeyStoreError, label="state_dir")

        key_real = Path(os.path.realpath(str(self.key_dir)))
        state_real = Path(os.path.realpath(str(sdir)))
        if (
            key_real == state_real
            or _is_subpath(key_real, state_real)
            or _is_subpath(state_real, key_real)
        ):
            raise KeyStoreError(
                "KeyFileKeyStore directory must be strictly separated from mirror state_dir "
                "(keys cannot be stored in or alongside pseudonym_map.enc)."
            )

    def get_key(self, project_id: str) -> bytes | None:
        target = self.key_path(project_id)
        try:
            parent_fd, leaf_name = open_parent_dir_nofollow(
                target,
                create_missing=False,
                error_cls=KeyStoreError,
                label="key_file",
            )
        except FileNotFoundError:
            return None

        try:
            dir_st = os.fstat(parent_fd)
            if stat.S_IMODE(dir_st.st_mode) & 0o077 != 0:
                raise KeyStoreError(
                    "Key directory permissions are too permissive (group/other bits set); expected 0700."
                )
            flags = os.O_RDONLY
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            if hasattr(os, "O_NONBLOCK"):
                flags |= os.O_NONBLOCK
            try:
                fd = os.open(leaf_name, flags, dir_fd=parent_fd)
            except FileNotFoundError:
                return None
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise KeyStoreError("Refusing symlink key file.") from exc
                raise KeyStoreError(f"Refusing to open key file: {exc}") from exc

            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise KeyStoreError("Key file path is not a regular file (refusing FIFO/device/directory).")
                if stat.S_IMODE(st.st_mode) & 0o077 != 0:
                    raise KeyStoreError(
                        "Key file permissions are too permissive (group/other bits set); expected 0600."
                    )
                if st.st_size > MAX_KEY_FILE_BYTES:
                    raise KeyStoreError("Key file exceeds maximum expected size.")
                chunks: list[bytes] = []
                total = 0
                while True:
                    buf = os.read(fd, MAX_KEY_FILE_BYTES + 1)
                    if not buf:
                        break
                    total += len(buf)
                    if total > MAX_KEY_FILE_BYTES:
                        raise KeyStoreError("Key file exceeded maximum expected size during read.")
                    chunks.append(buf)
                raw_bytes = b"".join(chunks)
            finally:
                os.close(fd)
        finally:
            os.close(parent_fd)

        try:
            raw_text = raw_bytes.decode("ascii")
        except UnicodeDecodeError as exc:
            raise KeyStoreError("Key file contains non-ASCII bytes.") from exc
        return _decode_hex_key(raw_text, source="key file")

    def set_key(self, project_id: str, key: bytes) -> None:
        raw_key = validate_key_bytes(key)
        target = self.key_path(project_id)
        payload = (raw_key.hex() + "\n").encode("ascii")

        parent_fd, leaf_name = open_parent_dir_nofollow(
            target,
            create_missing=True,
            error_cls=KeyStoreError,
            label="key_file",
        )
        try:
            os.fchmod(parent_fd, 0o700)

            try:
                dst_st = os.lstat(leaf_name, dir_fd=parent_fd)
            except FileNotFoundError:
                dst_st = None
            if dst_st is not None:
                if stat.S_ISLNK(dst_st.st_mode):
                    raise KeyStoreError("Refusing symlink target for key file.")
                if not stat.S_ISREG(dst_st.st_mode):
                    raise KeyStoreError("Refusing non-regular target for key file.")

            tmp_name = f".tmp.{os.getpid()}.{secrets.token_hex(6)}"
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(tmp_name, flags, 0o600, dir_fd=parent_fd)
            try:
                os.fchmod(fd, 0o600)
                view = memoryview(payload)
                written = 0
                while written < len(payload):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise KeyStoreError("Short write while saving key file.")
                    written += n
                os.fsync(fd)
            except Exception:
                os.close(fd)
                try:
                    os.unlink(tmp_name, dir_fd=parent_fd)
                except OSError:
                    pass
                raise
            else:
                os.close(fd)

            try:
                dst_st2 = os.lstat(leaf_name, dir_fd=parent_fd)
            except FileNotFoundError:
                dst_st2 = None
            if dst_st2 is not None and (stat.S_ISLNK(dst_st2.st_mode) or not stat.S_ISREG(dst_st2.st_mode)):
                try:
                    os.unlink(tmp_name, dir_fd=parent_fd)
                except OSError:
                    pass
                raise KeyStoreError("Refusing symlink or non-regular target for key file.")

            try:
                if os.replace in os.supports_dir_fd:
                    os.replace(tmp_name, leaf_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                elif os.rename in os.supports_dir_fd and os.name == "posix":
                    os.rename(tmp_name, leaf_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                else:
                    reject_symlinks(target, error_cls=KeyStoreError, label="key_file")
                    os.replace(target.parent / tmp_name, target)
            except Exception:
                try:
                    os.unlink(tmp_name, dir_fd=parent_fd)
                except OSError:
                    pass
                raise
        finally:
            os.close(parent_fd)

    def get_or_create_key(self, project_id: str) -> bytes:
        pid = validate_project_id(project_id)
        existing = self.get_key(pid)
        if existing is not None:
            return existing

        target = self.key_path(pid)
        new_key = os.urandom(KEY_BYTES)
        payload = (new_key.hex() + "\n").encode("ascii")

        parent_fd, leaf_name = open_parent_dir_nofollow(
            target,
            create_missing=True,
            error_cls=KeyStoreError,
            label="key_file",
        )
        raced = False
        try:
            os.fchmod(parent_fd, 0o700)
            tmp_name = f".tmp.{os.getpid()}.{secrets.token_hex(6)}"
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(tmp_name, flags, 0o600, dir_fd=parent_fd)
            try:
                os.fchmod(fd, 0o600)
                view = memoryview(payload)
                written = 0
                while written < len(payload):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise KeyStoreError("Short write while creating key file.")
                    written += n
                os.fsync(fd)
            except Exception:
                os.close(fd)
                try:
                    os.unlink(tmp_name, dir_fd=parent_fd)
                except OSError:
                    pass
                raise
            else:
                os.close(fd)

            # Atomically publish without overwriting an existing key file:
            # os.link fails with EEXIST if a concurrent writer beat us, and
            # guarantees readers never see a partially written key file.
            try:
                if os.link in os.supports_dir_fd:
                    os.link(tmp_name, leaf_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                else:
                    reject_symlinks(target, error_cls=KeyStoreError, label="key_file")
                    os.link(target.parent / tmp_name, target)
            except FileExistsError:
                raced = True
            finally:
                try:
                    os.unlink(tmp_name, dir_fd=parent_fd)
                except OSError:
                    pass
        finally:
            os.close(parent_fd)

        if raced:
            winner = self.get_key(pid)
            if winner is None:
                raise KeyStoreError(
                    "Key file already existed during atomic creation, but subsequent read returned None."
                )
            return winner
        return new_key

    def delete_key(self, project_id: str) -> bool:
        target = self.key_path(project_id)
        try:
            parent_fd, leaf_name = open_parent_dir_nofollow(
                target,
                create_missing=False,
                error_cls=KeyStoreError,
                label="key_file",
            )
        except FileNotFoundError:
            return False

        try:
            try:
                st = os.lstat(leaf_name, dir_fd=parent_fd)
            except FileNotFoundError:
                return False
            if stat.S_ISLNK(st.st_mode):
                raise KeyStoreError("Refusing to delete symlink key file.")
            if not stat.S_ISREG(st.st_mode):
                raise KeyStoreError("Refusing to delete non-regular key file.")
            os.unlink(leaf_name, dir_fd=parent_fd)
            return True
        finally:
            os.close(parent_fd)


class InMemoryKeyStore:
    """Thread-safe deterministic in-memory keystore for unit tests."""

    def __init__(self, initial_keys: dict[str, bytes] | None = None) -> None:
        self._lock = threading.RLock()
        self._keys: dict[str, bytes] = {}
        if initial_keys:
            for pid, key in initial_keys.items():
                self.set_key(pid, key)

    @property
    def backend_name(self) -> str:
        return "in_memory"

    def get_key(self, project_id: str) -> bytes | None:
        pid = validate_project_id(project_id)
        with self._lock:
            val = self._keys.get(pid)
            return bytes(val) if val is not None else None

    def set_key(self, project_id: str, key: bytes) -> None:
        pid = validate_project_id(project_id)
        raw = validate_key_bytes(key)
        with self._lock:
            self._keys[pid] = raw

    def get_or_create_key(self, project_id: str) -> bytes:
        pid = validate_project_id(project_id)
        with self._lock:
            existing = self._keys.get(pid)
            if existing is not None:
                return bytes(existing)
            new_key = os.urandom(KEY_BYTES)
            self._keys[pid] = new_key
            return bytes(new_key)

    def delete_key(self, project_id: str) -> bool:
        pid = validate_project_id(project_id)
        with self._lock:
            return self._keys.pop(pid, None) is not None


def resolve_default_keystore(
    *,
    key_file_dir: Path | str | None = None,
    state_dir: Path | str | None = None,
) -> MirrorKeyStore:
    """Resolve the active separated OS keystore fail-closed (never silently falls back to plaintext)."""
    if key_file_dir is not None:
        ks = KeyFileKeyStore(key_file_dir)
        if state_dir is not None:
            ks.validate_separated_from(state_dir)
        return ks

    if sys.platform == "darwin" and os.path.isfile("/usr/bin/security") and os.access("/usr/bin/security", os.X_OK):
        return MacOSKeychainKeyStore()

    if sys.platform.startswith("linux") and shutil.which("secret-tool"):
        return LinuxSecretServiceKeyStore()

    raise KeyStoreError(
        "No supported OS keystore backend is available on this platform "
        "(macOS `/usr/bin/security` or Linux `secret-tool`). "
        "Pass an explicit separated 0700 key directory via `--key-dir <dir>` / `key_file_dir` "
        "on headless servers; refusing to fall back to unseparated plaintext."
    )


def detect_pseudonym_encryption_capability(
    *,
    keystore: MirrorKeyStore | None = None,
    key_file_dir: Path | str | None = None,
    state_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Read-only detection of AES-256-GCM (`cryptography`) and separated keystore availability.

    Strictly read-only: uses `importlib.util.find_spec` and read-only keystore resolution
    without invoking `/usr/bin/security` or `secret-tool`, showing Keychain prompts, or
    writing any files to disk.
    """
    crypto_available = False
    try:
        if importlib.util.find_spec("cryptography") is not None:
            crypto_available = (
                importlib.util.find_spec("cryptography.hazmat.primitives.ciphers.aead") is not None
            )
    except (ImportError, ValueError):
        crypto_available = False

    backend = "none"
    if keystore is not None:
        ks_be = str(getattr(keystore, "backend_name", "") or "").strip()
        backend = ks_be if ks_be in VALID_KEYSTORE_BACKENDS else "key_file"
    else:
        try:
            resolved = resolve_default_keystore(
                key_file_dir=key_file_dir,
                state_dir=state_dir,
            )
            ks_be = str(getattr(resolved, "backend_name", "") or "").strip()
            backend = ks_be if ks_be in VALID_KEYSTORE_BACKENDS else "key_file"
        except KeyStoreError:
            backend = "none"

    return {
        "cryptography_available": bool(crypto_available),
        "keystore_backend": backend,
        "encryption_available": bool(crypto_available and backend != "none"),
        "cipher": DEFAULT_PSEUDONYM_CIPHER,
        "pq_level": DEFAULT_PSEUDONYM_PQ_LEVEL,
    }


def load_secret_key(
    *,
    api_key: str | None = None,
    api_key_file: Path | str | None = None,
    error_cls: type[Exception] = VaultSecurityError,
) -> str | None:
    """Load an optional local API key from a strict `0600`/`0400` non-symlink regular file or string."""
    if api_key_file is not None:
        target = Path(api_key_file)
        try:
            parent_fd, leaf_name = open_parent_dir_nofollow(
                target,
                create_missing=False,
                error_cls=error_cls,
                label="api key file",
            )
        except FileNotFoundError as exc:
            raise error_cls(f"API key file directory does not exist: {target}") from exc
        try:
            flags = (
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
            )
            try:
                fd = os.open(leaf_name, flags, dir_fd=parent_fd)
            except FileNotFoundError as exc:
                raise error_cls(f"API key file does not exist: {target}") from exc
            except OSError as exc:
                raise error_cls(f"Refusing to open API key file {target}: {exc}") from exc
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise error_cls(f"API key path is not a regular file: {target}")
                mode = stat.S_IMODE(st.st_mode)
                if (st.st_mode & 0o7177) != 0:
                    raise error_cls(
                        f"Refusing insecure API key file permissions ({oct(mode)}); "
                        f"must be owner-only 0600 or 0400 with zero execute, special, group, or world bits."
                    )
                if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
                    raise error_cls("Refusing API key file not owned by current user.")
                if st.st_size > MAX_SECRET_KEY_FILE_BYTES:
                    raise error_cls("API key file exceeds maximum allowed size.")
                chunks: list[bytes] = []
                total = 0
                while True:
                    buf = os.read(fd, MAX_SECRET_KEY_FILE_BYTES + 1 - total)
                    if not buf:
                        break
                    total += len(buf)
                    if total > MAX_SECRET_KEY_FILE_BYTES:
                        raise error_cls("API key file exceeds maximum allowed size.")
                    chunks.append(buf)
                raw = b"".join(chunks)
            finally:
                os.close(fd)
        finally:
            os.close(parent_fd)
        try:
            key_val = raw.decode("utf-8").strip()
        except UnicodeDecodeError as exc:
            raise error_cls("API key file must be valid UTF-8.") from exc
        if not key_val or any(ch.isspace() or ord(ch) < 33 or ord(ch) > 126 for ch in key_val):
            raise error_cls("API key file must contain a non-empty printable ASCII key.")
        return key_val

    if api_key is not None:
        if not isinstance(api_key, str):
            raise ContractValidationError("api_key must be a string or None.")
        cleaned = api_key.strip()
        if not cleaned or any(ch.isspace() or ord(ch) < 33 or ord(ch) > 126 for ch in cleaned):
            raise ContractValidationError("api_key must be a non-empty printable ASCII string.")
        return cleaned
    return None


__all__ = [
    "DEFAULT_KEYCHAIN_SERVICE",
    "DEFAULT_KEYSTORE_TIMEOUT_S",
    "DEFAULT_PSEUDONYM_CIPHER",
    "DEFAULT_PSEUDONYM_PQ_LEVEL",
    "InMemoryKeyStore",
    "KEY_BYTES",
    "KeyFileKeyStore",
    "KeyStoreError",
    "KeyStoreValidationError",
    "LinuxSecretServiceKeyStore",
    "MAX_KEY_FILE_BYTES",
    "MAX_SECRET_KEY_FILE_BYTES",
    "MacOSKeychainKeyStore",
    "MirrorKeyStore",
    "VALID_KEYSTORE_BACKENDS",
    "atomic_write_nofollow",
    "detect_pseudonym_encryption_capability",
    "load_secret_key",
    "open_dir_nofollow",
    "open_parent_dir_nofollow",
    "read_regular_file_nofollow",
    "read_regular_file_stat_nofollow",
    "resolve_default_keystore",
    "validate_key_bytes",
    "validate_project_id",
]
