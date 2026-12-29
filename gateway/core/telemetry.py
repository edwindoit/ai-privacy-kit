"""Local metadata-only "What Left This Machine" audit telemetry ledger (`gateway_audit.v2`).

Security & privacy invariants:
- Python 3 standard library only; zero project-private imports or hardcoded paths.
- Append-only JSONL ledger enforced to strict `0600` permissions via `O_NOFOLLOW`
  + descriptor `os.fchmod(fd, 0o600)` and full ancestor symlink refusal.
- NEVER writes raw prompts, raw responses, secrets, API keys, auth headers, or PII.
- Applies a defense-in-depth redaction and key-stripping safety guard to
  `leaves_machine_summary`, `error_code`, `warnings`, and `provider_calls_metadata`
  before persisting a single byte.
"""

from __future__ import annotations

import errno
import hashlib
import hmac
import json
import os
import re
import stat
import sys
import threading
import uuid
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import secrets
from typing import Any, Literal, Mapping, Sequence

from .contracts import (
    AUDIT_SCHEMA_VERSION,
    ContractValidationError,
    CoreGatewayError,
    GatewayAuditRecord,
    RoutingDecision,
)
from .router import (
    PROVIDER_SECRET_RE as _PROVIDER_SECRET_RE,
    redact_provider_secrets,
)


DEFAULT_RECENT_LIMIT = 25
MAX_RECENT_LIMIT = 500
MAX_SUMMARY_CHARS = 320
MAX_ERROR_CODE_CHARS = 64
MAX_WARNING_CHARS = 240
MAX_AUDIT_LINE_BYTES = 65_536
LOCAL_PATH_REDACTED_MARKER = "[LOCAL_PATH_REDACTED]"

_ABS_PATH_SCRUB_RE = re.compile(
    r"(?:[A-Za-z]:\\[^\s'\"<>|]+|~\/[^\s'\"<>|]+|(?<![A-Za-z0-9_:/])/(?:[A-Za-z0-9._-]+/)+[A-Za-z0-9._-]*)"
)
_SAFE_ERROR_CODE_RE = re.compile(r"[^A-Za-z0-9_.:-]+")
_WHITESPACE_CTRL_RE = re.compile(r"[\r\n\t\x00-\x1f\x7f]+")

# Defense-in-depth redaction patterns for metadata strings (summary, warnings, error codes).
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.IGNORECASE,
)
_AUTH_HEADER_RE = re.compile(
    r"\b(Bearer|Basic)[ \t]+([A-Za-z0-9._~+/=-]{8,})(?![A-Za-z0-9._~+/=-])",
    re.IGNORECASE,
)
_LABELED_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9])(api[_-]?key|api[_-]?secret|client[_-]?secret|access[_-]?token|refresh[_-]?token|"
    r"auth[_-]?token|bearer[_-]?token|secret[_-]?key|private[_-]?key|password|passphrase|token|secret)"
    r"[\"']?[ \t]*[:=][ \t]*(?:([\"'])([^\"'\r\n]{4,})\2|[\"']?([^\s\"'`,;)}]{4,}))",
    re.IGNORECASE,
)
_URL_USERINFO_RE = re.compile(r"(https?://)([^/?#\s@]+)@", re.IGNORECASE)
_URL_SENSITIVE_PARAM_RE = re.compile(
    r"([?&#;](?:token|api_?key|access_?token|secret|password|passwd|pwd|sig|signature|auth|code|key|jwt)=)"
    r"([^&#;\s]+)",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b")
_IBAN_RE = re.compile(
    r"\b[A-Z]{2}\d{2}(?:[ \t-]?[A-Z0-9]{4}){2,7}(?:[ \t-]?[A-Z0-9]{1,4})?\b",
    re.IGNORECASE,
)
_SSN_RE = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
_BSN_LABELED_RE = re.compile(
    r"\b(bsn|burgerservicenummer)\b[ \t:#=-]{0,6}(\d{9}|\d{4}[ .-]\d{2}[ .-]\d{3})\b",
    re.IGNORECASE,
)
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_PHONE_RE = re.compile(r"(?<!\d)\+[1-9]\d{0,2}(?:[ .-]*\(?\d{1,4}\)?){2,5}(?!\d)")

_FORBIDDEN_METADATA_KEYS: frozenset[str] = frozenset({
    "messages",
    "prompt",
    "raw_prompt",
    "raw_messages",
    "content",
    "response",
    "raw_response",
    "completion",
    "text",
    "body",
    "arguments",
    "restored_arguments_json",
    "restored_input_dict",
    "raw_image_data_uri",
    "extracted_text",
    "authorization",
    "api_key",
    "apikey",
    "access_token",
    "bearer_token",
    "token",
    "secret",
    "password",
    "vault_secrets",
    "private_context",
    "hidden_items",
    "original",
})

# Keys whose mapping values represent strictly non-negative integer entity-type counts
# (e.g., {"SECRET": 2, "IBAN": 1}). String values are rejected fail-closed so raw secrets
# can never be smuggled inside a count map.
_ENTITY_COUNT_MAP_KEYS: frozenset[str] = frozenset({
    "permanently_removed_counts",
    "reversibly_masked_counts",
    "entities_masked_counts",
    "permanently_removed",
    "reversibly_masked",
})
_SAFE_ENTITY_LABEL_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_STRICT_ENTITY_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")
_SAFE_TOOL_DECISION_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
MAX_TOOL_DECISIONS_PER_EVENT = 64


class TelemetryError(CoreGatewayError):
    """Base error for audit ledger and telemetry failures."""


class TelemetrySecurityError(TelemetryError):
    """Raised when audit storage violates symlink, file-type, or payload-safety invariants."""


def _is_luhn_number(candidate: str) -> bool:
    digits = [int(ch) for ch in candidate if ch.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    total = 0
    parity = len(digits) % 2
    for idx, d in enumerate(digits):
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (total % 10) == 0


def _redact_card_match(match: re.Match[str]) -> str:
    raw = match.group(0)
    if _is_luhn_number(raw):
        return "[CARD_REDACTED]"
    return raw


def sanitize_audit_text(text: str, *, max_length: int = MAX_SUMMARY_CHARS) -> str:
    """Redact secrets, credentials, and structured PII from an audit string.

    Also flattens control characters/newlines to prevent log-injection and caps length.
    """
    if not isinstance(text, str):
        return ""
    cleaned = _PEM_BLOCK_RE.sub("[SECRET_REDACTED]", text)
    cleaned = _WHITESPACE_CTRL_RE.sub(" ", cleaned).strip()
    cleaned = redact_provider_secrets(cleaned, aggressive=True)
    cleaned = _AUTH_HEADER_RE.sub(r"\1 [AUTH_REDACTED]", cleaned)
    cleaned = _LABELED_SECRET_RE.sub(r"\1=[SECRET_REDACTED]", cleaned)
    cleaned = _URL_USERINFO_RE.sub(r"\1[AUTH_REDACTED]@", cleaned)
    cleaned = _URL_SENSITIVE_PARAM_RE.sub(r"\1[SECRET_REDACTED]", cleaned)
    cleaned = _EMAIL_RE.sub("[EMAIL_REDACTED]", cleaned)
    cleaned = _IBAN_RE.sub("[IBAN_REDACTED]", cleaned)
    cleaned = _SSN_RE.sub("[ID_REDACTED]", cleaned)
    cleaned = _BSN_LABELED_RE.sub(r"\1 [ID_REDACTED]", cleaned)
    cleaned = _CARD_RE.sub(_redact_card_match, cleaned)
    cleaned = _PHONE_RE.sub("[PHONE_REDACTED]", cleaned)
    cleaned = re.sub(r" {2,}", " ", cleaned).strip()
    if max_length > 0 and len(cleaned) > max_length:
        cleaned = cleaned[: max(1, max_length - 3)].rstrip() + "..."
    return cleaned


def _truncate_preserving_path_marker(text: str, *, max_length: int) -> str:
    """Truncate text to `max_length` without slicing `LOCAL_PATH_REDACTED_MARKER` in half."""
    if max_length <= 0 or len(text) <= max_length:
        return text
    marker = LOCAL_PATH_REDACTED_MARKER
    cut = max(1, max_length - 3)
    for match in re.finditer(re.escape(marker), text):
        if match.start() < cut < match.end():
            if match.start() == 0:
                return marker if len(marker) <= max_length else ""
            cut = match.start()
            break
    prefix = text[:cut].rstrip()
    if not prefix:
        return marker if len(marker) <= max_length else ""
    return prefix + "..."


def scrub_host_paths(
    raw: Any,
    *roots: Path | str | None,
    max_length: int = MAX_WARNING_CHARS,
) -> str:
    """Scrub host filesystem roots (including spaced paths), `Path.home()`, absolute paths, and secrets."""
    text = str(raw or "").strip()
    if not text:
        return ""
    exact_roots: list[str] = []
    try:
        home_raw = Path.home()
        exact_roots.append(str(home_raw))
        exact_roots.append(os.path.realpath(str(home_raw)))
    except Exception:
        pass
    for root in roots:
        if root is None:
            continue
        r_str = str(root).strip()
        if not r_str:
            continue
        exact_roots.append(r_str)
        try:
            exact_roots.append(os.path.realpath(r_str))
        except Exception:
            pass
    unique_roots = sorted(
        {r.rstrip("/\\") for r in exact_roots if len(r.rstrip("/\\")) > 1},
        key=len,
        reverse=True,
    )
    scrubbed = text
    re_flags = re.IGNORECASE if sys.platform == "darwin" else 0
    for r_str in unique_roots:
        scrubbed = re.sub(re.escape(r_str), LOCAL_PATH_REDACTED_MARKER, scrubbed, flags=re_flags)
    scrubbed = _ABS_PATH_SCRUB_RE.sub(LOCAL_PATH_REDACTED_MARKER, scrubbed)
    scrubbed = re.sub(
        r"(?:\[LOCAL_PATH_REDACTED\])+(?:/\[LOCAL_PATH_REDACTED\])*",
        LOCAL_PATH_REDACTED_MARKER,
        scrubbed,
    )
    cleaned = sanitize_audit_text(scrubbed, max_length=0)
    return _truncate_preserving_path_marker(cleaned, max_length=max_length)


def sanitize_error_code(error_code: str | None) -> str | None:
    """Normalize and scrub an error code so it never carries raw prompts, secrets, or PII."""
    if error_code is None:
        return None
    if not isinstance(error_code, str):
        raise ContractValidationError("error_code must be a string or None.")
    # Run full PII/secret redaction BEFORE truncating so redaction markers are never sliced in half.
    scrubbed = sanitize_audit_text(error_code, max_length=0)
    if not scrubbed:
        return None
    # If redaction fired, collapse to a generic safe token so partial remnants cannot leak.
    if "_REDACTED]" in scrubbed:
        return "redacted_error"
    safe = _SAFE_ERROR_CODE_RE.sub("_", scrubbed).strip("._:-")
    if not safe:
        return "unknown_error"
    return safe[:MAX_ERROR_CODE_CHARS]


def _sanitize_entity_count_map(value: Mapping[str, Any]) -> dict[str, int]:
    out: dict[str, int] = {}
    for k, v in value.items():
        if not isinstance(k, str):
            continue
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            continue
        label = k.strip()
        if not label or ".." in label or not _STRICT_ENTITY_LABEL_RE.fullmatch(label):
            continue
        scrubbed = sanitize_audit_text(label, max_length=0)
        if not scrubbed or "_REDACTED]" in scrubbed or scrubbed != label:
            continue
        out[label] = v
    return out


def _coerce_nonneg_int(value: Any, *, field_name: str = "count", strict: bool = False) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        if strict:
            raise ContractValidationError(f"{field_name} must be a non-negative integer.")
        return 0
    return value


def sanitize_tool_sink_decisions(value: Any) -> dict[str, int]:
    """Sanitize a metadata-only map of tool-sink decision enum counts (ZERO raw args/PII)."""
    if not isinstance(value, Mapping):
        return {}
    out: dict[str, int] = {}
    for k, v in value.items():
        if not isinstance(k, str):
            continue
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            continue
        code = k.strip().lower()
        if not code or not _SAFE_TOOL_DECISION_RE.fullmatch(code):
            continue
        if v > 0:
            out[code] = out.get(code, 0) + v
    return out


def sanitize_tool_decisions(
    raw: Any,
    *,
    max_items: int = MAX_TOOL_DECISIONS_PER_EVENT,
) -> list[dict[str, Any]]:
    """Sanitize a sequence of `ToolRestoreDecision.to_audit_dict()` records (ZERO raw args/PII)."""
    if not isinstance(raw, (list, tuple)):
        return []
    out: list[dict[str, Any]] = []
    for item in raw[:max_items]:
        if not isinstance(item, Mapping):
            continue
        tool_name = sanitize_audit_text(str(item.get("tool_name") or ""), max_length=96).strip()
        if not tool_name:
            continue
        if "_REDACTED]" in tool_name:
            tool_name = "redacted_tool"
        canon_raw = sanitize_audit_text(
            str(item.get("canonical_tool_name") or tool_name), max_length=96
        ).strip().lower()
        if not canon_raw or "_REDACTED]" in canon_raw:
            canon_raw = "redacted_tool"
        sink_raw = str(item.get("sink_policy") or "").strip().lower()
        sink_policy = "full" if sink_raw == "full" else "none"
        dec_raw = str(item.get("decision") or "").strip().lower()
        decision = dec_raw if _SAFE_TOOL_DECISION_RE.fullmatch(dec_raw) else "unknown"
        restored_count = _coerce_nonneg_int(item.get("restored_count", 0))
        blocked_count = _coerce_nonneg_int(item.get("blocked_count", 0))
        mcp_raw = item.get("mcp_server")
        mcp_server: str | None = None
        if isinstance(mcp_raw, str) and mcp_raw.strip():
            cleaned_mcp = sanitize_audit_text(mcp_raw, max_length=64).strip()
            if cleaned_mcp and "_REDACTED]" not in cleaned_mcp:
                mcp_server = cleaned_mcp
        rule_raw = item.get("matched_rule")
        matched_rule: str | None = None
        if isinstance(rule_raw, str) and rule_raw.strip():
            cleaned_rule = sanitize_audit_text(rule_raw, max_length=64).strip()
            if cleaned_rule and "_REDACTED]" not in cleaned_rule:
                matched_rule = cleaned_rule
        out.append(
            {
                "tool_name": tool_name,
                "canonical_tool_name": canon_raw,
                "sink_policy": sink_policy,
                "decision": decision,
                "restored_count": restored_count,
                "blocked_count": blocked_count,
                "mcp_server": mcp_server,
                "matched_rule": matched_rule,
            }
        )
    return out


def _sanitize_metadata_value(value: Any, *, depth: int = 0) -> Any:
    if depth > 4:
        return "[TRUNCATED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return sanitize_audit_text(value, max_length=MAX_WARNING_CHARS)
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                continue
            key_norm = k.strip().lower()
            if key_norm in _FORBIDDEN_METADATA_KEYS:
                continue
            if key_norm in _ENTITY_COUNT_MAP_KEYS and isinstance(v, Mapping):
                out[k.strip()] = _sanitize_entity_count_map(v)
                continue
            if key_norm == "tool_sink_decisions":
                out[k.strip()] = sanitize_tool_sink_decisions(v)
                continue
            if key_norm == "tool_decisions":
                out[k.strip()] = sanitize_tool_decisions(v)
                continue
            out[k.strip()] = _sanitize_metadata_value(v, depth=depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_sanitize_metadata_value(item, depth=depth + 1) for item in value[:64]]
    return sanitize_audit_text(str(value), max_length=MAX_WARNING_CHARS)


def is_macos_system_root_symlink(path: Path) -> bool:
    """Allow only macOS root-owned OS compatibility symlinks (`/var`, `/tmp`, `/etc`)."""
    if sys.platform != "darwin":
        return False
    raw = str(path)
    if raw not in {"/var", "/tmp", "/etc"}:
        return False
    try:
        st = os.lstat(raw)
        if not stat.S_ISLNK(st.st_mode) or st.st_uid != 0:
            return False
        return os.readlink(raw) == f"private{raw}"
    except OSError:
        return False


def reject_symlinks(
    path: Path,
    *,
    error_cls: type[Exception] = TelemetrySecurityError,
    label: str = "audit path",
) -> None:
    """Fail closed if `path` or any ancestor component up to root is a symlink."""
    if not path.is_absolute():
        cur = Path.cwd()
        for anc in reversed((cur, *cur.parents)):
            if anc.is_symlink() and not is_macos_system_root_symlink(anc):
                raise error_cls(f"Refusing symlink ancestor in {label}: {anc}")
        parts = path.parts
    else:
        cur = Path(path.anchor)
        parts = path.parts[1:]

    for part in parts:
        if part in ("", "."):
            continue
        if part == "..":
            raise error_cls(f"Refusing parent-traversal '..' in {label}: {path}")
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise error_cls(f"Unable to inspect {label} component {cur}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode) and not is_macos_system_root_symlink(cur):
            raise error_cls(f"Refusing symlink in {label}: {cur}")


def _verify_trusted_ancestor_dir_fd(
    dir_fd: int,
    *,
    is_immediate_parent: bool,
    error_cls: type[Exception],
    label: str,
    component: str,
) -> None:
    """Verify an opened ancestor directory FD is owned by user/root and not dangerously writable."""
    try:
        st = os.fstat(dir_fd)
    except OSError as exc:
        raise error_cls(
            f"Unable to inspect ancestor directory {component!r} for {label}: {exc}"
        ) from exc
    if not stat.S_ISDIR(st.st_mode):
        raise error_cls(
            f"Refusing non-directory ancestor {component!r} in {label}."
        )
    if hasattr(os, "geteuid"):
        allowed_uids = (os.geteuid(), 0)
        if st.st_uid not in allowed_uids:
            raise error_cls(
                f"Refusing untrusted ancestor directory {component!r} in {label}: "
                f"must be owned by the current user or root."
            )
    mode_bits = stat.S_IMODE(st.st_mode)
    if is_immediate_parent:
        if (mode_bits & 0o002) != 0:
            raise error_cls(
                f"Refusing world-writable parent directory {component!r} in {label}."
            )
    elif (mode_bits & 0o002) != 0 and (mode_bits & stat.S_ISVTX) == 0:
        raise error_cls(
            f"Refusing non-sticky world-writable ancestor directory {component!r} in {label}."
        )


def open_parent_dir_nofollow(
    target: Path,
    *,
    create_missing: bool,
    error_cls: type[Exception] = TelemetrySecurityError,
    label: str = "audit path",
    allow_leaf_symlink: bool = False,
    verify_trusted_ancestors: bool = False,
) -> tuple[int, str]:
    """Open `target.parent` segment-by-segment using `O_DIRECTORY | O_NOFOLLOW`."""
    if not target.name or target.name in (".", ".."):
        raise error_cls(f"Invalid {label}: {target}")
    reject_symlinks(
        target.parent if allow_leaf_symlink else target,
        error_cls=error_cls,
        label=label,
    )

    abs_target = target if target.is_absolute() else (Path.cwd() / target)
    parent_parts = list(abs_target.parent.parts)
    if not parent_parts:
        raise error_cls(f"Invalid directory for {label}: {target.parent}")

    anchor = parent_parts[0]
    segs = parent_parts[1:]
    if (
        sys.platform == "darwin"
        and anchor == "/"
        and segs
        and is_macos_system_root_symlink(Path("/") / segs[0])
    ):
        segs = ["private", *segs]

    clean_segs: list[str] = []
    for seg in segs:
        if seg in ("", "."):
            continue
        if seg == "..":
            raise error_cls(f"Refusing parent-traversal '..' in {label}: {target}")
        clean_segs.append(seg)

    dir_flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        dir_flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        dir_flags |= os.O_NOFOLLOW

    cur_fd = os.open(anchor, dir_flags)
    try:
        cur_path = anchor
        if verify_trusted_ancestors:
            _verify_trusted_ancestor_dir_fd(
                cur_fd,
                is_immediate_parent=(len(clean_segs) == 0),
                error_cls=error_cls,
                label=label,
                component=cur_path,
            )
        for idx, seg in enumerate(clean_segs):
            try:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create_missing:
                    raise
                try:
                    os.mkdir(seg, 0o700, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                try:
                    next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    raise error_cls(
                        f"Refusing non-directory or symlink component {seg!r} in {label}: {exc}"
                    ) from exc
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise error_cls(
                        f"Refusing symlink or non-directory component {seg!r} in {label}: {exc}"
                    ) from exc
                raise error_cls(
                    f"Unable to traverse directory safely for {label}: {exc}"
                ) from exc
            os.close(cur_fd)
            cur_fd = next_fd
            cur_path = f"{cur_path}{seg}" if cur_path.endswith("/") else f"{cur_path}/{seg}"
            if verify_trusted_ancestors:
                _verify_trusted_ancestor_dir_fd(
                    cur_fd,
                    is_immediate_parent=(idx == len(clean_segs) - 1),
                    error_cls=error_cls,
                    label=label,
                    component=cur_path,
                )
    except Exception:
        os.close(cur_fd)
        raise

    return cur_fd, abs_target.name


_EXECUTABLE_PATH_SHELL_METACHARS: frozenset[str] = frozenset(";|&$`'\"()<>*?[]\\\n\r")


def validate_executable_path_nofollow(
    raw_path: str,
    *,
    error_cls: type[Exception] = TelemetrySecurityError,
    label: str = "executable path",
    allow_root: bool = True,
) -> Path:
    """Strictly validate an absolute executable path fail-closed (`O_NOFOLLOW | O_NONBLOCK` + `fstat`).

    Requirements (fail closed on any violation):
    - Non-empty string with zero control chars, zero whitespace, and zero shell metacharacters.
    - Explicit absolute path (no `~`, no `..`, no trailing `/`).
    - Non-symlink regular file (`reject_symlinks` + `open_parent_dir_nofollow` + `O_NOFOLLOW | O_NONBLOCK`).
    - Every ancestor directory (from `/` down to parent) owned by `os.geteuid()` or root,
      with no non-sticky world-writable ancestors and no world-writable immediate parent.
    - Regular file owned by `os.geteuid()` (or root UID 0 when `allow_root=True`).
    - NOT SUID or SGID (`mode & (S_ISUID | S_ISGID) == 0`).
    - NOT group- or world-writable (`mode & 0o022 == 0`).
    - Executable (`mode & 0o111 != 0` and `os.access(..., os.X_OK)` via `dir_fd` when supported).
    """
    if not isinstance(raw_path, str) or not raw_path:
        raise error_cls(f"{label} must be a non-empty absolute executable path.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path):
        raise error_cls(f"{label} must not contain control characters.")
    if any(ch.isspace() for ch in raw_path):
        raise error_cls(f"{label} must not contain whitespace.")
    if any(ch in _EXECUTABLE_PATH_SHELL_METACHARS for ch in raw_path):
        raise error_cls(f"{label} must not contain shell metacharacters.")
    if raw_path.startswith("~"):
        raise error_cls(f"{label} must be an explicit absolute path (no '~').")
    if raw_path.endswith("/"):
        raise error_cls(f"{label} must point to a regular file, not a directory.")

    path = Path(raw_path)
    if not path.is_absolute():
        raise error_cls(f"{label} must be an absolute path.")
    if ".." in path.parts or ".." in raw_path.split("/"):
        raise error_cls(f"{label} must not contain '..' path segments.")

    try:
        reject_symlinks(path, error_cls=error_cls, label=label)
        parent_fd, leaf_name = open_parent_dir_nofollow(
            path,
            create_missing=False,
            error_cls=error_cls,
            label=label,
            verify_trusted_ancestors=True,
        )
    except error_cls:
        raise
    except (FileNotFoundError, OSError) as exc:
        raise error_cls(f"Invalid {label}: {exc}") from exc

    try:
        canonical_path = Path(os.path.realpath(str(path)))
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(leaf_name, flags, dir_fd=parent_fd)
        except OSError as exc:
            raise error_cls(f"Refusing {label} (missing, symlink, or unreadable): {exc}") from exc
        try:
            st = os.fstat(fd)
        finally:
            os.close(fd)

        if not stat.S_ISREG(st.st_mode):
            raise error_cls(f"{label} must point to a regular file.")
        if hasattr(os, "geteuid"):
            allowed_uids = (os.geteuid(), 0) if allow_root else (os.geteuid(),)
            if st.st_uid not in allowed_uids:
                owner_desc = "the current user or root" if allow_root else "the current user"
                raise error_cls(f"{label} must be owned by {owner_desc}.")
        mode_bits = stat.S_IMODE(st.st_mode)
        if (mode_bits & (stat.S_ISUID | stat.S_ISGID)) != 0:
            raise error_cls(f"{label} must not have SUID or SGID bits set.")
        if (mode_bits & 0o022) != 0:
            raise error_cls(f"{label} must not be group- or world-writable.")
        if (mode_bits & 0o111) == 0:
            raise error_cls(f"{label} must be executable by the current user.")
        if os.access in getattr(os, "supports_dir_fd", set()):
            can_exec = os.access(leaf_name, os.X_OK, dir_fd=parent_fd)
        else:
            can_exec = os.access(str(canonical_path), os.X_OK)
        if not can_exec:
            raise error_cls(f"{label} must be executable by the current user.")
    finally:
        os.close(parent_fd)

    return canonical_path


def _sanitize_nofollow_file_mode(mode: int, *, default: int = 0o600) -> int:
    """Strip setuid/setgid/sticky and group/other write bits; never widen beyond 0o755."""
    if isinstance(mode, bool) or not isinstance(mode, int):
        return default
    clean = (mode & 0o0777) & 0o0755
    return clean if clean else default


def open_dir_nofollow(
    path: Path,
    *,
    error_cls: type[Exception] = TelemetrySecurityError,
    label: str = "directory",
    preserve_file_not_found: bool = False,
) -> int:
    """Open an existing non-symlink directory via `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`."""
    reject_symlinks(path, error_cls=error_cls, label=label)
    abs_path = path if path.is_absolute() else (Path.cwd() / path)
    if not abs_path.parts:
        raise error_cls(f"Invalid directory for {label}.")
    parent_fd, leaf_name = open_parent_dir_nofollow(
        abs_path,
        create_missing=False,
        error_cls=error_cls,
        label=label,
    )
    try:
        dir_flags = os.O_RDONLY
        if hasattr(os, "O_DIRECTORY"):
            dir_flags |= os.O_DIRECTORY
        if hasattr(os, "O_NOFOLLOW"):
            dir_flags |= os.O_NOFOLLOW
        try:
            fd = os.open(leaf_name, dir_flags, dir_fd=parent_fd)
        except FileNotFoundError:
            if preserve_file_not_found:
                raise
            raise error_cls(f"Refusing to open {label} {path}: directory does not exist.") from None
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise error_cls(
                    f"Refusing symlink or non-directory for {label}: {path}"
                ) from exc
            raise error_cls(f"Refusing to open {label} {path}: {exc}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISDIR(st.st_mode):
                raise error_cls(f"{label} is not a directory: {path}")
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        return fd
    finally:
        os.close(parent_fd)


def read_regular_file_stat_nofollow(
    path: Path,
    *,
    max_bytes: int | None = None,
    error_cls: type[Exception] = TelemetrySecurityError,
    label: str = "file",
    require_owner_only_mode: bool = False,
) -> tuple[bytes, os.stat_result]:
    """Read a regular file and its `os.stat_result` via `O_NOFOLLOW | O_NONBLOCK`, refusing symlinks."""
    parent_fd, leaf_name = open_parent_dir_nofollow(
        path,
        create_missing=False,
        error_cls=error_cls,
        label=label,
    )
    try:
        if require_owner_only_mode:
            parent_st = os.fstat(parent_fd)
            if not stat.S_ISDIR(parent_st.st_mode):
                raise error_cls(f"Parent of {label} is not a directory.")
            if (stat.S_IMODE(parent_st.st_mode) & 0o077) != 0:
                raise error_cls(
                    f"Refusing {label} inside parent directory with loose permissions "
                    "(group/other bits set); expected 0700."
                )
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_NONBLOCK"):
            flags |= os.O_NONBLOCK
        try:
            fd = os.open(leaf_name, flags, dir_fd=parent_fd)
        except FileNotFoundError:
            raise
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise error_cls(f"Refusing symlink for {label}: {path}") from exc
            raise error_cls(f"Refusing to open {label} {path}: {exc}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise error_cls(f"{label} is not a regular file: {path}")
            if require_owner_only_mode and (stat.S_IMODE(st.st_mode) & 0o077) != 0:
                raise error_cls(
                    f"Refusing {label} with loose permissions (group/other bits set); expected 0600."
                )
            if max_bytes is not None and st.st_size > max_bytes:
                raise error_cls(f"{label} exceeds max_bytes ({max_bytes}): {path}")
            chunks: list[bytes] = []
            total = 0
            while True:
                buf = os.read(fd, 65_536)
                if not buf:
                    break
                total += len(buf)
                if max_bytes is not None and total > max_bytes:
                    raise error_cls(f"{label} exceeded max_bytes ({max_bytes}) during read.")
                chunks.append(buf)
            return b"".join(chunks), st
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)


def read_regular_file_nofollow(
    path: Path,
    *,
    max_bytes: int | None = None,
    error_cls: type[Exception] = TelemetrySecurityError,
    label: str = "file",
    require_owner_only_mode: bool = False,
) -> bytes:
    """Read a regular file safely via `O_NOFOLLOW | O_NONBLOCK`, refusing symlinks and non-regular files."""
    data, _ = read_regular_file_stat_nofollow(
        path,
        max_bytes=max_bytes,
        error_cls=error_cls,
        label=label,
        require_owner_only_mode=require_owner_only_mode,
    )
    return data


def atomic_write_nofollow(
    target: Path,
    data: bytes,
    *,
    file_mode: int = 0o600,
    dir_mode: int | None = None,
    preserve_mtime_ns: int | None = None,
    error_cls: type[Exception] = TelemetrySecurityError,
    short_write_error_cls: type[Exception] | None = None,
    label: str = "file",
) -> None:
    """Atomically write `data` to `target` using `O_CREAT | O_EXCL | O_NOFOLLOW` + `os.fchmod` + `fsync`."""
    parent_fd, leaf_name = open_parent_dir_nofollow(
        target,
        create_missing=True,
        error_cls=error_cls,
        label=label,
    )
    try:
        if dir_mode is not None:
            os.fchmod(parent_fd, _sanitize_nofollow_file_mode(dir_mode, default=0o700))

        try:
            dst_st = os.lstat(leaf_name, dir_fd=parent_fd)
        except FileNotFoundError:
            dst_st = None
        if dst_st is not None:
            if stat.S_ISLNK(dst_st.st_mode):
                raise error_cls(f"Refusing symlink target for {label}: {target}")
            if not stat.S_ISREG(dst_st.st_mode):
                raise error_cls(f"Refusing non-regular target for {label}: {target}")

        tmp_name = f".tmp.{os.getpid()}.{secrets.token_hex(6)}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        effective_mode = _sanitize_nofollow_file_mode(file_mode, default=0o600)
        write_err = short_write_error_cls or error_cls
        fd = os.open(tmp_name, flags, 0o600, dir_fd=parent_fd)
        try:
            view = memoryview(data)
            written = 0
            while written < len(data):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise write_err(f"Short write while saving {label}.")
                written += n
            if (
                preserve_mtime_ns is not None
                and not isinstance(preserve_mtime_ns, bool)
                and isinstance(preserve_mtime_ns, int)
                and preserve_mtime_ns >= 0
            ):
                try:
                    os.utime(fd, ns=(preserve_mtime_ns, preserve_mtime_ns))
                except (OSError, NotImplementedError, TypeError):
                    pass
            os.fchmod(fd, effective_mode)
            os.fsync(fd)
        except BaseException:
            try:
                os.close(fd)
            finally:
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
            raise error_cls(f"Refusing symlink or non-regular target for {label}: {target}")

        try:
            if os.replace in os.supports_dir_fd:
                os.replace(tmp_name, leaf_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            elif os.rename in os.supports_dir_fd and os.name == "posix":
                os.rename(tmp_name, leaf_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            else:
                reject_symlinks(target, error_cls=error_cls, label=label)
                os.replace(target.parent / tmp_name, target)
        except BaseException:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
            raise
    finally:
        os.close(parent_fd)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format (`Z` suffix)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def generate_trace_id(prefix: str = "tr") -> str:
    """Generate a contract-compliant trace identifier."""
    safe_prefix = re.sub(r"[^A-Za-z0-9]", "", prefix) or "tr"
    return f"{safe_prefix}_{uuid.uuid4().hex[:16]}"


def format_leaves_machine_summary(
    routing: RoutingDecision,
    *,
    bytes_outbound: int = 0,
    provider_ids: Sequence[str] = (),
    entities_masked_counts: Mapping[str, int] | None = None,
    status: str = "ok",
) -> str:
    """Build a concise, plain-English "What Left This Machine" summary with zero PII."""
    clean_providers = [
        sanitize_audit_text(p, max_length=48)
        for p in provider_ids
        if isinstance(p, str) and p.strip()
    ]
    masked_total = sum(int(v) for v in (entities_masked_counts or {}).values() if isinstance(v, int) and v > 0)
    base = sanitize_audit_text(routing.leaves_machine_summary, max_length=200)

    if bytes_outbound == 0:
        detail = f"0 bytes left this machine (tier={routing.tier.value}, status={status})."
    else:
        prov_part = f" to {', '.join(clean_providers)}" if clean_providers else ""
        mask_part = f"; {masked_total} entities masked locally" if masked_total else ""
        detail = (
            f"{bytes_outbound} bytes left this machine{prov_part} "
            f"(tier={routing.tier.value}{mask_part}, status={status})."
        )
    if base:
        return sanitize_audit_text(f"{base} {detail}", max_length=MAX_SUMMARY_CHARS)
    return sanitize_audit_text(detail, max_length=MAX_SUMMARY_CHARS)


def build_audit_record(
    *,
    request_id: str,
    routing: RoutingDecision,
    outcome: str = "ok",
    trace_id: str | None = None,
    timestamp_iso: str | None = None,
    pipeline_name: str = "privacy_proxy_v2",
    egress_bytes: int = 0,
    reserved_max_cost_usd: float | None = None,
    settled_cost_usd: float = 0.0,
    latency_ms: float = 0.0,
    entities_masked_counts: Mapping[str, int] | None = None,
    provider_calls_metadata: Sequence[Mapping[str, Any]] = (),
    warnings: Sequence[str] = (),
    leak_guard_passed: bool = True,
) -> GatewayAuditRecord:
    """Construct a sanitized, schema-validated `GatewayAuditRecord` (`gateway_audit.v2`)."""
    safe_summary = sanitize_audit_text(routing.leaves_machine_summary, max_length=MAX_SUMMARY_CHARS)
    if not safe_summary:
        safe_summary = "Metadata-only privacy routing decision."
    safe_reason = sanitize_audit_text(routing.reason, max_length=MAX_SUMMARY_CHARS) or "Routed by policy."
    safe_selected_model = (
        sanitize_audit_text(routing.selected_model, max_length=96)
        if routing.selected_model
        else None
    ) or None
    safe_blocked_tiers = {
        k_clean: sanitize_audit_text(str(v), max_length=160)
        for k, v in routing.blocked_tiers.items()
        if (k_clean := sanitize_audit_text(str(k), max_length=48))
    }
    safe_routing = RoutingDecision(
        tier=routing.tier,
        preset=routing.preset,
        reason=safe_reason,
        leaves_machine_summary=safe_summary,
        fallback_policy=routing.fallback_policy,
        estimated_max_cost_usd=routing.estimated_max_cost_usd,
        detected_sensitivity=routing.detected_sensitivity,
        trust_guarantee=routing.trust_guarantee,
        selected_model=safe_selected_model,
        blocked_tiers=safe_blocked_tiers,
    )

    clean_calls = tuple(
        _sanitize_metadata_value(dict(entry))
        for entry in provider_calls_metadata
        if isinstance(entry, Mapping)
    )
    clean_warnings = tuple(
        w
        for w in (sanitize_audit_text(str(item), max_length=MAX_WARNING_CHARS) for item in warnings)
        if w
    )
    clean_counts = {
        sanitize_audit_text(str(k), max_length=32): int(v)
        for k, v in (entities_masked_counts or {}).items()
        if isinstance(v, int) and not isinstance(v, bool) and v >= 0 and str(k).strip()
    }

    return GatewayAuditRecord(
        trace_id=trace_id or generate_trace_id(),
        timestamp_iso=timestamp_iso or utc_now_iso(),
        request_id=request_id,
        routing=safe_routing,
        outcome=outcome,
        schema_version=AUDIT_SCHEMA_VERSION,
        pipeline_name=pipeline_name,
        egress_bytes=egress_bytes,
        reserved_max_cost_usd=(
            routing.estimated_max_cost_usd
            if reserved_max_cost_usd is None
            else reserved_max_cost_usd
        ),
        settled_cost_usd=settled_cost_usd,
        latency_ms=latency_ms,
        entities_masked_counts=clean_counts,
        provider_calls_metadata=clean_calls,
        warnings=clean_warnings,
        leak_guard_passed=leak_guard_passed,
    )


def _extract_provider_ids(
    audit_record: GatewayAuditRecord,
    explicit_provider_ids: Sequence[str] = (),
) -> list[str]:
    seen: list[str] = []
    for raw in explicit_provider_ids:
        if isinstance(raw, str) and raw.strip():
            clean = sanitize_audit_text(raw.strip(), max_length=64)
            if clean and clean not in seen:
                seen.append(clean)
    for call_meta in audit_record.provider_calls_metadata:
        pid = call_meta.get("provider_id")
        if isinstance(pid, str) and pid.strip():
            clean = sanitize_audit_text(pid.strip(), max_length=64)
            if clean and clean not in seen:
                seen.append(clean)
    return seen


def serialize_audit_entry(
    audit_record: GatewayAuditRecord,
    *,
    provider_ids: Sequence[str] = (),
    error_code: str | None = None,
    leaves_machine_summary: str | None = None,
    tool_calls_total: int = 0,
    tool_calls_restored: int = 0,
    tool_calls_kept_masked: int = 0,
    tool_sink_decisions: Mapping[str, int] | None = None,
    images_processed_local: int = 0,
) -> dict[str, Any]:
    """Convert a `GatewayAuditRecord` into a strictly sanitized disk/API metadata dict."""
    if not isinstance(audit_record, GatewayAuditRecord):
        raise ContractValidationError("audit_record must be a GatewayAuditRecord instance.")

    eff_tool_total = _coerce_nonneg_int(tool_calls_total, field_name="tool_calls_total", strict=True)
    eff_tool_restored = _coerce_nonneg_int(tool_calls_restored, field_name="tool_calls_restored", strict=True)
    eff_tool_kept = _coerce_nonneg_int(tool_calls_kept_masked, field_name="tool_calls_kept_masked", strict=True)
    eff_images_local = _coerce_nonneg_int(images_processed_local, field_name="images_processed_local", strict=True)
    eff_sink_decisions = sanitize_tool_sink_decisions(tool_sink_decisions)

    clean_providers = _extract_provider_ids(audit_record, provider_ids)
    clean_error_code = sanitize_error_code(error_code)
    raw_summary = (
        leaves_machine_summary
        if isinstance(leaves_machine_summary, str) and leaves_machine_summary.strip()
        else audit_record.routing.leaves_machine_summary
    )
    clean_summary = sanitize_audit_text(raw_summary, max_length=MAX_SUMMARY_CHARS)
    if not clean_summary:
        clean_summary = format_leaves_machine_summary(
            audit_record.routing,
            bytes_outbound=audit_record.egress_bytes,
            provider_ids=clean_providers,
            entities_masked_counts=audit_record.entities_masked_counts,
            status=audit_record.outcome,
        )

    clean_warnings = [
        w
        for w in (sanitize_audit_text(item, max_length=MAX_WARNING_CHARS) for item in audit_record.warnings)
        if w
    ]
    clean_calls = [
        _sanitize_metadata_value(dict(entry))
        for entry in audit_record.provider_calls_metadata
    ]
    # Also accept metadata fallback from provider_calls_metadata when caller omitted explicit kwargs.
    has_explicit_total = eff_tool_total > 0
    has_explicit_restored = eff_tool_restored > 0
    has_explicit_kept_masked = eff_tool_kept > 0
    has_explicit_images_local = eff_images_local > 0
    has_explicit_sink_decisions = bool(eff_sink_decisions)
    for call_meta in clean_calls:
        if not isinstance(call_meta, Mapping):
            continue
        if not has_explicit_total:
            eff_tool_total += _coerce_nonneg_int(call_meta.get("tool_calls_total", 0))
        if not has_explicit_restored:
            eff_tool_restored += _coerce_nonneg_int(call_meta.get("tool_calls_restored", 0))
        if not has_explicit_kept_masked:
            eff_tool_kept += _coerce_nonneg_int(call_meta.get("tool_calls_kept_masked", 0))
        if not has_explicit_images_local:
            eff_images_local += _coerce_nonneg_int(call_meta.get("images_processed_local", 0))
        if not has_explicit_sink_decisions and isinstance(call_meta.get("tool_sink_decisions"), Mapping):
            for dec_k, dec_v in sanitize_tool_sink_decisions(call_meta.get("tool_sink_decisions")).items():
                eff_sink_decisions[dec_k] = eff_sink_decisions.get(dec_k, 0) + dec_v

    clean_selected_model = (
        sanitize_audit_text(audit_record.routing.selected_model, max_length=96)
        if audit_record.routing.selected_model
        else None
    ) or None
    routing_dict = audit_record.routing.to_dict()
    routing_dict["leaves_machine_summary"] = clean_summary
    routing_dict["reason"] = sanitize_audit_text(
        str(routing_dict.get("reason") or ""), max_length=MAX_SUMMARY_CHARS
    )
    routing_dict["selected_model"] = clean_selected_model
    raw_blocked = routing_dict.get("blocked_tiers")
    if isinstance(raw_blocked, Mapping):
        routing_dict["blocked_tiers"] = {
            k_clean: sanitize_audit_text(str(v), max_length=160)
            for k, v in raw_blocked.items()
            if (k_clean := sanitize_audit_text(str(k), max_length=48))
        }
    else:
        routing_dict["blocked_tiers"] = {}
    if "reservation_id" in routing_dict and routing_dict["reservation_id"] is not None:
        routing_dict["reservation_id"] = sanitize_audit_text(
            str(routing_dict["reservation_id"]), max_length=64
        )

    return {
        "schema_version": AUDIT_SCHEMA_VERSION,
        "trace_id": audit_record.trace_id,
        "timestamp": audit_record.timestamp_iso,
        "request_id": sanitize_audit_text(audit_record.request_id, max_length=96),
        "pipeline_name": sanitize_audit_text(audit_record.pipeline_name, max_length=64),
        "preset": audit_record.routing.preset.value,
        "selected_tier": audit_record.routing.tier.value,
        "sensitivity": audit_record.routing.detected_sensitivity.value,
        "trust_guarantee": (
            audit_record.routing.trust_guarantee.value
            if audit_record.routing.trust_guarantee is not None
            else None
        ),
        "selected_model": clean_selected_model,
        "provider_ids": clean_providers,
        "entities_masked_counts": dict(audit_record.entities_masked_counts),
        "bytes_outbound": audit_record.egress_bytes,
        "estimated_cost_usd": round(audit_record.reserved_max_cost_usd, 6),
        "actual_cost_usd": round(audit_record.settled_cost_usd, 6),
        "latency_ms": round(audit_record.latency_ms, 3),
        "fallback_policy": audit_record.routing.fallback_policy,
        "leaves_machine_summary": clean_summary,
        "status": audit_record.outcome,
        "error_code": clean_error_code,
        "leak_guard_passed": audit_record.leak_guard_passed,
        "warnings": clean_warnings,
        "tool_calls_total": eff_tool_total,
        "tool_calls_restored": eff_tool_restored,
        "tool_calls_kept_masked": eff_tool_kept,
        "tool_sink_decisions": eff_sink_decisions,
        "images_processed_local": eff_images_local,
        "provider_calls_metadata": clean_calls,
        "routing": routing_dict,
    }


class AuditLedger:
    """Append-only `0600` JSONL ledger for metadata-only `gateway_audit.v2` telemetry."""

    def __init__(self, path: Path | str) -> None:
        if not isinstance(path, (Path, str)) or not str(path).strip():
            raise ContractValidationError("AuditLedger path must be a non-empty Path or string.")
        self._path = Path(path)
        self._lock = threading.Lock()
        reject_symlinks(self._path, error_cls=TelemetrySecurityError, label="audit path")

    @property
    def path(self) -> Path:
        return self._path

    def record(
        self,
        audit_record: GatewayAuditRecord,
        *,
        provider_ids: Sequence[str] = (),
        error_code: str | None = None,
        leaves_machine_summary: str | None = None,
        tool_calls_total: int = 0,
        tool_calls_restored: int = 0,
        tool_calls_kept_masked: int = 0,
        tool_sink_decisions: Mapping[str, int] | None = None,
        images_processed_local: int = 0,
    ) -> dict[str, Any]:
        """Validate, sanitize, and append one `GatewayAuditRecord` to the `0600` JSONL ledger."""
        entry = serialize_audit_entry(
            audit_record,
            provider_ids=provider_ids,
            error_code=error_code,
            leaves_machine_summary=leaves_machine_summary,
            tool_calls_total=tool_calls_total,
            tool_calls_restored=tool_calls_restored,
            tool_calls_kept_masked=tool_calls_kept_masked,
            tool_sink_decisions=tool_sink_decisions,
            images_processed_local=images_processed_local,
        )
        line_bytes = (
            json.dumps(entry, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n"
        ).encode("utf-8")
        if len(line_bytes) > MAX_AUDIT_LINE_BYTES:
            raise TelemetrySecurityError(
                f"Serialized audit record exceeds maximum line size ({MAX_AUDIT_LINE_BYTES} bytes)."
            )

        with self._lock:
            parent_fd, leaf_name = open_parent_dir_nofollow(
                self._path,
                create_missing=True,
                error_cls=TelemetrySecurityError,
                label="audit path",
            )
            try:
                flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
                if hasattr(os, "O_NOFOLLOW"):
                    flags |= os.O_NOFOLLOW
                try:
                    fd = os.open(leaf_name, flags, 0o600, dir_fd=parent_fd)
                except OSError as exc:
                    raise TelemetrySecurityError(
                        f"Refusing to open audit ledger {self._path}: {exc}"
                    ) from exc
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        raise TelemetrySecurityError(
                            f"Audit ledger path is not a regular file: {self._path}"
                        )
                    # Enforce strict 0600 permissions directly on the open file descriptor.
                    os.fchmod(fd, 0o600)
                    view = memoryview(line_bytes)
                    written = 0
                    while written < len(line_bytes):
                        n = os.write(fd, view[written:])
                        if n <= 0:
                            raise TelemetryError("Short write while appending to audit ledger.")
                        written += n
                    os.fsync(fd)
                finally:
                    os.close(fd)
            finally:
                os.close(parent_fd)
        return entry

    def append(
        self,
        audit_record: GatewayAuditRecord,
        *,
        provider_ids: Sequence[str] = (),
        error_code: str | None = None,
        leaves_machine_summary: str | None = None,
        tool_calls_total: int = 0,
        tool_calls_restored: int = 0,
        tool_calls_kept_masked: int = 0,
        tool_sink_decisions: Mapping[str, int] | None = None,
        images_processed_local: int = 0,
    ) -> dict[str, Any]:
        """Alias for `record()`."""
        return self.record(
            audit_record,
            provider_ids=provider_ids,
            error_code=error_code,
            leaves_machine_summary=leaves_machine_summary,
            tool_calls_total=tool_calls_total,
            tool_calls_restored=tool_calls_restored,
            tool_calls_kept_masked=tool_calls_kept_masked,
            tool_sink_decisions=tool_sink_decisions,
            images_processed_local=images_processed_local,
        )

    def _read_all_entries(self) -> list[dict[str, Any]]:
        with self._lock:
            try:
                parent_fd, leaf_name = open_parent_dir_nofollow(
                    self._path,
                    create_missing=False,
                    error_cls=TelemetrySecurityError,
                    label="audit path",
                )
            except FileNotFoundError:
                return []
            try:
                flags = os.O_RDONLY
                if hasattr(os, "O_NOFOLLOW"):
                    flags |= os.O_NOFOLLOW
                try:
                    fd = os.open(leaf_name, flags, dir_fd=parent_fd)
                except FileNotFoundError:
                    return []
                except OSError as exc:
                    raise TelemetrySecurityError(
                        f"Refusing to read audit ledger {self._path}: {exc}"
                    ) from exc
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        raise TelemetrySecurityError(
                            f"Audit ledger path is not a regular file: {self._path}"
                        )
                    chunks: list[bytes] = []
                    while True:
                        buf = os.read(fd, 65_536)
                        if not buf:
                            break
                        chunks.append(buf)
                    raw_text = b"".join(chunks).decode("utf-8", errors="replace")
                finally:
                    os.close(fd)
            finally:
                os.close(parent_fd)

        entries: list[dict[str, Any]] = []
        for raw_line in raw_text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except ValueError:
                continue
            if not isinstance(parsed, dict):
                continue
            if parsed.get("schema_version") != AUDIT_SCHEMA_VERSION:
                continue
            # Belt-and-suspenders strip on read so no forbidden payload key can ever surface.
            sanitized = _sanitize_metadata_value(parsed)
            if isinstance(sanitized, dict):
                sanitized.setdefault("tool_calls_total", 0)
                sanitized.setdefault("tool_calls_restored", 0)
                sanitized.setdefault("tool_calls_kept_masked", 0)
                sanitized.setdefault("tool_sink_decisions", {})
                sanitized.setdefault("images_processed_local", 0)
                entries.append(sanitized)
        return entries

    @staticmethod
    def _compute_summary_stats(entries: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        by_tier: dict[str, int] = {}
        by_preset: dict[str, int] = {}
        by_sensitivity: dict[str, int] = {}
        by_status: dict[str, int] = {}
        by_provider: dict[str, int] = {}
        entities_masked_by_type: dict[str, int] = {}
        tool_sink_decisions_totals: dict[str, int] = {}

        total_bytes_outbound = 0
        zero_egress_requests = 0
        total_entities_masked = 0
        total_estimated_cost = 0.0
        total_actual_cost = 0.0
        blocked_requests = 0
        error_requests = 0
        tool_calls_total = 0
        tool_calls_restored = 0
        tool_calls_kept_masked = 0
        images_processed_local = 0

        for item in entries:
            tier = str(item.get("selected_tier") or "unknown")
            preset = str(item.get("preset") or "unknown")
            sens = str(item.get("sensitivity") or "unknown")
            status = str(item.get("status") or item.get("outcome") or "unknown")

            by_tier[tier] = by_tier.get(tier, 0) + 1
            by_preset[preset] = by_preset.get(preset, 0) + 1
            by_sensitivity[sens] = by_sensitivity.get(sens, 0) + 1
            by_status[status] = by_status.get(status, 0) + 1

            if status.startswith("blocked_"):
                blocked_requests += 1
            elif status in ("error", "unavailable"):
                error_requests += 1

            bytes_out = item.get("bytes_outbound", item.get("egress_bytes", 0))
            if isinstance(bytes_out, int) and not isinstance(bytes_out, bool) and bytes_out >= 0:
                total_bytes_outbound += bytes_out
                if bytes_out == 0:
                    zero_egress_requests += 1

            est = item.get("estimated_cost_usd", 0.0)
            if isinstance(est, (int, float)) and not isinstance(est, bool):
                total_estimated_cost += float(est)
            act = item.get("actual_cost_usd", 0.0)
            if isinstance(act, (int, float)) and not isinstance(act, bool):
                total_actual_cost += float(act)

            providers = item.get("provider_ids")
            if isinstance(providers, list):
                for pid in providers:
                    if isinstance(pid, str) and pid:
                        by_provider[pid] = by_provider.get(pid, 0) + 1

            counts = item.get("entities_masked_counts")
            if isinstance(counts, dict):
                for etype, count in counts.items():
                    if isinstance(etype, str) and isinstance(count, int) and not isinstance(count, bool) and count > 0:
                        entities_masked_by_type[etype] = entities_masked_by_type.get(etype, 0) + count
                        total_entities_masked += count

            tool_calls_total += _coerce_nonneg_int(item.get("tool_calls_total", 0))
            tool_calls_restored += _coerce_nonneg_int(item.get("tool_calls_restored", 0))
            tool_calls_kept_masked += _coerce_nonneg_int(item.get("tool_calls_kept_masked", 0))
            images_processed_local += _coerce_nonneg_int(item.get("images_processed_local", 0))
            for dec_k, dec_v in sanitize_tool_sink_decisions(item.get("tool_sink_decisions")).items():
                tool_sink_decisions_totals[dec_k] = tool_sink_decisions_totals.get(dec_k, 0) + dec_v

        return {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "total_requests": len(entries),
            "zero_egress_requests": zero_egress_requests,
            "blocked_requests": blocked_requests,
            "error_requests": error_requests,
            "total_bytes_outbound": total_bytes_outbound,
            "total_entities_masked": total_entities_masked,
            "entities_masked_by_type": entities_masked_by_type,
            "total_estimated_cost_usd": round(total_estimated_cost, 6),
            "total_actual_cost_usd": round(total_actual_cost, 6),
            "tool_calls_total": tool_calls_total,
            "tool_calls_restored": tool_calls_restored,
            "tool_calls_kept_masked": tool_calls_kept_masked,
            "tool_sink_decisions": tool_sink_decisions_totals,
            "images_processed_local": images_processed_local,
            "by_tier": by_tier,
            "by_preset": by_preset,
            "by_sensitivity": by_sensitivity,
            "by_status": by_status,
            "by_provider": by_provider,
        }

    def recent_and_stats(
        self, limit: int = DEFAULT_RECENT_LIMIT
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Return `(recent_entries, summary_stats)` in a single ledger read pass."""
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ContractValidationError("limit must be a positive integer.")
        capped = min(limit, MAX_RECENT_LIMIT)
        entries = self._read_all_entries()
        recent_items = list(reversed(entries[-capped:])) if entries else []
        return recent_items, self._compute_summary_stats(entries)

    def recent(self, limit: int = DEFAULT_RECENT_LIMIT) -> list[dict[str, Any]]:
        """Return up to `limit` most recent sanitized audit records (newest first)."""
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ContractValidationError("limit must be a positive integer.")
        capped = min(limit, MAX_RECENT_LIMIT)
        entries = self._read_all_entries()
        if not entries:
            return []
        return list(reversed(entries[-capped:]))

    def summary_stats(self) -> dict[str, Any]:
        """Return aggregate metadata statistics across all recorded ledger entries."""
        return self._compute_summary_stats(self._read_all_entries())


# ---------------------------------------------------------------------------
# Strictly Local-Only Vivid Privacy Activity Ring Buffer
# ---------------------------------------------------------------------------

LOCAL_SHIELD_SCHEMA_VERSION = "local_shield_events.v1"
DEFAULT_SHIELD_RING_MAX_EVENTS = 50
MAX_SHIELD_RING_EVENTS = 200
MAX_HIDDEN_ITEMS_PER_EVENT = 100
MAX_SHIELD_FILE_BYTES = 1024 * 1024  # 1 MiB
MAX_LOCAL_ORIGINAL_CHARS = 200
MAX_LOCAL_PLACEHOLDER_CHARS = 160

ShieldProduct = Literal["sandbox", "connector", "ops"]
HiddenItemAction = Literal["masked", "stripped"]
VALID_SHIELD_PRODUCTS: frozenset[str] = frozenset({"sandbox", "connector", "ops"})
VALID_HIDDEN_ITEM_ACTIONS: frozenset[str] = frozenset({"masked", "stripped"})

SENSITIVE_FINGERPRINT_LABELS: frozenset[str] = frozenset({
    "SECRET",
    "ENCODED_SECRET",
    "IBAN",
    "NATIONAL_ID",
    "CARD",
    "API_KEY",
    "PASSWORD",
    "TOKEN",
    "SSN",
    "BSN",
    "CREDIT_CARD",
})

_RECOGNIZED_SECRET_SHORT_PREFIXES: tuple[str, ...] = (
    "sk-",
    "pk-",
    "rk-",
    "ak-",
    "gl-",
    "gh-",
    "hf-",
    "npm-",
    "pat-",
    "key-",
    "tok-",
    "api-",
)
_FP_SECRET_ALREADY_RE = re.compile(r"^(?:[A-Za-z]{2,3}-|••••)\.\.\.[A-Za-z0-9._~+/=-]{4}$")
_FP_ENCODED_SECRET_ALREADY_RE = re.compile(r"^encoded_secret:[a-z0-9_+-]{1,32}\(len=\d{1,9}\)$")
_FP_IBAN_ALREADY_RE = re.compile(r"^[A-Z]{2}\d{2}••••[A-Z0-9]{4}$")
_FP_NATID_ALREADY_RE = re.compile(r"^•••••[A-Za-z0-9]{4}$")
_FP_CARD_ALREADY_RE = re.compile(r"^•••• \d{4}$")


def mask_sensitive_fingerprint(label: str, value: str) -> str:
    """Return an irreversible display fingerprint for Hard-Floor secret/ID/card labels.

    Idempotent across repeated calls (safe on both persistence and legacy reload):
    - `ENCODED_SECRET`: preserves metadata-only `encoded_secret:<fmt>(len=<n>)` format
      unchanged; collapses any raw value to `encoded_secret:unknown(len=<n>)` with zero
      raw prefix, suffix, or decoded plaintext.
    - `SECRET` / `API_KEY` / `PASSWORD` / `TOKEN`: preserves `encoded_secret:<fmt>(len=<n>)`
      unchanged; otherwise if `len(val) >= 12`, keep recognized non-secret short prefix
      (`<=3` chars + `-`, e.g. `sk-`, else `••••`) + `...` + last 4 chars; if `< 12` chars,
      return `••••••`.
    - `IBAN`: if cleaned length `>= 10`, first 4 chars + `••••` + last 4 chars (`NL91••••4300`);
      else `••••••`.
    - `NATIONAL_ID` / `SSN` / `BSN`: if cleaned length `>= 8`, `•••••` + last 4 chars;
      else `••••••`.
    - `CARD` / `CREDIT_CARD`: if digits `>= 12`, `•••• ` + last 4 digits; else `••••••`.
    - Non-sensitive labels are returned flattened unchanged.
    """
    norm_label = _SAFE_ENTITY_LABEL_RE.sub("_", str(label or "").strip().upper()).strip("._-")[:48]
    val = _WHITESPACE_CTRL_RE.sub(" ", str(value or "")).strip()
    if norm_label not in SENSITIVE_FINGERPRINT_LABELS:
        return val
    if not val or val == "••••••":
        return "••••••"

    if norm_label == "ENCODED_SECRET":
        if _FP_ENCODED_SECRET_ALREADY_RE.fullmatch(val):
            return val
        return f"encoded_secret:unknown(len={len(val)})"

    if norm_label in ("SECRET", "API_KEY", "PASSWORD", "TOKEN"):
        if _FP_ENCODED_SECRET_ALREADY_RE.fullmatch(val):
            return val
        if _FP_SECRET_ALREADY_RE.fullmatch(val):
            return val
        if len(val) < 12:
            return "••••••"
        last4 = val[-4:]
        low = val.lower()
        prefix = "••••"
        if norm_label != "PASSWORD":
            for cand in _RECOGNIZED_SECRET_SHORT_PREFIXES:
                if low.startswith(cand) and len(cand) <= 4:
                    prefix = val[: len(cand)]
                    break
        return f"{prefix}...{last4}"

    if norm_label == "IBAN":
        if _FP_IBAN_ALREADY_RE.fullmatch(val):
            return val
        cleaned = re.sub(r"[\s-]+", "", val).upper()
        if len(cleaned) >= 10:
            return f"{cleaned[:4]}••••{cleaned[-4:]}"
        return "••••••"

    if norm_label in ("NATIONAL_ID", "SSN", "BSN"):
        if _FP_NATID_ALREADY_RE.fullmatch(val):
            return val
        cleaned = re.sub(r"[\s.-]+", "", val)
        if len(cleaned) >= 8:
            return f"•••••{cleaned[-4:]}"
        return "••••••"

    if norm_label in ("CARD", "CREDIT_CARD"):
        if _FP_CARD_ALREADY_RE.fullmatch(val):
            return val
        digits = re.sub(r"\D", "", val)
        if len(digits) >= 12:
            return f"•••• {digits[-4:]}"
        return "••••••"

    return "••••••"


def _flatten_local_display_text(value: Any, *, max_length: int) -> str:
    if not isinstance(value, str):
        raise ContractValidationError("Local shield display field must be a string.")
    cleaned = _WHITESPACE_CTRL_RE.sub(" ", value).strip()
    if max_length > 0 and len(cleaned) > max_length:
        cleaned = cleaned[: max(1, max_length - 3)].rstrip() + "..."
    return cleaned


@dataclass(frozen=True)
class LocalHiddenItem:
    """One strictly local-only masked or stripped display item (NEVER written to audit.jsonl).

    For any label in `SENSITIVE_FINGERPRINT_LABELS`, `original` is ALWAYS irreversibly
    replaced with `mask_sensitive_fingerprint(label, original)` and `is_fingerprint=True`
    so raw secrets, IBANs, national IDs, and payment cards never sit on disk or in API responses.
    """

    label: str
    original: str
    placeholder: str
    action: HiddenItemAction
    is_fingerprint: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.label, str) or not self.label.strip():
            raise ContractValidationError("LocalHiddenItem.label must be a non-empty string.")
        norm_label = _SAFE_ENTITY_LABEL_RE.sub("_", self.label.strip().upper()).strip("._-")[:48]
        if not norm_label:
            raise ContractValidationError("LocalHiddenItem.label must contain alphanumeric characters.")
        object.__setattr__(self, "label", norm_label)

        orig = _flatten_local_display_text(self.original, max_length=MAX_LOCAL_ORIGINAL_CHARS)
        if not orig:
            raise ContractValidationError("LocalHiddenItem.original must be non-empty.")
        if norm_label in SENSITIVE_FINGERPRINT_LABELS:
            orig = mask_sensitive_fingerprint(norm_label, orig)
            is_fp = True
        else:
            is_fp = bool(self.is_fingerprint)
        object.__setattr__(self, "original", orig)
        object.__setattr__(self, "is_fingerprint", is_fp)

        ph = _flatten_local_display_text(self.placeholder, max_length=MAX_LOCAL_PLACEHOLDER_CHARS)
        if not ph:
            raise ContractValidationError("LocalHiddenItem.placeholder must be non-empty.")
        object.__setattr__(self, "placeholder", ph)

        act = str(self.action or "").strip().lower()
        if act not in VALID_HIDDEN_ITEM_ACTIONS:
            raise ContractValidationError(
                f"Invalid LocalHiddenItem.action {self.action!r}; expected 'masked' or 'stripped'."
            )
        object.__setattr__(self, "action", act)

    def to_dict(self) -> dict[str, Any]:
        is_sensitive = self.label in SENSITIVE_FINGERPRINT_LABELS
        safe_orig = (
            mask_sensitive_fingerprint(self.label, self.original)
            if is_sensitive
            else self.original
        )
        return {
            "label": self.label,
            "original": safe_orig,
            "placeholder": self.placeholder,
            "action": self.action,
            "is_fingerprint": True if is_sensitive else bool(self.is_fingerprint),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> LocalHiddenItem:
        if not isinstance(data, Mapping):
            raise ContractValidationError("LocalHiddenItem entry must be a JSON object.")
        return cls(
            label=str(data.get("label") or ""),
            original=str(data.get("original") or ""),
            placeholder=str(data.get("placeholder") or ""),
            action=str(data.get("action") or ""),  # type: ignore[arg-type]
            is_fingerprint=bool(data.get("is_fingerprint", False)),
        )


@dataclass(frozen=True)
class LocalShieldEvent:
    """Strictly local-only vivid privacy activity event for UI inspection."""

    product: ShieldProduct
    summary: str
    model: str = ""
    bytes_outbound: int = 0
    hidden_items: tuple[LocalHiddenItem, ...] = ()
    event_id: str = ""
    timestamp: str = ""
    tool_decisions: tuple[dict[str, Any], ...] = ()
    images_processed_local: int = 0

    def __post_init__(self) -> None:
        prod = str(self.product or "").strip().lower()
        if prod not in VALID_SHIELD_PRODUCTS:
            raise ContractValidationError(
                f"Invalid LocalShieldEvent.product {self.product!r}; "
                f"expected one of {sorted(VALID_SHIELD_PRODUCTS)}."
            )
        object.__setattr__(self, "product", prod)

        clean_summary = _flatten_local_display_text(
            self.summary if isinstance(self.summary, str) else str(self.summary or ""),
            max_length=MAX_SUMMARY_CHARS,
        )
        if not clean_summary:
            raise ContractValidationError("LocalShieldEvent.summary must be a non-empty string.")
        object.__setattr__(self, "summary", clean_summary)

        clean_model = _flatten_local_display_text(
            self.model if isinstance(self.model, str) else "",
            max_length=128,
        )
        object.__setattr__(self, "model", clean_model)

        if isinstance(self.bytes_outbound, bool) or not isinstance(self.bytes_outbound, int) or self.bytes_outbound < 0:
            raise ContractValidationError("LocalShieldEvent.bytes_outbound must be a non-negative integer.")

        ev_id = _flatten_local_display_text(
            self.event_id if isinstance(self.event_id, str) else "",
            max_length=64,
        )
        object.__setattr__(self, "event_id", ev_id or generate_trace_id("sh"))

        ts = _flatten_local_display_text(
            self.timestamp if isinstance(self.timestamp, str) else "",
            max_length=64,
        )
        object.__setattr__(self, "timestamp", ts or utc_now_iso())

        if not isinstance(self.hidden_items, (tuple, list)):
            raise ContractValidationError("LocalShieldEvent.hidden_items must be a sequence.")
        coerced: list[LocalHiddenItem] = []
        for raw_item in self.hidden_items[:MAX_HIDDEN_ITEMS_PER_EVENT]:
            if isinstance(raw_item, LocalHiddenItem):
                coerced.append(raw_item)
            elif isinstance(raw_item, Mapping):
                coerced.append(LocalHiddenItem.from_dict(raw_item))
            else:
                raise ContractValidationError(
                    "LocalShieldEvent.hidden_items entries must be LocalHiddenItem or mapping."
                )
        object.__setattr__(self, "hidden_items", tuple(coerced))

        if not isinstance(self.tool_decisions, (tuple, list)):
            raise ContractValidationError("LocalShieldEvent.tool_decisions must be a sequence.")
        object.__setattr__(
            self,
            "tool_decisions",
            tuple(sanitize_tool_decisions(self.tool_decisions)),
        )
        if (
            isinstance(self.images_processed_local, bool)
            or not isinstance(self.images_processed_local, int)
            or self.images_processed_local < 0
        ):
            raise ContractValidationError(
                "LocalShieldEvent.images_processed_local must be a non-negative integer."
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "product": self.product,
            "summary": self.summary,
            "model": self.model,
            "bytes_outbound": self.bytes_outbound,
            "hidden_items": [item.to_dict() for item in self.hidden_items],
            "tool_decisions": [dict(d) for d in self.tool_decisions],
            "images_processed_local": self.images_processed_local,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> LocalShieldEvent:
        if not isinstance(data, Mapping):
            raise ContractValidationError("LocalShieldEvent payload must be a JSON object.")
        return cls(
            event_id=str(data.get("event_id") or ""),
            timestamp=str(data.get("timestamp") or ""),
            product=str(data.get("product") or ""),  # type: ignore[arg-type]
            summary=str(data.get("summary") or ""),
            model=str(data.get("model") or ""),
            bytes_outbound=data.get("bytes_outbound", 0),
            hidden_items=tuple(data.get("hidden_items") or ()),
            tool_decisions=tuple(data.get("tool_decisions") or ()),
            images_processed_local=data.get("images_processed_local", 0),
        )


class LocalShieldEventLog:
    """Thread-safe local-only ring buffer for vivid shield activity (optional 0600 O_NOFOLLOW persistence).

    NEVER shares storage with `AuditLedger` / `audit.jsonl`. Holds bounded local-only
    display items with explicit `clear()` and `snapshot(limit=...)`.
    """

    def __init__(
        self,
        *,
        max_events: int = DEFAULT_SHIELD_RING_MAX_EVENTS,
        path: Path | str | None = None,
    ) -> None:
        if isinstance(max_events, bool) or not isinstance(max_events, int) or not (1 <= max_events <= MAX_SHIELD_RING_EVENTS):
            raise ContractValidationError(
                f"max_events must be an integer in [1, {MAX_SHIELD_RING_EVENTS}]."
            )
        self._max_events = max_events
        self._lock = threading.Lock()
        self._events: deque[LocalShieldEvent] = deque(maxlen=max_events)
        self._path: Path | None = None
        if path is not None:
            if not isinstance(path, (Path, str)) or not str(path).strip():
                raise ContractValidationError("LocalShieldEventLog path must be a non-empty Path or string.")
            self._path = Path(path).expanduser()
            reject_symlinks(
                self._path,
                error_cls=TelemetrySecurityError,
                label="local shield event log path",
            )
            self._load_locked()

    @property
    def max_events(self) -> int:
        return self._max_events

    @property
    def path(self) -> Path | None:
        return self._path

    def __len__(self) -> int:
        with self._lock:
            return len(self._events)

    def _load_locked(self) -> None:
        if self._path is None:
            return
        try:
            raw_bytes = read_regular_file_nofollow(
                self._path,
                max_bytes=MAX_SHIELD_FILE_BYTES,
                error_cls=TelemetrySecurityError,
                label="local shield event log path",
            )
        except FileNotFoundError:
            return

        if not raw_bytes.strip():
            return
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return

        needs_persist = False
        raw_events: list[Mapping[str, Any]] = []
        try:
            parsed = json.loads(text)
        except ValueError:
            # Support legacy JSONL lines (one event JSON object per line), fingerprinting on load.
            needs_persist = True
            for raw_line in text.splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if isinstance(item, Mapping):
                    raw_events.append(item)
        else:
            if isinstance(parsed, dict) and parsed.get("schema_version") == LOCAL_SHIELD_SCHEMA_VERSION:
                ev_list = parsed.get("events")
                if isinstance(ev_list, list):
                    for item in ev_list:
                        if isinstance(item, Mapping):
                            raw_events.append(item)
                        else:
                            needs_persist = True
                else:
                    return
            elif isinstance(parsed, dict) and "product" in parsed and "summary" in parsed:
                # Single-line JSONL legacy file containing one raw LocalShieldEvent object.
                needs_persist = True
                raw_events = [parsed]
            else:
                return

        if len(raw_events) > self._max_events:
            needs_persist = True

        self._events.clear()
        for item in raw_events[-self._max_events :]:
            try:
                ev = LocalShieldEvent.from_dict(item)
            except ContractValidationError:
                needs_persist = True
                continue
            self._events.append(ev)
            if not needs_persist:
                raw_hidden = item.get("hidden_items")
                ev_hidden = [hi.to_dict() for hi in ev.hidden_items]
                if not isinstance(raw_hidden, list) or len(raw_hidden) != len(ev_hidden):
                    needs_persist = True
                else:
                    for raw_hi, clean_hi in zip(raw_hidden, ev_hidden):
                        if not isinstance(raw_hi, Mapping):
                            needs_persist = True
                            break
                        if (
                            raw_hi.get("original") != clean_hi["original"]
                            or raw_hi.get("is_fingerprint") != clean_hi["is_fingerprint"]
                            or raw_hi.get("label") != clean_hi["label"]
                            or raw_hi.get("placeholder") != clean_hi["placeholder"]
                            or raw_hi.get("action") != clean_hi["action"]
                        ):
                            needs_persist = True
                            break

        if needs_persist:
            self._persist_locked()

    def _persist_locked(self) -> None:
        if self._path is None:
            return
        payload = {
            "schema_version": LOCAL_SHIELD_SCHEMA_VERSION,
            "local_only": True,
            "max_events": self._max_events,
            "events": [ev.to_dict() for ev in self._events],
        }
        blob = (
            json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n"
        ).encode("utf-8")
        if len(blob) > MAX_SHIELD_FILE_BYTES:
            raise TelemetrySecurityError("Serialized local shield event log exceeds size limit.")
        atomic_write_nofollow(
            self._path,
            blob,
            file_mode=0o600,
            error_cls=TelemetrySecurityError,
            short_write_error_cls=TelemetryError,
            label="local shield event log path",
        )

    def record(
        self,
        event: LocalShieldEvent | Mapping[str, Any] | None = None,
        *,
        product: ShieldProduct | None = None,
        summary: str = "",
        model: str = "",
        bytes_outbound: int = 0,
        hidden_items: Sequence[LocalHiddenItem | Mapping[str, Any]] = (),
        event_id: str = "",
        timestamp: str = "",
        tool_decisions: Sequence[Mapping[str, Any]] = (),
        images_processed_local: int = 0,
    ) -> dict[str, Any]:
        """Append one local-only vivid shield event to the ring buffer."""
        if event is not None:
            if isinstance(event, LocalShieldEvent):
                ev = event
            elif isinstance(event, Mapping):
                ev = LocalShieldEvent.from_dict(event)
            else:
                raise ContractValidationError("event must be a LocalShieldEvent or mapping.")
        else:
            if product is None:
                raise ContractValidationError("product is required when event is not provided.")
            ev = LocalShieldEvent(
                product=product,
                summary=summary,
                model=model,
                bytes_outbound=bytes_outbound,
                hidden_items=tuple(hidden_items),
                event_id=event_id,
                timestamp=timestamp,
                tool_decisions=tuple(tool_decisions),
                images_processed_local=images_processed_local,
            )

        with self._lock:
            self._events.append(ev)
            self._persist_locked()
        return ev.to_dict()

    def append(
        self,
        event: LocalShieldEvent | Mapping[str, Any] | None = None,
        *,
        product: ShieldProduct | None = None,
        summary: str = "",
        model: str = "",
        bytes_outbound: int = 0,
        hidden_items: Sequence[LocalHiddenItem | Mapping[str, Any]] = (),
        event_id: str = "",
        timestamp: str = "",
        tool_decisions: Sequence[Mapping[str, Any]] = (),
        images_processed_local: int = 0,
    ) -> dict[str, Any]:
        """Alias for `record()`."""
        return self.record(
            event,
            product=product,
            summary=summary,
            model=model,
            bytes_outbound=bytes_outbound,
            hidden_items=hidden_items,
            event_id=event_id,
            timestamp=timestamp,
            tool_decisions=tool_decisions,
            images_processed_local=images_processed_local,
        )

    def snapshot(
        self,
        *,
        limit: int | None = None,
        product: ShieldProduct | None = None,
    ) -> list[dict[str, Any]]:
        """Return up to `limit` newest local shield events (newest first)."""
        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
                raise ContractValidationError("limit must be a positive integer or None.")
        if product is not None:
            norm_prod = str(product).strip().lower()
            if norm_prod not in VALID_SHIELD_PRODUCTS:
                raise ContractValidationError(
                    f"Invalid product filter {product!r}; expected one of {sorted(VALID_SHIELD_PRODUCTS)}."
                )
        else:
            norm_prod = None

        with self._lock:
            items = list(reversed(self._events))
        if norm_prod is not None:
            items = [ev for ev in items if ev.product == norm_prod]
        if limit is not None:
            items = items[:limit]
        return [ev.to_dict() for ev in items]

    def clear(self) -> int:
        """Clear all buffered local shield events from RAM (and disk if persistent)."""
        with self._lock:
            cleared = len(self._events)
            self._events.clear()
            self._persist_locked()
            return cleared


_MODEL_VERIFY_CHUNK_BYTES = 65_536
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


@dataclass(frozen=True)
class ModelVerificationResult:
    """Verified SHA-256 and exact byte-size attestation for a local model file."""

    path: str
    sha256: str
    size_bytes: int
    verified: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "verified": self.verified,
        }


def verify_local_model_file(
    path: Path | str,
    *,
    expected_sha256: str,
    expected_size_bytes: int | None = None,
) -> ModelVerificationResult:
    """Verify a local model file against a pinned SHA-256 digest and optional exact byte size.

    Security invariants (fail-closed):
    - Validates `expected_sha256` is strictly 64 hexadecimal characters (normalized lowercase)
      and `expected_size_bytes` (when provided) is a non-negative `int` (not `bool`).
    - Rejects symlinks on the target file and every ancestor directory (honoring only
      macOS root-owned `/var`, `/tmp`, `/etc` compatibility symlinks) via
      `open_parent_dir_nofollow` + `O_NOFOLLOW | O_NONBLOCK`.
    - Confirms `stat.S_ISREG(os.fstat(fd).st_mode)` to reject directories, FIFOs, sockets,
      and device nodes before reading a byte.
    - Checks exact `st.st_size == expected_size_bytes` BEFORE hashing and verifies bytes
      read match `st.st_size` to defend against concurrent file mutation.
    - Streams in 64 KiB chunks into `hashlib.sha256()` and compares digests with
      `hmac.compare_digest`. Never echoes file contents in error messages.
    """
    if not isinstance(path, (Path, str)) or not str(path).strip() or "\x00" in str(path):
        raise ValueError("path must be a non-empty Path or string without NUL bytes.")
    if not isinstance(expected_sha256, str) or not _SHA256_HEX_RE.fullmatch(expected_sha256):
        raise ValueError("expected_sha256 must be strictly 64 hexadecimal characters.")
    if expected_size_bytes is not None:
        if (
            isinstance(expected_size_bytes, bool)
            or not isinstance(expected_size_bytes, int)
            or expected_size_bytes < 0
        ):
            raise ValueError("expected_size_bytes must be a non-negative integer or None.")
    if isinstance(path, str) and path.endswith(("/", "\\")):
        raise TelemetrySecurityError(
            "Local model path must not end with a directory separator (not a regular file)."
        )

    expected_hex = expected_sha256.lower()
    target = Path(path).expanduser()

    try:
        parent_fd, leaf_name = open_parent_dir_nofollow(
            target,
            create_missing=False,
            error_cls=TelemetrySecurityError,
            label="local model path",
        )
    except FileNotFoundError as exc:
        raise TelemetrySecurityError("Local model parent directory does not exist.") from exc

    try:
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_NONBLOCK"):
            flags |= os.O_NONBLOCK
        try:
            fd = os.open(leaf_name, flags, dir_fd=parent_fd)
        except FileNotFoundError as exc:
            raise TelemetrySecurityError("Local model file does not exist.") from exc
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise TelemetrySecurityError("Refusing symlink at local model path.") from exc
            raise TelemetrySecurityError(
                f"Unable to safely open local model file: {exc.strerror or type(exc).__name__}"
            ) from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise TelemetrySecurityError("Local model path is not a regular file.")
            if expected_size_bytes is not None and st.st_size != expected_size_bytes:
                raise TelemetrySecurityError(
                    f"Local model size mismatch: expected {expected_size_bytes} bytes, got {st.st_size} bytes."
                )

            hasher = hashlib.sha256()
            bytes_read = 0
            while True:
                chunk = os.read(fd, _MODEL_VERIFY_CHUNK_BYTES)
                if not chunk:
                    break
                bytes_read += len(chunk)
                if expected_size_bytes is not None and bytes_read > expected_size_bytes:
                    raise TelemetrySecurityError(
                        f"Local model size exceeded expected {expected_size_bytes} bytes during verification."
                    )
                hasher.update(chunk)

            if expected_size_bytes is not None and bytes_read != expected_size_bytes:
                raise TelemetrySecurityError(
                    f"Local model size mismatch after read: expected {expected_size_bytes} bytes, read {bytes_read} bytes."
                )
            if expected_size_bytes is None and bytes_read != st.st_size:
                raise TelemetrySecurityError(
                    "Local model file size changed during verification."
                )

            actual_hex = hasher.hexdigest().lower()
            if not hmac.compare_digest(actual_hex, expected_hex):
                raise TelemetrySecurityError(
                    f"Local model SHA-256 mismatch: expected {expected_hex}, got {actual_hex}."
                )
            return ModelVerificationResult(
                path=str(target),
                sha256=actual_hex,
                size_bytes=bytes_read,
                verified=True,
            )
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)


__all__ = [
    "AuditLedger",
    "DEFAULT_RECENT_LIMIT",
    "DEFAULT_SHIELD_RING_MAX_EVENTS",
    "HiddenItemAction",
    "LOCAL_PATH_REDACTED_MARKER",
    "LOCAL_SHIELD_SCHEMA_VERSION",
    "LocalHiddenItem",
    "LocalShieldEvent",
    "LocalShieldEventLog",
    "MAX_HIDDEN_ITEMS_PER_EVENT",
    "MAX_RECENT_LIMIT",
    "MAX_SHIELD_RING_EVENTS",
    "MAX_TOOL_DECISIONS_PER_EVENT",
    "ModelVerificationResult",
    "SENSITIVE_FINGERPRINT_LABELS",
    "ShieldProduct",
    "TelemetryError",
    "TelemetrySecurityError",
    "VALID_HIDDEN_ITEM_ACTIONS",
    "VALID_SHIELD_PRODUCTS",
    "atomic_write_nofollow",
    "build_audit_record",
    "format_leaves_machine_summary",
    "generate_trace_id",
    "is_macos_system_root_symlink",
    "mask_sensitive_fingerprint",
    "open_dir_nofollow",
    "open_parent_dir_nofollow",
    "read_regular_file_nofollow",
    "read_regular_file_stat_nofollow",
    "reject_symlinks",
    "sanitize_audit_text",
    "sanitize_error_code",
    "sanitize_tool_decisions",
    "sanitize_tool_sink_decisions",
    "scrub_host_paths",
    "serialize_audit_entry",
    "utc_now_iso",
    "validate_executable_path_nofollow",
    "verify_local_model_file",
]
