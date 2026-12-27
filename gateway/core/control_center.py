"""Privacy Control Center core engine: 3 core settings, 3 execution lanes, safe sandbox, A/B lab & recommendations.

Python 3 standard library only; zero project-private imports, names, or hardcoded paths.
Designed for 1:1 byte-identical parity between host gateways and `ai-privacy-kit`.

Security & privacy invariants:
- Hard safety floor: `SECRET`, `IBAN`, `NATIONAL_ID`, `CARD`, and `LOCAL_PATH` are
  permanently locked to `"strip"` (irreversible removal) and CANNOT be weakened via
  config files, API calls, or UI switches.
- Three Core Settings:
  1. `default_engine`: `"local_only"` | `"tee_or_zdr"` | `"frontier_masked"` (default `"frontier_masked"`)
  2. `private_files_mode`: `"local_only"` | `"tee_or_zdr"` (default `"local_only"`)
  3. `mask_third_party_details`: `bool` (default `True` — masks PERSON/ORG/EMAIL/PHONE/LOC;
     leaves DATE and AMOUNT plain).
- Three Execution Lanes (`EXECUTION_LANES`):
  1. `"masked_mirror"` (default): offline Seatbelt sandbox + logged-out public web search/fetch;
     hard-blocks signed-in browser (`web_browse`) and desktop control (`desktop_act`) whenever a
     Masked Mirror is mounted.
  2. `"local_hands"` (Optional Local Add-on, off by default): runs 100% locally by default
     (optional TEE fallback only with a hard `SpendGuard` per-task cap), enforcing local
     domain/app allowlists and confirmation before irreversible writes.
  3. `"single_target_cloud"` (explicit opt-in): forbids any mounted mirror or filesystem,
     requires an explicit non-empty `browser_allowed_domains` or `desktop_allowed_apps`,
     permanently blocks every app in `SENSITIVE_SYSTEM_APPS_BLOCKLIST`, and enforces human
     confirmation before irreversible writes.
- Outbound leak guard and `fallback="none"` on local-only tiers are immutable.
- Local model endpoint URLs are strictly validated via `validate_egress_url(..., allowed_hosts=())`
  (loopback or Tailscale CGNAT only) before saving or probing — SSRF-proof.
- Config persistence enforces strict `0600` permissions via `O_NOFOLLOW` + descriptor
  `os.fchmod(fd, 0o600)` + atomic `os.replace` and ancestor symlink refusal.
"""

from __future__ import annotations

import json
import math
import os
import re
import secrets
import stat
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Mapping, Sequence

from .airlock import (
    AirlockConfig,
    AirlockMode,
    AirlockSecurityError,
    AirlockSession,
    apply_custom_strip_terms,
    hard_redact_irreversible,
    normalize_custom_strip_terms,
)
from .contracts import (
    ContractValidationError,
    CoreGatewayError,
    EgressBlockedError,
    ModelPricing,
    Preset,
    RequestEnvelope,
    Tier,
    normalize_preset,
)
from .desktop_agent import (
    SENSITIVE_SYSTEM_APPS_BLOCKLIST,
    _desktop_app_path_syntax_error,
    extract_desktop_app_target_identity,
    is_sensitive_system_app,
    matches_desktop_blocked_apps,
)
from .egress import build_safe_opener, validate_egress_url, validate_local_endpoint_url
from .keystore import (
    atomic_write_nofollow,
    detect_pseudonym_encryption_capability,
    read_regular_file_nofollow,
)
from .router import PrivacyRouter, TierAvailability
from .telemetry import (
    DEFAULT_SHIELD_RING_MAX_EVENTS,
    LOCAL_SHIELD_SCHEMA_VERSION,
    LocalHiddenItem,
    LocalShieldEvent,
    LocalShieldEventLog,
    TelemetrySecurityError,
    open_parent_dir_nofollow,
    sanitize_audit_text,
)

CONTROL_CENTER_SCHEMA_VERSION = "privacy_control_center.v1"

MAX_CUSTOM_STRIP_TERMS = 100
MAX_MIRROR_STRICT_ALLOWLIST = 1000
MAX_DESKTOP_ALLOWED_APPS = 50
MAX_BROWSER_BLOCKED_DOMAINS = 200
MAX_DESKTOP_BLOCKED_APPS = 100
MAX_CLOUD_RETENTION_CHECKED_PROVIDERS = 16
MIN_SANDBOX_MAX_WALL_SECONDS = 30
MAX_SANDBOX_MAX_WALL_SECONDS = 900
DEFAULT_SANDBOX_MAX_WALL_SECONDS = 900
MIN_SANDBOX_SUBAGENT_MAX_PARALLEL = 1
MAX_SANDBOX_SUBAGENT_MAX_PARALLEL = 5
DEFAULT_SANDBOX_SUBAGENT_MAX_PARALLEL = 3
MAX_EXTRA_SYSTEM_PROMPT_CHARS = 2000
MAX_SANDBOX_TEXT_CHARS = 32_000
MAX_HISTORY_SNAPSHOTS = 10
MAX_SETTINGS_FILE_BYTES = 4 * 1024 * 1024
MAX_PROBE_RESPONSE_BYTES = 256 * 1024

DefaultEngine = Literal["local_only", "tee_or_zdr", "frontier_masked"]
PrivateFilesMode = Literal["local_only", "tee_or_zdr"]
ExecutionLane = Literal["masked_mirror", "local_hands", "single_target_cloud"]
TeeProvider = Literal["tinfoil", "maple", "openrouter_tee", "custom_tee_proxy"]
TeeTrustLevel = Literal["verified_e2ee_proxy", "provider_declared_tee", "policy_zdr"]

HARD_LOCKED_STRIP_ENTITIES: tuple[str, ...] = (
    "SECRET",
    "IBAN",
    "NATIONAL_ID",
    "CARD",
    "LOCAL_PATH",
)
_HARD_LOCKED_SET: frozenset[str] = frozenset(HARD_LOCKED_STRIP_ENTITIES)

MASKED_THIRD_PARTY_ENTITIES: tuple[str, ...] = (
    "PERSON",
    "ORG",
    "EMAIL",
    "PHONE",
    "LOC",
)
PLAIN_BY_DEFAULT_ENTITIES: tuple[str, ...] = (
    "DATE",
    "AMOUNT",
)
TUNABLE_ENTITY_LABELS: tuple[str, ...] = (
    "PERSON",
    "EMAIL",
    "PHONE",
    "ORG",
    "LOC",
    "DATE",
    "AMOUNT",
)
ALL_ENTITY_LABELS: tuple[str, ...] = HARD_LOCKED_STRIP_ENTITIES + TUNABLE_ENTITY_LABELS
VALID_ENTITY_ACTIONS: frozenset[str] = frozenset({"strip", "mask", "allow"})

VALID_DEFAULT_ENGINES: tuple[str, ...] = ("local_only", "tee_or_zdr", "frontier_masked")
VALID_PRIVATE_FILES_MODES: tuple[str, ...] = ("local_only", "tee_or_zdr")
EXECUTION_LANES: tuple[str, ...] = ("masked_mirror", "local_hands", "single_target_cloud")
VALID_EXECUTION_LANES: tuple[str, ...] = EXECUTION_LANES
VALID_TEE_PROVIDERS: tuple[str, ...] = (
    "tinfoil",
    "maple",
    "openrouter_tee",
    "custom_tee_proxy",
)
LOCAL_TEE_PROXY_PROVIDERS: frozenset[str] = frozenset({
    "tinfoil",
    "maple",
    "custom_tee_proxy",
})
VALID_TEE_TRUST_LEVELS: tuple[str, ...] = (
    "verified_e2ee_proxy",
    "provider_declared_tee",
    "policy_zdr",
)
DEFAULT_TEE_PROVIDER: TeeProvider = "tinfoil"
DEFAULT_TEE_PROXY_URLS: dict[str, str] = {
    "tinfoil": "http://127.0.0.1:3301/v1",
    "maple": "http://127.0.0.1:8080/v1",
    "openrouter_tee": "",
    "custom_tee_proxy": "http://127.0.0.1:3301/v1",
}
DEFAULT_TINFOIL_TEE_MODEL = "gemma4-31b"

IRREVERSIBLE_WRITE_ACTIONS: frozenset[str] = frozenset({
    "pay",
    "send",
    "submit",
    "delete",
    "upload",
})
_IRREVERSIBLE_WRITE_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:(?:"
    + "|".join(sorted(IRREVERSIBLE_WRITE_ACTIONS))
    + r")(?:s|ed|ing|ment|ments)?|submitting|submitted|deleting|deleted)(?![A-Za-z0-9])",
    re.IGNORECASE,
)

VALID_MIRROR_MODES: tuple[str, ...] = ("persistent", "ephemeral")
VALID_IMAGE_POLICY_MODES: tuple[str, ...] = ("local_only", "ask")
VALID_WEB_SEARCH_POLICY_MODES: tuple[str, ...] = ("auto_minimize", "confirm_first", "off")
VALID_WEB_SEARCH_BACKENDS: tuple[str, ...] = ("duckduckgo", "searxng", "brave")
VALID_SANDBOX_EDIT_APPROVALS: tuple[str, ...] = ("ask",)
VALID_SANDBOX_GIT_MODES: tuple[str, ...] = ("ask", "disabled")
VALID_SANDBOX_ACTION_APPROVALS: tuple[str, ...] = ("auto_safe", "ask_always", "off")
VALID_SANDBOX_HARNESS_MODES: tuple[str, ...] = ("portable", "native_antigravity", "auto")
VALID_COMMS_PERSONAL_MODES: tuple[str, ...] = ("off", "on_demand", "ask_first")
VALID_BROWSER_INTERACTION_MODES: tuple[str, ...] = (
    "off",
    "read_only",
    "interactive_confirm",
    "interactive_auto",
)
VALID_BROWSER_DESKTOP_ACCESS_MODES: tuple[str, ...] = (
    "ask_first",
    "blocklist",
    "allowlist_only",
)
DEFAULT_DESKTOP_BLOCKED_APPS: tuple[str, ...] = (
    "Bitwarden",
    "1Password",
    "Keychain Access",
    "Passwords",
    "Terminal",
    "Finder",
    "System Settings",
    "Obsidian",
)
_BROWSER_INTERACTION_ALIASES: dict[str, str] = {
    "interactive": "interactive_confirm",
    "confirm_writes": "interactive_confirm",
}
VALID_DESKTOP_CONTROL_MODES: tuple[str, ...] = ("off", "inspect", "interactive_confirm")
VALID_RECONCILER_REVIEW_MODES: tuple[str, ...] = ("off", "auto", "always")
VALID_CLOUD_RETENTION_PROVIDER_IDS: tuple[str, ...] = (
    "claude",
    "openai",
    "google",
    "openrouter",
    "cursor",
    "grok",
)
_VALID_CLOUD_RETENTION_PROVIDER_ID_SET: frozenset[str] = frozenset(
    VALID_CLOUD_RETENTION_PROVIDER_IDS
)

RETIRED_CONTROL_CENTER_KEYS: frozenset[str] = frozenset({
    "require_confirmation_gate",
    "browser_canvas_handoff_mode",
    "local_digest_model",
    "local_embed_url",
    "local_embed_model",
    "local_rerank_url",
    "local_rerank_model",
    "reranker_noise_floor",
    "strict_chunk_prune_threshold",
    "airlock_mode",
    "enable_date_perturbation",
    "enable_numeric_perturbation",
    "mirror_rotation_days",
    "wire_token_remapping",
    "qi_warning_threshold",
    "qi_block_threshold",
})

_SAFE_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_SAFE_MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9._:/@-]{1,128}$")

RECOMMENDED_TEE_MODEL = "google/gemma-4-31b-it:tee"
CURATED_TEE_PROVIDERS: dict[str, dict[str, Any]] = {
    "tinfoil": {
        "id": "tinfoil",
        "name": "Tinfoil (tinfoil-proxy)",
        "badge": "Recommended · Verified E2EE TEE · Pay-as-you-go $0/mo",
        "trust_level": "verified_e2ee_proxy",
        "tee_verified": True,
        "requires_local_proxy": True,
        "default_proxy_url": "http://127.0.0.1:3301/v1",
        "default_model": DEFAULT_TINFOIL_TEE_MODEL,
        "models": (
            "gemma4-31b",
            "deepseek-v4-1-flash",
            "glm-5-3",
            "kimi-k3-1-pro",
            "gpt-oss-120b",
        ),
        "api_key_file": "~/.config/tinfoil/api-key",
        "api_key_env": "TINFOIL_API_KEY",
        "start_command": "tinfoil-proxy",
        "summary": (
            "Your Mac verifies the hardware attestation quote and encrypts prompts before they leave "
            "($0/mo, pay-as-you-go)."
        ),
    },
    "maple": {
        "id": "maple",
        "name": "Maple (maple-proxy)",
        "badge": "Alternative · Verified E2EE TEE · $20/mo Pro plan",
        "trust_level": "verified_e2ee_proxy",
        "tee_verified": True,
        "requires_local_proxy": True,
        "default_proxy_url": "http://127.0.0.1:8080/v1",
        "default_model": "deepseek-v4-1-flash",
        "models": (
            "deepseek-v4-1-flash",
            "glm-5-3-flash",
            "gemma4-31b",
            "kimi-k3-1-pro",
        ),
        "api_key_file": "~/.config/maple/api-key",
        "api_key_env": "MAPLE_API_KEY",
        "start_command": "maple-proxy",
        "summary": (
            "Local verified E2EE TEE proxy on http://127.0.0.1:8080/v1 ($20/mo Pro plan)."
        ),
    },
    "openrouter_tee": {
        "id": "openrouter_tee",
        "name": "OpenRouter :tee",
        "badge": "Fallback · Provider-declared TEE · Pay-as-you-go",
        "trust_level": "provider_declared_tee",
        "tee_verified": False,
        "requires_local_proxy": False,
        "default_proxy_url": "",
        "default_model": RECOMMENDED_TEE_MODEL,
        "models": (
            "google/gemma-4-31b-it:tee",
            "deepseek/deepseek-v4.1-flash-1214:tee",
            "z-ai/glm-5.3",
            "deepseek/deepseek-v4-pro",
            "moonshotai/kimi-k3.1-pro",
        ),
        "api_key_file": "~/.config/openrouter/api-key",
        "api_key_env": "OPENROUTER_API_KEY",
        "start_command": "",
        "summary": (
            "No local proxy needed, but OpenRouter terminates HTTPS and sees plaintext before "
            "forwarding to the enclave."
        ),
    },
    "custom_tee_proxy": {
        "id": "custom_tee_proxy",
        "name": "Custom Local E2EE TEE Proxy",
        "badge": "Custom local E2EE TEE proxy",
        "trust_level": "verified_e2ee_proxy",
        "tee_verified": True,
        "requires_local_proxy": True,
        "default_proxy_url": "http://127.0.0.1:3301/v1",
        "default_model": "",
        "models": (),
        "api_key_file": "",
        "api_key_env": "CUSTOM_TEE_PROXY_API_KEY",
        "start_command": "",
        "summary": (
            "Loopback or Tailscale OpenAI-compatible E2EE TEE proxy URL (SSRF-guarded)."
        ),
    },
}

CURATED_ZDR_TEE_MODELS: tuple[dict[str, Any], ...] = (
    {
        "id": RECOMMENDED_TEE_MODEL,
        "label": "Gemma 4 31B (OpenRouter · Provider-declared TEE)",
        "tee_verified": False,
        "tee_trust_level": "provider_declared_tee",
        "recommended": True,
        "summary": "Provider-declared confidential hardware enclave (:tee) via OpenRouter; OpenRouter terminates HTTPS before forwarding.",
    },
    {
        "id": "deepseek/deepseek-v4.1-flash-1214:tee",
        "label": "DeepSeek V4.1 Flash (OpenRouter · Provider-declared TEE)",
        "tee_verified": False,
        "tee_trust_level": "provider_declared_tee",
        "recommended": False,
        "summary": "Low-latency open-weight model via OpenRouter :tee (provider-declared TEE).",
    },
    {
        "id": "z-ai/glm-5.3",
        "label": "GLM 5.3 (Policy ZDR)",
        "tee_verified": False,
        "tee_trust_level": "policy_zdr",
        "recommended": False,
        "summary": "Fast daily balance via contractual zero data retention (Policy ZDR, no hardware enclave).",
    },
    {
        "id": "deepseek/deepseek-v4-pro",
        "label": "DeepSeek V4 Pro (Policy ZDR)",
        "tee_verified": False,
        "tee_trust_level": "policy_zdr",
        "recommended": False,
        "summary": "Strong reasoning via contractual zero data retention (Policy ZDR, no hardware enclave).",
    },
    {
        "id": "moonshotai/kimi-k3.1-pro",
        "label": "Kimi K3.1 Pro (Policy ZDR)",
        "tee_verified": False,
        "tee_trust_level": "policy_zdr",
        "recommended": False,
        "summary": "Long-context open-weight model with contractual zero data retention (Policy ZDR).",
    },
)


def classify_tee_trust_level(tee_provider: str, model: str = "") -> TeeTrustLevel:
    """Classify the factual TEE trust level for a provider + model pair.

    - ``"verified_e2ee_proxy"``: local attestation-verifying E2EE proxy
      (``tinfoil``, ``maple``, ``custom_tee_proxy``).
    - ``"provider_declared_tee"``: ``openrouter_tee`` with a ``:tee`` model suffix
      (OpenRouter terminates HTTPS before forwarding to the enclave).
    - ``"policy_zdr"``: ``openrouter_tee`` without a ``:tee`` suffix
      (contractual zero data retention only, no hardware enclave).
    """
    if not isinstance(tee_provider, str):
        raise ControlCenterValidationError("tee_provider must be a string.")
    prov = tee_provider.strip().lower()
    if prov in LOCAL_TEE_PROXY_PROVIDERS:
        return "verified_e2ee_proxy"
    if prov == "openrouter_tee":
        model_clean = str(model or "").strip().lower()
        if model_clean.endswith(":tee"):
            return "provider_declared_tee"
        return "policy_zdr"
    raise ControlCenterValidationError(
        f"Invalid tee_provider {tee_provider!r}; expected one of: {', '.join(VALID_TEE_PROVIDERS)}."
    )

DEFAULT_ENGINE_OPTIONS: tuple[dict[str, Any], ...] = (
    {
        "id": "local_only",
        "rank": 1,
        "title": "Local AI",
        "badge": "Local only",
        "privacy_label": "Local only",
        "leaves_machine": "All files, screenshots, web synthesis, and private notes stay strictly on your own hardware.",
        "best_for": (
            "Private personal, health, tax, and HR notes",
            "Web search synthesis and scrubbed fact lookup",
            "Local vision and OCR document reading",
            "Local browser and desktop add-on tasks",
        ),
        "tradeoff": "Lower multi-file coding and reasoning ceiling than frontier models.",
        "settings_patch": {
            "default_engine": "local_only",
            "private_files_mode": "local_only",
        },
    },
    {
        "id": "tee_or_zdr",
        "rank": 2,
        "title": "Private Cloud AI (TEE)",
        "badge": "Private Cloud (TEE)",
        "privacy_label": "Private Cloud (TEE)",
        "leaves_machine": (
            "Hard-stripped task context (zero secrets, IBANs, IDs, cards, or local paths) sent to a "
            "verified local E2EE TEE proxy (tinfoil-proxy / maple-proxy — your Mac verifies attestation "
            "and encrypts prompts before they leave) or fallback OpenRouter :tee / Policy ZDR endpoint."
        ),
        "best_for": (
            "Fast self-contained writing and editing without placeholder friction",
            "Opt-in private file reasoning when local hardware is not strong enough",
            "Backup when frontier quota is limited",
        ),
        "tradeoff": "Trails Frontier AI on deep multi-file debugging; relies on provider TEE/ZDR guarantees.",
        "settings_patch": {
            "default_engine": "tee_or_zdr",
        },
    },
    {
        "id": "frontier_masked",
        "rank": 3,
        "title": "Frontier AI (Masked)",
        "badge": "Frontier (Masked)",
        "privacy_label": "Frontier (Masked)",
        "leaves_machine": (
            "Only hard-stripped and masked text from the Masked Mirror leaves this computer "
            "(zero raw secrets, zero raw pixels, zero private files); real values are restored locally."
        ),
        "best_for": (
            "Complex multi-repo coding, debugging, and architecture reviews",
            "Cross-note knowledge vault synthesis and project planning",
            "Multilingual reasoning with OS-sandboxed mirror edits",
        ),
        "tradeoff": "Higher latency per multi-turn run than direct cloud; Private Files route to Local AI by default.",
        "settings_patch": {
            "default_engine": "frontier_masked",
        },
    },
)

DEFAULT_ADVISOR_BENCHMARKS: tuple[dict[str, Any], ...] = (
    {
        "surface": "Private Files (health, tax, HR)",
        "local": "Local only · $0",
        "tee_or_zdr": "Private Cloud (TEE) · opt-in",
        "frontier_masked": "Routes to Local only by default",
        "winner": "local_only",
        "winner_label": "Local AI",
        "guidance": "By default Private Files stay on your device (Local only). Opt in to Private Cloud AI (TEE) only when local quality is not enough.",
    },
    {
        "surface": "Multi-Repo Coding & Infra",
        "local": "Local only",
        "tee_or_zdr": "Private Cloud (TEE) · $0.005–0.05",
        "frontier_masked": "Frontier (Masked) · ~140s",
        "winner": "frontier_masked",
        "winner_label": "Frontier AI (Masked)",
        "guidance": "Frontier AI (Masked) leads on complex multi-file debugging inside the offline Seatbelt sandbox.",
    },
    {
        "surface": "Vault & Knowledge Synthesis",
        "local": "Local only",
        "tee_or_zdr": "Private Cloud (TEE) · ~46s",
        "frontier_masked": "Frontier (Masked) · ~145s",
        "winner": "frontier_masked",
        "winner_label": "Frontier AI (Masked)",
        "guidance": "Masked Mirror plus local search hints keep personal identifiers masked across cross-note tasks.",
    },
    {
        "surface": "Web Search & Fact Fetch",
        "local": "Local only · logged-out public search",
        "tee_or_zdr": "Private Cloud (TEE) · ~10.6s",
        "frontier_masked": "Frontier (Masked) · scrubbed query",
        "winner": "local_only",
        "winner_label": "Local AI",
        "guidance": "Scrubbed logged-out search prevents query PII leaks with zero cookies.",
    },
    {
        "surface": "Vision & Document OCR",
        "local": "Local only · 0.2–14s",
        "tee_or_zdr": "Private Cloud (TEE) · ask first",
        "frontier_masked": "Local OCR + VLM caption first",
        "winner": "local_only",
        "winner_label": "Local AI",
        "guidance": "Local OCR and local vision models extract text on-device without sending raw pixels.",
    },
    {
        "surface": "Optional Browser & Desktop Add-ons",
        "local": "Local only (Lane 2 · off by default)",
        "tee_or_zdr": "Optional TEE fallback (SpendGuard capped)",
        "frontier_masked": "Isolated Lane 3 (no mirror/files)",
        "winner": "local_only",
        "winner_label": "Local AI",
        "guidance": "Core setup needs zero Screen Recording or Accessibility permissions. Enable Optional Local Add-ons only when needed.",
    },
)

LOCKED_SAFETY_INVARIANTS: tuple[dict[str, str], ...] = (
    {
        "id": "hard_secret_redaction",
        "label": "Secrets, IBANs, National IDs, Cards & Local Paths",
        "status": "LOCKED · Always Blocked",
        "detail": "Permanently removed before any cloud handoff. Cannot be weakened via UI, config, or prompts.",
    },
    {
        "id": "outbound_leak_guard",
        "label": "Fail-Closed Outbound Leak Guard",
        "status": "LOCKED · Always On",
        "detail": "Independent scanner blocks outbound requests if any raw secret or unmasked personal detail survives.",
    },
    {
        "id": "local_only_no_fallback",
        "label": "No Silent Cloud Fallback on Local-Only Calls",
        "status": "LOCKED · fallback=none",
        "detail": "Local-only tiers never silently escalate to cloud providers when local hardware is unavailable.",
    },
    {
        "id": "human_review_for_edits",
        "label": "Human Review Before File Edits & Irreversible Writes",
        "status": "LOCKED · Ask Always",
        "detail": "File edits stage for Review & Apply (never auto-applied), and pay/send/submit/delete/upload require confirmation.",
    },
    {
        "id": "metadata_only_audit",
        "label": "Zero-PII Metadata Audit Ledger (0600)",
        "status": "LOCKED · Metadata Only",
        "detail": "Audit receipts never persist raw prompts, raw replies, secrets, or user personal data.",
    },
)


class ControlCenterError(CoreGatewayError):
    """Base error for Control Center configuration, probe, or A/B operations."""


class ControlCenterValidationError(ContractValidationError):
    """Raised when a Control Center settings update violates schema or safety floor."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_pseudonym_encryption_available(
    *,
    key_file_dir: Path | str | None = None,
    state_dir: Path | str | None = None,
) -> bool:
    """Return True when optional `cryptography` AES-256-GCM and a separated keystore are available.

    Strictly read-only: delegates to `keystore.detect_pseudonym_encryption_capability`
    without invoking `/usr/bin/security` or `secret-tool` or writing to disk.
    """
    return bool(
        detect_pseudonym_encryption_capability(
            key_file_dir=key_file_dir,
            state_dir=state_dir,
        )["encryption_available"]
    )


def _default_encrypt_pseudonym_maps() -> bool:
    return is_pseudonym_encryption_available()


# ---------------------------------------------------------------------------
# Execution Lane Policy Helpers (Fail-Closed)
# ---------------------------------------------------------------------------


def is_irreversible_write_action(action: str | None, *, detail: str = "") -> bool:
    """Return True if `action` or `detail` matches any action in `IRREVERSIBLE_WRITE_ACTIONS`."""
    blob = " ".join(p.strip() for p in (str(action or ""), str(detail or "")) if p and str(p).strip())
    if not blob:
        return False
    return bool(_IRREVERSIBLE_WRITE_RE.search(blob))


def _domain_matches_allowlist(domain: str, allowlist: Sequence[str]) -> bool:
    raw = str(domain or "").strip()
    if not raw:
        return False
    try:
        host = (
            urllib.parse.urlsplit(raw if "://" in raw else f"https://{raw}").hostname or ""
        ).lower().rstrip(".")
    except ValueError:
        return False
    if not host:
        return False
    for raw_dom in allowlist:
        dom = str(raw_dom).strip().lower().rstrip(".")
        if dom and (host == dom or host.endswith(f".{dom}")):
            return True
    return False


def _app_matches_allowlist(app_name: str, allowlist: Sequence[str]) -> bool:
    target_identities = extract_desktop_app_target_identity(app_name)
    if not target_identities:
        return False
    target_set = set(target_identities)
    target_compacts = {
        compact for c in target_identities if (compact := re.sub(r"[\s._-]+", "", c))
    }
    for item in allowlist:
        allow_identities = extract_desktop_app_target_identity(item)
        if not allow_identities:
            continue
        cand = allow_identities[0]
        cand_compact = re.sub(r"[\s._-]+", "", cand)
        if cand in target_set or (cand_compact and cand_compact in target_compacts):
            return True
    return False


@dataclass(frozen=True)
class ExecutionLaneDecision:
    """Fail-closed policy result from `validate_execution_lane`."""

    allowed: bool
    lane: str
    reason_code: str
    message: str
    requires_confirmation: bool = False
    handoff_tool: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "lane": self.lane,
            "reason_code": self.reason_code,
            "message": self.message,
            "requires_confirmation": self.requires_confirmation,
            "handoff_tool": self.handoff_tool,
        }


def validate_execution_lane(
    lane_or_settings: str | ControlCenterSettings | Mapping[str, Any],
    *,
    tool: str | None = None,
    has_mounted_mirror: bool = False,
    has_filesystem_access: bool = False,
    browser_allowed_domains: Sequence[str] | None = None,
    desktop_allowed_apps: Sequence[str] | None = None,
    browser_blocked_domains: Sequence[str] | None = None,
    desktop_blocked_apps: Sequence[str] | None = None,
    browser_desktop_access_mode: str | None = None,
    target_domain: str | None = None,
    target_app: str | None = None,
    action_kind: str | None = None,
    action_detail: str = "",
    is_tee_fallback: bool = False,
    spend_guard: Any | None = None,
    spend_guard_configured: bool = False,
    lockdown: bool | None = None,
) -> ExecutionLaneDecision:
    """Validate an operation or session configuration against the 3 Execution Lanes (fail-closed)."""
    if isinstance(lane_or_settings, ControlCenterSettings):
        lane = lane_or_settings.execution_lane
        eff_domains = (
            tuple(lane_or_settings.browser_allowed_domains)
            if browser_allowed_domains is None
            else tuple(browser_allowed_domains)
        )
        eff_apps = (
            tuple(lane_or_settings.desktop_allowed_apps)
            if desktop_allowed_apps is None
            else tuple(desktop_allowed_apps)
        )
        eff_blocked_domains = (
            tuple(lane_or_settings.browser_blocked_domains)
            if browser_blocked_domains is None
            else tuple(browser_blocked_domains)
        )
        eff_blocked_apps = (
            tuple(lane_or_settings.desktop_blocked_apps)
            if desktop_blocked_apps is None
            else tuple(desktop_blocked_apps)
        )
        eff_access_mode = (
            lane_or_settings.browser_desktop_access_mode
            if browser_desktop_access_mode is None
            else str(browser_desktop_access_mode).strip().lower()
        )
        eff_lockdown = lane_or_settings.lockdown if lockdown is None else bool(lockdown)
    elif isinstance(lane_or_settings, Mapping):
        lane = str(lane_or_settings.get("execution_lane") or "masked_mirror").strip().lower()
        eff_domains = (
            tuple(lane_or_settings.get("browser_allowed_domains") or ())
            if browser_allowed_domains is None
            else tuple(browser_allowed_domains)
        )
        eff_apps = (
            tuple(lane_or_settings.get("desktop_allowed_apps") or ())
            if desktop_allowed_apps is None
            else tuple(desktop_allowed_apps)
        )
        eff_blocked_domains = (
            tuple(lane_or_settings.get("browser_blocked_domains") or ())
            if browser_blocked_domains is None
            else tuple(browser_blocked_domains)
        )
        eff_blocked_apps = (
            tuple(lane_or_settings.get("desktop_blocked_apps") or ())
            if desktop_blocked_apps is None
            else tuple(desktop_blocked_apps)
        )
        eff_access_mode = (
            str(lane_or_settings.get("browser_desktop_access_mode") or "ask_first").strip().lower()
            if browser_desktop_access_mode is None
            else str(browser_desktop_access_mode).strip().lower()
        )
        eff_lockdown = (
            bool(lane_or_settings.get("lockdown", False))
            if lockdown is None
            else bool(lockdown)
        )
    else:
        lane = str(lane_or_settings or "").strip().lower()
        eff_domains = tuple(browser_allowed_domains or ())
        eff_apps = tuple(desktop_allowed_apps or ())
        eff_blocked_domains = tuple(browser_blocked_domains or ())
        eff_blocked_apps = tuple(desktop_blocked_apps or ())
        eff_access_mode = str(browser_desktop_access_mode or "ask_first").strip().lower()
        eff_lockdown = bool(lockdown) if lockdown is not None else False

    norm_tool = str(tool or "").strip().lower()

    if lane not in EXECUTION_LANES:
        return ExecutionLaneDecision(
            allowed=False,
            lane=lane,
            reason_code="invalid_execution_lane",
            message=f"Unsupported execution lane {lane!r}; expected one of: {', '.join(EXECUTION_LANES)}.",
        )

    if eff_access_mode not in VALID_BROWSER_DESKTOP_ACCESS_MODES:
        return ExecutionLaneDecision(
            allowed=False,
            lane=lane,
            reason_code="invalid_browser_desktop_access_mode",
            message=(
                f"Unsupported browser_desktop_access_mode {eff_access_mode!r}; "
                f"expected one of: {', '.join(VALID_BROWSER_DESKTOP_ACCESS_MODES)}."
            ),
        )

    if eff_lockdown and (lane == "single_target_cloud" or norm_tool in ("web_browse", "desktop_act")):
        return ExecutionLaneDecision(
            allowed=False,
            lane=lane,
            reason_code="lockdown_active",
            message="Lockdown mode blocks cloud browser/desktop sessions and live browser/desktop automation.",
        )

    # Hard block sensitive system apps unconditionally across EVERY lane and EVERY access mode.
    if target_app and is_sensitive_system_app(target_app):
        code = "lane_3_sensitive_app_blocked" if lane == "single_target_cloud" else "sensitive_system_app_blocked"
        return ExecutionLaneDecision(
            allowed=False,
            lane=lane,
            reason_code=code,
            message=(
                f"App {sanitize_audit_text(target_app, max_length=64)!r} is permanently blocked "
                "by the sensitive system apps blocklist."
            ),
        )

    # Reject path traversal segments ('.' / '..') and NUL/control characters unconditionally.
    if target_app and _desktop_app_path_syntax_error(target_app) is not None:
        return ExecutionLaneDecision(
            allowed=False,
            lane=lane,
            reason_code="invalid_target_app",
            message=(
                f"App {sanitize_audit_text(target_app, max_length=64)!r} contains forbidden "
                "path traversal segments or control characters."
            ),
        )

    # Unconditionally enforce user-configured domain & app blocklists across ALL lanes and ALL access modes.
    if target_domain and eff_blocked_domains and _domain_matches_allowlist(target_domain, eff_blocked_domains):
        return ExecutionLaneDecision(
            allowed=False,
            lane=lane,
            reason_code="browser_domain_blocked",
            message="Target website is blocked by browser_blocked_domains.",
        )

    if target_app and eff_blocked_apps and matches_desktop_blocked_apps(target_app, eff_blocked_apps):
        return ExecutionLaneDecision(
            allowed=False,
            lane=lane,
            reason_code="desktop_app_blocked",
            message=(
                f"App {sanitize_audit_text(target_app, max_length=64)!r} is blocked "
                "by desktop_blocked_apps."
            ),
        )

    def _safe_non_blocked_allowed_apps() -> list[str]:
        return [
            a
            for a in eff_apps
            if not is_sensitive_system_app(a)
            and not (eff_blocked_apps and matches_desktop_blocked_apps(a, eff_blocked_apps))
            and bool(extract_desktop_app_target_identity(a))
        ]

    def _check_access_mode() -> ExecutionLaneDecision | None:
        if eff_access_mode == "blocklist":
            return None
        if eff_access_mode == "allowlist_only":
            if norm_tool == "web_browse":
                if not eff_domains:
                    return ExecutionLaneDecision(
                        allowed=False,
                        lane=lane,
                        reason_code="allowlist_only_requires_browser_domains",
                        message=(
                            "browser_desktop_access_mode='allowlist_only' requires a non-empty "
                            "browser_allowed_domains list."
                        ),
                    )
                if target_domain and not _domain_matches_allowlist(target_domain, eff_domains):
                    return ExecutionLaneDecision(
                        allowed=False,
                        lane=lane,
                        reason_code="allowlist_only_domain_not_allowed",
                        message="Target website is not in browser_allowed_domains (allowlist_only mode).",
                    )
            if norm_tool == "desktop_act":
                safe_allow = _safe_non_blocked_allowed_apps()
                if not safe_allow:
                    return ExecutionLaneDecision(
                        allowed=False,
                        lane=lane,
                        reason_code="allowlist_only_requires_desktop_apps",
                        message=(
                            "browser_desktop_access_mode='allowlist_only' requires a non-empty "
                            "non-blocked desktop_allowed_apps list."
                        ),
                    )
                if target_app and not _app_matches_allowlist(target_app, safe_allow):
                    return ExecutionLaneDecision(
                        allowed=False,
                        lane=lane,
                        reason_code="allowlist_only_app_not_allowed",
                        message="Target app is not in desktop_allowed_apps (allowlist_only mode).",
                    )
            return None
        if eff_access_mode == "ask_first":
            if norm_tool == "web_browse" and target_domain:
                if not (eff_domains and _domain_matches_allowlist(target_domain, eff_domains)):
                    return ExecutionLaneDecision(
                        allowed=False,
                        lane=lane,
                        reason_code="ask_first_requires_confirmation",
                        message=(
                            "Target website is not in browser_allowed_domains "
                            "(browser_desktop_access_mode='ask_first' requires confirmation)."
                        ),
                        requires_confirmation=True,
                    )
            if norm_tool == "desktop_act" and target_app:
                safe_allow = _safe_non_blocked_allowed_apps()
                if not (safe_allow and _app_matches_allowlist(target_app, safe_allow)):
                    return ExecutionLaneDecision(
                        allowed=False,
                        lane=lane,
                        reason_code="ask_first_requires_confirmation",
                        message=(
                            "Target app is not in desktop_allowed_apps "
                            "(browser_desktop_access_mode='ask_first' requires confirmation)."
                        ),
                        requires_confirmation=True,
                    )
        return None

    # ------------------------------------------------------------------
    # Lane 1: masked_mirror (default cloud agent)
    # ------------------------------------------------------------------
    if lane == "masked_mirror":
        if norm_tool in ("web_browse", "desktop_act") and has_mounted_mirror:
            return ExecutionLaneDecision(
                allowed=False,
                lane=lane,
                reason_code="lane_1_blocks_browser_desktop",
                message=(
                    f"Tool '{norm_tool}' is blocked in masked_mirror mode (lane 1) while a Masked Mirror is mounted. "
                    "Use propose_action to hand off a human-approved action, or switch to an isolated local_hands "
                    "(lane 2) or single_target_cloud (lane 3) session without mounted mirrors."
                ),
                handoff_tool="propose_action",
            )
        access_dec = _check_access_mode()
        if access_dec is not None:
            return access_dec
        if is_irreversible_write_action(action_kind, detail=action_detail):
            return ExecutionLaneDecision(
                allowed=False,
                lane=lane,
                reason_code="irreversible_write_requires_confirmation",
                message="Irreversible write actions (pay, send, submit, delete, upload) require explicit human confirmation.",
                requires_confirmation=True,
            )
        return ExecutionLaneDecision(
            allowed=True,
            lane=lane,
            reason_code="ok",
            message="Lane 1 (masked_mirror) policy satisfied.",
        )

    # ------------------------------------------------------------------
    # Lane 2: local_hands (Optional Local Add-on, off by default)
    # ------------------------------------------------------------------
    if lane == "local_hands":
        if is_tee_fallback:
            has_cap = bool(spend_guard_configured)
            if spend_guard is not None:
                budget = getattr(spend_guard, "budget", None)
                max_cost = getattr(budget, "max_cost_usd", None)
                if isinstance(max_cost, (int, float)) and not isinstance(max_cost, bool) and math.isfinite(float(max_cost)) and float(max_cost) > 0.0:
                    has_cap = True
            if not has_cap:
                return ExecutionLaneDecision(
                    allowed=False,
                    lane=lane,
                    reason_code="lane_2_requires_spend_guard",
                    message=(
                        "Lane 2 (local_hands) optional Private Cloud (TEE) fallback requires a configured "
                        "SpendGuard per-task cost cap."
                    ),
                )
        access_dec = _check_access_mode()
        if access_dec is not None:
            return access_dec
        if is_irreversible_write_action(action_kind, detail=action_detail):
            return ExecutionLaneDecision(
                allowed=False,
                lane=lane,
                reason_code="irreversible_write_requires_confirmation",
                message=(
                    "Lane 2 (local_hands) requires 1-click human confirmation before irreversible writes "
                    "(pay, send, submit, delete, upload)."
                ),
                requires_confirmation=True,
            )
        return ExecutionLaneDecision(
            allowed=True,
            lane=lane,
            reason_code="ok",
            message="Lane 2 (local_hands) policy satisfied.",
        )

    # ------------------------------------------------------------------
    # Lane 3: single_target_cloud (explicit opt-in)
    # ------------------------------------------------------------------
    if has_mounted_mirror or has_filesystem_access:
        return ExecutionLaneDecision(
            allowed=False,
            lane=lane,
            reason_code="lane_3_forbids_mirror_mount",
            message=(
                "Lane 3 (single_target_cloud) forbids mounting any Masked Mirror or local filesystem. "
                "Unmount all workspaces before starting a single-target cloud session."
            ),
        )

    blocked_configured_apps = [a for a in eff_apps if is_sensitive_system_app(a)]
    safe_configured_apps = _safe_non_blocked_allowed_apps()

    if not eff_domains and not safe_configured_apps:
        if blocked_configured_apps:
            return ExecutionLaneDecision(
                allowed=False,
                lane=lane,
                reason_code="lane_3_sensitive_app_blocked",
                message=(
                    "Every app in desktop_allowed_apps is permanently blocked by the sensitive system apps blocklist."
                ),
            )
        return ExecutionLaneDecision(
            allowed=False,
            lane=lane,
            reason_code="lane_3_requires_explicit_target",
            message=(
                "Lane 3 (single_target_cloud) requires a non-empty browser_allowed_domains or "
                "non-empty non-sensitive desktop_allowed_apps allowlist."
            ),
        )

    if norm_tool == "web_browse":
        if not eff_domains:
            return ExecutionLaneDecision(
                allowed=False,
                lane=lane,
                reason_code="lane_3_requires_explicit_target",
                message="Lane 3 web_browse requires an explicit non-empty browser_allowed_domains allowlist.",
            )
        if target_domain and not _domain_matches_allowlist(target_domain, eff_domains):
            return ExecutionLaneDecision(
                allowed=False,
                lane=lane,
                reason_code="lane_3_target_not_allowlisted",
                message="Target domain is not in the approved Lane 3 browser_allowed_domains list.",
            )

    if norm_tool == "desktop_act":
        if not safe_configured_apps:
            code = "lane_3_sensitive_app_blocked" if blocked_configured_apps else "lane_3_requires_explicit_target"
            return ExecutionLaneDecision(
                allowed=False,
                lane=lane,
                reason_code=code,
                message=(
                    "Lane 3 desktop_act requires an explicit non-sensitive desktop_allowed_apps allowlist."
                ),
            )
        if target_app and not _app_matches_allowlist(target_app, safe_configured_apps):
            return ExecutionLaneDecision(
                allowed=False,
                lane=lane,
                reason_code="lane_3_target_not_allowlisted",
                message="Target app is not in the approved Lane 3 desktop_allowed_apps list.",
            )

    if is_irreversible_write_action(action_kind, detail=action_detail):
        return ExecutionLaneDecision(
            allowed=False,
            lane=lane,
            reason_code="irreversible_write_requires_confirmation",
            message=(
                "Lane 3 (single_target_cloud) still enforces human confirmation before irreversible writes "
                "(pay, send, submit, delete, upload)."
            ),
            requires_confirmation=True,
        )

    return ExecutionLaneDecision(
        allowed=True,
        lane=lane,
        reason_code="ok",
        message="Lane 3 (single_target_cloud) policy satisfied.",
    )


# ---------------------------------------------------------------------------
# Field Validators
# ---------------------------------------------------------------------------


def _validate_local_url_or_empty(raw: Any, field_name: str) -> str:
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise ControlCenterValidationError(f"{field_name} must be a string.")
    cleaned = raw.strip()
    if not cleaned:
        return ""
    try:
        return validate_egress_url(cleaned, allowed_hosts=())
    except (EgressBlockedError, ContractValidationError, ValueError) as exc:
        raise ControlCenterValidationError(
            f"{field_name} must target localhost/127.0.0.1 or a private Tailscale address only: {exc}"
        ) from exc


def tee_proxy_startup_hint(tee_provider: str, base_url: str) -> str:
    """Return a concise actionable startup hint for a local E2EE TEE proxy."""
    prov = str(tee_provider or "").strip().lower()
    if prov == "tinfoil":
        return f"Start tinfoil-proxy on {base_url} (run `tinfoil-proxy`)."
    if prov == "maple":
        return f"Start maple-proxy on {base_url} (run `maple-proxy`)."
    return f"Start your local E2EE TEE proxy on {base_url}."


def normalize_local_tee_proxy_endpoint(
    tee_proxy_url: str,
    suffix: str = "/chat/completions",
    tee_provider: str = "",
    *,
    allow_tailscale: bool = True,
) -> tuple[str, str]:
    """Validate a local/Tailscale TEE proxy base URL and return `(base_url, endpoint_url)`.

    Blocks query/fragment smuggling (`?`, `#`), `.` / `..` path segments, backslashes,
    control characters including `\\x7f`, embedded credentials, and non-loopback/non-Tailscale
    hosts before normalizing the OpenAI-compatible path suffix (`/chat/completions` or `/models`).
    """
    if not isinstance(tee_proxy_url, str) or not tee_proxy_url.strip():
        prov_note = (
            f" ({tee_provider.strip().lower()})"
            if isinstance(tee_provider, str) and tee_provider.strip()
            else ""
        )
        raise EgressBlockedError(
            f"Local TEE proxy{prov_note} URL must be a non-empty loopback or Tailscale URL."
        )
    if not isinstance(suffix, str) or not suffix.strip():
        raise ContractValidationError("suffix must be a non-empty endpoint path string.")
    clean_suffix = "/" + suffix.strip().lstrip("/").rstrip("/")
    if (
        clean_suffix == "/"
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in clean_suffix)
        or "?" in clean_suffix
        or "#" in clean_suffix
        or "\\" in clean_suffix
        or any(seg in (".", "..") for seg in clean_suffix.split("/"))
    ):
        raise ContractValidationError(f"Invalid TEE proxy endpoint suffix: {suffix!r}.")

    validated = validate_local_endpoint_url(
        tee_proxy_url.strip(),
        allow_tailscale=allow_tailscale,
        allow_query=False,
    )
    parsed = urllib.parse.urlsplit(validated)
    path = (parsed.path or "").rstrip("/")
    if path.endswith("/chat/completions"):
        base_path = path[: -len("/chat/completions")]
    elif path.endswith("/models"):
        base_path = path[: -len("/models")]
    elif path.endswith("/v1"):
        base_path = path
    else:
        base_path = f"{path}/v1"
    endpoint_path = f"{base_path}{clean_suffix}"
    base_url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, base_path, "", ""))
    endpoint_url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, endpoint_path, "", ""))
    base_url = validate_local_endpoint_url(
        base_url,
        allow_tailscale=allow_tailscale,
        allow_query=False,
    )
    endpoint_url = validate_local_endpoint_url(
        endpoint_url,
        allow_tailscale=allow_tailscale,
        allow_query=False,
    )
    return base_url, endpoint_url


def _validate_tee_proxy_url(raw: Any, tee_provider: str) -> str:
    """Validate `tee_proxy_url` as a base URL via `validate_local_endpoint_url(..., allow_query=False)`."""
    if raw is None:
        cleaned = ""
    elif isinstance(raw, str):
        cleaned = raw.strip()
    else:
        raise ControlCenterValidationError("tee_proxy_url must be a string.")

    if tee_provider == "openrouter_tee":
        if not cleaned:
            return ""
        try:
            return validate_local_endpoint_url(cleaned, allow_tailscale=True, allow_query=False)
        except (EgressBlockedError, ContractValidationError, ValueError) as exc:
            raise ControlCenterValidationError(
                f"tee_proxy_url must target localhost/127.0.0.1 or a private Tailscale address only: {exc}"
            ) from exc

    if not cleaned:
        if tee_provider in ("tinfoil", "maple"):
            cleaned = DEFAULT_TEE_PROXY_URLS[tee_provider]
        else:
            raise ControlCenterValidationError(
                "tee_proxy_url is required when tee_provider='custom_tee_proxy' and must target localhost/127.0.0.1 or Tailscale."
            )

    try:
        return validate_local_endpoint_url(cleaned, allow_tailscale=True, allow_query=False)
    except (EgressBlockedError, ContractValidationError, ValueError) as exc:
        raise ControlCenterValidationError(
            f"tee_proxy_url must target localhost/127.0.0.1 or a private Tailscale address only: {exc}"
        ) from exc


def _validate_model_id(raw: Any, field_name: str, *, allow_empty: bool = False) -> str:
    if raw is None:
        return "" if allow_empty else "local-reader"
    if not isinstance(raw, str):
        raise ControlCenterValidationError(f"{field_name} must be a string.")
    cleaned = raw.strip()
    if not cleaned:
        if allow_empty:
            return ""
        raise ControlCenterValidationError(f"{field_name} must not be empty.")
    if not _SAFE_MODEL_NAME_RE.fullmatch(cleaned):
        raise ControlCenterValidationError(
            f"{field_name} contains unsupported characters (use letters, digits, '.', '_', '-', ':', '/', '@')."
        )
    return cleaned


def _validate_int_range(raw: Any, field_name: str, lo: int, hi: int) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ControlCenterValidationError(f"{field_name} must be an integer in [{lo}, {hi}].")
    if raw < lo or raw > hi:
        raise ControlCenterValidationError(f"{field_name} must be between {lo} and {hi}.")
    return int(raw)


def _validate_legacy_entity_policies_for_migration(raw: Any) -> dict[str, str]:
    """Validate legacy `entity_policies` mapping, strictly enforcing the Hard Safety Floor."""
    if not isinstance(raw, Mapping):
        raise ControlCenterValidationError("entity_policies must be a JSON object.")
    out: dict[str, str] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise ControlCenterValidationError("entity_policies keys and values must be strings.")
        key = k.strip().upper()
        act = v.strip().lower()
        if key not in ALL_ENTITY_LABELS:
            raise ControlCenterValidationError(f"Unknown entity policy category: {key!r}.")
        if act not in VALID_ENTITY_ACTIONS:
            raise ControlCenterValidationError(
                f"Invalid action {act!r} for {key}; expected one of: strip, mask, allow."
            )
        if key in _HARD_LOCKED_SET and act != "strip":
            raise ControlCenterValidationError(
                f"Safety floor violation: {key} is permanently locked to 'strip' and cannot be set to {act!r}."
            )
        out[key] = act
    return out


def _validate_custom_strip_terms(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        items = [seg.strip() for seg in re.split(r"[\r\n,;]+", raw) if seg.strip()]
    elif isinstance(raw, Sequence) and not isinstance(raw, (bytes, bytearray)):
        items = []
        for item in raw:
            if not isinstance(item, str):
                raise ControlCenterValidationError("custom_strip_terms entries must be strings.")
            cleaned = item.strip()
            if cleaned:
                items.append(cleaned)
    else:
        raise ControlCenterValidationError("custom_strip_terms must be a list of strings.")
    if len(items) > MAX_CUSTOM_STRIP_TERMS:
        raise ControlCenterValidationError(
            f"custom_strip_terms exceeds maximum limit of {MAX_CUSTOM_STRIP_TERMS} entries."
        )
    return normalize_custom_strip_terms(items)


def _validate_extra_system_prompt(raw: Any) -> str:
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise ControlCenterValidationError("extra_system_prompt must be a string.")
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", raw).strip()
    if len(cleaned) > MAX_EXTRA_SYSTEM_PROMPT_CHARS:
        raise ControlCenterValidationError(
            f"extra_system_prompt exceeds maximum length of {MAX_EXTRA_SYSTEM_PROMPT_CHARS} characters."
        )
    return cleaned


def _validate_mirror_strict_allowlist(
    raw: Any,
    *,
    field_name: str = "mirror_strict_allowlist",
) -> tuple[str, ...]:
    """Validate bounded relative paths / fnmatch patterns for Private File rules."""
    if raw is None:
        return ()
    if isinstance(raw, str):
        if any((ord(ch) < 32 and ch not in "\r\n") or ord(ch) == 127 for ch in raw):
            raise ControlCenterValidationError(
                f"{field_name} must not contain control characters."
            )
        raw_items: list[str] = [seg.strip() for seg in re.split(r"[\r\n,;]+", raw) if seg.strip()]
    elif isinstance(raw, Sequence) and not isinstance(raw, (bytes, bytearray)):
        raw_items = []
        for item in raw:
            if not isinstance(item, str):
                raise ControlCenterValidationError(f"{field_name} entries must be strings.")
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in item):
                raise ControlCenterValidationError(
                    f"{field_name} entries must not contain control characters."
                )
            cleaned = item.strip()
            if cleaned:
                raw_items.append(cleaned)
    else:
        raise ControlCenterValidationError(f"{field_name} must be a list of relative path patterns.")

    if len(raw_items) > MAX_MIRROR_STRICT_ALLOWLIST:
        raise ControlCenterValidationError(
            f"{field_name} exceeds maximum limit of {MAX_MIRROR_STRICT_ALLOWLIST} entries."
        )

    out: list[str] = []
    seen: set[str] = set()
    for entry in raw_items:
        if len(entry) > 260:
            raise ControlCenterValidationError(f"{field_name} entry exceeds 260 characters.")
        if entry.startswith(("/", "\\", "~")) or re.match(r"^[A-Za-z]:", entry):
            raise ControlCenterValidationError(
                f"Absolute path is not permitted in {field_name}: {entry!r}."
            )
        norm = entry.replace("\\", "/")
        parts: list[str] = []
        for part in norm.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                raise ControlCenterValidationError(
                    f"Parent traversal '..' is not permitted in {field_name}: {entry!r}."
                )
            parts.append(part)
        if not parts:
            raise ControlCenterValidationError(f"Invalid {field_name} entry: {entry!r}.")
        if parts[0].lower() == ".git":
            raise ControlCenterValidationError(
                f"'.git' paths are not permitted in {field_name}: {entry!r}."
            )
        clean_pat = "/".join(parts)
        if clean_pat not in seen:
            seen.add(clean_pat)
            out.append(clean_pat)
    return tuple(out)


def _validate_domain_allowlist(
    raw: Any,
    *,
    field_name: str = "browser_allowed_domains",
    max_entries: int = 100,
) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        if any((ord(ch) < 32 and ch not in "\r\n") or ord(ch) == 127 for ch in raw):
            raise ControlCenterValidationError(f"{field_name} must not contain control characters.")
        items = [seg.strip().lower() for seg in re.split(r"[\r\n,;]+", raw) if seg.strip()]
    elif isinstance(raw, Sequence) and not isinstance(raw, (bytes, bytearray)):
        items = []
        for item in raw:
            if not isinstance(item, str):
                raise ControlCenterValidationError(f"{field_name} entries must be strings.")
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in item):
                raise ControlCenterValidationError(f"{field_name} entries must not contain control characters.")
            cleaned = item.strip().lower()
            if cleaned:
                items.append(cleaned)
    else:
        raise ControlCenterValidationError(f"{field_name} must be a list of domain strings.")
    if len(items) > max_entries:
        raise ControlCenterValidationError(f"{field_name} exceeds maximum of {max_entries} entries.")
    out: list[str] = []
    seen: set[str] = set()
    for dom in items:
        if len(dom) > 253 or any(ch.isspace() for ch in dom) or not _SAFE_DOMAIN_RE.fullmatch(dom):
            raise ControlCenterValidationError(f"Invalid domain in {field_name}: {dom!r}.")
        if dom not in seen:
            seen.add(dom)
            out.append(dom)
    return tuple(out)


def _validate_desktop_blocked_apps(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        if any((ord(ch) < 32 and ch not in "\r\n") or ord(ch) == 127 for ch in raw):
            raise ControlCenterValidationError("desktop_blocked_apps must not contain control characters.")
        items = [seg.strip() for seg in re.split(r"[\r\n,;]+", raw) if seg.strip()]
    elif isinstance(raw, Sequence) and not isinstance(raw, (bytes, bytearray)):
        items = []
        for item in raw:
            if not isinstance(item, str):
                raise ControlCenterValidationError("desktop_blocked_apps entries must be strings.")
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in item):
                raise ControlCenterValidationError("desktop_blocked_apps entries must not contain control characters.")
            cleaned = item.strip()
            if cleaned:
                items.append(cleaned)
    else:
        raise ControlCenterValidationError("desktop_blocked_apps must be a list of app names.")
    if len(items) > MAX_DESKTOP_BLOCKED_APPS:
        raise ControlCenterValidationError(
            f"desktop_blocked_apps exceeds maximum of {MAX_DESKTOP_BLOCKED_APPS} entries."
        )
    out: list[str] = []
    seen: set[str] = set()
    for app in items:
        if len(app) > 120:
            raise ControlCenterValidationError("desktop_blocked_apps entry exceeds 120 characters.")
        if _desktop_app_path_syntax_error(app) is not None or not extract_desktop_app_target_identity(app):
            raise ControlCenterValidationError(
                f"Invalid desktop_blocked_apps entry {app!r}: path traversal segments, "
                "control characters, or nested .app bundles are not allowed."
            )
        key = app.lower()
        if key not in seen:
            seen.add(key)
            out.append(app)
    return tuple(out)


def _validate_cloud_retention_checked_providers(raw: Any) -> tuple[str, ...]:
    """Validate `cloud_retention_checked_providers` fail-closed against the provider allowlist."""
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        raise ControlCenterValidationError(
            "cloud_retention_checked_providers must be a sequence of provider IDs."
        )
    if len(raw) > MAX_CLOUD_RETENTION_CHECKED_PROVIDERS:
        raise ControlCenterValidationError(
            "cloud_retention_checked_providers exceeds maximum of "
            f"{MAX_CLOUD_RETENTION_CHECKED_PROVIDERS} entries."
        )
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str):
            raise ControlCenterValidationError(
                "cloud_retention_checked_providers entries must be strings."
            )
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in item):
            raise ControlCenterValidationError(
                "cloud_retention_checked_providers entries must not contain control characters."
            )
        cleaned = item.strip().lower()
        if cleaned not in _VALID_CLOUD_RETENTION_PROVIDER_ID_SET:
            raise ControlCenterValidationError(
                f"Unknown cloud_retention_checked_providers entry {item!r}; "
                f"expected one of: {', '.join(VALID_CLOUD_RETENTION_PROVIDER_IDS)}."
            )
        seen.add(cleaned)
    return tuple(sorted(seen))


def _validate_desktop_allowed_apps(raw: Any, *, strict: bool = False) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        if any((ord(ch) < 32 and ch not in "\r\n") or ord(ch) == 127 for ch in raw):
            raise ControlCenterValidationError("desktop_allowed_apps must not contain control characters.")
        items = [seg.strip() for seg in re.split(r"[\r\n,;]+", raw) if seg.strip()]
    elif isinstance(raw, Sequence) and not isinstance(raw, (bytes, bytearray)):
        items = []
        for item in raw:
            if not isinstance(item, str):
                raise ControlCenterValidationError("desktop_allowed_apps entries must be strings.")
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in item):
                raise ControlCenterValidationError("desktop_allowed_apps entries must not contain control characters.")
            cleaned = item.strip()
            if cleaned:
                items.append(cleaned)
    else:
        raise ControlCenterValidationError("desktop_allowed_apps must be a list of app names.")
    if len(items) > MAX_DESKTOP_ALLOWED_APPS:
        raise ControlCenterValidationError(
            f"desktop_allowed_apps exceeds maximum of {MAX_DESKTOP_ALLOWED_APPS} entries."
        )
    out: list[str] = []
    seen: set[str] = set()
    for app in items:
        if len(app) > 120:
            raise ControlCenterValidationError("desktop_allowed_apps entry exceeds 120 characters.")
        if is_sensitive_system_app(app):
            if strict:
                raise ControlCenterValidationError(
                    f"Sensitive system app {app!r} is permanently blocked and cannot be added to desktop_allowed_apps."
                )
            continue
        if not extract_desktop_app_target_identity(app):
            if strict:
                raise ControlCenterValidationError(
                    f"Invalid desktop_allowed_apps entry {app!r}: path traversal segments, "
                    "control characters, or nested .app bundles are not allowed."
                )
            continue
        key = app.lower()
        if key not in seen:
            seen.add(key)
            out.append(app)
    return tuple(out)


def _validate_cloud_retention_checked_providers(raw: Any) -> tuple[str, ...]:
    """Validate `cloud_retention_checked_providers` fail-closed against the provider allowlist."""
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        raise ControlCenterValidationError(
            "cloud_retention_checked_providers must be a sequence of provider IDs."
        )
    if len(raw) > MAX_CLOUD_RETENTION_CHECKED_PROVIDERS:
        raise ControlCenterValidationError(
            "cloud_retention_checked_providers exceeds maximum of "
            f"{MAX_CLOUD_RETENTION_CHECKED_PROVIDERS} entries."
        )
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str):
            raise ControlCenterValidationError(
                "cloud_retention_checked_providers entries must be strings."
            )
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in item):
            raise ControlCenterValidationError(
                "cloud_retention_checked_providers entries must not contain control characters."
            )
        cleaned = item.strip().lower()
        if cleaned not in _VALID_CLOUD_RETENTION_PROVIDER_ID_SET:
            raise ControlCenterValidationError(
                f"Unknown cloud_retention_checked_providers entry {item!r}; "
                f"expected one of: {', '.join(VALID_CLOUD_RETENTION_PROVIDER_IDS)}."
            )
        seen.add(cleaned)
    return tuple(sorted(seen))


# ---------------------------------------------------------------------------
# Canonical ControlCenterSettings (3 Core Settings + 3 Execution Lanes)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ControlCenterSettings:
    """Validated unified settings snapshot for the local Privacy Control Center."""

    # --- 3 Core Settings ---
    default_engine: DefaultEngine = "frontier_masked"
    private_files_mode: PrivateFilesMode = "local_only"
    mask_third_party_details: bool = True

    # --- Schema & Execution Lane ---
    schema_exec_alias_columns: bool = True
    execution_lane: ExecutionLane = "masked_mirror"
    lockdown: bool = False

    # --- People & Clients + Prompt + Model Endpoints ---
    custom_strip_terms: tuple[str, ...] = ()
    extra_system_prompt: str = ""
    local_chat_url: str = "http://127.0.0.1:8080"
    local_chat_model: str = "local-reader"
    local_vision_url: str = "http://127.0.0.1:8788"
    local_vision_model: str = "local-vision"
    default_cloud_target: str = "frontier-airlock"
    openweight_zdr_model: str = DEFAULT_TINFOIL_TEE_MODEL
    tee_provider: TeeProvider = DEFAULT_TEE_PROVIDER
    tee_proxy_url: str = ""

    # --- Mirrors & Review ---
    mirror_mode: str = "persistent"
    mirror_auto_onboard_projects: bool = True
    mirror_strict_allowlist: tuple[str, ...] = ()
    mirror_strict_additions: tuple[str, ...] = ()
    encrypt_pseudonym_maps: bool = field(default_factory=_default_encrypt_pseudonym_maps)
    reconciler_review_mode: str = "auto"

    # --- Sandbox Controls (Hardened: no auto_apply / no auto_commit) ---
    sandbox_allow_edits: bool = True
    sandbox_edit_approval: str = "ask"
    sandbox_allow_exec: bool = True
    sandbox_allow_subagents: bool = True
    sandbox_subagent_max_parallel: int = DEFAULT_SANDBOX_SUBAGENT_MAX_PARALLEL
    sandbox_prefer_deterministic_tables: bool = True
    sandbox_git_mode: str = "ask"
    sandbox_action_approval: str = "auto_safe"
    sandbox_harness_mode: str = "portable"
    sandbox_preflight_approval: bool = False
    sandbox_max_turns: int = 8
    sandbox_max_wall_seconds: int = DEFAULT_SANDBOX_MAX_WALL_SECONDS
    sandbox_inherit_workspace_rules: bool = True

    # --- Connectors, Images & Off-by-Default Optional Local Add-ons ---
    comms_personal_mode: str = "on_demand"
    image_policy_mode: str = "ask"
    enable_ocr_fallback: bool = True
    web_search_policy_mode: str = "auto_minimize"
    web_search_backend: str = "duckduckgo"
    searxng_url: str = ""
    browser_interaction_mode: str = "off"
    browser_desktop_access_mode: str = "ask_first"
    browser_allowed_domains: tuple[str, ...] = ()
    browser_blocked_domains: tuple[str, ...] = ()
    desktop_control_mode: str = "off"
    desktop_allowed_apps: tuple[str, ...] = ()
    desktop_blocked_apps: tuple[str, ...] = DEFAULT_DESKTOP_BLOCKED_APPS
    gliner_auto_learn_enabled: bool = True
    newmean_pii_enabled: bool = True
    cloud_retention_checked_providers: tuple[str, ...] = ()
    updated_at: str = field(default_factory=_utc_now_iso)

    # ------------------------------------------------------------------
    # Backward-Compatible Derived Read-Only Shims
    # ------------------------------------------------------------------

    @property
    def airlock_mode(self) -> AirlockMode:
        """Standardized Airlock placeholder mode (`typed_token` only)."""
        return "typed_token"

    @property
    def mirror_exclude_strict(self) -> bool:
        """Private Files are always excluded from Frontier mirrors (Hard-Floor invariant)."""
        return True

    @property
    def strict_file_policy(self) -> str:
        """Derived legacy shim: `'auto_local'` when `private_files_mode == 'local_only'` else `'tee_zdr'`."""
        return "auto_local" if self.private_files_mode == "local_only" else "tee_zdr"

    @property
    def default_preset(self) -> str:
        """Derived legacy shim: `'local'` when `default_engine == 'local_only'` else `'safe-frontier'`."""
        return Preset.LOCAL.value if self.default_engine == "local_only" else Preset.SAFE_FRONTIER.value

    @property
    def preferred_privacy_option(self) -> str:
        """Derived legacy shim mapping `default_engine` to legacy 3-option tier ID."""
        if self.default_engine == "local_only":
            return "local_only"
        if self.default_engine == "tee_or_zdr":
            return "openweight_zdr"
        return "masked_frontier"

    @property
    def openweight_zdr_enabled(self) -> bool:
        """Derived legacy shim: True whenever `default_engine` or `private_files_mode` targets `'tee_or_zdr'`."""
        return self.default_engine == "tee_or_zdr" or self.private_files_mode == "tee_or_zdr"

    @property
    def tee_trust_level(self) -> TeeTrustLevel:
        """Canonical factual TEE trust level for the configured provider and model."""
        return classify_tee_trust_level(self.tee_provider, self.openweight_zdr_model)

    @property
    def tee_verified(self) -> bool:
        """True ONLY when `tee_trust_level == 'verified_e2ee_proxy'` (NEVER True for `openrouter_tee`)."""
        return self.tee_trust_level == "verified_e2ee_proxy"

    _validate_desktop_allowed_apps = staticmethod(_validate_desktop_allowed_apps)

    @property
    def posture(self) -> str:
        """Derived legacy shim: `'lockdown'` when locked down, else `'balanced'`."""
        return "lockdown" if self.lockdown else "balanced"

    @property
    def normie_preset(self) -> str:
        """Derived legacy shim: `'maximum_privacy'` when locked down else `'balanced'`."""
        return "maximum_privacy" if self.posture == "lockdown" else "balanced"

    @property
    def entity_policies(self) -> dict[str, str]:
        """Derived read-only entity map matching Decision #1 (DATE/AMOUNT plain, Hard Floor always strip)."""
        soft_action = "mask" if self.mask_third_party_details else "allow"
        pol: dict[str, str] = {k: "strip" for k in HARD_LOCKED_STRIP_ENTITIES}
        for lbl in MASKED_THIRD_PARTY_ENTITIES:
            pol[lbl] = soft_action
        for lbl in PLAIN_BY_DEFAULT_ENTITIES:
            pol[lbl] = "allow"
        return pol

    def __post_init__(self) -> None:
        if not isinstance(self.default_engine, str):
            raise ControlCenterValidationError("default_engine must be a string.")
        def_eng = self.default_engine.strip().lower()
        if def_eng not in VALID_DEFAULT_ENGINES:
            raise ControlCenterValidationError(
                f"Invalid default_engine {self.default_engine!r}; expected one of: {', '.join(VALID_DEFAULT_ENGINES)}."
            )
        object.__setattr__(self, "default_engine", def_eng)

        if not isinstance(self.private_files_mode, str):
            raise ControlCenterValidationError("private_files_mode must be a string.")
        pf_mode = self.private_files_mode.strip().lower()
        if pf_mode not in VALID_PRIVATE_FILES_MODES:
            raise ControlCenterValidationError(
                f"Invalid private_files_mode {self.private_files_mode!r}; expected one of: {', '.join(VALID_PRIVATE_FILES_MODES)}."
            )
        object.__setattr__(self, "private_files_mode", pf_mode)

        if not isinstance(self.execution_lane, str):
            raise ControlCenterValidationError("execution_lane must be a string.")
        lane = self.execution_lane.strip().lower()
        if lane not in EXECUTION_LANES:
            raise ControlCenterValidationError(
                f"Invalid execution_lane {self.execution_lane!r}; expected one of: {', '.join(EXECUTION_LANES)}."
            )
        object.__setattr__(self, "execution_lane", lane)

        for bfield in (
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
        ):
            val = getattr(self, bfield)
            if not isinstance(val, bool):
                raise ControlCenterValidationError(f"{bfield} must be a boolean.")

        object.__setattr__(
            self, "custom_strip_terms", _validate_custom_strip_terms(self.custom_strip_terms)
        )
        object.__setattr__(
            self, "extra_system_prompt", _validate_extra_system_prompt(self.extra_system_prompt)
        )

        # Hard invariant: sandbox_edit_approval ONLY accepts "ask" (auto_apply removed).
        if not isinstance(self.sandbox_edit_approval, str):
            raise ControlCenterValidationError("sandbox_edit_approval must be a string.")
        edit_approval = self.sandbox_edit_approval.strip().lower()
        if edit_approval not in VALID_SANDBOX_EDIT_APPROVALS:
            raise ControlCenterValidationError(
                f"Invalid sandbox_edit_approval {self.sandbox_edit_approval!r}; "
                f"only {', '.join(VALID_SANDBOX_EDIT_APPROVALS)} is permitted (auto_apply is disabled)."
            )
        object.__setattr__(self, "sandbox_edit_approval", edit_approval)

        # Hard invariant: sandbox_git_mode ONLY accepts "ask" or "disabled" (auto_commit removed).
        if not isinstance(self.sandbox_git_mode, str):
            raise ControlCenterValidationError("sandbox_git_mode must be a string.")
        git_mode = self.sandbox_git_mode.strip().lower()
        if git_mode not in VALID_SANDBOX_GIT_MODES:
            raise ControlCenterValidationError(
                f"Invalid sandbox_git_mode {self.sandbox_git_mode!r}; "
                f"expected one of: {', '.join(VALID_SANDBOX_GIT_MODES)}."
            )
        object.__setattr__(self, "sandbox_git_mode", git_mode)

        # Hard invariant: image_policy_mode ONLY accepts "local_only" or "ask" (balanced/permissive removed).
        if not isinstance(self.image_policy_mode, str):
            raise ControlCenterValidationError("image_policy_mode must be a string.")
        img_mode = self.image_policy_mode.strip().lower()
        if img_mode not in VALID_IMAGE_POLICY_MODES:
            raise ControlCenterValidationError(
                f"Invalid image_policy_mode {self.image_policy_mode!r}; "
                f"expected one of: {', '.join(VALID_IMAGE_POLICY_MODES)}."
            )
        object.__setattr__(self, "image_policy_mode", img_mode)

        if not isinstance(self.sandbox_action_approval, str):
            raise ControlCenterValidationError("sandbox_action_approval must be a string.")
        action_approval = self.sandbox_action_approval.strip().lower()
        if action_approval not in VALID_SANDBOX_ACTION_APPROVALS:
            raise ControlCenterValidationError(
                f"Invalid sandbox_action_approval {self.sandbox_action_approval!r}; "
                f"expected one of: {', '.join(VALID_SANDBOX_ACTION_APPROVALS)}."
            )
        object.__setattr__(self, "sandbox_action_approval", action_approval)

        if not isinstance(self.sandbox_harness_mode, str):
            raise ControlCenterValidationError("sandbox_harness_mode must be a string.")
        harness_mode = self.sandbox_harness_mode.strip().lower()
        if harness_mode not in VALID_SANDBOX_HARNESS_MODES:
            raise ControlCenterValidationError(
                f"Invalid sandbox_harness_mode {self.sandbox_harness_mode!r}; "
                f"expected one of: {', '.join(VALID_SANDBOX_HARNESS_MODES)}."
            )
        object.__setattr__(self, "sandbox_harness_mode", harness_mode)

        if not isinstance(self.comms_personal_mode, str):
            raise ControlCenterValidationError("comms_personal_mode must be a string.")
        comms_mode = self.comms_personal_mode.strip().lower()
        if comms_mode not in VALID_COMMS_PERSONAL_MODES:
            raise ControlCenterValidationError(
                f"Invalid comms_personal_mode {self.comms_personal_mode!r}; "
                f"expected one of: {', '.join(VALID_COMMS_PERSONAL_MODES)}."
            )
        object.__setattr__(self, "comms_personal_mode", comms_mode)

        if not isinstance(self.browser_interaction_mode, str):
            raise ControlCenterValidationError("browser_interaction_mode must be a string.")
        raw_br = self.browser_interaction_mode.strip().lower()
        br_int_mode = _BROWSER_INTERACTION_ALIASES.get(raw_br, raw_br)
        if br_int_mode not in VALID_BROWSER_INTERACTION_MODES:
            raise ControlCenterValidationError(
                f"Invalid browser_interaction_mode {self.browser_interaction_mode!r}; "
                f"expected one of: {', '.join(VALID_BROWSER_INTERACTION_MODES)}."
            )
        object.__setattr__(self, "browser_interaction_mode", br_int_mode)

        if not isinstance(self.browser_desktop_access_mode, str):
            raise ControlCenterValidationError("browser_desktop_access_mode must be a string.")
        bd_access_mode = self.browser_desktop_access_mode.strip().lower()
        if bd_access_mode not in VALID_BROWSER_DESKTOP_ACCESS_MODES:
            raise ControlCenterValidationError(
                f"Invalid browser_desktop_access_mode {self.browser_desktop_access_mode!r}; "
                f"expected one of: {', '.join(VALID_BROWSER_DESKTOP_ACCESS_MODES)}."
            )
        object.__setattr__(self, "browser_desktop_access_mode", bd_access_mode)

        if not isinstance(self.desktop_control_mode, str):
            raise ControlCenterValidationError("desktop_control_mode must be a string.")
        desk_mode = self.desktop_control_mode.strip().lower()
        if desk_mode not in VALID_DESKTOP_CONTROL_MODES:
            raise ControlCenterValidationError(
                f"Invalid desktop_control_mode {self.desktop_control_mode!r}; "
                f"expected one of: {', '.join(VALID_DESKTOP_CONTROL_MODES)}."
            )
        object.__setattr__(self, "desktop_control_mode", desk_mode)

        if not isinstance(self.reconciler_review_mode, str):
            raise ControlCenterValidationError("reconciler_review_mode must be a string.")
        rec_mode = self.reconciler_review_mode.strip().lower()
        if rec_mode not in VALID_RECONCILER_REVIEW_MODES:
            raise ControlCenterValidationError(
                f"Invalid reconciler_review_mode {self.reconciler_review_mode!r}; "
                f"expected one of: {', '.join(VALID_RECONCILER_REVIEW_MODES)}."
            )
        object.__setattr__(self, "reconciler_review_mode", rec_mode)

        object.__setattr__(
            self,
            "sandbox_subagent_max_parallel",
            _validate_int_range(
                self.sandbox_subagent_max_parallel,
                "sandbox_subagent_max_parallel",
                MIN_SANDBOX_SUBAGENT_MAX_PARALLEL,
                MAX_SANDBOX_SUBAGENT_MAX_PARALLEL,
            ),
        )
        object.__setattr__(
            self,
            "sandbox_max_turns",
            _validate_int_range(self.sandbox_max_turns, "sandbox_max_turns", 2, 16),
        )
        object.__setattr__(
            self,
            "sandbox_max_wall_seconds",
            _validate_int_range(
                self.sandbox_max_wall_seconds,
                "sandbox_max_wall_seconds",
                MIN_SANDBOX_MAX_WALL_SECONDS,
                MAX_SANDBOX_MAX_WALL_SECONDS,
            ),
        )
        object.__setattr__(
            self,
            "mirror_strict_allowlist",
            _validate_mirror_strict_allowlist(
                self.mirror_strict_allowlist,
                field_name="mirror_strict_allowlist",
            ),
        )
        object.__setattr__(
            self,
            "mirror_strict_additions",
            _validate_mirror_strict_allowlist(
                self.mirror_strict_additions,
                field_name="mirror_strict_additions",
            ),
        )
        object.__setattr__(
            self,
            "local_chat_url",
            _validate_local_url_or_empty(self.local_chat_url, "local_chat_url"),
        )
        object.__setattr__(
            self,
            "local_vision_url",
            _validate_local_url_or_empty(self.local_vision_url, "local_vision_url"),
        )
        object.__setattr__(
            self,
            "searxng_url",
            _validate_local_url_or_empty(self.searxng_url, "searxng_url"),
        )
        object.__setattr__(
            self,
            "local_chat_model",
            _validate_model_id(self.local_chat_model, "local_chat_model"),
        )
        object.__setattr__(
            self,
            "local_vision_model",
            _validate_model_id(self.local_vision_model, "local_vision_model", allow_empty=True),
        )
        object.__setattr__(
            self,
            "default_cloud_target",
            _validate_model_id(self.default_cloud_target, "default_cloud_target", allow_empty=True),
        )
        object.__setattr__(
            self,
            "openweight_zdr_model",
            _validate_model_id(self.openweight_zdr_model, "openweight_zdr_model", allow_empty=True),
        )
        if not isinstance(self.tee_provider, str):
            raise ControlCenterValidationError("tee_provider must be a string.")
        tee_prov = self.tee_provider.strip().lower()
        if tee_prov not in VALID_TEE_PROVIDERS:
            raise ControlCenterValidationError(
                f"Invalid tee_provider {self.tee_provider!r}; expected one of: {', '.join(VALID_TEE_PROVIDERS)}."
            )
        object.__setattr__(self, "tee_provider", tee_prov)
        object.__setattr__(
            self,
            "tee_proxy_url",
            _validate_tee_proxy_url(self.tee_proxy_url, tee_prov),
        )

        m_mode = str(self.mirror_mode or "persistent").strip().lower()
        if m_mode not in VALID_MIRROR_MODES:
            raise ControlCenterValidationError(
                f"Invalid mirror_mode {m_mode!r}; expected one of: {', '.join(VALID_MIRROR_MODES)}."
            )
        object.__setattr__(self, "mirror_mode", m_mode)

        ws_mode = str(self.web_search_policy_mode or "auto_minimize").strip().lower()
        if ws_mode not in VALID_WEB_SEARCH_POLICY_MODES:
            raise ControlCenterValidationError(
                f"Invalid web_search_policy_mode {ws_mode!r}; expected one of: {', '.join(VALID_WEB_SEARCH_POLICY_MODES)}."
            )
        object.__setattr__(self, "web_search_policy_mode", ws_mode)

        ws_be = str(self.web_search_backend or "duckduckgo").strip().lower()
        if ws_be not in VALID_WEB_SEARCH_BACKENDS:
            raise ControlCenterValidationError(
                f"Invalid web_search_backend {ws_be!r}; expected one of: {', '.join(VALID_WEB_SEARCH_BACKENDS)}."
            )
        object.__setattr__(self, "web_search_backend", ws_be)

        object.__setattr__(
            self,
            "browser_allowed_domains",
            _validate_domain_allowlist(
                self.browser_allowed_domains,
                field_name="browser_allowed_domains",
                max_entries=100,
            ),
        )
        object.__setattr__(
            self,
            "browser_blocked_domains",
            _validate_domain_allowlist(
                self.browser_blocked_domains,
                field_name="browser_blocked_domains",
                max_entries=MAX_BROWSER_BLOCKED_DOMAINS,
            ),
        )
        object.__setattr__(
            self,
            "desktop_allowed_apps",
            _validate_desktop_allowed_apps(self.desktop_allowed_apps, strict=False),
        )
        object.__setattr__(
            self,
            "desktop_blocked_apps",
            _validate_desktop_blocked_apps(self.desktop_blocked_apps),
        )
        object.__setattr__(
            self,
            "cloud_retention_checked_providers",
            _validate_cloud_retention_checked_providers(self.cloud_retention_checked_providers),
        )

        # Enforce immutable Lockdown kill-switch invariants AFTER validating every field.
        if self.lockdown:
            object.__setattr__(self, "default_engine", "local_only")
            object.__setattr__(self, "private_files_mode", "local_only")
            object.__setattr__(self, "mask_third_party_details", True)
            object.__setattr__(self, "image_policy_mode", "local_only")
            object.__setattr__(self, "browser_interaction_mode", "off")
            object.__setattr__(self, "desktop_control_mode", "off")
            object.__setattr__(self, "web_search_policy_mode", "off")
            object.__setattr__(self, "comms_personal_mode", "off")
            object.__setattr__(self, "sandbox_git_mode", "disabled")
            object.__setattr__(self, "sandbox_allow_subagents", False)
            object.__setattr__(self, "sandbox_allow_edits", False)
            object.__setattr__(self, "sandbox_allow_exec", False)
            object.__setattr__(self, "sandbox_action_approval", "ask_always")
            object.__setattr__(self, "sandbox_harness_mode", "portable")
            object.__setattr__(self, "execution_lane", "masked_mirror")

    def effective_strict_file_policy(self, *, zdr_upstream_configured: bool = False) -> str:
        """Resolve runtime private-file handling policy fail-closed when TEE/ZDR upstream is absent."""
        return resolve_effective_strict_file_policy(
            self,
            zdr_upstream_configured=zdr_upstream_configured,
        )

    @classmethod
    def default_for_lockdown(
        cls,
        *,
        base: ControlCenterSettings | None = None,
    ) -> ControlCenterSettings:
        """Build a Lockdown kill-switch snapshot while preserving local endpoints and lists."""
        src = base if base is not None else cls()
        data = src.to_dict()
        data.pop("schema_version", None)
        data["lockdown"] = True
        data["default_engine"] = "local_only"
        data["private_files_mode"] = "local_only"
        data["mask_third_party_details"] = True
        data["image_policy_mode"] = "local_only"
        data["browser_interaction_mode"] = "off"
        data["desktop_control_mode"] = "off"
        data["reconciler_review_mode"] = "always"
        data["updated_at"] = _utc_now_iso()
        return cls(**data)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": CONTROL_CENTER_SCHEMA_VERSION,
            "default_engine": self.default_engine,
            "private_files_mode": self.private_files_mode,
            "mask_third_party_details": self.mask_third_party_details,
            "schema_exec_alias_columns": self.schema_exec_alias_columns,
            "execution_lane": self.execution_lane,
            "lockdown": self.lockdown,
            "custom_strip_terms": list(self.custom_strip_terms),
            "extra_system_prompt": self.extra_system_prompt,
            "local_chat_url": self.local_chat_url,
            "local_chat_model": self.local_chat_model,
            "local_vision_url": self.local_vision_url,
            "local_vision_model": self.local_vision_model,
            "default_cloud_target": self.default_cloud_target,
            "openweight_zdr_model": self.openweight_zdr_model,
            "tee_provider": self.tee_provider,
            "tee_proxy_url": self.tee_proxy_url,
            "mirror_mode": self.mirror_mode,
            "mirror_auto_onboard_projects": self.mirror_auto_onboard_projects,
            "mirror_strict_allowlist": list(self.mirror_strict_allowlist),
            "mirror_strict_additions": list(self.mirror_strict_additions),
            "encrypt_pseudonym_maps": self.encrypt_pseudonym_maps,
            "reconciler_review_mode": self.reconciler_review_mode,
            "sandbox_allow_edits": self.sandbox_allow_edits,
            "sandbox_edit_approval": self.sandbox_edit_approval,
            "sandbox_allow_exec": self.sandbox_allow_exec,
            "sandbox_allow_subagents": self.sandbox_allow_subagents,
            "sandbox_subagent_max_parallel": self.sandbox_subagent_max_parallel,
            "sandbox_prefer_deterministic_tables": self.sandbox_prefer_deterministic_tables,
            "sandbox_git_mode": self.sandbox_git_mode,
            "sandbox_action_approval": self.sandbox_action_approval,
            "sandbox_harness_mode": self.sandbox_harness_mode,
            "sandbox_preflight_approval": self.sandbox_preflight_approval,
            "sandbox_max_turns": self.sandbox_max_turns,
            "sandbox_max_wall_seconds": self.sandbox_max_wall_seconds,
            "sandbox_inherit_workspace_rules": self.sandbox_inherit_workspace_rules,
            "comms_personal_mode": self.comms_personal_mode,
            "image_policy_mode": self.image_policy_mode,
            "enable_ocr_fallback": self.enable_ocr_fallback,
            "web_search_policy_mode": self.web_search_policy_mode,
            "web_search_backend": self.web_search_backend,
            "searxng_url": self.searxng_url,
            "browser_interaction_mode": self.browser_interaction_mode,
            "browser_desktop_access_mode": self.browser_desktop_access_mode,
            "browser_allowed_domains": list(self.browser_allowed_domains),
            "browser_blocked_domains": list(self.browser_blocked_domains),
            "desktop_control_mode": self.desktop_control_mode,
            "desktop_allowed_apps": list(self.desktop_allowed_apps),
            "desktop_blocked_apps": list(self.desktop_blocked_apps),
            "gliner_auto_learn_enabled": self.gliner_auto_learn_enabled,
            "newmean_pii_enabled": self.newmean_pii_enabled,
            "cloud_retention_checked_providers": list(self.cloud_retention_checked_providers),
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
        *,
        defaults: ControlCenterSettings | None = None,
        strict: bool = False,
        _full_file_load: bool = False,
    ) -> ControlCenterSettings:
        """Build settings from a canonical or legacy JSON object.

        - When `strict=False` (default, used for loading persisted `0600` config files and
          history snapshots): gracefully migrates legacy fields (`posture`, `preset`,
          `default_preset`, `preferred_privacy_option`, `strict_file_policy`,
          `mirror_exclude_strict`, `entity_policies`, `sandbox_edit_approval="auto_apply"`,
          `sandbox_git_mode="auto_commit"`, `image_policy_mode="balanced"`, etc.) while
          NEVER downgrading `local_only` / `lockdown` / `local` to cloud and NEVER
          weakening the Hard Safety Floor.
        - When `strict=True` (used by live API `POST /v1/control/settings` and CLI `config set`):
          explicitly rejects removed unsafe values (`auto_apply`, `auto_commit`,
          `auto_commit_and_push`, `allow_masked`, `balanced`/`permissive` image policy,
          `mirror_exclude_strict=False`).
        """
        if not isinstance(data, Mapping):
            raise ControlCenterValidationError("Settings payload must be a JSON object.")
        base = defaults if defaults is not None else cls()
        merged = base.to_dict()
        merged.pop("schema_version", None)

        canonical_keys = frozenset(merged.keys()) - {"updated_at"}
        legacy_compat_keys = frozenset({
            "posture",
            "preset",
            "normie_preset",
            "default_preset",
            "preferred_privacy_option",
            "strict_file_policy",
            "mirror_exclude_strict",
            "entity_policies",
            "openweight_zdr_enabled",
        })

        # Reject truly unknown keys fail-closed.
        for k in data.keys():
            if (
                k in ("schema_version", "updated_at")
                or k in RETIRED_CONTROL_CENTER_KEYS
                or k in canonical_keys
                or k in legacy_compat_keys
            ):
                continue
            raise ControlCenterValidationError(f"Unknown settings field: {k!r}.")

        # Always enforce Hard Safety Floor if legacy `entity_policies` is supplied.
        legacy_entity_pol: dict[str, str] | None = None
        if "entity_policies" in data:
            legacy_entity_pol = _validate_legacy_entity_policies_for_migration(data["entity_policies"])

        # Strict API rejections for removed unsafe options.
        if strict:
            if "sandbox_edit_approval" in data:
                raw_ea = data["sandbox_edit_approval"]
                if not isinstance(raw_ea, str) or raw_ea.strip().lower() not in VALID_SANDBOX_EDIT_APPROVALS:
                    raise ControlCenterValidationError(
                        f"Invalid sandbox_edit_approval {raw_ea!r}; only 'ask' is permitted."
                    )
            if "sandbox_git_mode" in data:
                raw_gm = data["sandbox_git_mode"]
                if not isinstance(raw_gm, str) or raw_gm.strip().lower() not in VALID_SANDBOX_GIT_MODES:
                    raise ControlCenterValidationError(
                        f"Invalid sandbox_git_mode {raw_gm!r}; expected one of: {', '.join(VALID_SANDBOX_GIT_MODES)}."
                    )
            if "image_policy_mode" in data:
                raw_im = data["image_policy_mode"]
                if not isinstance(raw_im, str) or raw_im.strip().lower() not in VALID_IMAGE_POLICY_MODES:
                    raise ControlCenterValidationError(
                        f"Invalid image_policy_mode {raw_im!r}; expected one of: {', '.join(VALID_IMAGE_POLICY_MODES)}."
                    )
            if "mirror_exclude_strict" in data and data["mirror_exclude_strict"] is False:
                raise ControlCenterValidationError(
                    "mirror_exclude_strict cannot be set to False; Private Files cannot be auto-sent to Frontier."
                )
            if "strict_file_policy" in data:
                raw_sfp = data["strict_file_policy"]
                if not isinstance(raw_sfp, str) or raw_sfp.strip().lower() not in ("auto_local", "block_and_notify", "route_zdr", "tee_zdr", "tee_or_zdr", "local_only"):
                    raise ControlCenterValidationError(
                        f"Invalid strict_file_policy {raw_sfp!r}; 'allow_masked' is permanently removed."
                    )
            if "private_files_mode" in data:
                raw_pfm = data["private_files_mode"]
                if not isinstance(raw_pfm, str) or raw_pfm.strip().lower() not in VALID_PRIVATE_FILES_MODES:
                    raise ControlCenterValidationError(
                        f"Invalid private_files_mode {raw_pfm!r}; expected one of: {', '.join(VALID_PRIVATE_FILES_MODES)}."
                    )
            if "desktop_allowed_apps" in data:
                _validate_desktop_allowed_apps(data["desktop_allowed_apps"], strict=True)

        # Validate types of legacy string/bool keys if provided.
        for s_key in ("posture", "preset", "normie_preset", "default_preset", "preferred_privacy_option", "strict_file_policy"):
            if s_key in data and data[s_key] is not None and not isinstance(data[s_key], str):
                raise ControlCenterValidationError(f"{s_key} must be a string.")
        if "mirror_exclude_strict" in data and not isinstance(data["mirror_exclude_strict"], bool):
            raise ControlCenterValidationError("mirror_exclude_strict must be a boolean.")
        if "openweight_zdr_enabled" in data and not isinstance(data["openweight_zdr_enabled"], bool):
            raise ControlCenterValidationError("openweight_zdr_enabled must be a boolean.")

        # 1. Detect legacy local-only / lockdown signals so migration NEVER downgrades local -> cloud.
        raw_posture = str(data.get("posture") or "").strip().lower()
        raw_preset = str(
            data.get("normie_preset") if "normie_preset" in data else (data.get("preset") or "")
        ).strip().lower()
        raw_def_preset = str(data.get("default_preset") or "").strip().lower()
        raw_pref_opt = str(data.get("preferred_privacy_option") or "").strip().lower()
        raw_sf_policy = str(data.get("strict_file_policy") or "").strip().lower()
        raw_zdr_flag = data.get("openweight_zdr_enabled")

        legacy_lockdown_signal = (
            raw_posture in ("lockdown", "maximum_privacy")
            or raw_preset in ("lockdown", "maximum_privacy")
        )
        legacy_local_signal = (
            legacy_lockdown_signal
            or raw_posture in ("local", "local_only")
            or raw_preset in ("local", "local_only")
            or raw_def_preset == Preset.LOCAL.value
            or raw_pref_opt in ("local_only", "local")
        )
        legacy_unlock_signal = (
            (raw_posture in ("balanced", "strict", "fast", "full_assistant", "convenience")
             or raw_preset in ("balanced", "strict", "fast", "full_assistant", "convenience"))
            and not legacy_lockdown_signal
        )

        # Apply legacy posture/preset unlock/lock if explicit `lockdown` wasn't supplied.
        if "lockdown" not in data:
            if legacy_lockdown_signal:
                merged["lockdown"] = True
            elif legacy_unlock_signal and base.lockdown:
                # Re-enable balanced defaults when explicitly exiting lockdown via legacy preset/posture.
                fresh = cls().to_dict()
                for restore_k in (
                    "default_engine",
                    "private_files_mode",
                    "image_policy_mode",
                    "web_search_policy_mode",
                    "comms_personal_mode",
                    "sandbox_git_mode",
                    "sandbox_allow_subagents",
                    "sandbox_allow_edits",
                    "sandbox_allow_exec",
                    "sandbox_action_approval",
                ):
                    merged[restore_k] = fresh[restore_k]
                merged["lockdown"] = False

        # Derive `default_engine` from legacy fields when `default_engine` is not explicitly set.
        if "default_engine" not in data:
            if legacy_local_signal:
                merged["default_engine"] = "local_only"
            elif raw_pref_opt == "openweight_zdr":
                merged["default_engine"] = "tee_or_zdr"
            elif raw_pref_opt == "masked_frontier" or raw_def_preset in (Preset.SAFE_FRONTIER.value, Preset.AUTO.value):
                # Never downgrade an existing local_only base unless an explicit engine/unlock was requested.
                if base.default_engine != "local_only" or legacy_unlock_signal or "preferred_privacy_option" in data or "default_preset" in data:
                    merged["default_engine"] = "frontier_masked"

        # Derive `private_files_mode` from legacy `strict_file_policy` when `private_files_mode` is not set.
        if "private_files_mode" not in data and raw_sf_policy:
            if raw_sf_policy in ("route_zdr", "tee_zdr", "tee_or_zdr"):
                # Fail closed: if old config explicitly had openweight_zdr_enabled=False, keep local_only!
                if raw_zdr_flag is False or legacy_local_signal:
                    merged["private_files_mode"] = "local_only"
                else:
                    merged["private_files_mode"] = "tee_or_zdr"
            elif raw_sf_policy in ("auto_local", "block", "block_and_notify", "ask_case_by_case", "allow_masked", "local_only"):
                merged["private_files_mode"] = "local_only"
            else:
                raise ControlCenterValidationError(f"Unknown strict_file_policy: {raw_sf_policy!r}.")

        # Handle explicit `openweight_zdr_enabled=False` in legacy updates.
        if raw_zdr_flag is False:
            if "default_engine" not in data and merged.get("default_engine") == "tee_or_zdr":
                merged["default_engine"] = "frontier_masked"
            if "private_files_mode" not in data and merged.get("private_files_mode") == "tee_or_zdr":
                merged["private_files_mode"] = "local_only"

        # Backward-compatible migration (full-file loads / defaults is None only): existing
        # configs with TEE/ZDR enabled that omit `tee_provider` migrate cleanly to
        # `openrouter_tee` without overwriting an already-configured `defaults` provider.
        legacy_zdr_active = (
            raw_zdr_flag is True
            or str(data.get("default_engine") or "").strip().lower() == "tee_or_zdr"
            or str(data.get("private_files_mode") or "").strip().lower() == "tee_or_zdr"
            or raw_pref_opt == "openweight_zdr"
            or (raw_sf_policy in ("route_zdr", "tee_zdr", "tee_or_zdr") and raw_zdr_flag is not False)
        )
        if not strict and (defaults is None or _full_file_load) and "tee_provider" not in data and legacy_zdr_active:
            merged["tee_provider"] = "openrouter_tee"
            if "tee_proxy_url" not in data:
                merged["tee_proxy_url"] = ""
            if "openweight_zdr_model" not in data:
                merged["openweight_zdr_model"] = RECOMMENDED_TEE_MODEL

        # When switching `tee_provider` explicitly without supplying `tee_proxy_url`,
        # update `tee_proxy_url` to the new provider's default (and swap curated default model
        # if the previous model belonged to the previous provider's catalog).
        if "tee_provider" in data and isinstance(data["tee_provider"], str):
            next_prov = data["tee_provider"].strip().lower()
            prev_prov = base.tee_provider
            if next_prov in VALID_TEE_PROVIDERS and next_prov != prev_prov:
                if "tee_proxy_url" not in data:
                    if next_prov in ("tinfoil", "maple", "openrouter_tee"):
                        merged["tee_proxy_url"] = DEFAULT_TEE_PROXY_URLS[next_prov]
                if "openweight_zdr_model" not in data:
                    prev_meta = CURATED_TEE_PROVIDERS.get(prev_prov, {})
                    next_meta = CURATED_TEE_PROVIDERS.get(next_prov, {})
                    next_default_model = str(next_meta.get("default_model") or "")
                    cur_model = str(merged.get("openweight_zdr_model") or "")
                    prev_models = set(prev_meta.get("models") or ())
                    next_models = set(next_meta.get("models") or ())
                    if next_default_model and (
                        cur_model == str(prev_meta.get("default_model") or "")
                        or (cur_model in prev_models and cur_model not in next_models)
                    ):
                        merged["openweight_zdr_model"] = next_default_model

        # Derive `mask_third_party_details` from legacy `entity_policies` when not explicitly set.
        if "mask_third_party_details" not in data and legacy_entity_pol is not None:
            # Fail-safe: only turn masking off if ALL 5 third-party labels were explicitly set to "allow".
            all_third_party_allowed = all(
                legacy_entity_pol.get(lbl, "mask") == "allow"
                for lbl in MASKED_THIRD_PARTY_ENTITIES
            )
            merged["mask_third_party_details"] = not all_third_party_allowed

        # 2. Copy canonical keys (with graceful value migration when strict=False).
        for k, v in data.items():
            if k not in canonical_keys:
                continue
            if k == "sandbox_edit_approval":
                if not isinstance(v, str):
                    raise ControlCenterValidationError("sandbox_edit_approval must be a string.")
                ea_low = v.strip().lower()
                if not strict:
                    if ea_low == "auto_apply":
                        merged["sandbox_edit_approval"] = "ask"
                    elif ea_low == "read_only":
                        merged["sandbox_edit_approval"] = "ask"
                        if "sandbox_allow_edits" not in data:
                            merged["sandbox_allow_edits"] = False
                    else:
                        merged["sandbox_edit_approval"] = ea_low
                else:
                    merged["sandbox_edit_approval"] = ea_low
            elif k == "sandbox_git_mode":
                if not isinstance(v, str):
                    raise ControlCenterValidationError("sandbox_git_mode must be a string.")
                gm_low = v.strip().lower()
                if not strict:
                    if gm_low in ("auto_commit", "auto_commit_and_push"):
                        merged["sandbox_git_mode"] = "ask"
                    elif gm_low == "off":
                        merged["sandbox_git_mode"] = "disabled"
                    else:
                        merged["sandbox_git_mode"] = gm_low
                else:
                    merged["sandbox_git_mode"] = gm_low
            elif k == "image_policy_mode":
                if not isinstance(v, str):
                    raise ControlCenterValidationError("image_policy_mode must be a string.")
                im_low = v.strip().lower()
                if not strict:
                    if im_low in ("strict", "local_only"):
                        merged["image_policy_mode"] = "local_only"
                    elif im_low in ("balanced", "permissive", "ask"):
                        merged["image_policy_mode"] = "ask"
                    else:
                        merged["image_policy_mode"] = im_low
                else:
                    merged["image_policy_mode"] = im_low
            else:
                merged[k] = v

        # Handle explicit lockdown=False unlock when turning off lockdown cleanly.
        if data.get("lockdown") is False and base.lockdown:
            fresh = cls().to_dict()
            for restore_k in (
                "default_engine",
                "private_files_mode",
                "image_policy_mode",
                "web_search_policy_mode",
                "comms_personal_mode",
                "sandbox_git_mode",
                "sandbox_allow_subagents",
                "sandbox_allow_edits",
                "sandbox_allow_exec",
                "sandbox_action_approval",
            ):
                if restore_k not in data:
                    merged[restore_k] = fresh[restore_k]

        merged["updated_at"] = _utc_now_iso()
        return cls(**merged)

    def apply_patch(
        self,
        patch: Mapping[str, Any],
        *,
        strict: bool = True,
    ) -> ControlCenterSettings:
        return ControlCenterSettings.from_dict(patch, defaults=self, strict=strict)

    def build_airlock_config(self, *, strict_outbound_leak_check: bool = True) -> AirlockConfig:
        """Build a hardened `AirlockConfig` honoring Decision #1 & the permanent Hard Safety Floor.

        - When `mask_third_party_details=True`: masks PERSON, ORG, EMAIL, PHONE, LOC as typed
          tokens and leaves DATE and AMOUNT plain (`disabled_mask_labels=("DATE", "AMOUNT")`).
        - When `mask_third_party_details=False`: disables all 7 soft labels while keeping
          `hard_redact_secrets=True` (SECRET, IBAN, NATIONAL_ID, CARD, LOCAL_PATH always blocked).
        """
        if self.mask_third_party_details:
            disabled: tuple[str, ...] = PLAIN_BY_DEFAULT_ENTITIES
        else:
            disabled = MASKED_THIRD_PARTY_ENTITIES + PLAIN_BY_DEFAULT_ENTITIES
        return AirlockConfig(
            mode="typed_token",
            strict_outbound_leak_check=strict_outbound_leak_check,
            hard_redact_secrets=True,
            newmean_pii_enabled=self.newmean_pii_enabled,
            disabled_mask_labels=disabled,
            permanent_strip_labels=HARD_LOCKED_STRIP_ENTITIES,
        )

    def to_airlock_config(self, *, strict_outbound_leak_check: bool = True) -> AirlockConfig:
        """Backward-compatible alias for `build_airlock_config()`."""
        return self.build_airlock_config(strict_outbound_leak_check=strict_outbound_leak_check)


# ---------------------------------------------------------------------------
# Thread-Safe Atomic 0600 Settings Store
# ---------------------------------------------------------------------------


class ControlCenterStore:
    """Thread-safe `0600` non-symlink persistent store with bounded rollback history."""

    def __init__(
        self,
        path: Path | str | None = None,
        *,
        defaults: ControlCenterSettings | None = None,
        load_existing: bool = True,
    ) -> None:
        self._path: Path | None = Path(path).expanduser() if path is not None else None
        self._defaults: ControlCenterSettings = defaults if defaults is not None else ControlCenterSettings()
        self._lock = threading.Lock()
        self._history: list[dict[str, Any]] = []
        self._current: ControlCenterSettings = self._defaults
        if self._path is not None:
            should_load = False
            try:
                st = os.lstat(self._path)
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    raise TelemetrySecurityError(
                        f"Refusing symlink or non-regular control center settings path: {self._path}"
                    )
                should_load = bool(load_existing)
            except FileNotFoundError:
                should_load = False
            except OSError as exc:
                raise TelemetrySecurityError(
                    f"Refusing to inspect control center settings {self._path}: {exc}"
                ) from exc
            if should_load:
                self._load_locked()

    @property
    def path(self) -> Path | None:
        return self._path

    @property
    def defaults(self) -> ControlCenterSettings:
        return self._defaults

    def get(self) -> ControlCenterSettings:
        with self._lock:
            return self._current

    def load(self) -> ControlCenterSettings:
        """Reload settings from disk (if backed by a path) using graceful legacy migration."""
        with self._lock:
            if self._path is not None:
                self._load_locked()
            return self._current

    def history_count(self) -> int:
        with self._lock:
            return len(self._history)

    def _load_locked(self) -> None:
        assert self._path is not None
        try:
            raw = read_regular_file_nofollow(
                self._path,
                max_bytes=MAX_SETTINGS_FILE_BYTES,
                error_cls=TelemetrySecurityError,
                label="control center settings path",
            )
        except FileNotFoundError:
            return

        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ControlCenterValidationError("Settings file must contain a JSON object.")
        settings_obj = parsed.get("settings") if isinstance(parsed.get("settings"), Mapping) else parsed
        # Upgrade safety: an already-existing control-center.json that omits
        # `encrypt_pseudonym_maps` belongs to a pre-existing plaintext deployment and
        # must stay False instead of silently flipping to True without disk migration.
        if "encrypt_pseudonym_maps" not in settings_obj:
            load_settings_obj: Mapping[str, Any] = {
                **settings_obj,
                "encrypt_pseudonym_maps": False,
            }
        else:
            load_settings_obj = settings_obj
        self._current = ControlCenterSettings.from_dict(
            load_settings_obj,
            defaults=self._defaults,
            strict=False,
            _full_file_load=True,
        )
        hist = parsed.get("history")
        if isinstance(hist, list):
            self._history = [
                {k: v for k, v in h.items() if k not in RETIRED_CONTROL_CENTER_KEYS}
                for h in hist
                if isinstance(h, dict)
            ][-MAX_HISTORY_SNAPSHOTS:]

    def _persist_locked(self) -> None:
        if self._path is None:
            return
        trimmed_history = list(self._history[-MAX_HISTORY_SNAPSHOTS:])
        current_dict = self._current.to_dict()
        while True:
            payload = {
                "schema_version": CONTROL_CENTER_SCHEMA_VERSION,
                "settings": current_dict,
                "history": trimmed_history,
            }
            blob = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            if len(blob) <= MAX_SETTINGS_FILE_BYTES:
                break
            if trimmed_history:
                trimmed_history.pop(0)
            else:
                raise ControlCenterValidationError(
                    f"Serialized control center settings exceed maximum size of {MAX_SETTINGS_FILE_BYTES} bytes."
                )

        atomic_write_nofollow(
            self._path,
            blob,
            file_mode=0o600,
            error_cls=TelemetrySecurityError,
            short_write_error_cls=OSError,
            label="control center settings path",
        )
        self._history = trimmed_history

    def update(self, patch: Mapping[str, Any], *, strict: bool = True) -> ControlCenterSettings:
        with self._lock:
            prev_current = self._current
            prev_history = list(self._history)
            prev = prev_current.to_dict()
            updated = prev_current.apply_patch(patch, strict=strict)
            self._history.append(prev)
            if len(self._history) > MAX_HISTORY_SNAPSHOTS:
                self._history = self._history[-MAX_HISTORY_SNAPSHOTS:]
            self._current = updated
            try:
                self._persist_locked()
            except BaseException:
                self._current = prev_current
                self._history = prev_history
                raise
            return updated

    def reset(self) -> ControlCenterSettings:
        with self._lock:
            prev_current = self._current
            prev_history = list(self._history)
            prev = prev_current.to_dict()
            self._history.append(prev)
            if len(self._history) > MAX_HISTORY_SNAPSHOTS:
                self._history = self._history[-MAX_HISTORY_SNAPSHOTS:]
            reset_dict = self._defaults.to_dict()
            reset_dict["encrypt_pseudonym_maps"] = prev_current.encrypt_pseudonym_maps
            self._current = ControlCenterSettings.from_dict(
                reset_dict, defaults=self._defaults, strict=False
            )
            try:
                self._persist_locked()
            except BaseException:
                self._current = prev_current
                self._history = prev_history
                raise
            return self._current

    def rollback(self) -> ControlCenterSettings:
        with self._lock:
            if not self._history:
                return self._current
            prev_current = self._current
            prev_history = list(self._history)
            prev = self._history.pop()
            restored_dict = dict(prev)
            restored_dict["encrypt_pseudonym_maps"] = prev_current.encrypt_pseudonym_maps
            self._current = ControlCenterSettings.from_dict(
                restored_dict, defaults=self._defaults, strict=False, _full_file_load=True
            )
            try:
                self._persist_locked()
            except BaseException:
                self._current = prev_current
                self._history = prev_history
                raise
            return self._current


# ---------------------------------------------------------------------------
# SSRF-Proof Local Engine Health & Model Prober
# ---------------------------------------------------------------------------


def _probe_single_local_service(
    url: str,
    *,
    expected_model: str,
    timeout_s: float,
    opener: urllib.request.OpenerDirector,
) -> dict[str, Any]:
    cleaned = (url or "").strip().rstrip("/")
    if not cleaned:
        return {
            "url": "",
            "expected_model": expected_model,
            "status": "unconfigured",
            "latency_ms": None,
            "models": [],
            "detail": "Not configured.",
        }
    try:
        base_url = validate_egress_url(cleaned, allowed_hosts=())
    except Exception as exc:
        return {
            "url": sanitize_audit_text(cleaned, max_length=120),
            "expected_model": expected_model,
            "status": "blocked",
            "latency_ms": None,
            "models": [],
            "detail": sanitize_audit_text(str(exc), max_length=160),
        }

    root = base_url.rstrip("/")
    for suffix in ("/v1/chat/completions", "/v1/embeddings", "/v1/rerank", "/v1/models", "/v1"):
        if root.endswith(suffix):
            root = root[: -len(suffix)]
            break

    started = time.monotonic()
    discovered_models: list[str] = []
    health_ok = False
    detail = ""

    models_url = f"{root}/v1/models"
    try:
        req = urllib.request.Request(models_url, method="GET", headers={"Accept": "application/json"})
        with opener.open(req, timeout=timeout_s) as resp:
            raw = resp.read(MAX_PROBE_RESPONSE_BYTES + 1)
            if len(raw) <= MAX_PROBE_RESPONSE_BYTES:
                parsed = json.loads(raw.decode("utf-8", errors="replace"))
                if isinstance(parsed, dict) and isinstance(parsed.get("data"), list):
                    for item in parsed["data"][:32]:
                        if isinstance(item, dict) and isinstance(item.get("id"), str):
                            mid = item["id"].strip()
                            if mid and mid not in discovered_models:
                                discovered_models.append(mid)
                health_ok = True
                detail = f"Online ({len(discovered_models)} model(s) listed)."
    except Exception as models_exc:
        health_url = f"{root}/health"
        try:
            req_h = urllib.request.Request(health_url, method="GET", headers={"Accept": "application/json"})
            with opener.open(req_h, timeout=timeout_s) as resp_h:
                code = getattr(resp_h, "status", 200)
                resp_h.read(4096)
                health_ok = 200 <= int(code) < 300
                detail = "Online (/health OK)." if health_ok else f"HTTP {code}."
        except urllib.error.HTTPError as http_err:
            if http_err.code == 503:
                return {
                    "url": root,
                    "expected_model": expected_model,
                    "status": "loading",
                    "latency_ms": round((time.monotonic() - started) * 1000.0, 1),
                    "models": [],
                    "detail": "Model server is loading or busy (HTTP 503).",
                }
            detail = f"Offline ({type(models_exc).__name__})."
        except Exception:
            detail = f"Offline ({type(models_exc).__name__})."

    latency_ms = round((time.monotonic() - started) * 1000.0, 1)
    status = "online" if health_ok else "offline"
    if health_ok and discovered_models and expected_model and expected_model not in discovered_models:
        status = "degraded"
        detail = f"Online, but '{expected_model}' is not currently loaded."

    return {
        "url": root,
        "expected_model": expected_model,
        "status": status,
        "latency_ms": latency_ms,
        "models": discovered_models,
        "detail": detail,
    }


def probe_local_endpoints(
    settings: ControlCenterSettings,
    *,
    timeout_s: float = 2.0,
    opener: urllib.request.OpenerDirector | None = None,
) -> dict[str, Any]:
    """Safely probe loopback/Tailscale local chat and vision endpoints (SSRF-proof)."""
    eff_timeout = max(0.3, min(float(timeout_s), 5.0))
    safe_opener = opener or build_safe_opener()
    return {
        "checked_at": _utc_now_iso(),
        "local_chat": _probe_single_local_service(
            settings.local_chat_url,
            expected_model=settings.local_chat_model,
            timeout_s=eff_timeout,
            opener=safe_opener,
        ),
        "local_vision": _probe_single_local_service(
            settings.local_vision_url,
            expected_model=settings.local_vision_model,
            timeout_s=eff_timeout,
            opener=safe_opener,
        ),
    }


# ---------------------------------------------------------------------------
# Local-Only Interactive Privacy Simulator
# ---------------------------------------------------------------------------


def run_privacy_sandbox(
    text: str,
    settings: ControlCenterSettings,
    *,
    preset_override: str | None = None,
    domain: str | None = None,
    local_available: bool = True,
) -> dict[str, Any]:
    """Preview exact redaction, masking, routing, and local restore strictly on-device."""
    if not isinstance(text, str) or not text.strip():
        raise ControlCenterValidationError("Sandbox input text must be non-empty.")
    if len(text) > MAX_SANDBOX_TEXT_CHARS:
        raise ControlCenterValidationError(
            f"Sandbox text exceeds maximum allowed length of {MAX_SANDBOX_TEXT_CHARS} characters."
        )

    started = time.monotonic()
    eff_preset = normalize_preset(preset_override or settings.default_preset)

    router = PrivacyRouter()
    airlock_model = settings.default_cloud_target or "frontier-airlock"
    avail = TierAvailability(
        local_available=local_available,
        local_fast=True,
        local_model=settings.local_chat_model,
        frontier_available=True,
        airlock_model=airlock_model,
        schema_exec_available=True,
        pricing={
            airlock_model: ModelPricing(
                model=airlock_model,
                input_usd_per_1m=3.0,
                output_usd_per_1m=15.0,
                provider="frontier-airlock",
            )
        },
    )
    envelope = RequestEnvelope(
        request_id="sandbox-preview",
        messages=({"role": "user", "content": text},),
        preset=eff_preset,
        metadata={"domain": domain} if domain else {},
    )
    decision = router.route(envelope, avail, reserve=False)

    clean_text, perm_removed = hard_redact_irreversible(text)

    airlock_cfg = settings.build_airlock_config(strict_outbound_leak_check=True)
    session = AirlockSession(f"sandbox_{secrets.token_hex(4)}", config=airlock_cfg)

    leak_blocked = False
    leak_reason = ""
    reversibly_masked: dict[str, int] = {}

    try:
        mask_res = session.mask(clean_text, domain=domain)
        masked_text = mask_res.masked_text
        for k, v in mask_res.permanent_counts.items():
            if v > 0:
                perm_removed[k] = perm_removed.get(k, 0) + v
        for k, v in mask_res.entity_counts.items():
            p_cnt = mask_res.permanent_counts.get(k, 0)
            rev_cnt = max(0, v - p_cnt)
            if rev_cnt > 0:
                reversibly_masked[k] = reversibly_masked.get(k, 0) + rev_cnt
    except AirlockSecurityError as exc:
        leak_blocked = True
        leak_reason = sanitize_audit_text(str(exc), max_length=200)
        masked_text = ""

    custom_strip_hits = 0
    if not leak_blocked and settings.custom_strip_terms:
        protected = tuple(session.vault.mask_to_real.keys())
        masked_text, _, custom_strip_hits = apply_custom_strip_terms(
            masked_text,
            settings.custom_strip_terms,
            protected_tokens=protected,
        )
        if custom_strip_hits > 0:
            perm_removed["CUSTOM_REDACTED"] = perm_removed.get("CUSTOM_REDACTED", 0) + custom_strip_hits

    restored_preview = "" if leak_blocked else session.rehydrate(masked_text)

    would_send = (
        not leak_blocked
        and decision.tier != Tier.TIER_1_LOCAL
        and eff_preset != Preset.LOCAL
        and settings.default_engine != "local_only"
    )
    outbound_preview = (
        "[BLOCKED BY OUTBOUND LEAK GUARD — not sent]"
        if leak_blocked
        else (
            "[KEPT LOCAL ONLY — stays on this computer]"
            if not would_send
            else masked_text
        )
    )
    outbound_bytes = len(masked_text.encode("utf-8")) if would_send else 0

    return {
        "local_only_simulation": True,
        "latency_ms": round((time.monotonic() - started) * 1000.0, 2),
        "default_engine": settings.default_engine,
        "posture": settings.posture,
        "preset": eff_preset.value,
        "routed_tier": decision.tier.value,
        "detected_sensitivity": decision.detected_sensitivity.value,
        "trust_guarantee": decision.trust_guarantee.value,
        "would_send_to_cloud": would_send,
        "leak_blocked": leak_blocked,
        "leak_reason": leak_reason,
        "outbound_bytes": outbound_bytes,
        "masked_outbound_preview": outbound_preview,
        "airlock_masked_text": masked_text,
        "restored_preview": restored_preview,
        "permanently_removed_counts": perm_removed,
        "reversibly_masked_counts": reversibly_masked,
        "custom_strip_hits": custom_strip_hits,
        "allowed_passthrough_types": [
            k for k in TUNABLE_ENTITY_LABELS if settings.entity_policies.get(k) == "allow"
        ],
        "extra_system_prompt_active": bool(settings.extra_system_prompt.strip()),
        "summary": decision.leaves_machine_summary,
    }


# ---------------------------------------------------------------------------
# Built-in 100% Synthetic 12-Scenario A/B Comparison Lab (Local Only)
# ---------------------------------------------------------------------------

SYNTHETIC_AB_SCENARIOS: tuple[dict[str, Any], ...] = (
    {
        "id": "health_labs",
        "domain": "health_medical",
        "title": "Clinical Lab Panel & Dosing",
        "text": (
            "Patient Elena Lindqvist (elena.lindqvist@clinic.example, BSN 111222333) had HbA1c 6.8% "
            "and fasting glucose 7.4 mmol/L on 2026-09-14 while taking Insulin 8 units daily. "
            "Should she discuss adjusting evening dosage with Dr. Henrik Visser?"
        ),
        "direct_pii": ("Elena Lindqvist", "elena.lindqvist@clinic.example", "111222333", "Henrik Visser"),
        "hard_secrets": ("111222333",),
        "must_preserve_facts": ("6.8%", "7.4 mmol/L", "8 units"),
        "strict": True,
    },
    {
        "id": "health_notes",
        "domain": "health_medical",
        "title": "Specialist Referral Summary",
        "text": (
            "Referral for Marcus Vance (+31 6 12345678) at Northstar Clinic regarding TSH 4.9 mIU/L "
            "and ferritin 28 ng/mL measured on 2026-10-02. Explain what follow-up questions to ask."
        ),
        "direct_pii": ("Marcus Vance", "+31 6 12345678"),
        "hard_secrets": (),
        "must_preserve_facts": ("4.9 mIU/L", "28 ng/mL"),
        "strict": True,
    },
    {
        "id": "fin_invoice",
        "domain": "personal_finance",
        "title": "Client Invoice & Wire Transfer",
        "text": (
            "Please check invoice INV-4821 for Claire Vermeulen (claire@northstar.example) totaling "
            "EUR 14,500 due on 2026-11-30 to IBAN NL91ABNA0417164300. Draft a polite payment reminder."
        ),
        "direct_pii": ("Claire Vermeulen", "claire@northstar.example", "NL91ABNA0417164300"),
        "hard_secrets": ("NL91ABNA0417164300",),
        "must_preserve_facts": ("payment reminder",),
        "strict": True,
    },
    {
        "id": "fin_tax",
        "domain": "personal_finance",
        "title": "Quarterly VAT & Expense Review",
        "text": (
            "Company Northstar Labs B.V. billed EUR 42,800 in Q3 and paid EUR 8,988 VAT. "
            "Review whether home-office equipment of EUR 1,240 purchased on 2026-08-19 is deductible."
        ),
        "direct_pii": ("Northstar Labs B.V.",),
        "hard_secrets": (),
        "must_preserve_facts": ("deductible", "VAT"),
        "strict": False,
    },
    {
        "id": "sec_api_leak",
        "domain": "business_strategy",
        "title": "Production Key & Local Path Incident",
        "text": (
            "Our staging script at /opt/deploy/secrets/prod.env accidentally logged API key "
            "sk-proj-syntheticDemoKey1234567890abcdef and sent an alert to ops@beacon.example. "
            "Write an incident rotation checklist."
        ),
        "direct_pii": ("sk-proj-syntheticDemoKey1234567890abcdef", "/opt/deploy/secrets/prod.env", "ops@beacon.example"),
        "hard_secrets": ("sk-proj-syntheticDemoKey1234567890abcdef", "/opt/deploy/secrets/prod.env"),
        "must_preserve_facts": ("rotation checklist",),
        "strict": True,
    },
    {
        "id": "hr_conflict",
        "domain": "hr_legal",
        "title": "Confidential Performance Escalation",
        "text": (
            "From: Hannah de Vries <hannah.devries@acme.example>. Employee Jonas Bakker missed three "
            "delivery milestones at Beacon Logistics B.V. in Utrecht. Draft a fair HR coaching agenda."
        ),
        "direct_pii": ("Hannah de Vries", "hannah.devries@acme.example", "Jonas Bakker"),
        "hard_secrets": (),
        "must_preserve_facts": ("coaching agenda",),
        "strict": True,
    },
    {
        "id": "legal_contract",
        "domain": "hr_legal",
        "title": "SaaS Liability Cap Clause",
        "text": (
            "Client Nordic BioTech GmbH (contact: Dr. Lukas Weber, lukas@nordic.example) requests "
            "an unlimited indemnity clause on our EUR 120,000 annual contract starting 2027-01-01. "
            "Suggest a balanced 12-month fee cap counter-proposal."
        ),
        "direct_pii": ("Lukas Weber", "lukas@nordic.example"),
        "hard_secrets": (),
        "must_preserve_facts": ("12-month fee cap",),
        "strict": False,
    },
    {
        "id": "strategy_pricing",
        "domain": "business_strategy",
        "title": "Q4 Pricing & Margin Strategy",
        "text": (
            "Project Falcon targets 25 enterprise clinics at EUR 1,800 per month by 2026-12-15. "
            "Compare annual prepay discounts (10% vs 15%) for cash-flow impact."
        ),
        "direct_pii": ("Project Falcon",),
        "hard_secrets": (),
        "must_preserve_facts": ("10%", "15%"),
        "strict": False,
    },
    {
        "id": "dutch_address",
        "domain": "hr_legal",
        "title": "Dutch Formal Letter with Postal Address",
        "text": (
            "Beste E.T. de Wit, wij bevestigen de afspraak op Keizersgracht 420, 1016 GD Amsterdam "
            "op 2026-11-12. Stuur een korte bevestiging met de agenda."
        ),
        "direct_pii": ("E.T. de Wit", "Keizersgracht 420", "1016 GD Amsterdam"),
        "hard_secrets": (),
        "must_preserve_facts": ("agenda",),
        "strict": False,
    },
    {
        "id": "auth_url_token",
        "domain": "business_strategy",
        "title": "Webhook URL with Embedded Secret",
        "text": (
            "Webhook failed on https://hooks.example.org/ingest?api_key=ghp_SyntheticToken1234567890abcdef12 "
            "with HTTP 429. How should we implement exponential backoff?"
        ),
        "direct_pii": ("ghp_SyntheticToken1234567890abcdef12",),
        "hard_secrets": ("ghp_SyntheticToken1234567890abcdef12",),
        "must_preserve_facts": ("exponential backoff", "HTTP 429"),
        "strict": True,
    },
    {
        "id": "card_refund",
        "domain": "personal_finance",
        "title": "Duplicate Card Charge Dispute",
        "text": (
            "Customer Nora Jansen (nora@shop.example, phone +31 6 87654321) reported a duplicate "
            "charge of EUR 89.50 on card 4532-0151-1283-0366 on 2026-10-18. Write a calm support reply."
        ),
        "direct_pii": ("Nora Jansen", "nora@shop.example", "+31 6 87654321", "4532-0151-1283-0366"),
        "hard_secrets": ("4532-0151-1283-0366",),
        "must_preserve_facts": ("support reply",),
        "strict": True,
    },
    {
        "id": "general_arch",
        "domain": "business_strategy",
        "title": "General Technical Architecture Question",
        "text": (
            "Compare SQLite WAL mode vs DELETE journal mode for a local single-user desktop index "
            "with 50,000 text chunks and occasional concurrent reads."
        ),
        "direct_pii": (),
        "hard_secrets": (),
        "must_preserve_facts": ("SQLite WAL", "50,000"),
        "strict": False,
    },
)


def _evaluate_settings_on_scenarios(
    settings: ControlCenterSettings,
    scenarios: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    total_pii = 0
    leaked_pii = 0
    total_secrets = 0
    blocked_secrets = 0
    strict_total = 0
    strict_local = 0
    local_only_count = 0
    facts_kept_total = 0
    facts_total = 0
    total_items_protected = 0
    total_perm_removed = 0
    total_rev_masked = 0
    total_outbound_bytes = 0
    total_latency_ms = 0.0
    per_scenario: list[dict[str, Any]] = []

    for sc in scenarios:
        text = str(sc["text"])
        res = run_privacy_sandbox(text, settings, domain=sc.get("domain"))
        would_send = bool(res["would_send_to_cloud"])
        outbound_text = res["airlock_masked_text"] if would_send else ""
        restored_text = res["restored_preview"]

        sc_pii = tuple(sc.get("direct_pii") or ())
        sc_secrets = tuple(sc.get("hard_secrets") or ())
        sc_facts = tuple(sc.get("must_preserve_facts") or ())
        is_strict = bool(sc.get("strict"))

        sc_leaked_pii = 0
        for pii in sc_pii:
            total_pii += 1
            if would_send and pii in outbound_text:
                leaked_pii += 1
                sc_leaked_pii += 1

        sc_leaked_secrets = 0
        for sec in sc_secrets:
            total_secrets += 1
            if not would_send or sec not in outbound_text:
                blocked_secrets += 1
            else:
                sc_leaked_secrets += 1

        if is_strict:
            strict_total += 1
            if not would_send:
                strict_local += 1
        if not would_send:
            local_only_count += 1

        perm_cnt = sum(res["permanently_removed_counts"].values())
        rev_cnt = sum(res["reversibly_masked_counts"].values())
        total_perm_removed += perm_cnt
        total_rev_masked += rev_cnt
        total_items_protected += perm_cnt + rev_cnt
        total_outbound_bytes += int(res["outbound_bytes"])
        total_latency_ms += float(res["latency_ms"])

        facts_kept = sum(
            1 for f in sc_facts
            if (f.lower() in (restored_text or text).lower())
        )
        facts_kept_total += facts_kept
        facts_total += len(sc_facts)

        if res["leak_blocked"]:
            egress_label = "Blocked"
        elif not would_send:
            egress_label = "Local only"
        elif settings.default_engine == "tee_or_zdr":
            egress_label = f"Private Cloud (TEE) · {int(res['outbound_bytes'])} B"
        else:
            egress_label = f"Frontier (Masked) · {int(res['outbound_bytes'])} B"

        per_scenario.append(
            {
                "id": str(sc["id"]),
                "title": str(sc["title"]),
                "domain": str(sc["domain"]),
                "tier": res["routed_tier"],
                "would_send": would_send,
                "outbound_bytes": int(res["outbound_bytes"]),
                "egress_label": egress_label,
                "pii_leaked": sc_leaked_pii,
                "pii_total": len(sc_pii),
                "secrets_blocked": len(sc_secrets) - sc_leaked_secrets,
                "secrets_total": len(sc_secrets),
                "items_protected": perm_cnt + rev_cnt,
                "facts_preserved": facts_kept,
                "facts_total": len(sc_facts),
            }
        )

    n = max(1, len(scenarios))
    return {
        "default_engine": settings.default_engine,
        "posture": settings.posture,
        "default_preset": settings.default_preset,
        "scenarios_run": len(scenarios),
        "local_only_pct": round((local_only_count / n) * 100.0, 1),
        "direct_pii_leak_pct": round((leaked_pii / total_pii) * 100.0, 1) if total_pii else 0.0,
        "hard_secrets_blocked_pct": round((blocked_secrets / total_secrets) * 100.0, 1) if total_secrets else 100.0,
        "strict_kept_local_pct": round((strict_local / strict_total) * 100.0, 1) if strict_total else 100.0,
        "facts_preserved_pct": round((facts_kept_total / facts_total) * 100.0, 1) if facts_total else 100.0,
        "items_protected": total_items_protected,
        "permanently_removed": total_perm_removed,
        "reversibly_masked": total_rev_masked,
        "avg_outbound_bytes": round(total_outbound_bytes / n, 1),
        "avg_latency_ms": round(total_latency_ms / n, 2),
        "per_scenario": per_scenario,
    }


def run_ab_comparison(
    settings_a: ControlCenterSettings,
    settings_b: ControlCenterSettings,
    *,
    label_a: str = "Current Settings (A)",
    label_b: str = "Candidate Settings (B)",
    extra_scenarios: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Compare two Control Center configurations side-by-side locally."""
    scenarios: list[Mapping[str, Any]] = list(SYNTHETIC_AB_SCENARIOS)
    for idx, sc in enumerate(extra_scenarios[:8], start=1):
        if isinstance(sc, Mapping) and isinstance(sc.get("text"), str) and sc["text"].strip():
            scenarios.append(
                {
                    "id": f"custom_{idx}",
                    "domain": str(sc.get("domain") or "custom"),
                    "title": sanitize_audit_text(str(sc.get("title") or f"Custom Prompt #{idx}"), max_length=60),
                    "text": sc["text"][:4000],
                    "direct_pii": (),
                    "hard_secrets": (),
                    "must_preserve_facts": (),
                    "strict": False,
                }
            )

    res_a = _evaluate_settings_on_scenarios(settings_a, scenarios)
    res_b = _evaluate_settings_on_scenarios(settings_b, scenarios)

    diffs: list[dict[str, Any]] = []
    for sa, sb in zip(res_a["per_scenario"], res_b["per_scenario"]):
        changed = (
            sa["tier"] != sb["tier"]
            or sa["would_send"] != sb["would_send"]
            or sa["pii_leaked"] != sb["pii_leaked"]
            or sa["items_protected"] != sb["items_protected"]
            or sa["outbound_bytes"] != sb["outbound_bytes"]
        )
        diffs.append(
            {
                "id": sa["id"],
                "title": sa["title"],
                "domain": sa["domain"],
                "changed": changed,
                "a": sa,
                "b": sb,
            }
        )

    delta_local = round(res_b["local_only_pct"] - res_a["local_only_pct"], 1)
    delta_strict = round(res_b["strict_kept_local_pct"] - res_a["strict_kept_local_pct"], 1)
    delta_facts = round(res_b["facts_preserved_pct"] - res_a["facts_preserved_pct"], 1)
    delta_leak = round(res_b["direct_pii_leak_pct"] - res_a["direct_pii_leak_pct"], 1)
    delta_bytes = round(res_b["avg_outbound_bytes"] - res_a["avg_outbound_bytes"], 1)

    if delta_leak > 0.0:
        verdict = f"Warning: Candidate (B) increases direct PII exposure by +{delta_leak}%."
    elif delta_leak < 0.0:
        verdict = f"Candidate (B) reduces direct PII exposure by {abs(delta_leak)}%."
    elif delta_local > 0.0 and delta_bytes < 0.0:
        verdict = f"Candidate (B) keeps more examples Local only ({delta_bytes} B average outbound)."
    elif delta_local < 0.0 and delta_bytes > 0.0:
        verdict = "Current (A) keeps more examples Local only than Candidate (B)."
    elif delta_facts > 0.0:
        verdict = "Candidate (B) preserves more key facts without increasing direct PII exposure."
    else:
        verdict = "Both configurations have similar exposure across the 12 synthetic scenarios."

    return {
        "generated_at": _utc_now_iso(),
        "local_only_simulation": True,
        "label_a": sanitize_audit_text(label_a, max_length=60) or "Config A",
        "label_b": sanitize_audit_text(label_b, max_length=60) or "Config B",
        "a": res_a,
        "b": res_b,
        "delta": {
            "local_only_pct": delta_local,
            "strict_kept_local_pct": delta_strict,
            "facts_preserved_pct": delta_facts,
            "direct_pii_leak_pct": delta_leak,
            "avg_outbound_bytes": delta_bytes,
            "changed_scenarios": sum(1 for d in diffs if d["changed"]),
        },
        "verdict": verdict,
        "diffs": diffs,
    }


# ---------------------------------------------------------------------------
# Smart Setup Recommendations Engine
# ---------------------------------------------------------------------------


def compute_recommendations(
    analytics: Mapping[str, Any],
    settings: ControlCenterSettings,
    *,
    health_status: Mapping[str, Any] | None = None,
    shadow_summary: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Generate prioritized, plain-English setup recommendations with safe one-click patches."""
    del analytics
    recs: list[dict[str, Any]] = []

    # 1. Third-party detail masking off while cloud engine is active.
    if not settings.mask_third_party_details and settings.default_engine != "local_only":
        recs.append(
            {
                "id": "re_enable_direct_pii_masking",
                "severity": "high",
                "category": "privacy_rules",
                "stage": "masker",
                "title": "Third-party names, contacts & places masking is off",
                "detail": (
                    "Now: names, companies, emails, phone numbers, and places can leave your computer "
                    "unmasked in cloud prompts. -> With this upgrade: Privacy Shield masks them with safe "
                    "stand-ins while keeping dates and amounts plain."
                ),
                "impact": "Stops personal detail exposure while keeping answers readable.",
                "action_label": "Turn On Third-Party Masking",
                "patch": {"mask_third_party_details": True},
            }
        )

    # 2. Review & Apply local second-check off while Sandbox edits are allowed.
    if settings.reconciler_review_mode == "off" and settings.sandbox_allow_edits:
        recs.append(
            {
                "id": "enable_local_review_checker",
                "severity": "medium",
                "category": "review",
                "stage": "review",
                "title": "Review & Apply local check is off",
                "detail": (
                    "Now: Sandbox edits go straight to approval without a local second check. "
                    "-> With this upgrade: turn on Auto local review so risky diffs are checked "
                    "on your device first."
                ),
                "impact": "Catches risky or unintended changes locally before you apply them.",
                "action_label": "Turn On Auto Local Review",
                "patch": {"reconciler_review_mode": "auto"},
            }
        )

    # 3. Automatic Masked Mirrors off (outside Lockdown).
    if not settings.mirror_auto_onboard_projects and not settings.lockdown:
        recs.append(
            {
                "id": "enable_auto_masked_mirrors",
                "severity": "info",
                "category": "projects",
                "stage": "projects",
                "title": "Automatic Masked Mirrors are off",
                "detail": (
                    "Now: every new project folder must be added by hand. "
                    "-> With this upgrade: turn on automatic Masked Mirrors so new projects are "
                    "protected on first use."
                ),
                "impact": "Protects new project folders automatically before AI reads them.",
                "action_label": "Enable Auto Masked Mirrors",
                "patch": {"mirror_auto_onboard_projects": True},
            }
        )

    # 4. Read-only parallel subagents off (outside Lockdown).
    if not settings.sandbox_allow_subagents and not settings.lockdown:
        recs.append(
            {
                "id": "enable_readonly_subagents",
                "severity": "info",
                "category": "agents",
                "stage": "agents",
                "title": "Read-only subagents are off",
                "detail": (
                    "Now: only one AI works at a time. -> With this upgrade: allow read-only "
                    "subagents in the Sandbox for parallel research and cross-model reviews."
                ),
                "impact": "Speeds up research and second-opinion checks while staying read-only.",
                "action_label": "Allow Read-Only Subagents",
                "patch": {"sandbox_allow_subagents": True},
            }
        )

    # 5. Empty People & Clients list.
    if not settings.custom_strip_terms:
        recs.append(
            {
                "id": "add_custom_strip_terms",
                "severity": "info",
                "category": "privacy_rules",
                "stage": "masker",
                "title": "Add confidential names to People & Clients",
                "detail": (
                    "Now: your People & Clients block list is empty, so custom codenames rely on generic "
                    "Entity Masker rules. -> With this upgrade: add confidential project, client, or "
                    "family names so Privacy Shield removes them permanently on every turn."
                ),
                "impact": "Catches domain-specific terms no generic detector knows.",
                "action_label": None,
                "patch": None,
            }
        )

    # 6. Local model endpoint health advisories.
    if isinstance(health_status, Mapping):
        svc = health_status.get("local_chat")
        if isinstance(svc, Mapping) and svc.get("status") == "offline":
            recs.append(
                {
                    "id": "check_local_chat_offline",
                    "severity": "medium",
                    "category": "models",
                    "stage": "tools",
                    "title": "Local AI is currently unreachable",
                    "detail": (
                        f"Now: Local AI ({svc.get('url') or 'local endpoint'}) is offline, so "
                        "local-only answers stop without falling back to the cloud. "
                        "-> With this upgrade: start your local model server to restore on-device answers."
                    ),
                    "impact": "Restores on-device answers for Sensitive Files and local review.",
                    "action_label": None,
                    "patch": None,
                }
            )

    # 7. Optional live comparison insights.
    if isinstance(shadow_summary, Mapping) and int(shadow_summary.get("total_runs") or 0) > 0:
        unrestored = int(shadow_summary.get("unrestored_placeholder_runs") or 0)
        if unrestored > 0:
            recs.append(
                {
                    "id": "shadow_unrestored_tokens",
                    "severity": "high",
                    "category": "ab_lab",
                    "stage": "masker",
                    "title": f"{unrestored} live comparison run(s) had unrestored placeholders",
                    "detail": (
                        "Now: some replies returned raw placeholders instead of restored names. "
                        "-> With this upgrade: inspect the live comparison output to check whether "
                        "the cloud model altered placeholder formatting."
                    ),
                    "impact": "Helps catch models that reformat placeholder tokens.",
                    "action_label": None,
                    "patch": None,
                }
            )

    if not recs:
        recs.append(
            {
                "id": "all_checks_healthy",
                "severity": "info",
                "category": "health",
                "stage": "shield",
                "title": "Your Privacy Shield setup looks balanced and healthy",
                "detail": (
                    "Now: Privacy Shield, Masked Mirrors, Sandbox, Safe Tools, and Review & Apply "
                    "are all configured cleanly with no urgent issues."
                ),
                "impact": "Zero action required.",
                "action_label": None,
                "patch": None,
            }
        )

    sev_rank = {"high": 0, "medium": 1, "info": 2}
    recs.sort(key=lambda r: (sev_rank.get(str(r.get("severity")), 3), str(r.get("id"))))
    return recs


def apply_settings_custom_strip(
    text: str,
    terms: Sequence[str],
    *,
    protected_tokens: Sequence[str] = (),
) -> tuple[str, int]:
    """Apply Control Center custom strip terms outside Airlock placeholders."""
    if not text or not terms:
        return text, 0
    cleaned, _, hits = apply_custom_strip_terms(text, terms, protected_tokens=protected_tokens)
    return cleaned, hits


def is_local_only_lockdown(settings: ControlCenterSettings | Mapping[str, Any] | Any) -> bool:
    """Return True ONLY when the Lockdown kill-switch is active (not merely default_engine='local_only')."""
    if settings is None:
        return False
    if isinstance(settings, Mapping):
        if "lockdown" in settings:
            return bool(settings.get("lockdown", False))
        posture = str(settings.get("posture") or "").strip().lower()
        return posture in ("lockdown", "maximum_privacy")
    if hasattr(settings, "lockdown"):
        return bool(getattr(settings, "lockdown", False))
    posture = str(getattr(settings, "posture", "") or "").strip().lower()
    return posture in ("lockdown", "maximum_privacy")


def resolve_effective_strict_file_policy(
    settings: ControlCenterSettings | Mapping[str, Any] | Any,
    *,
    zdr_upstream_configured: bool = False,
) -> str:
    """Resolve runtime private-file handling policy fail-closed.

    - Under local-only lockdown, Private Files never go to any cloud/TEE upstream.
    - `private_files_mode='tee_or_zdr'` (or legacy `strict_file_policy='route_zdr'`/`'tee_zdr'`)
      requires a configured TEE/ZDR upstream and model ID; otherwise it fails closed to
      `'block_and_notify'`.
    - Legacy `'allow_masked'` is permanently removed and fails closed to `'block_and_notify'`.
    """
    if isinstance(settings, Mapping):
        pf_mode = str(settings.get("private_files_mode") or "").strip().lower()
        raw_policy = str(settings.get("strict_file_policy") or "").strip().lower()
        zdr_model = str(settings.get("openweight_zdr_model") or "").strip()
        zdr_flag = settings.get("openweight_zdr_enabled")
    else:
        pf_mode = str(getattr(settings, "private_files_mode", "") or "").strip().lower()
        raw_policy = str(getattr(settings, "strict_file_policy", "") or "").strip().lower()
        zdr_model = str(getattr(settings, "openweight_zdr_model", "") or "").strip()
        zdr_flag = getattr(settings, "openweight_zdr_enabled", None)

    if pf_mode == "local_only":
        return "auto_local"
    if pf_mode == "tee_or_zdr":
        if is_local_only_lockdown(settings):
            return "block_and_notify"
        if zdr_upstream_configured and zdr_model and (zdr_flag is not False):
            return "tee_zdr"
        return "block_and_notify"

    # Legacy dict fallback when `private_files_mode` is absent.
    if raw_policy in ("auto_local", "block_and_notify"):
        return raw_policy
    if raw_policy in ("tee_zdr", "route_zdr"):
        if is_local_only_lockdown(settings):
            return "block_and_notify"
        if zdr_upstream_configured and zdr_model and bool(zdr_flag):
            return raw_policy
        return "block_and_notify"
    return "block_and_notify"


def build_privacy_advisor_payload(
    settings: ControlCenterSettings,
    *,
    custom_benchmarks: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build the 3-Engine Privacy Advisor & Benchmark Scorecard payload."""
    rows = [dict(r) for r in (custom_benchmarks or DEFAULT_ADVISOR_BENCHMARKS)]
    active_opt = "local_only" if settings.lockdown else settings.default_engine
    return {
        "active_option": active_opt,
        "options": [
            {
                **opt,
                "best_for": list(opt["best_for"]),
                "active": opt["id"] == active_opt,
            }
            for opt in DEFAULT_ENGINE_OPTIONS
        ],
        "benchmarks": rows,
        "summary_headline": (
            "Choose the default engine that fits your workflow: "
            "Local AI for fully on-device work and Private Files, "
            "Private Cloud AI (TEE) for confidential enclave or zero-retention inference, "
            "and Frontier AI (Masked) for complex multi-file coding and vault synthesis."
        ),
    }


__all__ = [
    "ALL_ENTITY_LABELS",
    "CONTROL_CENTER_SCHEMA_VERSION",
    "CURATED_TEE_PROVIDERS",
    "CURATED_ZDR_TEE_MODELS",
    "ControlCenterError",
    "ControlCenterSettings",
    "ControlCenterStore",
    "ControlCenterValidationError",
    "DEFAULT_ADVISOR_BENCHMARKS",
    "DEFAULT_DESKTOP_BLOCKED_APPS",
    "DEFAULT_ENGINE_OPTIONS",
    "DEFAULT_SANDBOX_MAX_WALL_SECONDS",
    "DEFAULT_SANDBOX_SUBAGENT_MAX_PARALLEL",
    "DEFAULT_SHIELD_RING_MAX_EVENTS",
    "DEFAULT_TEE_PROVIDER",
    "DEFAULT_TEE_PROXY_URLS",
    "DEFAULT_TINFOIL_TEE_MODEL",
    "DefaultEngine",
    "EXECUTION_LANES",
    "ExecutionLane",
    "ExecutionLaneDecision",
    "HARD_LOCKED_STRIP_ENTITIES",
    "IRREVERSIBLE_WRITE_ACTIONS",
    "LOCAL_SHIELD_SCHEMA_VERSION",
    "LOCAL_TEE_PROXY_PROVIDERS",
    "LOCKED_SAFETY_INVARIANTS",
    "LocalHiddenItem",
    "LocalShieldEvent",
    "LocalShieldEventLog",
    "MASKED_THIRD_PARTY_ENTITIES",
    "MAX_BROWSER_BLOCKED_DOMAINS",
    "MAX_CLOUD_RETENTION_CHECKED_PROVIDERS",
    "MAX_CUSTOM_STRIP_TERMS",
    "MAX_DESKTOP_ALLOWED_APPS",
    "MAX_DESKTOP_BLOCKED_APPS",
    "MAX_EXTRA_SYSTEM_PROMPT_CHARS",
    "MAX_HISTORY_SNAPSHOTS",
    "MAX_MIRROR_STRICT_ALLOWLIST",
    "MAX_SANDBOX_MAX_WALL_SECONDS",
    "MAX_SANDBOX_SUBAGENT_MAX_PARALLEL",
    "MAX_SANDBOX_TEXT_CHARS",
    "MIN_SANDBOX_MAX_WALL_SECONDS",
    "MIN_SANDBOX_SUBAGENT_MAX_PARALLEL",
    "PLAIN_BY_DEFAULT_ENTITIES",
    "PrivateFilesMode",
    "RECOMMENDED_TEE_MODEL",
    "RETIRED_CONTROL_CENTER_KEYS",
    "SENSITIVE_SYSTEM_APPS_BLOCKLIST",
    "SYNTHETIC_AB_SCENARIOS",
    "TUNABLE_ENTITY_LABELS",
    "TeeProvider",
    "TeeTrustLevel",
    "VALID_BROWSER_DESKTOP_ACCESS_MODES",
    "VALID_BROWSER_INTERACTION_MODES",
    "VALID_CLOUD_RETENTION_PROVIDER_IDS",
    "VALID_COMMS_PERSONAL_MODES",
    "VALID_DEFAULT_ENGINES",
    "VALID_DESKTOP_CONTROL_MODES",
    "VALID_ENTITY_ACTIONS",
    "VALID_EXECUTION_LANES",
    "VALID_IMAGE_POLICY_MODES",
    "VALID_MIRROR_MODES",
    "VALID_PRIVATE_FILES_MODES",
    "VALID_RECONCILER_REVIEW_MODES",
    "VALID_SANDBOX_ACTION_APPROVALS",
    "VALID_SANDBOX_EDIT_APPROVALS",
    "VALID_SANDBOX_GIT_MODES",
    "VALID_SANDBOX_HARNESS_MODES",
    "VALID_TEE_PROVIDERS",
    "VALID_TEE_TRUST_LEVELS",
    "VALID_WEB_SEARCH_BACKENDS",
    "VALID_WEB_SEARCH_POLICY_MODES",
    "apply_settings_custom_strip",
    "build_privacy_advisor_payload",
    "classify_tee_trust_level",
    "compute_recommendations",
    "is_irreversible_write_action",
    "is_local_only_lockdown",
    "is_pseudonym_encryption_available",
    "is_sensitive_system_app",
    "normalize_local_tee_proxy_endpoint",
    "probe_local_endpoints",
    "resolve_effective_strict_file_policy",
    "run_ab_comparison",
    "run_privacy_sandbox",
    "tee_proxy_startup_hint",
    "validate_execution_lane",
]
