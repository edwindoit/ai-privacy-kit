"""Privacy Control Center core engine: settings, safe sandbox, A/B lab & recommendations.

Python 3 standard library only; zero project-private imports, names, or hardcoded paths.
Designed for 1:1 byte-identical parity between host gateways and `ai-privacy-kit`.

Security & privacy invariants:
- Hard safety floor: `SECRET`, `IBAN`, `NATIONAL_ID`, `CARD`, and `LOCAL_PATH` are
  permanently locked to `"strip"` (irreversible removal) and CANNOT be weakened to
  `"mask"` or `"allow"` via config files, API calls, or UI sliders.
- Outbound leak guard and `fallback="none"` on local-only tiers are immutable.
- Local model endpoint URLs are strictly validated via `validate_egress_url(..., allowed_hosts=())`
  (loopback or Tailscale CGNAT only) before saving or probing — SSRF-proof.
- Config persistence enforces strict `0600` permissions via `O_NOFOLLOW` + descriptor
  `os.fchmod(fd, 0o600)` + atomic `os.replace` and ancestor symlink refusal.
- Sandbox and A/B Lab run 100% locally with zero external cloud egress.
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
from typing import Any, Mapping, Sequence

from .airlock import (
    AirlockConfig,
    AirlockMode,
    AirlockSecurityError,
    AirlockSession,
)
from .contracts import (
    ContractValidationError,
    CoreGatewayError,
    EgressBlockedError,
    ModelPricing,
    Preset,
    RequestEnvelope,
    SensitivityLevel,
    Tier,
    normalize_preset,
)
from .egress import build_safe_opener, validate_egress_url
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
from .vault_gate import (
    apply_custom_strip_terms,
    hard_redact_irreversible,
    normalize_custom_strip_terms,
)

CONTROL_CENTER_SCHEMA_VERSION = "privacy_control_center.v1"

MAX_CUSTOM_STRIP_TERMS = 100
MAX_MIRROR_STRICT_ALLOWLIST = 1000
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

HARD_LOCKED_STRIP_ENTITIES: tuple[str, ...] = (
    "SECRET",
    "IBAN",
    "NATIONAL_ID",
    "CARD",
    "LOCAL_PATH",
)
_HARD_LOCKED_SET: frozenset[str] = frozenset(HARD_LOCKED_STRIP_ENTITIES)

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
VALID_POSTURES: tuple[str, ...] = ("lockdown", "strict", "balanced", "fast")
VALID_MIRROR_MODES: tuple[str, ...] = ("persistent", "ephemeral")
VALID_IMAGE_POLICY_MODES: tuple[str, ...] = ("strict", "balanced", "permissive")
VALID_WEB_SEARCH_POLICY_MODES: tuple[str, ...] = ("auto_minimize", "confirm_first", "off")
VALID_WEB_SEARCH_BACKENDS: tuple[str, ...] = ("duckduckgo", "searxng", "brave")
VALID_BROWSER_CANVAS_MODES: tuple[str, ...] = ("local_only", "ask_cloud_handoff", "allow_frontier")
VALID_PRIVACY_OPTIONS: tuple[str, ...] = ("local_only", "openweight_zdr", "masked_frontier")
VALID_SANDBOX_EDIT_APPROVALS: tuple[str, ...] = ("ask", "auto_apply", "read_only")
VALID_SANDBOX_GIT_MODES: tuple[str, ...] = ("off", "ask", "auto_commit", "auto_commit_and_push")
VALID_SANDBOX_ACTION_APPROVALS: tuple[str, ...] = ("auto_safe", "ask_always", "off")
VALID_SANDBOX_HARNESS_MODES: tuple[str, ...] = ("portable", "native_antigravity", "auto")
VALID_COMMS_PERSONAL_MODES: tuple[str, ...] = ("off", "on_demand", "ask_first")
VALID_BROWSER_INTERACTION_MODES: tuple[str, ...] = (
    "off",
    "read_only",
    "interactive_confirm",
    "interactive_auto",
)
VALID_DESKTOP_CONTROL_MODES: tuple[str, ...] = ("off", "inspect", "interactive_confirm")
VALID_STRICT_FILE_POLICIES: tuple[str, ...] = (
    "auto_local",
    "block_and_notify",
    "route_zdr",
    "ask_case_by_case",
    "allow_masked",
)
VALID_RECONCILER_REVIEW_MODES: tuple[str, ...] = ("off", "auto", "always")
STRICT_FILE_POLICY_METADATA: dict[str, dict[str, Any]] = {
    "block_and_notify": {
        "label": "Block & notify",
        "egress": "0_cloud_bytes",
        "explicit_opt_in": False,
        "summary": "Blocks matching STRICT files and lists which files matched (default in maximum_privacy and strict).",
    },
    "auto_local": {
        "label": "Answer locally on device",
        "egress": "0_cloud_bytes",
        "explicit_opt_in": False,
        "summary": "Routes matching STRICT files to the local on-device LLM with 0 cloud bytes (default in balanced and full_assistant).",
    },
    "route_zdr": {
        "label": "Route STRICT to ZDR API",
        "egress": "zdr_cloud_opt_in",
        "explicit_opt_in": True,
        "requires_zdr": True,
        "summary": "Explicit opt-in: routes matching STRICT files to a configured Zero-Data-Retention API when openweight_zdr_enabled is True; fails closed if ZDR is not enabled or configured.",
    },
    "ask_case_by_case": {
        "label": "Ask case by case",
        "egress": "approval_required",
        "explicit_opt_in": True,
        "summary": "Explicit opt-in: pauses and asks you to approve one matched STRICT file at a time before any cloud or ZDR send (distinct from allow_masked).",
    },
    "allow_masked": {
        "label": "Mask & allow cloud",
        "egress": "masked_cloud",
        "explicit_opt_in": True,
        "summary": "Masks personal identifiers before cloud handoff while keeping secrets, IBANs, IDs, cards, and local paths permanently blocked.",
    },
}
VALID_NORMIE_PRESETS: tuple[str, ...] = ("maximum_privacy", "balanced", "full_assistant")
PRESET_POSTURE_ALIASES: dict[str, str] = {
    "maximum_privacy": "lockdown",
    "lockdown": "lockdown",
    "strict": "strict",
    "balanced": "balanced",
    "full_assistant": "fast",
    "convenience": "fast",
    "fast": "fast",
}
_SAFE_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")

THREE_OPTION_TIERS: tuple[dict[str, Any], ...] = (
    {
        "id": "local_only",
        "rank": 1,
        "title": "Option 1 · Local On-Device",
        "badge": "0 B Cloud · $0",
        "privacy_grade": "Maximum (10/10)",
        "leaves_machine": "Zero bytes leave your hardware. All files, screenshots, web synthesis, and personal notes stay strictly local.",
        "best_for": (
            "STRICT personal, health, finance & HR notes",
            "Web Search synthesis & PII-scrubbed fact lookup",
            "Vision/OCR document reading (0 raw pixels out)",
            "Interactive Web Browse & AX+SoM Desktop UI control",
        ),
        "tradeoff": "Lower multi-file coding/reasoning ceiling than frontier models; best for specialized connectors and private records.",
        "settings_patch": {
            "preferred_privacy_option": "local_only",
            "posture": "lockdown",
            "openweight_zdr_enabled": False,
        },
    },
    {
        "id": "openweight_zdr",
        "rank": 2,
        "title": "Option 2 · Private Open-Weight (ZDR)",
        "badge": "ZDR · No Training",
        "privacy_grade": "Strong (7.5/10)",
        "leaves_machine": "Hard-stripped task context (zero secrets/IBANs/IDs/paths; zero STRICT notes by default — STRICT routing requires explicit strict_file_policy='route_zdr' opt-in) sent to Zero-Data-Retention open-weight inference.",
        "best_for": (
            "Fast self-contained prose, editing & launch copy",
            "Low-cost quick queries without placeholder masking friction",
            "Backup when frontier subscription quota is limited",
        ),
        "tradeoff": "Trails Masked Frontier on complex multi-file debugging, cross-note synthesis, and nuanced non-English tasks; text-only models rely on local Vision/OCR.",
        "settings_patch": {
            "preferred_privacy_option": "openweight_zdr",
            "posture": "balanced",
            "openweight_zdr_enabled": True,
        },
    },
    {
        "id": "masked_frontier",
        "rank": 3,
        "title": "Option 3 · Masked Frontier Sandbox",
        "badge": "Airlock + Seatbelt",
        "privacy_grade": "High (8.8/10)",
        "leaves_machine": "Only hard-stripped + Airlock-pseudonymized mirror text leaves host (0 raw secrets, 0 raw pixels, 0 STRICT notes); restored locally.",
        "best_for": (
            "Complex multi-repo coding, debugging & architecture reviews",
            "Cross-note knowledge vault synthesis & project planning",
            "Nuanced multilingual reasoning with OS-sandboxed mirror edits",
        ),
        "tradeoff": "Higher latency per multi-turn run than single-shot cloud; STRICT personal notes auto-route to Option 1 Local (0 B).",
        "settings_patch": {
            "preferred_privacy_option": "masked_frontier",
            "posture": "balanced",
            "openweight_zdr_enabled": False,
        },
    },
)

DEFAULT_ADVISOR_BENCHMARKS: tuple[dict[str, Any], ...] = (
    {
        "surface": "STRICT Personal / Health Notes",
        "local": "7.0/10 · 0 B · $0",
        "openweight_zdr": "Blocked by default (explicit opt-in: route_zdr)",
        "masked_frontier": "Auto-routed -> Local 0 B",
        "winner": "local_only",
        "winner_label": "Option 1 · Local 0 B",
        "guidance": "By default STRICT records stay on-device (auto_local) or blocked (block_and_notify); routing STRICT notes to a ZDR API requires explicit opt-in via strict_file_policy='route_zdr' with ZDR enabled.",
    },
    {
        "surface": "Multi-Repo Coding & Infra",
        "local": "3.5/10 · 0 B",
        "openweight_zdr": "5.0–5.3/10 · $0.005–0.05",
        "masked_frontier": "6.6–7.7/10 · ~140s",
        "winner": "masked_frontier",
        "winner_label": "Option 3 · Masked Frontier",
        "guidance": "Masked Frontier beats unmasked open-weight by +1.3 to +2.6/10 on complex multi-file debugging; budget open-weight shines on single-file edits.",
    },
    {
        "surface": "Vault & Knowledge Synthesis",
        "local": "4.8/10 · 0 B",
        "openweight_zdr": "3.9–4.5/10 · ~46s",
        "masked_frontier": "6.9/10 · ~145s",
        "winner": "masked_frontier",
        "winner_label": "Option 3 · Masked Frontier",
        "guidance": "Airlock mirror + local semantic pre-hints beat direct open-weight while masking all personal identifiers.",
    },
    {
        "surface": "Web Search & Fact Fetch",
        "local": "90% · 8.0s · 0 B LLM",
        "openweight_zdr": "80–90% · 10.6s",
        "masked_frontier": "90% · +masking",
        "winner": "local_only",
        "winner_label": "Option 1 · Local 0 B",
        "guidance": "Local synthesis matches cloud accuracy with 0 PII query leaks and $0 token cost; escalate to Web Browse only for JS-heavy pages.",
    },
    {
        "surface": "Interactive Web Browse (SPAs)",
        "local": "83% (100% forms) · 6.6s · 0 B",
        "openweight_zdr": "67% · 6.3–12.3s",
        "masked_frontier": "Optional canvas handoff",
        "winner": "local_only",
        "winner_label": "Option 1 · Local 0 B",
        "guidance": "DOM-first local driver with step memory & deterministic safety brakes beats open-weight on forms/tables at 0 cloud bytes.",
    },
    {
        "surface": "Vision & Document OCR",
        "local": "100% recall · 0.2–14s · 0 B",
        "openweight_zdr": "Vision ZDR · raw pixels out",
        "masked_frontier": "Uses local OCR pre-caption",
        "winner": "local_only",
        "winner_label": "Option 1 · Local 0 B",
        "guidance": "Local OCR (0.2s) + local VLM (14s) extract 100% of fields with zero raw pixels leaving your machine.",
    },
    {
        "surface": "Computer Control / Desktop UI",
        "local": "100% (AX+SoM, 1.6s) vs 0% raw x,y",
        "openweight_zdr": "100% SoM (1.0s) vs 0% raw x,y",
        "masked_frontier": "Fallback for visual canvas only",
        "winner": "local_only",
        "winner_label": "Option 1 · Local AX+SoM",
        "guidance": "Raw pixel (x,y) guessing fails on both local 12B and cloud 235B models; AX tree + Set-of-Mark [ref] hits 100% locally in ~1.6s.",
    },
)

_SAFE_MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9._:/@-]{1,128}$")

RECOMMENDED_TEE_MODEL = "google/gemma-4-31b-it:tee"
CURATED_ZDR_TEE_MODELS: tuple[dict[str, Any], ...] = (
    {
        "id": RECOMMENDED_TEE_MODEL,
        "label": "Gemma 4 31B (Hardware-encrypted TEE)",
        "tee_verified": True,
        "recommended": True,
        "summary": "Hardware-encrypted confidential compute (TEE) with Zero Data Retention.",
    },
    {
        "id": "deepseek/deepseek-v4-pro",
        "label": "DeepSeek V4 Pro (ZDR)",
        "tee_verified": False,
        "recommended": False,
        "summary": "Strongest reasoning via Zero-Data-Retention open-weight inference.",
    },
    {
        "id": "z-ai/glm-5.3",
        "label": "GLM 5.3 (ZDR)",
        "tee_verified": False,
        "recommended": False,
        "summary": "Fast daily balance via Zero-Data-Retention open-weight inference.",
    },
    {
        "id": "deepseek/deepseek-v4.1-flash-1214",
        "label": "DeepSeek V4.1 Flash (ZDR)",
        "tee_verified": False,
        "recommended": False,
        "summary": "Low-latency budget open-weight ZDR model.",
    },
    {
        "id": "moonshotai/kimi-k3.1-pro",
        "label": "Kimi K3.1 Pro (ZDR)",
        "tee_verified": False,
        "recommended": False,
        "summary": "Long-context Zero-Data-Retention open-weight model.",
    },
)

LOCKED_SAFETY_INVARIANTS: tuple[dict[str, str], ...] = (
    {
        "id": "hard_secret_redaction",
        "label": "Secrets, IBANs, National IDs, Cards & Local Paths",
        "status": "LOCKED · Always Strip",
        "detail": "Permanently removed before any cloud handoff. Cannot be weakened via UI or prompts.",
    },
    {
        "id": "outbound_leak_guard",
        "label": "Fail-Closed Outbound Leak Guard",
        "status": "LOCKED · Always On",
        "detail": "Independent scanner blocks outbound requests if any raw secret or unmasked PII survives.",
    },
    {
        "id": "local_only_no_fallback",
        "label": "Zero Cloud Fallback on Local-Only Calls",
        "status": "LOCKED · fallback=none",
        "detail": "Local-only tiers never silently escalate to cloud providers when local hardware is asleep.",
    },
    {
        "id": "metadata_only_audit",
        "label": "Zero-PII Metadata Audit Ledger (0600)",
        "status": "LOCKED · Metadata Only",
        "detail": "Audit receipts never persist raw prompts, raw replies, secrets, or user PII.",
    },
)

POSTURE_PRESETS: dict[str, dict[str, Any]] = {
    "lockdown": {
        "title": "Lockdown (Local Only)",
        "tagline": "0 bytes to cloud. Everything stays strictly on your own hardware.",
        "default_preset": Preset.LOCAL.value,
        "airlock_mode": "typed_token",
        "require_confirmation_gate": True,
        "strict_chunk_prune_threshold": 0.12,
        "reranker_noise_floor": 0.01,
        "qi_warning_threshold": 2,
        "qi_block_threshold": 4,
        "enable_date_perturbation": True,
        "enable_numeric_perturbation": True,
        "sandbox_prefer_deterministic_tables": True,
        "sandbox_allow_exec": False,
        "sandbox_allow_edits": False,
        "sandbox_allow_subagents": False,
        "sandbox_edit_approval": "read_only",
        "sandbox_git_mode": "off",
        "sandbox_action_approval": "ask_always",
        "mirror_auto_onboard_projects": False,
        "strict_file_policy": "block_and_notify",
        "reconciler_review_mode": "always",
        "comms_personal_mode": "off",
        "browser_interaction_mode": "off",
        "desktop_control_mode": "off",
        "entity_policies": {
            "PERSON": "strip",
            "EMAIL": "strip",
            "PHONE": "strip",
            "ORG": "strip",
            "LOC": "strip",
            "DATE": "mask",
            "AMOUNT": "mask",
        },
    },
    "strict": {
        "title": "Strict (Review Before Send)",
        "tagline": "Confirm every cloud payload, strip contact details, mask names/dates/amounts.",
        "default_preset": Preset.SAFE_FRONTIER.value,
        "airlock_mode": "typed_token",
        "require_confirmation_gate": True,
        "strict_chunk_prune_threshold": 0.10,
        "reranker_noise_floor": 0.008,
        "qi_warning_threshold": 2,
        "qi_block_threshold": 4,
        "enable_date_perturbation": True,
        "enable_numeric_perturbation": True,
        "sandbox_prefer_deterministic_tables": True,
        "sandbox_allow_exec": False,
        "sandbox_allow_edits": True,
        "sandbox_allow_subagents": True,
        "sandbox_edit_approval": "ask",
        "sandbox_git_mode": "ask",
        "sandbox_action_approval": "ask_always",
        "mirror_auto_onboard_projects": True,
        "strict_file_policy": "block_and_notify",
        "reconciler_review_mode": "always",
        "comms_personal_mode": "ask_first",
        "browser_interaction_mode": "read_only",
        "desktop_control_mode": "off",
        "entity_policies": {
            "PERSON": "mask",
            "EMAIL": "strip",
            "PHONE": "strip",
            "ORG": "mask",
            "LOC": "mask",
            "DATE": "mask",
            "AMOUNT": "mask",
        },
    },
    "balanced": {
        "title": "Balanced (Recommended Airlock)",
        "tagline": "Hard-strips secrets/IDs/paths; reversibly masks all personal details with full restore.",
        "default_preset": Preset.SAFE_FRONTIER.value,
        "airlock_mode": "typed_token",
        "require_confirmation_gate": True,
        "strict_chunk_prune_threshold": 0.08,
        "reranker_noise_floor": 0.005,
        "qi_warning_threshold": 3,
        "qi_block_threshold": 5,
        "enable_date_perturbation": True,
        "enable_numeric_perturbation": True,
        "sandbox_prefer_deterministic_tables": True,
        "sandbox_allow_exec": True,
        "sandbox_allow_edits": True,
        "sandbox_allow_subagents": True,
        "sandbox_edit_approval": "ask",
        "sandbox_git_mode": "ask",
        "sandbox_action_approval": "auto_safe",
        "mirror_auto_onboard_projects": True,
        "strict_file_policy": "auto_local",
        "reconciler_review_mode": "auto",
        "comms_personal_mode": "on_demand",
        "browser_interaction_mode": "read_only",
        "desktop_control_mode": "off",
        "entity_policies": {
            "PERSON": "mask",
            "EMAIL": "mask",
            "PHONE": "mask",
            "ORG": "mask",
            "LOC": "mask",
            "DATE": "mask",
            "AMOUNT": "mask",
        },
    },
    "fast": {
        "title": "Fast (Work Utility Priority)",
        "tagline": "Still locks secrets/IBANs/IDs/paths and masks people/emails/phones; keeps orgs, dates & amounts readable.",
        "default_preset": Preset.AUTO.value,
        "airlock_mode": "typed_token",
        "require_confirmation_gate": False,
        "strict_chunk_prune_threshold": 0.05,
        "reranker_noise_floor": 0.005,
        "qi_warning_threshold": 4,
        "qi_block_threshold": 6,
        "enable_date_perturbation": False,
        "enable_numeric_perturbation": False,
        "sandbox_prefer_deterministic_tables": True,
        "sandbox_allow_exec": True,
        "sandbox_allow_edits": True,
        "sandbox_allow_subagents": True,
        "sandbox_edit_approval": "auto_apply",
        "sandbox_git_mode": "auto_commit",
        "sandbox_action_approval": "auto_safe",
        "mirror_auto_onboard_projects": True,
        "strict_file_policy": "auto_local",
        "reconciler_review_mode": "auto",
        "comms_personal_mode": "on_demand",
        "browser_interaction_mode": "interactive_confirm",
        "desktop_control_mode": "interactive_confirm",
        "entity_policies": {
            "PERSON": "mask",
            "EMAIL": "mask",
            "PHONE": "mask",
            "ORG": "allow",
            "LOC": "allow",
            "DATE": "allow",
            "AMOUNT": "allow",
        },
    },
}

NORMIE_PRESETS: dict[str, dict[str, Any]] = {
    "maximum_privacy": {
        "id": "maximum_privacy",
        "title": "Maximum Privacy",
        "tagline": "Everything stays on-device (0 cloud bytes); read-only sandbox, browser/desktop/personal comms off.",
        "posture": "lockdown",
        "aliases": ("lockdown",),
        "patch": {
            "posture": "lockdown",
            "default_preset": Preset.LOCAL.value,
            "preferred_privacy_option": "local_only",
            "require_confirmation_gate": True,
            "sandbox_prefer_deterministic_tables": True,
            "sandbox_allow_exec": False,
            "sandbox_allow_edits": False,
            "sandbox_allow_subagents": False,
            "sandbox_edit_approval": "read_only",
            "sandbox_git_mode": "off",
            "sandbox_action_approval": "ask_always",
            "sandbox_harness_mode": "portable",
            "mirror_auto_onboard_projects": False,
            "strict_file_policy": "block_and_notify",
            "reconciler_review_mode": "always",
            "comms_personal_mode": "off",
            "browser_interaction_mode": "off",
            "desktop_control_mode": "off",
            "web_search_policy_mode": "off",
            "image_policy_mode": "strict",
            "browser_canvas_handoff_mode": "local_only",
            "openweight_zdr_enabled": False,
        },
    },
    "balanced": {
        "id": "balanced",
        "title": "Balanced",
        "tagline": "Masked frontier sandbox with ask-before-apply edits, git ask, read-only browser, and desktop off.",
        "posture": "balanced",
        "aliases": ("strict",),
        "patch": {
            "posture": "balanced",
            "default_preset": Preset.SAFE_FRONTIER.value,
            "preferred_privacy_option": "masked_frontier",
            "require_confirmation_gate": True,
            "sandbox_prefer_deterministic_tables": True,
            "sandbox_allow_exec": True,
            "sandbox_allow_edits": True,
            "sandbox_allow_subagents": True,
            "sandbox_edit_approval": "ask",
            "sandbox_git_mode": "ask",
            "sandbox_action_approval": "auto_safe",
            "mirror_auto_onboard_projects": True,
            "strict_file_policy": "auto_local",
            "reconciler_review_mode": "auto",
            "comms_personal_mode": "on_demand",
            "browser_interaction_mode": "read_only",
            "desktop_control_mode": "off",
            "web_search_policy_mode": "auto_minimize",
            "image_policy_mode": "balanced",
            "browser_canvas_handoff_mode": "ask_cloud_handoff",
            "openweight_zdr_enabled": False,
        },
    },
    "full_assistant": {
        "id": "full_assistant",
        "title": "Full Assistant",
        "tagline": "High autonomy with auto-apply mirror edits, auto-commit, interactive confirm browser & desktop; secrets and irreversible actions stay locked.",
        "posture": "fast",
        "aliases": ("convenience", "fast"),
        "patch": {
            "posture": "fast",
            "default_preset": Preset.AUTO.value,
            "preferred_privacy_option": "masked_frontier",
            "require_confirmation_gate": False,
            "sandbox_prefer_deterministic_tables": True,
            "sandbox_allow_exec": True,
            "sandbox_allow_edits": True,
            "sandbox_allow_subagents": True,
            "sandbox_edit_approval": "auto_apply",
            "sandbox_git_mode": "auto_commit",
            "sandbox_action_approval": "auto_safe",
            "mirror_auto_onboard_projects": True,
            "strict_file_policy": "auto_local",
            "reconciler_review_mode": "auto",
            "comms_personal_mode": "on_demand",
            "browser_interaction_mode": "interactive_confirm",
            "desktop_control_mode": "interactive_confirm",
            "web_search_policy_mode": "auto_minimize",
            "image_policy_mode": "balanced",
            "browser_canvas_handoff_mode": "ask_cloud_handoff",
            "openweight_zdr_enabled": False,
        },
    },
}


class ControlCenterError(CoreGatewayError):
    """Base error for Control Center configuration, probe, or A/B operations."""


class ControlCenterValidationError(ContractValidationError):
    """Raised when a Control Center settings update violates schema or safety floor."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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


def _validate_float_range(raw: Any, field_name: str, lo: float, hi: float) -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ControlCenterValidationError(f"{field_name} must be a number in [{lo}, {hi}].")
    val = float(raw)
    if not math.isfinite(val) or val < lo or val > hi:
        raise ControlCenterValidationError(f"{field_name} must be between {lo} and {hi}.")
    return round(val, 4)


def _validate_int_range(raw: Any, field_name: str, lo: int, hi: int) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ControlCenterValidationError(f"{field_name} must be an integer in [{lo}, {hi}].")
    if raw < lo or raw > hi:
        raise ControlCenterValidationError(f"{field_name} must be between {lo} and {hi}.")
    return int(raw)


def _validate_entity_policies(raw: Any) -> dict[str, str]:
    base: dict[str, str] = {k: "strip" for k in HARD_LOCKED_STRIP_ENTITIES}
    for k in TUNABLE_ENTITY_LABELS:
        base[k] = "mask"
    if raw is None:
        return base
    if not isinstance(raw, Mapping):
        raise ControlCenterValidationError("entity_policies must be a JSON object.")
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
        base[key] = act
    return base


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
    # Strip NUL and dangerous control characters while keeping normal newlines/tabs.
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
    """Validate bounded relative paths / fnmatch patterns for STRICT mirror rules."""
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


def _validate_domain_allowlist(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        items = [seg.strip().lower() for seg in re.split(r"[\r\n,;]+", raw) if seg.strip()]
    elif isinstance(raw, Sequence) and not isinstance(raw, (bytes, bytearray)):
        items = []
        for item in raw:
            if not isinstance(item, str):
                raise ControlCenterValidationError("browser_allowed_domains entries must be strings.")
            cleaned = item.strip().lower()
            if cleaned:
                items.append(cleaned)
    else:
        raise ControlCenterValidationError("browser_allowed_domains must be a list of domain strings.")
    if len(items) > 100:
        raise ControlCenterValidationError("browser_allowed_domains exceeds maximum of 100 entries.")
    out: list[str] = []
    seen: set[str] = set()
    for dom in items:
        if not _SAFE_DOMAIN_RE.fullmatch(dom):
            raise ControlCenterValidationError(f"Invalid domain in browser_allowed_domains: {dom!r}.")
        if dom not in seen:
            seen.add(dom)
            out.append(dom)
    return tuple(out)


@dataclass(frozen=True)
class ControlCenterSettings:
    """Validated unified settings snapshot for the local Privacy Control Center."""

    posture: str = "balanced"
    default_preset: str = Preset.SAFE_FRONTIER.value
    airlock_mode: AirlockMode = "typed_token"
    entity_policies: dict[str, str] = field(default_factory=lambda: _validate_entity_policies(None))
    custom_strip_terms: tuple[str, ...] = ()
    extra_system_prompt: str = ""
    strict_chunk_prune_threshold: float = 0.08
    reranker_noise_floor: float = 0.005
    qi_warning_threshold: int = 3
    qi_block_threshold: int = 5
    enable_date_perturbation: bool = True
    enable_numeric_perturbation: bool = True
    require_confirmation_gate: bool = True
    local_chat_url: str = "http://127.0.0.1:8080"
    local_chat_model: str = "local-reader"
    local_digest_model: str = "local-digest"
    local_embed_url: str = "http://127.0.0.1:8081"
    local_embed_model: str = "local-embedding"
    local_rerank_url: str = "http://127.0.0.1:8082"
    local_rerank_model: str = "local-reranker"
    local_vision_url: str = "http://127.0.0.1:8788"
    local_vision_model: str = "local-vision"
    default_cloud_target: str = "frontier-airlock"
    mirror_mode: str = "persistent"
    mirror_exclude_strict: bool = True
    mirror_auto_onboard_projects: bool = True
    mirror_strict_allowlist: tuple[str, ...] = ()
    mirror_strict_additions: tuple[str, ...] = ()
    strict_file_policy: str = "auto_local"
    reconciler_review_mode: str = "auto"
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
    comms_personal_mode: str = "on_demand"
    image_policy_mode: str = "balanced"
    enable_ocr_fallback: bool = True
    web_search_policy_mode: str = "auto_minimize"
    web_search_backend: str = "duckduckgo"
    searxng_url: str = ""
    browser_canvas_handoff_mode: str = "ask_cloud_handoff"
    browser_interaction_mode: str = "read_only"
    browser_allowed_domains: tuple[str, ...] = ()
    desktop_control_mode: str = "off"
    preferred_privacy_option: str = "masked_frontier"
    openweight_zdr_enabled: bool = False
    openweight_zdr_model: str = RECOMMENDED_TEE_MODEL
    gliner_auto_learn_enabled: bool = True
    updated_at: str = field(default_factory=_utc_now_iso)

    def __post_init__(self) -> None:
        raw_posture = str(self.posture or "balanced").strip().lower()
        posture = PRESET_POSTURE_ALIASES.get(raw_posture, raw_posture)
        if posture not in VALID_POSTURES:
            raise ControlCenterValidationError(
                f"Invalid posture {self.posture!r}; expected one of: {', '.join(VALID_POSTURES)} "
                f"(or preset alias: {', '.join(VALID_NORMIE_PRESETS)}, convenience)."
            )
        object.__setattr__(self, "posture", posture)

        norm_preset = normalize_preset(self.default_preset).value
        object.__setattr__(self, "default_preset", norm_preset)

        mode = str(self.airlock_mode or "typed_token").strip()
        if mode not in ("typed_token", "plausible_surrogate"):
            raise ControlCenterValidationError(f"Unsupported airlock_mode: {mode!r}.")
        object.__setattr__(self, "airlock_mode", mode)

        object.__setattr__(self, "entity_policies", _validate_entity_policies(self.entity_policies))
        object.__setattr__(
            self, "custom_strip_terms", _validate_custom_strip_terms(self.custom_strip_terms)
        )
        object.__setattr__(
            self, "extra_system_prompt", _validate_extra_system_prompt(self.extra_system_prompt)
        )
        object.__setattr__(
            self,
            "strict_chunk_prune_threshold",
            _validate_float_range(
                self.strict_chunk_prune_threshold, "strict_chunk_prune_threshold", 0.0, 0.50
            ),
        )
        object.__setattr__(
            self,
            "reranker_noise_floor",
            _validate_float_range(self.reranker_noise_floor, "reranker_noise_floor", 0.0, 0.20),
        )
        qi_w = _validate_int_range(self.qi_warning_threshold, "qi_warning_threshold", 1, 10)
        qi_b = _validate_int_range(self.qi_block_threshold, "qi_block_threshold", 2, 12)
        if qi_b <= qi_w:
            raise ControlCenterValidationError(
                "qi_block_threshold must be strictly greater than qi_warning_threshold."
            )
        object.__setattr__(self, "qi_warning_threshold", qi_w)
        object.__setattr__(self, "qi_block_threshold", qi_b)

        for bfield in (
            "enable_date_perturbation",
            "enable_numeric_perturbation",
            "require_confirmation_gate",
            "mirror_exclude_strict",
            "mirror_auto_onboard_projects",
            "sandbox_allow_edits",
            "sandbox_allow_exec",
            "sandbox_allow_subagents",
            "sandbox_prefer_deterministic_tables",
            "sandbox_preflight_approval",
            "sandbox_inherit_workspace_rules",
            "enable_ocr_fallback",
            "openweight_zdr_enabled",
            "gliner_auto_learn_enabled",
        ):
            val = getattr(self, bfield)
            if not isinstance(val, bool):
                raise ControlCenterValidationError(f"{bfield} must be a boolean.")

        if not isinstance(self.sandbox_edit_approval, str):
            raise ControlCenterValidationError("sandbox_edit_approval must be a string.")
        edit_approval = self.sandbox_edit_approval.strip().lower()
        if edit_approval not in VALID_SANDBOX_EDIT_APPROVALS:
            raise ControlCenterValidationError(
                f"Invalid sandbox_edit_approval {self.sandbox_edit_approval!r}; "
                f"expected one of: {', '.join(VALID_SANDBOX_EDIT_APPROVALS)}."
            )
        # Keep sandbox_edit_approval and sandbox_allow_edits strictly coherent (fail-closed).
        if edit_approval == "read_only":
            object.__setattr__(self, "sandbox_allow_edits", False)
        elif not self.sandbox_allow_edits:
            edit_approval = "read_only"
        object.__setattr__(self, "sandbox_edit_approval", edit_approval)

        if not isinstance(self.sandbox_git_mode, str):
            raise ControlCenterValidationError("sandbox_git_mode must be a string.")
        git_mode = self.sandbox_git_mode.strip().lower()
        if git_mode not in VALID_SANDBOX_GIT_MODES:
            raise ControlCenterValidationError(
                f"Invalid sandbox_git_mode {self.sandbox_git_mode!r}; "
                f"expected one of: {', '.join(VALID_SANDBOX_GIT_MODES)}."
            )
        object.__setattr__(self, "sandbox_git_mode", git_mode)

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
        br_int_mode = self.browser_interaction_mode.strip().lower()
        if br_int_mode not in VALID_BROWSER_INTERACTION_MODES:
            raise ControlCenterValidationError(
                f"Invalid browser_interaction_mode {self.browser_interaction_mode!r}; "
                f"expected one of: {', '.join(VALID_BROWSER_INTERACTION_MODES)}."
            )
        object.__setattr__(self, "browser_interaction_mode", br_int_mode)

        if not isinstance(self.desktop_control_mode, str):
            raise ControlCenterValidationError("desktop_control_mode must be a string.")
        desk_mode = self.desktop_control_mode.strip().lower()
        if desk_mode not in VALID_DESKTOP_CONTROL_MODES:
            raise ControlCenterValidationError(
                f"Invalid desktop_control_mode {self.desktop_control_mode!r}; "
                f"expected one of: {', '.join(VALID_DESKTOP_CONTROL_MODES)}."
            )
        object.__setattr__(self, "desktop_control_mode", desk_mode)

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
        if not isinstance(self.strict_file_policy, str):
            raise ControlCenterValidationError("strict_file_policy must be a string.")
        sf_policy = self.strict_file_policy.strip().lower()
        if sf_policy not in VALID_STRICT_FILE_POLICIES:
            raise ControlCenterValidationError(
                f"Invalid strict_file_policy {self.strict_file_policy!r}; "
                f"expected one of: {', '.join(VALID_STRICT_FILE_POLICIES)}."
            )
        object.__setattr__(self, "strict_file_policy", sf_policy)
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
            "local_embed_url",
            _validate_local_url_or_empty(self.local_embed_url, "local_embed_url"),
        )
        object.__setattr__(
            self,
            "local_rerank_url",
            _validate_local_url_or_empty(self.local_rerank_url, "local_rerank_url"),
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
            "local_digest_model",
            _validate_model_id(self.local_digest_model, "local_digest_model", allow_empty=True),
        )
        object.__setattr__(
            self,
            "local_embed_model",
            _validate_model_id(self.local_embed_model, "local_embed_model", allow_empty=True),
        )
        object.__setattr__(
            self,
            "local_rerank_model",
            _validate_model_id(self.local_rerank_model, "local_rerank_model", allow_empty=True),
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

        m_mode = str(self.mirror_mode or "persistent").strip().lower()
        if m_mode not in VALID_MIRROR_MODES:
            raise ControlCenterValidationError(
                f"Invalid mirror_mode {m_mode!r}; expected one of: {', '.join(VALID_MIRROR_MODES)}."
            )
        object.__setattr__(self, "mirror_mode", m_mode)

        img_mode = str(self.image_policy_mode or "balanced").strip().lower()
        if img_mode not in VALID_IMAGE_POLICY_MODES:
            raise ControlCenterValidationError(
                f"Invalid image_policy_mode {img_mode!r}; expected one of: {', '.join(VALID_IMAGE_POLICY_MODES)}."
            )
        object.__setattr__(self, "image_policy_mode", img_mode)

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

        br_mode = str(self.browser_canvas_handoff_mode or "ask_cloud_handoff").strip().lower()
        if br_mode not in VALID_BROWSER_CANVAS_MODES:
            raise ControlCenterValidationError(
                f"Invalid browser_canvas_handoff_mode {br_mode!r}; expected one of: {', '.join(VALID_BROWSER_CANVAS_MODES)}."
            )
        object.__setattr__(self, "browser_canvas_handoff_mode", br_mode)

        object.__setattr__(
            self,
            "browser_allowed_domains",
            _validate_domain_allowlist(self.browser_allowed_domains),
        )

        pref_opt = str(self.preferred_privacy_option or "masked_frontier").strip().lower()
        if pref_opt not in VALID_PRIVACY_OPTIONS:
            raise ControlCenterValidationError(
                f"Invalid preferred_privacy_option {pref_opt!r}; expected one of: {', '.join(VALID_PRIVACY_OPTIONS)}."
            )
        object.__setattr__(self, "preferred_privacy_option", pref_opt)
        object.__setattr__(
            self,
            "openweight_zdr_model",
            _validate_model_id(self.openweight_zdr_model, "openweight_zdr_model", allow_empty=True),
        )

        # Enforce immutable Lockdown invariants AFTER merging all fields so saving the
        # full settings form under Lockdown can never retain cloud search, raw images,
        # frontier canvas handoff, open-weight ZDR, or non-local presets.
        if self.posture == "lockdown":
            object.__setattr__(self, "default_preset", Preset.LOCAL.value)
            object.__setattr__(self, "require_confirmation_gate", True)
            object.__setattr__(self, "image_policy_mode", "strict")
            object.__setattr__(self, "web_search_policy_mode", "off")
            object.__setattr__(self, "browser_canvas_handoff_mode", "local_only")
            object.__setattr__(self, "browser_interaction_mode", "off")
            object.__setattr__(self, "desktop_control_mode", "off")
            object.__setattr__(self, "comms_personal_mode", "off")
            object.__setattr__(self, "sandbox_git_mode", "off")
            if self.sandbox_edit_approval == "auto_apply":
                object.__setattr__(self, "sandbox_edit_approval", "ask")
            if self.sandbox_action_approval == "auto_safe":
                object.__setattr__(self, "sandbox_action_approval", "ask_always")
            object.__setattr__(self, "sandbox_harness_mode", "portable")
            object.__setattr__(self, "sandbox_allow_subagents", False)
            object.__setattr__(self, "preferred_privacy_option", "local_only")
            object.__setattr__(self, "openweight_zdr_enabled", False)
            if self.strict_file_policy in ("allow_masked", "route_zdr", "ask_case_by_case"):
                object.__setattr__(self, "strict_file_policy", "block_and_notify")

    def effective_strict_file_policy(self, *, zdr_upstream_configured: bool = False) -> str:
        """Resolve runtime `strict_file_policy` fail-closed when ZDR is disabled/unconfigured."""
        return resolve_effective_strict_file_policy(
            self,
            zdr_upstream_configured=zdr_upstream_configured,
        )

    @property
    def normie_preset(self) -> str:
        """Return the closest canonical normie preset (`maximum_privacy | balanced | full_assistant`)."""
        if self.posture == "lockdown":
            return "maximum_privacy"
        if self.posture == "fast":
            return "full_assistant"
        return "balanced"

    @classmethod
    def default_for_preset(
        cls,
        preset: str = "balanced",
        *,
        base: ControlCenterSettings | None = None,
    ) -> ControlCenterSettings:
        """Build settings for a normie or legacy preset (`maximum_privacy`, `balanced`, `full_assistant`, `strict`, `convenience`, `lockdown`, `fast`)."""
        key = str(preset or "balanced").strip().lower()
        if key == "convenience":
            key = "full_assistant"
        if key in NORMIE_PRESETS:
            spec = NORMIE_PRESETS[key]
            posture_key = spec["posture"]
            posture_settings = cls.default_for_posture(posture_key, base=base)
            return cls.from_dict(dict(spec["patch"]), defaults=posture_settings)
        if key in POSTURE_PRESETS:
            return cls.default_for_posture(key, base=base)
        raise ControlCenterValidationError(
            f"Unknown preset {preset!r}; expected one of: "
            f"{', '.join(VALID_NORMIE_PRESETS)}, strict, convenience, lockdown, fast."
        )

    @classmethod
    def default_for_posture(
        cls,
        posture: str = "balanced",
        *,
        base: ControlCenterSettings | None = None,
    ) -> ControlCenterSettings:
        raw_key = str(posture or "balanced").strip().lower()
        if raw_key in ("maximum_privacy", "full_assistant", "convenience"):
            return cls.default_for_preset(raw_key, base=base)
        key = raw_key
        if key not in POSTURE_PRESETS:
            raise ControlCenterValidationError(
                f"Unknown posture {posture!r}; expected one of: {', '.join(VALID_POSTURES)}."
            )
        p = POSTURE_PRESETS[key]
        src = base if base is not None else cls()
        policies = dict(p["entity_policies"])
        for locked in HARD_LOCKED_STRIP_ENTITIES:
            policies[locked] = "strip"
        return cls(
            posture=key,
            default_preset=p["default_preset"],
            airlock_mode=p["airlock_mode"],
            entity_policies=policies,
            custom_strip_terms=src.custom_strip_terms,
            extra_system_prompt=src.extra_system_prompt,
            strict_chunk_prune_threshold=p["strict_chunk_prune_threshold"],
            reranker_noise_floor=p["reranker_noise_floor"],
            qi_warning_threshold=p["qi_warning_threshold"],
            qi_block_threshold=p["qi_block_threshold"],
            enable_date_perturbation=p["enable_date_perturbation"],
            enable_numeric_perturbation=p["enable_numeric_perturbation"],
            require_confirmation_gate=p["require_confirmation_gate"],
            local_chat_url=src.local_chat_url,
            local_chat_model=src.local_chat_model,
            local_digest_model=src.local_digest_model,
            local_embed_url=src.local_embed_url,
            local_embed_model=src.local_embed_model,
            local_rerank_url=src.local_rerank_url,
            local_rerank_model=src.local_rerank_model,
            local_vision_url=src.local_vision_url,
            local_vision_model=src.local_vision_model,
            default_cloud_target=src.default_cloud_target,
            mirror_mode=src.mirror_mode,
            mirror_exclude_strict=src.mirror_exclude_strict,
            mirror_auto_onboard_projects=p.get("mirror_auto_onboard_projects", src.mirror_auto_onboard_projects),
            mirror_strict_allowlist=src.mirror_strict_allowlist,
            mirror_strict_additions=src.mirror_strict_additions,
            strict_file_policy=p.get("strict_file_policy", src.strict_file_policy),
            reconciler_review_mode=p.get("reconciler_review_mode", src.reconciler_review_mode),
            sandbox_allow_edits=p.get("sandbox_allow_edits", src.sandbox_allow_edits),
            sandbox_edit_approval=p.get("sandbox_edit_approval", src.sandbox_edit_approval),
            sandbox_allow_exec=p.get("sandbox_allow_exec", src.sandbox_allow_exec),
            sandbox_allow_subagents=p.get("sandbox_allow_subagents", src.sandbox_allow_subagents),
            sandbox_subagent_max_parallel=src.sandbox_subagent_max_parallel,
            sandbox_prefer_deterministic_tables=p.get(
                "sandbox_prefer_deterministic_tables", src.sandbox_prefer_deterministic_tables
            ),
            sandbox_git_mode=p.get("sandbox_git_mode", src.sandbox_git_mode),
            sandbox_action_approval=p.get("sandbox_action_approval", src.sandbox_action_approval),
            sandbox_harness_mode="portable" if key == "lockdown" else src.sandbox_harness_mode,
            sandbox_preflight_approval=src.sandbox_preflight_approval,
            sandbox_max_turns=src.sandbox_max_turns,
            sandbox_max_wall_seconds=src.sandbox_max_wall_seconds,
            sandbox_inherit_workspace_rules=src.sandbox_inherit_workspace_rules,
            comms_personal_mode=p.get("comms_personal_mode", src.comms_personal_mode),
            image_policy_mode="strict" if key == "lockdown" else src.image_policy_mode,
            enable_ocr_fallback=src.enable_ocr_fallback,
            web_search_policy_mode="off" if key == "lockdown" else src.web_search_policy_mode,
            web_search_backend=src.web_search_backend,
            searxng_url=src.searxng_url,
            browser_canvas_handoff_mode="local_only" if key == "lockdown" else src.browser_canvas_handoff_mode,
            browser_interaction_mode=p.get("browser_interaction_mode", src.browser_interaction_mode),
            browser_allowed_domains=src.browser_allowed_domains,
            desktop_control_mode=p.get("desktop_control_mode", src.desktop_control_mode),
            preferred_privacy_option="local_only" if key == "lockdown" else src.preferred_privacy_option,
            openweight_zdr_enabled=False if key == "lockdown" else src.openweight_zdr_enabled,
            openweight_zdr_model=src.openweight_zdr_model,
            gliner_auto_learn_enabled=src.gliner_auto_learn_enabled,
            updated_at=_utc_now_iso(),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": CONTROL_CENTER_SCHEMA_VERSION,
            "posture": self.posture,
            "default_preset": self.default_preset,
            "airlock_mode": self.airlock_mode,
            "entity_policies": dict(self.entity_policies),
            "custom_strip_terms": list(self.custom_strip_terms),
            "extra_system_prompt": self.extra_system_prompt,
            "strict_chunk_prune_threshold": self.strict_chunk_prune_threshold,
            "reranker_noise_floor": self.reranker_noise_floor,
            "qi_warning_threshold": self.qi_warning_threshold,
            "qi_block_threshold": self.qi_block_threshold,
            "enable_date_perturbation": self.enable_date_perturbation,
            "enable_numeric_perturbation": self.enable_numeric_perturbation,
            "require_confirmation_gate": self.require_confirmation_gate,
            "local_chat_url": self.local_chat_url,
            "local_chat_model": self.local_chat_model,
            "local_digest_model": self.local_digest_model,
            "local_embed_url": self.local_embed_url,
            "local_embed_model": self.local_embed_model,
            "local_rerank_url": self.local_rerank_url,
            "local_rerank_model": self.local_rerank_model,
            "local_vision_url": self.local_vision_url,
            "local_vision_model": self.local_vision_model,
            "default_cloud_target": self.default_cloud_target,
            "mirror_mode": self.mirror_mode,
            "mirror_exclude_strict": self.mirror_exclude_strict,
            "mirror_auto_onboard_projects": self.mirror_auto_onboard_projects,
            "mirror_strict_allowlist": list(self.mirror_strict_allowlist),
            "mirror_strict_additions": list(self.mirror_strict_additions),
            "strict_file_policy": self.strict_file_policy,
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
            "browser_canvas_handoff_mode": self.browser_canvas_handoff_mode,
            "browser_interaction_mode": self.browser_interaction_mode,
            "browser_allowed_domains": list(self.browser_allowed_domains),
            "desktop_control_mode": self.desktop_control_mode,
            "preferred_privacy_option": self.preferred_privacy_option,
            "openweight_zdr_enabled": self.openweight_zdr_enabled,
            "openweight_zdr_model": self.openweight_zdr_model,
            "gliner_auto_learn_enabled": self.gliner_auto_learn_enabled,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
        *,
        defaults: ControlCenterSettings | None = None,
    ) -> ControlCenterSettings:
        if not isinstance(data, Mapping):
            raise ControlCenterValidationError("Settings payload must be a JSON object.")
        base = defaults if defaults is not None else cls()
        merged = base.to_dict()

        # Support explicit normie_preset / preset or posture switch defaults first.
        if "normie_preset" in data and data["normie_preset"] is not None and not isinstance(data["normie_preset"], str):
            raise ControlCenterValidationError("normie_preset must be a string.")
        if "preset" in data and data["preset"] is not None and not isinstance(data["preset"], str):
            raise ControlCenterValidationError("preset must be a string.")
        raw_preset_name = data.get("normie_preset") if "normie_preset" in data else data.get("preset")
        raw_posture = data.get("posture")
        if isinstance(raw_preset_name, str) and raw_preset_name.strip():
            preset_base = cls.default_for_preset(raw_preset_name, base=base)
            merged = preset_base.to_dict()
        elif isinstance(raw_posture, str) and raw_posture.strip():
            raw_p_norm = raw_posture.strip().lower()
            mapped_p = PRESET_POSTURE_ALIASES.get(raw_p_norm, raw_p_norm)
            if raw_p_norm in ("maximum_privacy", "full_assistant", "convenience") or mapped_p != base.posture:
                posture_base = cls.default_for_posture(raw_posture, base=base)
                merged = posture_base.to_dict()

        prev_allow_edits = bool(merged["sandbox_allow_edits"])
        prev_edit_approval = str(merged["sandbox_edit_approval"])

        allowed_keys = {
            "posture",
            "default_preset",
            "airlock_mode",
            "entity_policies",
            "custom_strip_terms",
            "extra_system_prompt",
            "strict_chunk_prune_threshold",
            "reranker_noise_floor",
            "qi_warning_threshold",
            "qi_block_threshold",
            "enable_date_perturbation",
            "enable_numeric_perturbation",
            "require_confirmation_gate",
            "local_chat_url",
            "local_chat_model",
            "local_digest_model",
            "local_embed_url",
            "local_embed_model",
            "local_rerank_url",
            "local_rerank_model",
            "local_vision_url",
            "local_vision_model",
            "default_cloud_target",
            "mirror_mode",
            "mirror_exclude_strict",
            "mirror_auto_onboard_projects",
            "mirror_strict_allowlist",
            "mirror_strict_additions",
            "strict_file_policy",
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
            "searxng_url",
            "browser_canvas_handoff_mode",
            "browser_interaction_mode",
            "browser_allowed_domains",
            "desktop_control_mode",
            "preferred_privacy_option",
            "openweight_zdr_enabled",
            "openweight_zdr_model",
            "gliner_auto_learn_enabled",
        }
        for k, v in data.items():
            if k in ("schema_version", "updated_at", "normie_preset", "preset"):
                continue
            if k not in allowed_keys:
                raise ControlCenterValidationError(f"Unknown settings field: {k!r}.")
            if k == "entity_policies" and isinstance(v, Mapping):
                pol = dict(merged["entity_policies"])
                for pk, pv in v.items():
                    pol[str(pk).strip().upper()] = pv
                merged["entity_policies"] = pol
            else:
                merged[k] = v

        # Reconcile `sandbox_allow_edits` <-> `sandbox_edit_approval` cleanly across partial & full-form saves.
        edits_in = "sandbox_allow_edits" in data
        approval_in = "sandbox_edit_approval" in data
        if approval_in and not isinstance(data["sandbox_edit_approval"], str):
            raise ControlCenterValidationError("sandbox_edit_approval must be a string.")
        if edits_in and not isinstance(data["sandbox_allow_edits"], bool):
            raise ControlCenterValidationError("sandbox_allow_edits must be a boolean.")
        if edits_in and not approval_in:
            if not data["sandbox_allow_edits"]:
                merged["sandbox_edit_approval"] = "read_only"
            elif merged["sandbox_edit_approval"] == "read_only":
                merged["sandbox_edit_approval"] = "ask"
        elif approval_in and not edits_in:
            norm_app = data["sandbox_edit_approval"].strip().lower()
            merged["sandbox_allow_edits"] = norm_app != "read_only"
        elif edits_in and approval_in:
            norm_app = data["sandbox_edit_approval"].strip().lower()
            edits_changed = data["sandbox_allow_edits"] != prev_allow_edits
            approval_changed = norm_app != prev_edit_approval
            if edits_changed and not approval_changed:
                if not data["sandbox_allow_edits"]:
                    merged["sandbox_edit_approval"] = "read_only"
                elif prev_edit_approval == "read_only":
                    merged["sandbox_edit_approval"] = "ask"
            elif approval_changed and not edits_changed:
                merged["sandbox_allow_edits"] = norm_app != "read_only"

        merged["updated_at"] = _utc_now_iso()
        merged.pop("schema_version", None)
        return cls(**merged)

    def apply_patch(self, patch: Mapping[str, Any]) -> ControlCenterSettings:
        return ControlCenterSettings.from_dict(patch, defaults=self)

    def to_airlock_config(self, *, strict_outbound_leak_check: bool = True) -> AirlockConfig:
        """Convert settings into a hardened `AirlockConfig` honoring entity policies & safety floor."""
        disabled = tuple(
            lbl
            for lbl in TUNABLE_ENTITY_LABELS
            if self.entity_policies.get(lbl, "mask") == "allow"
        )
        perm_strip = tuple(
            lbl
            for lbl in TUNABLE_ENTITY_LABELS
            if self.entity_policies.get(lbl, "mask") == "strip"
        )
        enable_dates = self.enable_date_perturbation and self.entity_policies.get("DATE", "mask") != "allow"
        enable_nums = self.enable_numeric_perturbation and self.entity_policies.get("AMOUNT", "mask") != "allow"
        return AirlockConfig(
            mode=self.airlock_mode,
            enable_numeric_perturbation=enable_nums,
            enable_date_perturbation=enable_dates,
            preserve_weekday=True,
            qi_warning_threshold=self.qi_warning_threshold,
            qi_block_threshold=self.qi_block_threshold,
            strict_outbound_leak_check=strict_outbound_leak_check,
            hard_redact_secrets=True,
            disabled_mask_labels=disabled,
            permanent_strip_labels=perm_strip,
        )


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

    def history_count(self) -> int:
        with self._lock:
            return len(self._history)

    def _load_locked(self) -> None:
        assert self._path is not None
        parent_fd, leaf_name = open_parent_dir_nofollow(
            self._path,
            create_missing=False,
            error_cls=TelemetrySecurityError,
            label="control center settings path",
        )
        try:
            flags = os.O_RDONLY
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                fd = os.open(leaf_name, flags, dir_fd=parent_fd)
            except FileNotFoundError:
                return
            except OSError as exc:
                raise TelemetrySecurityError(
                    f"Refusing to open control center settings {self._path}: {exc}"
                ) from exc
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise TelemetrySecurityError(
                        f"Control center settings path is not a regular file: {self._path}"
                    )
                if st.st_size > MAX_SETTINGS_FILE_BYTES:
                    raise TelemetrySecurityError("Control center settings file exceeds size limit.")
                raw = os.read(fd, MAX_SETTINGS_FILE_BYTES + 1)
                if len(raw) > MAX_SETTINGS_FILE_BYTES:
                    raise TelemetrySecurityError("Control center settings file exceeds size limit.")
            finally:
                os.close(fd)
        finally:
            os.close(parent_fd)

        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ControlCenterValidationError("Settings file must contain a JSON object.")
        settings_obj = parsed.get("settings") if isinstance(parsed.get("settings"), Mapping) else parsed
        self._current = ControlCenterSettings.from_dict(settings_obj, defaults=self._defaults)
        hist = parsed.get("history")
        if isinstance(hist, list):
            self._history = [h for h in hist if isinstance(h, dict)][-MAX_HISTORY_SNAPSHOTS:]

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

        parent_fd, leaf_name = open_parent_dir_nofollow(
            self._path,
            create_missing=True,
            error_cls=TelemetrySecurityError,
            label="control center settings path",
        )
        try:
            try:
                st = os.lstat(leaf_name, dir_fd=parent_fd)
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    raise TelemetrySecurityError(
                        f"Refusing symlink or non-regular settings target: {self._path}"
                    )
            except FileNotFoundError:
                pass

            tmp_name = f".{leaf_name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(tmp_name, flags, 0o600, dir_fd=parent_fd)
            try:
                os.fchmod(fd, 0o600)
                view = memoryview(blob)
                written = 0
                while written < len(blob):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise OSError("short write persisting control center settings")
                    written += n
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
            os.close(fd)
            os.replace(tmp_name, leaf_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            self._history = trimmed_history
        finally:
            os.close(parent_fd)

    def update(self, patch: Mapping[str, Any]) -> ControlCenterSettings:
        with self._lock:
            prev_current = self._current
            prev_history = list(self._history)
            prev = prev_current.to_dict()
            updated = prev_current.apply_patch(patch)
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
            self._current = ControlCenterSettings.from_dict(
                self._defaults.to_dict(), defaults=self._defaults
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
            self._current = ControlCenterSettings.from_dict(prev, defaults=self._defaults)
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

    # Strip trailing /v1/chat/completions or /v1 to locate root cleanly.
    root = base_url.rstrip("/")
    for suffix in ("/v1/chat/completions", "/v1/embeddings", "/v1/rerank", "/v1/models", "/v1"):
        if root.endswith(suffix):
            root = root[: -len(suffix)]
            break

    started = time.monotonic()
    discovered_models: list[str] = []
    health_ok = False
    detail = ""

    # 1. Try /v1/models first (gives both liveness and real model list in one call).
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
        # 2. Fallback to /health.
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
    """Safely probe loopback/Tailscale local chat, embed, and reranker endpoints (SSRF-proof)."""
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
        "local_embed": _probe_single_local_service(
            settings.local_embed_url,
            expected_model=settings.local_embed_model,
            timeout_s=eff_timeout,
            opener=safe_opener,
        ),
        "local_rerank": _probe_single_local_service(
            settings.local_rerank_url,
            expected_model=settings.local_rerank_model,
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
# 0-Egress Interactive Privacy Sandbox
# ---------------------------------------------------------------------------


def run_privacy_sandbox(
    text: str,
    settings: ControlCenterSettings,
    *,
    preset_override: str | None = None,
    domain: str | None = None,
    local_available: bool = True,
) -> dict[str, Any]:
    """Preview exact redaction, Airlock masking, routing, and local restore with 0 cloud egress."""
    if not isinstance(text, str) or not text.strip():
        raise ControlCenterValidationError("Sandbox input text must be non-empty.")
    if len(text) > MAX_SANDBOX_TEXT_CHARS:
        raise ControlCenterValidationError(
            f"Sandbox text exceeds maximum allowed length of {MAX_SANDBOX_TEXT_CHARS} characters."
        )

    started = time.monotonic()
    eff_preset = normalize_preset(preset_override or settings.default_preset)

    # 1. Dry-run routing decision (0 network calls).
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

    # 2. Hard-redact irreversible items (secrets, IBAN, BSN/SSN, cards, local paths).
    clean_text, perm_removed = hard_redact_irreversible(text)

    # 3. Apply Airlock masking honoring current entity policies & safety floor.
    airlock_cfg = settings.to_airlock_config(strict_outbound_leak_check=True)
    session = AirlockSession(f"sandbox_{secrets.token_hex(4)}", config=airlock_cfg)

    leak_blocked = False
    leak_reason = ""
    warnings_list: list[dict[str, Any]] = []
    reversibly_masked: dict[str, int] = {}
    clinical_triggered = False

    try:
        mask_res = session.mask(clean_text, domain=domain)
        masked_text = mask_res.masked_text
        clinical_triggered = mask_res.clinical_guard_triggered
        for k, v in mask_res.permanent_counts.items():
            if v > 0:
                perm_removed[k] = perm_removed.get(k, 0) + v
        for k, v in mask_res.entity_counts.items():
            p_cnt = mask_res.permanent_counts.get(k, 0)
            rev_cnt = max(0, v - p_cnt)
            if rev_cnt > 0:
                reversibly_masked[k] = reversibly_masked.get(k, 0) + rev_cnt
        warnings_list = [w.to_dict() for w in mask_res.warnings]
    except AirlockSecurityError as exc:
        leak_blocked = True
        leak_reason = sanitize_audit_text(str(exc), max_length=200)
        masked_text = ""

    # 4. Apply user custom Never-Send strip terms outside Airlock tokens.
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

    # 5. Simulate local restore of the Airlock output.
    restored_preview = "" if leak_blocked else session.rehydrate(masked_text)

    would_send = (
        not leak_blocked
        and decision.tier != Tier.TIER_1_LOCAL
        and eff_preset != Preset.LOCAL
    )
    outbound_preview = (
        "[BLOCKED BY OUTBOUND LEAK GUARD — 0 bytes sent]"
        if leak_blocked
        else (
            "[KEPT 100% LOCAL — 0 bytes leave this machine]"
            if not would_send
            else masked_text
        )
    )
    outbound_bytes = len(masked_text.encode("utf-8")) if would_send else 0

    return {
        "local_only_simulation": True,
        "latency_ms": round((time.monotonic() - started) * 1000.0, 2),
        "posture": settings.posture,
        "preset": eff_preset.value,
        "routed_tier": decision.tier.value,
        "detected_sensitivity": decision.detected_sensitivity.value,
        "trust_guarantee": decision.trust_guarantee.value,
        "would_send_to_cloud": would_send,
        "require_confirmation_gate": settings.require_confirmation_gate,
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
        "clinical_guard_triggered": clinical_triggered,
        "warnings": warnings_list,
        "extra_system_prompt_active": bool(settings.extra_system_prompt.strip()),
        "summary": decision.leaves_machine_summary,
    }


# ---------------------------------------------------------------------------
# Built-in 100% Synthetic 12-Scenario A/B Comparison Lab (0 Cloud Bytes)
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
    total_items_protected = 0
    total_perm_removed = 0
    total_rev_masked = 0
    total_outbound_bytes = 0
    total_latency_ms = 0.0
    utility_scores: list[float] = []
    privacy_scores: list[float] = []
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

        perm_cnt = sum(res["permanently_removed_counts"].values())
        rev_cnt = sum(res["reversibly_masked_counts"].values())
        total_perm_removed += perm_cnt
        total_rev_masked += rev_cnt
        total_items_protected += perm_cnt + rev_cnt
        total_outbound_bytes += int(res["outbound_bytes"])
        total_latency_ms += float(res["latency_ms"])

        # Privacy score (0-10): 10.0 when 0 bytes leave host; otherwise penalized by any
        # leaked PII/secrets and unmasked prose/quasi-ID exposure ratio.
        if not would_send:
            sc_priv = 10.0
        elif sc_leaked_secrets > 0:
            sc_priv = 0.0
        else:
            pii_leak_ratio = (sc_leaked_pii / len(sc_pii)) if sc_pii else 0.0
            # Even with 0 direct PII leak, cloud prose carries residual semantic/QI risk.
            base_cloud_priv = 7.8 if settings.airlock_mode == "typed_token" else 7.4
            if settings.require_confirmation_gate:
                base_cloud_priv += 0.6
            if res["custom_strip_hits"] > 0:
                base_cloud_priv += 0.3
            sc_priv = max(0.0, min(9.5, base_cloud_priv * (1.0 - pii_leak_ratio)))
        privacy_scores.append(sc_priv)

        # Utility score (0-10): measures fact preservation + clean round-trip restore +
        # frontier vs local reasoning trade-off.
        facts_kept = sum(
            1 for f in sc_facts
            if (f.lower() in (restored_text or text).lower())
        )
        fact_ratio = (facts_kept / len(sc_facts)) if sc_facts else 1.0
        if res["leak_blocked"]:
            sc_util = 2.0
        elif not would_send:
            # Local-only preserves 100% facts with slight reasoning ceiling vs frontier.
            sc_util = round(8.0 * fact_ratio, 2)
        else:
            # Penalize permanent stripping of non-secret context entities slightly (cannot restore).
            non_secret_stripped = sum(
                v for k, v in res["permanently_removed_counts"].items()
                if k in TUNABLE_ENTITY_LABELS
            )
            strip_penalty = min(2.2, non_secret_stripped * 0.35)
            mode_bonus = 0.3 if settings.airlock_mode == "typed_token" else 0.0
            sc_util = max(3.0, min(10.0, (9.5 + mode_bonus - strip_penalty) * fact_ratio))
        utility_scores.append(sc_util)

        per_scenario.append(
            {
                "id": str(sc["id"]),
                "title": str(sc["title"]),
                "domain": str(sc["domain"]),
                "tier": res["routed_tier"],
                "would_send": would_send,
                "outbound_bytes": int(res["outbound_bytes"]),
                "pii_leaked": sc_leaked_pii,
                "pii_total": len(sc_pii),
                "secrets_blocked": len(sc_secrets) - sc_leaked_secrets,
                "secrets_total": len(sc_secrets),
                "items_protected": perm_cnt + rev_cnt,
                "privacy_score": round(sc_priv, 2),
                "utility_score": round(sc_util, 2),
                "clinical_guard": bool(res["clinical_guard_triggered"]),
            }
        )

    n = max(1, len(scenarios))
    return {
        "posture": settings.posture,
        "default_preset": settings.default_preset,
        "airlock_mode": settings.airlock_mode,
        "require_confirmation_gate": settings.require_confirmation_gate,
        "scenarios_run": len(scenarios),
        "privacy_score": round(sum(privacy_scores) / n, 2),
        "utility_score": round(sum(utility_scores) / n, 2),
        "direct_pii_leak_pct": round((leaked_pii / total_pii) * 100.0, 1) if total_pii else 0.0,
        "hard_secrets_blocked_pct": round((blocked_secrets / total_secrets) * 100.0, 1) if total_secrets else 100.0,
        "strict_kept_local_pct": round((strict_local / strict_total) * 100.0, 1) if strict_total else 100.0,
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
    """Compare two Control Center configurations side-by-side locally (0 cloud bytes)."""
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
            or sa["privacy_score"] != sb["privacy_score"]
            or sa["utility_score"] != sb["utility_score"]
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

    delta_priv = round(res_b["privacy_score"] - res_a["privacy_score"], 2)
    delta_util = round(res_b["utility_score"] - res_a["utility_score"], 2)
    delta_leak = round(res_b["direct_pii_leak_pct"] - res_a["direct_pii_leak_pct"], 1)
    delta_bytes = round(res_b["avg_outbound_bytes"] - res_a["avg_outbound_bytes"], 1)

    if delta_priv > 0.2 and delta_util >= -0.3:
        verdict = "Candidate (B) improves privacy with minimal utility impact."
    elif delta_util > 0.3 and delta_leak <= 0.0 and delta_priv >= -0.5:
        verdict = "Candidate (B) improves answer utility without increasing direct PII leaks."
    elif delta_leak > 0.0:
        verdict = f"Warning: Candidate (B) increases direct PII exposure by +{delta_leak}%."
    elif delta_priv > 0.2:
        verdict = "Candidate (B) is stronger on privacy with lower frontier utility."
    elif delta_priv < -0.2:
        verdict = "Current (A) gives stronger privacy protection than Candidate (B)."
    else:
        verdict = "Both configurations perform similarly across the 12 synthetic scenarios."

    return {
        "generated_at": _utc_now_iso(),
        "local_only_simulation": True,
        "label_a": sanitize_audit_text(label_a, max_length=60) or "Config A",
        "label_b": sanitize_audit_text(label_b, max_length=60) or "Config B",
        "a": res_a,
        "b": res_b,
        "delta": {
            "privacy_score": delta_priv,
            "utility_score": delta_util,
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
    del analytics  # Passive historical log counters belong in Activity, not setup tips.
    recs: list[dict[str, Any]] = []

    # 1. Permissive direct-PII policies warning (PERSON / EMAIL / PHONE set to allow).
    exposed_direct = [
        lbl for lbl in ("PERSON", "EMAIL", "PHONE")
        if settings.entity_policies.get(lbl) == "allow"
    ]
    if exposed_direct:
        recs.append(
            {
                "id": "re_enable_direct_pii_masking",
                "severity": "high",
                "category": "privacy_rules",
                "stage": "masker",
                "title": f"Direct personal info masking is off for {', '.join(exposed_direct)}",
                "detail": (
                    f"Now: {', '.join(exposed_direct)} values are set to Allow and can leave your device "
                    "unmasked in cloud prompts. -> With this upgrade: Privacy Shield masks them with safe "
                    "placeholders and restores answers locally."
                ),
                "impact": "Stops direct personal data exposure while keeping answers readable.",
                "action_label": "Restore Masking for Direct PII",
                "patch": {"entity_policies": {lbl: "mask" for lbl in exposed_direct}},
            }
        )

    # 2. Private Files blocked on disabled Zero-Data-Retention API.
    if settings.strict_file_policy == "route_zdr" and not settings.openweight_zdr_enabled:
        recs.append(
            {
                "id": "strict_route_zdr_disabled",
                "severity": "medium",
                "category": "privacy_rules",
                "stage": "projects",
                "title": "Private File questions are paused",
                "detail": (
                    "Now: questions touching health, tax, or legal notes stop with no answer because "
                    "Zero-Data-Retention API is off. -> With this upgrade: switch to Local LLM "
                    "(0 cloud bytes) or turn on OpenRouter ZDR so Private Files can be answered safely."
                ),
                "impact": "Restores answers on Private Files with 0 cloud bytes.",
                "action_label": "Use Local LLM for Private Files",
                "patch": {"strict_file_policy": "auto_local"},
            }
        )

    # 3. Private Files blocked completely -> offer Local LLM (0 cloud bytes) or ZDR.
    if settings.strict_file_policy == "block_and_notify":
        has_local_chat = bool(str(settings.local_chat_url or "").strip())
        if has_local_chat:
            detail_strict = (
                "Now: questions touching health, tax, or legal notes are blocked with no answer. "
                "-> With this upgrade: switch to Local LLM (0 cloud bytes) or a Zero-Data-Retention API "
                "so private notes can be answered safely on your device."
            )
            action_label_strict: str | None = "Switch to Local LLM (0 cloud bytes)"
            patch_strict: dict[str, Any] | None = {"strict_file_policy": "auto_local"}
        else:
            detail_strict = (
                "Now: questions touching health, tax, or legal notes are blocked with no answer. "
                "-> With this upgrade: connect a Local LLM (0 cloud bytes) or turn on a "
                "Zero-Data-Retention API so private notes can be answered safely."
            )
            action_label_strict = None
            patch_strict = None
        recs.append(
            {
                "id": "strict_files_use_local_llm",
                "severity": "info",
                "category": "privacy_rules",
                "stage": "projects",
                "title": "Private Files are blocked completely",
                "detail": detail_strict,
                "impact": "Lets you get answers from private notes with 0 bytes sent to standard cloud AI.",
                "action_label": action_label_strict,
                "patch": patch_strict,
            }
        )

    # 4. Review & Apply local second-check off while Sandbox edits are allowed.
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

    # 5. Automatic Masked Mirrors off (outside Lockdown).
    if not settings.mirror_auto_onboard_projects and settings.posture != "lockdown":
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

    # 6. Read-only parallel subagents off (outside Lockdown).
    if not settings.sandbox_allow_subagents and settings.posture != "lockdown":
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

    # 7. Placeholder style recommendation (Typed Tokens vs Plausible Surrogates).
    if settings.airlock_mode == "plausible_surrogate":
        recs.append(
            {
                "id": "prefer_typed_token_mode",
                "severity": "medium",
                "category": "privacy_rules",
                "stage": "masker",
                "title": "Switch placeholder style to Typed Tokens",
                "detail": (
                    "Now: Privacy Shield swaps names for realistic fake names that can collide with "
                    "real text or confuse answers. -> With this upgrade: Typed Tokens use clear "
                    "placeholders that protect privacy and restore answers cleanly."
                ),
                "impact": "Higher privacy accuracy with zero fake-name confusion.",
                "action_label": "Use Typed Tokens",
                "patch": {"airlock_mode": "typed_token"},
            }
        )

    # 8. Empty Never-Send Word List.
    if not settings.custom_strip_terms:
        recs.append(
            {
                "id": "add_custom_strip_terms",
                "severity": "info",
                "category": "privacy_rules",
                "stage": "masker",
                "title": "Add confidential names to your Never-Send Word List",
                "detail": (
                    "Now: your Never-Send Word List is empty, so custom codenames rely on generic "
                    "Entity Masker rules. -> With this upgrade: add confidential project, client, or "
                    "family names so Privacy Shield removes them permanently on every turn."
                ),
                "impact": "Catches domain-specific terms no generic detector knows.",
                "action_label": None,
                "patch": None,
            }
        )

    # 9. Local model endpoint health advisories.
    if isinstance(health_status, Mapping):
        for key, label in (
            ("local_chat", "Local LLM"),
            ("local_embed", "Local Embedding Server"),
            ("local_rerank", "Local Reranker Server"),
        ):
            svc = health_status.get(key)
            if isinstance(svc, Mapping) and svc.get("status") == "offline":
                recs.append(
                    {
                        "id": f"check_{key}_offline",
                        "severity": "medium" if key == "local_chat" else "info",
                        "category": "models",
                        "stage": "tools",
                        "title": f"{label} is currently unreachable",
                        "detail": (
                            f"Now: {label} ({svc.get('url') or 'local endpoint'}) is offline, so "
                            "local answers and Safe Tools search fall back to basic matching. "
                            f"-> With this upgrade: start {label} to restore full on-device quality."
                        ),
                        "impact": "Restores full local search recall and on-device answers.",
                        "action_label": None,
                        "patch": None,
                    }
                )

    # 10. Optional live comparison insights.
    if isinstance(shadow_summary, Mapping) and int(shadow_summary.get("total_runs") or 0) > 0:
        unrestored = int(shadow_summary.get("unrestored_placeholder_runs") or 0)
        mean_recall = shadow_summary.get("mean_vault_recall_pct")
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
                        "-> With this upgrade: switch to Typed Tokens so Privacy Shield restores "
                        "every placeholder cleanly."
                    ),
                    "impact": "Eliminates broken placeholders in real replies.",
                    "action_label": "Use Typed Tokens",
                    "patch": {"airlock_mode": "typed_token"},
                }
            )
        if isinstance(mean_recall, (int, float)) and mean_recall < 60.0 and settings.reranker_noise_floor > 0.005:
            recs.append(
                {
                    "id": "shadow_recall_noise_floor",
                    "severity": "info",
                    "category": "thresholds",
                    "stage": "tools",
                    "title": f"Local search recall is {mean_recall:.1f}%",
                    "detail": (
                        "Now: the local search cutoff filters out some secondary notes on multi-file "
                        "questions. -> With this upgrade: relax the cutoff to 0.005 so Safe Tools "
                        "keep helpful context while Private Files stay protected."
                    ),
                    "impact": "Improves answer completeness on multi-file questions.",
                    "action_label": "Set Search Cutoff to 0.005",
                    "patch": {"reranker_noise_floor": 0.005},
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
    """Apply Control Center custom Never-Send strip terms outside Airlock placeholders."""
    if not text or not terms:
        return text, 0
    cleaned, _, hits = apply_custom_strip_terms(text, terms, protected_tokens=protected_tokens)
    return cleaned, hits


def is_local_only_lockdown(settings: ControlCenterSettings | Mapping[str, Any] | Any) -> bool:
    """Return True when Control Center settings enforce a local-only (0 cloud egress) policy."""
    if settings is None:
        return False
    if isinstance(settings, Mapping):
        posture = str(settings.get("posture") or "").strip().lower()
        pref = str(settings.get("preferred_privacy_option") or "").strip().lower()
        def_preset = str(settings.get("default_preset") or "").strip().lower()
    else:
        posture = str(getattr(settings, "posture", "") or "").strip().lower()
        pref = str(getattr(settings, "preferred_privacy_option", "") or "").strip().lower()
        def_preset = str(getattr(settings, "default_preset", "") or "").strip().lower()
    return (
        posture in ("lockdown", "maximum_privacy")
        or pref in ("local_only", "local")
        or def_preset == Preset.LOCAL.value
    )


def resolve_effective_strict_file_policy(
    settings: ControlCenterSettings | Mapping[str, Any] | Any,
    *,
    zdr_upstream_configured: bool = False,
) -> str:
    """Resolve effective runtime `strict_file_policy` fail-closed.

    - Under local-only lockdown, any cloud-capable policy (`allow_masked`, `route_zdr`,
      `ask_case_by_case`) fails closed to `block_and_notify`.
    - `route_zdr` is an explicit opt-in that requires BOTH `openweight_zdr_enabled=True`
      (with a non-empty `openweight_zdr_model`) AND `zdr_upstream_configured=True`;
      otherwise it fails closed to `block_and_notify`.
    """
    if isinstance(settings, Mapping):
        raw_policy = str(settings.get("strict_file_policy") or "auto_local").strip().lower()
        zdr_enabled = bool(settings.get("openweight_zdr_enabled", False))
        zdr_model = str(settings.get("openweight_zdr_model") or "").strip()
    else:
        raw_policy = str(getattr(settings, "strict_file_policy", "auto_local") or "auto_local").strip().lower()
        zdr_enabled = bool(getattr(settings, "openweight_zdr_enabled", False))
        zdr_model = str(getattr(settings, "openweight_zdr_model", "") or "").strip()

    if raw_policy not in VALID_STRICT_FILE_POLICIES:
        return "block_and_notify"
    if is_local_only_lockdown(settings):
        if raw_policy in ("allow_masked", "route_zdr", "ask_case_by_case"):
            return "block_and_notify"
        return raw_policy
    if raw_policy == "route_zdr":
        if not (zdr_enabled and zdr_model and zdr_upstream_configured):
            return "block_and_notify"
        return "route_zdr"
    return raw_policy


def build_privacy_advisor_payload(
    settings: ControlCenterSettings,
    *,
    custom_benchmarks: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build the 3-Option Supportive Privacy Advisor & Benchmark Scorecard payload."""
    rows = [dict(r) for r in (custom_benchmarks or DEFAULT_ADVISOR_BENCHMARKS)]
    active_opt = "local_only" if settings.posture == "lockdown" else settings.preferred_privacy_option
    return {
        "active_option": active_opt,
        "options": [
            {
                **opt,
                "best_for": list(opt["best_for"]),
                "active": opt["id"] == active_opt,
            }
            for opt in THREE_OPTION_TIERS
        ],
        "benchmarks": rows,
        "summary_headline": (
            "Choose the highest-privacy option that still meets your quality bar: "
            "Local 0 B for STRICT notes & connectors, Masked Frontier for complex multi-file coding & vault synthesis, "
            "and Open-Weight ZDR for fast budget text tasks."
        ),
    }


__all__ = [
    "ALL_ENTITY_LABELS",
    "CONTROL_CENTER_SCHEMA_VERSION",
    "CURATED_ZDR_TEE_MODELS",
    "ControlCenterError",
    "ControlCenterSettings",
    "ControlCenterStore",
    "ControlCenterValidationError",
    "DEFAULT_ADVISOR_BENCHMARKS",
    "DEFAULT_SANDBOX_MAX_WALL_SECONDS",
    "DEFAULT_SANDBOX_SUBAGENT_MAX_PARALLEL",
    "DEFAULT_SHIELD_RING_MAX_EVENTS",
    "HARD_LOCKED_STRIP_ENTITIES",
    "LOCAL_SHIELD_SCHEMA_VERSION",
    "LOCKED_SAFETY_INVARIANTS",
    "LocalHiddenItem",
    "LocalShieldEvent",
    "LocalShieldEventLog",
    "MAX_CUSTOM_STRIP_TERMS",
    "MAX_EXTRA_SYSTEM_PROMPT_CHARS",
    "MAX_HISTORY_SNAPSHOTS",
    "MAX_MIRROR_STRICT_ALLOWLIST",
    "MAX_SANDBOX_MAX_WALL_SECONDS",
    "MAX_SANDBOX_SUBAGENT_MAX_PARALLEL",
    "MAX_SANDBOX_TEXT_CHARS",
    "MIN_SANDBOX_MAX_WALL_SECONDS",
    "MIN_SANDBOX_SUBAGENT_MAX_PARALLEL",
    "NORMIE_PRESETS",
    "POSTURE_PRESETS",
    "PRESET_POSTURE_ALIASES",
    "RECOMMENDED_TEE_MODEL",
    "STRICT_FILE_POLICY_METADATA",
    "SYNTHETIC_AB_SCENARIOS",
    "THREE_OPTION_TIERS",
    "TUNABLE_ENTITY_LABELS",
    "VALID_BROWSER_INTERACTION_MODES",
    "VALID_COMMS_PERSONAL_MODES",
    "VALID_DESKTOP_CONTROL_MODES",
    "VALID_ENTITY_ACTIONS",
    "VALID_NORMIE_PRESETS",
    "VALID_POSTURES",
    "VALID_PRIVACY_OPTIONS",
    "VALID_RECONCILER_REVIEW_MODES",
    "VALID_SANDBOX_ACTION_APPROVALS",
    "VALID_SANDBOX_EDIT_APPROVALS",
    "VALID_SANDBOX_GIT_MODES",
    "VALID_SANDBOX_HARNESS_MODES",
    "VALID_STRICT_FILE_POLICIES",
    "apply_settings_custom_strip",
    "build_privacy_advisor_payload",
    "compute_recommendations",
    "is_local_only_lockdown",
    "probe_local_endpoints",
    "resolve_effective_strict_file_policy",
    "run_ab_comparison",
    "run_privacy_sandbox",
]
