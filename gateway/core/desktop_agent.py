"""Portable Accessibility-Tree + Set-of-Marks (AX+SoM) Desktop Privacy Controller.

Python 3 standard library only; zero third-party imports, zero host-specific tool
or site names, and strictly acyclic within `gateway.core`.

Security & privacy invariants:
- Fail-closed policy modes (`off` | `inspect` | `interactive_confirm`):
  - `off`: refuses every snapshot and UI action (`blocked_policy`).
  - `inspect`: allows read-only AX+SoM inspection only; blocks every mutating action.
  - `interactive_confirm`: allows safe navigation/inspection and enforces a mandatory
    confirmation gate before any irreversible submit, send, pay, delete, transfer,
    publish, approve, or secure-field action (`requires_confirmation=True`, bound
    to a deterministic SHA-256 `desktop_action_signature`).
- Local AX-tree PII masking (`mask_desktop_snapshot` via `core.airlock`):
  - Strips password/secure fields unconditionally to `[SECRET_REDACTED]`.
  - Runs `AirlockSession.mask(..., strict_outbound_leak_check=True)` over window
    titles, node titles/values/descriptions, and text outlines before any text
    can leave the machine.
  - Neutralizes prompt-injection tags and wraps output in
    `<untrusted_desktop_snapshot>...</untrusted_desktop_snapshot>`.
- Platform independence:
  - Concrete OS accessibility/input bridges plug in via `DesktopDriver`.
  - Window/input serialization plugs in via the generic `acquire_focus_lock`
    context-manager hook (`Callable[[str], AbstractContextManager[None]] | None`).
"""

from __future__ import annotations

import contextlib
import difflib
import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass, field
from typing import Any, Callable, Literal, Mapping, Protocol, Sequence, runtime_checkable

from .airlock import (
    AirlockConfig,
    AirlockSecurityError,
    AirlockSession,
    TYPED_TOKEN_RE,
)
from .contracts import (
    ContractValidationError,
    CoreGatewayError,
    clean_inline_field as _core_clean_inline_field,
    compile_word_boundary_pattern as _compile_word_boundary_pattern,
    frame_untrusted_snapshot,
    neutralize_untrusted_text as _core_neutralize_untrusted_text,
)
from .telemetry import sanitize_audit_text

# ---------------------------------------------------------------------------
# Public Type Aliases & Constants
# ---------------------------------------------------------------------------

DesktopControlMode = Literal["off", "inspect", "interactive_confirm"]
DesktopActionKind = Literal[
    "inspect",
    "click_ref",
    "double_click_ref",
    "type_ref",
    "press_key",
    "scroll",
    "focus_app",
    "done",
    "need_confirm",
]
DesktopRunStatus = Literal[
    "ok",
    "needs_confirmation",
    "blocked_policy",
    "blocked_leak",
    "max_steps",
    "error",
]
DesktopSafetyDecisionKind = Literal["allow", "needs_confirmation", "block"]
FocusLockFn = Callable[[str], contextlib.AbstractContextManager[None]]

VALID_DESKTOP_CONTROL_MODES: frozenset[str] = frozenset({
    "off",
    "inspect",
    "interactive_confirm",
})
VALID_DESKTOP_ACTION_KINDS: frozenset[str] = frozenset({
    "inspect",
    "click_ref",
    "double_click_ref",
    "type_ref",
    "press_key",
    "scroll",
    "focus_app",
    "done",
    "need_confirm",
})
MUTATING_DESKTOP_ACTION_KINDS: frozenset[str] = frozenset({
    "click_ref",
    "double_click_ref",
    "type_ref",
    "press_key",
    "scroll",
    "focus_app",
})
VALID_DESKTOP_RUN_STATUSES: frozenset[str] = frozenset({
    "ok",
    "needs_confirmation",
    "blocked_policy",
    "blocked_leak",
    "max_steps",
    "error",
})

DEFAULT_BLOCKED_DESKTOP_APPS: tuple[str, ...] = (
    "terminal",
    "iterm",
    "iterm2",
    "warp",
    "alacritty",
    "kitty",
    "keychain access",
    "bitwarden",
    "1password",
    "passwords",
    "system settings",
    "system preferences",
    "obsidian",
    "finder",
    "t3",
    "t3 code",
    "activity monitor",
    "console",
    "disk utility",
)

SENSITIVE_SYSTEM_APPS_BLOCKLIST: frozenset[str] = frozenset({
    "terminal",
    "iterm",
    "iterm2",
    "warp",
    "alacritty",
    "kitty",
    "finder",
    "bitwarden",
    "1password",
    "keychain access",
    "passwords",
    "system settings",
    "system preferences",
    "obsidian",
    "activity monitor",
    "disk utility",
    "console",
})
_SENSITIVE_SYSTEM_APP_COMPACT: frozenset[str] = frozenset(
    re.sub(r"[\s._-]+", "", name.lower()) for name in SENSITIVE_SYSTEM_APPS_BLOCKLIST
) | frozenset({
    "onepassword",
    "onepassword7",
    "onepassword8",
    "1password7",
    "1password8",
    "bitwardendesktop",
    "warpstable",
    "warppreview",
    "keychain",
})
_SENSITIVE_BUNDLE_IDS: frozenset[str] = frozenset({
    "com.apple.terminal",
    "com.googlecode.iterm2",
    "com.googlecode.iterm",
    "dev.warp.warp-stable",
    "dev.warp.warp",
    "dev.warp.warp-preview",
    "org.alacritty",
    "io.alacritty",
    "net.kovidgoyal.kitty",
    "com.apple.finder",
    "com.bitwarden.desktop",
    "com.1password.1password",
    "com.1password.mac",
    "com.1password.browser-helper",
    "com.agilebits.onepassword7",
    "com.agilebits.onepassword8",
    "com.agilebits.onepassword-osx",
    "com.apple.keychainaccess",
    "com.apple.passwords",
    "com.apple.systempreferences",
    "com.apple.systemsettings",
    "md.obsidian",
    "com.apple.activitymonitor",
    "com.apple.diskutility",
    "com.apple.console",
})
_SENSITIVE_LEADING_TOKENS: frozenset[str] = frozenset({
    "1password",
    "onepassword",
    "bitwarden",
    "iterm2",
    "alacritty",
    "obsidian",
})
_SENSITIVE_BUNDLE_PART_SUBSTRINGS: tuple[str, ...] = (
    "1password",
    "onepassword",
    "bitwarden",
    "keychainaccess",
    "systemsettings",
    "systempreferences",
    "activitymonitor",
    "diskutility",
    "iterm",
    "alacritty",
    "obsidian",
)
_FORBIDDEN_DESKTOP_MODEL_KEYS: frozenset[str] = frozenset({
    "approved_action_signature",
    "approved_action_signatures",
    "pending_action_signature",
    "confirmation_token",
    "approval_token",
    "signature",
    "bypass_confirmation",
    "force_confirm",
})
_FORBIDDEN_DESKTOP_MODEL_KEY_RE = re.compile(
    r"(?:signature|confirm|approv|token|bypass|override|authorize|force_confirm|(?:^|_)sig(?:$|_))",
    re.IGNORECASE,
)

DEFAULT_DESKTOP_IRREVERSIBLE_KEYWORDS: tuple[str, ...] = (
    "pay",
    "payment",
    "betaal",
    "betalen",
    "submit",
    "indienen",
    "send",
    "verstuur",
    "versturen",
    "delete",
    "verwijder",
    "verwijderen",
    "remove",
    "erase",
    "trash",
    "empty trash",
    "transfer",
    "overboeken",
    "wire",
    "purchase",
    "buy now",
    "checkout",
    "confirm order",
    "bestellen",
    "approve",
    "goedkeuren",
    "authorize",
    "revoke",
    "publish",
    "publiceren",
    "upload",
    "uploaden",
    "uninstall",
    "format",
    "factory reset",
)

_SECURE_NODE_ROLES: frozenset[str] = frozenset({
    "axsecuretextfield",
    "securetextfield",
    "securefield",
    "secure_text",
    "password",
    "passwordfield",
})

_SECURE_FIELD_LABEL_RE = re.compile(
    r"\b(?:"
    r"password|passphrase|passwd|pwd|secret|api[ _-]?key|access[ _-]?key|"
    r"private[ _-]?key|auth[ _-]?token|bearer[ _-]?token|token|otp|"
    r"one[ -]?time[ -]?(?:code|passcode|password)|2fa|mfa|totp|pin[ _-]?code|"
    r"cvv|cvc|security[ _-]?code|seed[ _-]?phrase|recovery[ _-]?key|master[ _-]?key"
    r")\b",
    re.IGNORECASE,
)

_ENTER_KEY_TOKENS: frozenset[str] = frozenset({
    "enter",
    "return",
    "kp_enter",
    "numpadenter",
    "linefeed",
    "cr",
    "lf",
})
_SPACE_KEY_TOKENS: frozenset[str] = frozenset({
    "space",
    "spacebar",
    "kp_space",
})
_BUTTON_OR_ACTIVATABLE_ROLE_TOKENS: tuple[str, ...] = (
    "button",
    "submit",
    "menuitem",
    "checkbox",
    "radio",
    "switch",
    "link",
)
_TEXT_INPUT_ROLE_TOKENS: tuple[str, ...] = (
    "textfield",
    "textarea",
    "text",
    "edit",
    "input",
    "combobox",
    "searchfield",
    "secure",
)

DESKTOP_SNAPSHOT_OPEN_TAG = "<untrusted_desktop_snapshot>"
DESKTOP_SNAPSHOT_CLOSE_TAG = "</untrusted_desktop_snapshot>"

_PROTECTED_MARKER_RE = re.compile(
    r"<<[A-Z_]+_[0-9a-f]+_\d+>>|\[[A-Z0-9_]*REDACTED[A-Z0-9_]*\]"
)
_REDACTION_MARKER_RE = re.compile(r"\[([A-Z0-9_]+)_REDACTED\]")


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class DesktopPolicyError(CoreGatewayError):
    """Raised when a desktop snapshot or action violates harness privacy/safety policy."""


class DesktopAgentError(CoreGatewayError):
    """Raised on desktop driver, masking, or runtime execution failures."""


# ---------------------------------------------------------------------------
# Validation & Formatting Helpers
# ---------------------------------------------------------------------------


def _require_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ContractValidationError(f"{field_name} must be a bool.")
    return value


def _require_int(
    value: Any,
    field_name: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ContractValidationError(
            f"{field_name} must be an integer, got {type(value).__name__}."
        )
    if minimum is not None and value < minimum:
        raise ContractValidationError(f"{field_name} must be >= {minimum}, got {value}.")
    if maximum is not None and value > maximum:
        raise ContractValidationError(f"{field_name} must be <= {maximum}, got {value}.")
    return value


_UNSAFE_APP_CONTROL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)
_DRIVE_TRAVERSAL_SEG_RE = re.compile(r"^[A-Za-z]:\.{1,2}$")


def _strip_single_app_suffix(norm_seg: str) -> str:
    """Strip a single trailing `.app` or `.exe` suffix from a lowercased segment."""
    if norm_seg.endswith(".app"):
        return norm_seg[:-4].strip()
    if norm_seg.endswith(".exe"):
        return norm_seg[:-4].strip()
    return norm_seg


def _desktop_app_path_syntax_error(value: str) -> str | None:
    """Return a short error tag if `value` contains NUL/control chars or `.`/`..` traversal segments."""
    if not isinstance(value, str):
        return "invalid_type"
    if _UNSAFE_APP_CONTROL_RE.search(value):
        return "control_characters"
    cleaned = value.strip()
    if not cleaned:
        return "empty"
    if "/" in cleaned or "\\" in cleaned:
        segments = [seg.strip() for seg in re.split(r"[/\\]+", cleaned) if seg.strip()]
        if not segments:
            return "empty"
        for seg in segments:
            if seg in (".", "..") or _DRIVE_TRAVERSAL_SEG_RE.fullmatch(seg):
                return "path_traversal"
        return None
    if cleaned in (".", "..") or _DRIVE_TRAVERSAL_SEG_RE.fullmatch(cleaned):
        return "path_traversal"
    return None


def extract_desktop_app_target_identity(value: str) -> tuple[str, ...]:
    """Return ONLY the resolved target app identity tuple for allowlist matching (fail-closed).

    - Rejects non-strings, empty strings, NUL/control characters, and `.`/`..` traversal segments
      by returning `()`.
    - When no path separators are present: returns the normalized display name or bundle ID
      with a single trailing `.app`/`.exe` suffix stripped.
    - When path separators are present (with zero `.`/`..` segments):
      - Rejects paths containing multiple `.app` segments (e.g. `/Applications/Notes.app/Contents/Mail.app`)
        by returning `()`.
      - Returns ONLY the normalized final segment (`.app`/`.exe` stripped), PLUS — if and only if
        the path matches a canonical single `<Name>.app/Contents/...` subpath with NO later `.app`
        or `.exe` segment after `<Name>.app` — that single `<Name>` bundle name (ordered first).
      - Never extracts arbitrary ancestor folders (e.g. `/tmp/Notes/Safari.app` -> `('safari',)`).
    """
    if _desktop_app_path_syntax_error(value) is not None:
        return ()

    cleaned = value.strip()
    if "/" not in cleaned and "\\" not in cleaned:
        norm = " ".join(cleaned.lower().split())
        stripped = _strip_single_app_suffix(norm)
        if not stripped or stripped in (".", ".."):
            return ()
        return (stripped,)

    segments = [seg.strip() for seg in re.split(r"[/\\]+", cleaned) if seg.strip()]
    if not segments:
        return ()
    seg_lows = [" ".join(seg.lower().split()) for seg in segments]

    app_bundle_indices = [i for i, seg in enumerate(seg_lows) if seg.endswith(".app")]
    if len(app_bundle_indices) > 1:
        return ()

    final_norm = _strip_single_app_suffix(seg_lows[-1])
    if not final_norm or final_norm in (".", ".."):
        return ()

    identities: list[str] = []
    if len(app_bundle_indices) == 1:
        bundle_idx = app_bundle_indices[0]
        bundle_base = seg_lows[bundle_idx][:-4].strip()
        if not bundle_base or bundle_base in (".", ".."):
            return ()
        if bundle_idx < len(seg_lows) - 1:
            tail = seg_lows[bundle_idx + 1 :]
            if (
                len(tail) >= 2
                and tail[0] == "contents"
                and not any(s.endswith(".app") or s.endswith(".exe") for s in tail)
            ):
                identities.append(bundle_base)

    if final_norm not in identities:
        identities.append(final_norm)
    return tuple(identities)


def _normalize_single_app_name(app_name: str) -> str:
    """Normalize an app name, bundle path, or bundle ID to a canonical lowercase base name."""
    cleaned = app_name.strip().rstrip("/\\").strip()
    if "/" in cleaned or "\\" in cleaned:
        cleaned = re.split(r"[/\\]+", cleaned)[-1].strip()
    norm = " ".join(cleaned.lower().split())
    return _strip_single_app_suffix(norm)


def _extract_app_name_candidates(app_name: str) -> tuple[str, tuple[str, ...]]:
    """Return `(primary_norm, all_candidate_norms)` inspecting every path segment for denylists."""
    primary = _normalize_single_app_name(app_name)
    candidates: list[str] = []
    cleaned = app_name.strip().rstrip("/\\").strip()
    if cleaned:
        full_norm = " ".join(cleaned.lower().split())
        if primary:
            candidates.append(primary)
        if full_norm and full_norm not in candidates:
            candidates.append(full_norm)
        if "/" in cleaned or "\\" in cleaned:
            for seg in re.split(r"[/\\]+", cleaned):
                seg_clean = seg.strip()
                if not seg_clean:
                    continue
                seg_raw_low = " ".join(seg_clean.lower().split())
                if seg_raw_low and seg_raw_low not in candidates:
                    candidates.append(seg_raw_low)
                seg_norm = _normalize_single_app_name(seg_clean)
                if seg_norm and seg_norm not in candidates:
                    candidates.append(seg_norm)
    return primary, tuple(candidates)


_REVERSE_DNS_GENERIC_HELPER_TAILS: frozenset[str] = frozenset({
    "helper",
    "agent",
    "daemon",
    "launcher",
    "renderer",
    "plugin",
    "service",
})


def matches_desktop_blocked_apps(app_name: str, blocked_apps: Sequence[str]) -> bool:
    """Return True if `app_name` matches any user-configured denylist entry in `blocked_apps`.

    Denylist-only matcher (NEVER use for allowlists): inspects canonical identities, all path
    segments from `_extract_app_name_candidates`, and trailing reverse-DNS bundle-ID segments
    (e.g. `com.vendor.PrivateVaultApp` matches `PrivateVaultApp`).
    """
    if not isinstance(app_name, str) or not app_name.strip() or not blocked_apps:
        return False
    target_set: set[str] = set()
    for ident in extract_desktop_app_target_identity(app_name):
        if ident:
            target_set.add(ident)
    _primary, all_cands = _extract_app_name_candidates(app_name)
    for cand in all_cands:
        if not cand:
            continue
        target_set.add(cand)
        if "." in cand and "/" not in cand and "\\" not in cand:
            stripped = _strip_single_app_suffix(cand)
            parts = [p.strip() for p in stripped.split(".") if p.strip()]
            if len(parts) >= 2:
                for idx in range(1, len(parts)):
                    tail = ".".join(parts[idx:])
                    if tail:
                        target_set.add(tail)
                if len(parts) >= 3 and parts[-1] in _REVERSE_DNS_GENERIC_HELPER_TAILS:
                    target_set.add(parts[-2])
    if not target_set:
        return False
    target_compacts = {
        compact for c in target_set if (compact := re.sub(r"[\s._-]+", "", c))
    }
    for blocked_entry in blocked_apps:
        if not isinstance(blocked_entry, str) or not blocked_entry.strip():
            continue
        b_idents = extract_desktop_app_target_identity(blocked_entry)
        if not b_idents:
            continue
        b_cand = b_idents[0]
        b_compact = re.sub(r"[\s._-]+", "", b_cand)
        if b_cand in target_set or (b_compact and b_compact in target_compacts):
            return True
    return False


def _match_sensitive_candidate(raw_candidate: str) -> bool:
    """Return True if a single normalized identifier/segment matches any sensitive system app or bundle ID."""
    norm = " ".join(raw_candidate.strip().rstrip("/\\").strip().lower().split())
    if not norm:
        return False
    stripped = norm
    for suffix in (".app", ".exe"):
        if stripped.endswith(suffix):
            stripped = stripped[: -len(suffix)].strip()
    for variant in (norm, stripped):
        if not variant:
            continue
        if variant in SENSITIVE_SYSTEM_APPS_BLOCKLIST or variant in _SENSITIVE_BUNDLE_IDS:
            return True
        compact = re.sub(r"[\s._-]+", "", variant)
        if compact in _SENSITIVE_SYSTEM_APP_COMPACT:
            return True
        head_parts = [p for p in re.split(r"[\s_-]+", variant) if p]
        if head_parts and head_parts[0] in _SENSITIVE_LEADING_TOKENS:
            return True
        if "." in variant:
            parts = [p.strip() for p in variant.split(".") if p.strip()]
            for part in parts:
                part_compact = re.sub(r"[\s._-]+", "", part)
                if part in SENSITIVE_SYSTEM_APPS_BLOCKLIST or part_compact in _SENSITIVE_SYSTEM_APP_COMPACT:
                    return True
                for blocked_sub in _SENSITIVE_BUNDLE_PART_SUBSTRINGS:
                    if blocked_sub in part_compact:
                        return True
                if part_compact.startswith("warp") and ("warp" in parts or parts[0] == "dev"):
                    return True
    return False


def is_sensitive_system_app(value: str | None) -> bool:
    """Canonical fail-closed check for sensitive system apps across names, bundle paths, and bundle IDs.

    Normalizes whitespace and trailing `/` or `\\`, inspects EVERY path segment (including any
    `.app` bundle segment such as `/Applications/Bitwarden.app/Contents/MacOS/Electron`), and
    matches both display names and reverse-DNS bundle IDs case-insensitively.
    """
    if not isinstance(value, str) or not value.strip():
        return False
    cleaned = value.strip().rstrip("/\\").strip()
    if not cleaned:
        return False
    if _match_sensitive_candidate(cleaned):
        return True
    if "/" in cleaned or "\\" in cleaned:
        for seg in re.split(r"[/\\]+", cleaned):
            seg_clean = seg.strip()
            if seg_clean and _match_sensitive_candidate(seg_clean):
                return True
    return False


def _is_forbidden_desktop_model_key(key: Any) -> bool:
    """Return True if a model-supplied parameter key looks like a confirmation/approval/signature override."""
    low = str(key).strip().lower()
    if low in _FORBIDDEN_DESKTOP_MODEL_KEYS:
        return True
    return bool(_FORBIDDEN_DESKTOP_MODEL_KEY_RE.search(low))


def _normalize_app_names(raw: Sequence[str], field_name: str) -> tuple[str, ...]:
    if not isinstance(raw, (tuple, list)):
        raise ContractValidationError(f"{field_name} must be a tuple or list of app names.")
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise ContractValidationError(f"{field_name} entries must be non-empty strings.")
        if field_name == "allowed_apps":
            identities = extract_desktop_app_target_identity(item)
            if not identities:
                raise ContractValidationError(
                    f"{field_name} entry {item!r} is not a valid desktop application identifier."
                )
            norm = identities[0]
        else:
            norm = _normalize_single_app_name(item)
            if not norm:
                raise ContractValidationError(f"{field_name} entries must be non-empty app names.")
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return tuple(out)


def _neutralize_untrusted_text(text: str) -> str:
    return _core_neutralize_untrusted_text(text, neutralize_role_markers=False)


def _clean_inline_field(value: Any, *, max_len: int = 200) -> str:
    return _core_clean_inline_field(value, max_len=max_len, neutralize_role_markers=False)


def _apply_custom_strip_terms_local(text: str, terms: Sequence[str]) -> tuple[str, list[tuple[str, str]]]:
    """Strip custom never-send terms outside protected placeholders and return `(cleaned, hits)`."""
    if not text or not terms:
        return text, []
    ordered = sorted(
        {str(t).strip() for t in terms if isinstance(t, str) and str(t).strip()},
        key=len,
        reverse=True,
    )
    if not ordered:
        return text, []
    patterns = [
        (
            term,
            re.compile(
                (
                    r"(?<![A-Za-z0-9])" if (len(term) < 3 and term[0].isalnum()) else ""
                )
                + re.escape(term)
                + (
                    r"(?![A-Za-z0-9])" if (len(term) < 3 and term[-1].isalnum()) else ""
                ),
                re.IGNORECASE,
            ),
        )
        for term in ordered
    ]

    chunks: list[tuple[bool, str]] = []
    pos = 0
    for m in _PROTECTED_MARKER_RE.finditer(text):
        if m.start() > pos:
            chunks.append((False, text[pos : m.start()]))
        chunks.append((True, m.group(0)))
        pos = m.end()
    if pos < len(text):
        chunks.append((False, text[pos:]))

    hits: list[tuple[str, str]] = []
    out_parts: list[str] = []
    for is_protected, seg in chunks:
        if is_protected:
            out_parts.append(seg)
            continue
        cur = seg
        for _term, pat in patterns:
            def _repl(match: re.Match[str]) -> str:
                hits.append((match.group(0), "[CUSTOM_REDACTED]"))
                return "[CUSTOM_REDACTED]"

            cur = pat.sub(_repl, cur)
        out_parts.append(cur)
    return "".join(out_parts), hits


def _is_secure_node(node: DesktopNode | None) -> bool:
    if node is None:
        return False
    if node.sensitive:
        return True
    role_norm = re.sub(r"[^a-z0-9_]+", "", node.role.lower())
    if role_norm in _SECURE_NODE_ROLES or "secure" in role_norm or "password" in role_norm:
        return True
    label_blob = f"{node.title} {node.description}".strip()
    if label_blob and _SECURE_FIELD_LABEL_RE.search(label_blob):
        if node.value or any(tok in role_norm for tok in _TEXT_INPUT_ROLE_TOKENS):
            return True
    return False


def _classify_desktop_activation_key(key: str | None) -> tuple[bool, bool]:
    """Return `(is_enter_like, is_space_like)` for desktop keyboard activation checks."""
    if not isinstance(key, str) or not key:
        return False, False
    if "\n" in key or "\r" in key:
        return True, False
    if key == " ":
        return False, True
    norm = key.strip().lower()
    if not norm:
        return False, False
    parts = [p.strip() for p in re.split(r"[+\-\s]+", norm) if p.strip()]
    if norm in _ENTER_KEY_TOKENS or (parts and parts[-1] in _ENTER_KEY_TOKENS):
        return True, False
    if norm in _SPACE_KEY_TOKENS or (parts and parts[-1] in _SPACE_KEY_TOKENS):
        return False, True
    return False, False


def _classify_sensitive_desktop_shortcut(key: str | None) -> str | None:
    """Return a trigger string if `key` is a sensitive desktop shortcut chord requiring confirmation.

    Gates: Cmd+V / Ctrl+V (paste), Cmd+O / Ctrl+O (open file), Cmd+Shift+G (Go to Folder),
    Cmd+Space (Spotlight), Cmd+Tab (app switch), Cmd+Q (quit app), Cmd+W (close window).
    """
    if not isinstance(key, str) or not key.strip():
        return None
    has_trailing_space = key.endswith(" ")
    raw = key.strip()
    # Expand common macOS Unicode modifier glyphs into explicit tokens.
    expanded = (
        raw.replace("⌘", " cmd ")
        .replace("⌃", " ctrl ")
        .replace("⇧", " shift ")
        .replace("⌥", " alt ")
    )
    parts = [p.strip().lower() for p in re.split(r"[+\-\s]+", expanded) if p.strip()]
    if not parts or (len(parts) < 2 and not has_trailing_space):
        return None

    mods: set[str] = set()
    keys: list[str] = []
    for tok in parts:
        mod_tok = re.sub(r"_(?:l|r|left|right)$", "", tok)
        if mod_tok in ("cmd", "command", "meta", "super", "win", "gui"):
            mods.add("cmd")
        elif mod_tok in ("ctrl", "control", "ctl"):
            mods.add("ctrl")
        elif mod_tok in ("shift",):
            mods.add("shift")
        elif mod_tok in ("alt", "opt", "option"):
            mods.add("alt")
        else:
            keys.append(tok)

    if not keys and has_trailing_space and (mods & {"cmd", "ctrl"}):
        keys.append("space")

    if not keys or not (mods & {"cmd", "ctrl"}):
        return None
    main = keys[-1]
    if main in _SPACE_KEY_TOKENS:
        main = "space"
    elif main in ("tab", "kp_tab"):
        main = "tab"

    if main == "v":
        return "shortcut:paste"
    if main == "o":
        return "shortcut:open"
    if main == "g" and "shift" in mods:
        return "shortcut:go_to_folder"
    if main == "space":
        return "shortcut:spotlight"
    if main == "tab":
        return "shortcut:app_switch"
    if main == "q":
        return "shortcut:quit"
    if main == "w":
        return "shortcut:close_window"
    return None


def _is_activatable_button_node(node: DesktopNode) -> bool:
    role_low = node.role.lower()
    return any(tok in role_low for tok in _BUTTON_OR_ACTIVATABLE_ROLE_TOKENS)


# ---------------------------------------------------------------------------
# Contracts & Policy Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DesktopNode:
    """One Accessibility Tree + Set-of-Marks UI node."""

    ref: str
    role: str
    title: str = ""
    value: str = ""
    description: str = ""
    bounds: tuple[int, int, int, int] | None = None
    enabled: bool = True
    focused: bool = False
    sensitive: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.ref, str) or not self.ref.strip():
            raise ContractValidationError("DesktopNode.ref must be a non-empty string.")
        if not isinstance(self.role, str) or not self.role.strip():
            raise ContractValidationError("DesktopNode.role must be a non-empty string.")
        for sfield in ("title", "value", "description"):
            if not isinstance(getattr(self, sfield), str):
                raise ContractValidationError(f"DesktopNode.{sfield} must be a string.")
        _require_bool(self.enabled, "DesktopNode.enabled")
        _require_bool(self.focused, "DesktopNode.focused")
        _require_bool(self.sensitive, "DesktopNode.sensitive")
        if self.bounds is not None:
            if not isinstance(self.bounds, (tuple, list)) or len(self.bounds) != 4:
                raise ContractValidationError(
                    "DesktopNode.bounds must be a 4-tuple (x, y, width, height) or None."
                )
            bx = _require_int(self.bounds[0], "DesktopNode.bounds[0]")
            by = _require_int(self.bounds[1], "DesktopNode.bounds[1]")
            bw = _require_int(self.bounds[2], "DesktopNode.bounds[2]", minimum=0)
            bh = _require_int(self.bounds[3], "DesktopNode.bounds[3]", minimum=0)
            object.__setattr__(self, "bounds", (bx, by, bw, bh))
        object.__setattr__(self, "ref", self.ref.strip())
        object.__setattr__(self, "role", self.role.strip())

    def to_dict(self) -> dict[str, Any]:
        return {
            "ref": self.ref,
            "role": self.role,
            "title": self.title,
            "value": self.value,
            "description": self.description,
            "bounds": list(self.bounds) if self.bounds is not None else None,
            "enabled": self.enabled,
            "focused": self.focused,
            "sensitive": self.sensitive,
        }

    def to_audit_dict(self) -> dict[str, Any]:
        return {
            "ref": sanitize_audit_text(self.ref, max_length=64),
            "role": sanitize_audit_text(self.role, max_length=64),
            "enabled": self.enabled,
            "focused": self.focused,
            "sensitive": self.sensitive,
            "has_bounds": self.bounds is not None,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DesktopNode:
        if not isinstance(data, Mapping):
            raise ContractValidationError("DesktopNode entry must be a dict.")
        raw_bounds = data.get("bounds")
        bounds_t = tuple(raw_bounds) if isinstance(raw_bounds, (tuple, list)) else None
        return cls(
            ref=str(data.get("ref") or ""),
            role=str(data.get("role") or ""),
            title=str(data.get("title") or data.get("name") or ""),
            value=str(data.get("value") or ""),
            description=str(data.get("description") or ""),
            bounds=bounds_t,  # type: ignore[arg-type]
            enabled=bool(data.get("enabled", True)),
            focused=bool(data.get("focused", False)),
            sensitive=bool(data.get("sensitive", False)),
        )


@dataclass(frozen=True)
class DesktopSnapshot:
    """Structured AX+SoM snapshot of the active desktop application window."""

    app_name: str
    window_title: str = ""
    screen_width: int = 1440
    screen_height: int = 900
    nodes: tuple[DesktopNode, ...] = ()
    text_outline: str = ""
    som_marks_count: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.app_name, str) or not self.app_name.strip():
            raise ContractValidationError("DesktopSnapshot.app_name must be a non-empty string.")
        if not isinstance(self.window_title, str):
            raise ContractValidationError("DesktopSnapshot.window_title must be a string.")
        if not isinstance(self.text_outline, str):
            raise ContractValidationError("DesktopSnapshot.text_outline must be a string.")
        _require_int(self.screen_width, "DesktopSnapshot.screen_width", minimum=1)
        _require_int(self.screen_height, "DesktopSnapshot.screen_height", minimum=1)
        _require_int(self.som_marks_count, "DesktopSnapshot.som_marks_count", minimum=0)
        if not isinstance(self.nodes, (tuple, list)):
            raise ContractValidationError("DesktopSnapshot.nodes must be a sequence of DesktopNode or dict.")
        coerced: list[DesktopNode] = []
        for item in self.nodes:
            if isinstance(item, DesktopNode):
                coerced.append(item)
            elif isinstance(item, Mapping):
                coerced.append(DesktopNode.from_dict(item))
            else:
                raise ContractValidationError("DesktopSnapshot.nodes entries must be DesktopNode or mapping.")
        object.__setattr__(self, "app_name", self.app_name.strip())
        object.__setattr__(self, "nodes", tuple(coerced))
        if self.som_marks_count == 0 and coerced:
            marked = sum(1 for n in coerced if n.bounds is not None)
            object.__setattr__(self, "som_marks_count", marked or len(coerced))

    def find_node(self, ref: str | None) -> DesktopNode | None:
        if not isinstance(ref, str) or not ref.strip():
            return None
        target = ref.strip()
        for node in self.nodes:
            if node.ref == target:
                return node
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "app_name": self.app_name,
            "window_title": self.window_title,
            "screen_width": self.screen_width,
            "screen_height": self.screen_height,
            "nodes": [n.to_dict() for n in self.nodes],
            "text_outline": self.text_outline,
            "som_marks_count": self.som_marks_count,
        }


@dataclass(frozen=True)
class DesktopAction:
    """One proposed AX+SoM desktop UI action."""

    kind: DesktopActionKind
    ref: str | None = None
    text: str | None = None
    key: str | None = None
    app_name: str | None = None
    delta_y: int = 0
    target_label: str = ""
    reason: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.kind, str) or self.kind not in VALID_DESKTOP_ACTION_KINDS:
            raise ContractValidationError(
                f"Invalid DesktopAction.kind {self.kind!r}; expected one of {sorted(VALID_DESKTOP_ACTION_KINDS)}."
            )
        for opt_field in ("ref", "text", "key", "app_name"):
            val = getattr(self, opt_field)
            if val is not None and not isinstance(val, str):
                raise ContractValidationError(f"DesktopAction.{opt_field} must be a string or None.")
        if not isinstance(self.target_label, str):
            raise ContractValidationError("DesktopAction.target_label must be a string.")
        if not isinstance(self.reason, str):
            raise ContractValidationError("DesktopAction.reason must be a string.")
        _require_int(self.delta_y, "DesktopAction.delta_y")

        if self.kind in ("click_ref", "double_click_ref", "type_ref"):
            if not self.ref or not self.ref.strip():
                raise ContractValidationError(f"DesktopAction(kind={self.kind!r}) requires non-empty ref.")
        elif self.kind == "press_key":
            if not self.key or (not self.key.strip() and self.key not in (" ", "\n", "\r", "\r\n")):
                raise ContractValidationError("DesktopAction(kind='press_key') requires non-empty key.")
        elif self.kind == "focus_app":
            if not self.app_name or not self.app_name.strip():
                raise ContractValidationError("DesktopAction(kind='focus_app') requires non-empty app_name.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "ref": self.ref,
            "text": self.text,
            "key": self.key,
            "app_name": self.app_name,
            "delta_y": self.delta_y,
            "target_label": self.target_label,
            "reason": self.reason,
        }

    def to_audit_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "ref": sanitize_audit_text(self.ref, max_length=64) if self.ref else None,
            "key": sanitize_audit_text(self.key, max_length=32) if self.key else None,
            "app_name": sanitize_audit_text(self.app_name, max_length=64) if self.app_name else None,
            "delta_y": self.delta_y,
            "text_length": len(self.text) if self.text is not None else 0,
            "target_label": sanitize_audit_text(self.target_label, max_length=120),
            "reason": sanitize_audit_text(self.reason, max_length=180),
            "signature": desktop_action_signature(self),
        }


@dataclass(frozen=True)
class DesktopActionSafetyDecision:
    """Structured harness decision from `check_desktop_action_safety`."""

    allowed: bool
    decision: DesktopSafetyDecisionKind
    reason: str
    matched_triggers: tuple[str, ...] = ()
    signature: str = ""

    @property
    def requires_confirmation(self) -> bool:
        return self.decision == "needs_confirmation"

    def to_audit_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "decision": self.decision,
            "requires_confirmation": self.requires_confirmation,
            "reason": sanitize_audit_text(self.reason, max_length=200),
            "matched_triggers": [sanitize_audit_text(t, max_length=64) for t in self.matched_triggers],
            "signature": self.signature,
        }


@dataclass(frozen=True)
class DesktopAgentConfig:
    """Harness-enforced configuration and safety policy for desktop AX+SoM automation."""

    mode: DesktopControlMode = "off"
    allowed_apps: tuple[str, ...] = ()
    blocked_apps: tuple[str, ...] = DEFAULT_BLOCKED_DESKTOP_APPS
    include_default_blocked_apps: bool = True
    irreversible_keywords: tuple[str, ...] = DEFAULT_DESKTOP_IRREVERSIBLE_KEYWORDS
    confirm_all_mutations: bool = False
    max_steps: int = 8
    max_snapshot_chars: int = 16_000
    mask_pii: bool = True
    custom_strip_terms: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.mode, str) or self.mode.strip().lower() not in VALID_DESKTOP_CONTROL_MODES:
            raise ContractValidationError(
                f"Invalid DesktopAgentConfig.mode {self.mode!r}; "
                f"expected one of {sorted(VALID_DESKTOP_CONTROL_MODES)}."
            )
        object.__setattr__(self, "mode", self.mode.strip().lower())
        _require_bool(self.include_default_blocked_apps, "include_default_blocked_apps")
        object.__setattr__(self, "allowed_apps", _normalize_app_names(self.allowed_apps, "allowed_apps"))
        user_blocked = _normalize_app_names(self.blocked_apps, "blocked_apps")
        merged_blocked = (
            _normalize_app_names((*DEFAULT_BLOCKED_DESKTOP_APPS, *user_blocked), "blocked_apps")
            if self.include_default_blocked_apps
            else user_blocked
        )
        object.__setattr__(self, "blocked_apps", merged_blocked)

        if not isinstance(self.irreversible_keywords, (tuple, list)):
            raise ContractValidationError("irreversible_keywords must be a tuple or list of strings.")
        norm_kw: list[str] = []
        for kw in self.irreversible_keywords:
            if not isinstance(kw, str) or not kw.strip():
                raise ContractValidationError("irreversible_keywords entries must be non-empty strings.")
            low_kw = " ".join(kw.strip().lower().split())
            if low_kw not in norm_kw:
                norm_kw.append(low_kw)
        object.__setattr__(self, "irreversible_keywords", tuple(norm_kw))

        _require_bool(self.confirm_all_mutations, "confirm_all_mutations")
        _require_int(self.max_steps, "max_steps", minimum=1, maximum=50)
        _require_int(self.max_snapshot_chars, "max_snapshot_chars", minimum=256, maximum=200_000)
        _require_bool(self.mask_pii, "mask_pii")
        norm_terms = tuple(
            dict.fromkeys(str(t).strip() for t in (self.custom_strip_terms or ()) if str(t).strip())
        )
        object.__setattr__(self, "custom_strip_terms", norm_terms)


@dataclass(frozen=True)
class MaskedDesktopSnapshot:
    """Result of local AX-tree PII masking (`mask_desktop_snapshot`)."""

    snapshot: DesktopSnapshot
    sanitized_text: str
    session: AirlockSession
    entities_masked_counts: dict[str, int] = field(default_factory=dict)
    hidden_items: tuple[dict[str, str], ...] = ()


@dataclass(frozen=True)
class DesktopAgentResult:
    """Final result of a desktop AX+SoM inspection or action step."""

    status: DesktopRunStatus
    summary: str = ""
    masked_snapshot: DesktopSnapshot | None = None
    sanitized_snapshot_text: str = ""
    pending_action: DesktopAction | None = None
    pending_action_signature: str | None = None
    consumed_action_signature: str | None = None
    requires_confirmation: bool = False
    executed_actions: tuple[DesktopAction, ...] = ()
    entities_masked_counts: dict[str, int] = field(default_factory=dict)
    hidden_items: tuple[dict[str, str], ...] = ()
    bytes_sent_to_cloud: int = 0
    warnings: tuple[str, ...] = ()
    error: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.status, str) or self.status not in VALID_DESKTOP_RUN_STATUSES:
            raise ContractValidationError(
                f"Invalid DesktopAgentResult.status {self.status!r}; "
                f"expected one of {sorted(VALID_DESKTOP_RUN_STATUSES)}."
            )
        _require_int(self.bytes_sent_to_cloud, "bytes_sent_to_cloud", minimum=0)
        _require_bool(self.requires_confirmation, "requires_confirmation")
        if self.status == "needs_confirmation" and not self.requires_confirmation:
            object.__setattr__(self, "requires_confirmation", True)
        if self.pending_action is not None and not (self.pending_action_signature or "").strip():
            object.__setattr__(
                self,
                "pending_action_signature",
                desktop_action_signature(self.pending_action, snapshot=self.masked_snapshot),
            )

    def to_audit_dict(self) -> dict[str, Any]:
        """Strictly metadata-only audit dictionary (zero raw PII or original display items)."""
        return {
            "status": self.status,
            "requires_confirmation": self.requires_confirmation,
            "executed_actions_count": len(self.executed_actions),
            "executed_actions": [a.to_audit_dict() for a in self.executed_actions],
            "pending_action": self.pending_action.to_audit_dict() if self.pending_action else None,
            "pending_action_signature": self.pending_action_signature,
            "entities_masked_counts": dict(self.entities_masked_counts),
            "hidden_items_count": len(self.hidden_items),
            "bytes_sent_to_cloud": self.bytes_sent_to_cloud,
            "warnings": [sanitize_audit_text(w, max_length=200) for w in self.warnings],
            "error": sanitize_audit_text(self.error, max_length=200) if self.error else None,
        }


# ---------------------------------------------------------------------------
# Injectable Platform Driver Protocol
# ---------------------------------------------------------------------------


@runtime_checkable
class DesktopDriver(Protocol):
    """Pluggable platform AX+SoM backend (OS accessibility API bridge or test mock)."""

    def capture_snapshot(self, *, app_name: str | None = None) -> DesktopSnapshot:
        ...

    def execute_action(self, action: DesktopAction) -> Mapping[str, Any]:
        ...


# ---------------------------------------------------------------------------
# Local AX-Tree PII Masking & Prompt-Injection Sanitization
# ---------------------------------------------------------------------------


def sanitize_desktop_snapshot(
    snapshot: DesktopSnapshot,
    *,
    max_chars: int = 16_000,
) -> str:
    """Format a (masked) `DesktopSnapshot` into strict XML untrusted-data delimiters."""
    if not isinstance(snapshot, DesktopSnapshot):
        raise ContractValidationError("snapshot must be a DesktopSnapshot instance.")
    _require_int(max_chars, "max_chars", minimum=128)

    lines: list[str] = [
        f"App: {_clean_inline_field(snapshot.app_name, max_len=128)}",
        f"Window: {_clean_inline_field(snapshot.window_title, max_len=256)}",
        f"Screen: {snapshot.screen_width}x{snapshot.screen_height} (SoM marks={snapshot.som_marks_count})",
        "Nodes:",
    ]
    if not snapshot.nodes:
        lines.append("  (none)")
    else:
        for node in snapshot.nodes:
            parts = [
                f"[{_clean_inline_field(node.ref, max_len=32)}]",
                f"role={_clean_inline_field(node.role, max_len=48)!r}",
            ]
            if node.title:
                parts.append(f"title={_clean_inline_field(node.title, max_len=160)!r}")
            if node.value:
                parts.append(f"value={_clean_inline_field(node.value, max_len=160)!r}")
            if node.description:
                parts.append(f"desc={_clean_inline_field(node.description, max_len=160)!r}")
            if node.bounds is not None:
                bx, by, bw, bh = node.bounds
                parts.append(f"bounds=({bx},{by},{bw},{bh})")
            if not node.enabled:
                parts.append("enabled=false")
            if node.focused:
                parts.append("focused=true")
            if node.sensitive:
                parts.append("sensitive=true")
            lines.append("  " + " ".join(parts))

    outline = _neutralize_untrusted_text(snapshot.text_outline).strip()
    lines.append("Text Outline:")
    lines.append(outline if outline else "  (empty)")

    return frame_untrusted_snapshot(
        lines,
        open_tag=DESKTOP_SNAPSHOT_OPEN_TAG,
        close_tag=DESKTOP_SNAPSHOT_CLOSE_TAG,
        max_chars=max_chars,
    )


def _extract_stripped_diffs(before: str, after: str) -> list[tuple[str, str, str]]:
    """Return `[(label, original, placeholder), ...]` for redaction markers introduced in `after`."""
    if before == after or not _REDACTION_MARKER_RE.search(after):
        return []
    out: list[tuple[str, str, str]] = []
    sm = difflib.SequenceMatcher(None, before, after)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag != "replace":
            continue
        orig_seg = before[i1:i2].strip()
        new_seg = after[j1:j2].strip()
        markers = list(_REDACTION_MARKER_RE.finditer(new_seg))
        if len(markers) == 1 and orig_seg:
            m = markers[0]
            out.append((m.group(1), orig_seg, m.group(0)))
        else:
            for m in markers:
                out.append((m.group(1), orig_seg or "[redacted]", m.group(0)))
    return out


def mask_desktop_snapshot(
    snapshot: DesktopSnapshot,
    *,
    session: AirlockSession | None = None,
    custom_strip_terms: Sequence[str] = (),
    max_chars: int = 16_000,
) -> MaskedDesktopSnapshot:
    """Mask all PII/secrets in a `DesktopSnapshot` locally via Airlock before any cloud exposure."""
    if not isinstance(snapshot, DesktopSnapshot):
        raise ContractValidationError("snapshot must be a DesktopSnapshot instance.")

    eff_session = session or AirlockSession(
        f"desktop_{secrets.token_hex(6)}",
        config=AirlockConfig(
            mode="typed_token",
            strict_outbound_leak_check=True,
            hard_redact_secrets=True,
            permanent_strip_labels=("SECRET", "IBAN", "NATIONAL_ID", "CARD"),
        ),
    )

    _ui_person_re = re.compile(
        r"\b(?:from|for|with|by|sender|recipient)[ \t]+([A-Z][a-z]{1,24}(?:[ \t]+(?:van|de|der|den|la|le|von))?[ \t]+[A-Z][a-z]{1,24})\b"
    )
    _ui_non_persons = frozenset({
        "Next Tab", "New Window", "New Tab", "Open File", "Save As", "All Mail",
        "Main Menu", "System Settings", "Control Center", "Privacy Shield",
    })

    counts: dict[str, int] = {}
    hidden_items: list[dict[str, str]] = []
    seen_items: set[tuple[str, str, str, str]] = set()

    def _record_item(label: str, original: str, placeholder: str, action: Literal["masked", "stripped"]) -> None:
        norm_lbl = str(label or "").strip().upper()
        if not norm_lbl or not original or not placeholder:
            return
        key = (norm_lbl, original, placeholder, action)
        if key in seen_items:
            return
        seen_items.add(key)
        counts[norm_lbl] = counts.get(norm_lbl, 0) + 1
        hidden_items.append(
            {
                "label": norm_lbl,
                "original": original[:200],
                "placeholder": placeholder[:160],
                "action": action,
            }
        )

    def _mask_field(raw_text: str) -> str:
        if not raw_text:
            return ""
        m_res = eff_session.mask(raw_text)
        eff_session.verify_no_outbound_leaks(m_res.masked_text, m_res.spans)
        masked = m_res.masked_text

        # Catch UI-header person names (e.g. "Mail from Elena Lindqvist", "Invoice for Clara Vance")
        # and map them reversibly into the same AirlockSession vault when PERSON masking is enabled.
        if "PERSON" not in eff_session.config.disabled_mask_labels:
            def _repl_ui_person(match: re.Match[str]) -> str:
                full = match.group(0)
                name = match.group(1)
                if name in _ui_non_persons:
                    return full
                tok = eff_session.vault.get_or_create(name, "PERSON")
                return full[: match.start(1) - match.start(0)] + tok + full[match.end(1) - match.start(0) :]

            masked = _ui_person_re.sub(_repl_ui_person, masked)

        # Record reversible Airlock tokens present in masked output.
        for tok in TYPED_TOKEN_RE.findall(masked):
            real_val = eff_session.vault.mask_to_real.get(tok)
            if real_val:
                inner = tok[2:-2]
                parts = inner.rsplit("_", 2)
                lbl = parts[0] if len(parts) == 3 else "ENTITY"
                _record_item(lbl, real_val, tok, "masked")

        # Record permanently stripped secrets/IBANs/IDs/cards from Airlock hard redaction.
        if m_res.permanent_counts:
            diffs = _extract_stripped_diffs(raw_text, masked)
            for lbl, orig, ph in diffs:
                _record_item(lbl, orig, ph, "stripped")
            for sp in m_res.spans:
                if sp.label in m_res.permanent_counts:
                    _record_item(sp.label, sp.text, f"[{sp.label}_REDACTED]", "stripped")

        # Apply caller custom strip terms outside protected tokens.
        if custom_strip_terms:
            masked, custom_hits = _apply_custom_strip_terms_local(masked, custom_strip_terms)
            for orig, ph in custom_hits:
                _record_item("CUSTOM_REDACTED", orig, ph, "stripped")

        return masked

    masked_window = _mask_field(snapshot.window_title)
    masked_outline = _mask_field(snapshot.text_outline)

    masked_nodes: list[DesktopNode] = []
    for node in snapshot.nodes:
        is_sec = _is_secure_node(node)
        masked_title = _mask_field(node.title)
        masked_desc = _mask_field(node.description)
        if is_sec:
            if node.value:
                _record_item("SECRET", "[secure_field_value]", "[SECRET_REDACTED]", "stripped")
            masked_value = "[SECRET_REDACTED]" if node.value else ""
        else:
            masked_value = _mask_field(node.value)
        masked_nodes.append(
            DesktopNode(
                ref=node.ref,
                role=node.role,
                title=masked_title,
                value=masked_value,
                description=masked_desc,
                bounds=node.bounds,
                enabled=node.enabled,
                focused=node.focused,
                sensitive=is_sec,
            )
        )

    masked_snap = DesktopSnapshot(
        app_name=snapshot.app_name,
        window_title=masked_window,
        screen_width=snapshot.screen_width,
        screen_height=snapshot.screen_height,
        nodes=tuple(masked_nodes),
        text_outline=masked_outline,
        som_marks_count=snapshot.som_marks_count,
    )
    sanitized_text = sanitize_desktop_snapshot(masked_snap, max_chars=max_chars)
    return MaskedDesktopSnapshot(
        snapshot=masked_snap,
        sanitized_text=sanitized_text,
        session=eff_session,
        entities_masked_counts=counts,
        hidden_items=tuple(hidden_items),
    )


# ---------------------------------------------------------------------------
# Policy & Irreversible Confirmation Gates (Strictly Outside Any LLM)
# ---------------------------------------------------------------------------


def validate_desktop_app(app_name: str, config: DesktopAgentConfig) -> str:
    """Validate target desktop application against sensitive-app blocklist and allow/block policy."""
    if not isinstance(config, DesktopAgentConfig):
        raise ContractValidationError("config must be a DesktopAgentConfig instance.")
    if not isinstance(app_name, str) or not app_name.strip():
        raise DesktopPolicyError("Desktop app_name must be a non-empty string.")
    if is_sensitive_system_app(app_name):
        raise DesktopPolicyError(
            f"Desktop application {app_name!r} is permanently blocked by the sensitive system apps blocklist."
        )
    path_err = _desktop_app_path_syntax_error(app_name)
    if path_err is not None:
        raise DesktopPolicyError(
            f"Desktop application {app_name!r} rejected ({path_err}): "
            "path traversal segments and control characters are forbidden."
        )
    norm, candidates = _extract_app_name_candidates(app_name)
    if not norm:
        raise DesktopPolicyError("Desktop app_name must be a non-empty string.")
    if any(cand in config.blocked_apps for cand in candidates):
        raise DesktopPolicyError(f"Desktop application {app_name!r} is blocked by policy.blocked_apps.")
    if config.allowed_apps:
        target_identities = extract_desktop_app_target_identity(app_name)
        if not target_identities or not any(ident in config.allowed_apps for ident in target_identities):
            raise DesktopPolicyError(
                f"Desktop application {app_name!r} is not in policy.allowed_apps ({config.allowed_apps})."
            )
    return app_name.strip()


@dataclass(frozen=True)
class DesktopActArgsValidationResult:
    """Structured result from the unified `parse_and_validate_desktop_act_args` validator."""

    ok: bool
    action: DesktopAction | None = None
    canonical_args: dict[str, Any] | None = None
    resolved_app: str | None = None
    error_code: str = ""
    reason_code: str = ""
    message: str = ""
    remediation: str = ""
    execution_lane: str = ""
    handoff_tool: str = ""
    requires_confirmation: bool = False


def parse_and_validate_desktop_act_args(
    args: Mapping[str, Any],
    *,
    desktop_control_mode: str,
    desktop_allowed_apps: Sequence[str] = (),
    desktop_blocked_apps: Sequence[str] = (),
    lane_validator: Callable[[str | None], Any] | None = None,
    inspect_block_error_code: str = "disabled_by_policy",
) -> DesktopActArgsValidationResult:
    """Unified fail-closed parser & validator for `desktop_act` arguments.

    Shared by both `privacy_mcp.py` and `sandbox_agent.py`:
    - Strips any untrusted LLM-supplied confirmation/approval/signature keys.
    - Rejects conflicting `action` vs `kind` values.
    - Inspects EVERY app-identifying key (`app_name`, `app`, `bundle_id`, `target`, `target_label`)
      and rejects ANY value matching `is_sensitive_system_app()` (even on `inspect`, and even when
      paired with an allowed `app_name`).
    - Fails closed if multiple explicit app keys (`app_name`, `app`, `bundle_id`, plus `target` on
      `focus_app`) conflict.
    - Validates the resolved app/bundle against `desktop_allowed_apps`, `validate_desktop_app()`,
      and optional `lane_validator(...)`.
    - Returns canonical `DesktopAction.to_dict()` (never raw `args`).
    """
    if not isinstance(args, Mapping):
        return DesktopActArgsValidationResult(
            ok=False,
            error_code="invalid_params",
            reason_code="invalid_args",
            message="desktop_act arguments must be a JSON object.",
            remediation="Provide a valid AX+SoM desktop action object.",
        )

    sanitized_args: dict[str, Any] = {
        k: v for k, v in args.items() if not _is_forbidden_desktop_model_key(k)
    }

    has_action = "action" in sanitized_args and sanitized_args.get("action") is not None
    has_kind = "kind" in sanitized_args and sanitized_args.get("kind") is not None
    if has_action and not isinstance(sanitized_args.get("action"), str):
        return DesktopActArgsValidationResult(
            ok=False,
            error_code="invalid_params",
            reason_code="invalid_action",
            message="desktop_act 'action' must be a non-empty string.",
            remediation="Provide a valid desktop action (e.g. 'inspect', 'click_ref', 'type_ref').",
        )
    if has_kind and not isinstance(sanitized_args.get("kind"), str):
        return DesktopActArgsValidationResult(
            ok=False,
            error_code="invalid_params",
            reason_code="invalid_kind",
            message="desktop_act 'kind' must be a non-empty string if provided.",
            remediation="Provide a valid desktop action (e.g. 'inspect', 'click_ref', 'type_ref').",
        )
    action_val = sanitized_args["action"].strip() if has_action else ""
    kind_val = sanitized_args["kind"].strip() if has_kind else ""
    if has_action and has_kind and action_val != kind_val:
        return DesktopActArgsValidationResult(
            ok=False,
            error_code="invalid_params",
            reason_code="conflicting_action_kind",
            message="desktop_act received conflicting 'action' and 'kind' values.",
            remediation="Provide only 'action' (or ensure 'action' and 'kind' match exactly).",
        )
    act_kind = action_val or kind_val
    if not act_kind:
        return DesktopActArgsValidationResult(
            ok=False,
            error_code="invalid_params",
            reason_code="missing_action",
            message="desktop_act requires a non-empty string 'action'.",
            remediation="Provide a valid desktop action (e.g. 'inspect', 'click_ref', 'type_ref').",
        )

    mode_norm = str(desktop_control_mode or "off").strip().lower()
    if mode_norm not in VALID_DESKTOP_CONTROL_MODES or mode_norm == "off":
        return DesktopActArgsValidationResult(
            ok=False,
            error_code="disabled_by_policy",
            reason_code="desktop_mode_off",
            message="Desktop control is disabled by policy (desktop_control_mode='off').",
            remediation="Enable desktop_control_mode ('inspect' or 'interactive_confirm') in Privacy Control Center.",
        )

    # Type-check and extract EVERY app-identifying key up front (before any allow decision).
    raw_app_key_values: dict[str, str | None] = {}
    app_key_values: dict[str, str | None] = {}
    for app_key in ("app_name", "app", "bundle_id", "target", "target_label"):
        raw_val = sanitized_args.get(app_key)
        if raw_val is not None and not isinstance(raw_val, str):
            return DesktopActArgsValidationResult(
                ok=False,
                error_code="invalid_params",
                reason_code="invalid_app_key",
                message=f"desktop_act '{app_key}' must be a string if provided.",
                remediation=f"Pass a string value for '{app_key}'.",
            )
        raw_app_key_values[app_key] = raw_val
        cleaned_val = raw_val.strip() if isinstance(raw_val, str) and raw_val.strip() else None
        app_key_values[app_key] = cleaned_val

    app_name_str = app_key_values["app_name"]
    app_alias_str = app_key_values["app"]
    bundle_id_str = app_key_values["bundle_id"]
    target_str = app_key_values["target"]
    target_label_str = app_key_values["target_label"]

    # Hard block ANY sensitive system app across ALL 5 keys (even on `inspect`, even paired with allowed app_name).
    for key_name in ("app_name", "app", "bundle_id", "target", "target_label"):
        candidate = app_key_values[key_name]
        if candidate and is_sensitive_system_app(candidate):
            if lane_validator is not None:
                lane_dec = lane_validator(candidate)
                if not getattr(lane_dec, "allowed", True):
                    return DesktopActArgsValidationResult(
                        ok=False,
                        error_code="disabled_by_policy",
                        reason_code=str(getattr(lane_dec, "reason_code", "sensitive_system_app_blocked")),
                        message=str(getattr(lane_dec, "message", "Sensitive system app blocked.")),
                        remediation="Choose an approved non-sensitive app for the active execution lane.",
                        execution_lane=str(getattr(lane_dec, "lane", "")),
                        handoff_tool=str(getattr(lane_dec, "handoff_tool", "")),
                    )
            return DesktopActArgsValidationResult(
                ok=False,
                error_code="disabled_by_policy",
                reason_code="sensitive_system_app_blocked",
                message=(
                    f"App {sanitize_audit_text(candidate, max_length=64)!r} (in '{key_name}') is permanently "
                    "blocked by the sensitive system apps blocklist."
                ),
                remediation="Choose an approved non-sensitive application.",
            )

    if mode_norm == "inspect" and act_kind in MUTATING_DESKTOP_ACTION_KINDS:
        return DesktopActArgsValidationResult(
            ok=False,
            error_code=inspect_block_error_code,
            reason_code="inspect_only_mode",
            message=f"Desktop action '{act_kind}' is blocked in inspect-only mode.",
            remediation="Use action='inspect' or switch desktop_control_mode to 'interactive_confirm'.",
        )

    # Reject NUL/control characters and `.`/`..` traversal segments fail-closed on app identifiers.
    path_checked_keys: tuple[str, ...] = (
        ("app_name", "app", "bundle_id", "target")
        if act_kind in ("focus_app", "inspect")
        else ("app_name", "app", "bundle_id")
    )
    for key_name in path_checked_keys:
        raw_candidate = raw_app_key_values[key_name]
        if raw_candidate is None:
            continue
        if _UNSAFE_APP_CONTROL_RE.search(raw_candidate):
            return DesktopActArgsValidationResult(
                ok=False,
                error_code="invalid_params",
                reason_code="invalid_app_path",
                message=f"desktop_act '{key_name}' contains forbidden control characters.",
                remediation="Provide a clean application name or bundle path without control characters.",
            )
        cleaned_candidate = app_key_values[key_name]
        if cleaned_candidate is not None:
            syntax_err = _desktop_app_path_syntax_error(cleaned_candidate)
            if syntax_err is not None:
                return DesktopActArgsValidationResult(
                    ok=False,
                    error_code="invalid_params",
                    reason_code="invalid_app_path",
                    message=(
                        f"desktop_act '{key_name}' rejected ({syntax_err}): "
                        "path traversal segments ('.' or '..') and control characters are forbidden."
                    ),
                    remediation="Provide a clean application name or bundle path without '.' or '..' segments.",
                )
    for key_name in ("target", "target_label"):
        raw_candidate = raw_app_key_values[key_name]
        if raw_candidate is not None and "\x00" in raw_candidate:
            return DesktopActArgsValidationResult(
                ok=False,
                error_code="invalid_params",
                reason_code="invalid_app_path",
                message=f"desktop_act '{key_name}' contains forbidden NUL characters.",
                remediation="Provide clean text without NUL characters.",
            )

    # Fail closed if multiple explicit app-identifying keys conflict.
    explicit_app_pairs: list[tuple[str, str]] = []
    if app_name_str:
        explicit_app_pairs.append(("app_name", app_name_str))
    if app_alias_str:
        explicit_app_pairs.append(("app", app_alias_str))
    if bundle_id_str:
        explicit_app_pairs.append(("bundle_id", bundle_id_str))
    if act_kind == "focus_app" and target_str:
        explicit_app_pairs.append(("target", target_str))
    if len(explicit_app_pairs) > 1:
        ident_tuples = [extract_desktop_app_target_identity(val) for _k, val in explicit_app_pairs]
        if any(not idents for idents in ident_tuples) or len({idents[0] for idents in ident_tuples}) > 1:
            keys_str = ", ".join(f"'{k}'" for k, _v in explicit_app_pairs)
            return DesktopActArgsValidationResult(
                ok=False,
                error_code="invalid_params",
                reason_code="conflicting_app_keys",
                message=f"desktop_act received conflicting app identifiers across {keys_str}.",
                remediation="Provide a single unambiguous 'app_name' (or ensure all app keys match).",
            )

    app_val = (
        app_name_str
        or app_alias_str
        or bundle_id_str
        or (target_str if act_kind in ("focus_app", "inspect") else None)
    )

    raw_ref = sanitized_args.get("ref")
    if raw_ref is not None and not isinstance(raw_ref, str):
        return DesktopActArgsValidationResult(
            ok=False,
            error_code="invalid_params",
            reason_code="invalid_ref",
            message="desktop_act 'ref' must be a string if provided.",
            remediation="Pass a string node ref for 'ref'.",
        )
    ref_val = (
        (
            raw_ref.strip()
            if isinstance(raw_ref, str) and raw_ref.strip()
            else target_str
        )
        if act_kind in ("click_ref", "double_click_ref", "type_ref")
        else None
    )

    raw_key = sanitized_args.get("key")
    if raw_key is not None and not isinstance(raw_key, str):
        return DesktopActArgsValidationResult(
            ok=False,
            error_code="invalid_params",
            reason_code="invalid_key",
            message="desktop_act 'key' must be a string if provided.",
            remediation="Pass a string key name for 'key'.",
        )
    if act_kind == "press_key":
        if raw_key is not None:
            if raw_key in (" ", "\n", "\r", "\r\n"):
                key_val: str | None = raw_key
            elif raw_key.endswith(" ") and raw_key.strip():
                key_val = raw_key.lstrip()
            else:
                key_val = raw_key.strip() or None
        else:
            key_val = target_str
    else:
        key_val = None

    raw_delta = sanitized_args.get("delta_y", 0)
    if isinstance(raw_delta, bool) or (raw_delta is not None and not isinstance(raw_delta, int)):
        return DesktopActArgsValidationResult(
            ok=False,
            error_code="invalid_params",
            reason_code="invalid_delta_y",
            message="delta_y must be an integer.",
            remediation="Pass an integer delta_y for scroll actions.",
        )
    delta_y_val = int(raw_delta or 0) if act_kind == "scroll" else 0

    raw_text = sanitized_args.get("text")
    if raw_text is not None and not isinstance(raw_text, str):
        return DesktopActArgsValidationResult(
            ok=False,
            error_code="invalid_params",
            reason_code="invalid_text",
            message="text must be a string if provided.",
            remediation="Pass a string value for 'text'.",
        )
    text_val = raw_text if act_kind in ("type_ref", "done") else None

    raw_reason = sanitized_args.get("reason")
    if raw_reason is not None and not isinstance(raw_reason, str):
        return DesktopActArgsValidationResult(
            ok=False,
            error_code="invalid_params",
            reason_code="invalid_reason",
            message="reason must be a string if provided.",
            remediation="Pass a string value for 'reason'.",
        )
    reason_val = raw_reason or ""

    target_label_val = target_label_str or (target_str or "")

    try:
        d_action = DesktopAction(
            kind=act_kind,  # type: ignore[arg-type]
            ref=ref_val,
            text=text_val,
            key=key_val,
            app_name=app_val,
            delta_y=delta_y_val,
            target_label=target_label_val,
            reason=reason_val,
        )
    except (ContractValidationError, ValueError) as exc:
        return DesktopActArgsValidationResult(
            ok=False,
            error_code="invalid_params",
            reason_code="invalid_action_args",
            message=f"Invalid desktop_act arguments: {sanitize_audit_text(str(exc), max_length=140)}",
            remediation="Provide a valid AX+SoM desktop action kind and required parameters.",
        )

    # Execution lane validation (handles Lane 1 mirror block, access modes, Lane 2/3 rules).
    lane_confirm_dec: Any = None
    if lane_validator is not None:
        lane_dec = lane_validator(app_val)
        if not getattr(lane_dec, "allowed", True):
            if bool(getattr(lane_dec, "requires_confirmation", False)):
                lane_confirm_dec = lane_dec
            else:
                handoff_t = str(getattr(lane_dec, "handoff_tool", ""))
                return DesktopActArgsValidationResult(
                    ok=False,
                    error_code="disabled_by_policy",
                    reason_code=str(getattr(lane_dec, "reason_code", "lane_blocked")),
                    message=str(getattr(lane_dec, "message", "Desktop action blocked by execution lane policy.")),
                    remediation=(
                        "Use propose_action to request a human-approved desktop handoff, or switch to an isolated local_hands or single_target_cloud session."
                        if handoff_t
                        else "Choose an approved non-sensitive app for the active execution lane."
                    ),
                    execution_lane=str(getattr(lane_dec, "lane", "")),
                    handoff_tool=handoff_t,
                )

    # Enforce user-configured desktop_blocked_apps across canonical & reverse-DNS identities
    # before returning any ask_first confirmation so blocked apps are always hard-denied.
    if app_val is not None and desktop_blocked_apps and matches_desktop_blocked_apps(app_val, desktop_blocked_apps):
        return DesktopActArgsValidationResult(
            ok=False,
            error_code="disabled_by_policy",
            reason_code="desktop_app_blocked",
            message=(
                f"App {sanitize_audit_text(app_val, max_length=64)!r} is blocked "
                "by desktop_blocked_apps."
            ),
            remediation="Choose an application not listed in desktop_blocked_apps.",
        )

    if lane_confirm_dec is not None:
        return DesktopActArgsValidationResult(
            ok=False,
            error_code="requires_confirmation",
            reason_code=str(getattr(lane_confirm_dec, "reason_code", "ask_first_requires_confirmation")),
            message=str(
                getattr(
                    lane_confirm_dec,
                    "message",
                    "Target desktop app requires explicit confirmation before access.",
                )
            ),
            remediation=(
                "Ask the user to confirm controlling this desktop app, add it to "
                "desktop_allowed_apps, or change browser_desktop_access_mode in Privacy Control Center."
            ),
            execution_lane=str(getattr(lane_confirm_dec, "lane", "")),
            handoff_tool=str(getattr(lane_confirm_dec, "handoff_tool", "")),
            requires_confirmation=True,
        )

    # Validate resolved app/bundle against desktop_allowed_apps & validate_desktop_app.
    raw_allow_entries = tuple(
        str(a).strip() for a in (desktop_allowed_apps or ()) if isinstance(a, str) and str(a).strip()
    )
    non_sensitive_allowed = tuple(a for a in raw_allow_entries if not is_sensitive_system_app(a))
    if raw_allow_entries and not non_sensitive_allowed:
        return DesktopActArgsValidationResult(
            ok=False,
            error_code="disabled_by_policy",
            reason_code="sensitive_system_app_blocked",
            message="Every configured app in desktop_allowed_apps is blocked by the sensitive system apps blocklist.",
            remediation="Configure at least one non-sensitive app in desktop_allowed_apps.",
        )
    safe_allowed = tuple(a for a in non_sensitive_allowed if extract_desktop_app_target_identity(a))
    if raw_allow_entries and not safe_allowed:
        return DesktopActArgsValidationResult(
            ok=False,
            error_code="disabled_by_policy",
            reason_code="app_policy",
            message="Every configured app in desktop_allowed_apps is invalid or disallowed.",
            remediation="Configure at least one valid non-sensitive app in desktop_allowed_apps.",
        )
    if app_val is not None:
        d_cfg_check = DesktopAgentConfig(
            mode=mode_norm,  # type: ignore[arg-type]
            allowed_apps=safe_allowed,
        )
        try:
            validate_desktop_app(app_val, d_cfg_check)
        except DesktopPolicyError as exc:
            return DesktopActArgsValidationResult(
                ok=False,
                error_code="disabled_by_policy",
                reason_code="app_policy",
                message=sanitize_audit_text(str(exc), max_length=180),
                remediation="Choose an approved non-sensitive application in desktop_allowed_apps.",
            )

    return DesktopActArgsValidationResult(
        ok=True,
        action=d_action,
        canonical_args=d_action.to_dict(),
        resolved_app=app_val,
    )


def desktop_action_signature(
    action: DesktopAction,
    *,
    snapshot: DesktopSnapshot | None = None,
) -> str:
    """Compute a deterministic SHA-256 signature uniquely binding one desktop action + target node."""
    if not isinstance(action, DesktopAction):
        raise ContractValidationError("action must be a DesktopAction instance.")
    payload: dict[str, Any] = {
        "kind": action.kind,
        "ref": action.ref.strip() if isinstance(action.ref, str) else None,
        "text": action.text,
        "key": (
            action.key
            if isinstance(action.key, str) and action.key in (" ", "\n", "\r", "\r\n")
            else (
                action.key.lstrip()
                if isinstance(action.key, str) and action.key.endswith(" ") and action.key.strip()
                else (action.key.strip() if isinstance(action.key, str) else None)
            )
        ),
        "app_name": action.app_name.strip().lower() if isinstance(action.app_name, str) else None,
        "delta_y": action.delta_y,
        "target_label": " ".join(action.target_label.strip().lower().split()),
    }
    if snapshot is not None:
        node = snapshot.find_node(action.ref) if action.ref else None
        focused_nodes = [n for n in snapshot.nodes if n.focused]
        ctx: dict[str, Any] = {
            "app_name": snapshot.app_name.strip().lower(),
            "window_title": snapshot.window_title.strip().lower(),
            "node": (
                {
                    "ref": node.ref,
                    "role": node.role.lower(),
                    "title": node.title.strip().lower(),
                    "sensitive": node.sensitive,
                    "enabled": node.enabled,
                }
                if node is not None
                else None
            ),
        }
        if action.ref is None and focused_nodes:
            ctx["focused_nodes"] = [
                {
                    "ref": fn.ref,
                    "role": fn.role.lower(),
                    "title": fn.title.strip().lower(),
                    "sensitive": fn.sensitive,
                }
                for fn in focused_nodes[:4]
            ]
        payload["context"] = ctx
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _signature_matches_any(
    expected_sig: str,
    approved_action_signature: str | None = None,
    approved_action_signatures: Sequence[str] = (),
) -> bool:
    candidates: list[str] = []
    if isinstance(approved_action_signature, str) and approved_action_signature.strip():
        candidates.append(approved_action_signature.strip().lower())
    for item in approved_action_signatures or ():
        if isinstance(item, str) and item.strip():
            candidates.append(item.strip().lower())
    return any(hmac.compare_digest(cand, expected_sig) for cand in candidates)


def check_desktop_action_safety(
    action: DesktopAction,
    snapshot: DesktopSnapshot | None,
    config: DesktopAgentConfig,
    *,
    approved_action_signature: str | None = None,
    approved_action_signatures: Sequence[str] = (),
) -> DesktopActionSafetyDecision:
    """Evaluate a proposed `DesktopAction` against mode, app policy, and irreversible gates."""
    if not isinstance(action, DesktopAction):
        raise ContractValidationError("action must be a DesktopAction instance.")
    if snapshot is not None and not isinstance(snapshot, DesktopSnapshot):
        raise ContractValidationError("snapshot must be a DesktopSnapshot or None.")
    if not isinstance(config, DesktopAgentConfig):
        raise ContractValidationError("config must be a DesktopAgentConfig instance.")

    sig = desktop_action_signature(action, snapshot=snapshot)

    # Mode gate: `off` blocks everything fail-closed.
    if config.mode == "off":
        return DesktopActionSafetyDecision(
            allowed=False,
            decision="block",
            reason="Desktop control is disabled by policy (mode='off').",
            matched_triggers=("desktop_mode_off",),
            signature=sig,
        )

    # App policy gate on snapshot and explicit target app.
    for candidate_app in (
        snapshot.app_name if snapshot is not None else None,
        action.app_name,
    ):
        if candidate_app:
            try:
                validate_desktop_app(candidate_app, config)
            except DesktopPolicyError as exc:
                return DesktopActionSafetyDecision(
                    allowed=False,
                    decision="block",
                    reason=str(exc),
                    matched_triggers=("app_policy",),
                    signature=sig,
                )

    if action.kind in ("inspect", "done"):
        return DesktopActionSafetyDecision(
            allowed=True,
            decision="allow",
            reason=f"Read-only desktop action {action.kind!r} allowed.",
            signature=sig,
        )

    if action.kind == "need_confirm":
        return DesktopActionSafetyDecision(
            allowed=False,
            decision="needs_confirmation",
            reason=action.reason or "Desktop agent requested explicit user confirmation.",
            matched_triggers=("agent_requested_confirmation",),
            signature=sig,
        )

    # Mode gate: `inspect` blocks every mutating desktop action.
    if config.mode == "inspect" and action.kind in MUTATING_DESKTOP_ACTION_KINDS:
        return DesktopActionSafetyDecision(
            allowed=False,
            decision="block",
            reason=(
                f"Mutating desktop action {action.kind!r} is blocked in inspect-only mode "
                "(set mode='interactive_confirm' to allow confirmed interaction)."
            ),
            matched_triggers=("inspect_only_mode",),
            signature=sig,
        )

    # Node resolution check when targeting a ref with an active snapshot.
    matched_node = snapshot.find_node(action.ref) if (snapshot is not None and action.ref) else None
    if action.kind in ("click_ref", "double_click_ref", "type_ref") and snapshot is not None and matched_node is None:
        return DesktopActionSafetyDecision(
            allowed=False,
            decision="block",
            reason=f"Target desktop node ref {action.ref!r} not found in snapshot.",
            matched_triggers=("unresolved_node_ref",),
            signature=sig,
        )

    # Inspect irreversible keywords, focused UI controls, keyboard activation, and secure/password fields.
    focused_nodes = [n for n in snapshot.nodes if n.focused] if snapshot is not None else []
    fragments: list[str] = []
    for raw in (action.target_label, action.text, action.reason, action.key):
        if isinstance(raw, str) and raw.strip():
            fragments.append(raw.strip())
    if matched_node is not None:
        for raw in (matched_node.title, matched_node.description, matched_node.value, matched_node.role):
            if raw.strip():
                fragments.append(raw.strip())
    if action.kind == "press_key":
        for fnode in focused_nodes:
            for raw in (fnode.title, fnode.description, fnode.role):
                if raw.strip():
                    fragments.append(raw.strip())
    combined = "\n".join(fragments)

    triggers: list[str] = []
    if _is_secure_node(matched_node) or (
        action.kind == "press_key" and any(_is_secure_node(fn) for fn in focused_nodes)
    ):
        triggers.append("secure_field")
    for kw in config.irreversible_keywords:
        if _compile_word_boundary_pattern(kw).search(combined):
            triggers.append(f"keyword:{kw}")

    # Sensitive shortcut chord guard (paste, open, Go to Folder, Spotlight, app-switch, quit, close).
    shortcut_trigger = _classify_sensitive_desktop_shortcut(
        action.key if action.kind == "press_key" else None
    )
    if shortcut_trigger:
        triggers.append(shortcut_trigger)

    # Keyboard submit/activation guard: Enter/Return/\n/\r (and Space on risky focused buttons)
    # can submit forms or activate Send/Pay/Delete dialogs without explicit click confirmation.
    is_enter_key, is_space_key = _classify_desktop_activation_key(
        action.key if action.kind == "press_key" else None
    )
    has_submit_newline = action.kind == "type_ref" and bool(
        isinstance(action.text, str) and ("\n" in action.text or "\r" in action.text)
    )
    if is_enter_key:
        # Enter/Return in desktop apps can activate default Submit/Send/Pay/Delete buttons or dialogs.
        triggers.append("key_submit:enter")
    elif has_submit_newline:
        triggers.append("key_submit:newline")
    elif is_space_key:
        window_has_risky_button = False
        if snapshot is not None:
            for nd in snapshot.nodes:
                nd_blob = f"{nd.title}\n{nd.description}\n{nd.role}"
                if _is_activatable_button_node(nd) and any(
                    _compile_word_boundary_pattern(kw).search(nd_blob) for kw in config.irreversible_keywords
                ):
                    window_has_risky_button = True
                    break
        focused_is_risky_button = any(
            _is_activatable_button_node(fn)
            and (
                _is_secure_node(fn)
                or any(
                    _compile_word_boundary_pattern(kw).search(f"{fn.title}\n{fn.description}\n{fn.role}")
                    for kw in config.irreversible_keywords
                )
            )
            for fn in focused_nodes
        )
        if (
            focused_is_risky_button
            or snapshot is None
            or (not focused_nodes and window_has_risky_button)
        ):
            triggers.append("key_submit:space")

    if config.confirm_all_mutations and action.kind in MUTATING_DESKTOP_ACTION_KINDS and not triggers:
        triggers.append("confirm_all_mutations")

    if triggers:
        if _signature_matches_any(
            sig,
            approved_action_signature=approved_action_signature,
            approved_action_signatures=approved_action_signatures,
        ):
            return DesktopActionSafetyDecision(
                allowed=True,
                decision="allow",
                reason="Desktop action explicitly pre-approved by exact signature.",
                matched_triggers=tuple(triggers),
                signature=sig,
            )
        return DesktopActionSafetyDecision(
            allowed=False,
            decision="needs_confirmation",
            reason=(
                f"Blocked irreversible or guarded desktop action ({', '.join(triggers)}); "
                f"explicit confirmation required for signature {sig[:12]}."
            ),
            matched_triggers=tuple(triggers),
            signature=sig,
        )

    return DesktopActionSafetyDecision(
        allowed=True,
        decision="allow",
        reason="Desktop action passed harness safety gates.",
        signature=sig,
    )


# ---------------------------------------------------------------------------
# Portable Desktop AX+SoM Privacy Controller
# ---------------------------------------------------------------------------


class DesktopPrivacyController:
    """Portable AX+SoM desktop controller enforcing local PII masking, policy modes, and focus locking."""

    def __init__(
        self,
        driver: DesktopDriver,
        *,
        config: DesktopAgentConfig | None = None,
        acquire_focus_lock: FocusLockFn | None = None,
    ) -> None:
        if not isinstance(driver, DesktopDriver):
            raise ContractValidationError("driver must implement DesktopDriver.")
        self.driver = driver
        self.config = config if config is not None else DesktopAgentConfig()
        if not isinstance(self.config, DesktopAgentConfig):
            raise ContractValidationError("config must be a DesktopAgentConfig instance.")
        if acquire_focus_lock is not None and not callable(acquire_focus_lock):
            raise ContractValidationError("acquire_focus_lock must be callable or None.")
        self._acquire_focus_lock = acquire_focus_lock

    def inspect(
        self,
        *,
        app_name: str | None = None,
        session: AirlockSession | None = None,
    ) -> DesktopAgentResult:
        """Capture and locally PII-mask an AX+SoM desktop snapshot (0 cloud bytes)."""
        if self.config.mode == "off":
            return DesktopAgentResult(
                status="blocked_policy",
                summary="Desktop control is disabled by policy (mode='off').",
                error="desktop_mode_off",
            )
        if app_name is not None:
            try:
                validate_desktop_app(app_name, self.config)
            except DesktopPolicyError as exc:
                return DesktopAgentResult(
                    status="blocked_policy",
                    summary=str(exc),
                    error="app_policy",
                )

        try:
            raw_snap = self.driver.capture_snapshot(app_name=app_name)
        except Exception as exc:  # noqa: BLE001
            return DesktopAgentResult(
                status="error",
                summary="",
                error=f"Failed to capture desktop snapshot: {sanitize_audit_text(str(exc), max_length=160)}",
            )
        if not isinstance(raw_snap, DesktopSnapshot):
            return DesktopAgentResult(
                status="error",
                summary="",
                error="driver.capture_snapshot() did not return a DesktopSnapshot.",
            )

        try:
            validate_desktop_app(raw_snap.app_name, self.config)
        except DesktopPolicyError as exc:
            return DesktopAgentResult(
                status="blocked_policy",
                summary=str(exc),
                error="app_policy",
            )

        if self.config.mask_pii:
            try:
                masked = mask_desktop_snapshot(
                    raw_snap,
                    session=session,
                    custom_strip_terms=self.config.custom_strip_terms,
                    max_chars=self.config.max_snapshot_chars,
                )
            except AirlockSecurityError as exc:
                return DesktopAgentResult(
                    status="blocked_leak",
                    summary="Desktop snapshot blocked by outbound privacy leak guard.",
                    error=str(exc),
                )
            return DesktopAgentResult(
                status="ok",
                summary=f"Captured masked AX+SoM snapshot of {masked.snapshot.app_name} ({len(masked.snapshot.nodes)} nodes).",
                masked_snapshot=masked.snapshot,
                sanitized_snapshot_text=masked.sanitized_text,
                entities_masked_counts=masked.entities_masked_counts,
                hidden_items=masked.hidden_items,
            )

        sanitized_text = sanitize_desktop_snapshot(raw_snap, max_chars=self.config.max_snapshot_chars)
        return DesktopAgentResult(
            status="ok",
            summary=f"Captured AX+SoM snapshot of {raw_snap.app_name} ({len(raw_snap.nodes)} nodes).",
            masked_snapshot=raw_snap,
            sanitized_snapshot_text=sanitized_text,
        )

    def execute(
        self,
        action: DesktopAction,
        *,
        snapshot: DesktopSnapshot | None = None,
        approved_action_signature: str | None = None,
        approved_action_signatures: Sequence[str] = (),
        session: AirlockSession | None = None,
    ) -> DesktopAgentResult:
        """Validate, focus-lock, execute one `DesktopAction`, and return a masked post-action snapshot."""
        if not isinstance(action, DesktopAction):
            raise ContractValidationError("action must be a DesktopAction instance.")

        if action.kind == "inspect":
            return self.inspect(app_name=action.app_name, session=session)

        if self.config.mode == "off":
            return DesktopAgentResult(
                status="blocked_policy",
                summary="Desktop control is disabled by policy (mode='off').",
                error="desktop_mode_off",
            )

        # Capture a snapshot if none was supplied so policy/node/app checks have live context.
        active_snap = snapshot
        if active_snap is None and action.kind in MUTATING_DESKTOP_ACTION_KINDS:
            try:
                active_snap = self.driver.capture_snapshot(app_name=action.app_name)
            except Exception as exc:  # noqa: BLE001
                return DesktopAgentResult(
                    status="error",
                    summary="",
                    error=f"Failed to capture pre-action desktop snapshot: {sanitize_audit_text(str(exc), max_length=160)}",
                )

        safety = check_desktop_action_safety(
            action,
            active_snap,
            self.config,
            approved_action_signature=approved_action_signature,
            approved_action_signatures=approved_action_signatures,
        )
        if not safety.allowed:
            if safety.decision == "block":
                return DesktopAgentResult(
                    status="blocked_policy",
                    summary=safety.reason,
                    error=",".join(safety.matched_triggers) or "blocked_policy",
                )
            return DesktopAgentResult(
                status="needs_confirmation",
                summary=safety.reason,
                pending_action=action,
                pending_action_signature=safety.signature,
                requires_confirmation=True,
                warnings=(safety.reason,),
            )

        if action.kind == "done":
            return DesktopAgentResult(
                status="ok",
                summary=action.text or action.reason or "Done.",
            )

        # Re-hydrate Airlock placeholders locally right before dispatching to the local OS driver.
        driver_action = action
        if session is not None and action.text:
            local_text = session.rehydrate(action.text)
            if local_text != action.text:
                driver_action = DesktopAction(
                    kind=action.kind,
                    ref=action.ref,
                    text=local_text,
                    key=action.key,
                    app_name=action.app_name,
                    delta_y=action.delta_y,
                    target_label=action.target_label,
                    reason=action.reason,
                )

        target_app = (
            action.app_name
            or (active_snap.app_name if active_snap is not None else "desktop")
        )
        lock_reason = f"desktop:{target_app}:{action.kind}"
        lock_ctx = (
            self._acquire_focus_lock(lock_reason)
            if self._acquire_focus_lock is not None
            else contextlib.nullcontext()
        )
        try:
            with lock_ctx:
                self.driver.execute_action(driver_action)
        except DesktopPolicyError as exc:
            return DesktopAgentResult(
                status="blocked_policy",
                summary=sanitize_audit_text(str(exc), max_length=160),
                error=sanitize_audit_text(str(exc), max_length=160),
            )
        except Exception as exc:  # noqa: BLE001
            return DesktopAgentResult(
                status="error",
                summary="",
                error=f"Desktop driver execution failed: {sanitize_audit_text(str(exc), max_length=160)}",
            )

        consumed_sig = safety.signature if safety.matched_triggers else None
        # Capture and mask post-action snapshot so callers only see masked AX-tree data.
        post = self.inspect(app_name=action.app_name, session=session)
        if post.status != "ok":
            return DesktopAgentResult(
                status=post.status,
                summary=post.summary,
                consumed_action_signature=consumed_sig,
                executed_actions=(action,),
                warnings=post.warnings,
                error=post.error,
            )
        return DesktopAgentResult(
            status="ok",
            summary=f"Executed {action.kind} cleanly. {post.summary}",
            masked_snapshot=post.masked_snapshot,
            sanitized_snapshot_text=post.sanitized_snapshot_text,
            consumed_action_signature=consumed_sig,
            executed_actions=(action,),
            entities_masked_counts=post.entities_masked_counts,
            hidden_items=post.hidden_items,
            warnings=post.warnings,
        )


LocalDesktopAgent = DesktopPrivacyController


__all__ = [
    "DEFAULT_BLOCKED_DESKTOP_APPS",
    "DEFAULT_DESKTOP_IRREVERSIBLE_KEYWORDS",
    "DESKTOP_SNAPSHOT_CLOSE_TAG",
    "DESKTOP_SNAPSHOT_OPEN_TAG",
    "DesktopActArgsValidationResult",
    "DesktopAction",
    "DesktopActionKind",
    "DesktopActionSafetyDecision",
    "DesktopAgentConfig",
    "DesktopAgentError",
    "DesktopAgentResult",
    "DesktopControlMode",
    "DesktopDriver",
    "DesktopNode",
    "DesktopPolicyError",
    "DesktopPrivacyController",
    "DesktopRunStatus",
    "DesktopSafetyDecisionKind",
    "DesktopSnapshot",
    "FocusLockFn",
    "LocalDesktopAgent",
    "MUTATING_DESKTOP_ACTION_KINDS",
    "MaskedDesktopSnapshot",
    "SENSITIVE_SYSTEM_APPS_BLOCKLIST",
    "VALID_DESKTOP_ACTION_KINDS",
    "VALID_DESKTOP_CONTROL_MODES",
    "VALID_DESKTOP_RUN_STATUSES",
    "check_desktop_action_safety",
    "desktop_action_signature",
    "extract_desktop_app_target_identity",
    "is_sensitive_system_app",
    "mask_desktop_snapshot",
    "matches_desktop_blocked_apps",
    "parse_and_validate_desktop_act_args",
    "sanitize_desktop_snapshot",
    "validate_desktop_app",
]
