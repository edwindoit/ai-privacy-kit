"""Tool-Call & Multimodal Pass-Through + Safe Restore Core Engine (Python 3 stdlib only).

Portable, zero-dependency Layer-A foundation for tool-calling and multimodal
requests passing through the Local Airlock:

1. **Default-Deny Tool Sink Classifier** (``ToolSinkPolicy``, ``classify_tool_sink``):
   - Only explicitly allowlisted local file/search/edit tools and shell tools
     whose commands or ``argv`` vectors pass the unified POSIX shell lexer and
     strict default-deny local command allowlist (``inspect_shell_command_for_egress``)
     may restore reversible placeholders (``sink_policy="full"``).
   - Network/web/browser tools, unknown tools, non-allowlisted shell binaries
     (including interpreters, subshells, wrappers, and encoders), and MCP tools
     default to ``sink_policy="none"`` (placeholders remain masked).
   - MCP tools (``mcp__<server>__<tool>``) support provenance-scoped restoration:
     only placeholders whose provenance explicitly matches ``<server>`` may be
     restored; all other placeholders stay masked.
2. **Syntax-Aware Safe Restoration** (``restore_tool_call_arguments``):
   - Never regex-restores raw JSON strings inline; strictly parses JSON first
     (failing closed on malformed, non-container, or over-nested JSON) and
     re-serializes with ``json.dumps(..., ensure_ascii=False)``.
   - Enforces the Hard Safety Floor invariant: permanently redacted markers
     (``[SECRET_REDACTED]``, ``[IBAN_REDACTED]``, ``[NATIONAL_ID_REDACTED]``,
     ``[CARD_REDACTED]``, ``[LOCAL_PATH_REDACTED]``, etc.) are never restored.
   - Uses ONE unified POSIX shell lexer (``_scan_shell_command``) for both
     egress/allowlist inspection and context-aware placeholder escaping
     (unquoted ``shlex.quote``, single-quote safe escape, double-quote
     metacharacter escape without ``!`` corruption, and fail-closed rejection
     on control chars, heredocs, process/command substitutions, or unclosed quotes).
3. **Structured Protocol Masking & Multimodal Image Interception**:
   - ``decode_bounded_base64_image`` and ``parse_image_data_uri`` enforce strict
     pre-decode size caps and block remote ``http(s)://``, ``file://``, ``ftp://``,
     and protocol-relative ``//`` image URLs (zero SSRF).
   - ``mask_tool_definitions``, ``mask_openai_request_content``, and
     ``mask_anthropic_request_content`` share a unified ``_OutboundMaskContext``,
     enforce strict JSON depth caps fail-closed, mask dict keys, schema titles,
     refusals, and unknown/extended blocks, and preserve ONLY validly signed
     Anthropic ``thinking`` / ``redacted_thinking`` blocks while auditing them.
4. **Buffered Streaming Tool-Call Aggregators**:
   - ``OpenAIToolCallStreamBuffer`` and ``AnthropicToolCallStreamBuffer`` pass
     text/thinking deltas immediately while buffering chunked tool-call fields
     under a strict byte cap accounting for all buffered metadata and payloads,
     validating non-bool integer indices, restoring only on complete valid
     boundaries, and dropping truncated/invalid tool calls fail-closed.
"""

from __future__ import annotations

import base64
import binascii
import copy
import json
import posixpath
import re
import shlex
from dataclasses import dataclass, field
from typing import Any, Callable, Literal, Mapping, NamedTuple, Sequence

from .airlock import (
    AirlockSecurityError,
    AirlockSession,
    EntitySpan,
    TYPED_TOKEN_RE,
    _is_word_char,
    _needs_word_boundary,
)
from .contracts import (
    ContractValidationError,
    CoreGatewayError,
    EgressBlockedError,
)
from .telemetry import sanitize_audit_text
from .vision_reader import (
    DEFAULT_MAX_IMAGE_BYTES,
    ImageReadResult,
    LocalVisionReader,
    VisionSecurityError,
    detect_image_mime_type,
    hard_scrub_extracted_text,
)


ToolSinkMode = Literal["full", "none"]
TextTransformFn = Callable[[str], str]
RehydrateFn = Callable[[str], str]
ImageHandlerFn = Callable[[bytes, str | None, str], ImageReadResult]

DEFAULT_MAX_TOOL_BUFFER_BYTES = 1 * 1024 * 1024  # 1 MiB
DEFAULT_MAX_STREAM_TOOL_CALLS = 64

# Permanently redacted Hard Safety Floor markers — NEVER restored anywhere.
_HARD_FLOOR_MARKER_RE = re.compile(r"\[[A-Z][A-Z0-9_]*_REDACTED(?:_\d+)?\]")
# Require an underscore so valid shell `<<EOF>>out` syntax is never mistaken for a placeholder,
# while both Phase 3 typed tokens (`<<PERSON_a1b2c3_12345>>`) and HMAC tokens (`<<PERSON_7f3a9c2e>>`) match.
_GENERIC_PLACEHOLDER_RE = re.compile(
    r"<<[A-Z][A-Z0-9_]{1,40}_[A-Za-z0-9_-]{1,48}>>"
)

# Built-in default-deny tool sink catalogs (all canonicalized to lowercase).
DEFAULT_LOCAL_FULL_TOOLS: frozenset[str] = frozenset({
    "read", "grep", "glob", "edit", "write", "multiedit", "notebookedit",
    "str_replace_editor", "view_file", "read_file", "write_file", "write_to_file",
    "edit_file", "replace_file_content", "multi_replace_file_content",
    "find_by_name", "grep_search", "list_dir", "ls", "todowrite", "taskupdate",
})

DEFAULT_SHELL_TOOLS: frozenset[str] = frozenset({
    "bash", "shell", "exec", "run_command", "execute_command", "terminal",
})

DEFAULT_DENIED_NETWORK_TOOLS: frozenset[str] = frozenset({
    "websearch", "webfetch", "web_search", "web_fetch", "web_browse", "fetch",
    "http", "http_request", "browser", "browse", "open_url", "curl", "wget",
    "search_web", "read_url_content", "send_email", "send_message", "slack_post",
    "webhook", "upload",
})

_SHELL_COMMAND_KEYS: frozenset[str] = frozenset({
    "command", "cmd", "commandline", "command_line", "script",
})
_SHELL_ARGV_KEYS: frozenset[str] = frozenset({"argv", "args"})
_SHELL_ENV_KEYS: frozenset[str] = frozenset({"env", "environment", "env_vars"})

# Strict default-deny local shell binary allowlist.
# Every binary NOT in this set (including sh/bash/zsh/python/node/perl/ruby/php/awk/
# sed/ag/pytest/jest/vitest/env/xargs/nohup/timeout/command/npx/npm/pip/docker/curl/
# wget/nc/ssh/scp/rsync/base64/xxd/od/etc.) is DENIED (`sink_policy="none"`) by default.
_SAFE_LOCAL_SHELL_BINARIES: frozenset[str] = frozenset({
    "ls", "cat", "head", "tail", "rg", "grep", "egrep", "fgrep", "fd",
    "wc", "sort", "uniq", "cut", "tr", "diff", "cmp", "comm", "echo", "printf",
    "mkdir", "cp", "mv", "rm", "touch", "stat", "file", "pwd", "cd", "tree",
    "dirname", "basename", "realpath", "true", "false", "test", "[",
    "find", "git",
})

_SAFE_BINARY_DIRS: frozenset[str] = frozenset({"/bin", "/usr/bin", "/opt/homebrew/bin"})

_SAFE_GIT_SUBCOMMANDS: frozenset[str] = frozenset({
    "status", "diff", "log", "show", "branch", "rev-parse", "blame", "grep",
    "ls-files", "add", "commit", "checkout", "switch", "stash", "tag", "merge",
    "rebase", "restore", "reset", "cherry-pick", "describe", "shortlog", "rev-list",
})

_SAFE_GIT_GLOBAL_BOOL_FLAGS: frozenset[str] = frozenset({
    "--no-pager", "--no-optional-locks", "--literal-pathspecs",
    "--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs",
})

_SAFE_GIT_REBASE_LONG_FLAGS: frozenset[str] = frozenset({
    "--continue", "--abort", "--skip", "--quit", "--show-current-patch",
    "--onto", "--root", "--quiet", "--verbose", "--stat", "--no-stat",
    "--autostash", "--no-autostash", "--autosquash", "--no-autosquash",
    "--ff-only", "--no-ff", "--force-rebase", "--keep-base",
    "--reapply-cherry-picks", "--no-reapply-cherry-picks",
    "--update-refs", "--no-update-refs",
})

_GIT_NETWORK_SUBCOMMANDS: frozenset[str] = frozenset({
    "push", "fetch", "pull", "clone", "remote", "ls-remote", "submodule",
    "send-email", "request-pull", "http-fetch", "http-push",
    "daemon", "http-backend", "upload-pack", "receive-pack",
})

_DISALLOWED_SHELL_KEYWORDS: frozenset[str] = frozenset({
    "function", "coproc", "let", "eval", "exec", "source", ".", "alias", "shopt",
    "declare", "typeset", "export", "unset", "set", "if", "then", "else", "elif",
    "fi", "for", "select", "while", "until", "do", "done", "case", "esac", "in",
    "time", "!", "[[",
})

# Used strictly for telemetry reason tagging (`kept_masked_network_guard` vs
# `kept_masked_shell_evasion_guard`); everything outside `_SAFE_LOCAL_SHELL_BINARIES` is denied.
_KNOWN_NETWORK_BINARIES: frozenset[str] = frozenset({
    "curl", "wget", "fetch", "http", "https", "httpie", "xh", "ssh", "scp", "sftp",
    "rsync", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "lftp", "tftp",
    "dig", "nslookup", "host", "ping", "ping6", "traceroute", "traceroute6", "mtr",
    "whois", "nmap", "aws", "gcloud", "az", "gh", "hub", "sendmail", "mail", "mailx",
    "mutt", "tailscale", "ngrok", "cloudflared", "twine", "rclone", "s3cmd", "gsutil",
    "aria2c", "lynx", "w3m", "links", "smbclient", "rpcclient", "slogin", "rsh",
    "rcp", "rlogin", "npm", "pnpm", "yarn", "npx", "pip", "pip3", "pipx", "uv",
    "poetry", "docker", "podman", "nerdctl", "cargo", "gem", "brew", "apt",
    "apt-get", "yum", "dnf", "apk",
})

# Strictly inert locale/color/timezone env vars permitted in leading `VAR=val cmd`
# and shell tool `env`/`environment`/`env_vars` mappings.
_SAFE_LEADING_ENV_VARS: frozenset[str] = frozenset({
    "LC_ALL", "LANG", "LC_CTYPE", "LC_COLLATE", "TZ", "NO_COLOR", "CLICOLOR", "TERM", "CI",
})

_FIND_DISALLOWED_FLAGS: frozenset[str] = frozenset({
    "-exec", "-execdir", "-ok", "-okdir", "-fls", "-fprint", "-fprint0", "-fprintf",
})

_URL_SCHEME_RE = re.compile(
    r"(?:https?|ftps?|sftp|wss?|gopher|ldaps?|ssh|scp|telnet)://",
    re.IGNORECASE,
)
_DEV_NET_SOCKET_RE = re.compile(r"/dev/(?:tcp|udp)/", re.IGNORECASE)
_IFS_VAR_RE = re.compile(r"\$(?:\{IFS[^}]*\}|IFS(?![A-Za-z0-9_]))")
_PRINTF_BYTE_ESCAPE_RE = re.compile(r"\\(?:x[0-9a-fA-F]{2}|[0-7]{2,3}|u[0-9a-fA-F]{4})")
_ENV_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)
_SAFE_TYPE_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")

# Data URI regex: strictly `data:image/<subtype>;base64,<payload>`.
_DATA_IMAGE_URI_RE = re.compile(
    r"^data:(image/[a-z0-9.+-]+);base64,([\s\S]*)$",
    re.IGNORECASE,
)
_BLOCKED_IMAGE_MIMES: frozenset[str] = frozenset({"image/svg+xml", "image/svg"})

# Characters requiring backslash escaping inside POSIX double-quoted strings
# (never escape `!`, which POSIX /bin/sh and non-interactive /bin/bash -c preserve as literal `\!`).
_DOUBLE_QUOTE_ESCAPE_CHARS: frozenset[str] = frozenset({'\\', '"', '`', '$'})

_MAX_JSON_WALK_DEPTH = 64


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class ToolRestoreError(CoreGatewayError):
    """Base error for tool-call masking, restoration, and multimodal protocol failures."""


class ToolProtocolError(ToolRestoreError):
    """Raised fail-closed on blocked image URLs, invalid base64, depth overflow, or stream errors."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "invalid_tool_protocol",
        http_status: int = 400,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.http_status = int(http_status)


class ImagePolicyBlockedError(EgressBlockedError, ToolRestoreError):
    """Raised fail-closed when an image cannot be forwarded under active image privacy policy."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "image_blocked_by_policy",
        http_status: int = 403,
        image_result: ImageReadResult | None = None,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.http_status = int(http_status)
        self.image_result = image_result


# ---------------------------------------------------------------------------
# Contracts & Result Dataclasses
# ---------------------------------------------------------------------------


def _normalize_tool_name(name: Any) -> str:
    return name.strip().lower() if isinstance(name, str) else ""


def _normalize_provenance_map(
    raw: Mapping[str, Any] | None,
) -> dict[str, frozenset[str]] | None:
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        raise ContractValidationError("mcp_provenance must be a mapping or None.")
    out: dict[str, frozenset[str]] = {}
    for token, servers in raw.items():
        if not isinstance(token, str) or not token.strip():
            continue
        if isinstance(servers, str):
            norm_servers = frozenset({servers.strip().lower()}) if servers.strip() else frozenset()
        elif isinstance(servers, (frozenset, set, list, tuple)):
            norm_servers = frozenset(
                s.strip().lower() for s in servers if isinstance(s, str) and s.strip()
            )
        else:
            raise ContractValidationError(
                f"mcp_provenance[{token!r}] must be a set/sequence/str of server IDs."
            )
        if norm_servers:
            out[token.strip()] = norm_servers
    return out


def _parse_mcp_server(canonical_tool_name: str) -> str | None:
    if not canonical_tool_name.startswith("mcp__"):
        return None
    parts = canonical_tool_name.split("__")
    if len(parts) < 3:
        return None
    server = parts[1].strip().lower()
    tool_leaf = "__".join(parts[2:]).strip()
    return server if (server and tool_leaf) else None


@dataclass(frozen=True)
class ToolSinkPolicy:
    """Default-deny tool sink classification and MCP provenance policy."""

    local_full_tools: frozenset[str] = DEFAULT_LOCAL_FULL_TOOLS
    shell_tools: frozenset[str] = DEFAULT_SHELL_TOOLS
    denied_network_tools: frozenset[str] = DEFAULT_DENIED_NETWORK_TOOLS
    tool_aliases: Mapping[str, str] = field(default_factory=dict)
    extra_full_tools: frozenset[str] = frozenset()
    extra_denied_tools: frozenset[str] = frozenset()
    mcp_provenance: Mapping[str, frozenset[str]] | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.tool_aliases, Mapping):
            raise ContractValidationError("tool_aliases must be a mapping.")
        object.__setattr__(self, "local_full_tools", frozenset(_normalize_tool_name(t) for t in self.local_full_tools if _normalize_tool_name(t)))
        object.__setattr__(self, "shell_tools", frozenset(_normalize_tool_name(t) for t in self.shell_tools if _normalize_tool_name(t)))
        object.__setattr__(self, "denied_network_tools", frozenset(_normalize_tool_name(t) for t in self.denied_network_tools if _normalize_tool_name(t)))
        object.__setattr__(self, "extra_full_tools", frozenset(_normalize_tool_name(t) for t in self.extra_full_tools if _normalize_tool_name(t)))
        object.__setattr__(self, "extra_denied_tools", frozenset(_normalize_tool_name(t) for t in self.extra_denied_tools if _normalize_tool_name(t)))
        object.__setattr__(
            self,
            "tool_aliases",
            {
                _normalize_tool_name(k): _normalize_tool_name(v)
                for k, v in self.tool_aliases.items()
                if _normalize_tool_name(k) and _normalize_tool_name(v)
            },
        )
        object.__setattr__(self, "mcp_provenance", _normalize_provenance_map(self.mcp_provenance))


@dataclass(frozen=True)
class ShellInspectionResult:
    """Result of shell egress and strict allowlist inspection."""

    safe: bool
    reason: str
    matched_rule: str | None = None


@dataclass(frozen=True)
class ToolSinkClassification:
    """Result of default-deny tool sink classification."""

    raw_tool_name: str
    canonical_tool_name: str
    sink_policy: ToolSinkMode
    reason: str
    is_shell_tool: bool = False
    mcp_server: str | None = None
    allowed_placeholders: frozenset[str] | None = None
    matched_rule: str | None = None


@dataclass(frozen=True)
class ToolRestoreDecision:
    """Structured tool-call restoration result with metadata-only telemetry export."""

    tool_name: str
    canonical_tool_name: str
    sink_policy: ToolSinkMode
    decision: str
    restored_count: int = 0
    blocked_count: int = 0
    restored_arguments_json: str = ""
    restored_input_dict: dict[str, Any] | list[Any] | None = None
    mcp_server: str | None = None
    matched_rule: str | None = None

    def to_audit_dict(self) -> dict[str, Any]:
        """Return strictly metadata-only telemetry dict (NEVER contains raw arguments or PII)."""
        return {
            "tool_name": sanitize_audit_text(self.tool_name, max_length=96),
            "canonical_tool_name": sanitize_audit_text(self.canonical_tool_name, max_length=96),
            "sink_policy": self.sink_policy,
            "decision": self.decision,
            "restored_count": self.restored_count,
            "blocked_count": self.blocked_count,
            "mcp_server": sanitize_audit_text(self.mcp_server, max_length=64) if self.mcp_server else None,
            "matched_rule": sanitize_audit_text(self.matched_rule, max_length=64) if self.matched_rule else None,
        }


class MaskedToolsResult(NamedTuple):
    """Result of masking OpenAI or Anthropic tool schema definitions."""

    tools: list[dict[str, Any]]
    audit_texts: tuple[str, ...]


@dataclass(frozen=True)
class MaskedProtocolRequest:
    """Result of masking a structured OpenAI or Anthropic request payload."""

    protocol: Literal["openai", "anthropic"]
    payload: dict[str, Any]
    audit_texts: tuple[str, ...]
    image_results: tuple[ImageReadResult, ...] = ()
    masked_entity_counts: dict[str, int] = field(default_factory=dict)
    permanently_removed_counts: dict[str, int] = field(default_factory=dict)
    warnings: tuple[str, ...] = ()
    tool_count: int = 0
    image_count: int = 0


# ---------------------------------------------------------------------------
# Strict JSON Helpers
# ---------------------------------------------------------------------------


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {token!r}")


def _parse_strict_json(raw: str) -> Any:
    return json.loads(raw, parse_constant=_reject_json_constant)


def _raise_json_depth_exceeded(kind: str = "JSON") -> None:
    raise ToolProtocolError(
        f"{kind} nesting depth exceeded maximum allowed depth ({_MAX_JSON_WALK_DEPTH}).",
        error_code="json_depth_exceeded",
        http_status=400,
    )


def _bounded_json_copy(node: Any, *, max_depth: int = _MAX_JSON_WALK_DEPTH) -> Any:
    """Deep-copy a JSON-like structure with a strict depth bound (fail-closed before recursing)."""

    def _copy(val: Any, depth: int) -> Any:
        if depth > max_depth:
            _raise_json_depth_exceeded("JSON")
        if val is None or isinstance(val, (bool, int, float, str, bytes)):
            return val
        if isinstance(val, Mapping):
            if depth >= max_depth and val:
                _raise_json_depth_exceeded("JSON")
            return {_copy(k, depth + 1): _copy(v, depth + 1) for k, v in val.items()}
        if isinstance(val, list):
            if depth >= max_depth and val:
                _raise_json_depth_exceeded("JSON")
            return [_copy(item, depth + 1) for item in val]
        if isinstance(val, tuple):
            if depth >= max_depth and val:
                _raise_json_depth_exceeded("JSON")
            return tuple(_copy(item, depth + 1) for item in val)
        if isinstance(val, set):
            if depth >= max_depth and val:
                _raise_json_depth_exceeded("JSON")
            return {_copy(item, depth + 1) for item in val}
        if isinstance(val, frozenset):
            if depth >= max_depth and val:
                _raise_json_depth_exceeded("JSON")
            return frozenset(_copy(item, depth + 1) for item in val)
        return copy.deepcopy(val)

    try:
        return _copy(node, 0)
    except RecursionError as exc:
        _raise_json_depth_exceeded("JSON")
        raise AssertionError("unreachable") from exc  # pragma: no cover


# ---------------------------------------------------------------------------
# Unified POSIX Shell Lexer & Strict Default-Deny Local Command Allowlist
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _PlaceholderSpan:
    start: int
    end: int
    raw_token: str
    canonical_token: str
    real_value: str | None


@dataclass(frozen=True)
class _ShellWord:
    raw: str
    unquoted: str
    has_quotes: bool = False
    has_backslash: bool = False
    has_unquoted_or_dq_dollar: bool = False
    has_unquoted_glob: bool = False
    has_unquoted_brace: bool = False
    has_placeholder: bool = False


@dataclass(frozen=True)
class _ShellSegment:
    words: tuple[_ShellWord, ...]
    redirects: tuple[_ShellWord, ...] = ()


@dataclass(frozen=True)
class _ShellScanResult:
    segments: tuple[_ShellSegment, ...] = ()
    span_contexts: Mapping[int, str] = field(default_factory=dict)
    error_reason: str | None = None
    error_rule: str | None = None


def _scan_err(rule: str, *, network: bool = False) -> _ShellScanResult:
    return _ShellScanResult(
        error_reason="kept_masked_network_guard" if network else "kept_masked_shell_evasion_guard",
        error_rule=rule,
    )


def _deny_shell(rule: str, *, network: bool = False) -> ShellInspectionResult:
    return ShellInspectionResult(
        safe=False,
        reason="kept_masked_network_guard" if network else "kept_masked_shell_evasion_guard",
        matched_rule=rule,
    )


def _detect_default_placeholder_bounds(command: str) -> dict[int, int]:
    """Locate non-overlapping typed/generic `<<...>>` placeholder spans (excluding Hard Safety Floor)."""
    hard_bounds = [(m.start(), m.end()) for m in _HARD_FLOOR_MARKER_RE.finditer(command)]
    candidates: list[tuple[int, int]] = []
    for pat in (TYPED_TOKEN_RE, _GENERIC_PLACEHOLDER_RE):
        for m in pat.finditer(command):
            s, e = m.start(), m.end()
            if not any(hs < e and s < he for hs, he in hard_bounds):
                candidates.append((s, e))
    if not candidates:
        return {}
    candidates.sort(key=lambda pair: (-(pair[1] - pair[0]), pair[0]))
    accepted: list[tuple[int, int]] = []
    for s, e in candidates:
        if not any(a_s < e and s < a_e for a_s, a_e in accepted):
            accepted.append((s, e))
    return dict(accepted)


def _scan_shell_command(
    command: str,
    *,
    span_by_start: Mapping[int, int] | None = None,
) -> _ShellScanResult:
    """Unified single-pass POSIX shell lexer for allowlist/egress checks and quote-aware restore.

    - Consumes leading and inline redirections (including IO_NUMBERs and `&>`/`&>>`)
      without ever placing redirection paths or FDs into command `words[0]`.
    - Fails closed on URLs, `/dev/tcp/`/`/dev/udp/`, heredocs (`<<`/`<<-`),
      here-strings (`<<<`), process substitutions (`<(`/`>(`), command substitutions
      (`$(`/backticks), ANSI-C/locale quotes (`$'...'`/`$"..."`), `$IFS`,
      arithmetic `((`, extended test `[[`, function definitions `f()`, or unclosed
      quotes/expansions.
    - Records exact quote context (`UNQUOTED`, `SINGLE`, `DOUBLE`, or `UNSAFE`) for
      every placeholder span in `span_by_start`.
    """
    if not isinstance(command, str) or not command.strip():
        return _scan_err("empty_shell_command")
    if "\x00" in command:
        return _scan_err("nul_byte")
    if _URL_SCHEME_RE.search(command):
        return _scan_err("url_scheme", network=True)
    if _DEV_NET_SOCKET_RE.search(command):
        return _scan_err("dev_socket", network=True)

    active_spans: Mapping[int, int] = (
        _detect_default_placeholder_bounds(command) if span_by_start is None else span_by_start
    )

    n = len(command)
    i = 0
    segments: list[_ShellSegment] = []
    span_contexts: dict[int, str] = {}
    cur_words: list[_ShellWord] = []
    cur_redirects: list[_ShellWord] = []

    cur_raw: list[str] = []
    cur_unq: list[str] = []
    cur_has_quotes = cur_has_backslash = cur_has_dollar = False
    cur_has_glob = cur_has_brace = cur_has_placeholder = False
    in_word = False

    expecting_redirect_target = False
    expecting_next_segment = False
    just_closed_group = False
    at_cmd_pos = True

    state: Literal["UNQUOTED", "SINGLE", "DOUBLE"] = "UNQUOTED"
    param_depth = brace_group_depth = subshell_depth = 0
    in_comment = prev_was_dollar = False

    def _reset_word_buf() -> None:
        nonlocal cur_raw, cur_unq, cur_has_quotes, cur_has_backslash
        nonlocal cur_has_dollar, cur_has_glob, cur_has_brace, cur_has_placeholder, in_word
        cur_raw, cur_unq = [], []
        cur_has_quotes = cur_has_backslash = cur_has_dollar = False
        cur_has_glob = cur_has_brace = cur_has_placeholder = in_word = False

    def _is_cur_pure_unquoted_digits() -> bool:
        if not in_word or cur_has_quotes or cur_has_backslash or cur_has_placeholder:
            return False
        raw_s = "".join(cur_raw)
        return bool(raw_s) and raw_s.isascii() and raw_s.isdigit()

    def _flush_word() -> _ShellScanResult | None:
        nonlocal expecting_redirect_target, expecting_next_segment, at_cmd_pos, just_closed_group
        if not in_word:
            return None
        word = _ShellWord(
            raw="".join(cur_raw),
            unquoted="".join(cur_unq),
            has_quotes=cur_has_quotes,
            has_backslash=cur_has_backslash,
            has_unquoted_or_dq_dollar=cur_has_dollar,
            has_unquoted_glob=cur_has_glob,
            has_unquoted_brace=cur_has_brace,
            has_placeholder=cur_has_placeholder,
        )
        _reset_word_buf()
        just_closed_group = False
        expecting_next_segment = False

        if expecting_redirect_target:
            expecting_redirect_target = False
            if _DEV_NET_SOCKET_RE.search(word.unquoted):
                return _scan_err("dev_socket", network=True)
            if word.has_unquoted_or_dq_dollar:
                return _scan_err("dynamic_redirection_target")
            cur_redirects.append(word)
            return None

        cur_words.append(word)
        if at_cmd_pos:
            is_env = (
                not word.has_placeholder
                and not word.has_quotes
                and not word.has_backslash
                and bool(_ENV_ASSIGN_RE.match(word.raw))
            )
            if not is_env:
                at_cmd_pos = False
        return None

    def _flush_segment() -> _ShellScanResult | None:
        nonlocal cur_words, cur_redirects, at_cmd_pos
        err = _flush_word()
        if err is not None:
            return err
        if cur_words or cur_redirects:
            if not cur_words:
                return _scan_err("empty_command_segment")
            segments.append(_ShellSegment(words=tuple(cur_words), redirects=tuple(cur_redirects)))
            cur_words, cur_redirects = [], []
        at_cmd_pos = True
        return None

    def _begin_redirect(*, allow_io_number: bool) -> _ShellScanResult | None:
        nonlocal expecting_redirect_target, prev_was_dollar
        if expecting_redirect_target:
            if not in_word:
                return _scan_err("malformed_redirection")
            err = _flush_word()
            if err is not None:
                return err
        elif allow_io_number and _is_cur_pure_unquoted_digits():
            _reset_word_buf()
        else:
            err = _flush_word()
            if err is not None:
                return err
        expecting_redirect_target = True
        prev_was_dollar = False
        return None

    while i < n:
        # Atomically consume known placeholder spans without lexing their `<<`/`>>` chars.
        if i in active_spans:
            sp_end = active_spans[i]
            if in_comment:
                span_contexts[i] = "UNSAFE"
                i = sp_end
                continue
            if param_depth > 0 or expecting_redirect_target or at_cmd_pos:
                span_contexts[i] = "UNSAFE"
            elif state == "UNQUOTED":
                span_contexts[i] = "UNSAFE" if prev_was_dollar else "UNQUOTED"
            elif state == "SINGLE":
                span_contexts[i] = "SINGLE"
            else:
                span_contexts[i] = "UNSAFE" if prev_was_dollar else "DOUBLE"
            in_word = True
            cur_raw.append(command[i:sp_end])
            cur_unq.append("__TOOL_PLACEHOLDER__")
            cur_has_placeholder = True
            prev_was_dollar = False
            i = sp_end
            continue

        ch = command[i]

        if in_comment:
            if ch == "\n":
                in_comment = False
                if (err := _flush_segment()) is not None:
                    return err
            i += 1
            continue

        if state == "SINGLE":
            if ch == "'":
                cur_raw.append("'")
                state = "UNQUOTED"
            else:
                cur_raw.append(ch)
                cur_unq.append(ch)
            i += 1
            continue

        if state == "DOUBLE":
            if ch == "\\":
                if i + 1 >= n:
                    return _scan_err("malformed_shell_syntax")
                if (i + 1) in active_spans:
                    sp_end = active_spans[i + 1]
                    span_contexts[i + 1] = "UNSAFE"
                    cur_raw.append(command[i:sp_end])
                    cur_unq.append("__TOOL_PLACEHOLDER__")
                    cur_has_placeholder = True
                    prev_was_dollar = False
                    i = sp_end
                    continue
                nxt = command[i + 1]
                if nxt == "\n" or (nxt == "\r" and i + 2 < n and command[i + 2] == "\n"):
                    return _scan_err("shell_line_continuation")
                cur_raw.append(command[i : i + 2])
                if nxt in ('"', "\\", "$", "`"):
                    cur_unq.append(nxt)
                else:
                    cur_unq.append("\\" + nxt)
                prev_was_dollar = False
                i += 2
                continue
            if ch == '"':
                cur_raw.append('"')
                state = "UNQUOTED"
                prev_was_dollar = False
                i += 1
                continue
            if (ch == "$" and i + 1 < n and command[i + 1] == "(") or ch == "`":
                return _scan_err("command_substitution")
            if ch == "$":
                if _IFS_VAR_RE.match(command, i):
                    return _scan_err("ifs_evasion")
                cur_has_dollar = True
                if i + 1 < n and command[i + 1] == "{":
                    param_depth += 1
                    cur_raw.append("${")
                    cur_unq.append("${")
                    prev_was_dollar = False
                    i += 2
                    continue
                cur_raw.append("$")
                cur_unq.append("$")
                prev_was_dollar = True
                i += 1
                continue
            if ch == "}" and param_depth > 0:
                param_depth -= 1
            cur_raw.append(ch)
            cur_unq.append(ch)
            prev_was_dollar = False
            i += 1
            continue

        # state == "UNQUOTED"
        if ch == "#" and not in_word:
            if expecting_redirect_target:
                return _scan_err("malformed_redirection")
            in_comment = True
            prev_was_dollar = False
            i += 1
            continue

        if ch in (" ", "\t", "\r"):
            if (err := _flush_word()) is not None:
                return err
            prev_was_dollar = False
            i += 1
            continue

        if ch == "\n":
            if expecting_redirect_target and not in_word:
                return _scan_err("malformed_redirection")
            if (err := _flush_segment()) is not None:
                return err
            just_closed_group = prev_was_dollar = False
            i += 1
            continue

        # Process substitution `<(...)` / `>(...)` and heredoc/here-string `<<`/`<<-`/`<<<`.
        if ch in ("<", ">") and i + 1 < n and command[i + 1] == "(":
            return _scan_err("process_substitution")
        if ch == "<" and i + 1 < n and command[i + 1] == "<":
            return _scan_err("heredoc_or_herestring")

        # Bash combined redirections `&>>` / `&>` (must check before `&` separator).
        if ch == "&" and i + 1 < n and command[i + 1] == ">":
            if (err := _begin_redirect(allow_io_number=False)) is not None:
                return err
            i += 3 if (i + 2 < n and command[i + 2] == ">") else 2
            continue

        # Standard redirections: `<`, `<&`, `<>`, `>`, `>>`, `>&`, `>|`, `[n]<`, `[n]>`, ...
        if ch in ("<", ">"):
            if (err := _begin_redirect(allow_io_number=True)) is not None:
                return err
            two_char_ok = (
                i + 1 < n
                and ((ch == "<" and command[i + 1] in ("&", ">"))
                     or (ch == ">" and command[i + 1] in (">", "&", "|")))
            )
            i += 2 if two_char_ok else 1
            continue

        # Arithmetic `((` and bash extended test `[[` -> fail closed.
        if ch == "(" and i + 1 < n and command[i + 1] == "(":
            return _scan_err("arithmetic_evaluation")
        if (
            ch == "["
            and not in_word
            and i + 1 < n
            and command[i + 1] == "["
            and (i + 2 == n or command[i + 2] in " \t\r\n;")
        ):
            return _scan_err("extended_test_syntax")

        # Subshells, function definitions `f()`, and array syntax `arr=(...)`.
        if ch == "(":
            if expecting_redirect_target:
                return _scan_err("malformed_redirection")
            if in_word or cur_words or cur_redirects:
                return _scan_err("function_or_array_syntax")
            look = i + 1
            while look < n and command[look] in (" ", "\t"):
                look += 1
            if look < n and command[look] == ")":
                return _scan_err("function_definition")
            if (err := _flush_segment()) is not None:
                return err
            subshell_depth += 1
            just_closed_group = prev_was_dollar = False
            i += 1
            continue

        if ch == ")":
            if expecting_redirect_target and not in_word:
                return _scan_err("malformed_redirection")
            if subshell_depth <= 0:
                return _scan_err("malformed_shell_syntax")
            if (err := _flush_segment()) is not None:
                return err
            subshell_depth -= 1
            just_closed_group = True
            prev_was_dollar = False
            i += 1
            continue

        # Block/pipeline separators: `;`, `&&`, `||`, `|`, `|&`, `&`.
        if ch in (";", "|", "&"):
            if expecting_redirect_target and not in_word:
                return _scan_err("malformed_redirection")
            if ch == ";" and i + 1 < n and command[i + 1] == ";":
                return _scan_err("malformed_shell_syntax")
            if not (in_word or cur_words or cur_redirects or just_closed_group):
                return _scan_err("malformed_shell_syntax")
            if (err := _flush_segment()) is not None:
                return err
            just_closed_group = prev_was_dollar = False
            if ch == ";":
                expecting_next_segment = False
                i += 1
            elif ch == "|":
                expecting_next_segment = True
                i += 2 if (i + 1 < n and command[i + 1] in ("|", "&")) else 1
            elif i + 1 < n and command[i + 1] == "&":
                expecting_next_segment = True
                i += 2
            else:
                expecting_next_segment = False
                i += 1
            continue

        # Standalone brace groups `{ ... }` vs inline brace expansion `{curl,evil}`.
        if (
            ch == "{"
            and not in_word
            and not expecting_redirect_target
            and i + 1 < n
            and command[i + 1] in " \t\r\n;"
        ):
            if (err := _flush_segment()) is not None:
                return err
            brace_group_depth += 1
            just_closed_group = prev_was_dollar = False
            i += 1
            continue

        if (
            ch == "}"
            and not in_word
            and not expecting_redirect_target
            and param_depth == 0
            and brace_group_depth > 0
            and (i + 1 == n or command[i + 1] in " \t\r\n;|&)")
        ):
            if (err := _flush_segment()) is not None:
                return err
            brace_group_depth -= 1
            just_closed_group = True
            prev_was_dollar = False
            i += 1
            continue

        # Command substitution, ANSI-C/locale quoting, and `$IFS` evasion.
        if ch == "`":
            return _scan_err("command_substitution")
        if ch == "$":
            if i + 1 < n and command[i + 1] == "(":
                return _scan_err("command_substitution")
            if i + 1 < n and command[i + 1] in ("'", '"'):
                return _scan_err("ansi_c_or_locale_quote")
            if _IFS_VAR_RE.match(command, i):
                return _scan_err("ifs_evasion")
            in_word = cur_has_dollar = True
            if i + 1 < n and command[i + 1] == "{":
                param_depth += 1
                cur_raw.append("${")
                cur_unq.append("${")
                prev_was_dollar = False
                i += 2
                continue
            cur_raw.append("$")
            cur_unq.append("$")
            prev_was_dollar = True
            i += 1
            continue

        if ch in ("{", "}"):
            in_word = True
            if ch == "}" and param_depth > 0:
                param_depth -= 1
            else:
                cur_has_brace = True
            cur_raw.append(ch)
            cur_unq.append(ch)
            prev_was_dollar = False
            i += 1
            continue

        if ch in ("'", '"'):
            in_word = cur_has_quotes = True
            cur_raw.append(ch)
            state = "SINGLE" if ch == "'" else "DOUBLE"
            prev_was_dollar = False
            i += 1
            continue

        if ch == "\\":
            if i + 1 >= n:
                return _scan_err("malformed_shell_syntax")
            if (i + 1) in active_spans:
                sp_end = active_spans[i + 1]
                span_contexts[i + 1] = "UNSAFE"
                in_word = cur_has_backslash = cur_has_placeholder = True
                cur_raw.append(command[i:sp_end])
                cur_unq.append("__TOOL_PLACEHOLDER__")
                prev_was_dollar = False
                i = sp_end
                continue
            nxt = command[i + 1]
            if nxt == "\n" or (nxt == "\r" and i + 2 < n and command[i + 2] == "\n"):
                return _scan_err("shell_line_continuation")
            in_word = cur_has_backslash = True
            cur_raw.append(command[i : i + 2])
            cur_unq.append(nxt)
            prev_was_dollar = False
            i += 2
            continue

        in_word = True
        if ch in ("*", "?", "["):
            cur_has_glob = True
        cur_raw.append(ch)
        cur_unq.append(ch)
        prev_was_dollar = False
        i += 1

    if state != "UNQUOTED" or param_depth != 0 or brace_group_depth != 0 or subshell_depth != 0:
        return _scan_err("malformed_shell_syntax")
    if expecting_redirect_target and not in_word:
        return _scan_err("malformed_redirection")
    if (err := _flush_segment()) is not None:
        return err
    if expecting_next_segment:
        return _scan_err("malformed_shell_syntax")
    if not segments:
        return _scan_err("empty_shell_command")

    return _ShellScanResult(segments=tuple(segments), span_contexts=span_contexts)


def _is_dynamic_flag_word(rw: _ShellWord) -> bool:
    """Return True if a word could dynamically expand into an option flag via brace/dollar/glob."""
    if not (rw.has_unquoted_brace or rw.has_unquoted_or_dq_dollar or rw.has_unquoted_glob):
        return False
    u = rw.unquoted
    return u.startswith(("-", "{", "$")) or "{-" in u or ",-" in u


def _validate_git_args(args: Sequence[_ShellWord]) -> ShellInspectionResult | None:
    """Validate `git` global flags and subcommand strictly against the local allowlist."""
    idx = 0
    total = len(args)

    while idx < total:
        w = args[idx]
        u = w.unquoted
        if u == "-C":
            if idx + 1 >= total:
                return _deny_shell("git_missing_chdir_arg")
            dir_w = args[idx + 1]
            if (
                dir_w.unquoted.startswith("-")
                or dir_w.has_unquoted_or_dq_dollar
                or dir_w.has_unquoted_brace
                or dir_w.has_unquoted_glob
            ):
                return _deny_shell("git_disallowed_flag")
            idx += 2
            continue
        if (
            u in _SAFE_GIT_GLOBAL_BOOL_FLAGS
            and not w.has_unquoted_or_dq_dollar
            and not w.has_unquoted_brace
            and not w.has_unquoted_glob
        ):
            idx += 1
            continue
        if u.startswith("-"):
            # Reject `-c`, `-calias.x=...`, `--config-env`, `--upload-pack`, `--exec`,
            # `--git-dir`, `--work-tree`, `--paginate`, and EVERY unknown global flag fail-closed.
            return _deny_shell("git_disallowed_flag")
        break

    if idx >= total:
        return _deny_shell("git_missing_subcommand")

    sub_w = args[idx]
    if (
        sub_w.has_quotes or sub_w.has_backslash or sub_w.has_unquoted_or_dq_dollar
        or sub_w.has_unquoted_glob or sub_w.has_unquoted_brace or sub_w.has_placeholder
    ):
        return _deny_shell("git_dynamic_subcommand")

    sub = sub_w.unquoted.lower()
    if sub in _GIT_NETWORK_SUBCOMMANDS:
        return _deny_shell(f"git_{sub}", network=True)
    if sub not in _SAFE_GIT_SUBCOMMANDS:
        return _deny_shell(f"git_disallowed_subcommand:{sub}")

    # Reject unambiguous `parse-options` prefix abbreviations AND dangerous long flags.
    forbidden_prefixes = (
        "--ex", "--op", "--up", "--rec", "--conf",
        "--git-d", "--work-t", "--ext-d", "--textc", "--pag", "--str",
    )
    for rw in args[idx + 1 :]:
        u = rw.unquoted
        if u == "--" and not (rw.has_unquoted_brace or rw.has_unquoted_or_dq_dollar or rw.has_unquoted_glob):
            break
        if _is_dynamic_flag_word(rw):
            return _deny_shell("git_dynamic_flag")
        u_low = u.lower()
        if u_low.startswith("--"):
            if any(ch in u_low for ch in ("{", "$", "*")):
                return _deny_shell("git_dynamic_flag")
            for pref in forbidden_prefixes:
                if u_low.startswith(pref):
                    return _deny_shell(f"git_disallowed_flag:{pref}")
            if sub == "rebase":
                flag_name = u_low.split("=", 1)[0]
                if flag_name not in _SAFE_GIT_REBASE_LONG_FLAGS:
                    return _deny_shell("git_rebase_disallowed_flag")
        elif u.startswith("-") and len(u) > 1:
            short_chars = u[1:]
            if "c" in short_chars:
                return _deny_shell("git_disallowed_flag:-c")
            if "x" in short_chars:
                return _deny_shell("git_disallowed_flag:-x")
            if sub in ("merge", "rebase", "cherry-pick") and "s" in short_chars:
                return _deny_shell("git_strategy_flag")
            if sub == "rebase" and "i" in short_chars:
                return _deny_shell("git_rebase_interactive")
            if sub == "grep" and "O" in short_chars:
                return _deny_shell("git_grep_pager")
    return None


def _validate_allowlisted_binary_args(
    exe: str,
    args: Sequence[_ShellWord],
) -> ShellInspectionResult | None:
    """Enforce per-binary safe flag and subcommand restrictions on allowlisted local binaries."""
    if exe == "git":
        return _validate_git_args(args)

    if exe == "find":
        for rw in args:
            u = rw.unquoted
            if u in _FIND_DISALLOWED_FLAGS:
                return _deny_shell(f"find_disallowed_flag:{u}")
            if _is_dynamic_flag_word(rw):
                return _deny_shell("find_dynamic_flag")
        return None

    if exe == "printf":
        parsing_opts = True
        for rw in args:
            u = rw.unquoted
            if _PRINTF_BYTE_ESCAPE_RE.search(u):
                return _deny_shell("printf_byte_escape")
            if parsing_opts:
                if u == "--" and not (rw.has_unquoted_brace or rw.has_unquoted_or_dq_dollar or rw.has_unquoted_glob):
                    parsing_opts = False
                    continue
                if rw.has_unquoted_brace or rw.has_unquoted_or_dq_dollar or rw.has_unquoted_glob:
                    return _deny_shell("printf_dynamic_flag")
                if u.startswith("-"):
                    if u == "-v" or u.startswith("-v"):
                        return _deny_shell("printf_var_assign_flag")
                    return _deny_shell("printf_disallowed_flag")
                parsing_opts = False
        return None

    if exe == "rg":
        for rw in args:
            u = rw.unquoted
            if u == "--" and not (rw.has_unquoted_brace or rw.has_unquoted_or_dq_dollar or rw.has_unquoted_glob):
                break
            if _is_dynamic_flag_word(rw):
                return _deny_shell("rg_dynamic_flag")
            u_low = u.lower()
            if u_low.startswith(("--pr", "--ho", "--fil")):
                return _deny_shell("rg_disallowed_flag")
            if u.startswith("-") and not u.startswith("--") and "f" in u[1:]:
                return _deny_shell("rg_disallowed_flag")
        return None

    if exe == "fd":
        for rw in args:
            u = rw.unquoted
            if u == "--" and not (rw.has_unquoted_brace or rw.has_unquoted_or_dq_dollar or rw.has_unquoted_glob):
                break
            if _is_dynamic_flag_word(rw):
                return _deny_shell("fd_dynamic_flag")
            u_low = u.lower()
            if u_low.startswith("--ex") or (
                u.startswith("-") and not u.startswith("--") and ("x" in u[1:] or "X" in u[1:])
            ):
                return _deny_shell("fd_exec_flag")
        return None

    if exe == "sort":
        for rw in args:
            u = rw.unquoted
            if u == "--" and not (rw.has_unquoted_brace or rw.has_unquoted_or_dq_dollar or rw.has_unquoted_glob):
                break
            if _is_dynamic_flag_word(rw):
                return _deny_shell("sort_dynamic_flag")
            u_low = u.lower()
            if u_low.startswith("--co"):
                return _deny_shell("sort_compress_program")
            if u_low.startswith("--o") or (
                u.startswith("-") and not u.startswith("--") and "o" in u[1:]
            ):
                return _deny_shell("sort_output_flag")
        return None

    return None


def _inspect_command_word_and_args(
    cmd_word: _ShellWord,
    arg_words: Sequence[_ShellWord],
) -> ShellInspectionResult:
    """Validate command-position safety, safe binary path prefix, allowlist, and arguments."""
    if cmd_word.has_placeholder:
        return _deny_shell("command_position_placeholder")
    if cmd_word.has_unquoted_or_dq_dollar:
        return _deny_shell("dynamic_command_expansion")
    if cmd_word.has_unquoted_brace:
        return _deny_shell("command_brace_expansion")
    if cmd_word.has_unquoted_glob and cmd_word.raw != "[":
        return _deny_shell("command_glob_expansion")
    if cmd_word.has_quotes or cmd_word.has_backslash:
        unq_base = posixpath.basename(cmd_word.unquoted).lower()
        return _deny_shell("quoted_or_escaped_command", network=(unq_base in _KNOWN_NETWORK_BINARIES))

    raw_cmd = cmd_word.raw
    if not raw_cmd or any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in raw_cmd):
        return _deny_shell("invalid_command_name")
    if raw_cmd in _DISALLOWED_SHELL_KEYWORDS:
        return _deny_shell(f"disallowed_shell_keyword:{raw_cmd}")

    # Resolve optional safe path prefix (`/bin/`, `/usr/bin/`, `/opt/homebrew/bin/`).
    if "/" in raw_cmd:
        if ".." in raw_cmd or "//" in raw_cmd or raw_cmd.endswith("/"):
            return _deny_shell("disallowed_command_path")
        dir_part, base = posixpath.split(raw_cmd)
        if dir_part not in _SAFE_BINARY_DIRS or raw_cmd != f"{dir_part}/{base}":
            if base.lower() in _KNOWN_NETWORK_BINARIES:
                return _deny_shell(f"network_binary:{base.lower()}", network=True)
            return _deny_shell("disallowed_command_path")
    else:
        base = raw_cmd

    if base.lower() in _KNOWN_NETWORK_BINARIES:
        return _deny_shell(f"network_binary:{base.lower()}", network=True)
    if base not in _SAFE_LOCAL_SHELL_BINARIES:
        return _deny_shell(f"disallowed_binary:{base.lower()}")

    arg_err = _validate_allowlisted_binary_args(base, arg_words)
    return arg_err if arg_err is not None else ShellInspectionResult(safe=True, reason="safe_local_command")


def _inspect_shell_segment(segment: _ShellSegment) -> ShellInspectionResult:
    words = segment.words
    idx = 0
    total = len(words)

    while idx < total:
        w = words[idx]
        if not w.has_placeholder and not w.has_quotes and not w.has_backslash:
            env_m = _ENV_ASSIGN_RE.match(w.raw)
            if env_m:
                var_name = env_m.group(1)
                if var_name not in _SAFE_LEADING_ENV_VARS or w.has_unquoted_or_dq_dollar:
                    return _deny_shell(f"disallowed_env:{var_name.upper()}")
                idx += 1
                continue
        break

    if idx >= total:
        return _deny_shell("assignment_only_segment")
    return _inspect_command_word_and_args(words[idx], words[idx + 1 :])


def inspect_shell_command_for_egress(command: str) -> ShellInspectionResult:
    """Inspect a shell command via the unified POSIX lexer and strict default-deny allowlist.

    Returns ``ShellInspectionResult(safe=True, reason="safe_local_command")`` ONLY
    when every segment invokes an explicitly allowlisted local utility with safe
    flags and zero network egress, redirection smuggling, or shell evasion syntax.
    """
    scan = _scan_shell_command(command)
    if scan.error_reason is not None:
        return ShellInspectionResult(safe=False, reason=scan.error_reason, matched_rule=scan.error_rule)
    for seg in scan.segments:
        res = _inspect_shell_segment(seg)
        if not res.safe:
            return res
    return ShellInspectionResult(safe=True, reason="safe_local_command")


def _inspect_shell_argv_for_egress(argv: Sequence[Any]) -> ShellInspectionResult:
    """Inspect a shell tool `argv`/`args` list through the exact same strict local-command allowlist."""
    if not isinstance(argv, (list, tuple)) or not argv or not all(isinstance(x, str) for x in argv):
        return _deny_shell("invalid_shell_argv")
    for item in argv:
        if "\x00" in item:
            return _deny_shell("nul_byte")
        if _URL_SCHEME_RE.search(item):
            return _deny_shell("url_scheme", network=True)
        if _DEV_NET_SOCKET_RE.search(item):
            return _deny_shell("dev_socket", network=True)

    exe_raw = argv[0]
    cmd_word = _ShellWord(
        raw=exe_raw,
        unquoted=exe_raw,
        has_quotes=("'" in exe_raw or '"' in exe_raw),
        has_backslash=("\\" in exe_raw),
        has_unquoted_or_dq_dollar=("$" in exe_raw),
        has_unquoted_glob=(exe_raw != "[" and any(ch in exe_raw for ch in ("*", "?", "["))),
        has_unquoted_brace=("{" in exe_raw or "}" in exe_raw),
        has_placeholder=bool(TYPED_TOKEN_RE.search(exe_raw) or _GENERIC_PLACEHOLDER_RE.search(exe_raw)),
    )
    arg_words = tuple(
        _ShellWord(
            raw=arg,
            unquoted=arg,
            has_placeholder=bool(TYPED_TOKEN_RE.search(arg) or _GENERIC_PLACEHOLDER_RE.search(arg)),
        )
        for arg in argv[1:]
    )
    return _inspect_command_word_and_args(cmd_word, arg_words)


# ---------------------------------------------------------------------------
# Default-Deny Tool Sink Classifier (`classify_tool_sink`)
# ---------------------------------------------------------------------------


def _inspect_shell_arguments(arguments: Mapping[str, Any]) -> ShellInspectionResult:
    """Inspect all command/argv/env fields in a shell tool's arguments dict fail-closed."""
    if not isinstance(arguments, Mapping):
        return _deny_shell("missing_shell_command")

    for k, v in arguments.items():
        if not isinstance(k, str):
            continue
        if k.strip().lower() in _SHELL_ENV_KEYS:
            if not isinstance(v, Mapping):
                return _deny_shell("invalid_shell_env")
            for ek, ev in v.items():
                if not isinstance(ek, str) or ek not in _SAFE_LEADING_ENV_VARS:
                    return _deny_shell(f"disallowed_env:{str(ek).strip().upper() or 'INVALID'}")
                if not isinstance(ev, str):
                    return _deny_shell(f"invalid_shell_env_value:{ek}")
                if "\x00" in ev or any(ord(c) < 32 or ord(c) == 127 for c in ev):
                    return _deny_shell(f"invalid_shell_env_value:{ek}")
                if _URL_SCHEME_RE.search(ev):
                    return _deny_shell("url_scheme", network=True)
                if _DEV_NET_SOCKET_RE.search(ev):
                    return _deny_shell("dev_socket", network=True)

    found_any = False
    for k, v in arguments.items():
        if not isinstance(k, str):
            continue
        k_low = k.strip().lower()
        if k_low in _SHELL_COMMAND_KEYS:
            found_any = True
            if not isinstance(v, str) or not v.strip():
                return _deny_shell("empty_shell_command")
            insp = inspect_shell_command_for_egress(v)
            if not insp.safe:
                return insp
        elif k_low in _SHELL_ARGV_KEYS:
            found_any = True
            insp = _inspect_shell_argv_for_egress(v)
            if not insp.safe:
                return insp

    return ShellInspectionResult(safe=True, reason="safe_local_command") if found_any else _deny_shell("missing_shell_command")


def classify_tool_sink(
    tool_name: str,
    *,
    policy: ToolSinkPolicy | None = None,
    command: str | None = None,
    arguments: Mapping[str, Any] | None = None,
    tool_aliases: Mapping[str, str] | None = None,
    mcp_provenance: Mapping[str, frozenset[str]] | None = None,
) -> ToolSinkClassification:
    """Classify a tool call under default-deny sink rules."""
    eff_policy = policy or ToolSinkPolicy()
    raw_name = tool_name if isinstance(tool_name, str) else ""
    norm = _normalize_tool_name(raw_name)
    if not norm:
        return ToolSinkClassification(raw_name, "", "none", "kept_masked_unknown_tool")

    merged_aliases: dict[str, str] = dict(eff_policy.tool_aliases)
    if tool_aliases:
        for k, v in tool_aliases.items():
            nk, nv = _normalize_tool_name(k), _normalize_tool_name(v)
            if nk and nv:
                merged_aliases[nk] = nv

    all_denied = eff_policy.denied_network_tools | eff_policy.extra_denied_tools
    if norm in all_denied:
        return ToolSinkClassification(raw_name, norm, "none", "kept_masked_network_guard", matched_rule=f"denied_tool:{norm}")

    # Resolve bounded alias chain safely (cycle-proof).
    canonical = norm
    seen: set[str] = {canonical}
    for _ in range(8):
        nxt = merged_aliases.get(canonical)
        if not nxt or nxt in seen:
            break
        seen.add(nxt)
        canonical = nxt

    if canonical in all_denied:
        return ToolSinkClassification(raw_name, canonical, "none", "kept_masked_network_guard", matched_rule=f"denied_tool:{canonical}")

    # MCP tools (`mcp__<server>__<tool>`): default-deny with optional per-server provenance scoping.
    if canonical.startswith("mcp__"):
        mcp_server = _parse_mcp_server(canonical)
        eff_prov = (
            _normalize_provenance_map(mcp_provenance)
            if mcp_provenance is not None
            else eff_policy.mcp_provenance
        )
        if mcp_server and eff_prov:
            allowed = frozenset(tok for tok, servers in eff_prov.items() if mcp_server in servers)
            if allowed:
                return ToolSinkClassification(
                    raw_name, canonical, "none", "mcp_provenance_scoped",
                    mcp_server=mcp_server, allowed_placeholders=allowed,
                )
        return ToolSinkClassification(
            raw_name, canonical, "none", "kept_masked_mcp_provenance",
            mcp_server=mcp_server, allowed_placeholders=frozenset(),
        )

    # Shell tools: require explicit shell command / argv inspection (fail closed if missing).
    if canonical in eff_policy.shell_tools:
        if command is not None:
            insp = (
                inspect_shell_command_for_egress(command)
                if isinstance(command, str) and command.strip()
                else _deny_shell("empty_shell_command")
            )
        elif arguments is not None:
            insp = _inspect_shell_arguments(arguments)
        else:
            insp = _deny_shell("uninspected_shell_command")

        if not insp.safe:
            return ToolSinkClassification(
                raw_name, canonical, "none", insp.reason,
                is_shell_tool=True, matched_rule=insp.matched_rule,
            )
        return ToolSinkClassification(raw_name, canonical, "full", "safe_local_command", is_shell_tool=True)

    # Local allowlist tools.
    if canonical in (eff_policy.local_full_tools | eff_policy.extra_full_tools):
        return ToolSinkClassification(raw_name, canonical, "full", "local_allowlist")

    return ToolSinkClassification(raw_name, canonical, "none", "kept_masked_unknown_tool")


# ---------------------------------------------------------------------------
# Placeholder Span Location & Hard Safety Floor Protection
# ---------------------------------------------------------------------------


def _build_token_resolver(
    *,
    session: AirlockSession | None,
    rehydrate_fn: RehydrateFn | None,
    inbound_transform: TextTransformFn | None,
    extra_known_tokens: frozenset[str] = frozenset(),
    placeholder_pattern: re.Pattern[str] | None = None,
) -> Callable[[str], list[_PlaceholderSpan]]:
    """Return a span-finder locating reversible placeholders while never touching Hard Safety Floor markers."""
    vault_map: dict[str, str] = dict(session.vault.mask_to_real) if session is not None else {}
    reserved: frozenset[str] = session.vault.reserved_literals if session is not None else frozenset()
    vault_keys_sorted = sorted(
        (k for k in vault_map if k and k not in reserved and not _HARD_FLOOR_MARKER_RE.fullmatch(k)),
        key=len,
        reverse=True,
    )
    extra_keys_sorted = sorted(
        (k for k in extra_known_tokens if k and k not in vault_map and not _HARD_FLOOR_MARKER_RE.fullmatch(k)),
        key=len,
        reverse=True,
    )
    all_literal_keys = vault_keys_sorted + extra_keys_sorted

    def _resolve_single_token(raw_tok: str) -> tuple[str, str | None]:
        if _HARD_FLOOR_MARKER_RE.fullmatch(raw_tok):
            return raw_tok, None
        canonical = inbound_transform(raw_tok) if inbound_transform is not None else raw_tok
        if _HARD_FLOOR_MARKER_RE.fullmatch(canonical):
            return canonical, None
        real: str | None = None
        if rehydrate_fn is not None:
            cand = rehydrate_fn(canonical)
            if isinstance(cand, str) and cand != canonical and cand != raw_tok:
                real = cand
            elif canonical != raw_tok:
                cand2 = rehydrate_fn(raw_tok)
                if isinstance(cand2, str) and cand2 != raw_tok:
                    real = cand2
        elif session is not None:
            if canonical in vault_map and canonical not in reserved:
                real = vault_map[canonical]
            elif raw_tok in vault_map and raw_tok not in reserved:
                real = vault_map[raw_tok]
        return canonical, real

    def _find_spans(text: str) -> list[_PlaceholderSpan]:
        if not text:
            return []
        hard_bounds = [(m.start(), m.end()) for m in _HARD_FLOOR_MARKER_RE.finditer(text)]

        def _overlaps_hard(s: int, e: int) -> bool:
            return any(hs < e and s < he for hs, he in hard_bounds)

        candidates: list[_PlaceholderSpan] = []
        n = len(text)

        for key in all_literal_keys:
            if key not in text:
                continue
            needs_bounds = _needs_word_boundary(key)
            klen = len(key)
            pos = 0
            while (idx := text.find(key, pos)) != -1:
                end = idx + klen
                pos = idx + 1
                if _overlaps_hard(idx, end):
                    continue
                if needs_bounds:
                    if idx > 0 and _is_word_char(key[0]) and _is_word_char(text[idx - 1]):
                        continue
                    if end < n and _is_word_char(key[-1]) and _is_word_char(text[end]):
                        continue
                canonical, real = _resolve_single_token(key)
                candidates.append(_PlaceholderSpan(idx, end, key, canonical, real))

        patterns: list[re.Pattern[str]] = [TYPED_TOKEN_RE, _GENERIC_PLACEHOLDER_RE]
        if placeholder_pattern is not None:
            patterns.append(placeholder_pattern)
        for pat in patterns:
            for m in pat.finditer(text):
                s, e = m.start(), m.end()
                if _overlaps_hard(s, e):
                    continue
                raw_tok = m.group(0)
                canonical, real = _resolve_single_token(raw_tok)
                if real is not None or TYPED_TOKEN_RE.fullmatch(raw_tok) or raw_tok in extra_known_tokens:
                    candidates.append(_PlaceholderSpan(s, e, raw_tok, canonical, real))

        if not candidates:
            return []

        candidates.sort(key=lambda sp: (0 if sp.real_value is not None else 1, -(sp.end - sp.start), sp.start))
        accepted: list[_PlaceholderSpan] = []
        for cand in candidates:
            if not any(a.start < cand.end and cand.start < a.end for a in accepted):
                accepted.append(cand)
        accepted.sort(key=lambda sp: sp.start)
        return accepted

    return _find_spans


# ---------------------------------------------------------------------------
# Shell-Quote Safe Restoration (`_restore_shell_command_safe` & `_restore_shell_argv_safe`)
# ---------------------------------------------------------------------------


def _escape_for_single_quotes(value: str) -> str:
    """Safely embed `value` inside an enclosing POSIX `'...'` single-quoted literal."""
    return value.replace("'", "'\"'\"'")


def _escape_for_double_quotes(value: str) -> str | None:
    """Safely embed `value` inside POSIX `\"...\"`; return `None` if control/newline chars appear."""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return None
    return "".join(("\\" + ch) if ch in _DOUBLE_QUOTE_ESCAPE_CHARS else ch for ch in value)


def _restore_shell_command_safe(
    command: str,
    spans: Sequence[_PlaceholderSpan],
    *,
    allowed_placeholders: frozenset[str] | None = None,
) -> tuple[str, int, int, bool]:
    """Restore placeholder spans inside a shell command using the unified `_scan_shell_command` lexer."""
    if not spans:
        return command, 0, 0, False

    # Only treat spans that will actually be restored as atomic placeholders so unmapped
    # `<<FAKE_1>>` heredoc smuggling is lexed as raw `<<` and rejected fail-closed.
    active_span_bounds: dict[int, int] = {}
    blocked_unallowed = 0
    for sp in spans:
        if sp.real_value is None:
            continue
        if allowed_placeholders is not None and (
            sp.raw_token not in allowed_placeholders and sp.canonical_token not in allowed_placeholders
        ):
            blocked_unallowed += 1
            continue
        active_span_bounds[sp.start] = sp.end

    if not active_span_bounds:
        return command, 0, blocked_unallowed, False

    scan = _scan_shell_command(command, span_by_start=active_span_bounds)
    if scan.error_reason is not None:
        return command, 0, len(active_span_bounds) + blocked_unallowed, True

    out: list[str] = []
    out_len = 0
    remaining_span_bounds: dict[int, int] = {}
    pos = restored = blocked = 0
    unsafe_hit = False

    def _append(chunk: str) -> None:
        nonlocal out_len
        out.append(chunk)
        out_len += len(chunk)

    def _append_kept_masked(raw_tok: str) -> None:
        start_idx = out_len
        _append(raw_tok)
        remaining_span_bounds[start_idx] = out_len

    for sp in spans:
        _append(command[pos : sp.start])
        pos = sp.end
        if sp.real_value is None:
            _append(sp.raw_token)
            continue
        if sp.start not in active_span_bounds:
            _append_kept_masked(sp.raw_token)
            blocked += 1
            continue
        if "\x00" in sp.real_value:
            _append_kept_masked(sp.raw_token)
            blocked += 1
            unsafe_hit = True
            continue

        ctx = scan.span_contexts.get(sp.start, "UNSAFE")
        if ctx == "UNQUOTED":
            _append(shlex.quote(sp.real_value))
            restored += 1
        elif ctx == "SINGLE":
            _append(_escape_for_single_quotes(sp.real_value))
            restored += 1
        elif ctx == "DOUBLE":
            escaped = _escape_for_double_quotes(sp.real_value)
            if escaped is None:
                _append_kept_masked(sp.raw_token)
                blocked += 1
                unsafe_hit = True
            else:
                _append(escaped)
                restored += 1
        else:
            _append_kept_masked(sp.raw_token)
            blocked += 1
            unsafe_hit = True

    _append(command[pos:])
    restored_cmd = "".join(out)

    if restored > 0:
        # Defense-in-depth: re-scan and re-validate every segment post-restore
        # so vaulted values cannot smuggle disallowed flags (e.g. `rg --pre=evil`) or shell syntax.
        post_scan = _scan_shell_command(restored_cmd, span_by_start=remaining_span_bounds)
        if post_scan.error_reason is not None:
            return command, 0, restored + blocked, True
        for seg in post_scan.segments:
            if not _inspect_shell_segment(seg).safe:
                return command, 0, restored + blocked, True

    return restored_cmd, restored, blocked, unsafe_hit


def _restore_shell_argv_safe(
    argv: Sequence[str],
    find_spans: Callable[[str], list[_PlaceholderSpan]],
    *,
    allowed_placeholders: frozenset[str] | None = None,
) -> tuple[list[str], int, int, bool]:
    """Restore placeholders in an allowlisted `execve` argv list safely (no shell interpretation)."""
    out_argv: list[str] = []
    restored = blocked = 0
    unsafe_hit = False

    for idx, item in enumerate(argv):
        spans = find_spans(item)
        if idx == 0:
            resolvable = sum(1 for sp in spans if sp.real_value is not None)
            if resolvable:
                blocked += resolvable
                unsafe_hit = True
            out_argv.append(item)
            continue
        if not spans:
            out_argv.append(item)
            continue

        parts: list[str] = []
        pos = 0
        for sp in spans:
            parts.append(item[pos : sp.start])
            pos = sp.end
            if sp.real_value is None:
                parts.append(sp.raw_token)
                continue
            if allowed_placeholders is not None and (
                sp.raw_token not in allowed_placeholders and sp.canonical_token not in allowed_placeholders
            ):
                parts.append(sp.raw_token)
                blocked += 1
                continue
            if "\x00" in sp.real_value:
                parts.append(sp.raw_token)
                blocked += 1
                unsafe_hit = True
                continue
            parts.append(sp.real_value)
            restored += 1
        parts.append(item[pos:])
        out_argv.append("".join(parts))

    if restored > 0:
        # Defense-in-depth: re-verify full argv safety and binary-specific flag rules post-restore.
        if not _inspect_shell_argv_for_egress(out_argv).safe:
            return list(argv), 0, restored + blocked, True

    return out_argv, restored, blocked, unsafe_hit


# ---------------------------------------------------------------------------
# Syntax-Aware Tool-Call Argument Restoration (`restore_tool_call_arguments`)
# ---------------------------------------------------------------------------


def _restore_plain_string(
    text: str,
    spans: Sequence[_PlaceholderSpan],
    *,
    allowed_placeholders: frozenset[str] | None,
    rehydrate_fn: RehydrateFn | None,
    inbound_transform: TextTransformFn | None,
    session: AirlockSession | None,
) -> tuple[str, int, int]:
    """Restore reversible placeholders inside a plain JSON string value safely."""
    if not text:
        return text, 0, 0

    if spans:
        out: list[str] = []
        pos = restored = blocked = 0
        for sp in spans:
            out.append(text[pos : sp.start])
            pos = sp.end
            if sp.real_value is None:
                out.append(sp.raw_token)
                continue
            if allowed_placeholders is not None and (
                sp.raw_token not in allowed_placeholders and sp.canonical_token not in allowed_placeholders
            ):
                out.append(sp.raw_token)
                blocked += 1
                continue
            out.append(sp.real_value)
            restored += 1
        out.append(text[pos:])
        return "".join(out), restored, blocked

    if rehydrate_fn is not None and session is None and allowed_placeholders is None:
        parts: list[str] = []
        pos = 0
        changed = False
        for m in _HARD_FLOOR_MARKER_RE.finditer(text):
            seg = text[pos : m.start()]
            if seg:
                src = inbound_transform(seg) if inbound_transform is not None else seg
                rep = rehydrate_fn(src)
                if isinstance(rep, str) and rep != seg:
                    changed = True
                    parts.append(rep)
                else:
                    parts.append(seg)
            parts.append(m.group(0))
            pos = m.end()
        tail = text[pos:]
        if tail:
            src = inbound_transform(tail) if inbound_transform is not None else tail
            rep = rehydrate_fn(src)
            if isinstance(rep, str) and rep != tail:
                changed = True
                parts.append(rep)
            else:
                parts.append(tail)
        return ("".join(parts), 1 if changed else 0, 0)

    return text, 0, 0


def _count_placeholders_in_obj(
    obj: Any,
    find_spans: Callable[[str], list[_PlaceholderSpan]],
    *,
    depth: int = 0,
) -> int:
    if depth > _MAX_JSON_WALK_DEPTH:
        _raise_json_depth_exceeded("JSON")
    if isinstance(obj, str):
        return sum(1 for sp in find_spans(obj) if sp.real_value is not None or TYPED_TOKEN_RE.fullmatch(sp.raw_token))
    if isinstance(obj, list):
        return sum(_count_placeholders_in_obj(item, find_spans, depth=depth + 1) for item in obj)
    if isinstance(obj, dict):
        return sum(_count_placeholders_in_obj(v, find_spans, depth=depth + 1) for v in obj.values())
    return 0


def _invalid_json_decision(
    raw_tool_name: str,
    raw_json: str,
    matched_rule: str,
    *,
    policy: ToolSinkPolicy | None,
    tool_aliases: Mapping[str, str] | None,
    mcp_provenance: Mapping[str, frozenset[str]] | None,
) -> ToolRestoreDecision:
    cls_preview = classify_tool_sink(
        raw_tool_name,
        policy=policy,
        tool_aliases=tool_aliases,
        mcp_provenance=mcp_provenance,
    )
    return ToolRestoreDecision(
        tool_name=raw_tool_name,
        canonical_tool_name=cls_preview.canonical_tool_name,
        sink_policy="none",
        decision="kept_masked_invalid_json",
        restored_count=0,
        blocked_count=0,
        restored_arguments_json=raw_json,
        restored_input_dict=None,
        mcp_server=cls_preview.mcp_server,
        matched_rule=matched_rule,
    )


def restore_tool_call_arguments(
    tool_name: str,
    arguments: str | Mapping[str, Any],
    *,
    session: AirlockSession | None = None,
    rehydrate_fn: RehydrateFn | None = None,
    inbound_transform: TextTransformFn | None = None,
    policy: ToolSinkPolicy | None = None,
    tool_aliases: Mapping[str, str] | None = None,
    mcp_provenance: Mapping[str, frozenset[str]] | None = None,
    placeholder_pattern: re.Pattern[str] | None = None,
) -> ToolRestoreDecision:
    """Safely classify and syntax-aware restore reversible placeholders in tool-call arguments."""
    raw_tool_name = tool_name if isinstance(tool_name, str) else ""

    # 1. Parse / validate JSON container fail-closed BEFORE any restoration.
    parsed_obj: dict[str, Any] | list[Any]
    if isinstance(arguments, str):
        try:
            loaded = _parse_strict_json(arguments)
        except RecursionError:
            _raise_json_depth_exceeded("JSON")
            raise AssertionError("unreachable")  # pragma: no cover
        except (ValueError, TypeError):
            return _invalid_json_decision(
                raw_tool_name, arguments, "invalid_json",
                policy=policy, tool_aliases=tool_aliases, mcp_provenance=mcp_provenance,
            )
        if not isinstance(loaded, (dict, list)):
            return _invalid_json_decision(
                raw_tool_name, arguments, "non_container_json",
                policy=policy, tool_aliases=tool_aliases, mcp_provenance=mcp_provenance,
            )
        parsed_obj = loaded
    elif isinstance(arguments, Mapping):
        try:
            parsed_obj = _bounded_json_copy(arguments)
            json.dumps(parsed_obj, ensure_ascii=False, allow_nan=False)
        except RecursionError:
            _raise_json_depth_exceeded("JSON")
            raise AssertionError("unreachable")  # pragma: no cover
        except (TypeError, ValueError):
            return _invalid_json_decision(
                raw_tool_name, "", "unserializable_arguments",
                policy=policy, tool_aliases=tool_aliases, mcp_provenance=mcp_provenance,
            )
    else:
        return _invalid_json_decision(
            raw_tool_name, "", "invalid_arguments_type",
            policy=policy, tool_aliases=tool_aliases, mcp_provenance=mcp_provenance,
        )

    # 2. Classify tool sink (including unified shell command & argv allowlist inspection).
    classification = classify_tool_sink(
        raw_tool_name,
        policy=policy,
        arguments=parsed_obj if isinstance(parsed_obj, Mapping) else None,
        tool_aliases=tool_aliases,
        mcp_provenance=mcp_provenance,
    )

    eff_prov_keys: frozenset[str] = frozenset()
    if classification.allowed_placeholders:
        eff_prov_keys = classification.allowed_placeholders
    elif mcp_provenance:
        eff_prov_keys = frozenset(k for k in mcp_provenance if isinstance(k, str))
    elif policy and policy.mcp_provenance:
        eff_prov_keys = frozenset(policy.mcp_provenance.keys())

    find_spans = _build_token_resolver(
        session=session,
        rehydrate_fn=rehydrate_fn,
        inbound_transform=inbound_transform,
        extra_known_tokens=eff_prov_keys,
        placeholder_pattern=placeholder_pattern,
    )

    # 3. Denied tool with no MCP provenance scope -> keep masked (still enforce depth cap).
    has_scoped_mcp = (
        classification.mcp_server is not None
        and classification.allowed_placeholders is not None
        and len(classification.allowed_placeholders) > 0
    )
    if classification.sink_policy == "none" and not has_scoped_mcp:
        blocked = _count_placeholders_in_obj(parsed_obj, find_spans)
        serialized = json.dumps(parsed_obj, ensure_ascii=False, allow_nan=False)
        return ToolRestoreDecision(
            tool_name=raw_tool_name,
            canonical_tool_name=classification.canonical_tool_name,
            sink_policy="none",
            decision=classification.reason if blocked > 0 else "no_placeholders",
            restored_count=0,
            blocked_count=blocked,
            restored_arguments_json=serialized,
            restored_input_dict=parsed_obj,
            mcp_server=classification.mcp_server,
            matched_rule=classification.matched_rule,
        )

    # 4. Walk parsed JSON container and restore string leaves with syntax/shell/depth awareness.
    allowed_set = classification.allowed_placeholders if has_scoped_mcp else None
    total_restored = total_blocked = 0
    unsafe_shell_hit = False

    def _walk(node: Any, *, field_key: str | None = None, depth: int = 0) -> Any:
        nonlocal total_restored, total_blocked, unsafe_shell_hit
        if depth > _MAX_JSON_WALK_DEPTH:
            _raise_json_depth_exceeded("JSON")
        if (
            classification.is_shell_tool
            and field_key is not None
            and field_key.strip().lower() in _SHELL_ENV_KEYS
        ):
            # Never restore placeholders inside shell env/environment/env_vars mappings.
            blocked_env = _count_placeholders_in_obj(node, find_spans, depth=depth)
            if blocked_env > 0:
                total_blocked += blocked_env
                unsafe_shell_hit = True
            return node
        if (
            classification.is_shell_tool
            and field_key is not None
            and field_key.strip().lower() in _SHELL_ARGV_KEYS
            and isinstance(node, list)
            and all(isinstance(item, str) for item in node)
        ):
            new_argv, r_cnt, b_cnt, unsafe = _restore_shell_argv_safe(
                node, find_spans, allowed_placeholders=allowed_set
            )
            total_restored += r_cnt
            total_blocked += b_cnt
            unsafe_shell_hit = unsafe_shell_hit or unsafe
            return new_argv
        if isinstance(node, str):
            spans = find_spans(node)
            if (
                classification.is_shell_tool
                and field_key is not None
                and field_key.strip().lower() in _SHELL_COMMAND_KEYS
            ):
                new_val, r_cnt, b_cnt, unsafe = _restore_shell_command_safe(
                    node, spans, allowed_placeholders=allowed_set
                )
                total_restored += r_cnt
                total_blocked += b_cnt
                unsafe_shell_hit = unsafe_shell_hit or unsafe
                return new_val
            new_val, r_cnt, b_cnt = _restore_plain_string(
                node,
                spans,
                allowed_placeholders=allowed_set,
                rehydrate_fn=rehydrate_fn,
                inbound_transform=inbound_transform,
                session=session,
            )
            total_restored += r_cnt
            total_blocked += b_cnt
            return new_val
        if isinstance(node, list):
            return [_walk(item, field_key=None, depth=depth + 1) for item in node]
        if isinstance(node, dict):
            return {
                k: _walk(v, field_key=k if isinstance(k, str) else None, depth=depth + 1)
                for k, v in node.items()
            }
        return node

    restored_obj = _walk(parsed_obj)
    serialized = json.dumps(restored_obj, ensure_ascii=False, allow_nan=False)

    if unsafe_shell_hit:
        final_decision = "kept_masked_unsafe_shell_context"
    elif total_blocked > 0 and has_scoped_mcp:
        final_decision = "kept_masked_mcp_provenance"
    elif total_restored > 0:
        final_decision = "restored"
    elif total_blocked > 0:
        final_decision = classification.reason
    else:
        final_decision = "no_placeholders"

    return ToolRestoreDecision(
        tool_name=raw_tool_name,
        canonical_tool_name=classification.canonical_tool_name,
        sink_policy=classification.sink_policy,
        decision=final_decision,
        restored_count=total_restored,
        blocked_count=total_blocked,
        restored_arguments_json=serialized,
        restored_input_dict=restored_obj,
        mcp_server=classification.mcp_server,
        matched_rule=classification.matched_rule,
    )


# ---------------------------------------------------------------------------
# Multimodal Base64 Image Decoding (Bounded + Zero SSRF)
# ---------------------------------------------------------------------------


def decode_bounded_base64_image(
    data_or_uri: str,
    *,
    declared_mime_type: str | None = None,
    max_image_bytes: int = DEFAULT_MAX_IMAGE_BYTES,
) -> tuple[bytes, str]:
    """Decode a base64 image payload or `data:image/...;base64,...` URI with strict DoS & magic-byte guards."""
    if isinstance(max_image_bytes, bool) or not isinstance(max_image_bytes, int) or max_image_bytes < 1:
        raise ContractValidationError("max_image_bytes must be a positive integer.")
    if not isinstance(data_or_uri, str) or not data_or_uri.strip():
        raise ToolProtocolError(
            "Image data must be a non-empty base64 string or data URI.",
            error_code="invalid_image_data",
            http_status=400,
        )

    stripped = data_or_uri.strip()
    eff_declared = declared_mime_type

    # Reject remote URLs (including protocol-relative `//...`) fail-closed.
    lower_prefix = stripped[:32].lower()
    if stripped.startswith("//") or lower_prefix.startswith(
        ("http://", "https://", "file://", "ftp://", "ftps://", "sftp://", "ws://", "wss://")
    ):
        raise ToolProtocolError(
            "Remote image URLs are blocked for privacy and SSRF protection; send inline base64 image data.",
            error_code="remote_image_url_blocked",
            http_status=400,
        )

    b64_payload = stripped
    if lower_prefix.startswith("data:"):
        m = _DATA_IMAGE_URI_RE.match(stripped)
        if m is None:
            raise ToolProtocolError(
                "Only inline data:image/<type>;base64,... image URIs are supported.",
                error_code="remote_image_url_blocked",
                http_status=400,
            )
        uri_mime = m.group(1).strip().lower()
        if uri_mime in _BLOCKED_IMAGE_MIMES:
            raise ToolProtocolError(f"Unsupported image media type {uri_mime!r}.", error_code="invalid_image_format", http_status=400)
        eff_declared = uri_mime
        b64_payload = m.group(2)
    elif "://" in stripped[:64]:
        raise ToolProtocolError(
            "Non-inline image URI schemes are blocked for privacy and SSRF protection.",
            error_code="remote_image_url_blocked",
            http_status=400,
        )

    if isinstance(eff_declared, str) and eff_declared.strip().lower() in _BLOCKED_IMAGE_MIMES:
        raise ToolProtocolError(f"Unsupported image media type {eff_declared!r}.", error_code="invalid_image_format", http_status=400)

    # Strict pre-decode length bound BEFORE stripping whitespace or allocating decode buffer.
    max_b64_chars = ((max_image_bytes + 2) // 3) * 4
    max_raw_chars = max_b64_chars + max(1024, max_b64_chars // 16)
    if len(b64_payload) > max_raw_chars:
        raise ToolProtocolError(
            f"Encoded base64 image exceeds maximum allowed size ({max_image_bytes} bytes).",
            error_code="image_too_large",
            http_status=413,
        )

    compact = re.sub(r"[\r\n \t]+", "", b64_payload)
    if not compact:
        raise ToolProtocolError("Base64 image payload is empty.", error_code="invalid_image_data", http_status=400)
    if len(compact) > max_b64_chars:
        raise ToolProtocolError(
            f"Encoded base64 image exceeds maximum allowed size ({max_image_bytes} bytes).",
            error_code="image_too_large",
            http_status=413,
        )

    try:
        raw_bytes = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ToolProtocolError(f"Invalid base64 image payload: {exc}", error_code="invalid_image_data", http_status=400) from exc

    if not raw_bytes:
        raise ToolProtocolError("Decoded image payload is empty.", error_code="invalid_image_data", http_status=400)
    if len(raw_bytes) > max_image_bytes:
        raise ToolProtocolError(
            f"Decoded image exceeds maximum allowed size ({max_image_bytes} bytes).",
            error_code="image_too_large",
            http_status=413,
        )

    try:
        detected_mime = detect_image_mime_type(raw_bytes)
    except VisionSecurityError as exc:
        raise ToolProtocolError(str(exc), error_code="invalid_image_format", http_status=400) from exc

    return raw_bytes, detected_mime


def parse_image_data_uri(
    url: Any,
    *,
    max_image_bytes: int = DEFAULT_MAX_IMAGE_BYTES,
) -> tuple[bytes, str]:
    """Validate and decode an OpenAI `image_url.url` / `input_image` strictly requiring `data:image/...;base64,...`."""
    if not isinstance(url, str) or not url.strip():
        raise ToolProtocolError(
            "image_url must be a non-empty data:image/...;base64,... string.",
            error_code="remote_image_url_blocked",
            http_status=400,
        )
    stripped = url.strip()
    if stripped[:5].lower() != "data:":
        raise ToolProtocolError(
            "Remote or non-data image URLs are blocked for privacy and SSRF protection.",
            error_code="remote_image_url_blocked",
            http_status=400,
        )
    return decode_bounded_base64_image(stripped, max_image_bytes=max_image_bytes)


# ---------------------------------------------------------------------------
# Shared Outbound Masking Context & Structured Protocol Masking
# ---------------------------------------------------------------------------


def _merge_counts(dst: dict[str, int], src: Mapping[str, int]) -> None:
    for k, v in src.items():
        if isinstance(v, int) and not isinstance(v, bool) and v > 0:
            dst[k] = dst.get(k, 0) + v


def _is_safe_type_id(val: Any) -> bool:
    return isinstance(val, str) and bool(_SAFE_TYPE_ID_RE.fullmatch(val))


def _is_safe_cache_control(val: Any) -> bool:
    return (
        isinstance(val, dict)
        and bool(val)
        and all(k in ("type", "ttl") and _is_safe_type_id(v) for k, v in val.items())
    )


def _resolve_image_handler(
    *,
    image_handler: ImageHandlerFn | None,
    vision_reader: LocalVisionReader | None,
    session: AirlockSession | None,
    max_image_bytes: int,
) -> ImageHandlerFn | None:
    if image_handler is not None:
        return image_handler
    if vision_reader is not None:
        return lambda data, media_type, display_name: vision_reader.read_image_bytes(
            data,
            display_name=display_name,
            declared_mime_type=media_type,
            session=session,
            max_image_bytes=max_image_bytes,
        )
    return None


class _OutboundMaskContext:
    """Shared outbound masking, image interception, audit collection, and leak-check context."""

    def __init__(
        self,
        *,
        session: AirlockSession | None = None,
        mask_fn: TextTransformFn | None = None,
        outbound_transform: TextTransformFn | None = None,
        image_handler: ImageHandlerFn | None = None,
        vision_reader: LocalVisionReader | None = None,
        max_image_bytes: int = DEFAULT_MAX_IMAGE_BYTES,
        allow_raw_passthrough: bool = False,
        domain: str | None = None,
    ) -> None:
        if session is None and mask_fn is None:
            raise ContractValidationError("Either `session` or `mask_fn` must be provided.")
        self.session = session
        self.mask_fn = mask_fn
        self.outbound_transform = outbound_transform
        self.handler = _resolve_image_handler(
            image_handler=image_handler,
            vision_reader=vision_reader,
            session=session,
            max_image_bytes=max_image_bytes,
        )
        self.max_image_bytes = max_image_bytes
        self.allow_raw_passthrough = allow_raw_passthrough
        self.domain = domain

        self.entity_counts: dict[str, int] = {}
        self.permanent_counts: dict[str, int] = {}
        self.audit_texts: list[str] = []
        self.masked_spans: list[EntitySpan] = []
        self.image_results: list[ImageReadResult] = []
        self.warnings: list[str] = []
        self.image_count = 0
        self.tool_count = 0

    def mask_text(self, text: str) -> str:
        if not isinstance(text, str) or not text:
            return text
        if self.mask_fn is not None:
            masked = self.mask_fn(text)
        else:
            assert self.session is not None
            res = self.session.mask(text, domain=self.domain, record_qi_turn=False)
            masked = res.masked_text
            _merge_counts(self.entity_counts, res.entity_counts)
            _merge_counts(self.permanent_counts, res.permanent_counts)
            self.masked_spans.extend(res.spans)
        if self.outbound_transform is not None:
            masked = self.outbound_transform(masked)
        self.audit_texts.append(masked)
        return masked

    def process_image_bytes(
        self,
        raw_bytes: bytes,
        detected_mime: str,
        original_block: dict[str, Any],
    ) -> dict[str, Any]:
        self.image_count += 1
        if self.handler is None:
            raise ImagePolicyBlockedError(
                "No local vision or OCR image handler configured; refusing to forward raw image pixels.",
                error_code="image_handler_unavailable",
                http_status=403,
            )
        result = self.handler(raw_bytes, detected_mime, f"inline_image_{self.image_count}")
        if not isinstance(result, ImageReadResult):
            raise ToolProtocolError(
                "image_handler must return an ImageReadResult instance.",
                error_code="invalid_image_handler_result",
                http_status=500,
            )
        self.image_results.append(result)
        _merge_counts(self.entity_counts, result.masked_entity_counts)
        _merge_counts(self.permanent_counts, result.permanently_removed_counts)

        if result.status in ("local_vision", "local_ocr"):
            body = self.outbound_transform(result.masked_text) if self.outbound_transform is not None else result.masked_text
            transcript = f"[Local Vision/OCR Masked Transcript ({result.status})]\n{body}"
            self.audit_texts.append(transcript)
            return {"type": "text", "text": transcript}

        if result.status == "raw_passthrough":
            if self.allow_raw_passthrough and result.allow_raw_passthrough:
                self.warnings.append("raw_image_passthrough_allowed")
                return _bounded_json_copy(original_block)
            raise ImagePolicyBlockedError(
                "Raw image passthrough is blocked on cloud airlock turns (allow_raw_passthrough=False).",
                error_code="image_raw_passthrough_blocked",
                http_status=403,
                image_result=result,
            )

        err_code = "image_confirmation_required" if result.status == "needs_confirmation" else "image_blocked_by_policy"
        raise ImagePolicyBlockedError(
            result.error or f"Image blocked by local vision policy (status={result.status}).",
            error_code=err_code,
            http_status=403,
            image_result=result,
        )

    def verify_leaks_if_enabled(self, verify_leaks: bool) -> None:
        if not verify_leaks or self.session is None or not self.audit_texts:
            return
        vault_spans = [
            EntitySpan(start=0, end=len(real_val), label=label, text=real_val, source="session_vault", confidence=1.0)
            for real_val, label in self.session.vault.real_to_label.items()
            if real_val
        ]
        self.session.verify_no_outbound_leaks("\n".join(self.audit_texts), [*self.masked_spans, *vault_spans])

    def build_result(self, protocol: Literal["openai", "anthropic"], payload: dict[str, Any]) -> MaskedProtocolRequest:
        return MaskedProtocolRequest(
            protocol=protocol,
            payload=payload,
            audit_texts=tuple(self.audit_texts),
            image_results=tuple(self.image_results),
            masked_entity_counts=self.entity_counts,
            permanently_removed_counts=self.permanent_counts,
            warnings=tuple(self.warnings),
            tool_count=self.tool_count,
            image_count=self.image_count,
        )


def _mask_json_leaves_recursive(
    node: Any,
    mask_text: TextTransformFn,
    *,
    depth: int = 0,
) -> Any:
    """Recursively mask all string leaves AND string dict keys, failing closed past `_MAX_JSON_WALK_DEPTH`."""
    if depth > _MAX_JSON_WALK_DEPTH:
        _raise_json_depth_exceeded("JSON")
    if isinstance(node, str):
        return mask_text(node)
    if isinstance(node, list):
        return [_mask_json_leaves_recursive(item, mask_text, depth=depth + 1) for item in node]
    if isinstance(node, dict):
        return {
            (mask_text(k) if isinstance(k, str) else k): _mask_json_leaves_recursive(v, mask_text, depth=depth + 1)
            for k, v in node.items()
        }
    return node


def _mask_json_schema_inplace(
    schema: Any,
    mask_text: TextTransformFn,
    *,
    depth: int = 0,
) -> None:
    """Mask free-text `title`, `description`, & `examples` inside a JSON Schema; fail closed on excess depth."""
    if depth > _MAX_JSON_WALK_DEPTH:
        _raise_json_depth_exceeded("JSON schema")
    if not isinstance(schema, dict):
        return

    for text_key in ("title", "description"):
        if isinstance(schema.get(text_key), str):
            schema[text_key] = mask_text(schema[text_key])
    if "examples" in schema:
        schema["examples"] = _mask_json_leaves_recursive(schema["examples"], mask_text, depth=depth + 1)

    for map_key in ("properties", "patternProperties", "$defs", "definitions"):
        sub_map = schema.get(map_key)
        if isinstance(sub_map, dict):
            for sub_schema in sub_map.values():
                _mask_json_schema_inplace(sub_schema, mask_text, depth=depth + 1)

    for sub_key in ("items", "additionalProperties", "not", "if", "then", "else", "contains"):
        if isinstance(schema.get(sub_key), dict):
            _mask_json_schema_inplace(schema[sub_key], mask_text, depth=depth + 1)

    for list_key in ("anyOf", "oneOf", "allOf", "prefixItems"):
        sub_list = schema.get(list_key)
        if isinstance(sub_list, list):
            for item in sub_list:
                _mask_json_schema_inplace(item, mask_text, depth=depth + 1)


def mask_tool_definitions(
    tools: Sequence[Mapping[str, Any]] | None,
    *,
    session: AirlockSession | None = None,
    mask_fn: TextTransformFn | None = None,
    outbound_transform: TextTransformFn | None = None,
    protocol: Literal["openai", "anthropic", "auto"] = "auto",
) -> MaskedToolsResult:
    """Mask free-text tool titles/descriptions/examples without mutating tool names or JSON Schema structure."""
    if not tools:
        return MaskedToolsResult(tools=[], audit_texts=())
    ctx = _OutboundMaskContext(session=session, mask_fn=mask_fn, outbound_transform=outbound_transform)
    masked_list: list[dict[str, Any]] = []
    for raw_tool in tools:
        if not isinstance(raw_tool, Mapping):
            continue
        tool_copy = _bounded_json_copy(raw_tool)
        is_openai = protocol == "openai" or (
            protocol == "auto" and tool_copy.get("type") == "function" and isinstance(tool_copy.get("function"), dict)
        )
        target = tool_copy["function"] if (is_openai and isinstance(tool_copy.get("function"), dict)) else tool_copy
        for text_key in ("title", "description"):
            if isinstance(target.get(text_key), str):
                target[text_key] = ctx.mask_text(target[text_key])
        for ex_key in ("examples", "input_examples"):
            if ex_key in target:
                target[ex_key] = _mask_json_leaves_recursive(target[ex_key], ctx.mask_text)
        for schema_key in ("parameters", "input_schema"):
            if isinstance(target.get(schema_key), dict):
                _mask_json_schema_inplace(target[schema_key], ctx.mask_text)
        masked_list.append(tool_copy)
    return MaskedToolsResult(tools=masked_list, audit_texts=tuple(ctx.audit_texts))


def _is_signed_thinking_block(block: Mapping[str, Any]) -> bool:
    sig = block.get("signature")
    return isinstance(sig, str) and bool(sig.strip())


def _assert_no_hard_secrets_in_thinking_block(block: Mapping[str, Any]) -> None:
    """Verify an untouched signed thinking block contains zero Hard Safety Floor secrets or local paths."""
    thinking_text = block.get("thinking")
    if not isinstance(thinking_text, str) or not thinking_text:
        return
    _, removed = hard_scrub_extracted_text(thinking_text)
    if any(removed.get(cat, 0) > 0 for cat in ("SECRET", "IBAN", "NATIONAL_ID", "CARD", "LOCAL_PATH")):
        raise AirlockSecurityError(
            "Refusing signed thinking block containing Hard Safety Floor secrets, financial IDs, or local paths."
        )


_KNOWN_PROTOCOL_BLOCK_KEYS: frozenset[str] = frozenset({
    "type", "text", "refusal", "input", "content", "thinking", "signature", "data",
    "cache_control", "id", "name", "server_name", "tool_use_id", "is_error",
    "title", "source", "citations", "annotations", "url", "encrypted_content", "page_age",
})


def _mask_protocol_block_fields(
    block: Mapping[str, Any],
    mask_text: TextTransformFn,
    *,
    preserve_keys: frozenset[str] = frozenset(),
    content_handler: Callable[[Any, int], Any] | None = None,
    depth: int = 0,
) -> dict[str, Any]:
    """Mask every non-preserved field and unknown key in a protocol block recursively."""
    if depth > _MAX_JSON_WALK_DEPTH:
        _raise_json_depth_exceeded("JSON")
    out: dict[str, Any] = {}
    for k, v in block.items():
        if k == "type" and _is_safe_type_id(v):
            out[k] = v
        elif k == "cache_control" and _is_safe_cache_control(v):
            out[k] = _bounded_json_copy(v)
        elif k in preserve_keys and (isinstance(v, bool) or v is None or _is_safe_type_id(v)):
            out[k] = v
        elif k == "content" and content_handler is not None:
            out[k] = content_handler(v, depth + 1)
        else:
            new_k = k if (isinstance(k, str) and k in _KNOWN_PROTOCOL_BLOCK_KEYS) else (
                mask_text(k) if isinstance(k, str) else k
            )
            out[new_k] = _mask_json_leaves_recursive(v, mask_text, depth=depth + 1)
    return out


def _mask_openai_arguments_json(raw_args: str, mask_text: TextTransformFn) -> str:
    try:
        parsed_args = _parse_strict_json(raw_args)
    except RecursionError:
        _raise_json_depth_exceeded("JSON")
        raise AssertionError("unreachable")  # pragma: no cover
    except (ValueError, TypeError):
        return mask_text(raw_args)
    return json.dumps(_mask_json_leaves_recursive(parsed_args, mask_text), ensure_ascii=False, allow_nan=False)


def mask_openai_request_content(
    payload: Mapping[str, Any],
    *,
    session: AirlockSession | None = None,
    mask_fn: TextTransformFn | None = None,
    outbound_transform: TextTransformFn | None = None,
    image_handler: ImageHandlerFn | None = None,
    vision_reader: LocalVisionReader | None = None,
    max_image_bytes: int = DEFAULT_MAX_IMAGE_BYTES,
    allow_raw_passthrough: bool = False,
    domain: str | None = None,
    verify_leaks: bool = False,
) -> MaskedProtocolRequest:
    """Mask an OpenAI `/v1/chat/completions` request including tools, tool calls, refusals, and images."""
    if not isinstance(payload, Mapping):
        raise ContractValidationError("payload must be a mapping.")

    out_payload = _bounded_json_copy(payload)
    ctx = _OutboundMaskContext(
        session=session,
        mask_fn=mask_fn,
        outbound_transform=outbound_transform,
        image_handler=image_handler,
        vision_reader=vision_reader,
        max_image_bytes=max_image_bytes,
        allow_raw_passthrough=allow_raw_passthrough,
        domain=domain,
    )

    if isinstance(out_payload.get("tools"), list):
        masked_tools = mask_tool_definitions(out_payload["tools"], mask_fn=ctx.mask_text, protocol="openai")
        out_payload["tools"] = masked_tools.tools
        ctx.tool_count = len(masked_tools.tools)

    if isinstance(out_payload.get("functions"), list):
        masked_funcs = mask_tool_definitions(out_payload["functions"], mask_fn=ctx.mask_text, protocol="auto")
        out_payload["functions"] = masked_funcs.tools
        ctx.tool_count += len(masked_funcs.tools)

    messages = out_payload.get("messages")
    if isinstance(messages, list):
        for msg in messages:
            if not isinstance(msg, dict):
                continue

            content = msg.get("content")
            if isinstance(content, str):
                msg["content"] = ctx.mask_text(content)
            elif isinstance(content, list):
                new_parts: list[Any] = []
                for part in content:
                    if isinstance(part, str):
                        new_parts.append(ctx.mask_text(part))
                    elif not isinstance(part, dict):
                        new_parts.append(_mask_json_leaves_recursive(part, ctx.mask_text, depth=1))
                    elif part.get("type") in ("image_url", "input_image"):
                        img_field = part.get("image_url")
                        if isinstance(img_field, Mapping):
                            url_val = img_field.get("url")
                        elif img_field is not None:
                            url_val = img_field
                        else:
                            url_val = part.get("url")
                        raw_bytes, detected_mime = parse_image_data_uri(url_val, max_image_bytes=max_image_bytes)
                        new_parts.append(ctx.process_image_bytes(raw_bytes, detected_mime, part))
                    elif part.get("type") in ("input_audio", "audio", "file", "input_file"):
                        raise ToolProtocolError(
                            f"Unsupported raw binary/file media part type {part.get('type')!r} blocked fail-closed.",
                            error_code="unsupported_media_part",
                            http_status=400,
                        )
                    else:
                        # Covers `text`, `input_text`, `output_text`, `refusal`, AND all unknown block types!
                        new_parts.append(_mask_protocol_block_fields(part, ctx.mask_text, depth=1))
                msg["content"] = new_parts
            elif content is not None:
                msg["content"] = _mask_json_leaves_recursive(content, ctx.mask_text, depth=1)

            if "refusal" in msg and msg["refusal"] is not None:
                msg["refusal"] = (
                    ctx.mask_text(msg["refusal"])
                    if isinstance(msg["refusal"], str)
                    else _mask_json_leaves_recursive(msg["refusal"], ctx.mask_text, depth=1)
                )

            if isinstance(msg.get("tool_calls"), list):
                for tc in msg["tool_calls"]:
                    if isinstance(tc, dict) and isinstance(tc.get("function"), dict) and isinstance(tc["function"].get("arguments"), str):
                        tc["function"]["arguments"] = _mask_openai_arguments_json(tc["function"]["arguments"], ctx.mask_text)

            func_call = msg.get("function_call")
            if isinstance(func_call, dict) and isinstance(func_call.get("arguments"), str):
                func_call["arguments"] = _mask_openai_arguments_json(func_call["arguments"], ctx.mask_text)

    ctx.verify_leaks_if_enabled(verify_leaks)
    return ctx.build_result("openai", out_payload)


def mask_anthropic_request_content(
    payload: Mapping[str, Any],
    *,
    session: AirlockSession | None = None,
    mask_fn: TextTransformFn | None = None,
    outbound_transform: TextTransformFn | None = None,
    image_handler: ImageHandlerFn | None = None,
    vision_reader: LocalVisionReader | None = None,
    max_image_bytes: int = DEFAULT_MAX_IMAGE_BYTES,
    allow_raw_passthrough: bool = False,
    domain: str | None = None,
    verify_leaks: bool = False,
) -> MaskedProtocolRequest:
    """Mask an Anthropic `/v1/messages` request while keeping validly signed thinking blocks untouched."""
    if not isinstance(payload, Mapping):
        raise ContractValidationError("payload must be a mapping.")

    out_payload = _bounded_json_copy(payload)
    ctx = _OutboundMaskContext(
        session=session,
        mask_fn=mask_fn,
        outbound_transform=outbound_transform,
        image_handler=image_handler,
        vision_reader=vision_reader,
        max_image_bytes=max_image_bytes,
        allow_raw_passthrough=allow_raw_passthrough,
        domain=domain,
    )

    def _mask_nested_content(val: Any, next_depth: int) -> Any:
        if isinstance(val, str):
            return ctx.mask_text(val)
        if isinstance(val, list):
            return [_mask_anthropic_block(sub, depth=next_depth) for sub in val]
        return _mask_json_leaves_recursive(val, ctx.mask_text, depth=next_depth)

    def _mask_anthropic_block(block: Any, *, depth: int = 0) -> Any:
        if depth > _MAX_JSON_WALK_DEPTH:
            _raise_json_depth_exceeded("JSON")
        if isinstance(block, str):
            return ctx.mask_text(block)
        if isinstance(block, list):
            return [_mask_anthropic_block(sub, depth=depth + 1) for sub in block]
        if not isinstance(block, dict):
            return block
        btype = block.get("type")

        # Thinking blocks: ONLY validly signed thinking blocks stay unmutated (still audited!).
        if btype == "thinking":
            if _is_signed_thinking_block(block) and isinstance(block.get("thinking"), str):
                _assert_no_hard_secrets_in_thinking_block(block)
                if block["thinking"]:
                    ctx.audit_texts.append(block["thinking"])
                out_signed = _bounded_json_copy(block, max_depth=max(0, _MAX_JSON_WALK_DEPTH - depth))
                for extra_k in list(out_signed.keys()):
                    if extra_k in ("type", "thinking", "signature"):
                        continue
                    if extra_k == "cache_control" and _is_safe_cache_control(out_signed[extra_k]):
                        continue
                    val = out_signed.pop(extra_k)
                    new_k = (
                        extra_k
                        if (isinstance(extra_k, str) and extra_k in _KNOWN_PROTOCOL_BLOCK_KEYS)
                        else (ctx.mask_text(extra_k) if isinstance(extra_k, str) else extra_k)
                    )
                    out_signed[new_k] = _mask_json_leaves_recursive(val, ctx.mask_text, depth=depth + 1)
                return out_signed
            return _mask_protocol_block_fields(block, ctx.mask_text, depth=depth)

        if btype == "redacted_thinking":
            if isinstance(block.get("data"), str) and block["data"].strip():
                out_redacted = _bounded_json_copy(block, max_depth=max(0, _MAX_JSON_WALK_DEPTH - depth))
                for extra_k in list(out_redacted.keys()):
                    if extra_k in ("type", "data"):
                        continue
                    if extra_k == "cache_control" and _is_safe_cache_control(out_redacted[extra_k]):
                        continue
                    val = out_redacted.pop(extra_k)
                    new_k = (
                        extra_k
                        if (isinstance(extra_k, str) and extra_k in _KNOWN_PROTOCOL_BLOCK_KEYS)
                        else (ctx.mask_text(extra_k) if isinstance(extra_k, str) else extra_k)
                    )
                    out_redacted[new_k] = _mask_json_leaves_recursive(val, ctx.mask_text, depth=depth + 1)
                return out_redacted
            return _mask_protocol_block_fields(block, ctx.mask_text, depth=depth)

        if btype == "image":
            source = block.get("source")
            if not isinstance(source, Mapping):
                raise ToolProtocolError("Anthropic image block missing valid 'source' object.", error_code="invalid_image_data", http_status=400)
            src_type = str(source.get("type") or "").strip().lower()
            if src_type == "url":
                raise ToolProtocolError("Remote image URLs are blocked for privacy and SSRF protection.", error_code="remote_image_url_blocked", http_status=400)
            if src_type != "base64":
                raise ToolProtocolError(f"Unsupported Anthropic image source type {src_type!r}.", error_code="unsupported_image_source", http_status=400)
            raw_bytes, detected_mime = decode_bounded_base64_image(
                source.get("data"),  # type: ignore[arg-type]
                declared_mime_type=source.get("media_type") if isinstance(source.get("media_type"), str) else None,
                max_image_bytes=max_image_bytes,
            )
            return ctx.process_image_bytes(raw_bytes, detected_mime, block)

        if btype == "document":
            source = block.get("source")
            if isinstance(source, Mapping) and str(source.get("type") or "").strip().lower() == "url":
                raise ToolProtocolError("Remote document URLs are blocked for privacy and SSRF protection.", error_code="remote_image_url_blocked", http_status=400)
            raise ToolProtocolError("Unsupported raw binary document block blocked fail-closed.", error_code="unsupported_media_part", http_status=400)

        # Reject binary/URL media sources hidden under unknown block types fail-closed.
        source_obj = block.get("source")
        if isinstance(source_obj, Mapping):
            src_type = str(source_obj.get("type") or "").strip().lower()
            if src_type == "url":
                raise ToolProtocolError("Remote media URLs are blocked for privacy and SSRF protection.", error_code="remote_image_url_blocked", http_status=400)
            if src_type in ("base64", "file"):
                raise ToolProtocolError(f"Unsupported raw binary media block type {btype!r} blocked fail-closed.", error_code="unsupported_media_part", http_status=400)

        if btype in ("tool_use", "server_tool_use", "mcp_tool_use"):
            return _mask_protocol_block_fields(
                block, ctx.mask_text, preserve_keys=frozenset({"id", "name", "server_name"}), depth=depth
            )

        # Covers `text`, `tool_result`, `mcp_tool_result`, `search_result`, `web_search_tool_result`,
        # non-text `system` entries, and ANY unknown block type!
        return _mask_protocol_block_fields(
            block,
            ctx.mask_text,
            preserve_keys=frozenset({"tool_use_id", "is_error"}),
            content_handler=_mask_nested_content,
            depth=depth,
        )

    sys_val = out_payload.get("system")
    if isinstance(sys_val, str):
        out_payload["system"] = ctx.mask_text(sys_val)
    elif isinstance(sys_val, list):
        out_payload["system"] = [_mask_anthropic_block(blk, depth=1) for blk in sys_val]
    elif sys_val is not None:
        out_payload["system"] = _mask_json_leaves_recursive(sys_val, ctx.mask_text, depth=1)

    if isinstance(out_payload.get("tools"), list):
        masked_tools = mask_tool_definitions(out_payload["tools"], mask_fn=ctx.mask_text, protocol="anthropic")
        out_payload["tools"] = masked_tools.tools
        ctx.tool_count = len(masked_tools.tools)

    messages = out_payload.get("messages")
    if isinstance(messages, list):
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            content = msg.get("content")
            if isinstance(content, str):
                msg["content"] = ctx.mask_text(content)
            elif isinstance(content, list):
                msg["content"] = [_mask_anthropic_block(blk, depth=1) for blk in content]
            elif content is not None:
                msg["content"] = _mask_json_leaves_recursive(content, ctx.mask_text, depth=1)

    ctx.verify_leaks_if_enabled(verify_leaks)
    return ctx.build_result("anthropic", out_payload)


# ---------------------------------------------------------------------------
# Buffered Streaming Tool-Call Aggregators (OpenAI & Anthropic)
# ---------------------------------------------------------------------------


def _require_stream_index(
    mapping: Mapping[str, Any],
    *,
    field_name: str,
    default_if_missing: int | None = None,
) -> int:
    """Validate stream `index` strictly as a non-bool integer >= 0 (never crash on None/bool/str)."""
    if "index" not in mapping:
        if default_if_missing is not None:
            return default_if_missing
        raise ToolProtocolError(f"Stream {field_name} is missing required integer 'index'.", error_code="invalid_stream_index", http_status=400)
    val = mapping["index"]
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise ToolProtocolError(
            f"Stream {field_name} 'index' must be a non-negative integer, got {val!r}.",
            error_code="invalid_stream_index",
            http_status=400,
        )
    return val


@dataclass
class _OpenAIBufferedCall:
    choice_index: int
    tool_index: int
    call_id: str = ""
    call_type: str = "function"
    name: str = ""
    argument_chunks: list[str] = field(default_factory=list)
    buffered_bytes: int = 0


class OpenAIToolCallStreamBuffer:
    """Buffers chunked OpenAI `delta.tool_calls` fragments and restores safely on completion."""

    def __init__(
        self,
        *,
        session: AirlockSession | None = None,
        rehydrate_fn: RehydrateFn | None = None,
        inbound_transform: TextTransformFn | None = None,
        policy: ToolSinkPolicy | None = None,
        tool_aliases: Mapping[str, str] | None = None,
        mcp_provenance: Mapping[str, frozenset[str]] | None = None,
        placeholder_pattern: re.Pattern[str] | None = None,
        max_buffer_bytes: int = DEFAULT_MAX_TOOL_BUFFER_BYTES,
        max_tool_calls: int = DEFAULT_MAX_STREAM_TOOL_CALLS,
    ) -> None:
        if isinstance(max_buffer_bytes, bool) or not isinstance(max_buffer_bytes, int) or max_buffer_bytes < 1:
            raise ContractValidationError("max_buffer_bytes must be a positive integer.")
        if isinstance(max_tool_calls, bool) or not isinstance(max_tool_calls, int) or max_tool_calls < 1:
            raise ContractValidationError("max_tool_calls must be a positive integer.")
        self._session = session
        self._rehydrate_fn = rehydrate_fn
        self._inbound_transform = inbound_transform
        self._policy = policy
        self._tool_aliases = tool_aliases
        self._mcp_provenance = mcp_provenance
        self._placeholder_pattern = placeholder_pattern
        self._max_buffer_bytes = max_buffer_bytes
        self._max_tool_calls = max_tool_calls

        self._calls: dict[tuple[int, int], _OpenAIBufferedCall] = {}
        self._buffered_bytes = 0
        self._envelope: dict[str, Any] = {
            "id": "chatcmpl-stream",
            "object": "chat.completion.chunk",
            "created": 0,
            "model": "",
        }
        self._decisions: list[ToolRestoreDecision] = []

    @property
    def decisions(self) -> tuple[ToolRestoreDecision, ...]:
        return tuple(self._decisions)

    @property
    def pending_count(self) -> int:
        return len(self._calls)

    def _add_bytes(self, text: str, entry: _OpenAIBufferedCall | None = None) -> None:
        nbytes = len(text.encode("utf-8"))
        self._buffered_bytes += nbytes
        if entry is not None:
            entry.buffered_bytes += nbytes
        if self._buffered_bytes > self._max_buffer_bytes:
            self.abort()
            raise ToolProtocolError(
                f"Buffered OpenAI tool-call payload exceeded max_buffer_bytes ({self._max_buffer_bytes}).",
                error_code="tool_call_buffer_overflow",
                http_status=413,
            )

    def _flush_choice_calls(
        self,
        choice_index: int | None = None,
        *,
        is_eof: bool = False,
    ) -> list[dict[str, Any]]:
        matching_keys = sorted(k for k in self._calls if choice_index is None or k[0] == choice_index)
        if not matching_keys:
            return []

        emitted: list[dict[str, Any]] = []
        for key in matching_keys:
            call = self._calls.pop(key)
            self._buffered_bytes = max(0, self._buffered_bytes - call.buffered_bytes)
            decision = restore_tool_call_arguments(
                call.name,
                "".join(call.argument_chunks),
                session=self._session,
                rehydrate_fn=self._rehydrate_fn,
                inbound_transform=self._inbound_transform,
                policy=self._policy,
                tool_aliases=self._tool_aliases,
                mcp_provenance=self._mcp_provenance,
                placeholder_pattern=self._placeholder_pattern,
            )
            if decision.decision == "kept_masked_invalid_json":
                # Fail closed: drop broken/truncated partial JSON instead of emitting it downstream.
                if is_eof:
                    decision = ToolRestoreDecision(
                        tool_name=decision.tool_name,
                        canonical_tool_name=decision.canonical_tool_name,
                        sink_policy="none",
                        decision="kept_masked_truncated_stream",
                        restored_count=0,
                        blocked_count=decision.blocked_count,
                        restored_arguments_json="",
                        restored_input_dict=None,
                        mcp_server=decision.mcp_server,
                        matched_rule="truncated_tool_call_stream",
                    )
                self._decisions.append(decision)
                continue

            self._decisions.append(decision)
            emitted.append(
                {
                    "id": self._envelope["id"],
                    "object": self._envelope["object"],
                    "created": self._envelope["created"],
                    "model": self._envelope["model"],
                    "choices": [
                        {
                            "index": call.choice_index,
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": call.tool_index,
                                        "id": call.call_id,
                                        "type": call.call_type,
                                        "function": {
                                            "name": call.name,
                                            "arguments": decision.restored_arguments_json,
                                        },
                                    }
                                ]
                            },
                            "finish_reason": None,
                        }
                    ],
                }
            )
        if not self._calls:
            self._buffered_bytes = 0
        return emitted

    def feed_chunk(self, chunk: Mapping[str, Any]) -> list[dict[str, Any]]:
        """Consume one parsed OpenAI SSE chunk dict and return 0 or more output chunk dicts."""
        if not isinstance(chunk, Mapping):
            raise ContractValidationError("chunk must be a mapping.")

        for env_key in ("id", "object", "created", "model"):
            if env_key in chunk and chunk[env_key] is not None:
                self._envelope[env_key] = chunk[env_key]

        choices = chunk.get("choices")
        if not isinstance(choices, list) or not choices:
            return [_bounded_json_copy(chunk)]

        out_chunks: list[dict[str, Any]] = []
        passthrough_choices: list[dict[str, Any]] = []
        finished_choices: list[dict[str, Any]] = []

        for raw_choice in choices:
            if not isinstance(raw_choice, Mapping):
                continue
            choice_copy = _bounded_json_copy(raw_choice)
            c_idx = _require_stream_index(choice_copy, field_name="choice", default_if_missing=0)
            delta = choice_copy.get("delta")
            finish_reason = choice_copy.get("finish_reason")

            had_tool_calls = False
            if isinstance(delta, dict) and isinstance(delta.get("tool_calls"), list):
                had_tool_calls = True
                for tc in delta.pop("tool_calls"):
                    if not isinstance(tc, Mapping):
                        continue
                    tc_idx = _require_stream_index(tc, field_name="tool_call", default_if_missing=0)
                    key = (c_idx, tc_idx)
                    entry = self._calls.get(key)
                    if entry is None:
                        if len(self._calls) >= self._max_tool_calls:
                            self.abort()
                            raise ToolProtocolError(
                                f"Buffered OpenAI tool-call count exceeded max_tool_calls ({self._max_tool_calls}).",
                                error_code="tool_call_limit_exceeded",
                                http_status=400,
                            )
                        entry = _OpenAIBufferedCall(choice_index=c_idx, tool_index=tc_idx)
                        self._calls[key] = entry
                    if isinstance(tc.get("id"), str) and tc["id"]:
                        self._add_bytes(tc["id"], entry)
                        entry.call_id = tc["id"]
                    if isinstance(tc.get("type"), str) and tc["type"]:
                        self._add_bytes(tc["type"], entry)
                        entry.call_type = tc["type"]
                    fn_obj = tc.get("function")
                    if isinstance(fn_obj, Mapping):
                        if isinstance(fn_obj.get("name"), str) and fn_obj["name"]:
                            self._add_bytes(fn_obj["name"], entry)
                            entry.name += fn_obj["name"]
                        if isinstance(fn_obj.get("arguments"), str) and fn_obj["arguments"]:
                            self._add_bytes(fn_obj["arguments"], entry)
                            entry.argument_chunks.append(fn_obj["arguments"])

            if finish_reason is not None:
                if isinstance(delta, dict) and delta:
                    text_choice = _bounded_json_copy(choice_copy)
                    text_choice["finish_reason"] = None
                    passthrough_choices.append(text_choice)
                out_chunks.extend(self._flush_choice_calls(c_idx, is_eof=False))
                final_choice = _bounded_json_copy(choice_copy)
                final_choice["delta"] = {}
                finished_choices.append(final_choice)
            elif not had_tool_calls or (isinstance(delta, dict) and bool(delta)):
                passthrough_choices.append(choice_copy)

        if passthrough_choices:
            base = _bounded_json_copy(chunk)
            base["choices"] = passthrough_choices
            out_chunks.insert(0, base)
        if finished_choices:
            base = _bounded_json_copy(chunk)
            base["choices"] = finished_choices
            out_chunks.append(base)
        elif not out_chunks and "usage" in chunk and chunk["usage"] is not None:
            base = _bounded_json_copy(chunk)
            base["choices"] = []
            out_chunks.append(base)

        return out_chunks

    def flush(self) -> list[dict[str, Any]]:
        """Flush buffered calls at EOF; drop truncated/invalid JSON tool calls fail-closed."""
        return self._flush_choice_calls(None, is_eof=True)

    def abort(self) -> None:
        """Discard all buffered tool calls without emitting partial restored chunks."""
        self._calls.clear()
        self._buffered_bytes = 0


@dataclass
class _AnthropicBufferedToolBlock:
    index: int
    tool_id: str
    name: str
    initial_input: Any
    extra_block_fields: dict[str, Any] = field(default_factory=dict)
    partial_json_chunks: list[str] = field(default_factory=list)
    buffered_bytes: int = 0


class AnthropicToolCallStreamBuffer:
    """Buffers Anthropic `tool_use` blocks across `input_json_delta` events and restores on `content_block_stop`."""

    def __init__(
        self,
        *,
        session: AirlockSession | None = None,
        rehydrate_fn: RehydrateFn | None = None,
        inbound_transform: TextTransformFn | None = None,
        policy: ToolSinkPolicy | None = None,
        tool_aliases: Mapping[str, str] | None = None,
        mcp_provenance: Mapping[str, frozenset[str]] | None = None,
        placeholder_pattern: re.Pattern[str] | None = None,
        max_buffer_bytes: int = DEFAULT_MAX_TOOL_BUFFER_BYTES,
        max_tool_calls: int = DEFAULT_MAX_STREAM_TOOL_CALLS,
    ) -> None:
        if isinstance(max_buffer_bytes, bool) or not isinstance(max_buffer_bytes, int) or max_buffer_bytes < 1:
            raise ContractValidationError("max_buffer_bytes must be a positive integer.")
        if isinstance(max_tool_calls, bool) or not isinstance(max_tool_calls, int) or max_tool_calls < 1:
            raise ContractValidationError("max_tool_calls must be a positive integer.")
        self._session = session
        self._rehydrate_fn = rehydrate_fn
        self._inbound_transform = inbound_transform
        self._policy = policy
        self._tool_aliases = tool_aliases
        self._mcp_provenance = mcp_provenance
        self._placeholder_pattern = placeholder_pattern
        self._max_buffer_bytes = max_buffer_bytes
        self._max_tool_calls = max_tool_calls

        self._pending: dict[int, _AnthropicBufferedToolBlock] = {}
        self._buffered_bytes = 0
        self._decisions: list[ToolRestoreDecision] = []

    @property
    def decisions(self) -> tuple[ToolRestoreDecision, ...]:
        return tuple(self._decisions)

    @property
    def pending_count(self) -> int:
        return len(self._pending)

    def _add_bytes(self, text: str, blk: _AnthropicBufferedToolBlock | None = None) -> None:
        nbytes = len(text.encode("utf-8"))
        self._buffered_bytes += nbytes
        if blk is not None:
            blk.buffered_bytes += nbytes
        if self._buffered_bytes > self._max_buffer_bytes:
            self.abort()
            raise ToolProtocolError(
                f"Buffered Anthropic tool_use payload exceeded max_buffer_bytes ({self._max_buffer_bytes}).",
                error_code="tool_call_buffer_overflow",
                http_status=413,
            )

    def _record_truncated_pending(self) -> None:
        for idx in sorted(self._pending):
            blk = self._pending[idx]
            cls_preview = classify_tool_sink(
                blk.name, policy=self._policy, tool_aliases=self._tool_aliases, mcp_provenance=self._mcp_provenance
            )
            self._decisions.append(
                ToolRestoreDecision(
                    tool_name=blk.name,
                    canonical_tool_name=cls_preview.canonical_tool_name,
                    sink_policy="none",
                    decision="kept_masked_invalid_json",
                    restored_count=0,
                    blocked_count=0,
                    restored_arguments_json="",
                    restored_input_dict=None,
                    mcp_server=cls_preview.mcp_server,
                    matched_rule="truncated_tool_use_stream",
                )
            )
        self._pending.clear()
        self._buffered_bytes = 0

    def feed_event(self, event: Mapping[str, Any]) -> list[dict[str, Any]]:
        """Consume one parsed Anthropic SSE event dict and return 0 or more output event dicts."""
        if not isinstance(event, Mapping):
            raise ContractValidationError("event must be a mapping.")
        etype = event.get("type")

        if etype == "content_block_start":
            idx = _require_stream_index(event, field_name="content_block_start")
            cb = event.get("content_block")
            if isinstance(cb, Mapping) and cb.get("type") == "tool_use":
                if idx in self._pending:
                    self.abort()
                    raise ToolProtocolError(f"Duplicate pending Anthropic tool_use block index {idx}.", error_code="duplicate_stream_index", http_status=400)
                if len(self._pending) >= self._max_tool_calls:
                    self.abort()
                    raise ToolProtocolError(
                        f"Buffered Anthropic tool_use count exceeded max_tool_calls ({self._max_tool_calls}).",
                        error_code="tool_call_limit_exceeded",
                        http_status=400,
                    )
                tool_id = str(cb.get("id") or "")
                name = str(cb.get("name") or "")
                try:
                    initial_input = _bounded_json_copy(cb.get("input"))
                    extra = {
                        k: _bounded_json_copy(v)
                        for k, v in cb.items()
                        if k not in ("type", "id", "name", "input")
                    }
                except ToolProtocolError:
                    self.abort()
                    raise

                try:
                    initial_json = json.dumps(initial_input, ensure_ascii=False, allow_nan=False) if initial_input is not None else ""
                    extra_json = json.dumps(extra, ensure_ascii=False, allow_nan=False) if extra else ""
                except (TypeError, ValueError, RecursionError) as exc:
                    self.abort()
                    raise ToolProtocolError(f"Invalid Anthropic tool_use block payload: {exc}", error_code="invalid_tool_protocol", http_status=400) from exc

                blk = _AnthropicBufferedToolBlock(
                    index=idx, tool_id=tool_id, name=name, initial_input=initial_input, extra_block_fields=extra
                )
                self._add_bytes(tool_id, blk)
                self._add_bytes(name, blk)
                if initial_json:
                    self._add_bytes(initial_json, blk)
                if extra_json:
                    self._add_bytes(extra_json, blk)
                self._pending[idx] = blk
                return []
            return [_bounded_json_copy(event)]

        if etype == "content_block_delta":
            idx = _require_stream_index(event, field_name="content_block_delta")
            if idx in self._pending:
                delta = event.get("delta")
                if isinstance(delta, Mapping) and delta.get("type") == "input_json_delta":
                    partial = delta.get("partial_json")
                    if isinstance(partial, str) and partial:
                        blk = self._pending[idx]
                        self._add_bytes(partial, blk)
                        blk.partial_json_chunks.append(partial)
                    return []
                raise ToolProtocolError(
                    "Unexpected non-input_json_delta event inside buffered Anthropic tool_use block.",
                    error_code="invalid_tool_stream_delta",
                    http_status=400,
                )
            return [_bounded_json_copy(event)]

        if etype == "content_block_stop":
            idx = _require_stream_index(event, field_name="content_block_stop")
            if idx in self._pending:
                blk = self._pending.pop(idx)
                self._buffered_bytes = max(0, self._buffered_bytes - blk.buffered_bytes)
                if not self._pending:
                    self._buffered_bytes = 0
                if blk.partial_json_chunks:
                    raw_json = "".join(blk.partial_json_chunks)
                elif isinstance(blk.initial_input, Mapping):
                    raw_json = json.dumps(blk.initial_input, ensure_ascii=False, allow_nan=False)
                else:
                    raw_json = "{}"

                decision = restore_tool_call_arguments(
                    blk.name,
                    raw_json,
                    session=self._session,
                    rehydrate_fn=self._rehydrate_fn,
                    inbound_transform=self._inbound_transform,
                    policy=self._policy,
                    tool_aliases=self._tool_aliases,
                    mcp_provenance=self._mcp_provenance,
                    placeholder_pattern=self._placeholder_pattern,
                )
                self._decisions.append(decision)
                return [
                    {
                        "type": "content_block_start",
                        "index": blk.index,
                        "content_block": {
                            "type": "tool_use",
                            "id": blk.tool_id,
                            "name": blk.name,
                            "input": {},
                            **blk.extra_block_fields,
                        },
                    },
                    {
                        "type": "content_block_delta",
                        "index": blk.index,
                        "delta": {
                            "type": "input_json_delta",
                            "partial_json": decision.restored_arguments_json,
                        },
                    },
                    {"type": "content_block_stop", "index": blk.index},
                ]
            return [_bounded_json_copy(event)]

        if etype == "message_stop" and self._pending:
            self._record_truncated_pending()

        return [_bounded_json_copy(event)]

    def flush(self) -> list[dict[str, Any]]:
        """Fail closed on truncated/aborted streams without `content_block_stop` (emits nothing)."""
        if self._pending:
            self._record_truncated_pending()
        return []

    def abort(self) -> None:
        """Discard all pending tool_use blocks without emitting anything."""
        self._pending.clear()
        self._buffered_bytes = 0


__all__ = [
    "AnthropicToolCallStreamBuffer",
    "DEFAULT_DENIED_NETWORK_TOOLS",
    "DEFAULT_LOCAL_FULL_TOOLS",
    "DEFAULT_MAX_STREAM_TOOL_CALLS",
    "DEFAULT_MAX_TOOL_BUFFER_BYTES",
    "DEFAULT_SHELL_TOOLS",
    "ImageHandlerFn",
    "ImagePolicyBlockedError",
    "MaskedProtocolRequest",
    "MaskedToolsResult",
    "OpenAIToolCallStreamBuffer",
    "RehydrateFn",
    "ShellInspectionResult",
    "TextTransformFn",
    "ToolProtocolError",
    "ToolRestoreDecision",
    "ToolRestoreError",
    "ToolSinkClassification",
    "ToolSinkMode",
    "ToolSinkPolicy",
    "classify_tool_sink",
    "decode_bounded_base64_image",
    "inspect_shell_command_for_egress",
    "mask_anthropic_request_content",
    "mask_openai_request_content",
    "mask_tool_definitions",
    "parse_image_data_uri",
    "restore_tool_call_arguments",
]
