"""Tool-Call & Multimodal Pass-Through + Safe Restore Core Engine (Python 3 stdlib only).

Portable, zero-dependency Layer-A foundation for tool-calling and multimodal
requests passing through the Local Airlock:

1. **Default-Deny Tool Sink Classifier** (``ToolSinkPolicy``, ``classify_tool_sink``):
   - Only explicitly allowlisted local file/search/edit tools and shell tools
     that pass strict egress & evasion inspection (``inspect_shell_command_for_egress``)
     may restore reversible placeholders (``sink_policy="full"``).
   - Network/web/browser tools, unknown tools, and MCP tools default to
     ``sink_policy="none"`` (placeholders remain masked).
   - MCP tools (``mcp__<server>__<tool>``) support provenance-scoped restoration:
     only placeholders whose provenance explicitly matches ``<server>`` may be
     restored; all other placeholders stay masked.
2. **Syntax-Aware Safe Restoration** (``restore_tool_call_arguments``):
   - Never regex-restores raw JSON strings inline; strictly parses JSON first
     (failing closed on malformed or non-container JSON) and re-serializes with
     ``json.dumps(..., ensure_ascii=False)``.
   - Enforces the Hard Safety Floor invariant: permanently redacted markers
     (``[SECRET_REDACTED]``, ``[IBAN_REDACTED]``, ``[NATIONAL_ID_REDACTED]``,
     ``[CARD_REDACTED]``, ``[LOCAL_PATH_REDACTED]``, etc.) are never restored.
   - Applies a stateful POSIX shell-quote lexer (``_restore_shell_command_safe``)
     for shell command fields (unquoted ``shlex.quote``, single-quote safe
     escape, double-quote metacharacter escape with fail-closed rejection on
     newlines, control chars, nested expansions, or unclosed quotes).
3. **Structured Protocol Masking & Multimodal Image Interception**:
   - ``decode_bounded_base64_image`` and ``parse_image_data_uri`` enforce strict
     pre-decode size caps and block remote ``http(s)://``, ``file://``, and
     ``ftp://`` image URLs (zero SSRF).
   - ``mask_tool_definitions``, ``mask_openai_request_content``, and
     ``mask_anthropic_request_content`` preserve tool names, JSON Schema
     structure, and signed Anthropic ``thinking`` / ``redacted_thinking`` blocks
     untouched while collecting every outbound masked string in ``audit_texts``.
4. **Buffered Streaming Tool-Call Aggregators**:
   - ``OpenAIToolCallStreamBuffer`` and ``AnthropicToolCallStreamBuffer`` pass
     text/thinking deltas immediately while buffering chunked tool-call JSON
     under a strict byte cap, restoring only on complete tool-call boundaries,
     and failing closed on truncated/aborted streams.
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
_GENERIC_PLACEHOLDER_RE = re.compile(
    r"<<[A-Z][A-Z0-9_]{1,40}(?:_[A-Za-z0-9_-]{1,48})?>>"
)

# Built-in default-deny tool sink catalogs (all canonicalized to lowercase).
DEFAULT_LOCAL_FULL_TOOLS: frozenset[str] = frozenset({
    "read",
    "grep",
    "glob",
    "edit",
    "write",
    "multiedit",
    "notebookedit",
    "str_replace_editor",
    "view_file",
    "read_file",
    "write_file",
    "write_to_file",
    "edit_file",
    "replace_file_content",
    "multi_replace_file_content",
    "find_by_name",
    "grep_search",
    "list_dir",
    "ls",
    "todowrite",
    "taskupdate",
})

DEFAULT_SHELL_TOOLS: frozenset[str] = frozenset({
    "bash",
    "shell",
    "exec",
    "run_command",
    "execute_command",
    "terminal",
})

DEFAULT_DENIED_NETWORK_TOOLS: frozenset[str] = frozenset({
    "websearch",
    "webfetch",
    "web_search",
    "web_fetch",
    "web_browse",
    "fetch",
    "http",
    "http_request",
    "browser",
    "browse",
    "open_url",
    "curl",
    "wget",
    "search_web",
    "read_url_content",
    "send_email",
    "send_message",
    "slack_post",
    "webhook",
    "upload",
})

_SHELL_COMMAND_KEYS: frozenset[str] = frozenset({
    "command",
    "cmd",
    "commandline",
    "command_line",
    "script",
})
_SHELL_ARGV_KEYS: frozenset[str] = frozenset({"argv", "args"})

# Shell egress & evasion detection catalogs.
_URL_SCHEME_RE = re.compile(
    r"(?:https?|ftps?|sftp|wss?|gopher|ldaps?|ssh|scp|telnet)://",
    re.IGNORECASE,
)
_DEV_NET_SOCKET_RE = re.compile(r"/dev/(?:tcp|udp)/", re.IGNORECASE)
_ANSI_C_ESCAPE_RE = re.compile(r"\$'[^']*\\(?:x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[0-7]{1,3}|c.)")
_IFS_VAR_RE = re.compile(r"\$(?:\{IFS[^}]*\}|IFS(?![A-Za-z0-9_]))")
_PRINTF_BYTE_ESCAPE_RE = re.compile(r"\\(?:x[0-9a-fA-F]{2}|[0-7]{2,3}|u[0-9a-fA-F]{4})")
_ENV_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)

_DANGEROUS_ENV_VARS: frozenset[str] = frozenset({
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "PYTHONSTARTUP",
    "NODE_OPTIONS",
    "PERL5OPT",
    "RUBYOPT",
    "GIT_SSH_COMMAND",
    "GIT_PROXY_COMMAND",
    "GIT_EXEC_PATH",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
})

_NETWORK_BINARIES: frozenset[str] = frozenset({
    "curl",
    "wget",
    "fetch",
    "http",
    "https",
    "httpie",
    "xh",
    "ssh",
    "scp",
    "sftp",
    "rsync",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "telnet",
    "ftp",
    "lftp",
    "tftp",
    "dig",
    "nslookup",
    "host",
    "ping",
    "ping6",
    "traceroute",
    "traceroute6",
    "mtr",
    "whois",
    "nmap",
    "aws",
    "gcloud",
    "az",
    "gh",
    "hub",
    "sendmail",
    "mail",
    "mailx",
    "mutt",
    "tailscale",
    "ngrok",
    "cloudflared",
    "twine",
    "rclone",
    "s3cmd",
    "gsutil",
    "aria2c",
    "lynx",
    "w3m",
    "links",
    "smbclient",
    "rpcclient",
    "slogin",
    "rsh",
    "rcp",
    "rlogin",
})

_EVASION_BINARIES: frozenset[str] = frozenset({
    "base64",
    "base32",
    "base16",
    "xxd",
    "od",
    "hexdump",
    "hd",
    "strings",
    "openssl",
    "uuencode",
    "uudecode",
    "gzip",
    "gunzip",
    "zcat",
    "bzip2",
    "bunzip2",
    "bzcat",
    "xz",
    "unxz",
    "xzcat",
    "eval",
    "exec",
    "source",
    ".",
})

_SUBCOMMAND_NETWORK_TOOLS: Mapping[str, frozenset[str]] = {
    "git": frozenset({
        "push",
        "fetch",
        "pull",
        "clone",
        "ls-remote",
        "remote",
        "send-email",
        "request-pull",
        "submodule",
        "daemon",
        "http-backend",
        "upload-pack",
        "receive-pack",
    }),
    "npm": frozenset({"publish", "install", "add", "login", "logout", "whoami", "ping", "audit", "update", "upgrade", "dlx"}),
    "pnpm": frozenset({"publish", "install", "add", "login", "logout", "whoami", "ping", "audit", "update", "upgrade", "dlx"}),
    "yarn": frozenset({"publish", "install", "add", "login", "logout", "whoami", "audit", "upgrade", "dlx"}),
    "bun": frozenset({"publish", "install", "add", "update", "upgrade", "x"}),
    "pip": frozenset({"install", "download", "wheel", "search"}),
    "pip3": frozenset({"install", "download", "wheel", "search"}),
    "pipx": frozenset({"install", "run", "upgrade"}),
    "uv": frozenset({"pip", "install", "add", "sync", "publish", "tool"}),
    "poetry": frozenset({"install", "add", "publish", "update"}),
    "docker": frozenset({"push", "pull", "login", "logout", "search"}),
    "podman": frozenset({"push", "pull", "login", "logout", "search"}),
    "nerdctl": frozenset({"push", "pull", "login", "logout", "search"}),
    "cargo": frozenset({"publish", "login", "install", "yank"}),
    "gem": frozenset({"push", "install"}),
    "brew": frozenset({"install", "upgrade", "update", "fetch"}),
    "apt": frozenset({"install", "update", "upgrade"}),
    "apt-get": frozenset({"install", "update", "upgrade"}),
    "yum": frozenset({"install", "update", "upgrade"}),
    "dnf": frozenset({"install", "update", "upgrade"}),
    "apk": frozenset({"add", "update", "upgrade"}),
}

_SHELL_EXECUTABLES: frozenset[str] = frozenset({
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "ash",
    "csh",
    "tcsh",
    "fish",
})

_WRAPPER_EXECUTABLES: frozenset[str] = frozenset({
    "env",
    "command",
    "builtin",
    "nohup",
    "nice",
    "sudo",
    "doas",
    "timeout",
    "stdbuf",
    "ionice",
    "chrt",
    "setsid",
    "time",
    "xargs",
})

_SHELL_KEYWORDS: frozenset[str] = frozenset({
    "if",
    "then",
    "else",
    "elif",
    "fi",
    "do",
    "done",
    "while",
    "until",
    "for",
    "in",
    "case",
    "esac",
    "!",
    "{",
    "}",
})

_PYTHON_EXE_RE = re.compile(r"^(?:python(?:\d+(?:\.\d+)*)?|pypy3?)$", re.IGNORECASE)
_OTHER_INTERPRETERS: frozenset[str] = frozenset({
    "node",
    "nodejs",
    "deno",
    "bun",
    "perl",
    "ruby",
    "php",
    "lua",
    "awk",
    "gawk",
    "mawk",
    "osascript",
})

_PYTHON_BLOCKED_NETWORK_MODS: frozenset[str] = frozenset({
    "pip",
    "http",
    "http.server",
    "http.client",
    "urllib",
    "urllib.request",
    "webbrowser",
    "ftplib",
    "smtplib",
    "smtpd",
    "xmlrpc",
    "telnetlib",
    "socket",
})
_PYTHON_BLOCKED_EVASION_MODS: frozenset[str] = frozenset({
    "base64",
    "gzip",
    "bz2",
    "lzma",
    "uu",
    "quopri",
    "binascii",
})

_INTERPRETER_NETWORK_RE = re.compile(
    r"(?:"
    r"\burllib\b|\bhttp\.client\b|\bhttp\.server\b|\bhttplib\b|\bhttp_client\b"
    r"|\bsocket\b|\brequests\b|\bhttpx\b|\baiohttp\b|\bparamiko\b|\bwebsocket\b"
    r"|\bftplib\b|\bsmtplib\b|\bimaplib\b|\bpoplib\b|\bxmlrpc\b|\btelnetlib\b|\bwebbrowser\b"
    r"|\bfetch\s*\("
    r"|require\s*\(\s*['\"](?:node:)?(?:https?|net|dns|dgram|tls|undici|axios|got)['\"]"
    r"|\bimport\s+[^;\n]*(?:node:)?(?:https?|net|dns|dgram|tls|undici|axios|got)\b"
    r"|\bnet\.(?:connect|createConnection)\b"
    r"|\bnet/http\b"
    r"|\bdns\.(?:lookup|resolve)\b"
    r"|\bhttps?\.(?:get|request)\b"
    r"|\baxios\b|\bundici\b|\bXMLHttpRequest\b|\bWebSocket\b"
    r"|/inet/(?:tcp|udp)"
    r"|IO::Socket|Net::HTTP|LWP::|open-uri"
    r"|-M(?:Socket|IO::Socket|LWP|HTTP|Net::)"
    r"|-r(?:socket|net/http|open-uri|resolv)"
    r"|\bcurl_init\b|\bfsockopen\b|\bfile_get_contents\b"
    r")",
    re.IGNORECASE,
)

_INTERPRETER_EVASION_RE = re.compile(
    r"(?:"
    r"\bsubprocess\b|\bos\.system\b|\bos\.popen\b|\bos\.exec[lv]p?e?\b|\bos\.spawn[lv]p?e?\b"
    r"|\bpty\.spawn\b|\b(?:node:)?child_process\b|\bexecSync\b|\bspawnSync\b"
    r"|\bb64encode\b|\bb64decode\b|\bbase64\b|\bbase32\b|\bbinascii\b"
    r"|\bcodecs\.(?:encode|decode)\b|\bzlib\b"
    r"|\beval\s*\(|\bexec\s*\(|\b__import__\b|\bimportlib\b|\bcompile\s*\("
    r"|\bbytes\.fromhex\b|\bBuffer\.from\b|\batob\s*\(|\bbtoa\s*\("
    r"|\bsystem\s*\(|\bshell_exec\b|\bpassthru\b|\bproc_open\b"
    r"|-r(?:base64|open3)"
    r"|\bchr\s*\(|String\.fromCharCode|\\x[0-9a-fA-F]{2}|\\u00[0-9a-fA-F]{2}"
    r")",
    re.IGNORECASE,
)

# Data URI regex: strictly `data:image/<subtype>;base64,<payload>`.
_DATA_IMAGE_URI_RE = re.compile(
    r"^data:(image/[a-z0-9.+-]+);base64,([\s\S]*)$",
    re.IGNORECASE,
)
_BLOCKED_IMAGE_MIMES: frozenset[str] = frozenset({
    "image/svg+xml",
    "image/svg",
})

# Characters requiring backslash escaping inside POSIX/bash double-quoted strings.
_DOUBLE_QUOTE_ESCAPE_CHARS: frozenset[str] = frozenset({'\\', '"', '`', '$', '!'})

_MAX_SHELL_RECURSION_DEPTH = 8
_MAX_JSON_WALK_DEPTH = 64


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class ToolRestoreError(CoreGatewayError):
    """Base error for tool-call masking, restoration, and multimodal protocol failures."""


class ToolProtocolError(ToolRestoreError):
    """Raised fail-closed on blocked image URLs, invalid base64, or stream buffer overflow."""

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
    if not isinstance(name, str):
        return ""
    return name.strip().lower()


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
    if not server or not tool_leaf:
        return None
    return server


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
        norm_local = frozenset(_normalize_tool_name(t) for t in self.local_full_tools if _normalize_tool_name(t))
        norm_shell = frozenset(_normalize_tool_name(t) for t in self.shell_tools if _normalize_tool_name(t))
        norm_denied = frozenset(_normalize_tool_name(t) for t in self.denied_network_tools if _normalize_tool_name(t))
        norm_extra_full = frozenset(_normalize_tool_name(t) for t in self.extra_full_tools if _normalize_tool_name(t))
        norm_extra_denied = frozenset(_normalize_tool_name(t) for t in self.extra_denied_tools if _normalize_tool_name(t))
        if not isinstance(self.tool_aliases, Mapping):
            raise ContractValidationError("tool_aliases must be a mapping.")
        norm_aliases = {
            _normalize_tool_name(k): _normalize_tool_name(v)
            for k, v in self.tool_aliases.items()
            if _normalize_tool_name(k) and _normalize_tool_name(v)
        }
        norm_prov = _normalize_provenance_map(self.mcp_provenance)

        object.__setattr__(self, "local_full_tools", norm_local)
        object.__setattr__(self, "shell_tools", norm_shell)
        object.__setattr__(self, "denied_network_tools", norm_denied)
        object.__setattr__(self, "extra_full_tools", norm_extra_full)
        object.__setattr__(self, "extra_denied_tools", norm_extra_denied)
        object.__setattr__(self, "tool_aliases", norm_aliases)
        object.__setattr__(self, "mcp_provenance", norm_prov)


@dataclass(frozen=True)
class ShellInspectionResult:
    """Result of shell egress and evasion inspection."""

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


# ---------------------------------------------------------------------------
# Shell Egress & Evasion Inspection (`inspect_shell_command_for_egress`)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _ShellWord:
    raw: str
    unquoted: str
    has_cmd_sub: bool = False
    starts_with_var: bool = False


@dataclass(frozen=True)
class _ShellSegment:
    words: tuple[_ShellWord, ...]
    is_piped_rhs: bool = False
    has_here_input: bool = False


def _neutralize_placeholders_for_shell_scan(command: str) -> str:
    """Replace typed/generic `<<...>>` placeholders with inert tokens so `<<`/`>>` don't confuse lexing."""
    step1 = TYPED_TOKEN_RE.sub("__TOOL_PLACEHOLDER__", command)
    return _GENERIC_PLACEHOLDER_RE.sub("__TOOL_PLACEHOLDER__", step1)


def _extract_balanced_dollar_paren(
    text: str,
    start_idx: int,
    *,
    _depth: int = 0,
) -> tuple[str, int] | None:
    """Given `start_idx` pointing at `$` of `$(`, return `(inner_text, end_idx)` or `None` if unclosed."""
    if _depth > 16:
        return None
    n = len(text)
    if start_idx + 1 >= n or text[start_idx : start_idx + 2] != "$(":
        return None
    i = start_idx + 2
    paren_depth = 1
    in_single = False
    in_double = False
    escaped = False
    while i < n:
        ch = text[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            elif ch == "$" and i + 1 < n and text[i + 1] == "(":
                nested = _extract_balanced_dollar_paren(text, i, _depth=_depth + 1)
                if nested is None:
                    return None
                _, i = nested
                continue
            i += 1
            continue
        if ch == "\\":
            escaped = True
        elif ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "$" and i + 1 < n and text[i + 1] == "(":
            nested = _extract_balanced_dollar_paren(text, i, _depth=_depth + 1)
            if nested is None:
                return None
            _, i = nested
            continue
        elif ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth -= 1
            if paren_depth == 0:
                return text[start_idx + 2 : i], i + 1
        i += 1
    return None


def _extract_backtick(text: str, start_idx: int) -> tuple[str, int] | None:
    """Given `start_idx` pointing at `` ` ``, return `(inner_text, end_idx)` or `None` if unclosed."""
    n = len(text)
    if start_idx >= n or text[start_idx] != "`":
        return None
    i = start_idx + 1
    buf: list[str] = []
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n and text[i + 1] in ("$", "`", "\\"):
            buf.append(text[i + 1])
            i += 2
            continue
        if ch == "`":
            return "".join(buf), i + 1
        buf.append(ch)
        i += 1
    return None


def _parse_shell_segments(
    command: str,
) -> tuple[list[_ShellSegment], list[str]] | None:
    """Parse shell command into simple-command segments and extracted subshells/substitutions.

    Returns `None` on unclosed quotes/substitutions (fail closed).
    """
    n = len(command)
    i = 0
    segments: list[_ShellSegment] = []
    subcommands: list[str] = []

    cur_words: list[_ShellWord] = []
    cur_raw: list[str] = []
    cur_unq: list[str] = []
    cur_has_cmd_sub = False
    cur_starts_var = False
    in_word = False
    cur_piped_rhs = False
    cur_here_input = False

    def _flush_word() -> None:
        nonlocal cur_raw, cur_unq, cur_has_cmd_sub, cur_starts_var, in_word
        if in_word:
            cur_words.append(
                _ShellWord(
                    raw="".join(cur_raw),
                    unquoted="".join(cur_unq),
                    has_cmd_sub=cur_has_cmd_sub,
                    starts_with_var=cur_starts_var,
                )
            )
            cur_raw = []
            cur_unq = []
            cur_has_cmd_sub = False
            cur_starts_var = False
            in_word = False

    def _flush_segment(*, next_piped_rhs: bool = False) -> None:
        nonlocal cur_words, cur_piped_rhs, cur_here_input
        _flush_word()
        if cur_words:
            segments.append(
                _ShellSegment(
                    words=tuple(cur_words),
                    is_piped_rhs=cur_piped_rhs,
                    has_here_input=cur_here_input,
                )
            )
            cur_words = []
        cur_piped_rhs = next_piped_rhs
        cur_here_input = False

    while i < n:
        ch = command[i]

        # Whitespace terminates current word (newlines terminate segment too).
        if ch in (" ", "\t", "\r"):
            _flush_word()
            i += 1
            continue
        if ch == "\n":
            _flush_segment(next_piped_rhs=False)
            i += 1
            continue

        # Comments outside words/quotes run to end of line.
        if ch == "#" and not in_word:
            nl = command.find("\n", i)
            if nl == -1:
                break
            i = nl + 1
            _flush_segment(next_piped_rhs=False)
            continue

        # Process substitution `<(...)` / `>(...)`.
        if ch in ("<", ">") and i + 1 < n and command[i + 1] == "(":
            extracted = _extract_balanced_dollar_paren("$" + command[i + 1 :], 0)
            if extracted is None:
                return None
            inner, consumed = extracted
            subcommands.append(inner)
            _flush_word()
            i += consumed  # consumed includes leading `$`, matches `<(` offset!
            continue

        # Here-string `<<<` / here-doc `<<`.
        if ch == "<" and i + 1 < n and command[i + 1] == "<":
            _flush_word()
            cur_here_input = True
            i += 3 if (i + 2 < n and command[i + 2] == "<") else 2
            continue

        # Command separators: `;`, `|`, `||`, `&&`, `&`, `(`, `)`.
        if ch == ";":
            _flush_segment(next_piped_rhs=False)
            i += 1
            continue
        if ch == "|":
            if i + 1 < n and command[i + 1] == "|":
                _flush_segment(next_piped_rhs=False)
                i += 2
            else:
                _flush_segment(next_piped_rhs=True)
                i += 1
            continue
        if ch == "&":
            if i + 1 < n and command[i + 1] == "&":
                _flush_segment(next_piped_rhs=False)
                i += 2
            else:
                _flush_segment(next_piped_rhs=False)
                i += 1
            continue
        if ch in ("(", ")"):
            _flush_segment(next_piped_rhs=False)
            i += 1
            continue

        # Redirections `<`, `>` (skip operator; target filename becomes a normal word).
        if ch in ("<", ">"):
            _flush_word()
            if i + 1 < n and command[i + 1] in (">", "&"):
                i += 2
            else:
                i += 1
            continue

        # Starting or continuing a word.
        if not in_word:
            in_word = True
            if ch == "$":
                cur_starts_var = True

        # Single-quoted fragment.
        if ch == "'":
            end_q = command.find("'", i + 1)
            if end_q == -1:
                return None
            inner = command[i + 1 : end_q]
            cur_raw.append(command[i : end_q + 1])
            cur_unq.append(inner)
            i = end_q + 1
            continue

        # Double-quoted fragment.
        if ch == '"':
            j = i + 1
            closed = False
            cur_raw.append('"')
            while j < n:
                dc = command[j]
                if dc == "\\" and j + 1 < n:
                    nxt = command[j + 1]
                    cur_raw.append(command[j : j + 2])
                    if nxt in ('"', "\\", "$", "`"):
                        cur_unq.append(nxt)
                    elif nxt == "\n":
                        pass
                    else:
                        cur_unq.append("\\" + nxt)
                    j += 2
                    continue
                if dc == '"':
                    cur_raw.append('"')
                    j += 1
                    closed = True
                    break
                if dc == "$" and j + 1 < n and command[j + 1] == "(":
                    extracted = _extract_balanced_dollar_paren(command, j)
                    if extracted is None:
                        return None
                    inner, end_sub = extracted
                    subcommands.append(inner)
                    cur_raw.append(command[j:end_sub])
                    cur_unq.append("__CMD_SUB__")
                    cur_has_cmd_sub = True
                    j = end_sub
                    continue
                if dc == "`":
                    extracted = _extract_backtick(command, j)
                    if extracted is None:
                        return None
                    inner, end_sub = extracted
                    subcommands.append(inner)
                    cur_raw.append(command[j:end_sub])
                    cur_unq.append("__CMD_SUB__")
                    cur_has_cmd_sub = True
                    j = end_sub
                    continue
                cur_raw.append(dc)
                cur_unq.append(dc)
                j += 1
            if not closed:
                return None
            i = j
            continue

        # Unquoted backslash escape.
        if ch == "\\":
            if i + 1 < n:
                nxt = command[i + 1]
                cur_raw.append(command[i : i + 2])
                if nxt != "\n":
                    cur_unq.append(nxt)
                i += 2
            else:
                return None
            continue

        # Unquoted `$(...)` command substitution or `$((...))` arithmetic.
        if ch == "$" and i + 1 < n and command[i + 1] == "(":
            extracted = _extract_balanced_dollar_paren(command, i)
            if extracted is None:
                return None
            inner, end_sub = extracted
            subcommands.append(inner)
            cur_raw.append(command[i:end_sub])
            cur_unq.append("__CMD_SUB__")
            cur_has_cmd_sub = True
            i = end_sub
            continue

        # Unquoted backtick substitution.
        if ch == "`":
            extracted = _extract_backtick(command, i)
            if extracted is None:
                return None
            inner, end_sub = extracted
            subcommands.append(inner)
            cur_raw.append(command[i:end_sub])
            cur_unq.append("__CMD_SUB__")
            cur_has_cmd_sub = True
            i = end_sub
            continue

        cur_raw.append(ch)
        cur_unq.append(ch)
        i += 1

    _flush_segment(next_piped_rhs=False)
    return segments, subcommands


def _skip_wrapper_args(exe: str, args: Sequence[_ShellWord]) -> tuple[int, ShellInspectionResult | None]:
    """Advance past wrapper flags (`env`, `xargs`, `sudo`, `timeout`, etc.) to the wrapped command."""
    idx = 0
    total = len(args)

    if exe == "env":
        while idx < total:
            w = args[idx].unquoted
            if w == "--":
                idx += 1
                break
            if w in ("-u", "-C", "--chdir", "--unset"):
                idx += 2
                continue
            if w in ("-S", "--split-string") and idx + 1 < total:
                sub_res = _inspect_shell_recursive(args[idx + 1].unquoted, depth=1)
                if not sub_res.safe:
                    return idx, sub_res
                idx += 2
                continue
            if w.startswith("-") and w != "-":
                idx += 1
                continue
            m = _ENV_ASSIGN_RE.match(w)
            if m:
                if m.group(1).upper() in _DANGEROUS_ENV_VARS:
                    return idx, ShellInspectionResult(
                        safe=False,
                        reason="kept_masked_shell_evasion_guard",
                        matched_rule=f"dangerous_env:{m.group(1).upper()}",
                    )
                idx += 1
                continue
            break
        return idx, None

    if exe in ("command", "builtin", "nohup", "time", "setsid"):
        while idx < total:
            w = args[idx].unquoted
            if w == "--":
                idx += 1
                break
            if w.startswith("-") and w != "-":
                idx += 1
                continue
            break
        return idx, None

    if exe in ("nice", "sudo", "doas", "timeout", "stdbuf", "ionice", "chrt"):
        # Flags taking a separate argument value.
        val_flags = {
            "-n", "-u", "-g", "-C", "-h", "-p", "-k", "-s", "-i", "-o", "-e", "-c",
        }
        while idx < total:
            w = args[idx].unquoted
            if w == "--":
                idx += 1
                break
            if w in val_flags and idx + 1 < total:
                idx += 2
                continue
            if w.startswith("-") and w != "-":
                idx += 1
                continue
            if exe == "timeout" and re.fullmatch(r"\d+(?:\.\d+)?[smhd]?", w):
                idx += 1
                continue
            break
        return idx, None

    if exe == "xargs":
        val_flags = {"-I", "-i", "-L", "-l", "-n", "-P", "-s", "-d", "-E", "-e", "-a", "-J", "-R"}
        while idx < total:
            w = args[idx].unquoted
            if w == "--":
                idx += 1
                break
            if w in val_flags and idx + 1 < total:
                idx += 2
                continue
            if w.startswith("-") and w != "-":
                idx += 1
                continue
            break
        return idx, None

    return 0, None


def _inspect_git_args(args: Sequence[_ShellWord]) -> ShellInspectionResult | None:
    """Inspect `git` arguments, skipping global flags and blocking network subcommands/config hooks."""
    idx = 0
    total = len(args)
    val_flags = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"}
    while idx < total:
        w = args[idx].unquoted
        if w == "-c" and idx + 1 < total:
            cfg = args[idx + 1].unquoted.lower()
            if any(
                key in cfg
                for key in ("sshcommand", "proxy", "credential", "fsmonitor", "alias.", "core.pager", "core.editor")
            ):
                return ShellInspectionResult(
                    safe=False,
                    reason="kept_masked_shell_evasion_guard",
                    matched_rule="git_config_override",
                )
            idx += 2
            continue
        if w in val_flags and idx + 1 < total:
            idx += 2
            continue
        if w.startswith("-"):
            idx += 1
            continue
        sub = w.lower()
        if sub in _SUBCOMMAND_NETWORK_TOOLS["git"]:
            return ShellInspectionResult(
                safe=False,
                reason="kept_masked_network_guard",
                matched_rule=f"git_{sub}",
            )
        break
    return None


def _inspect_interpreter_segment(
    exe: str,
    args: Sequence[_ShellWord],
    *,
    is_piped_rhs: bool,
    has_here_input: bool,
) -> ShellInspectionResult | None:
    """Inspect inline interpreter invocations for network, socket, exec, or encoding evasion."""
    is_python = bool(_PYTHON_EXE_RE.fullmatch(exe))
    arg_texts = [w.unquoted for w in args]

    # Check `python -m <module>` explicitly.
    if is_python:
        for i, tok in enumerate(arg_texts):
            if tok == "-m" and i + 1 < len(arg_texts):
                mod = arg_texts[i + 1].strip().lower()
                mod_root = mod.split(".", 1)[0]
                if mod in _PYTHON_BLOCKED_NETWORK_MODS or mod_root in _PYTHON_BLOCKED_NETWORK_MODS:
                    return ShellInspectionResult(
                        safe=False,
                        reason="kept_masked_network_guard",
                        matched_rule=f"python_module:{mod}",
                    )
                if mod in _PYTHON_BLOCKED_EVASION_MODS or mod_root in _PYTHON_BLOCKED_EVASION_MODS:
                    return ShellInspectionResult(
                        safe=False,
                        reason="kept_masked_shell_evasion_guard",
                        matched_rule=f"python_module:{mod}",
                    )

    # Check inline code execution flags (`-c`, `-e`, `-r`, `--eval`, `-E`) and script-arg tools (`awk`, `osascript`).
    inline_flags = {"-c", "-e", "-r", "--eval", "-E", "-p"}
    has_inline_code = exe in ("awk", "gawk", "mawk", "osascript") or any(
        tok in inline_flags or tok.startswith("--eval=") for tok in arg_texts
    )

    if has_inline_code:
        joined = "\n".join(arg_texts)
        if _INTERPRETER_NETWORK_RE.search(joined):
            return ShellInspectionResult(
                safe=False,
                reason="kept_masked_network_guard",
                matched_rule=f"interpreter_network:{exe}",
            )
        if _INTERPRETER_EVASION_RE.search(joined):
            return ShellInspectionResult(
                safe=False,
                reason="kept_masked_shell_evasion_guard",
                matched_rule=f"interpreter_evasion:{exe}",
            )
        # awk piped shell commands (`print | "cmd"`).
        if exe in ("awk", "gawk", "mawk") and re.search(r'\|\s*"|\|\s*&', joined):
            return ShellInspectionResult(
                safe=False,
                reason="kept_masked_shell_evasion_guard",
                matched_rule=f"awk_pipe_exec:{exe}",
            )

    # Piped/here-string script execution into an interpreter without a file path hides arbitrary code.
    if (is_piped_rhs or has_here_input) and exe not in ("awk", "gawk", "mawk"):
        non_flag_args = [t for t in arg_texts if not t.startswith("-") or t == "-"]
        if not non_flag_args or non_flag_args[0] == "-":
            return ShellInspectionResult(
                safe=False,
                reason="kept_masked_shell_evasion_guard",
                matched_rule=f"piped_interpreter:{exe}",
            )

    return None


def _inspect_segment(segment: _ShellSegment, *, depth: int) -> ShellInspectionResult:
    words = list(segment.words)
    idx = 0
    total = len(words)

    while idx < total:
        w = words[idx]
        # Skip leading shell keywords.
        if w.unquoted in _SHELL_KEYWORDS:
            idx += 1
            continue

        # Leading environment variable assignments (`FOO=bar cmd ...`).
        env_m = _ENV_ASSIGN_RE.match(w.unquoted)
        if env_m and not w.has_cmd_sub:
            if env_m.group(1).upper() in _DANGEROUS_ENV_VARS:
                return ShellInspectionResult(
                    safe=False,
                    reason="kept_masked_shell_evasion_guard",
                    matched_rule=f"dangerous_env:{env_m.group(1).upper()}",
                )
            idx += 1
            continue

        # Command-position dynamic variable or command substitution (`$cmd`, `$(...)`).
        if w.has_cmd_sub or w.starts_with_var:
            return ShellInspectionResult(
                safe=False,
                reason="kept_masked_shell_evasion_guard",
                matched_rule="dynamic_command_expansion",
            )

        exe = posixpath.basename(w.unquoted).lower()
        rest = words[idx + 1 :]

        # Unwrap wrapper utilities (`env`, `command`, `xargs`, `sudo`, `timeout`, etc.).
        if exe in _WRAPPER_EXECUTABLES:
            skip_n, wrapper_err = _skip_wrapper_args(exe, rest)
            if wrapper_err is not None:
                return wrapper_err
            idx = idx + 1 + skip_n
            continue

        # Standalone network binaries.
        if exe in _NETWORK_BINARIES:
            return ShellInspectionResult(
                safe=False,
                reason="kept_masked_network_guard",
                matched_rule=f"network_binary:{exe}",
            )

        # Standalone byte-dump, encoding, compression, or indirection evasion binaries.
        if exe in _EVASION_BINARIES:
            return ShellInspectionResult(
                safe=False,
                reason="kept_masked_shell_evasion_guard",
                matched_rule=f"evasion_binary:{exe}",
            )

        # Subcommand-gated network tools (`git push`, `npm publish`, `pip install`, `docker push`, etc.).
        if exe == "git":
            git_err = _inspect_git_args(rest)
            if git_err is not None:
                return git_err
            return ShellInspectionResult(safe=True, reason="safe_local_command")

        if exe in _SUBCOMMAND_NETWORK_TOOLS:
            blocked_subs = _SUBCOMMAND_NETWORK_TOOLS[exe]
            for arg_w in rest:
                u = arg_w.unquoted.lower()
                if u.startswith("-"):
                    continue
                if u in blocked_subs:
                    return ShellInspectionResult(
                        safe=False,
                        reason="kept_masked_network_guard",
                        matched_rule=f"{exe}_{u}",
                    )
                break
            # Still inspect `bun`/`deno` if used as an inline JS interpreter below.
            if exe not in _OTHER_INTERPRETERS:
                return ShellInspectionResult(safe=True, reason="safe_local_command")

        # Nested shell invocation (`sh -c ...`, `bash -lc ...`, or `echo ... | sh`).
        if exe in _SHELL_EXECUTABLES:
            c_idx = None
            for r_i, rw in enumerate(rest):
                u = rw.unquoted
                if u == "-c" or (u.startswith("-") and not u.startswith("--") and "c" in u[1:]):
                    c_idx = r_i
                    break
            if c_idx is not None:
                if c_idx + 1 >= len(rest):
                    return ShellInspectionResult(
                        safe=False,
                        reason="kept_masked_shell_evasion_guard",
                        matched_rule="shell_c_missing_script",
                    )
                return _inspect_shell_recursive(rest[c_idx + 1].unquoted, depth=depth + 1)
            if segment.is_piped_rhs or segment.has_here_input:
                return ShellInspectionResult(
                    safe=False,
                    reason="kept_masked_shell_evasion_guard",
                    matched_rule=f"piped_shell_exec:{exe}",
                )
            return ShellInspectionResult(safe=True, reason="safe_local_command")

        # `find ... -exec <subcmd> ;` inspection.
        if exe == "find":
            for r_i, rw in enumerate(rest):
                if rw.unquoted in ("-exec", "-execdir", "-ok", "-okdir"):
                    sub_words: list[_ShellWord] = []
                    for sw in rest[r_i + 1 :]:
                        if sw.unquoted in (";", "+"):
                            break
                        sub_words.append(sw)
                    if sub_words:
                        sub_res = _inspect_segment(_ShellSegment(words=tuple(sub_words)), depth=depth + 1)
                        if not sub_res.safe:
                            return sub_res
            return ShellInspectionResult(safe=True, reason="safe_local_command")

        # `printf` hex/octal byte-escape obfuscation.
        if exe == "printf":
            for rw in rest:
                if _PRINTF_BYTE_ESCAPE_RE.search(rw.unquoted):
                    return ShellInspectionResult(
                        safe=False,
                        reason="kept_masked_shell_evasion_guard",
                        matched_rule="printf_byte_escape",
                    )
            return ShellInspectionResult(safe=True, reason="safe_local_command")

        # Inline interpreters (`python`, `python3`, `node`, `perl`, `ruby`, `php`, `awk`, etc.).
        if _PYTHON_EXE_RE.fullmatch(exe) or exe in _OTHER_INTERPRETERS:
            interp_err = _inspect_interpreter_segment(
                exe,
                rest,
                is_piped_rhs=segment.is_piped_rhs,
                has_here_input=segment.has_here_input,
            )
            if interp_err is not None:
                return interp_err
            return ShellInspectionResult(safe=True, reason="safe_local_command")

        # Non-blocked local command.
        return ShellInspectionResult(safe=True, reason="safe_local_command")

    return ShellInspectionResult(safe=True, reason="safe_local_command")


def _inspect_shell_recursive(command: str, *, depth: int) -> ShellInspectionResult:
    if depth > _MAX_SHELL_RECURSION_DEPTH:
        return ShellInspectionResult(
            safe=False,
            reason="kept_masked_shell_evasion_guard",
            matched_rule="shell_nesting_depth_exceeded",
        )
    if not isinstance(command, str) or not command.strip():
        return ShellInspectionResult(
            safe=False,
            reason="kept_masked_shell_evasion_guard",
            matched_rule="empty_shell_command",
        )
    if "\x00" in command:
        return ShellInspectionResult(
            safe=False,
            reason="kept_masked_shell_evasion_guard",
            matched_rule="nul_byte",
        )

    # Check raw string for URLs, bash /dev/tcp sockets, ANSI-C hex/octal escapes, and $IFS evasion.
    if _URL_SCHEME_RE.search(command):
        return ShellInspectionResult(
            safe=False,
            reason="kept_masked_network_guard",
            matched_rule="url_scheme",
        )
    if _DEV_NET_SOCKET_RE.search(command):
        return ShellInspectionResult(
            safe=False,
            reason="kept_masked_network_guard",
            matched_rule="dev_socket",
        )
    if _ANSI_C_ESCAPE_RE.search(command):
        return ShellInspectionResult(
            safe=False,
            reason="kept_masked_shell_evasion_guard",
            matched_rule="ansi_c_escape",
        )
    if _IFS_VAR_RE.search(command):
        return ShellInspectionResult(
            safe=False,
            reason="kept_masked_shell_evasion_guard",
            matched_rule="ifs_evasion",
        )

    neutralized = _neutralize_placeholders_for_shell_scan(command)
    parsed = _parse_shell_segments(neutralized)
    if parsed is None:
        return ShellInspectionResult(
            safe=False,
            reason="kept_masked_shell_evasion_guard",
            matched_rule="malformed_shell_syntax",
        )
    segments, subcommands = parsed

    for sub in subcommands:
        sub_res = _inspect_shell_recursive(sub, depth=depth + 1)
        if not sub_res.safe:
            return sub_res

    for seg in segments:
        seg_res = _inspect_segment(seg, depth=depth)
        if not seg_res.safe:
            return seg_res

    return ShellInspectionResult(safe=True, reason="safe_local_command")


def inspect_shell_command_for_egress(command: str) -> ShellInspectionResult:
    """Inspect a shell command for network egress or encoding/indirection evasion.

    Returns ``ShellInspectionResult(safe=True, reason="safe_local_command")`` only
    when the command is safe for local execution without network egress or shell
    obfuscation/evasion patterns; fails closed otherwise.
    """
    return _inspect_shell_recursive(command, depth=0)


# ---------------------------------------------------------------------------
# Default-Deny Tool Sink Classifier (`classify_tool_sink`)
# ---------------------------------------------------------------------------


def _extract_shell_commands_from_arguments(
    arguments: Mapping[str, Any] | None,
) -> list[str] | None:
    """Extract command string(s) from shell-tool arguments; return None if missing/invalid."""
    if not isinstance(arguments, Mapping):
        return None
    commands: list[str] = []
    for k, v in arguments.items():
        if not isinstance(k, str):
            continue
        k_low = k.strip().lower()
        if k_low in _SHELL_COMMAND_KEYS:
            if not isinstance(v, str) or not v.strip():
                return None
            commands.append(v)
        elif k_low in _SHELL_ARGV_KEYS:
            if isinstance(v, list) and v and all(isinstance(item, str) for item in v):
                commands.append(" ".join(shlex.quote(item) for item in v))
            else:
                return None
    return commands if commands else None


def classify_tool_sink(
    tool_name: str,
    *,
    policy: ToolSinkPolicy | None = None,
    command: str | None = None,
    arguments: Mapping[str, Any] | None = None,
    tool_aliases: Mapping[str, str] | None = None,
    mcp_provenance: Mapping[str, frozenset[str]] | None = None,
) -> ToolSinkClassification:
    """Classify a tool call under default-deny sink rules.

    - Built-in network/web/browser tools -> ``"none"`` (``"kept_masked_network_guard"``).
    - MCP tools (``mcp__<server>__<tool>``) -> ``"none"`` by default; when
      ``mcp_provenance`` authorizes specific placeholders for ``<server>``,
      returns those tokens in ``allowed_placeholders`` while keeping all other
      placeholders masked.
    - Built-in local shell tools -> ``"full"`` ONLY if the inspected command(s)
      pass ``inspect_shell_command_for_egress``; otherwise ``"none"``.
    - Built-in local file/search/edit allowlist -> ``"full"``.
    - Any unknown tool -> ``"none"`` (``"kept_masked_unknown_tool"``).
    """
    eff_policy = policy or ToolSinkPolicy()
    raw_name = tool_name if isinstance(tool_name, str) else ""
    norm = _normalize_tool_name(raw_name)
    if not norm:
        return ToolSinkClassification(
            raw_tool_name=raw_name,
            canonical_tool_name="",
            sink_policy="none",
            reason="kept_masked_unknown_tool",
        )

    merged_aliases: dict[str, str] = dict(eff_policy.tool_aliases)
    if tool_aliases:
        for k, v in tool_aliases.items():
            nk, nv = _normalize_tool_name(k), _normalize_tool_name(v)
            if nk and nv:
                merged_aliases[nk] = nv

    all_denied = eff_policy.denied_network_tools | eff_policy.extra_denied_tools
    # Block explicitly denied network tools BEFORE alias resolution so aliases cannot bypass deny.
    if norm in all_denied:
        return ToolSinkClassification(
            raw_tool_name=raw_name,
            canonical_tool_name=norm,
            sink_policy="none",
            reason="kept_masked_network_guard",
            matched_rule=f"denied_tool:{norm}",
        )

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
        return ToolSinkClassification(
            raw_tool_name=raw_name,
            canonical_tool_name=canonical,
            sink_policy="none",
            reason="kept_masked_network_guard",
            matched_rule=f"denied_tool:{canonical}",
        )

    # MCP tools (`mcp__<server>__<tool>`): default-deny with optional per-server provenance scoping.
    if canonical.startswith("mcp__"):
        mcp_server = _parse_mcp_server(canonical)
        eff_prov = (
            _normalize_provenance_map(mcp_provenance)
            if mcp_provenance is not None
            else eff_policy.mcp_provenance
        )
        if mcp_server and eff_prov:
            allowed = frozenset(
                tok for tok, servers in eff_prov.items() if mcp_server in servers
            )
            if allowed:
                return ToolSinkClassification(
                    raw_tool_name=raw_name,
                    canonical_tool_name=canonical,
                    sink_policy="none",
                    reason="mcp_provenance_scoped",
                    mcp_server=mcp_server,
                    allowed_placeholders=allowed,
                )
        return ToolSinkClassification(
            raw_tool_name=raw_name,
            canonical_tool_name=canonical,
            sink_policy="none",
            reason="kept_masked_mcp_provenance",
            mcp_server=mcp_server,
            allowed_placeholders=frozenset(),
        )

    # Shell tools: require explicit shell egress & evasion inspection (fail closed if missing).
    if canonical in eff_policy.shell_tools:
        cmds: list[str] = []
        if command is not None:
            if not isinstance(command, str) or not command.strip():
                return ToolSinkClassification(
                    raw_tool_name=raw_name,
                    canonical_tool_name=canonical,
                    sink_policy="none",
                    reason="kept_masked_shell_evasion_guard",
                    is_shell_tool=True,
                    matched_rule="empty_shell_command",
                )
            cmds.append(command)
        elif arguments is not None:
            extracted = _extract_shell_commands_from_arguments(arguments)
            if not extracted:
                return ToolSinkClassification(
                    raw_tool_name=raw_name,
                    canonical_tool_name=canonical,
                    sink_policy="none",
                    reason="kept_masked_shell_evasion_guard",
                    is_shell_tool=True,
                    matched_rule="missing_shell_command",
                )
            cmds.extend(extracted)
        else:
            return ToolSinkClassification(
                raw_tool_name=raw_name,
                canonical_tool_name=canonical,
                sink_policy="none",
                reason="kept_masked_shell_evasion_guard",
                is_shell_tool=True,
                matched_rule="uninspected_shell_command",
            )

        for cmd_str in cmds:
            insp = inspect_shell_command_for_egress(cmd_str)
            if not insp.safe:
                return ToolSinkClassification(
                    raw_tool_name=raw_name,
                    canonical_tool_name=canonical,
                    sink_policy="none",
                    reason=insp.reason,
                    is_shell_tool=True,
                    matched_rule=insp.matched_rule,
                )
        return ToolSinkClassification(
            raw_tool_name=raw_name,
            canonical_tool_name=canonical,
            sink_policy="full",
            reason="safe_local_command",
            is_shell_tool=True,
        )

    # Local allowlist tools.
    if canonical in (eff_policy.local_full_tools | eff_policy.extra_full_tools):
        return ToolSinkClassification(
            raw_tool_name=raw_name,
            canonical_tool_name=canonical,
            sink_policy="full",
            reason="local_allowlist",
        )

    # Default-deny for any unknown tool.
    return ToolSinkClassification(
        raw_tool_name=raw_name,
        canonical_tool_name=canonical,
        sink_policy="none",
        reason="kept_masked_unknown_tool",
    )


# ---------------------------------------------------------------------------
# Placeholder Span Location & Hard Safety Floor Protection
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _PlaceholderSpan:
    start: int
    end: int
    raw_token: str
    canonical_token: str
    real_value: str | None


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
        (
            k
            for k in extra_known_tokens
            if k and k not in vault_map and not _HARD_FLOOR_MARKER_RE.fullmatch(k)
        ),
        key=len,
        reverse=True,
    )
    all_literal_keys = vault_keys_sorted + extra_keys_sorted

    def _resolve_single_token(raw_tok: str) -> tuple[str, str | None]:
        # Hard Safety Floor markers MUST NEVER be resolved or restored.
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
        # Collect Hard Safety Floor spans so we strictly skip them.
        hard_bounds: list[tuple[int, int]] = [
            (m.start(), m.end()) for m in _HARD_FLOOR_MARKER_RE.finditer(text)
        ]

        def _overlaps_hard(s: int, e: int) -> bool:
            return any(hs < e and s < he for hs, he in hard_bounds)

        candidates: list[_PlaceholderSpan] = []
        n = len(text)

        # 1. Exact literal matches from session vault + provenance-known tokens (longest first).
        for key in all_literal_keys:
            if key not in text:
                continue
            needs_bounds = _needs_word_boundary(key)
            klen = len(key)
            pos = 0
            while True:
                idx = text.find(key, pos)
                if idx == -1:
                    break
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

        # 2. Pattern matches (TYPED_TOKEN_RE, generic <<...>>, and optional custom pattern).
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

        # Resolve overlaps: prefer spans with real resolution, then longer spans, then left-most.
        candidates.sort(
            key=lambda sp: (
                0 if sp.real_value is not None else 1,
                -(sp.end - sp.start),
                sp.start,
            )
        )
        accepted: list[_PlaceholderSpan] = []
        for cand in candidates:
            if any(a.start < cand.end and cand.start < a.end for a in accepted):
                continue
            accepted.append(cand)
        accepted.sort(key=lambda sp: sp.start)
        return accepted

    return _find_spans


# ---------------------------------------------------------------------------
# Stateful Shell-Quote Lexer (`_restore_shell_command_safe`)
# ---------------------------------------------------------------------------


def _escape_for_single_quotes(value: str) -> str:
    """Safely embed `value` inside an enclosing POSIX `'...'` single-quoted literal."""
    return value.replace("'", "'\"'\"'")


def _escape_for_double_quotes(value: str) -> str | None:
    """Safely embed `value` inside POSIX `\"...\"`; return `None` if control/newline chars appear."""
    for ch in value:
        if ord(ch) < 32 or ord(ch) == 127:
            return None
    out: list[str] = []
    for ch in value:
        if ch in _DOUBLE_QUOTE_ESCAPE_CHARS:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def _restore_shell_command_safe(
    command: str,
    spans: Sequence[_PlaceholderSpan],
    *,
    allowed_placeholders: frozenset[str] | None = None,
) -> tuple[str, int, int, bool]:
    """Restore placeholder spans inside a shell command with context-aware quoting/escaping.

    Returns ``(restored_command, restored_count, blocked_count, unsafe_context_hit)``.
    Guarantees that restored placeholder values remain strictly literal data and
    cannot break out of quotes or inject shell operators/substitutions.
    """
    if not spans:
        return command, 0, 0, False

    span_by_start: dict[int, _PlaceholderSpan] = {sp.start: sp for sp in spans}
    span_contexts: dict[int, str] = {}

    state: Literal["UNQUOTED", "SINGLE", "DOUBLE"] = "UNQUOTED"
    n = len(command)
    i = 0
    at_cmd_pos = True
    in_word = False
    word_has_eq = False
    # Track nesting inside `${...}` parameter expansion or comments -> UNSAFE.
    param_depth = 0
    in_comment = False
    unbalanced = False

    def _mark_spans_unsafe_in_range(start_pos: int, end_pos: int) -> None:
        for sp_item in spans:
            if start_pos <= sp_item.start < end_pos:
                span_contexts[sp_item.start] = "UNSAFE"

    while i < n:
        # Atomically process a known placeholder span without lexing its `<<` / `>>` characters.
        if i in span_by_start:
            sp = span_by_start[i]
            if in_comment or param_depth > 0:
                span_contexts[sp.start] = "UNSAFE"
            elif state == "UNQUOTED":
                # Reject command-position placeholders (unless RHS of env var `VAR=<<...>>`),
                # or placeholders immediately preceded by `$` or `\` in unquoted context.
                prev_ch = command[i - 1] if i > 0 else ""
                if (at_cmd_pos and not word_has_eq) or prev_ch in ("$", "\\"):
                    span_contexts[sp.start] = "UNSAFE"
                else:
                    span_contexts[sp.start] = "UNQUOTED"
                in_word = True
            elif state == "SINGLE":
                span_contexts[sp.start] = "SINGLE"
            else:
                prev_ch = command[i - 1] if i > 0 else ""
                if prev_ch == "$":
                    span_contexts[sp.start] = "UNSAFE"
                else:
                    span_contexts[sp.start] = "DOUBLE"
            i = sp.end
            continue

        ch = command[i]

        if in_comment:
            if ch == "\n":
                in_comment = False
                at_cmd_pos = True
                in_word = False
                word_has_eq = False
            i += 1
            continue

        if state == "SINGLE":
            if ch == "'":
                state = "UNQUOTED"
            i += 1
            continue

        if state == "DOUBLE":
            if ch == "\\":
                if i + 1 >= n:
                    unbalanced = True
                    break
                # If the backslash sits right before a placeholder, mark that placeholder UNSAFE.
                if (i + 1) in span_by_start:
                    sp = span_by_start[i + 1]
                    span_contexts[sp.start] = "UNSAFE"
                    i = sp.end
                    continue
                i += 2
                continue
            if ch == '"':
                state = "UNQUOTED"
                i += 1
                continue
            if ch == "$" and i + 1 < n and command[i + 1] == "(":
                extracted = _extract_balanced_dollar_paren(command, i)
                if extracted is None:
                    unbalanced = True
                    break
                _, end_sub = extracted
                _mark_spans_unsafe_in_range(i, end_sub)
                i = end_sub
                continue
            if ch == "`":
                extracted = _extract_backtick(command, i)
                if extracted is None:
                    unbalanced = True
                    break
                _, end_sub = extracted
                _mark_spans_unsafe_in_range(i, end_sub)
                i = end_sub
                continue
            if ch == "$" and i + 1 < n and command[i + 1] == "{":
                param_depth += 1
                i += 2
                continue
            if ch == "}" and param_depth > 0:
                param_depth -= 1
                i += 1
                continue
            i += 1
            continue

        # state == "UNQUOTED"
        if ch == "#" and not in_word:
            in_comment = True
            i += 1
            continue

        # ANSI-C quoting `$'...'`: mark any placeholders inside as UNSAFE.
        if ch == "$" and i + 1 < n and command[i + 1] == "'":
            j = i + 2
            closed = False
            while j < n:
                if j in span_by_start:
                    sp = span_by_start[j]
                    span_contexts[sp.start] = "UNSAFE"
                    j = sp.end
                    continue
                if command[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if command[j] == "'":
                    j += 1
                    closed = True
                    break
                j += 1
            if not closed:
                unbalanced = True
                break
            in_word = True
            i = j
            continue

        if ch == "\\":
            if i + 1 >= n:
                unbalanced = True
                break
            if (i + 1) in span_by_start:
                sp = span_by_start[i + 1]
                span_contexts[sp.start] = "UNSAFE"
                i = sp.end
                continue
            in_word = True
            i += 2
            continue

        if ch == "'":
            state = "SINGLE"
            in_word = True
            i += 1
            continue

        if ch == '"':
            state = "DOUBLE"
            in_word = True
            i += 1
            continue

        if ch == "$" and i + 1 < n and command[i + 1] == "(":
            extracted = _extract_balanced_dollar_paren(command, i)
            if extracted is None:
                unbalanced = True
                break
            _, end_sub = extracted
            _mark_spans_unsafe_in_range(i, end_sub)
            in_word = True
            i = end_sub
            continue

        if ch == "`":
            extracted = _extract_backtick(command, i)
            if extracted is None:
                unbalanced = True
                break
            _, end_sub = extracted
            _mark_spans_unsafe_in_range(i, end_sub)
            in_word = True
            i = end_sub
            continue

        if ch == "$" and i + 1 < n and command[i + 1] == "{":
            param_depth += 1
            in_word = True
            i += 2
            continue

        if ch == "}" and param_depth > 0:
            param_depth -= 1
            i += 1
            continue

        if ch in (" ", "\t", "\r"):
            if in_word:
                if at_cmd_pos and not word_has_eq:
                    at_cmd_pos = False
                in_word = False
                word_has_eq = False
            i += 1
            continue

        if ch in (";", "|", "&", "\n", "(", ")"):
            at_cmd_pos = True
            in_word = False
            word_has_eq = False
            i += 1
            continue

        if ch == "=" and in_word:
            word_has_eq = True
        in_word = True
        i += 1

    # Fail closed if quotes or subshell/parameter expansions were left unclosed!
    if unbalanced or state != "UNQUOTED" or param_depth != 0:
        resolvable = sum(1 for sp in spans if sp.real_value is not None)
        return command, 0, resolvable or len(spans), True

    out: list[str] = []
    pos = 0
    restored = 0
    blocked = 0
    unsafe_hit = False

    for sp in spans:
        out.append(command[pos : sp.start])
        pos = sp.end

        if sp.real_value is None:
            out.append(sp.raw_token)
            continue

        if allowed_placeholders is not None:
            if sp.raw_token not in allowed_placeholders and sp.canonical_token not in allowed_placeholders:
                out.append(sp.raw_token)
                blocked += 1
                continue

        # Never restore values containing NUL bytes into shell commands.
        if "\x00" in sp.real_value:
            out.append(sp.raw_token)
            blocked += 1
            unsafe_hit = True
            continue

        ctx = span_contexts.get(sp.start, "UNSAFE")
        if ctx == "UNQUOTED":
            out.append(shlex.quote(sp.real_value))
            restored += 1
        elif ctx == "SINGLE":
            out.append(_escape_for_single_quotes(sp.real_value))
            restored += 1
        elif ctx == "DOUBLE":
            escaped = _escape_for_double_quotes(sp.real_value)
            if escaped is None:
                out.append(sp.raw_token)
                blocked += 1
                unsafe_hit = True
            else:
                out.append(escaped)
                restored += 1
        else:
            out.append(sp.raw_token)
            blocked += 1
            unsafe_hit = True

    out.append(command[pos:])
    return "".join(out), restored, blocked, unsafe_hit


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

    # If we located explicit spans (typed tokens, vault masks, custom pattern), apply single-pass.
    if spans:
        out: list[str] = []
        pos = 0
        restored = 0
        blocked = 0
        for sp in spans:
            out.append(text[pos : sp.start])
            pos = sp.end
            if sp.real_value is None:
                out.append(sp.raw_token)
                continue
            if allowed_placeholders is not None:
                if (
                    sp.raw_token not in allowed_placeholders
                    and sp.canonical_token not in allowed_placeholders
                ):
                    out.append(sp.raw_token)
                    blocked += 1
                    continue
            out.append(sp.real_value)
            restored += 1
        out.append(text[pos:])
        return "".join(out), restored, blocked

    # Fallback when custom `rehydrate_fn` restores custom non-`<<...>>` surrogates (no session vault,
    # no MCP provenance restriction). Still split strictly around Hard Safety Floor markers!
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
            # Keep Hard Safety Floor marker 100% verbatim.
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
        return 0
    if isinstance(obj, str):
        return sum(1 for sp in find_spans(obj) if sp.real_value is not None or TYPED_TOKEN_RE.fullmatch(sp.raw_token))
    if isinstance(obj, list):
        return sum(_count_placeholders_in_obj(item, find_spans, depth=depth + 1) for item in obj)
    if isinstance(obj, dict):
        return sum(_count_placeholders_in_obj(v, find_spans, depth=depth + 1) for v in obj.values())
    return 0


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
    """Safely classify and syntax-aware restore reversible placeholders in tool-call arguments.

    - Strictly parses JSON strings before any restoration; fails closed on invalid
      or non-container JSON (``decision="kept_masked_invalid_json"``).
    - Applies default-deny sink classification, shell egress/evasion inspection,
      MCP per-server provenance scoping, Hard Safety Floor protection, and
      context-aware shell quote escaping.
    - Re-serializes restored arguments via ``json.dumps(..., ensure_ascii=False)``
      so quotes, backslashes, and newlines inside restored values never break JSON.
    """
    raw_tool_name = tool_name if isinstance(tool_name, str) else ""

    # 1. Parse / validate JSON container fail-closed BEFORE any restoration.
    parsed_obj: dict[str, Any] | list[Any]
    raw_input_str: str
    if isinstance(arguments, str):
        raw_input_str = arguments
        try:
            loaded = _parse_strict_json(arguments)
        except (ValueError, TypeError, RecursionError):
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
                restored_arguments_json=raw_input_str,
                restored_input_dict=None,
                mcp_server=cls_preview.mcp_server,
                matched_rule="invalid_json",
            )
        if not isinstance(loaded, (dict, list)):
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
                restored_arguments_json=raw_input_str,
                restored_input_dict=None,
                mcp_server=cls_preview.mcp_server,
                matched_rule="non_container_json",
            )
        parsed_obj = loaded
    elif isinstance(arguments, Mapping):
        try:
            parsed_obj = copy.deepcopy(dict(arguments))
            raw_input_str = json.dumps(parsed_obj, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError, RecursionError):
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
                restored_arguments_json="",
                restored_input_dict=None,
                mcp_server=cls_preview.mcp_server,
                matched_rule="unserializable_arguments",
            )
    else:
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
            restored_arguments_json="",
            restored_input_dict=None,
            mcp_server=cls_preview.mcp_server,
            matched_rule="invalid_arguments_type",
        )

    # 2. Classify tool sink (including shell command egress/evasion inspection).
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

    # 3. If tool is completely denied (not full AND no MCP-provenance-allowed placeholders): keep masked.
    has_scoped_mcp = (
        classification.mcp_server is not None
        and classification.allowed_placeholders is not None
        and len(classification.allowed_placeholders) > 0
    )
    if classification.sink_policy == "none" and not has_scoped_mcp:
        blocked = _count_placeholders_in_obj(parsed_obj, find_spans)
        serialized = json.dumps(parsed_obj, ensure_ascii=False, allow_nan=False)
        decision_str = classification.reason if blocked > 0 else "no_placeholders"
        return ToolRestoreDecision(
            tool_name=raw_tool_name,
            canonical_tool_name=classification.canonical_tool_name,
            sink_policy="none",
            decision=decision_str,
            restored_count=0,
            blocked_count=blocked,
            restored_arguments_json=serialized,
            restored_input_dict=parsed_obj,
            mcp_server=classification.mcp_server,
            matched_rule=classification.matched_rule,
        )

    # 4. Walk parsed JSON container and restore string leaves with syntax/shell awareness.
    allowed_set = classification.allowed_placeholders if has_scoped_mcp else None
    total_restored = 0
    total_blocked = 0
    unsafe_shell_hit = False

    def _walk(node: Any, *, field_key: str | None = None, depth: int = 0) -> Any:
        nonlocal total_restored, total_blocked, unsafe_shell_hit
        if depth > _MAX_JSON_WALK_DEPTH:
            return node
        if isinstance(node, str):
            spans = find_spans(node)
            is_shell_cmd_field = (
                classification.is_shell_tool
                and field_key is not None
                and field_key.strip().lower() in _SHELL_COMMAND_KEYS
            )
            if is_shell_cmd_field:
                new_val, r_cnt, b_cnt, unsafe = _restore_shell_command_safe(
                    node,
                    spans,
                    allowed_placeholders=allowed_set,
                )
                total_restored += r_cnt
                total_blocked += b_cnt
                if unsafe:
                    unsafe_shell_hit = True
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
    """Decode a base64 image payload or `data:image/...;base64,...` URI with strict DoS & magic-byte guards.

    Enforces pre-decode length bounds BEFORE calling ``base64.b64decode(..., validate=True)``
    and validates real magic bytes via ``detect_image_mime_type`` (never trusts declared MIME alone).
    """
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

    # Reject remote URLs or non-image data URIs fail-closed.
    lower_prefix = stripped[:32].lower()
    if lower_prefix.startswith(("http://", "https://", "file://", "ftp://", "ftps://", "sftp://", "ws://", "wss://")):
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
            raise ToolProtocolError(
                f"Unsupported image media type {uri_mime!r}.",
                error_code="invalid_image_format",
                http_status=400,
            )
        eff_declared = uri_mime
        b64_payload = m.group(2)
    elif "://" in stripped[:64]:
        raise ToolProtocolError(
            "Non-inline image URI schemes are blocked for privacy and SSRF protection.",
            error_code="remote_image_url_blocked",
            http_status=400,
        )

    if eff_declared is not None and isinstance(eff_declared, str):
        if eff_declared.strip().lower() in _BLOCKED_IMAGE_MIMES:
            raise ToolProtocolError(
                f"Unsupported image media type {eff_declared!r}.",
                error_code="invalid_image_format",
                http_status=400,
            )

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
        raise ToolProtocolError(
            "Base64 image payload is empty.",
            error_code="invalid_image_data",
            http_status=400,
        )
    if len(compact) > max_b64_chars:
        raise ToolProtocolError(
            f"Encoded base64 image exceeds maximum allowed size ({max_image_bytes} bytes).",
            error_code="image_too_large",
            http_status=413,
        )

    try:
        raw_bytes = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ToolProtocolError(
            f"Invalid base64 image payload: {exc}",
            error_code="invalid_image_data",
            http_status=400,
        ) from exc

    if not raw_bytes:
        raise ToolProtocolError(
            "Decoded image payload is empty.",
            error_code="invalid_image_data",
            http_status=400,
        )
    if len(raw_bytes) > max_image_bytes:
        raise ToolProtocolError(
            f"Decoded image exceeds maximum allowed size ({max_image_bytes} bytes).",
            error_code="image_too_large",
            http_status=413,
        )

    try:
        detected_mime = detect_image_mime_type(raw_bytes)
    except VisionSecurityError as exc:
        raise ToolProtocolError(
            str(exc),
            error_code="invalid_image_format",
            http_status=400,
        ) from exc

    return raw_bytes, detected_mime


def parse_image_data_uri(
    url: Any,
    *,
    max_image_bytes: int = DEFAULT_MAX_IMAGE_BYTES,
) -> tuple[bytes, str]:
    """Validate and decode an OpenAI `image_url.url` strictly requiring `data:image/...;base64,...`."""
    if not isinstance(url, str) or not url.strip():
        raise ToolProtocolError(
            "image_url must be a non-empty data:image/...;base64,... string.",
            error_code="remote_image_url_blocked",
            http_status=400,
        )
    stripped = url.strip()
    if not stripped[:5].lower() == "data:":
        raise ToolProtocolError(
            "Remote or non-data image URLs are blocked for privacy and SSRF protection.",
            error_code="remote_image_url_blocked",
            http_status=400,
        )
    return decode_bounded_base64_image(stripped, max_image_bytes=max_image_bytes)


# ---------------------------------------------------------------------------
# Structured Protocol Masking (Tools, OpenAI Requests, Anthropic Requests)
# ---------------------------------------------------------------------------


def _merge_counts(dst: dict[str, int], src: Mapping[str, int]) -> None:
    for k, v in src.items():
        if isinstance(v, int) and not isinstance(v, bool) and v > 0:
            dst[k] = dst.get(k, 0) + v


def _make_text_masker(
    *,
    session: AirlockSession | None,
    mask_fn: TextTransformFn | None,
    outbound_transform: TextTransformFn | None,
    entity_counts: dict[str, int],
    permanent_counts: dict[str, int],
    audit_texts: list[str],
    domain: str | None = None,
) -> TextTransformFn:
    if session is None and mask_fn is None:
        raise ContractValidationError("Either `session` or `mask_fn` must be provided.")

    def _apply(text: str) -> str:
        if not isinstance(text, str):
            return text
        if not text:
            return text
        if mask_fn is not None:
            masked = mask_fn(text)
        else:
            assert session is not None
            res = session.mask(text, domain=domain, record_qi_turn=False)
            masked = res.masked_text
            _merge_counts(entity_counts, res.entity_counts)
            _merge_counts(permanent_counts, res.permanent_counts)
        if outbound_transform is not None:
            masked = outbound_transform(masked)
        audit_texts.append(masked)
        return masked

    return _apply


def _mask_json_leaves_recursive(
    node: Any,
    mask_text: TextTransformFn,
    *,
    depth: int = 0,
) -> Any:
    if depth > _MAX_JSON_WALK_DEPTH:
        return node
    if isinstance(node, str):
        return mask_text(node)
    if isinstance(node, list):
        return [_mask_json_leaves_recursive(item, mask_text, depth=depth + 1) for item in node]
    if isinstance(node, dict):
        return {k: _mask_json_leaves_recursive(v, mask_text, depth=depth + 1) for k, v in node.items()}
    return node


def _mask_json_schema_inplace(
    schema: Any,
    mask_text: TextTransformFn,
    *,
    depth: int = 0,
) -> None:
    """Mask only free-text `description` & `examples` inside a JSON Schema; preserve all structural keys."""
    if depth > _MAX_JSON_WALK_DEPTH or not isinstance(schema, dict):
        return

    if isinstance(schema.get("description"), str):
        schema["description"] = mask_text(schema["description"])
    if "examples" in schema:
        schema["examples"] = _mask_json_leaves_recursive(schema["examples"], mask_text, depth=depth + 1)

    props = schema.get("properties")
    if isinstance(props, dict):
        for prop_schema in props.values():
            _mask_json_schema_inplace(prop_schema, mask_text, depth=depth + 1)

    pattern_props = schema.get("patternProperties")
    if isinstance(pattern_props, dict):
        for prop_schema in pattern_props.values():
            _mask_json_schema_inplace(prop_schema, mask_text, depth=depth + 1)

    for sub_key in ("items", "additionalProperties", "not", "if", "then", "else", "contains"):
        sub_val = schema.get(sub_key)
        if isinstance(sub_val, dict):
            _mask_json_schema_inplace(sub_val, mask_text, depth=depth + 1)

    for list_key in ("anyOf", "oneOf", "allOf", "prefixItems"):
        sub_list = schema.get(list_key)
        if isinstance(sub_list, list):
            for item in sub_list:
                _mask_json_schema_inplace(item, mask_text, depth=depth + 1)

    for defs_key in ("$defs", "definitions"):
        defs_map = schema.get(defs_key)
        if isinstance(defs_map, dict):
            for def_schema in defs_map.values():
                _mask_json_schema_inplace(def_schema, mask_text, depth=depth + 1)


def mask_tool_definitions(
    tools: Sequence[Mapping[str, Any]] | None,
    *,
    session: AirlockSession | None = None,
    mask_fn: TextTransformFn | None = None,
    outbound_transform: TextTransformFn | None = None,
    protocol: Literal["openai", "anthropic", "auto"] = "auto",
) -> MaskedToolsResult:
    """Mask free-text tool descriptions/examples without mutating tool names or JSON Schema structure."""
    if not tools:
        return MaskedToolsResult(tools=[], audit_texts=())
    entity_counts: dict[str, int] = {}
    permanent_counts: dict[str, int] = {}
    audit_texts: list[str] = []
    mask_text = _make_text_masker(
        session=session,
        mask_fn=mask_fn,
        outbound_transform=outbound_transform,
        entity_counts=entity_counts,
        permanent_counts=permanent_counts,
        audit_texts=audit_texts,
    )
    masked_list: list[dict[str, Any]] = []
    for raw_tool in tools:
        if not isinstance(raw_tool, Mapping):
            continue
        tool_copy = copy.deepcopy(dict(raw_tool))
        is_openai = (
            protocol == "openai"
            or (protocol == "auto" and tool_copy.get("type") == "function" and isinstance(tool_copy.get("function"), dict))
        )
        if is_openai and isinstance(tool_copy.get("function"), dict):
            fn_obj = tool_copy["function"]
            if isinstance(fn_obj.get("description"), str):
                fn_obj["description"] = mask_text(fn_obj["description"])
            if "examples" in fn_obj:
                fn_obj["examples"] = _mask_json_leaves_recursive(fn_obj["examples"], mask_text)
            if isinstance(fn_obj.get("parameters"), dict):
                _mask_json_schema_inplace(fn_obj["parameters"], mask_text)
        else:
            if isinstance(tool_copy.get("description"), str):
                tool_copy["description"] = mask_text(tool_copy["description"])
            if "examples" in tool_copy:
                tool_copy["examples"] = _mask_json_leaves_recursive(tool_copy["examples"], mask_text)
            if "input_examples" in tool_copy:
                tool_copy["input_examples"] = _mask_json_leaves_recursive(tool_copy["input_examples"], mask_text)
            if isinstance(tool_copy.get("input_schema"), dict):
                _mask_json_schema_inplace(tool_copy["input_schema"], mask_text)
            if isinstance(tool_copy.get("parameters"), dict):
                _mask_json_schema_inplace(tool_copy["parameters"], mask_text)
        masked_list.append(tool_copy)
    return MaskedToolsResult(tools=masked_list, audit_texts=tuple(audit_texts))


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
        def _default_handler(data: bytes, media_type: str | None, display_name: str) -> ImageReadResult:
            return vision_reader.read_image_bytes(
                data,
                display_name=display_name,
                declared_mime_type=media_type,
                session=session,
                max_image_bytes=max_image_bytes,
            )
        return _default_handler
    return None


def _process_image_block_to_part(
    raw_bytes: bytes,
    detected_mime: str,
    display_name: str,
    original_block: dict[str, Any],
    *,
    handler: ImageHandlerFn | None,
    outbound_transform: TextTransformFn | None,
    allow_raw_passthrough: bool,
    image_results: list[ImageReadResult],
    entity_counts: dict[str, int],
    permanent_counts: dict[str, int],
    audit_texts: list[str],
    warnings: list[str],
) -> dict[str, Any]:
    if handler is None:
        raise ImagePolicyBlockedError(
            "No local vision or OCR image handler configured; refusing to forward raw image pixels.",
            error_code="image_handler_unavailable",
            http_status=403,
        )

    result = handler(raw_bytes, detected_mime, display_name)
    if not isinstance(result, ImageReadResult):
        raise ToolProtocolError(
            "image_handler must return an ImageReadResult instance.",
            error_code="invalid_image_handler_result",
            http_status=500,
        )
    image_results.append(result)
    _merge_counts(entity_counts, result.masked_entity_counts)
    _merge_counts(permanent_counts, result.permanently_removed_counts)

    if result.status in ("local_vision", "local_ocr"):
        body = result.masked_text
        if outbound_transform is not None:
            body = outbound_transform(body)
        transcript = f"[Local Vision/OCR Masked Transcript ({result.status})]\n{body}"
        audit_texts.append(transcript)
        return {"type": "text", "text": transcript}

    if result.status == "raw_passthrough":
        if allow_raw_passthrough and result.allow_raw_passthrough:
            warnings.append("raw_image_passthrough_allowed")
            return copy.deepcopy(original_block)
        raise ImagePolicyBlockedError(
            "Raw image passthrough is blocked on cloud airlock turns (allow_raw_passthrough=False).",
            error_code="image_raw_passthrough_blocked",
            http_status=403,
            image_result=result,
        )

    err_code = (
        "image_confirmation_required"
        if result.status == "needs_confirmation"
        else "image_blocked_by_policy"
    )
    raise ImagePolicyBlockedError(
        result.error or f"Image blocked by local vision policy (status={result.status}).",
        error_code=err_code,
        http_status=403,
        image_result=result,
    )


def _assert_no_hard_secrets_in_thinking_block(block: Mapping[str, Any]) -> None:
    """Verify an untouched signed thinking block was not injected with Hard Safety Floor secrets."""
    thinking_text = block.get("thinking")
    if not isinstance(thinking_text, str) or not thinking_text:
        return
    _, removed = hard_scrub_extracted_text(thinking_text)
    hard_hits = {k: v for k, v in removed.items() if k in ("SECRET", "IBAN", "NATIONAL_ID", "CARD") and v > 0}
    if hard_hits:
        raise AirlockSecurityError(
            "Refusing signed thinking block containing Hard Safety Floor secrets or financial IDs."
        )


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
    """Mask an OpenAI `/v1/chat/completions` request including tools, tool calls, tool outputs, and images."""
    if not isinstance(payload, Mapping):
        raise ContractValidationError("payload must be a mapping.")

    out_payload = copy.deepcopy(dict(payload))
    entity_counts: dict[str, int] = {}
    permanent_counts: dict[str, int] = {}
    audit_texts: list[str] = []
    image_results: list[ImageReadResult] = []
    warnings: list[str] = []

    mask_text = _make_text_masker(
        session=session,
        mask_fn=mask_fn,
        outbound_transform=outbound_transform,
        entity_counts=entity_counts,
        permanent_counts=permanent_counts,
        audit_texts=audit_texts,
        domain=domain,
    )
    handler = _resolve_image_handler(
        image_handler=image_handler,
        vision_reader=vision_reader,
        session=session,
        max_image_bytes=max_image_bytes,
    )

    tool_count = 0
    if isinstance(out_payload.get("tools"), list):
        masked_tools = mask_tool_definitions(
            out_payload["tools"],
            mask_fn=mask_text,
            protocol="openai",
        )
        out_payload["tools"] = masked_tools.tools
        tool_count = len(masked_tools.tools)

    if isinstance(out_payload.get("functions"), list):
        masked_funcs = mask_tool_definitions(
            out_payload["functions"],
            mask_fn=mask_text,
            protocol="auto",
        )
        out_payload["functions"] = masked_funcs.tools
        tool_count += len(masked_funcs.tools)

    image_counter = 0
    messages = out_payload.get("messages")
    if isinstance(messages, list):
        for msg in messages:
            if not isinstance(msg, dict):
                continue

            # 1. Message content: None | str | list[part].
            content = msg.get("content")
            if isinstance(content, str):
                msg["content"] = mask_text(content)
            elif isinstance(content, list):
                new_parts: list[Any] = []
                for part in content:
                    if not isinstance(part, dict):
                        new_parts.append(part)
                        continue
                    ptype = part.get("type")
                    if ptype in ("text", "input_text") and isinstance(part.get("text"), str):
                        part_copy = copy.deepcopy(part)
                        part_copy["text"] = mask_text(part_copy["text"])
                        new_parts.append(part_copy)
                    elif ptype == "image_url":
                        image_counter += 1
                        img_field = part.get("image_url")
                        url_val = img_field.get("url") if isinstance(img_field, Mapping) else img_field
                        raw_bytes, detected_mime = parse_image_data_uri(
                            url_val,
                            max_image_bytes=max_image_bytes,
                        )
                        replaced_part = _process_image_block_to_part(
                            raw_bytes,
                            detected_mime,
                            f"inline_image_{image_counter}",
                            part,
                            handler=handler,
                            outbound_transform=outbound_transform,
                            allow_raw_passthrough=allow_raw_passthrough,
                            image_results=image_results,
                            entity_counts=entity_counts,
                            permanent_counts=permanent_counts,
                            audit_texts=audit_texts,
                            warnings=warnings,
                        )
                        new_parts.append(replaced_part)
                    elif ptype in ("input_audio", "audio", "file"):
                        raise ToolProtocolError(
                            f"Unsupported raw binary media part type {ptype!r} blocked fail-closed.",
                            error_code="unsupported_media_part",
                            http_status=400,
                        )
                    else:
                        part_copy = copy.deepcopy(part)
                        if isinstance(part_copy.get("text"), str):
                            part_copy["text"] = mask_text(part_copy["text"])
                        new_parts.append(part_copy)
                msg["content"] = new_parts

            # 2. Assistant `tool_calls[].function.arguments`.
            tool_calls = msg.get("tool_calls")
            if isinstance(tool_calls, list):
                for tc in tool_calls:
                    if not isinstance(tc, dict):
                        continue
                    fn_obj = tc.get("function")
                    if isinstance(fn_obj, dict) and isinstance(fn_obj.get("arguments"), str):
                        raw_args = fn_obj["arguments"]
                        try:
                            parsed_args = _parse_strict_json(raw_args)
                        except (ValueError, TypeError, RecursionError):
                            fn_obj["arguments"] = mask_text(raw_args)
                        else:
                            masked_args = _mask_json_leaves_recursive(parsed_args, mask_text)
                            fn_obj["arguments"] = json.dumps(masked_args, ensure_ascii=False, allow_nan=False)

            # 3. Legacy assistant `function_call.arguments`.
            func_call = msg.get("function_call")
            if isinstance(func_call, dict) and isinstance(func_call.get("arguments"), str):
                raw_args = func_call["arguments"]
                try:
                    parsed_args = _parse_strict_json(raw_args)
                except (ValueError, TypeError, RecursionError):
                    func_call["arguments"] = mask_text(raw_args)
                else:
                    masked_args = _mask_json_leaves_recursive(parsed_args, mask_text)
                    func_call["arguments"] = json.dumps(masked_args, ensure_ascii=False, allow_nan=False)

    if verify_leaks and session is not None and audit_texts:
        session.verify_no_outbound_leaks("\n".join(audit_texts))

    return MaskedProtocolRequest(
        protocol="openai",
        payload=out_payload,
        audit_texts=tuple(audit_texts),
        image_results=tuple(image_results),
        masked_entity_counts=entity_counts,
        permanently_removed_counts=permanent_counts,
        warnings=tuple(warnings),
        tool_count=tool_count,
        image_count=image_counter,
    )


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
    """Mask an Anthropic `/v1/messages` request while keeping signed thinking blocks byte-for-byte untouched."""
    if not isinstance(payload, Mapping):
        raise ContractValidationError("payload must be a mapping.")

    out_payload = copy.deepcopy(dict(payload))
    entity_counts: dict[str, int] = {}
    permanent_counts: dict[str, int] = {}
    audit_texts: list[str] = []
    image_results: list[ImageReadResult] = []
    warnings: list[str] = []

    mask_text = _make_text_masker(
        session=session,
        mask_fn=mask_fn,
        outbound_transform=outbound_transform,
        entity_counts=entity_counts,
        permanent_counts=permanent_counts,
        audit_texts=audit_texts,
        domain=domain,
    )
    handler = _resolve_image_handler(
        image_handler=image_handler,
        vision_reader=vision_reader,
        session=session,
        max_image_bytes=max_image_bytes,
    )

    # 1. System prompt: str | list[block].
    sys_val = out_payload.get("system")
    if isinstance(sys_val, str):
        out_payload["system"] = mask_text(sys_val)
    elif isinstance(sys_val, list):
        for blk in sys_val:
            if isinstance(blk, dict) and blk.get("type") == "text" and isinstance(blk.get("text"), str):
                blk["text"] = mask_text(blk["text"])

    # 2. Tool definitions.
    tool_count = 0
    if isinstance(out_payload.get("tools"), list):
        masked_tools = mask_tool_definitions(
            out_payload["tools"],
            mask_fn=mask_text,
            protocol="anthropic",
        )
        out_payload["tools"] = masked_tools.tools
        tool_count = len(masked_tools.tools)

    image_counter = 0

    def _mask_anthropic_block(block: Any) -> Any:
        nonlocal image_counter
        if not isinstance(block, dict):
            return block
        btype = block.get("type")

        # Signed thinking blocks pass through 100% untouched (never mutate signature or text).
        if btype in ("thinking", "redacted_thinking"):
            if btype == "thinking":
                _assert_no_hard_secrets_in_thinking_block(block)
            return copy.deepcopy(block)

        if btype == "text":
            blk_copy = copy.deepcopy(block)
            if isinstance(blk_copy.get("text"), str):
                blk_copy["text"] = mask_text(blk_copy["text"])
            return blk_copy

        if btype == "tool_use":
            blk_copy = copy.deepcopy(block)
            if "input" in blk_copy:
                blk_copy["input"] = _mask_json_leaves_recursive(blk_copy["input"], mask_text)
            return blk_copy

        if btype == "tool_result":
            blk_copy = copy.deepcopy(block)
            res_content = blk_copy.get("content")
            if isinstance(res_content, str):
                blk_copy["content"] = mask_text(res_content)
            elif isinstance(res_content, list):
                blk_copy["content"] = [_mask_anthropic_block(sub) for sub in res_content]
            return blk_copy

        if btype == "image":
            source = block.get("source")
            if not isinstance(source, Mapping):
                raise ToolProtocolError(
                    "Anthropic image block missing valid 'source' object.",
                    error_code="invalid_image_data",
                    http_status=400,
                )
            src_type = str(source.get("type") or "").strip().lower()
            if src_type == "url":
                raise ToolProtocolError(
                    "Remote image URLs are blocked for privacy and SSRF protection.",
                    error_code="remote_image_url_blocked",
                    http_status=400,
                )
            if src_type != "base64":
                raise ToolProtocolError(
                    f"Unsupported Anthropic image source type {src_type!r}.",
                    error_code="unsupported_image_source",
                    http_status=400,
                )
            image_counter += 1
            raw_bytes, detected_mime = decode_bounded_base64_image(
                source.get("data"),  # type: ignore[arg-type]
                declared_mime_type=source.get("media_type") if isinstance(source.get("media_type"), str) else None,
                max_image_bytes=max_image_bytes,
            )
            return _process_image_block_to_part(
                raw_bytes,
                detected_mime,
                f"inline_image_{image_counter}",
                block,
                handler=handler,
                outbound_transform=outbound_transform,
                allow_raw_passthrough=allow_raw_passthrough,
                image_results=image_results,
                entity_counts=entity_counts,
                permanent_counts=permanent_counts,
                audit_texts=audit_texts,
                warnings=warnings,
            )

        if btype == "document":
            source = block.get("source")
            if isinstance(source, Mapping) and str(source.get("type") or "").strip().lower() == "url":
                raise ToolProtocolError(
                    "Remote document URLs are blocked for privacy and SSRF protection.",
                    error_code="remote_image_url_blocked",
                    http_status=400,
                )
            raise ToolProtocolError(
                "Unsupported raw binary document block blocked fail-closed.",
                error_code="unsupported_media_part",
                http_status=400,
            )

        blk_copy = copy.deepcopy(block)
        if isinstance(blk_copy.get("text"), str):
            blk_copy["text"] = mask_text(blk_copy["text"])
        return blk_copy

    messages = out_payload.get("messages")
    if isinstance(messages, list):
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            content = msg.get("content")
            if isinstance(content, str):
                msg["content"] = mask_text(content)
            elif isinstance(content, list):
                msg["content"] = [_mask_anthropic_block(blk) for blk in content]

    if verify_leaks and session is not None and audit_texts:
        session.verify_no_outbound_leaks("\n".join(audit_texts))

    return MaskedProtocolRequest(
        protocol="anthropic",
        payload=out_payload,
        audit_texts=tuple(audit_texts),
        image_results=tuple(image_results),
        masked_entity_counts=entity_counts,
        permanently_removed_counts=permanent_counts,
        warnings=tuple(warnings),
        tool_count=tool_count,
        image_count=image_counter,
    )


# ---------------------------------------------------------------------------
# Buffered Streaming Tool-Call Aggregators (OpenAI & Anthropic)
# ---------------------------------------------------------------------------


@dataclass
class _OpenAIBufferedCall:
    choice_index: int
    tool_index: int
    call_id: str = ""
    call_type: str = "function"
    name: str = ""
    argument_chunks: list[str] = field(default_factory=list)


class OpenAIToolCallStreamBuffer:
    """Buffers chunked OpenAI `delta.tool_calls` fragments and restores safely on completion.

    - Passes text `delta.content` chunks through immediately with zero buffering delay.
    - Enforces a strict total buffered byte cap (default 1 MiB) fail-closed against memory DoS.
    - Supports interleaved parallel tool calls indexed by `tool_calls[].index`.
    """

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
        self._buffered_bytes: int = 0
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

    def _add_bytes(self, text: str) -> None:
        self._buffered_bytes += len(text.encode("utf-8"))
        if self._buffered_bytes > self._max_buffer_bytes:
            self.abort()
            raise ToolProtocolError(
                f"Buffered OpenAI tool-call arguments exceeded max_buffer_bytes ({self._max_buffer_bytes}).",
                error_code="tool_call_buffer_overflow",
                http_status=413,
            )

    def _flush_choice_calls(self, choice_index: int | None = None) -> list[dict[str, Any]]:
        matching_keys = sorted(
            k for k in self._calls if choice_index is None or k[0] == choice_index
        )
        if not matching_keys:
            return []

        emitted: list[dict[str, Any]] = []
        for key in matching_keys:
            call = self._calls.pop(key)
            raw_args = "".join(call.argument_chunks)
            decision = restore_tool_call_arguments(
                call.name,
                raw_args,
                session=self._session,
                rehydrate_fn=self._rehydrate_fn,
                inbound_transform=self._inbound_transform,
                policy=self._policy,
                tool_aliases=self._tool_aliases,
                mcp_provenance=self._mcp_provenance,
                placeholder_pattern=self._placeholder_pattern,
            )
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
            return [copy.deepcopy(dict(chunk))]

        out_chunks: list[dict[str, Any]] = []
        passthrough_choices: list[dict[str, Any]] = []
        finished_choices: list[dict[str, Any]] = []

        for raw_choice in choices:
            if not isinstance(raw_choice, Mapping):
                continue
            choice_copy = copy.deepcopy(dict(raw_choice))
            c_idx = int(choice_copy.get("index", 0))
            delta = choice_copy.get("delta")
            finish_reason = choice_copy.get("finish_reason")

            had_tool_calls = False
            if isinstance(delta, dict) and isinstance(delta.get("tool_calls"), list):
                had_tool_calls = True
                raw_tcs = delta.pop("tool_calls")
                for tc in raw_tcs:
                    if not isinstance(tc, Mapping):
                        continue
                    tc_idx = int(tc.get("index", 0))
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
                        entry.call_id = tc["id"]
                    if isinstance(tc.get("type"), str) and tc["type"]:
                        entry.call_type = tc["type"]
                    fn_obj = tc.get("function")
                    if isinstance(fn_obj, Mapping):
                        if isinstance(fn_obj.get("name"), str) and fn_obj["name"]:
                            entry.name += fn_obj["name"]
                            self._add_bytes(fn_obj["name"])
                        if isinstance(fn_obj.get("arguments"), str) and fn_obj["arguments"]:
                            entry.argument_chunks.append(fn_obj["arguments"])
                            self._add_bytes(fn_obj["arguments"])

            if finish_reason is not None:
                # Emit any immediate text content before flushing tool calls and finish_reason.
                if isinstance(delta, dict) and delta:
                    text_choice = copy.deepcopy(choice_copy)
                    text_choice["finish_reason"] = None
                    passthrough_choices.append(text_choice)
                out_chunks.extend(self._flush_choice_calls(c_idx))
                final_choice = copy.deepcopy(choice_copy)
                final_choice["delta"] = {}
                finished_choices.append(final_choice)
            elif not had_tool_calls or (isinstance(delta, dict) and bool(delta)):
                passthrough_choices.append(choice_copy)

        if passthrough_choices:
            base = copy.deepcopy(dict(chunk))
            base["choices"] = passthrough_choices
            out_chunks.insert(0, base)

        if finished_choices:
            base = copy.deepcopy(dict(chunk))
            base["choices"] = finished_choices
            out_chunks.append(base)
        elif not out_chunks and "usage" in chunk and chunk["usage"] is not None:
            base = copy.deepcopy(dict(chunk))
            base["choices"] = []
            out_chunks.append(base)

        return out_chunks

    def flush(self) -> list[dict[str, Any]]:
        """Flush any remaining buffered tool calls at stream EOF (still fails closed on broken JSON)."""
        return self._flush_choice_calls(None)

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


class AnthropicToolCallStreamBuffer:
    """Buffers Anthropic `tool_use` blocks across `input_json_delta` events and restores on `content_block_stop`.

    - Passes `message_start`, `text_delta`, `thinking_delta`, `signature_delta`,
      `message_delta`, `message_stop`, and `ping` events through immediately untouched.
    - On `content_block_stop` for a `tool_use` block, restores safely and emits:
      1. `content_block_start` (with empty `input: {}`)
      2. single `content_block_delta` (`input_json_delta` with complete valid JSON)
      3. `content_block_stop`
    - On truncated/aborted streams without `content_block_stop`, `flush()` fails
      closed and emits ZERO half-restored broken JSON events!
    """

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
        self._buffered_bytes: int = 0
        self._decisions: list[ToolRestoreDecision] = []

    @property
    def decisions(self) -> tuple[ToolRestoreDecision, ...]:
        return tuple(self._decisions)

    @property
    def pending_count(self) -> int:
        return len(self._pending)

    def _add_bytes(self, text: str) -> None:
        self._buffered_bytes += len(text.encode("utf-8"))
        if self._buffered_bytes > self._max_buffer_bytes:
            self.abort()
            raise ToolProtocolError(
                f"Buffered Anthropic tool_use arguments exceeded max_buffer_bytes ({self._max_buffer_bytes}).",
                error_code="tool_call_buffer_overflow",
                http_status=413,
            )

    def _record_truncated_pending(self) -> None:
        for idx in sorted(self._pending):
            blk = self._pending[idx]
            cls_preview = classify_tool_sink(
                blk.name,
                policy=self._policy,
                tool_aliases=self._tool_aliases,
                mcp_provenance=self._mcp_provenance,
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
            cb = event.get("content_block")
            if isinstance(cb, Mapping) and cb.get("type") == "tool_use":
                if len(self._pending) >= self._max_tool_calls:
                    self.abort()
                    raise ToolProtocolError(
                        f"Buffered Anthropic tool_use count exceeded max_tool_calls ({self._max_tool_calls}).",
                        error_code="tool_call_limit_exceeded",
                        http_status=400,
                    )
                idx = int(event.get("index", 0))
                extra = {
                    k: copy.deepcopy(v)
                    for k, v in cb.items()
                    if k not in ("type", "id", "name", "input")
                }
                self._pending[idx] = _AnthropicBufferedToolBlock(
                    index=idx,
                    tool_id=str(cb.get("id") or ""),
                    name=str(cb.get("name") or ""),
                    initial_input=copy.deepcopy(cb.get("input")),
                    extra_block_fields=extra,
                )
                return []
            return [copy.deepcopy(dict(event))]

        if etype == "content_block_delta":
            idx = int(event.get("index", -1))
            if idx in self._pending:
                delta = event.get("delta")
                if isinstance(delta, Mapping) and delta.get("type") == "input_json_delta":
                    partial = delta.get("partial_json")
                    if isinstance(partial, str) and partial:
                        self._pending[idx].partial_json_chunks.append(partial)
                        self._add_bytes(partial)
                    return []
                raise ToolProtocolError(
                    "Unexpected non-input_json_delta event inside buffered Anthropic tool_use block.",
                    error_code="invalid_tool_stream_delta",
                    http_status=400,
                )
            # `text_delta`, `thinking_delta`, `signature_delta` pass through untouched immediately!
            return [copy.deepcopy(dict(event))]

        if etype == "content_block_stop":
            idx = int(event.get("index", -1))
            if idx in self._pending:
                blk = self._pending.pop(idx)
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

                start_block: dict[str, Any] = {
                    "type": "tool_use",
                    "id": blk.tool_id,
                    "name": blk.name,
                    "input": {},
                    **blk.extra_block_fields,
                }
                return [
                    {
                        "type": "content_block_start",
                        "index": blk.index,
                        "content_block": start_block,
                    },
                    {
                        "type": "content_block_delta",
                        "index": blk.index,
                        "delta": {
                            "type": "input_json_delta",
                            "partial_json": decision.restored_arguments_json,
                        },
                    },
                    {
                        "type": "content_block_stop",
                        "index": blk.index,
                    },
                ]
            return [copy.deepcopy(dict(event))]

        if etype == "message_stop" and self._pending:
            # Fail closed on truncated tool_use block missing content_block_stop.
            self._record_truncated_pending()

        return [copy.deepcopy(dict(event))]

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
