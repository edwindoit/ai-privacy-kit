"""Layer 1 Deterministic Diff Risk Scanner (pure Python stdlib, $0, always runs).

Inspects staged mirror/reconciliation diffs deterministically with zero network
calls, zero LLM invocations, and zero third-party dependencies. Flags:

1. Risky build, packaging, hook, shell, CI, plist, MCP, and install files touched.
2. Risky execution/network/obfuscation primitives, external URLs or non-loopback
   IPv4 addresses, and newly added manifest dependencies in added (`+`) diff lines.
3. Security metadata tampering (removed or downgraded `sensitivity: strict`
   frontmatter) and redaction-marker tampering (any diff hunk touching, altering,
   or removing `[SECRET_REDACTED]` or `[LOCAL_PATH_REDACTED]` lines).

Every snippet emitted in `DiffRiskFlag` is scrubbed before storage so raw secrets,
tokens, IBANs, national IDs, cards, or email addresses never leak into review cards.
"""

from __future__ import annotations

import difflib
import fnmatch
import ipaddress
import re
import urllib.parse
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, Literal, Mapping, Sequence

from .router import (
    PROVIDER_SECRET_RE as _PROVIDER_SECRET_RE,
    redact_provider_secrets,
)


DIFF_RISK_SCHEMA_VERSION = "diff_risk.v1"

DiffRiskSeverity = Literal["high", "medium"]
DiffRiskLevel = Literal["clean", "medium", "high"]

MAX_SNIPPET_CHARS = 160
MAX_FLAGS_PER_REPORT = 200

# ---------------------------------------------------------------------------
# Snippet Scrubber (Zero Raw Secrets / PII in Emitted Snippets)
# ---------------------------------------------------------------------------

_CTRL_WS_RE = re.compile(r"[\r\n\t\x00-\x1f\x7f]+")
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
    re.IGNORECASE,
)
_AUTH_HEADER_RE = re.compile(
    r"\b(Bearer|Basic)[ \t]+([A-Za-z0-9._~+/=-]{8,})(?![A-Za-z0-9._~+/=-])",
    re.IGNORECASE,
)
_LABELED_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(_{0,2}(?:[A-Za-z0-9]{1,32}[_-]){0,6}"
    r"(?:api[_-]?key|api[_-]?secret|api[_-]?token|client[_-]?secret|webhook[_-]?secret|"
    r"access[_-]?token|refresh[_-]?token|auth[_-]?token|bearer[_-]?token|"
    r"secret[_-]?key|private[_-]?key|access[_-]?key|password|passwd|passphrase|token|secret))"
    r"[\"']?[ \t]*[:=][ \t]*(?:([\"'])([^\"'\r\n]{4,})\2|([^\s\"'`,;)}]{4,}))",
    re.IGNORECASE,
)
_URL_USERINFO_RE = re.compile(r"(https?://)([^/?#\s@]+)@", re.IGNORECASE)
_URL_SENSITIVE_PARAM_RE = re.compile(
    r"([?&#;](?:token|api_?key|access_?token|secret|password|passwd|pwd|sig|signature|auth|code|key|jwt)=)"
    r"([^&#;\s\"'`)\]]+)",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ \t-]?[A-Z0-9]{4}){2,7}(?:[ \t-]?[A-Z0-9]{1,4})?\b", re.IGNORECASE)
_SSN_RE = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
_BSN_LABELED_RE = re.compile(
    r"\b(bsn|burgerservicenummer)\b[ \t:#=-]{0,6}(\d{9}|\d{4}[ .-]\d{2}[ .-]\d{3})\b",
    re.IGNORECASE,
)
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")


def _is_luhn(raw: str) -> bool:
    digits = [int(ch) for ch in raw if ch.isdigit()]
    if not (13 <= len(digits) <= 19) or len(set(digits)) == 1:
        return False
    total = 0
    parity = len(digits) % 2
    for idx, d in enumerate(digits):
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def sanitize_diff_snippet(text: str, *, max_chars: int = MAX_SNIPPET_CHARS) -> str:
    """Scrub secrets, auth credentials, and PII from a diff snippet before display or logging."""
    if not isinstance(text, str):
        return ""
    cleaned = _PEM_RE.sub("[SECRET_REDACTED]", text)
    cleaned = _CTRL_WS_RE.sub(" ", cleaned).strip()
    cleaned = redact_provider_secrets(cleaned)
    cleaned = _AUTH_HEADER_RE.sub(r"\1 [AUTH_REDACTED]", cleaned)
    cleaned = _LABELED_SECRET_RE.sub(
        lambda m: (
            m.group(0)
            if (m.group(3) or m.group(4) or "").strip() in ("[SECRET_REDACTED]", "[LOCAL_PATH_REDACTED]")
            else f"{m.group(1)}=[SECRET_REDACTED]"
        ),
        cleaned,
    )
    cleaned = _URL_USERINFO_RE.sub(r"\1[AUTH_REDACTED]@", cleaned)
    cleaned = _URL_SENSITIVE_PARAM_RE.sub(r"\1[SECRET_REDACTED]", cleaned)
    cleaned = _EMAIL_RE.sub("[EMAIL_REDACTED]", cleaned)
    cleaned = _IBAN_RE.sub("[IBAN_REDACTED]", cleaned)
    cleaned = _SSN_RE.sub("[ID_REDACTED]", cleaned)
    cleaned = _BSN_LABELED_RE.sub(r"\1 [ID_REDACTED]", cleaned)
    cleaned = _CARD_RE.sub(lambda m: "[CARD_REDACTED]" if _is_luhn(m.group(0)) else m.group(0), cleaned)
    cleaned = re.sub(r" {2,}", " ", cleaned).strip()
    if max_chars > 0 and len(cleaned) > max_chars:
        cleaned = cleaned[: max(1, max_chars - 3)].rstrip() + "..."
    return cleaned


# ---------------------------------------------------------------------------
# Risky Files, Primitives, Manifests, and Tampering Rules
# ---------------------------------------------------------------------------

_HIGH_RISK_EXACT_BASENAMES: frozenset[str] = frozenset({
    "makefile",
    "gnumakefile",
    "setup.py",
    ".envrc",
    ".gitlab-ci.yml",
    ".mcp.json",
    "mcp.json",
})
_MEDIUM_RISK_EXACT_BASENAMES: frozenset[str] = frozenset({
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "pyproject.toml",
    "setup.cfg",
    "cargo.toml",
    "go.mod",
})
_HIGH_RISK_EXTENSIONS: frozenset[str] = frozenset({
    ".sh",
    ".bash",
    ".zsh",
    ".command",
    ".plist",
})
_MANIFEST_EXACT_BASENAMES: frozenset[str] = frozenset({
    "package.json",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "cargo.toml",
    "go.mod",
})

_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

_RISKY_PRIMITIVE_RULES: tuple[tuple[str, DiffRiskSeverity, re.Pattern[str], str], ...] = (
    ("curl", "high", re.compile(r"\bcurl\b"), "Added shell HTTP transfer via curl"),
    ("wget", "high", re.compile(r"\bwget\b"), "Added shell HTTP transfer via wget"),
    ("subprocess", "high", re.compile(r"\bsubprocess\b"), "Added subprocess execution primitive"),
    ("os.system", "high", re.compile(r"\bos\.system\b"), "Added os.system shell execution"),
    ("os.popen", "high", re.compile(r"\bos\.popen\b"), "Added os.popen shell execution"),
    ("eval", "high", re.compile(r"\beval\s*\("), "Added dynamic eval() execution"),
    ("exec", "high", re.compile(r"\bexec\s*\("), "Added dynamic exec() execution"),
    ("compile", "medium", re.compile(r"\bcompile\s*\("), "Added dynamic compile() call"),
    ("__import__", "high", re.compile(r"\b__import__\s*\("), "Added dynamic __import__() call"),
    ("base64", "medium", re.compile(r"\bbase64\b"), "Added base64 encoding/decoding primitive"),
    ("socket", "high", re.compile(r"\bsocket\."), "Added raw socket network primitive"),
    ("urllib.request", "high", re.compile(r"\burllib\.request\b"), "Added urllib.request outbound HTTP call"),
    ("http.client", "high", re.compile(r"\bhttp\.client\b"), "Added http.client outbound HTTP call"),
    ("requests", "high", re.compile(r"\brequests\."), "Added requests outbound HTTP call"),
    ("fetch", "high", re.compile(r"\bfetch\s*\("), "Added fetch() outbound network call"),
    ("child_process", "high", re.compile(r"\bchild_process\b"), "Added Node child_process execution"),
    ("sudo", "high", re.compile(r"\bsudo[ \t]+"), "Added privileged sudo invocation"),
)

_HTTP_URL_RE = re.compile(r"https?://[^\s<>\"'`|)\]}]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"(?<![A-Za-z0-9_.])(\d{1,3}(?:\.\d{1,3}){3})(?![A-Za-z0-9_.])")

_SENSITIVITY_COL0_LINE_RE = re.compile(
    r"^sensitivity[ \t]*:[ \t]*(.*)$",
    re.IGNORECASE,
)
_INLINE_YAML_COMMENT_RE = re.compile(r"[ \t]+#.*$")
_REDACTION_MARKER_RE = re.compile(r"\[(?:SECRET_REDACTED|LOCAL_PATH_REDACTED)\]")

# Manifest dependency detection patterns
_REQ_TXT_DEP_RE = re.compile(
    r"^[ \t]*([A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]+\])?)"
    r"(?:[ \t]*(?:==|>=|<=|~=|!=|>|<|@)[ \t]*\S+)?[ \t]*(?:#.*)?$"
)
_PKG_JSON_KV_RE = re.compile(r'^[ \t]*"([^"]+)"[ \t]*:[ \t]*"([^"]+)"[ \t]*,?[ \t]*$')
_PKG_JSON_NON_DEP_KEYS: frozenset[str] = frozenset({
    "name",
    "version",
    "description",
    "main",
    "module",
    "types",
    "typings",
    "license",
    "author",
    "homepage",
    "repository",
    "type",
    "packagemanager",
    "node",
    "npm",
    "pnpm",
    "yarn",
    "private",
    "sideeffects",
    "engines",
    "os",
    "cpu",
    "bin",
    "source",
    "browser",
    "unpkg",
    "jsdelivr",
})
_PKG_JSON_DEP_VAL_RE = re.compile(
    r"^(?:[\^~>=<*]\s*\d|\d+\.\d|npm:|git\+|https?://|file:|workspace:|catalog:|latest$|next$)",
    re.IGNORECASE,
)
_PEP508_QUOTED_RE = re.compile(
    r"""^[ \t]*["']([A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]+\])?)[ \t]*(?:==|>=|<=|~=|!=|>|<|@)[^"']*["'][ \t]*,?[ \t]*$"""
)
_TOML_DEP_ASSIGN_RE = re.compile(
    r"""^[ \t]*([A-Za-z0-9][A-Za-z0-9._-]*)[ \t]*=[ \t]*(?:["'][\^~>=<*\d][^"']*["']|\{[^}]*(?:version|git|path)[ \t]*=)"""
)
_TOML_NON_DEP_KEYS: frozenset[str] = frozenset({
    "name",
    "version",
    "edition",
    "rust-version",
    "requires-python",
    "python",
    "target-version",
    "license",
    "description",
    "homepage",
    "repository",
    "documentation",
    "readme",
    "build-backend",
    "minversion",
})
_GO_MOD_DEP_RE = re.compile(
    r"^[ \t]*(?:require[ \t]+)?([a-zA-Z0-9._-]+(?:\.[a-zA-Z0-9._-]+)+/[a-zA-Z0-9._/-]+)[ \t]+v\d"
)


# ---------------------------------------------------------------------------
# Data Contracts
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DiffRiskEntry:
    """Normalized input entry representing one staged/proposed file change."""

    path: str
    unified_diff: str = ""
    old_content: str | None = None
    new_content: str | None = None
    status: str = "modified"


@dataclass(frozen=True)
class DiffRiskFlag:
    """One deterministic Layer 1 risk finding anchored to a path and optional line."""

    code: str
    severity: DiffRiskSeverity
    path: str
    line: int | None
    title: str
    detail: str
    snippet: str = ""

    def __post_init__(self) -> None:
        if self.severity not in ("high", "medium"):
            raise ValueError(f"Invalid DiffRiskFlag severity: {self.severity!r}")
        if self.line is not None and (isinstance(self.line, bool) or not isinstance(self.line, int) or self.line < 1):
            raise ValueError(f"Invalid DiffRiskFlag line: {self.line!r}")
        object.__setattr__(self, "snippet", sanitize_diff_snippet(self.snippet))
        object.__setattr__(self, "detail", sanitize_diff_snippet(self.detail, max_chars=240))
        object.__setattr__(self, "title", sanitize_diff_snippet(self.title, max_chars=120))

    def anchor(self) -> str:
        return f"{self.path}:{self.line}" if self.line is not None else self.path

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "path": self.path,
            "line": self.line,
            "title": self.title,
            "detail": self.detail,
            "snippet": self.snippet,
        }

    def to_audit_dict(self, *, display_path: str | None = None) -> dict[str, Any]:
        """Metadata-only representation omitting raw prose snippets for audit logs."""
        return {
            "code": self.code,
            "severity": self.severity,
            "path": display_path if display_path is not None else self.path,
            "line": self.line,
            "title": self.title,
        }


@dataclass(frozen=True)
class DiffRiskReport:
    """Deterministic Layer 1 diff risk scan summary ($0, stdlib-only)."""

    clean: bool
    risk_level: DiffRiskLevel
    flag_count: int
    flags: tuple[DiffRiskFlag, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": DIFF_RISK_SCHEMA_VERSION,
            "clean": self.clean,
            "risk_level": self.risk_level,
            "flag_count": self.flag_count,
            "flags": [f.to_dict() for f in self.flags],
        }

    def to_audit_dict(self, *, path_map: Mapping[str, str] | None = None) -> dict[str, Any]:
        """Metadata-only summary safe for audit/status logs (maps private paths & omits snippets)."""
        pmap = path_map or {}
        return {
            "schema_version": DIFF_RISK_SCHEMA_VERSION,
            "clean": self.clean,
            "risk_level": self.risk_level,
            "flag_count": self.flag_count,
            "flags": [
                f.to_audit_dict(display_path=pmap.get(f.path, f.path))
                for f in self.flags
            ],
        }

    def spotlight_bullets(self, *, max_items: int = 3) -> tuple[str, ...]:
        """Return up to `max_items` concise plain-English bullets with `path:line` anchors."""
        if not self.flags or max_items <= 0:
            return ()
        sev_rank = {"high": 0, "medium": 1}
        ordered = sorted(self.flags, key=lambda f: (sev_rank.get(f.severity, 9), f.path, f.line or 0))
        bullets: list[str] = []
        seen: set[str] = set()
        for flag in ordered:
            text = f"{flag.anchor()}: {flag.title}"
            if text in seen:
                continue
            seen.add(text)
            bullets.append(text)
            if len(bullets) >= max_items:
                break
        return tuple(bullets)


# ---------------------------------------------------------------------------
# Path, Diff, Frontmatter & Primitive Analyzers
# ---------------------------------------------------------------------------


def _normalize_path(raw: str) -> str:
    norm = (raw or "").strip().replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    return norm


def _classify_risky_file(relpath: str) -> tuple[DiffRiskSeverity, str] | None:
    """Return `(severity, reason)` if `relpath` is a risky executable/build/CI/hook/manifest file."""
    norm = _normalize_path(relpath)
    if not norm:
        return None
    p = PurePosixPath(norm)
    parts_low = tuple(seg.lower() for seg in p.parts)
    base = p.name
    base_low = base.lower()
    ext_low = p.suffix.lower()

    # Git hooks, git config, git attributes
    for idx, seg in enumerate(parts_low):
        if seg == ".git":
            rest = "/".join(parts_low[idx + 1 :])
            if rest.startswith("hooks/") or rest in ("config", "info/attributes"):
                return ("high", f"Touches git control file `{norm}`")
        if seg == ".husky" and idx < len(parts_low) - 1:
            return ("high", f"Touches git hook directory `.husky/` (`{norm}`)")
        if seg == ".github" and idx + 1 < len(parts_low) and parts_low[idx + 1] == "workflows":
            return ("high", f"Touches GitHub Actions workflow `{norm}`")

    if base_low in _HIGH_RISK_EXACT_BASENAMES:
        return ("high", f"Touches build/execution config `{base}`")

    if ext_low in _HIGH_RISK_EXTENSIONS:
        return ("high", f"Touches shell/launchd script `{base}`")

    if fnmatch.fnmatchcase(base_low, "install*.sh") or fnmatch.fnmatchcase(base_low, "install*.py"):
        return ("high", f"Touches install script `{base}`")

    if base_low == "dockerfile" or base_low.startswith("dockerfile.") or fnmatch.fnmatchcase(base_low, "dockerfile*"):
        return ("high", f"Touches container build file `{base}`")

    if fnmatch.fnmatchcase(base_low, "docker-compose*.yml") or fnmatch.fnmatchcase(base_low, "docker-compose*.yaml"):
        return ("high", f"Touches container compose config `{base}`")

    if base_low in _MEDIUM_RISK_EXACT_BASENAMES:
        return ("medium", f"Touches dependency/build manifest `{base}`")

    if fnmatch.fnmatchcase(base_low, "requirements*.txt"):
        return ("medium", f"Touches Python requirements manifest `{base}`")

    return None


def _is_manifest_file(relpath: str) -> str | None:
    norm = _normalize_path(relpath)
    base_low = PurePosixPath(norm).name.lower() if norm else ""
    if base_low in _MANIFEST_EXACT_BASENAMES:
        return base_low
    if fnmatch.fnmatchcase(base_low, "requirements*.txt"):
        return "requirements.txt"
    return None


def _detect_added_manifest_dependency(manifest_kind: str, line_text: str) -> str | None:
    stripped = line_text.strip()
    if not stripped or stripped.startswith(("#", "//", "/*", "*")):
        return None
    if manifest_kind == "requirements.txt":
        if stripped.startswith("-"):
            return None
        m = _REQ_TXT_DEP_RE.match(stripped)
        if m:
            return m.group(1)
        return None
    if manifest_kind == "package.json":
        m = _PKG_JSON_KV_RE.match(stripped)
        if m:
            key, val = m.group(1).strip(), m.group(2).strip()
            if key.lower() not in _PKG_JSON_NON_DEP_KEYS and _PKG_JSON_DEP_VAL_RE.search(val):
                return key
        return None
    if manifest_kind == "pyproject.toml":
        m_q = _PEP508_QUOTED_RE.match(stripped)
        if m_q:
            return m_q.group(1)
        m_t = _TOML_DEP_ASSIGN_RE.match(stripped)
        if m_t and m_t.group(1).lower() not in _TOML_NON_DEP_KEYS:
            return m_t.group(1)
        return None
    if manifest_kind in ("setup.py", "setup.cfg"):
        m_q = _PEP508_QUOTED_RE.match(stripped)
        if m_q:
            return m_q.group(1)
        if manifest_kind == "setup.cfg":
            m_r = _REQ_TXT_DEP_RE.match(stripped)
            if m_r and any(op in stripped for op in ("==", ">=", "<=", "~=", "!=", ">", "<")):
                return m_r.group(1)
        return None
    if manifest_kind == "cargo.toml":
        m_t = _TOML_DEP_ASSIGN_RE.match(stripped)
        if m_t and m_t.group(1).lower() not in _TOML_NON_DEP_KEYS:
            return m_t.group(1)
        return None
    if manifest_kind == "go.mod":
        m_g = _GO_MOD_DEP_RE.match(stripped)
        if m_g:
            return m_g.group(1)
        return None
    return None


def _is_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower().strip("[]").rstrip(".")
    if not h or h == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_loopback or ip.is_unspecified
    except ValueError:
        return False


def _unquote_yaml_scalar(value: str) -> str:
    """Exact mirror of `vault_index._unquote_yaml_scalar` (does NOT strip inline `#` comments)."""
    s = value.strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        return s[1:-1].strip()
    return s


def _parse_inline_yaml_list(value: str) -> list[str]:
    """Exact mirror of `vault_index._parse_inline_yaml_list`."""
    inner = value.strip()[1:-1].strip()
    if not inner:
        return []
    items: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    for ch in inner:
        if quote is not None:
            if ch == quote:
                quote = None
            else:
                buf.append(ch)
        elif ch in ('"', "'"):
            quote = ch
        elif ch == ",":
            item = "".join(buf).strip()
            if item:
                items.append(_unquote_yaml_scalar(item))
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(_unquote_yaml_scalar(tail))
    return items


def _strip_yaml_inline_comment(raw_val: str) -> str:
    """Leniently strip an unquoted trailing YAML `# ...` comment (used only on `old_sens` fail-closed)."""
    s = raw_val.strip()
    if not s:
        return ""
    if s[0] in ('"', "'"):
        quote = s[0]
        end_idx = -1
        i = 1
        n = len(s)
        while i < n:
            ch = s[i]
            if quote == '"' and ch == "\\" and i + 1 < n:
                i += 2
                continue
            if quote == "'" and ch == "'" and i + 1 < n and s[i + 1] == "'":
                i += 2
                continue
            if ch == quote:
                end_idx = i
                break
            i += 1
        if end_idx != -1:
            after = s[end_idx + 1 :].strip()
            if not after or after.startswith("#"):
                return s[1:end_idx].strip()
        return _INLINE_YAML_COMMENT_RE.sub("", s).strip()
    if s.startswith("#"):
        return ""
    return _INLINE_YAML_COMMENT_RE.sub("", s).strip()


def _extract_sensitivity_from_fm_lines(
    numbered_lines: Sequence[tuple[int, str]],
    *,
    allow_comment_strip: bool = False,
) -> tuple[str | None, int | None]:
    """Extract `(sensitivity_lower, 1_based_line)` from frontmatter lines matching `parse_frontmatter()`."""
    last_val: str | None = None
    last_line: int | None = None
    n = len(numbered_lines)
    i = 0
    while i < n:
        ln, line = numbered_lines[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        if ":" not in line or line[0].isspace():
            i += 1
            continue

        m_sens = _SENSITIVITY_COL0_LINE_RE.match(line)
        if m_sens is not None:
            val = m_sens.group(1).strip()
            block_indicator = _strip_yaml_inline_comment(val) if allow_comment_strip else val
            if block_indicator in (">", "|", ">-", "|-"):
                block_lines: list[str] = []
                i += 1
                while i < n and (
                    numbered_lines[i][1].startswith((" ", "\t")) or not numbered_lines[i][1].strip()
                ):
                    block_lines.append(numbered_lines[i][1].strip())
                    i += 1
                joiner = " " if block_indicator.startswith(">") else "\n"
                last_val = joiner.join(b for b in block_lines if b).strip().lower()
                last_line = ln
                continue

            if not val:
                items: list[str] = []
                i += 1
                while i < n:
                    sub = numbered_lines[i][1]
                    sub_s = sub.strip()
                    if not sub_s:
                        i += 1
                        continue
                    if sub_s.startswith("- "):
                        raw_item = sub_s[2:].strip()
                        item_val = (
                            _strip_yaml_inline_comment(raw_item)
                            if allow_comment_strip
                            else _unquote_yaml_scalar(raw_item)
                        )
                        if item_val:
                            items.append(item_val)
                        i += 1
                    elif sub.startswith((" ", "\t")):
                        i += 1
                    else:
                        break
                last_val = ", ".join(items).strip().lower() if items else ""
                last_line = ln
                continue

            if val.startswith("[") and val.endswith("]") and not val.startswith("[["):
                items = _parse_inline_yaml_list(val)
                last_val = ", ".join(x.strip() for x in items if x.strip()).lower()
            else:
                exact_val = _unquote_yaml_scalar(val).lower()
                if allow_comment_strip and exact_val != "strict":
                    cand = _strip_yaml_inline_comment(val)
                    if cand.startswith("[") and cand.endswith("]") and not cand.startswith("[["):
                        cand = ", ".join(x.strip() for x in _parse_inline_yaml_list(cand) if x.strip())
                    last_val = cand.lower() if cand.lower() == "strict" else exact_val
                else:
                    last_val = exact_val
            last_line = ln
            i += 1
            continue

        # Non-sensitivity column-0 key: consume associated block scalar / list lines exactly like parse_frontmatter().
        _, other_raw_val = line.split(":", 1)
        other_val = other_raw_val.strip()
        if other_val in (">", "|", ">-", "|-"):
            i += 1
            while i < n and (
                numbered_lines[i][1].startswith((" ", "\t")) or not numbered_lines[i][1].strip()
            ):
                i += 1
            continue
        if not other_val:
            i += 1
            while i < n:
                sub = numbered_lines[i][1]
                sub_s = sub.strip()
                if not sub_s:
                    i += 1
                    continue
                if sub_s.startswith("- ") or sub.startswith((" ", "\t")):
                    i += 1
                else:
                    break
            continue
        i += 1

    return last_val, last_line


def _extract_frontmatter_sensitivity(
    content: str | None,
    *,
    allow_comment_strip: bool = False,
) -> tuple[str | None, int | None]:
    """Extract `(sensitivity_value_lower, 1_based_line)` from leading YAML frontmatter (last-key-wins)."""
    if not isinstance(content, str):
        return None, None
    cleaned = content.lstrip("\ufeff")
    if not cleaned.startswith("---"):
        return None, None
    lines = cleaned.splitlines()
    if not lines or lines[0].strip() != "---":
        return None, None
    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() in ("---", "..."):
            end_idx = idx
            break
    if end_idx is None:
        return None, None
    numbered = [(idx + 1, lines[idx]) for idx in range(1, end_idx)]
    return _extract_sensitivity_from_fm_lines(
        numbered,
        allow_comment_strip=allow_comment_strip,
    )


def _unquote_diff_path(raw: str) -> str:
    s = raw.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return s


def _strip_diff_ab_prefix(raw: str) -> str:
    s = _unquote_diff_path(raw)
    if s in ("/dev/null", "dev/null"):
        return ""
    if s.startswith(("a/", "b/")):
        s = s[2:]
    return _normalize_path(s)


def _parse_diff_git_header_paths(line: str) -> list[str]:
    """Extract normalized `(a_path, b_path)` from a `diff --git ...` header line."""
    rest = line[len("diff --git ") :].strip()
    if not rest:
        return []
    tokens: list[str] = []
    if rest.startswith('"'):
        i = 0
        n = len(rest)
        while i < n and len(tokens) < 2:
            while i < n and rest[i].isspace():
                i += 1
            if i >= n:
                break
            if rest[i] == '"':
                buf: list[str] = []
                i += 1
                while i < n:
                    ch = rest[i]
                    if ch == "\\" and i + 1 < n:
                        buf.append(rest[i + 1])
                        i += 2
                        continue
                    if ch == '"':
                        i += 1
                        break
                    buf.append(ch)
                    i += 1
                tokens.append("".join(buf))
            else:
                j = i
                while j < n and not rest[j].isspace():
                    j += 1
                tokens.append(rest[i:j])
                i = j
    elif rest.startswith("a/") and " b/" in rest:
        lhs, rhs = rest.split(" b/", 1)
        tokens = [lhs, f"b/{rhs}"]
    else:
        tokens = rest.split(None, 1)
    out: list[str] = []
    for tok in tokens:
        p = _strip_diff_ab_prefix(tok)
        if p and p not in out:
            out.append(p)
    return out


def _find_diff_frontmatter_end(
    by_ln: Mapping[int, str],
    *,
    has_hunk_header: bool,
) -> int:
    """Determine the last 1-based line belonging to leading YAML frontmatter in a parsed diff side."""
    if not by_ln:
        return 0
    sorted_lns = sorted(by_ln)
    if has_hunk_header and 1 in by_ln:
        if by_ln[1].lstrip("\ufeff").strip() != "---":
            return 0
        prev_ln = 1
        for ln in sorted_lns:
            if ln < 2:
                continue
            if by_ln[ln].strip() in ("---", "..."):
                return ln - 1
            if ln > prev_ln + 1:
                return prev_ln
            prev_ln = ln
        return prev_ln

    # Line 1 not present in diff (or hunk-less fragment): stop before first `---`/`...`
    # closing delimiter, or at the end of the first contiguous top-of-file hunk (<= line 80).
    if sorted_lns[0] > 80:
        return 0
    first_start = sorted_lns[0]
    prev_ln = first_start
    for ln in sorted_lns:
        if ln > first_start and by_ln[ln].strip() in ("---", "..."):
            return ln - 1
        if ln > prev_ln + 1:
            return prev_ln
        prev_ln = ln
    return prev_ln


def _extract_diff_side_frontmatter_sensitivity(
    by_ln: Mapping[int, str],
    *,
    has_hunk_header: bool,
    allow_comment_strip: bool = False,
) -> tuple[str | None, int | None]:
    """Return `(last_sensitivity_lower, 1_based_line)` strictly within frontmatter lines of `by_ln`."""
    fm_end = _find_diff_frontmatter_end(by_ln, has_hunk_header=has_hunk_header)
    if fm_end < 1:
        return None, None
    min_ln = 2 if (has_hunk_header and 1 in by_ln) else 1
    numbered = [(ln, by_ln[ln]) for ln in sorted(by_ln) if min_ln <= ln <= fm_end]
    return _extract_sensitivity_from_fm_lines(
        numbered,
        allow_comment_strip=allow_comment_strip,
    )


@dataclass(frozen=True)
class _ParsedDiff:
    added: list[tuple[int, str]]
    removed: list[tuple[int, str]]
    first_new_line: int | None
    header_paths: list[str]
    old_by_ln: dict[int, str]
    new_by_ln: dict[int, str]
    has_hunk_header: bool


def _extract_entry(raw: Any) -> DiffRiskEntry:
    if isinstance(raw, DiffRiskEntry):
        return raw
    if isinstance(raw, Mapping):
        path = str(raw.get("path") or raw.get("real_relpath") or raw.get("relpath") or "")
        diff = str(
            raw.get("unified_diff")
            or raw.get("diff")
            or raw.get("diff_preview")
            or raw.get("diff_excerpt")
            or ""
        )
        old_c = raw.get("old_content")
        if old_c is None:
            old_c = raw.get("before_content")
        new_c = raw.get("new_content")
        if new_c is None:
            new_c = raw.get("after_content")
        if new_c is None:
            new_c = raw.get("restored_content")
        status = str(raw.get("status") or raw.get("action") or "modified")
        return DiffRiskEntry(
            path=path,
            unified_diff=diff,
            old_content=old_c if isinstance(old_c, str) else None,
            new_content=new_c if isinstance(new_c, str) else None,
            status=status,
        )
    path = str(
        getattr(raw, "path", None)
        or getattr(raw, "real_relpath", None)
        or getattr(raw, "relpath", None)
        or ""
    )
    diff = str(
        getattr(raw, "unified_diff", None)
        or getattr(raw, "diff_preview", None)
        or getattr(raw, "diff_excerpt", None)
        or ""
    )
    old_c = getattr(raw, "old_content", None)
    new_c = getattr(raw, "new_content", None)
    if new_c is None:
        new_c = getattr(raw, "restored_content", None)
    status = str(getattr(raw, "status", None) or getattr(raw, "action", None) or "modified")
    return DiffRiskEntry(
        path=path,
        unified_diff=diff,
        old_content=old_c if isinstance(old_c, str) else None,
        new_content=new_c if isinstance(new_c, str) else None,
        status=status,
    )


def _parse_diff_changes(entry: DiffRiskEntry) -> _ParsedDiff:
    """Parse hunk-aware diff changes, line maps, and git/rename target paths."""
    diff_text = entry.unified_diff
    if not diff_text and (entry.old_content is not None or entry.new_content is not None):
        old_text = entry.old_content or ""
        new_text = entry.new_content or ""
        diff_text = "".join(
            difflib.unified_diff(
                old_text.splitlines(keepends=True),
                new_text.splitlines(keepends=True),
                fromfile=f"a/{entry.path}",
                tofile=f"b/{entry.path}",
            )
        )

    added: list[tuple[int, str]] = []
    removed: list[tuple[int, str]] = []
    header_paths: list[str] = []
    old_by_ln: dict[int, str] = {}
    new_by_ln: dict[int, str] = {}
    first_new_line: int | None = None
    has_hunk_header = False

    def _add_header_path(candidate: str) -> None:
        if candidate and candidate not in header_paths:
            header_paths.append(candidate)

    old_ln = 1
    new_ln = 1
    old_rem = 0
    new_rem = 0
    in_hunk = False

    for raw_line in diff_text.splitlines():
        m_hunk = _HUNK_HEADER_RE.match(raw_line)
        if m_hunk:
            has_hunk_header = True
            old_ln = max(1, int(m_hunk.group(1)))
            old_rem = int(m_hunk.group(2)) if m_hunk.group(2) is not None else 1
            new_ln = max(1, int(m_hunk.group(3)))
            new_rem = int(m_hunk.group(4)) if m_hunk.group(4) is not None else 1
            in_hunk = old_rem > 0 or new_rem > 0
            continue

        if in_hunk:
            if raw_line.startswith("\\ No newline"):
                continue
            if raw_line.startswith("+"):
                text = raw_line[1:]
                if first_new_line is None:
                    first_new_line = new_ln
                added.append((new_ln, text))
                new_by_ln[new_ln] = text
                new_ln += 1
                new_rem = max(0, new_rem - 1)
                if old_rem == 0 and new_rem == 0:
                    in_hunk = False
                continue
            if raw_line.startswith("-"):
                text = raw_line[1:]
                removed.append((old_ln, text))
                old_by_ln[old_ln] = text
                old_ln += 1
                old_rem = max(0, old_rem - 1)
                if old_rem == 0 and new_rem == 0:
                    in_hunk = False
                continue
            if raw_line.startswith(" "):
                text = raw_line[1:]
                old_by_ln[old_ln] = text
                new_by_ln[new_ln] = text
                old_ln += 1
                new_ln += 1
                old_rem = max(0, old_rem - 1)
                new_rem = max(0, new_rem - 1)
                if old_rem == 0 and new_rem == 0:
                    in_hunk = False
                continue
            if raw_line == "" and old_rem > 0 and new_rem > 0:
                old_by_ln[old_ln] = ""
                new_by_ln[new_ln] = ""
                old_ln += 1
                new_ln += 1
                old_rem -= 1
                new_rem -= 1
                if old_rem == 0 and new_rem == 0:
                    in_hunk = False
                continue
            # Non-hunk header line encountered after an under-filled hunk.
            in_hunk = False

        # Outside a hunk: parse git/diff headers and extract target paths.
        if raw_line.startswith("diff --git "):
            for p in _parse_diff_git_header_paths(raw_line):
                _add_header_path(p)
            continue
        if raw_line.startswith(("rename from ", "rename to ", "copy from ", "copy to ")):
            _, _, rest = raw_line.partition(" ")
            _, _, path_part = rest.partition(" ")
            _add_header_path(_strip_diff_ab_prefix(path_part))
            continue
        if raw_line.startswith("+++ "):
            path_part = raw_line[4:].split("\t", 1)[0]
            _add_header_path(_strip_diff_ab_prefix(path_part))
            continue
        if raw_line.startswith("--- ") or raw_line in ("+++", "---"):
            continue
        if raw_line.startswith(
            (
                "index ",
                "old mode ",
                "new mode ",
                "new file mode ",
                "deleted file mode ",
                "similarity index ",
                "dissimilarity index ",
                "Binary files ",
                "\\ No newline",
            )
        ):
            continue
        # Hunk-less unified diff fragment fallback.
        if raw_line.startswith("+"):
            text = raw_line[1:]
            if first_new_line is None:
                first_new_line = new_ln
            added.append((new_ln, text))
            new_by_ln[new_ln] = text
            new_ln += 1
        elif raw_line.startswith("-"):
            text = raw_line[1:]
            removed.append((old_ln, text))
            old_by_ln[old_ln] = text
            old_ln += 1
        elif raw_line.startswith(" "):
            text = raw_line[1:]
            old_by_ln[old_ln] = text
            new_by_ln[new_ln] = text
            old_ln += 1
            new_ln += 1

    return _ParsedDiff(
        added=added,
        removed=removed,
        first_new_line=first_new_line,
        header_paths=header_paths,
        old_by_ln=old_by_ln,
        new_by_ln=new_by_ln,
        has_hunk_header=has_hunk_header,
    )


# ---------------------------------------------------------------------------
# Public Scanner Entrypoint
# ---------------------------------------------------------------------------


def scan_diff_risks(entries: Sequence[Any]) -> DiffRiskReport:
    """Deterministically scan staged diff entries for risky files, primitives, and tampering.

    Pure stdlib, $0, zero network I/O, always safe to run before Layer 2 or apply.
    """
    flags: list[DiffRiskFlag] = []
    seen_keys: set[tuple[str, str, int | None, str]] = set()

    def _emit(
        *,
        code: str,
        severity: DiffRiskSeverity,
        path: str,
        line: int | None,
        title: str,
        detail: str,
        snippet: str = "",
    ) -> None:
        if len(flags) >= MAX_FLAGS_PER_REPORT:
            return
        dedup_key = (code, path, line, title)
        if dedup_key in seen_keys:
            return
        seen_keys.add(dedup_key)
        flags.append(
            DiffRiskFlag(
                code=code,
                severity=severity,
                path=path,
                line=line,
                title=title,
                detail=detail,
                snippet=snippet,
            )
        )

    for raw_entry in entries:
        entry = _extract_entry(raw_entry)
        parsed_diff = _parse_diff_changes(entry)
        added_lines = parsed_diff.added
        removed_lines = parsed_diff.removed
        first_new_line = parsed_diff.first_new_line

        norm_path = _normalize_path(entry.path)
        target_paths: list[str] = []
        if norm_path:
            target_paths.append(norm_path)
        for hp in parsed_diff.header_paths:
            if hp and hp not in target_paths:
                target_paths.append(hp)
        if not target_paths:
            continue
        if not norm_path:
            norm_path = target_paths[0]

        # 1. Risky file touched (classify entry path AND all git/rename/copy/+++ target paths)
        for cand_path in target_paths:
            risky_file = _classify_risky_file(cand_path)
            if risky_file is not None:
                sev, reason = risky_file
                anchor_line = (
                    first_new_line
                    if first_new_line is not None
                    else (1 if entry.status.lower() != "deleted" else None)
                )
                _emit(
                    code="risky_file_touched",
                    severity=sev,
                    path=cand_path,
                    line=anchor_line,
                    title=f"Risky file touched ({PurePosixPath(cand_path).name})",
                    detail=reason,
                    snippet=f"{entry.status}: {cand_path}",
                )

        manifest_kind: str | None = None
        for cand_path in target_paths:
            manifest_kind = _is_manifest_file(cand_path)
            if manifest_kind is not None:
                break

        # 2. Risky primitives, external URLs/IPs, and manifest dependencies in added (`+`) lines
        for line_no, text in added_lines:
            # 2a. Execution, network, obfuscation, and privilege primitives
            for prim_name, prim_sev, prim_re, prim_title in _RISKY_PRIMITIVE_RULES:
                if prim_re.search(text):
                    _emit(
                        code="risky_primitive_added",
                        severity=prim_sev,
                        path=norm_path,
                        line=line_no,
                        title=f"{prim_title} (`{prim_name}`)",
                        detail=f"Added risky primitive `{prim_name}` on line {line_no}.",
                        snippet=text,
                    )

            # 2b. External HTTP(S) URLs
            for url_m in _HTTP_URL_RE.finditer(text):
                raw_url = url_m.group(0).rstrip(".,;:!?")
                try:
                    parsed = urllib.parse.urlsplit(raw_url)
                    host = parsed.hostname or ""
                except ValueError:
                    host = ""
                if host and not _is_loopback_host(host):
                    _emit(
                        code="external_url_added",
                        severity="medium",
                        path=norm_path,
                        line=line_no,
                        title=f"Added external URL (`{host}`)",
                        detail=f"Added non-loopback HTTP(S) URL targeting `{host}` on line {line_no}.",
                        snippet=text,
                    )

            # 2c. Non-loopback IPv4 literals
            for ip_m in _IPV4_RE.finditer(text):
                cand_ip = ip_m.group(1)
                try:
                    ip_obj = ipaddress.IPv4Address(cand_ip)
                except ValueError:
                    continue
                if not ip_obj.is_loopback and not ip_obj.is_unspecified:
                    _emit(
                        code="external_ip_added",
                        severity="medium",
                        path=norm_path,
                        line=line_no,
                        title=f"Added non-loopback IP (`{cand_ip}`)",
                        detail=f"Added non-loopback IPv4 address `{cand_ip}` on line {line_no}.",
                        snippet=text,
                    )

            # 2d. New dependencies added to manifest files
            if manifest_kind is not None:
                dep_name = _detect_added_manifest_dependency(manifest_kind, text)
                if dep_name is not None:
                    _emit(
                        code="manifest_dependency_added",
                        severity="high",
                        path=norm_path,
                        line=line_no,
                        title=f"Added dependency `{dep_name}` in {PurePosixPath(norm_path).name}",
                        detail=f"Added package dependency `{dep_name}` on line {line_no}.",
                        snippet=text,
                    )

        # 3a. Removed or downgraded `sensitivity: strict` frontmatter (last-key-wins, scoped to YAML frontmatter)
        if entry.old_content is not None:
            old_sens, old_sens_ln = _extract_frontmatter_sensitivity(
                entry.old_content,
                allow_comment_strip=True,
            )
        else:
            old_sens, old_sens_ln = _extract_diff_side_frontmatter_sensitivity(
                parsed_diff.old_by_ln,
                has_hunk_header=parsed_diff.has_hunk_header,
                allow_comment_strip=True,
            )
        if entry.new_content is not None:
            new_sens, new_sens_ln = _extract_frontmatter_sensitivity(
                entry.new_content,
                allow_comment_strip=False,
            )
        else:
            new_sens, new_sens_ln = _extract_diff_side_frontmatter_sensitivity(
                parsed_diff.new_by_ln,
                has_hunk_header=parsed_diff.has_hunk_header,
                allow_comment_strip=False,
            )

        if old_sens == "strict" and new_sens != "strict":
            anchor_ln = new_sens_ln if new_sens is not None else old_sens_ln
            if new_sens is not None:
                display_sens = new_sens if new_sens else "(empty)"
                detail_msg = f"Frontmatter sensitivity changed from `strict` to `{display_sens}`."
                snippet_txt = (
                    parsed_diff.new_by_ln.get(new_sens_ln, f"sensitivity: {display_sens}")
                    if new_sens_ln is not None
                    else f"sensitivity: {display_sens}"
                )
            else:
                detail_msg = "Frontmatter `sensitivity: strict` tag was removed."
                snippet_txt = (
                    parsed_diff.old_by_ln.get(old_sens_ln, "sensitivity: (removed)")
                    if old_sens_ln is not None
                    else "sensitivity: (removed)"
                )
            _emit(
                code="sensitivity_downgraded",
                severity="high",
                path=norm_path,
                line=anchor_ln,
                title="STRICT sensitivity frontmatter removed or downgraded",
                detail=detail_msg,
                snippet=snippet_txt,
            )

        # 3b. Diff hunk touching/altering/removing `[SECRET_REDACTED]` or `[LOCAL_PATH_REDACTED]` lines
        tampered_marker_lines: set[int] = set()
        for ln, txt in added_lines:
            m_mk = _REDACTION_MARKER_RE.search(txt)
            if m_mk:
                tampered_marker_lines.add(ln)
                _emit(
                    code="redaction_marker_tampered",
                    severity="high",
                    path=norm_path,
                    line=ln,
                    title=f"Diff touches {m_mk.group(0)} marker",
                    detail=f"Added/modified diff line {ln} contains {m_mk.group(0)}.",
                    snippet=txt,
                )
        for ln, txt in removed_lines:
            m_mk = _REDACTION_MARKER_RE.search(txt)
            if m_mk and ln not in tampered_marker_lines:
                _emit(
                    code="redaction_marker_tampered",
                    severity="high",
                    path=norm_path,
                    line=ln,
                    title=f"Diff alters or removes {m_mk.group(0)} line",
                    detail=f"Removed/altered diff line {ln} touched {m_mk.group(0)}.",
                    snippet=txt,
                )

    has_high = any(f.severity == "high" for f in flags)
    risk_level: DiffRiskLevel = "high" if has_high else ("medium" if flags else "clean")
    return DiffRiskReport(
        clean=len(flags) == 0,
        risk_level=risk_level,
        flag_count=len(flags),
        flags=tuple(flags),
    )


__all__ = [
    "DIFF_RISK_SCHEMA_VERSION",
    "DiffRiskEntry",
    "DiffRiskFlag",
    "DiffRiskLevel",
    "DiffRiskReport",
    "DiffRiskSeverity",
    "sanitize_diff_snippet",
    "scan_diff_risks",
]
