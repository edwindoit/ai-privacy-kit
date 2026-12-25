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
_PROVIDER_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_-])("
    r"gh[pousr]_[A-Za-z0-9_]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[bapser]-[A-Za-z0-9-]{10,}"
    r"|xapp-\d-[A-Za-z0-9-]{10,}"
    r"|sk-(?:ant-|proj-|live-|test-|svcacct-)?[A-Za-z0-9_-]{16,}"
    r"|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|whsec_[A-Za-z0-9+/=_-]{16,}"
    r"|AIza[0-9A-Za-z_-]{30,}"
    r"|A(?:KIA|SIA)[0-9A-Z]{16}"
    r"|glpat-[A-Za-z0-9_-]{16,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|ph[cx]_[A-Za-z0-9]{20,}"
    r"|bot\d{8,11}:[A-Za-z0-9_-]{30,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r")(?![A-Za-z0-9_-])"
)
_AUTH_HEADER_RE = re.compile(
    r"\b(Bearer|Basic)[ \t]+([A-Za-z0-9._~+/=-]{8,})(?![A-Za-z0-9._~+/=-])",
    re.IGNORECASE,
)
_LABELED_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9])(api[_-]?key|api[_-]?secret|client[_-]?secret|access[_-]?token|refresh[_-]?token|"
    r"auth[_-]?token|bearer[_-]?token|secret[_-]?key|private[_-]?key|password|passwd|passphrase|token|secret)"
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
    cleaned = _PROVIDER_SECRET_RE.sub("[SECRET_REDACTED]", cleaned)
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

_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")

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

_SENSITIVITY_STRICT_LINE_RE = re.compile(
    r"^[ \t]*sensitivity[ \t]*:[ \t]*[\"']?strict[\"']?[ \t]*(?:#.*)?$",
    re.IGNORECASE,
)
_SENSITIVITY_ANY_LINE_RE = re.compile(
    r"^[ \t]*sensitivity[ \t]*:[ \t]*[\"']?([A-Za-z0-9_-]+)[\"']?[ \t]*(?:#.*)?$",
    re.IGNORECASE,
)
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


def _extract_frontmatter_sensitivity(content: str | None) -> tuple[str | None, int | None]:
    """Extract `(sensitivity_value_lower, 1_based_line)` from leading YAML frontmatter, if any."""
    if not isinstance(content, str) or not content.startswith("---"):
        return None, None
    lines = content.splitlines()
    if not lines or lines[0].strip() != "---":
        return None, None
    for idx in range(1, min(len(lines), 80)):
        line = lines[idx]
        if line.strip() in ("---", "..."):
            break
        m = _SENSITIVITY_ANY_LINE_RE.match(line)
        if m:
            return m.group(1).strip().lower(), idx + 1
    return None, None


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


def _parse_diff_changes(entry: DiffRiskEntry) -> tuple[list[tuple[int, str]], list[tuple[int, str]], int | None]:
    """Parse `(added_lines, removed_lines, first_new_line)` from unified diff or old/new content."""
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
    first_new_line: int | None = None

    old_ln = 1
    new_ln = 1
    for raw_line in diff_text.splitlines():
        m_hunk = _HUNK_HEADER_RE.match(raw_line)
        if m_hunk:
            old_ln = max(1, int(m_hunk.group(1)))
            new_ln = max(1, int(m_hunk.group(2)))
            continue
        if raw_line.startswith("+++ ") or raw_line.startswith("--- ") or raw_line in ("+++", "---"):
            continue
        if raw_line.startswith("\\ No newline"):
            continue
        if raw_line.startswith("+"):
            if first_new_line is None:
                first_new_line = new_ln
            added.append((new_ln, raw_line[1:]))
            new_ln += 1
        elif raw_line.startswith("-"):
            removed.append((old_ln, raw_line[1:]))
            old_ln += 1
        elif raw_line.startswith(" "):
            old_ln += 1
            new_ln += 1

    return added, removed, first_new_line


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
        norm_path = _normalize_path(entry.path)
        if not norm_path:
            continue

        added_lines, removed_lines, first_new_line = _parse_diff_changes(entry)

        # 1. Risky file touched
        risky_file = _classify_risky_file(norm_path)
        if risky_file is not None:
            sev, reason = risky_file
            anchor_line = first_new_line if first_new_line is not None else (1 if entry.status.lower() != "deleted" else None)
            _emit(
                code="risky_file_touched",
                severity=sev,
                path=norm_path,
                line=anchor_line,
                title=f"Risky file touched ({PurePosixPath(norm_path).name})",
                detail=reason,
                snippet=f"{entry.status}: {norm_path}",
            )

        manifest_kind = _is_manifest_file(norm_path)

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

        # 3a. Removed or downgraded `sensitivity: strict` frontmatter
        removed_strict = [
            (ln, txt) for ln, txt in removed_lines if _SENSITIVITY_STRICT_LINE_RE.match(txt)
        ]
        added_strict = [
            (ln, txt) for ln, txt in added_lines if _SENSITIVITY_STRICT_LINE_RE.match(txt)
        ]
        added_other_sens = [
            (ln, txt)
            for ln, txt in added_lines
            if _SENSITIVITY_ANY_LINE_RE.match(txt) and not _SENSITIVITY_STRICT_LINE_RE.match(txt)
        ]
        flagged_sensitivity = False
        if removed_strict and not added_strict:
            if added_other_sens:
                anchor_ln, snippet_txt = added_other_sens[0]
                detail_msg = "Frontmatter sensitivity was downgraded from `strict`."
            else:
                anchor_ln, snippet_txt = removed_strict[0]
                detail_msg = "Frontmatter `sensitivity: strict` tag was removed."
            _emit(
                code="sensitivity_downgraded",
                severity="high",
                path=norm_path,
                line=anchor_ln,
                title="STRICT sensitivity frontmatter removed or downgraded",
                detail=detail_msg,
                snippet=snippet_txt,
            )
            flagged_sensitivity = True
        if not flagged_sensitivity and entry.old_content is not None and entry.new_content is not None:
            old_sens, old_sens_ln = _extract_frontmatter_sensitivity(entry.old_content)
            new_sens, new_sens_ln = _extract_frontmatter_sensitivity(entry.new_content)
            if old_sens == "strict" and new_sens != "strict":
                _emit(
                    code="sensitivity_downgraded",
                    severity="high",
                    path=norm_path,
                    line=new_sens_ln or old_sens_ln,
                    title="STRICT sensitivity frontmatter removed or downgraded",
                    detail=(
                        f"Frontmatter sensitivity changed from `strict` to `{new_sens}`."
                        if new_sens
                        else "Frontmatter `sensitivity: strict` tag was removed."
                    ),
                    snippet=f"sensitivity: {new_sens or '(removed)'}",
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
