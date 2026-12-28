"""Portable Local GLiNER Prose-Only Learner (0 cloud bytes for vault prose, 0 daytime RAM, 0 code FPs).

Scans only markdown/text prose files in local vault mirrors (skipping `code`
mirrors, `.git/`, symlinks, hard-locked secret files, and STRICT files),
strips YAML frontmatter, fenced/inline code, and URLs, splits prose into
overlapping <=220-word chunks (avoiding GLiNER's 384-token truncation), and
runs an isolated offline local GLiNER subprocess (`urchade/gliner_multi_pii-v1`,
`HF_HUB_OFFLINE=1`, `TRANSFORMERS_OFFLINE=1`, `HF_DATASETS_OFFLINE=1`, proxy
env vars stripped, `local_files_only=True`, `shell=False`) detecting ONLY
`["person"]`.

When weights are not yet cached locally and `allow_model_download=True`, a
separate Phase-0 prefetch subprocess (`shell=False`, `HF_HUB_DISABLE_TELEMETRY=1`,
`DO_NOT_TRACK=1`) downloads ONLY the public HuggingFace weights while receiving
zero vault paths, zero filenames, and zero vault text. Phase 1 (prose scan)
ALWAYS runs strictly offline so zero vault prose can ever touch the network.

Applies a strict differential check against `gateway.core.person_scorer` plus
an anti-false-positive hygiene filter before atomically persisting newly missed
person names to a `0600` `O_NOFOLLOW` JSON store (`learned_entities.v1`).

Provides a fast `< 1 ms` `(ino, mtime_ns, size)`-cached loader
(`load_learned_person_names`) consumed exclusively by `vault`-profile mirror
syncs (never `code` mirrors).
"""

from __future__ import annotations

import contextlib
import dataclasses
import errno
import fcntl
import hashlib
import importlib.util
import json
import logging
import os
import re
import signal
import site
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence

from .contracts import ContractValidationError, CoreGatewayError, SensitivityLevel
from .control_center import ControlCenterStore, is_local_only_lockdown
from .masked_mirror import (
    MirrorProjectRegistry,
    _atomic_write_nofollow,
    _is_hard_locked_secret_file,
    classify_note_sensitivity,
    resolve_strict_override,
)
from .person_scorer import (
    UNAMBIGUOUS_GIVEN_NAMES,
    UNAMBIGUOUS_SURNAMES,
    _COMMON_WORDS as _PS_COMMON_WORDS,
    _MONTHS_AND_DAYS as _PS_MONTHS_AND_DAYS,
    _TECH_PLACE_ORG_ANTI as _PS_TECH_PLACE_ORG_ANTI,
    score_person_spans,
)
from .router import parse_frontmatter
from .telemetry import (
    is_macos_system_root_symlink,
    open_parent_dir_nofollow,
    reject_symlinks,
    utc_now_iso,
    validate_executable_path_nofollow,
)

_LOGGER = logging.getLogger(__name__)

LEARNED_ENTITIES_SCHEMA_VERSION = "learned_entities.v1"
DEFAULT_GLINER_MODEL = "urchade/gliner_multi_pii-v1"
DEFAULT_GLINER_THRESHOLD = 0.72
DEFAULT_CHUNK_WORDS = 220
DEFAULT_CHUNK_OVERLAP_WORDS = 25
DEFAULT_MAX_FILE_BYTES = 512 * 1024  # 512 KiB per note
MAX_STORE_BYTES = 8 * 1024 * 1024  # 8 MiB
MAX_LEARNED_NAMES = 25_000
DEFAULT_MAX_CHUNKS_PER_BATCH = 100
DEFAULT_WORKER_TIMEOUT_S = 450.0
DEFAULT_PREFETCH_TIMEOUT_S = 600.0
DEFAULT_TOTAL_TIMEOUT_S = 840.0
MAX_WORKER_STDOUT_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_WORKER_STDERR_BYTES = 64 * 1024  # 64 KiB

DEFAULT_STATE_RELPATH = Path(".local/state/ai-privacy-kit")
DEFAULT_STORE_FILENAME = "learned_entities.json"
DEFAULT_STORE_RELPATH = DEFAULT_STATE_RELPATH / DEFAULT_STORE_FILENAME
DEFAULT_CONTROL_SETTINGS_RELPATH = DEFAULT_STATE_RELPATH / "control-center.json"
DEFAULT_GLINER_SCHEDULE_LABEL = "Every 24h"

PROSE_EXTENSIONS: frozenset[str] = frozenset({".md", ".txt"})

SKIP_DIR_NAMES: frozenset[str] = frozenset({
    ".git",
    ".obsidian",
    ".trash",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    "_live",
    "dist",
    "build",
    "target",
    ".next",
    ".claude",
    ".gemini",
    ".agents",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
})

# Multi-language lowercase surname particles allowed inside multi-token names.
_NAME_PARTICLES: frozenset[str] = frozenset({
    "van", "de", "den", "der", "ter", "ten", "te", "'t", "\u2019t", "het", "op", "in",
    "uit", "aan", "bij", "voor", "onder", "over",
    "von", "zu", "zum", "zur", "an", "auf", "aus", "dem",
    "du", "des", "le", "la", "les",
    "del", "di", "da", "dei", "degli", "della", "dello", "delle", "dal", "dalla",
    "dos", "das", "do", "los", "las", "el",
    "af", "av", "al", "ben", "ibn", "bin", "bint",
})

# Leading honorific prefixes stripped from GLiNER candidates if accidentally included.
_LEADING_HONORIFIC_RE = re.compile(
    r"^(?:(?:mr|mrs|ms|mx|dr|dra|prof|sir|lady|rev|dhr|mevr|mw|meneer|mevrouw|heer|"
    r"ir|drs|ing|herr|herrn|frau|mme|mlle|monsieur|madame|mademoiselle|"
    r"sr|sra|srta|dott|sig|signor|signora|avv|eng|m)\.?)\s+",
    re.IGNORECASE,
)

# Prose cleaning patterns.
_FENCE_LINE_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})")
_INLINE_CODE_RE = re.compile(r"(`+)(?:(?!\1).)+?\1")
_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_HTML_TAG_RE = re.compile(r"</?[A-Za-z][A-Za-z0-9_-]*(?:\s[^<>]{0,2000})?/?>")
_MD_IMAGE_RE = re.compile(r"!\[[^\[\]\r\n]{0,500}\]\([^)\r\n]{0,2000}\)")
_MD_LINK_RE = re.compile(r"\[([^\[\]\r\n]{1,500})\]\([^)\r\n]{0,2000}\)")
_EMBED_WIKILINK_RE = re.compile(r"!\[\[[^\[\]\r\n]{1,500}\]\]")
_WIKILINK_RE = re.compile(r"\[\[([^\[\]\r\n]{1,500})\]\]")
_URL_RE = re.compile(
    r"(?:https?://|ftp://|mailto:|file://|www\.)[^\s<>\"'`)\]]+",
    re.IGNORECASE,
)
_ANGLE_URL_RE = re.compile(r"<(?:https?://|mailto:)[^>\s]+>", re.IGNORECASE)
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}"
)

# Hygiene validation patterns.
_CAMEL_INTERNAL_RE = re.compile(r"[a-z\u00e0-\u00f6\u00f8-\u00ff][A-Z\u00c0-\u00d6\u00d8-\u00de]")
_MC_SURNAME_RE = re.compile(
    r"^Mc[A-Z\u00c0-\u00d6\u00d8-\u00de][a-z\u00e0-\u00f6\u00f8-\u00ff]{2,}$"
)
_TITLE_SUBPART_RE = re.compile(
    r"^[A-Z\u00c0-\u00d6\u00d8-\u00de][a-z\u00e0-\u00f6\u00f8-\u00ff]+$"
)
_APOSTROPHE_PREFIX_RE = re.compile(
    r"^(?:[ODL]|Mc)['\u2019][A-Z\u00c0-\u00d6\u00d8-\u00de][a-z\u00e0-\u00f6\u00f8-\u00ff]{2,}$"
)
_IBAN_PREFIX_RE = re.compile(r"^[A-Z]{2}\d{2}[A-Z0-9]{10,}$")
_SECRET_LIKE_RE = re.compile(
    r"(?:REDACTED|PERSON_|ORG_|LOC_|EMAIL_|PHONE_|IBAN_|SECRET_|^sk-|^gh[pousr]_|^xox[bapser]-|^AIza|^AKIA)",
    re.IGNORECASE,
)
_SAFE_HF_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,127})?$")

# Explicit anti-false-positive lexicons (code/tech, days/months, cities, headings, orgs, stopwords).
_CODE_TECH_ANTI: frozenset[str] = frozenset({
    "api", "cli", "sdk", "sql", "sqlite", "json", "jsonl", "yaml", "toml",
    "html", "css", "scss", "http", "https", "ssh", "tls", "ssl", "tcp", "udp",
    "dns", "mcp", "llm", "nlp", "ner", "pii", "ocr", "pdf", "csv", "xlsx",
    "git", "github", "gitlab", "python", "rust", "golang", "node", "nodejs",
    "docker", "kubernetes", "linux", "macos", "windows", "ios", "android",
    "chrome", "safari", "firefox", "slack", "whatsapp", "telegram", "gmail",
    "outlook", "obsidian", "notion", "linear", "jira", "figma", "miro",
    "stripe", "bitwarden", "tailscale", "cloudflare", "vercel",
    "supabase", "postgres", "postgresql", "redis", "nginx", "caddy",
    "fastapi", "django", "flask", "react", "nextjs", "svelte", "tailwind",
    "pytest", "unittest", "venv", "pip", "brew", "homebrew", "launchd",
    "launchctl", "seatbelt", "sandbox", "airlock", "gateway", "mirror",
    "proxy", "router", "vault", "index", "config", "settings", "server",
    "client", "worker", "daemon", "service", "module", "plugin", "hook",
    "script", "prompt", "token", "model", "agent", "subagent", "thread",
    "session", "cache", "store", "ledger", "audit", "schema", "table",
    "query", "digest", "routine", "cron", "backup", "sync", "diff", "patch",
    "merge", "commit", "branch", "repo", "project", "workspace", "dashboard",
    "gliner", "ollama", "llama", "claude", "anthropic", "openai",
    "gemini", "codex", "grok", "chatgpt", "perplexity", "deepseek", "qwen",
    "gemma", "deberta", "huggingface", "torch", "pytorch", "onnx",
    "typescript", "javascript", "markdown", "regex", "stdlib", "subprocess",
    "endpoint", "webhook", "payload", "stdout", "stderr", "stdin",
})

_MONTHS_DAYS_ANTI: frozenset[str] = frozenset({
    "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
    "maandag", "dinsdag", "woensdag", "donderdag", "vrijdag", "zaterdag", "zondag",
    "montag", "dienstag", "mittwoch", "donnerstag", "freitag", "samstag", "sonntag",
    "lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche",
    "january", "february", "march", "april", "may", "june", "july", "august",
    "september", "october", "november", "december",
    "januari", "februari", "maart", "mei", "juni", "juli", "augustus", "oktober",
    "januar", "februar", "m\u00e4rz", "maerz", "dezember",
    "janvier", "f\u00e9vrier", "fevrier", "mars", "avril", "mai", "juin", "juillet",
    "ao\u00fbt", "aout", "septembre", "octobre", "novembre", "d\u00e9cembre", "decembre",
    "today", "tomorrow", "yesterday", "vandaag", "morgen", "gisteren", "heute", "gestern", "demain",
}) | _PS_MONTHS_AND_DAYS

_CITY_PLACE_ANTI: frozenset[str] = frozenset({
    "amsterdam", "rotterdam", "utrecht", "eindhoven", "groningen", "maastricht",
    "haarlem", "leiden", "delft", "nijmegen", "tilburg", "breda", "arnhem",
    "almere", "amersfoort", "hilversum", "zwolle", "enschede", "hague", "haag",
    "london", "paris", "berlin", "munich", "m\u00fcnchen", "hamburg", "frankfurt",
    "cologne", "k\u00f6ln", "brussels", "brussel", "antwerp", "antwerpen", "ghent",
    "gent", "zurich", "z\u00fcrich", "geneva", "vienna", "wien", "madrid",
    "barcelona", "rome", "milan", "milano", "lisbon", "dublin", "stockholm",
    "oslo", "copenhagen", "helsinki", "warsaw", "prague", "tokyo", "singapore",
    "sydney", "chicago", "boston", "seattle", "austin",
    "netherlands", "nederland", "holland", "germany", "deutschland", "france",
    "belgium", "belgi\u00eb", "belgie", "switzerland", "europe", "europa",
    "america", "asia", "africa",
})

_HEADING_DOC_ANTI: frozenset[str] = frozenset({
    "summary", "overview", "notes", "note", "meeting", "meetings", "agenda",
    "action", "actions", "items", "todo", "tasks", "task", "inbox", "backlog",
    "roadmap", "plan", "planning", "review", "status", "update", "updates",
    "report", "weekly", "daily", "monthly", "quarterly", "annual", "section",
    "chapter", "appendix", "introduction", "conclusion", "background", "context",
    "goals", "goal", "objectives", "next", "steps", "open", "questions",
    "decisions", "decision", "risks", "issues", "checklist", "template",
    "guide", "manual", "policy", "rules", "architecture", "design", "spec",
    "proposal", "draft", "final", "archive", "reference", "references",
    "resources", "links", "contacts", "people", "team", "clients", "projects",
    "work", "personal", "private", "health", "finance", "legal", "admin",
    "operations", "ops", "infrastructure", "security", "privacy", "billing",
    "invoice", "invoices", "budget", "contract", "contracts", "samenvatting",
    "overzicht", "notities", "actiepunten", "besluiten", "vragen", "bijlage",
})

_ORG_INSTITUTION_ANTI: frozenset[str] = frozenset({
    "bv", "nv", "llc", "inc", "ltd", "gmbh", "ag", "sarl", "sas", "corp",
    "corporation", "company", "holdings", "group", "partners", "capital",
    "ventures", "labs", "studio", "studios", "foundation", "stichting",
    "vereniging", "ministerie", "gemeente", "universiteit", "university",
    "hospital", "ziekenhuis", "clinic", "kliniek", "bank", "insurance",
    "verzekering", "school", "college", "institute", "instituut", "academy",
    "center", "centre", "department", "council", "committee", "board",
    "agency", "bureau", "authority",
})

_EDGE_STOPWORDS: frozenset[str] = frozenset({
    "the", "and", "for", "with", "from", "this", "that", "what", "when",
    "where", "which", "while", "about", "after", "before", "under", "above",
    "into", "onto", "over", "between", "through", "during", "without", "within",
    "however", "therefore", "because", "although", "please", "thanks", "thank",
    "hello", "dear", "regards", "best", "kind", "sincerely", "cheers",
    "groet", "groeten", "beste", "hallo", "bedankt", "een", "het", "voor",
    "met", "naar", "maar", "want", "omdat", "indien", "zoals", "alle", "meer",
    "zeer", "niet", "geen", "zijn", "wordt", "heeft", "kan", "moet", "zal",
    "ook", "nog", "wel", "dan", "als", "bij", "uit", "aan", "tot", "door",
    "tegen", "tussen", "onder", "boven", "binnen", "buiten", "zonder",
    "tijdens", "volgens", "wegens", "ondanks", "hoewel",
    "der", "die", "das", "und", "oder", "aber", "mit", "f\u00fcr", "von",
    "aus", "bei", "nach", "\u00fcber", "unter",
    "les", "des", "une", "pour", "avec", "dans", "sur", "par", "mais", "donc", "puis",
})

_COMBINED_TOKEN_ANTI: frozenset[str] = (
    _CODE_TECH_ANTI
    | _MONTHS_DAYS_ANTI
    | _CITY_PLACE_ANTI
    | _HEADING_DOC_ANTI
    | _ORG_INSTITUTION_ANTI
    | (_PS_TECH_PLACE_ORG_ANTI - UNAMBIGUOUS_GIVEN_NAMES - UNAMBIGUOUS_SURNAMES)
)

_COMMON_NON_NAME_WORDS: frozenset[str] = (
    _PS_COMMON_WORDS - UNAMBIGUOUS_GIVEN_NAMES - UNAMBIGUOUS_SURNAMES
)

# Phase-0 prefetch script: downloads ONLY public HuggingFace weights (ZERO vault paths/text).
_GLINER_PREFETCH_SCRIPT = r"""
import contextlib
import json
import sys

def main() -> int:
    raw = sys.stdin.read()
    payload = json.loads(raw)
    model_id = str(payload.get("model") or "urchade/gliner_multi_pii-v1")
    with contextlib.redirect_stdout(sys.stderr):
        from gliner import GLiNER
        GLiNER.from_pretrained(model_id, local_files_only=False)
    sys.stdout.write(json.dumps({"status": "ok", "model": model_id}, ensure_ascii=False))
    sys.stdout.flush()
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
"""

# Phase-1 prose-scan worker script: strictly offline (`local_files_only=True`, `["person"]` only).
_GLINER_WORKER_SCRIPT = r"""
import contextlib
import json
import sys

def main() -> int:
    raw = sys.stdin.read()
    payload = json.loads(raw)
    model_id = str(payload.get("model") or "urchade/gliner_multi_pii-v1")
    labels = [str(x) for x in (payload.get("labels") or ["person"])]
    threshold = float(payload.get("threshold", 0.72))
    chunks = payload.get("chunks") or []

    # Redirect any library banner/progress stdout noise to stderr so stdout stays pure JSON.
    with contextlib.redirect_stdout(sys.stderr):
        from gliner import GLiNER
        def _fallback_to_cpu(cur_model):
            try:
                return cur_model.to("cpu")
            except Exception:
                return GLiNER.from_pretrained(model_id, local_files_only=True)

        model = GLiNER.from_pretrained(model_id, local_files_only=True)
        use_mps = False
        try:
            import torch
            if hasattr(torch, "backends") and hasattr(torch.backends, "mps") and torch.backends.mps.is_available():
                model = model.to("mps")
                use_mps = True
        except Exception:
            use_mps = False
            model = _fallback_to_cpu(model)
        results = []
        for chunk in chunks:
            text = str(chunk or "")
            if not text.strip():
                results.append([])
                continue
            try:
                preds = model.predict_entities(text, labels, threshold=threshold)
            except Exception:
                if not use_mps:
                    raise
                model = _fallback_to_cpu(model)
                use_mps = False
                preds = model.predict_entities(text, labels, threshold=threshold)
            cleaned = []
            for ent in preds or []:
                cleaned.append({
                    "text": str(ent.get("text", "")),
                    "label": str(ent.get("label", "")),
                    "score": float(ent.get("score", 0.0)),
                    "start": int(ent.get("start", -1)),
                    "end": int(ent.get("end", -1)),
                })
            results.append(cleaned)

    sys.stdout.write(json.dumps({"status": "ok", "model": model_id, "results": results}, ensure_ascii=False))
    sys.stdout.flush()
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
"""


_SAFE_WORKER_ERROR_CODE_RE = re.compile(
    r"^(?:worker_exit_code=-?\d+|worker_timeout|worker_output_too_large|"
    r"worker_invalid_json|worker_exec_error|prefetch_exit_code=-?\d+|"
    r"prefetch_timeout|prefetch_output_too_large|prefetch_invalid_json|prefetch_exec_error)$"
)


class GlinerLearnerSecurityError(CoreGatewayError):
    """Raised fail-closed on symlink attacks or unsafe store/vault/interpreter paths."""


class GlinerWorkerError(RuntimeError):
    """Metadata-only error raised by the isolated GLiNER subprocess (never contains raw stderr/PII)."""

    def __init__(self, error_code: str) -> None:
        safe_code = (
            error_code
            if isinstance(error_code, str) and _SAFE_WORKER_ERROR_CODE_RE.fullmatch(error_code)
            else "worker_exec_error"
        )
        self.error_code = safe_code
        super().__init__(safe_code)


def _safe_result_detail(status: str, detail: str) -> str:
    if status == "worker_error":
        if isinstance(detail, str) and _SAFE_WORKER_ERROR_CODE_RE.fullmatch(detail):
            return detail
        return "worker_exec_error"
    if status == "already_running":
        return "already_running"
    if status == "ok":
        return detail if detail in ("", "time_budget_reached") else ""
    return detail


def _validate_model_id(model: str) -> str:
    cleaned = str(model or DEFAULT_GLINER_MODEL).strip()
    if not cleaned or ".." in cleaned or not _SAFE_HF_MODEL_RE.fullmatch(cleaned):
        raise ContractValidationError("Invalid GLiNER HuggingFace model identifier.")
    return cleaned


@dataclasses.dataclass(frozen=True)
class GlinerLearnResult:
    """Result of one local prose-only GLiNER learning pass."""

    status: str  # "ok" | "no_changes" | "gliner_unavailable" | "worker_error" | "already_running"
    model: str = DEFAULT_GLINER_MODEL
    dry_run: bool = False
    files_scanned: int = 0
    files_unchanged: int = 0
    files_skipped_strict: int = 0
    files_skipped_non_prose: int = 0
    chunks_processed: int = 0
    gliner_candidates: int = 0
    already_caught: int = 0
    rejected_anti_fp: int = 0
    newly_learned_count: int = 0
    total_learned_count: int = 0
    elapsed_ms: float = 0.0
    bytes_sent_to_cloud: int = 0
    detail: str = ""
    newly_learned_names: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Metadata-only dictionary safe for CLI/logs (never prints raw private vault names)."""
        return {
            "schema_version": LEARNED_ENTITIES_SCHEMA_VERSION,
            "status": self.status,
            "model": self.model,
            "dry_run": self.dry_run,
            "files_scanned": self.files_scanned,
            "files_unchanged": self.files_unchanged,
            "files_skipped_strict": self.files_skipped_strict,
            "files_skipped_non_prose": self.files_skipped_non_prose,
            "chunks_processed": self.chunks_processed,
            "gliner_candidates": self.gliner_candidates,
            "already_caught": self.already_caught,
            "rejected_anti_fp": self.rejected_anti_fp,
            "newly_learned_count": self.newly_learned_count,
            "total_learned_count": self.total_learned_count,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "bytes_sent_to_cloud": 0,
            "detail": _safe_result_detail(self.status, self.detail),
        }


# ---------------------------------------------------------------------------
# Fast `< 1 ms` Cached Loader (`0600` + `O_NOFOLLOW`)
# ---------------------------------------------------------------------------

_LEARNED_CACHE_LOCK = threading.Lock()
# Maps normalized path str -> (st_ino, mtime_ns, size, names_tuple)
_LEARNED_CACHE: dict[str, tuple[int, int, int, tuple[str, ...]]] = {}
# Maps normalized path str -> (st_ino, mtime_ns, size, learned_count, last_run_at)
_STATUS_META_CACHE: dict[str, tuple[int, int, int, int, str]] = {}
_ISO8601_TS_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$"
)


def _sanitize_iso8601_ts(raw: Any) -> str:
    """Return a validated ISO-8601 timestamp string or `""` (never paths or arbitrary text)."""
    if not isinstance(raw, str):
        return ""
    cleaned = raw.strip()
    if not cleaned or len(cleaned) > 40:
        return ""
    if not _ISO8601_TS_RE.fullmatch(cleaned):
        return ""
    return cleaned


def clear_learned_names_cache() -> None:
    """Clear the in-process `(ino, mtime_ns, size)` caches for learned person names and status metadata."""
    with _LEARNED_CACHE_LOCK:
        _LEARNED_CACHE.clear()
        _STATUS_META_CACHE.clear()


def default_learned_entities_path(state_dir: Path | str | None = None) -> Path:
    """Return the default `0600` learned entities store path (`<state_dir>/learned_entities.json`)."""
    if state_dir is not None:
        return Path(state_dir).expanduser() / DEFAULT_STORE_FILENAME
    env_override = os.environ.get("AI_PRIVACY_KIT_LEARNED_ENTITIES_PATH", "").strip()
    if env_override:
        return Path(env_override).expanduser()
    return Path.home() / DEFAULT_STATE_RELPATH / DEFAULT_STORE_FILENAME


def _cache_key(path: Path) -> str:
    """Return a normalized absolute cache key for `_LEARNED_CACHE`."""
    return os.path.abspath(os.fspath(path))


def _empty_store_state() -> dict[str, Any]:
    return {
        "schema_version": LEARNED_ENTITIES_SCHEMA_VERSION,
        "updated_at": "",
        "model": DEFAULT_GLINER_MODEL,
        "names": [],
        "stats": {},
        "file_mtimes": {},
    }


def _parse_valid_names(raw_names: Sequence[Any]) -> list[str]:
    """Filter, normalize, deduplicate (case-insensitively), and cap candidate learned person names."""
    clean_names: list[str] = []
    seen_cf: set[str] = set()
    for item in raw_names:
        if not isinstance(item, str):
            continue
        norm = normalize_candidate_name(item)
        if not norm or not is_valid_learned_person_name(norm):
            continue
        cf = norm.casefold()
        if cf not in seen_cf:
            seen_cf.add(cf)
            clean_names.append(norm)
        if len(clean_names) >= MAX_LEARNED_NAMES:
            break
    return clean_names


def _gliner_lock_path(store_path: Path) -> Path:
    """Return the companion cross-process flock path for `learned_entities.json`."""
    return store_path.parent / f".{store_path.name}.lock"


@contextlib.contextmanager
def _try_gliner_learn_lock(store_path: Path) -> Iterator[bool]:
    """Acquire a non-blocking exclusive cross-process flock on the companion `0600` lock file.

    Yields `True` when this caller holds the lock, or `False` when another run already holds it.
    Refuses symlinks and non-regular files (such as FIFOs) fail-closed via `O_NOFOLLOW | O_NONBLOCK`.
    """
    lock_path = _gliner_lock_path(store_path)
    reject_symlinks(lock_path, error_cls=GlinerLearnerSecurityError, label="gliner learner lock")
    parent_fd, leaf_name = open_parent_dir_nofollow(
        lock_path,
        create_missing=True,
        error_cls=GlinerLearnerSecurityError,
        label="gliner learner lock",
    )
    fd: int | None = None
    locked = False
    try:
        flags = (
            os.O_RDWR
            | os.O_CREAT
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        try:
            fd = os.open(leaf_name, flags, 0o600, dir_fd=parent_fd)
        except OSError as exc:
            raise GlinerLearnerSecurityError(
                f"Refusing to open gliner learner lock file {lock_path}: {exc}"
            ) from exc
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise GlinerLearnerSecurityError(
                f"Refusing non-regular gliner learner lock file: {lock_path}"
            )
        os.fchmod(fd, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
        except BlockingIOError:
            locked = False
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES):
                locked = False
            else:
                raise
        yield locked
    finally:
        if locked and fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        os.close(parent_fd)


@contextlib.contextmanager
def _open_store_nofollow(path: Path) -> Iterator[tuple[int, os.stat_result] | None]:
    """Open `learned_entities.json` via `O_NOFOLLOW | O_NONBLOCK`, yielding `(fd, stat_result)` or `None` if absent."""
    reject_symlinks(path, error_cls=GlinerLearnerSecurityError, label="learned_entities store")
    try:
        parent_fd, leaf_name = open_parent_dir_nofollow(
            path,
            create_missing=False,
            error_cls=GlinerLearnerSecurityError,
            label="learned_entities store",
        )
    except FileNotFoundError:
        yield None
        return
    fd: int | None = None
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(leaf_name, flags, dir_fd=parent_fd)
        except FileNotFoundError:
            yield None
            return
        except OSError as exc:
            raise GlinerLearnerSecurityError(
                f"Refusing to open learned_entities store {path}: {exc}"
            ) from exc
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise GlinerLearnerSecurityError(
                f"Refusing non-regular learned_entities store: {path}"
            )
        yield fd, st
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        os.close(parent_fd)


def _read_fd_bounded(fd: int, st: os.stat_result, *, max_bytes: int = MAX_STORE_BYTES) -> bytes:
    """Read up to `max_bytes` from an already-opened regular file descriptor."""
    if st.st_size > max_bytes:
        raise GlinerLearnerSecurityError(
            f"learned_entities store exceeds maximum size ({max_bytes} bytes)."
        )
    chunks: list[bytes] = []
    total = 0
    limit = max_bytes + 1
    while total < limit:
        piece = os.read(fd, min(65_536, limit - total))
        if not piece:
            break
        chunks.append(piece)
        total += len(piece)
    if total > max_bytes:
        raise GlinerLearnerSecurityError(
            f"learned_entities store exceeds maximum size ({max_bytes} bytes)."
        )
    return b"".join(chunks)


def _read_store_bytes_nofollow(path: Path) -> tuple[bytes, int, int] | None:
    """Open and read `learned_entities.json` via `O_NOFOLLOW`, returning `(raw, mtime_ns, size)` or `None` if absent."""
    with _open_store_nofollow(path) as opened:
        if opened is None:
            return None
        fd, st = opened
        return _read_fd_bounded(fd, st, max_bytes=MAX_STORE_BYTES), st.st_mtime_ns, st.st_size


def load_learned_person_names(path: Path | str | None = None) -> tuple[str, ...]:
    """Load learned person names in `< 1 ms`, cached by `(ino, mtime_ns, size)` with `O_NOFOLLOW`.

    Returns `()` safely if the store file does not exist yet. Raises
    `GlinerLearnerSecurityError` fail-closed if the target or any ancestor is a symlink.
    """
    target = Path(path).expanduser() if path is not None else default_learned_entities_path()
    cache_key = _cache_key(target)

    with _open_store_nofollow(target) as opened:
        if opened is None:
            with _LEARNED_CACHE_LOCK:
                _LEARNED_CACHE.pop(cache_key, None)
            return ()
        fd, st = opened
        sig = (int(st.st_ino), int(st.st_mtime_ns), int(st.st_size))
        with _LEARNED_CACHE_LOCK:
            cached = _LEARNED_CACHE.get(cache_key)
            if cached is not None and cached[:3] == sig:
                return cached[3]
        raw_bytes = _read_fd_bounded(fd, st, max_bytes=MAX_STORE_BYTES)

    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        _LOGGER.warning("Ignoring malformed learned_entities store %s: %s", target, exc)
        return ()

    if not isinstance(parsed, dict) or parsed.get("schema_version") != LEARNED_ENTITIES_SCHEMA_VERSION:
        return ()

    raw_names = parsed.get("names")
    if not isinstance(raw_names, list):
        return ()

    result = tuple(_parse_valid_names(raw_names))
    with _LEARNED_CACHE_LOCK:
        _LEARNED_CACHE[cache_key] = (sig[0], sig[1], sig[2], result)
    return result


def load_learned_store_state(path: Path | str | None = None) -> dict[str, Any]:
    """Load full `learned_entities.v1` state dict (names, stats, file_mtimes) safely."""
    target = Path(path).expanduser() if path is not None else default_learned_entities_path()
    loaded = _read_store_bytes_nofollow(target)
    if loaded is None:
        return _empty_store_state()
    raw_bytes, _, _ = loaded
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return _empty_store_state()
    if not isinstance(parsed, dict) or parsed.get("schema_version") != LEARNED_ENTITIES_SCHEMA_VERSION:
        return _empty_store_state()
    raw_names = parsed.get("names")
    if not isinstance(raw_names, list):
        _LOGGER.warning("Ignoring malformed learned_entities store %s: non-list names", target)
        return _empty_store_state()
    raw_mtimes = parsed.get("file_mtimes")
    if raw_mtimes is not None and not isinstance(raw_mtimes, dict):
        _LOGGER.warning("Ignoring malformed learned_entities store %s: non-dict file_mtimes", target)
        return _empty_store_state()
    names = _parse_valid_names(raw_names)
    file_mtimes: dict[str, dict[str, Any]] = {}
    if isinstance(raw_mtimes, dict):
        for k, v in raw_mtimes.items():
            if isinstance(k, str) and isinstance(v, dict):
                file_mtimes[k] = dict(v)
    return {
        "schema_version": LEARNED_ENTITIES_SCHEMA_VERSION,
        "updated_at": str(parsed.get("updated_at") or ""),
        "model": str(parsed.get("model") or DEFAULT_GLINER_MODEL),
        "names": names,
        "stats": dict(parsed.get("stats") or {}) if isinstance(parsed.get("stats"), dict) else {},
        "file_mtimes": file_mtimes,
    }


def save_learned_store_state(
    path: Path | str,
    *,
    names: Sequence[str],
    model: str = DEFAULT_GLINER_MODEL,
    stats: Mapping[str, Any] | None = None,
    file_mtimes: Mapping[str, Mapping[str, Any]] | None = None,
) -> Path:
    """Atomically write `learned_entities.v1` with `0700` dir, `0600` file, and `O_NOFOLLOW`."""
    target = Path(path).expanduser()
    reject_symlinks(target, error_cls=GlinerLearnerSecurityError, label="learned_entities store")

    deduped = _parse_valid_names(names)
    deduped.sort(key=lambda s: (s.casefold(), s))

    clean_mtimes: dict[str, dict[str, Any]] = {}
    if file_mtimes:
        for rel, meta in sorted(file_mtimes.items()):
            if not isinstance(rel, str) or not rel or rel.startswith("/") or ".." in rel.split("/"):
                continue
            if isinstance(meta, Mapping):
                clean_mtimes[rel] = {
                    "mtime_ns": int(meta.get("mtime_ns", 0)),
                    "size": int(meta.get("size", 0)),
                    "sha256": str(meta.get("sha256", "")),
                }

    payload = {
        "schema_version": LEARNED_ENTITIES_SCHEMA_VERSION,
        "updated_at": utc_now_iso(),
        "model": str(model or DEFAULT_GLINER_MODEL),
        "names": deduped,
        "stats": dict(stats or {}),
        "file_mtimes": clean_mtimes,
    }
    raw_bytes = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    try:
        _atomic_write_nofollow(
            target,
            raw_bytes,
            file_mode=0o600,
            dir_mode=0o700,
            label="learned_entities.json",
        )
    except Exception as exc:
        raise GlinerLearnerSecurityError(f"Failed to persist learned_entities store: {exc}") from exc

    with _LEARNED_CACHE_LOCK:
        cache_k = _cache_key(target)
        _LEARNED_CACHE.pop(cache_k, None)
        _STATUS_META_CACHE.pop(cache_k, None)
    return target


def get_gliner_learner_status(
    *,
    store_path: Path | str | None = None,
    state_dir: Path | str | None = None,
    python_path: Path | str | None = None,
    scheduled: bool = False,
    schedule_label: str = DEFAULT_GLINER_SCHEDULE_LABEL,
) -> dict[str, Any]:
    """Return strictly metadata-only GLiNER learner status in `< 1 ms` (zero paths, zero names, zero stderr).

    Reads `learned_entities.json` via `O_NOFOLLOW | O_NONBLOCK` + regular-file `fstat` + bounded read
    with `(ino, mtime_ns, size)` caching, failing closed on symlinks, non-regular files,
    oversized files, or malformed JSON.
    """
    installed = resolve_gliner_python(python_path) is not None
    target = (
        Path(store_path).expanduser()
        if store_path is not None
        else default_learned_entities_path(state_dir=state_dir)
    )
    cache_key = _cache_key(target)

    learned_count = 0
    last_run_at = ""
    has_store = False
    unsafe_store = False

    try:
        with _open_store_nofollow(target) as opened:
            if opened is None:
                with _LEARNED_CACHE_LOCK:
                    _STATUS_META_CACHE.pop(cache_key, None)
            else:
                fd, st = opened
                sig = (int(st.st_ino), int(st.st_mtime_ns), int(st.st_size))
                cached: tuple[int, int, int, int, str] | None = None
                with _LEARNED_CACHE_LOCK:
                    hit = _STATUS_META_CACHE.get(cache_key)
                    if hit is not None and hit[:3] == sig:
                        cached = hit
                if cached is not None:
                    learned_count = cached[3]
                    last_run_at = cached[4]
                    has_store = True
                else:
                    raw_bytes = _read_fd_bounded(fd, st, max_bytes=MAX_STORE_BYTES)
                    try:
                        parsed = json.loads(raw_bytes.decode("utf-8"))
                    except (UnicodeDecodeError, ValueError):
                        parsed = None
                    if (
                        isinstance(parsed, dict)
                        and parsed.get("schema_version") == LEARNED_ENTITIES_SCHEMA_VERSION
                        and isinstance(parsed.get("names"), list)
                    ):
                        learned_count = len(_parse_valid_names(parsed["names"]))
                        last_run_at = _sanitize_iso8601_ts(parsed.get("updated_at"))
                        has_store = True
                        with _LEARNED_CACHE_LOCK:
                            _STATUS_META_CACHE[cache_key] = (
                                sig[0],
                                sig[1],
                                sig[2],
                                learned_count,
                                last_run_at,
                            )
                    else:
                        with _LEARNED_CACHE_LOCK:
                            _STATUS_META_CACHE.pop(cache_key, None)
    except (GlinerLearnerSecurityError, OSError):
        unsafe_store = True
        learned_count = 0
        last_run_at = ""
        has_store = False
        with _LEARNED_CACHE_LOCK:
            _STATUS_META_CACHE.pop(cache_key, None)

    if not installed:
        last_status = "gliner_unavailable"
    elif unsafe_store:
        last_status = "error"
    elif has_store:
        last_status = "ok"
    else:
        last_status = "never_run"

    can_run = bool(installed and not unsafe_store)
    return {
        "installed": installed,
        "enabled": installed,
        "scheduled": bool(installed and scheduled),
        "schedule": str(schedule_label or DEFAULT_GLINER_SCHEDULE_LABEL),
        "learned_count": int(learned_count),
        "learned_names_count": int(learned_count),
        "last_run_at": last_run_at,
        "last_status": last_status,
        "status": last_status,
        "can_run_now": can_run,
    }


def _default_gliner_error_dict(detail: str, *, status: str = "error") -> dict[str, Any]:
    return {
        "ok": False,
        "status": status,
        "new_names_added": 0,
        "learned_count": 0,
        "total_learned_names": 0,
        "files_scanned": 0,
        "last_run_at": "",
        "detail": detail,
    }


def run_default_gliner_learn(
    *,
    vault_roots: Sequence[Path | str] | None = None,
    mirrors_root: Path | str | None = None,
    store_path: Path | str | None = None,
    state_dir: Path | str | None = None,
    control_settings_path: Path | str | None = None,
    python_path: Path | str | None = None,
    hf_home: Path | str | None = None,
    model: str = DEFAULT_GLINER_MODEL,
    allow_model_download: bool = True,
    force: bool = False,
    worker_fn: WorkerFn | None = None,
    prefetch_fn: PrefetchFn | None = None,
) -> dict[str, Any]:
    """Run one portable GLiNER learn pass and return strictly metadata-only results (zero paths/names/stderr)."""
    try:
        resolved_store = (
            Path(store_path).expanduser()
            if store_path is not None
            else default_learned_entities_path(state_dir=state_dir)
        )
        res = run_gliner_learn(
            vault_roots=vault_roots,
            mirrors_root=mirrors_root,
            store_path=resolved_store,
            control_settings_path=control_settings_path,
            python_path=python_path,
            hf_home=hf_home,
            model=model,
            allow_model_download=allow_model_download,
            force=force,
            worker_fn=worker_fn,
            prefetch_fn=prefetch_fn,
        )
    except GlinerLearnerSecurityError:
        return _default_gliner_error_dict("gliner_security_error")
    except ContractValidationError:
        return _default_gliner_error_dict("vault_config_error")
    except OSError:
        return _default_gliner_error_dict("gliner_io_error")

    is_ok = res.status in ("ok", "no_changes")
    if is_ok:
        safe_detail = _safe_result_detail(res.status, res.detail)
    elif res.status == "gliner_unavailable":
        safe_detail = "gliner_unavailable"
    elif res.status == "already_running":
        safe_detail = "already_running"
    elif res.status == "worker_error":
        safe_detail = _safe_result_detail(res.status, res.detail)
    else:
        safe_detail = "gliner_run_error"
    last_run_at = utc_now_iso() if is_ok else ""
    return {
        "ok": is_ok,
        "status": res.status,
        "new_names_added": int(res.newly_learned_count),
        "learned_count": int(res.total_learned_count),
        "total_learned_names": int(res.total_learned_count),
        "files_scanned": int(res.files_scanned),
        "last_run_at": last_run_at,
        "detail": safe_detail,
    }


# ---------------------------------------------------------------------------
# Strict-Path Check, Prose Extraction & Overlapping Chunking
# ---------------------------------------------------------------------------


def _load_gliner_control_settings(
    *,
    control_settings_path: Path | str | None = None,
    store_path: Path | str | None = None,
) -> tuple[bool, tuple[str, ...], tuple[str, ...], bool]:
    """Return `(gliner_auto_learn_enabled, mirror_strict_allowlist, mirror_strict_additions, lockdown)` fail-safe."""
    if control_settings_path is not None:
        path = Path(control_settings_path).expanduser()
    elif store_path is not None:
        path = Path(store_path).expanduser().parent / "control-center.json"
    else:
        path = Path.home() / DEFAULT_CONTROL_SETTINGS_RELPATH
    try:
        if not path.exists():
            return True, (), (), False
        settings = ControlCenterStore(path=path).get()
        return (
            bool(settings.gliner_auto_learn_enabled),
            tuple(settings.mirror_strict_allowlist),
            tuple(settings.mirror_strict_additions),
            bool(is_local_only_lockdown(settings)),
        )
    except Exception:
        # Fail closed on lockdown when persisted control settings exist but cannot be read safely.
        return True, (), (), True


def is_gliner_auto_learn_enabled(
    *,
    control_settings_path: Path | str | None = None,
    store_path: Path | str | None = None,
) -> bool:
    """Return Control Center's `gliner_auto_learn_enabled` toggle (defaults True if absent/unreadable)."""
    enabled, _, _, _ = _load_gliner_control_settings(
        control_settings_path=control_settings_path,
        store_path=store_path,
    )
    return enabled


def is_strict_path(
    rel_path: str,
    raw_text: str = "",
    *,
    src_path: Path | None = None,
    source_root: Path | None = None,
    strict_allowlist: Sequence[str] = (),
    strict_additions: Sequence[str] = (),
) -> bool:
    """Return True if a file is hard-locked secret or STRICT sensitivity (must be skipped)."""
    if _is_hard_locked_secret_file(
        rel_path,
        raw_text,
        src_path=src_path,
        source_root=source_root,
    ):
        return True
    if strict_additions or strict_allowlist:
        try:
            if (
                resolve_strict_override(
                    rel_path,
                    strict_allowlist=strict_allowlist,
                    strict_additions=strict_additions,
                    case_insensitive=True,
                )
                == "sensitive"
            ):
                return True
        except Exception:
            return True
    try:
        if classify_note_sensitivity(rel_path, raw_text) == SensitivityLevel.STRICT:
            return True
    except Exception:
        return True
    return False


def _replace_wikilink(match: re.Match[str]) -> str:
    inner = match.group(1).strip()
    if not inner:
        return ""
    if "|" in inner:
        return inner.split("|", 1)[1].strip()
    target = inner.split("#", 1)[0].strip()
    if "/" in target:
        target = target.rsplit("/", 1)[-1].strip()
    return target


def extract_prose_from_markdown(text: str) -> str:
    """Extract clean prose from Markdown/text, stripping frontmatter, code blocks, backticks, and URLs."""
    if not text:
        return ""

    _, body = parse_frontmatter(text)
    if not body:
        return ""

    body = _HTML_COMMENT_RE.sub(" ", body)

    kept_lines: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in body.splitlines():
        m_fence = _FENCE_LINE_RE.match(line)
        if m_fence:
            marker = m_fence.group(1)
            ch = marker[0]
            mlen = len(marker)
            if not in_fence:
                in_fence = True
                fence_char = ch
                fence_len = mlen
                continue
            if ch == fence_char and mlen >= fence_len and not line[m_fence.end() :].strip():
                in_fence = False
                fence_char = ""
                fence_len = 0
                continue
        if not in_fence:
            kept_lines.append(line)

    cleaned = "\n".join(kept_lines)
    cleaned = _INLINE_CODE_RE.sub(" ", cleaned)
    cleaned = _MD_IMAGE_RE.sub(" ", cleaned)
    cleaned = _MD_LINK_RE.sub(r"\1", cleaned)
    cleaned = _EMBED_WIKILINK_RE.sub(" ", cleaned)
    cleaned = _WIKILINK_RE.sub(_replace_wikilink, cleaned)
    cleaned = _ANGLE_URL_RE.sub(" ", cleaned)
    cleaned = _URL_RE.sub(" ", cleaned)
    cleaned = _EMAIL_RE.sub(" ", cleaned)
    cleaned = _HTML_TAG_RE.sub(" ", cleaned)
    cleaned = re.sub(r"(?m)^[ \t]*#{1,6}[ \t]+", "", cleaned)
    cleaned = re.sub(r"(?m)^[ \t]*>[ \t]*", "", cleaned)
    cleaned = re.sub(r"\*\*|__|~~", "", cleaned)
    cleaned = re.sub(r"[ \t]+", " ", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


def chunk_prose_words(
    prose: str,
    *,
    max_words: int = DEFAULT_CHUNK_WORDS,
    overlap_words: int = DEFAULT_CHUNK_OVERLAP_WORDS,
) -> list[str]:
    """Split prose into overlapping word chunks (`<= max_words`, avoiding GLiNER 384-token truncation)."""
    if not prose or not prose.strip():
        return []
    limit = max(20, int(max_words))
    overlap = max(0, min(int(overlap_words), limit - 1))
    words = prose.split()
    if not words:
        return []
    if len(words) <= limit:
        return [" ".join(words)]

    chunks: list[str] = []
    step = max(1, limit - overlap)
    start = 0
    total = len(words)
    while start < total:
        end = min(total, start + limit)
        chunks.append(" ".join(words[start:end]))
        if end >= total:
            break
        start += step
    return chunks


# ---------------------------------------------------------------------------
# Strict Anti-FP Candidate Hygiene Filter
# ---------------------------------------------------------------------------


def normalize_candidate_name(raw: str) -> str:
    """Normalize whitespace, surrounding punctuation, and leading honorifics."""
    if not isinstance(raw, str):
        return ""
    cleaned = re.sub(r"\s+", " ", raw).strip()
    cleaned = cleaned.strip(".,;:!?()[]{}\"\u201c\u201d\u2018\u2019-_/\\|*#<>")
    cleaned = _LEADING_HONORIFIC_RE.sub("", cleaned).strip()
    cleaned = cleaned.strip(".,;:!?()[]{}\"\u201c\u201d-_/\\|*#<>")
    if cleaned.startswith(("'", "\u2019")) or cleaned.endswith(("'", "\u2019")):
        cleaned = cleaned.strip("'\u2019").strip()
    return cleaned


def _is_valid_name_token(token: str, *, allow_particle: bool) -> tuple[bool, bool]:
    """Validate one whitespace-delimited token; return `(is_valid, is_particle)`."""
    if not token:
        return False, False
    low = token.lower()
    if allow_particle and low in _NAME_PARTICLES:
        return True, True

    for ch in token:
        if not (ch.isalpha() or ch in ("-", "'", "\u2019")):
            return False, False

    if token[0] in ("-", "'", "\u2019") or token[-1] in ("-", "'", "\u2019"):
        return False, False
    if "--" in token or "''" in token or "\u2019\u2019" in token:
        return False, False

    if len(token) < 2:
        return False, False

    alpha_only = "".join(ch for ch in token if ch.isalpha())
    if len(alpha_only) >= 2 and alpha_only.isupper():
        return False, False

    if low in _COMBINED_TOKEN_ANTI:
        return False, False

    hyphen_parts = token.split("-")
    for hpart in hyphen_parts:
        if not hpart:
            return False, False
        if hpart.lower() in _COMBINED_TOKEN_ANTI:
            return False, False
        if "'" in hpart or "\u2019" in hpart:
            if not _APOSTROPHE_PREFIX_RE.fullmatch(hpart):
                return False, False
            continue
        if _CAMEL_INTERNAL_RE.search(hpart):
            if not _MC_SURNAME_RE.fullmatch(hpart):
                return False, False
            continue
        if not _TITLE_SUBPART_RE.fullmatch(hpart):
            return False, False

    return True, False


def is_valid_learned_person_name(candidate: str) -> bool:
    """Return True ONLY if `candidate` passes strict multi-token person-name hygiene."""
    if not isinstance(candidate, str):
        return False
    name = candidate.strip()
    if len(name) < 3 or len(name) > 60:
        return False
    if any(ch.isdigit() for ch in name):
        return False
    if any(
        ch in name
        for ch in ("_", "/", "\\", ".", "@", ":", ";", "=", "<", ">", "[", "]", "{", "}", "#", "$", "%", "&", "*", "+")
    ):
        return False
    if _SECRET_LIKE_RE.search(name) or _IBAN_PREFIX_RE.fullmatch(name.replace(" ", "")):
        return False

    tokens = name.split()
    if len(tokens) < 2 or len(tokens) > 5:
        return False

    content_tokens: list[str] = []
    particle_count = 0
    for idx, tok in enumerate(tokens):
        is_interior = 0 < idx < len(tokens) - 1
        ok, is_part = _is_valid_name_token(tok, allow_particle=is_interior)
        if not ok:
            return False
        if is_part:
            particle_count += 1
        else:
            content_tokens.append(tok)

    if len(content_tokens) < 2 or len(content_tokens) > 4:
        return False
    if particle_count > 2:
        return False
    if len(tokens) == 5 and particle_count == 0:
        return False

    if content_tokens[0].lower() in _EDGE_STOPWORDS or content_tokens[-1].lower() in _EDGE_STOPWORDS:
        return False

    if all(tok.lower() in _COMMON_NON_NAME_WORDS for tok in content_tokens):
        return False

    full_low = name.lower()
    if full_low in {
        "den haag",
        "the hague",
        "new york",
        "san francisco",
        "los angeles",
        "sao paulo",
        "rio de janeiro",
    }:
        return False

    return True


# ---------------------------------------------------------------------------
# Interpreter Resolution, HF Cache Probe, Phase-0 Prefetch & Offline Phase-1 Worker
# ---------------------------------------------------------------------------


def _has_gliner_spec() -> bool:
    """Return True if optional `gliner` package is importable in the current interpreter."""
    try:
        return importlib.util.find_spec("gliner") is not None
    except (ImportError, ValueError):
        return False


def _validate_gliner_python(path: Path | str) -> Path | None:
    """Validate an explicit GLiNER Python interpreter path via `validate_executable_path_nofollow`."""
    if not isinstance(path, (Path, str)):
        return None
    raw = os.fspath(path)
    if not _is_clean_abs_exe_str(raw):
        return None
    try:
        return validate_executable_path_nofollow(
            raw,
            error_cls=GlinerLearnerSecurityError,
            label="gliner python interpreter",
            allow_root=True,
        )
    except GlinerLearnerSecurityError:
        return None


_GLINER_EXE_SHELL_METACHARS: frozenset[str] = frozenset(";|&$`'\"()<>*?[]\\\n\r")
_MAX_SYMLINK_HOPS = 16
_MAX_PATH_SEGMENTS = 256


def _is_clean_abs_exe_str(raw: str) -> bool:
    """Return True if `raw` is a clean absolute path with no control chars, whitespace, metachars, `..`, `~`, or trailing `/` / `/.`."""
    if not raw or not raw.startswith("/") or raw.endswith("/"):
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return False
    if any(ch.isspace() for ch in raw):
        return False
    if any(ch in _GLINER_EXE_SHELL_METACHARS for ch in raw):
        return False
    if "~" in raw:
        return False
    segs = raw.split("/")
    if ".." in segs or segs[-1] in ("", ".", ".."):
        return False
    p = Path(raw)
    if not p.is_absolute() or ".." in p.parts or not p.name or p.name in (".", ".."):
        return False
    return True


def _is_trusted_dir_fd(dir_fd: int, *, is_immediate_parent: bool, euid: int | None) -> bool:
    """Return True if an opened directory FD is owned by user/root and not dangerously writable."""
    try:
        st = os.fstat(dir_fd)
    except OSError:
        return False
    if not stat.S_ISDIR(st.st_mode):
        return False
    if euid is not None and st.st_uid not in (euid, 0):
        return False
    mode_bits = stat.S_IMODE(st.st_mode)
    if is_immediate_parent:
        if (mode_bits & 0o002) != 0:
            return False
    elif (mode_bits & 0o002) != 0 and (mode_bits & stat.S_ISVTX) == 0:
        return False
    return True


def _is_trusted_venv_cfg(venv_root: Path) -> bool:
    """Return True if `venv_root / 'pyvenv.cfg'` is a trusted regular non-symlink file (`(mode & 0o022) == 0`)."""
    cfg_path = venv_root / "pyvenv.cfg"
    try:
        parent_fd, leaf_name = open_parent_dir_nofollow(
            cfg_path,
            create_missing=False,
            error_cls=GlinerLearnerSecurityError,
            label="gliner venv pyvenv.cfg",
            allow_leaf_symlink=False,
            verify_trusted_ancestors=True,
        )
    except (GlinerLearnerSecurityError, OSError):
        return False
    try:
        st = os.lstat(leaf_name, dir_fd=parent_fd)
    except OSError:
        return False
    finally:
        os.close(parent_fd)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return False
    euid = os.geteuid() if hasattr(os, "geteuid") else None
    if euid is not None and st.st_uid not in (euid, 0):
        return False
    if (stat.S_IMODE(st.st_mode) & 0o022) != 0:
        return False
    return True


def _resolve_trusted_symlink_chain_target(
    start_path: Path,
    *,
    max_hops: int = _MAX_SYMLINK_HOPS,
) -> Path | None:
    """Resolve `start_path` hop-by-hop via `dir_fd` + `O_DIRECTORY | O_NOFOLLOW` + `fstat`/`lstat`/`readlink`.

    Verifies `/` and every ancestor directory on every hop (owner/root UID, no non-sticky
    world-writable ancestors, no world-writable immediate parent on any symlink hop or leaf),
    verifies every symlink's UID (owner/root), rejects trailing `/` on leaf targets and chains
    longer than `max_hops`, validates the final target with `validate_executable_path_nofollow(...,
    allow_root=True)`, and confirms `Path(os.path.realpath(str(start_path))) == canonical_target`.
    """
    raw_start = os.fspath(start_path)
    if not _is_clean_abs_exe_str(raw_start):
        return None
    euid = os.geteuid() if hasattr(os, "geteuid") else None
    dir_flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        dir_flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        dir_flags |= os.O_NOFOLLOW

    cur_parts = [p for p in raw_start.split("/") if p not in ("", ".")]
    if not cur_parts or len(cur_parts) > _MAX_PATH_SEGMENTS:
        return None

    for hop in range(max_hops + 1):
        if not cur_parts or len(cur_parts) > _MAX_PATH_SEGMENTS:
            return None
        if (
            sys.platform == "darwin"
            and is_macos_system_root_symlink(Path("/") / cur_parts[0])
        ):
            cur_parts = ["private", *cur_parts]

        fd_stack: list[int] = []
        walked_parts: list[str] = []
        next_parts: list[str] | None = None
        resolved_path: Path | None = None

        try:
            try:
                root_fd = os.open("/", dir_flags)
            except OSError:
                return None
            fd_stack.append(root_fd)
            if not _is_trusted_dir_fd(root_fd, is_immediate_parent=False, euid=euid):
                return None

            for idx, seg in enumerate(cur_parts):
                is_leaf = idx == len(cur_parts) - 1
                if seg == "..":
                    if is_leaf:
                        return None
                    if len(fd_stack) > 1:
                        os.close(fd_stack.pop())
                        walked_parts.pop()
                    continue

                cur_fd = fd_stack[-1]
                try:
                    st = os.lstat(seg, dir_fd=cur_fd)
                except OSError:
                    return None

                if stat.S_ISLNK(st.st_mode):
                    if hop >= max_hops:
                        return None
                    if not _is_trusted_dir_fd(cur_fd, is_immediate_parent=True, euid=euid):
                        return None
                    if euid is not None and st.st_uid not in (euid, 0):
                        return None
                    try:
                        link_target = os.readlink(seg, dir_fd=cur_fd)
                    except OSError:
                        return None
                    if not link_target or any(ord(ch) < 32 or ord(ch) == 127 for ch in link_target):
                        return None
                    rest = cur_parts[idx + 1 :]
                    if not rest and (
                        link_target in (".", "..")
                        or link_target.endswith(("/", "/.", "/.."))
                    ):
                        return None
                    target_segs = [p for p in link_target.split("/") if p not in ("", ".")]
                    if not rest and (not target_segs or target_segs[-1] == ".."):
                        return None
                    if link_target.startswith("/"):
                        candidate_parts = target_segs + rest
                    else:
                        candidate_parts = walked_parts + target_segs + rest
                    if not candidate_parts or len(candidate_parts) > _MAX_PATH_SEGMENTS:
                        return None
                    next_parts = candidate_parts
                    break

                if is_leaf:
                    if not stat.S_ISREG(st.st_mode):
                        return None
                    if not _is_trusted_dir_fd(cur_fd, is_immediate_parent=True, euid=euid):
                        return None
                    resolved_path = Path("/").joinpath(*walked_parts, seg)
                    break

                try:
                    next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
                except OSError:
                    return None
                fd_stack.append(next_fd)
                walked_parts.append(seg)
                if not _is_trusted_dir_fd(next_fd, is_immediate_parent=False, euid=euid):
                    return None
        finally:
            while fd_stack:
                try:
                    os.close(fd_stack.pop())
                except OSError:
                    pass

        if next_parts is not None:
            cur_parts = next_parts
            continue

        if resolved_path is None:
            return None

        try:
            canonical_target = validate_executable_path_nofollow(
                str(resolved_path),
                error_cls=GlinerLearnerSecurityError,
                label="gliner python interpreter",
                allow_root=True,
            )
            real_start = Path(os.path.realpath(str(start_path)))
        except (GlinerLearnerSecurityError, OSError):
            return None

        if real_start != canonical_target:
            return None
        return canonical_target

    return None


def _validate_gliner_python_or_venv(raw_path: Path | str) -> Path | None:
    """Validate a direct GLiNER Python executable OR a trusted `<venv>/bin/<python>` symlink.

    When `raw_path` is a verified venv symlink (trusted `pyvenv.cfg`, trusted non-symlink parent
    directory, every symlink hop verified via `dir_fd`, and final target passes
    `validate_executable_path_nofollow`), returns the verified venv symlink `Path` itself (NOT the
    dereferenced base interpreter) so spawned subprocesses discover `<venv>/pyvenv.cfg`.
    """
    if not isinstance(raw_path, (Path, str)):
        return None
    raw_str = os.fspath(raw_path)
    if not _is_clean_abs_exe_str(raw_str):
        return None

    direct = _validate_gliner_python(raw_str)
    if direct is not None:
        return direct

    py_path = Path(raw_str)
    if py_path.parent.name != "bin":
        return None
    if not _is_trusted_venv_cfg(py_path.parent.parent):
        return None

    try:
        parent_fd, leaf_name = open_parent_dir_nofollow(
            py_path,
            create_missing=False,
            error_cls=GlinerLearnerSecurityError,
            label="gliner python interpreter",
            allow_leaf_symlink=True,
            verify_trusted_ancestors=True,
        )
    except (GlinerLearnerSecurityError, OSError):
        return None
    try:
        leaf_st = os.lstat(leaf_name, dir_fd=parent_fd)
    except OSError:
        return None
    finally:
        os.close(parent_fd)

    if not stat.S_ISLNK(leaf_st.st_mode):
        return None
    euid = os.geteuid() if hasattr(os, "geteuid") else None
    if euid is not None and leaf_st.st_uid not in (euid, 0):
        return None

    canonical_target = _resolve_trusted_symlink_chain_target(py_path)
    if canonical_target is None:
        return None
    return py_path


def _validate_sys_executable_for_gliner() -> Path | None:
    """Validate `sys.executable`, preserving verified venv symlinks (`uv`/`pipx`/`venv`).

    Returns the verified venv symlink when `sys.executable` is inside a trusted virtual
    environment (so subprocesses discover `pyvenv.cfg`), or the validated canonical target for
    non-venv package-manager symlinks (e.g., Homebrew Python without `pyvenv.cfg`). Fails closed
    if a venv's `pyvenv.cfg` is present but untrusted.
    """
    raw_exe = getattr(sys, "executable", "") or ""
    if not raw_exe:
        return None
    validated = _validate_gliner_python_or_venv(raw_exe)
    if validated is not None:
        return validated

    # Fallback ONLY for non-venv package-manager/Homebrew `sys.executable` symlinks (no `pyvenv.cfg`).
    # If `pyvenv.cfg` exists (even as a symlink or with loose permissions), fail closed rather than
    # silently dereferencing an untrusted venv into its base interpreter.
    if not _is_clean_abs_exe_str(raw_exe):
        return None
    py_path = Path(raw_exe)
    if py_path.parent.name == "bin":
        try:
            os.lstat(py_path.parent.parent / "pyvenv.cfg")
        except FileNotFoundError:
            pass
        except OSError:
            return None
        else:
            return None
    return _resolve_trusted_symlink_chain_target(py_path)


def resolve_gliner_python(python_path: Path | str | None = None) -> Path | None:
    """Resolve and validate the local GLiNER Python interpreter, or return `None` if unavailable.

    Validates explicit candidates strictly via `validate_executable_path_nofollow` (owner or
    root UID, no symlinks, no world/group-writable bits, trusted ancestors), or as verified
    `<venv>/bin/<python>` symlinks backed by a trusted `pyvenv.cfg` and fully verified symlink
    chain. Defaults to `sys.executable` when optional `gliner` is installed in the current
    environment.
    """
    if python_path is not None:
        return _validate_gliner_python_or_venv(python_path)

    env_val = os.environ.get("AI_PRIVACY_KIT_GLINER_PYTHON")
    if env_val is not None and env_val != "":
        return _validate_gliner_python_or_venv(env_val)

    if _has_gliner_spec():
        return _validate_sys_executable_for_gliner()
    return None


def resolve_hf_home(hf_home: Path | str | None = None) -> Path:
    """Resolve the local HuggingFace cache root (`hf_home` -> `HF_HOME` -> `~/.cache/huggingface`)."""
    if hf_home is not None and str(hf_home).strip():
        return Path(hf_home).expanduser()
    env_hf = os.environ.get("HF_HOME", "").strip()
    if env_hf:
        return Path(env_hf).expanduser()
    return Path.home() / ".cache" / "huggingface"


def is_gliner_model_cached(
    model: str = DEFAULT_GLINER_MODEL,
    *,
    hf_home: Path | str | None = None,
) -> bool:
    """Return True if HuggingFace weights + config for `model` are already cached locally."""
    model_id = _validate_model_id(model)
    root = resolve_hf_home(hf_home)
    slug = f"models--{model_id.replace('/', '--')}"
    candidate_snapshot_dirs = (
        root / "hub" / slug / "snapshots",
        root / slug / "snapshots",
    )
    for snap_root in candidate_snapshot_dirs:
        if not snap_root.is_dir():
            continue
        try:
            with os.scandir(snap_root) as it:
                for entry in it:
                    if not entry.is_dir():
                        continue
                    snap_dir = Path(entry.path)
                    has_config = any(
                        (snap_dir / cfg_name).is_file() and (snap_dir / cfg_name).stat().st_size > 0
                        for cfg_name in ("gliner_config.json", "config.json")
                    )
                    if not has_config:
                        continue
                    try:
                        with os.scandir(snap_dir) as files_it:
                            for fentry in files_it:
                                lname = fentry.name.lower()
                                if lname.endswith((".bin", ".safetensors", ".onnx")):
                                    try:
                                        if os.stat(fentry.path).st_size > 0:
                                            return True
                                    except OSError:
                                        continue
                    except OSError:
                        continue
        except OSError:
            continue
    return False


def _venv_site_packages_for_python(py: Path) -> list[str]:
    """When executing the realpath of a symlinked venv `sys.executable`, return its site-packages."""
    # When `py` is already a verified `<venv>/bin/<python>` executable, Python discovers
    # `<venv>/pyvenv.cfg` natively — do not inject the parent process's `PYTHONPATH`.
    if py.parent.name == "bin" and _is_trusted_venv_cfg(py.parent.parent):
        return []
    raw_exe = getattr(sys, "executable", "") or ""
    if not raw_exe or sys.prefix == sys.base_prefix:
        return []
    try:
        if os.path.realpath(str(py)) != os.path.realpath(raw_exe):
            return []
    except OSError:
        return []
    prefix_real = os.path.realpath(sys.prefix)
    out: list[str] = []
    candidates: list[str] = []
    try:
        candidates.extend(site.getsitepackages())
    except Exception:
        pass
    for sp in sys.path:
        if isinstance(sp, str) and sp and sp not in candidates:
            candidates.append(sp)
    for cand in candidates:
        try:
            real_c = os.path.realpath(cand)
            if (real_c == prefix_real or real_c.startswith(prefix_real + os.sep)) and os.path.isdir(real_c):
                if real_c not in out:
                    out.append(real_c)
        except OSError:
            continue
    return out


def build_prefetch_gliner_env(
    python_path: Path | str,
    *,
    hf_home: Path | str | None = None,
) -> dict[str, str]:
    """Build Phase-0 prefetch subprocess env (downloads public HF weights only; telemetry disabled)."""
    py = Path(python_path).expanduser()
    env: dict[str, str] = {}
    for keep_key in (
        "PATH",
        "HOME",
        "USER",
        "TMPDIR",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "no_proxy",
    ):
        val = os.environ.get(keep_key)
        if val is not None:
            env[keep_key] = val

    env["HF_HOME"] = str(resolve_hf_home(hf_home))
    env["HF_HUB_DISABLE_TELEMETRY"] = "1"
    env["DO_NOT_TRACK"] = "1"
    env["TOKENIZERS_PARALLELISM"] = "false"
    env["PYTHONSAFEPATH"] = "1"
    for off_key in ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE", "HF_DATASETS_OFFLINE"):
        env.pop(off_key, None)

    venv_paths = _venv_site_packages_for_python(py)
    if venv_paths:
        env["PYTHONPATH"] = os.pathsep.join(venv_paths)
    return env


def build_offline_gliner_env(
    python_path: Path | str,
    *,
    hf_home: Path | str | None = None,
) -> dict[str, str]:
    """Build a strictly offline Phase-1 subprocess environment (`HF_HUB_OFFLINE=1`, zero proxies)."""
    py = Path(python_path).expanduser()
    env: dict[str, str] = {}
    for keep_key in ("PATH", "HOME", "USER", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE"):
        val = os.environ.get(keep_key)
        if val is not None:
            env[keep_key] = val

    env["HF_HOME"] = str(resolve_hf_home(hf_home))
    env["HF_HUB_OFFLINE"] = "1"
    env["TRANSFORMERS_OFFLINE"] = "1"
    env["HF_DATASETS_OFFLINE"] = "1"
    env["HF_HUB_DISABLE_TELEMETRY"] = "1"
    env["DO_NOT_TRACK"] = "1"
    env["TOKENIZERS_PARALLELISM"] = "false"
    env["PYTHONSAFEPATH"] = "1"
    # Explicitly strip all proxy variables so zero network calls can route out during prose scanning.
    for proxy_key in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    ):
        env.pop(proxy_key, None)

    venv_paths = _venv_site_packages_for_python(py)
    if venv_paths:
        env["PYTHONPATH"] = os.pathsep.join(venv_paths)
    return env


def _run_bounded_python_subprocess(
    *,
    py: Path,
    script: str,
    stdin_bytes: bytes,
    env: Mapping[str, str],
    timeout_s: float,
    error_prefix: str,
) -> dict[str, Any]:
    """Run one bounded isolated Python subprocess (`shell=False`) and parse its JSON stdout."""
    deadline = time.monotonic() + max(0.05, float(timeout_s))
    proc_env = dict(env)
    proc_env["PYTHONSAFEPATH"] = "1"
    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "shell": False,
        "env": proc_env,
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    try:
        proc = subprocess.Popen(
            [str(py), "-c", script],
            **popen_kwargs,
        )
    except OSError as exc:
        raise GlinerWorkerError(f"{error_prefix}_exec_error") from exc

    def _kill_worker() -> None:
        if os.name == "posix" and hasattr(os, "killpg") and getattr(proc, "pid", None):
            try:
                os.killpg(proc.pid, signal.SIGKILL)
                return
            except OSError:
                pass
        try:
            proc.kill()
        except OSError:
            pass

    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    overflow_flag = threading.Event()
    wake_event = threading.Event()

    def _read_bounded_stdout(pipe: Any, sink: list[bytes], max_bytes: int) -> None:
        total = 0
        try:
            while True:
                to_read = min(65_536, max_bytes - total + 1)
                piece = pipe.read(to_read)
                if not piece:
                    break
                total += len(piece)
                if total > max_bytes:
                    overflow_flag.set()
                    wake_event.set()
                    break
                sink.append(piece)
        except OSError:
            pass
        finally:
            try:
                pipe.close()
            except (OSError, ValueError):
                pass

    def _drain_stderr(pipe: Any, sink: list[bytes], max_bytes: int) -> None:
        kept = 0
        try:
            while True:
                piece = pipe.read(65_536)
                if not piece:
                    break
                if kept < max_bytes:
                    remain = max_bytes - kept
                    if remain > 0:
                        chunk = piece[:remain]
                        sink.append(chunk)
                        kept += len(chunk)
        except OSError:
            pass
        finally:
            try:
                pipe.close()
            except (OSError, ValueError):
                pass

    def _write_stdin(pipe: Any, data: bytes) -> None:
        try:
            pipe.write(data)
            pipe.flush()
        except OSError:
            pass
        finally:
            try:
                pipe.close()
            except (OSError, ValueError):
                pass

    def _wait_proc() -> None:
        try:
            proc.wait()
        finally:
            wake_event.set()

    t_out = threading.Thread(
        target=_read_bounded_stdout,
        args=(proc.stdout, stdout_chunks, MAX_WORKER_STDOUT_BYTES),
        daemon=True,
    )
    t_err = threading.Thread(
        target=_drain_stderr,
        args=(proc.stderr, stderr_chunks, MAX_WORKER_STDERR_BYTES),
        daemon=True,
    )
    t_in = threading.Thread(
        target=_write_stdin,
        args=(proc.stdin, stdin_bytes),
        daemon=True,
    )
    t_wait = threading.Thread(target=_wait_proc, daemon=True)

    timed_out = False
    try:
        t_out.start()
        t_err.start()
        t_in.start()
        t_wait.start()

        remaining = max(0.0, deadline - time.monotonic())
        wake_event.wait(timeout=remaining)

        if overflow_flag.is_set():
            _kill_worker()
        elif proc.poll() is None:
            timed_out = True
            _kill_worker()

        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            _kill_worker()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass

        join_timeout = 2.0 if (timed_out or overflow_flag.is_set()) else 5.0
        t_wait.join(timeout=join_timeout)
        t_out.join(timeout=join_timeout)
        t_err.join(timeout=join_timeout)
        t_in.join(timeout=2.0)
    finally:
        if proc.poll() is None:
            _kill_worker()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None and not getattr(pipe, "closed", False):
                try:
                    pipe.close()
                except (OSError, ValueError):
                    pass

    if overflow_flag.is_set():
        raise GlinerWorkerError(f"{error_prefix}_output_too_large")
    if timed_out:
        raise GlinerWorkerError(f"{error_prefix}_timeout")
    if proc.returncode != 0:
        rc_val = int(proc.returncode) if proc.returncode is not None else -1
        raise GlinerWorkerError(f"{error_prefix}_exit_code={rc_val}")

    try:
        parsed = json.loads(b"".join(stdout_chunks).decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise GlinerWorkerError(f"{error_prefix}_invalid_json") from exc
    if not isinstance(parsed, dict) or parsed.get("status") != "ok":
        raise GlinerWorkerError(f"{error_prefix}_invalid_json")
    return parsed


def prefetch_gliner_model(
    *,
    python_path: Path | str,
    model: str = DEFAULT_GLINER_MODEL,
    hf_home: Path | str | None = None,
    timeout_s: float = DEFAULT_PREFETCH_TIMEOUT_S,
) -> dict[str, Any]:
    """Phase 0: Download public HuggingFace GLiNER weights in an isolated subprocess (ZERO vault data)."""
    py = _validate_gliner_python_or_venv(python_path)
    if py is None:
        raise GlinerLearnerSecurityError("Refusing invalid or unsafe GLiNER Python interpreter path.")
    model_id = _validate_model_id(model)
    env = build_prefetch_gliner_env(py, hf_home=hf_home)
    # Strictly ONLY the public model ID is sent to Phase 0 — zero vault paths, zero filenames, zero text.
    stdin_bytes = json.dumps({"model": model_id}, ensure_ascii=False).encode("utf-8")
    return _run_bounded_python_subprocess(
        py=py,
        script=_GLINER_PREFETCH_SCRIPT,
        stdin_bytes=stdin_bytes,
        env=env,
        timeout_s=timeout_s,
        error_prefix="prefetch",
    )


def run_gliner_worker_on_chunks(
    chunks: Sequence[str],
    *,
    python_path: Path | str,
    model: str = DEFAULT_GLINER_MODEL,
    threshold: float = DEFAULT_GLINER_THRESHOLD,
    hf_home: Path | str | None = None,
    timeout_s: float = DEFAULT_WORKER_TIMEOUT_S,
) -> list[list[dict[str, Any]]]:
    """Phase 1: Run one strictly offline GLiNER subprocess on `chunks` (`shell=False`, `["person"]` only)."""
    py = _validate_gliner_python_or_venv(python_path)
    if py is None:
        raise GlinerLearnerSecurityError("Refusing invalid or unsafe GLiNER Python interpreter path.")
    if not chunks:
        return []
    model_id = _validate_model_id(model)
    env = build_offline_gliner_env(py, hf_home=hf_home)
    stdin_bytes = json.dumps(
        {
            "model": model_id,
            "labels": ["person"],
            "threshold": float(threshold),
            "chunks": [str(c) for c in chunks],
        },
        ensure_ascii=False,
    ).encode("utf-8")

    parsed = _run_bounded_python_subprocess(
        py=py,
        script=_GLINER_WORKER_SCRIPT,
        stdin_bytes=stdin_bytes,
        env=env,
        timeout_s=timeout_s,
        error_prefix="worker",
    )
    results = parsed.get("results")
    if not isinstance(results, list) or len(results) != len(chunks):
        raise GlinerWorkerError("worker_invalid_json")
    out: list[list[dict[str, Any]]] = []
    for item in results:
        if isinstance(item, list):
            out.append([dict(ent) for ent in item if isinstance(ent, Mapping)])
        else:
            out.append([])
    return out


# ---------------------------------------------------------------------------
# Multi-Mirror Vault Discovery & Differential Vault Prose Scanner
# ---------------------------------------------------------------------------


def discover_vault_roots_from_mirrors(mirrors_root: Path | str) -> list[tuple[str, Path]]:
    """Read `MirrorProjectRegistry` (`projects.json`) and return `(project_id, source_root)` for `vault` mirrors."""
    root = Path(mirrors_root).expanduser()
    reject_symlinks(root, error_cls=GlinerLearnerSecurityError, label="mirrors_root")
    registry_path = root / MirrorProjectRegistry.FILENAME
    try:
        st_reg = os.lstat(registry_path)
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise GlinerLearnerSecurityError(f"Refusing to inspect mirror registry {registry_path}: {exc}") from exc
    if stat.S_ISLNK(st_reg.st_mode) or not stat.S_ISREG(st_reg.st_mode):
        raise GlinerLearnerSecurityError(f"Refusing symlink or non-regular mirror registry: {registry_path}")

    reg = MirrorProjectRegistry.load_or_create(root)
    discovered: list[tuple[str, Path]] = []
    seen_real: set[str] = set()
    for entry in reg.list_entries():
        if entry.profile != "vault":
            continue
        src = Path(entry.source_root).expanduser()
        try:
            reject_symlinks(src, error_cls=GlinerLearnerSecurityError, label="vault mirror source_root")
            st_src = os.lstat(src)
        except (GlinerLearnerSecurityError, OSError):
            continue
        if stat.S_ISLNK(st_src.st_mode) or not stat.S_ISDIR(st_src.st_mode):
            continue
        real_key = os.path.realpath(str(src))
        if real_key in seen_real:
            continue
        seen_real.add(real_key)
        discovered.append((entry.project_id, src))
    return discovered


def _read_regular_vault_file_nofollow(
    vault_root: Path,
    rel_path: str,
    *,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> bytes | None:
    """Safely read a regular non-symlink file inside `vault_root` via `dir_fd` + `O_NOFOLLOW | O_NONBLOCK`."""
    parts = Path(rel_path).parts
    if not parts or any(p in ("", ".", "..") or "/" in p or "\\" in p for p in parts):
        return None
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    cur_fd: int | None = None
    leaf_fd: int | None = None
    try:
        cur_fd = os.open(os.fspath(vault_root), dir_flags)
        for seg in parts[:-1]:
            nxt = os.open(seg, dir_flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt
        leaf_fd = os.open(parts[-1], file_flags, dir_fd=cur_fd)
        st = os.fstat(leaf_fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        buf: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            chunk = os.read(leaf_fd, min(65_536, limit - total))
            if not chunk:
                break
            buf.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            return None
        return b"".join(buf)
    except OSError:
        return None
    finally:
        if leaf_fd is not None:
            try:
                os.close(leaf_fd)
            except OSError:
                pass
        if cur_fd is not None:
            try:
                os.close(cur_fd)
            except OSError:
                pass


def _is_covered_by_person_scorer(
    candidate: str,
    det_start: Any,
    det_end: Any,
    ps_spans: Sequence[tuple[int, int, str, float]],
    known_cf: set[str],
) -> bool:
    """Return True if `candidate` is already caught by `person_scorer` or existing known names."""
    cand_cf = candidate.casefold()
    if cand_cf in known_cf:
        return True
    ps_texts_cf = {sp_text.casefold() for _, _, sp_text, _ in ps_spans}
    if cand_cf in ps_texts_cf:
        return True
    if isinstance(det_start, int) and isinstance(det_end, int) and det_start >= 0 and det_end > det_start:
        for s, e, _sp_text, _ in ps_spans:
            if s <= det_start and det_end <= e:
                return True
    for sp_cf in ps_texts_cf:
        if cand_cf in sp_cf and re.search(rf"(?<!\w){re.escape(cand_cf)}(?!\w)", sp_cf):
            return True
    return False


_PendingFile = tuple[str, int, int, str, list[str]]


def _group_pending_files_for_batches(
    chunked_files: Sequence[_PendingFile],
    batch_size: int,
) -> list[list[_PendingFile]]:
    """Group non-empty pending files into ordered file-aligned batches of up to `batch_size` chunks."""
    limit = max(1, int(batch_size))
    ordered = sorted(chunked_files, key=lambda item: (len(item[4]), item[0]))
    groups: list[list[_PendingFile]] = []
    cur_group: list[_PendingFile] = []
    cur_chunks = 0
    for item in ordered:
        n_chunks = len(item[4])
        if cur_group and cur_chunks + n_chunks > limit:
            groups.append(cur_group)
            cur_group = [item]
            cur_chunks = n_chunks
        else:
            cur_group.append(item)
            cur_chunks += n_chunks
    if cur_group:
        groups.append(cur_group)
    return groups


def _collect_learned_names_for_chunks(
    chunks: Sequence[str],
    detections_per_chunk: Sequence[Sequence[dict[str, Any]]],
    *,
    threshold: float,
    known_names_list: list[str],
    known_cf: set[str],
) -> tuple[list[str], int, int, int]:
    """Filter worker detections against `person_scorer` + anti-FP hygiene, mutating known sets."""
    newly_learned: list[str] = []
    gliner_candidates = 0
    already_caught = 0
    rejected_anti_fp = 0

    for chunk_text, detections in zip(chunks, detections_per_chunk):
        if not detections:
            continue
        ps_spans = score_person_spans(
            chunk_text,
            preserve_code_syntax=False,
            extra_known_names=known_names_list,
        )
        for det in detections:
            lbl = str(det.get("label", "")).strip().lower()
            if lbl != "person":
                continue
            try:
                score = float(det.get("score", 0.0))
            except (TypeError, ValueError):
                continue
            if score < float(threshold):
                continue
            gliner_candidates += 1
            cand = normalize_candidate_name(str(det.get("text", "")))
            if not cand:
                rejected_anti_fp += 1
                continue
            if _is_covered_by_person_scorer(
                cand,
                det.get("start"),
                det.get("end"),
                ps_spans,
                known_cf,
            ):
                already_caught += 1
                continue
            if not is_valid_learned_person_name(cand):
                rejected_anti_fp += 1
                continue
            known_cf.add(cand.casefold())
            known_names_list.append(cand)
            newly_learned.append(cand)

    return newly_learned, gliner_candidates, already_caught, rejected_anti_fp


WorkerFn = Callable[[Sequence[str], str, float], list[list[dict[str, Any]]]]
PrefetchFn = Callable[[str, Path], Any]


def _resolve_target_vault_roots(
    *,
    vault_root: Path | str | None,
    vault_roots: Sequence[Path | str] | None,
    mirrors_root: Path | str | None,
) -> list[tuple[str, Path]]:
    """Resolve `(scope_prefix, vault_dir)` targets from explicit roots and/or `MirrorProjectRegistry`."""
    targets: list[tuple[str, Path]] = []
    seen_real: set[str] = set()

    explicit_list: list[Path] = []
    if vault_root is not None:
        explicit_list.append(Path(vault_root).expanduser())
    if vault_roots is not None:
        for item in vault_roots:
            explicit_list.append(Path(item).expanduser())

    if explicit_list:
        multiple = len(explicit_list) > 1
        for raw_root in explicit_list:
            reject_symlinks(raw_root, error_cls=GlinerLearnerSecurityError, label="vault_root")
            if not raw_root.is_dir():
                raise ContractValidationError(f"Vault root directory does not exist: {raw_root}")
            real_key = os.path.realpath(str(raw_root))
            if real_key in seen_real:
                continue
            seen_real.add(real_key)
            scope = hashlib.sha256(real_key.encode("utf-8")).hexdigest()[:12] if multiple else ""
            targets.append((scope, raw_root))
        if mirrors_root is not None:
            for pid, m_root in discover_vault_roots_from_mirrors(mirrors_root):
                real_key = os.path.realpath(str(m_root))
                if real_key in seen_real:
                    continue
                seen_real.add(real_key)
                targets.append((pid, m_root))
        return targets

    if mirrors_root is not None:
        return discover_vault_roots_from_mirrors(mirrors_root)

    raise ContractValidationError("Specify at least one of vault_roots, vault_root, or mirrors_root.")


def run_gliner_learn(
    *,
    vault_roots: Sequence[Path | str] | None = None,
    vault_root: Path | str | None = None,
    mirrors_root: Path | str | None = None,
    store_path: Path | str | None = None,
    state_dir: Path | str | None = None,
    control_settings_path: Path | str | None = None,
    python_path: Path | str | None = None,
    hf_home: Path | str | None = None,
    model: str = DEFAULT_GLINER_MODEL,
    threshold: float = DEFAULT_GLINER_THRESHOLD,
    chunk_words: int = DEFAULT_CHUNK_WORDS,
    chunk_overlap_words: int = DEFAULT_CHUNK_OVERLAP_WORDS,
    limit: int | None = None,
    force: bool = False,
    dry_run: bool = False,
    allow_model_download: bool = True,
    extra_existing_names: Sequence[str] = (),
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_chunks_per_batch: int = DEFAULT_MAX_CHUNKS_PER_BATCH,
    worker_timeout_s: float = DEFAULT_WORKER_TIMEOUT_S,
    prefetch_timeout_s: float = DEFAULT_PREFETCH_TIMEOUT_S,
    total_timeout_s: float | None = DEFAULT_TOTAL_TIMEOUT_S,
    worker_fn: WorkerFn | None = None,
    prefetch_fn: PrefetchFn | None = None,
) -> GlinerLearnResult:
    """Run an incremental local prose-only GLiNER learning pass (0 cloud bytes for vault prose)."""
    started = time.monotonic()
    if limit is not None and (isinstance(limit, bool) or int(limit) < 0):
        raise ContractValidationError("limit must be a non-negative integer.")
    validated_model = _validate_model_id(model)

    target_roots = _resolve_target_vault_roots(
        vault_root=vault_root,
        vault_roots=vault_roots,
        mirrors_root=mirrors_root,
    )

    s_path = (
        Path(store_path).expanduser()
        if store_path is not None
        else default_learned_entities_path(state_dir=state_dir)
    )
    with _try_gliner_learn_lock(s_path) as acquired:
        if not acquired:
            return GlinerLearnResult(
                status="already_running",
                model=validated_model,
                dry_run=dry_run,
                elapsed_ms=(time.monotonic() - started) * 1000.0,
                bytes_sent_to_cloud=0,
                detail="already_running",
            )
        return _run_gliner_learn_locked(
            started=started,
            target_roots=target_roots,
            s_path=s_path,
            control_settings_path=control_settings_path,
            python_path=python_path,
            hf_home=hf_home,
            model=validated_model,
            threshold=threshold,
            chunk_words=chunk_words,
            chunk_overlap_words=chunk_overlap_words,
            limit=limit,
            force=force,
            dry_run=dry_run,
            allow_model_download=bool(allow_model_download),
            extra_existing_names=extra_existing_names,
            max_file_bytes=max_file_bytes,
            max_chunks_per_batch=max_chunks_per_batch,
            worker_timeout_s=worker_timeout_s,
            prefetch_timeout_s=prefetch_timeout_s,
            total_timeout_s=None if (force and total_timeout_s == DEFAULT_TOTAL_TIMEOUT_S) else total_timeout_s,
            worker_fn=worker_fn,
            prefetch_fn=prefetch_fn,
        )


def _run_gliner_learn_locked(
    *,
    started: float,
    target_roots: Sequence[tuple[str, Path]],
    s_path: Path,
    control_settings_path: Path | str | None,
    python_path: Path | str | None,
    hf_home: Path | str | None,
    model: str,
    threshold: float,
    chunk_words: int,
    chunk_overlap_words: int,
    limit: int | None,
    force: bool,
    dry_run: bool,
    allow_model_download: bool,
    extra_existing_names: Sequence[str],
    max_file_bytes: int,
    max_chunks_per_batch: int,
    worker_timeout_s: float,
    prefetch_timeout_s: float,
    total_timeout_s: float | None,
    worker_fn: WorkerFn | None,
    prefetch_fn: PrefetchFn | None,
) -> GlinerLearnResult:
    prev_state = load_learned_store_state(s_path)
    existing_names: list[str] = list(prev_state["names"])
    prev_mtimes: dict[str, dict[str, Any]] = dict(prev_state["file_mtimes"])
    _, ctrl_strict_allowlist, ctrl_strict_additions, ctrl_lockdown = _load_gliner_control_settings(
        control_settings_path=control_settings_path,
        store_path=s_path,
    )
    if ctrl_lockdown:
        allow_model_download = False

    if not target_roots:
        return GlinerLearnResult(
            status="no_changes",
            model=model,
            dry_run=dry_run,
            total_learned_count=len(existing_names),
            elapsed_ms=(time.monotonic() - started) * 1000.0,
            bytes_sent_to_cloud=0,
        )

    resolved_python = None if worker_fn is not None else resolve_gliner_python(python_path)

    files_unchanged = 0
    files_skipped_strict = 0
    files_skipped_non_prose = 0
    discovered_prose_keys: set[str] = set()
    pending_files: list[_PendingFile] = []
    updated_mtimes: dict[str, dict[str, Any]] = dict(prev_mtimes)

    for scope_prefix, v_root in target_roots:
        def _walk(cur_dir: Path, prefix: str, _v_root: Path = v_root, _scope: str = scope_prefix) -> None:
            nonlocal files_unchanged, files_skipped_strict, files_skipped_non_prose
            try:
                with os.scandir(cur_dir) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError:
                return
            for entry in entries:
                name = entry.name
                if name in (".", ".."):
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    continue
                rel = f"{prefix}/{name}" if prefix else name
                if stat.S_ISDIR(st.st_mode):
                    if name.startswith(".") or name.lower() in SKIP_DIR_NAMES:
                        continue
                    _walk(cur_dir / name, rel, _v_root, _scope)
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue

                ext = Path(name).suffix.lower()
                if ext not in PROSE_EXTENSIONS:
                    files_skipped_non_prose += 1
                    continue

                if st.st_size > max_file_bytes:
                    files_skipped_non_prose += 1
                    continue

                mtime_key = f"{_scope}/{rel}" if _scope else rel
                file_path = cur_dir / name
                if is_strict_path(
                    rel,
                    "",
                    src_path=file_path,
                    source_root=_v_root,
                    strict_allowlist=ctrl_strict_allowlist,
                    strict_additions=ctrl_strict_additions,
                ):
                    files_skipped_strict += 1
                    updated_mtimes.pop(mtime_key, None)
                    continue

                discovered_prose_keys.add(mtime_key)

                if not force:
                    prev_meta = prev_mtimes.get(mtime_key)
                    if (
                        isinstance(prev_meta, dict)
                        and prev_meta.get("mtime_ns") == st.st_mtime_ns
                        and prev_meta.get("size") == st.st_size
                    ):
                        files_unchanged += 1
                        continue

                if limit is not None and len(pending_files) >= int(limit):
                    continue

                raw_bytes = _read_regular_vault_file_nofollow(_v_root, rel, max_bytes=max_file_bytes)
                if raw_bytes is None:
                    continue
                if b"\x00" in raw_bytes:
                    files_skipped_non_prose += 1
                    discovered_prose_keys.discard(mtime_key)
                    updated_mtimes.pop(mtime_key, None)
                    continue
                raw_text = raw_bytes.decode("utf-8", errors="replace")

                if is_strict_path(
                    rel,
                    raw_text,
                    src_path=file_path,
                    source_root=_v_root,
                    strict_allowlist=ctrl_strict_allowlist,
                    strict_additions=ctrl_strict_additions,
                ):
                    files_skipped_strict += 1
                    discovered_prose_keys.discard(mtime_key)
                    updated_mtimes.pop(mtime_key, None)
                    continue

                sha = hashlib.sha256(raw_bytes).hexdigest()
                if not force:
                    prev_meta = prev_mtimes.get(mtime_key)
                    if isinstance(prev_meta, dict) and prev_meta.get("sha256") == sha:
                        updated_mtimes[mtime_key] = {
                            "mtime_ns": st.st_mtime_ns,
                            "size": st.st_size,
                            "sha256": sha,
                        }
                        files_unchanged += 1
                        continue

                prose = extract_prose_from_markdown(raw_text)
                chunks = chunk_prose_words(
                    prose,
                    max_words=chunk_words,
                    overlap_words=chunk_overlap_words,
                )
                pending_files.append((mtime_key, st.st_mtime_ns, st.st_size, sha, chunks))

        _walk(v_root, "")

    if limit is None:
        for stale_key in [k for k in list(updated_mtimes.keys()) if k not in discovered_prose_keys]:
            updated_mtimes.pop(stale_key, None)

    zero_chunk_files: list[_PendingFile] = [item for item in pending_files if not item[4]]
    chunked_files: list[_PendingFile] = [item for item in pending_files if item[4]]

    if not chunked_files:
        for rel, mtime_ns, size, sha, _ in zero_chunk_files:
            updated_mtimes[rel] = {"mtime_ns": mtime_ns, "size": size, "sha256": sha}
        elapsed_ms = (time.monotonic() - started) * 1000.0
        status = "ok" if pending_files else "no_changes"
        res = GlinerLearnResult(
            status=status,
            model=model,
            dry_run=dry_run,
            files_scanned=len(pending_files),
            files_unchanged=files_unchanged,
            files_skipped_strict=files_skipped_strict,
            files_skipped_non_prose=files_skipped_non_prose,
            chunks_processed=0,
            gliner_candidates=0,
            already_caught=0,
            rejected_anti_fp=0,
            newly_learned_count=0,
            total_learned_count=len(existing_names),
            elapsed_ms=elapsed_ms,
            bytes_sent_to_cloud=0,
        )
        if not dry_run and (pending_files or updated_mtimes != prev_mtimes):
            save_learned_store_state(
                s_path,
                names=existing_names,
                model=model,
                stats=res.to_dict(),
                file_mtimes=updated_mtimes,
            )
        return res

    if worker_fn is None and resolved_python is None:
        elapsed_ms = (time.monotonic() - started) * 1000.0
        return GlinerLearnResult(
            status="gliner_unavailable",
            model=model,
            dry_run=dry_run,
            files_scanned=len(pending_files),
            files_unchanged=files_unchanged,
            files_skipped_strict=files_skipped_strict,
            files_skipped_non_prose=files_skipped_non_prose,
            chunks_processed=0,
            total_learned_count=len(existing_names),
            elapsed_ms=elapsed_ms,
            bytes_sent_to_cloud=0,
            detail="Local GLiNER Python interpreter not found (install optional gliner extra or set AI_PRIVACY_KIT_GLINER_PYTHON).",
        )

    # Phase 0 (optional): if model weights are not cached locally and downloads are allowed,
    # prefetch ONLY public HuggingFace weights in a separate subprocess with ZERO vault data.
    if worker_fn is None and not is_gliner_model_cached(model, hf_home=hf_home):
        if allow_model_download:
            try:
                if prefetch_fn is not None:
                    prefetch_fn(model, resolve_hf_home(hf_home))
                else:
                    assert resolved_python is not None
                    prefetch_gliner_model(
                        python_path=resolved_python,
                        model=model,
                        hf_home=hf_home,
                        timeout_s=float(prefetch_timeout_s),
                    )
            except GlinerLearnerSecurityError:
                raise
            except GlinerWorkerError as exc:
                return GlinerLearnResult(
                    status="worker_error",
                    model=model,
                    dry_run=dry_run,
                    files_scanned=0,
                    files_unchanged=files_unchanged,
                    files_skipped_strict=files_skipped_strict,
                    files_skipped_non_prose=files_skipped_non_prose,
                    chunks_processed=0,
                    total_learned_count=len(existing_names),
                    elapsed_ms=(time.monotonic() - started) * 1000.0,
                    bytes_sent_to_cloud=0,
                    detail=exc.error_code,
                )
            except Exception:
                return GlinerLearnResult(
                    status="worker_error",
                    model=model,
                    dry_run=dry_run,
                    files_scanned=0,
                    files_unchanged=files_unchanged,
                    files_skipped_strict=files_skipped_strict,
                    files_skipped_non_prose=files_skipped_non_prose,
                    chunks_processed=0,
                    total_learned_count=len(existing_names),
                    elapsed_ms=(time.monotonic() - started) * 1000.0,
                    bytes_sent_to_cloud=0,
                    detail="prefetch_exec_error",
                )

    known_names_list: list[str] = list(existing_names)
    known_cf: set[str] = {n.casefold() for n in known_names_list}
    for extra in extra_existing_names:
        norm_ex = normalize_candidate_name(extra)
        if norm_ex and norm_ex.casefold() not in known_cf:
            known_cf.add(norm_ex.casefold())
            known_names_list.append(norm_ex)

    merged_store_names = list(existing_names)
    newly_learned: list[str] = []
    gliner_candidates = 0
    already_caught = 0
    rejected_anti_fp = 0
    completed_chunked_files = 0
    completed_files = 0
    completed_chunks = 0
    zero_chunks_committed = False
    budget_reached = False

    batch_size = max(1, int(max_chunks_per_batch))
    file_groups = _group_pending_files_for_batches(chunked_files, batch_size)
    run_deadline = (started + float(total_timeout_s)) if total_timeout_s is not None else None

    def _build_result(*, status: str, detail: str = "") -> GlinerLearnResult:
        return GlinerLearnResult(
            status=status,
            model=model,
            dry_run=dry_run,
            files_scanned=completed_files,
            files_unchanged=files_unchanged,
            files_skipped_strict=files_skipped_strict,
            files_skipped_non_prose=files_skipped_non_prose,
            chunks_processed=completed_chunks,
            gliner_candidates=gliner_candidates,
            already_caught=already_caught,
            rejected_anti_fp=rejected_anti_fp,
            newly_learned_count=len(newly_learned),
            total_learned_count=len(merged_store_names),
            elapsed_ms=(time.monotonic() - started) * 1000.0,
            bytes_sent_to_cloud=0,
            detail=detail,
            newly_learned_names=tuple(sorted(newly_learned, key=lambda s: (s.casefold(), s))),
        )

    def _checkpoint(res: GlinerLearnResult) -> None:
        if not dry_run:
            save_learned_store_state(
                s_path,
                names=merged_store_names,
                model=model,
                stats=res.to_dict(),
                file_mtimes=updated_mtimes,
            )

    try:
        for group in file_groups:
            group_chunks = [c for _rel, _mt, _sz, _sha, chs in group for c in chs]
            group_detections: list[list[dict[str, Any]]] = []
            for idx in range(0, len(group_chunks), batch_size):
                batch = group_chunks[idx : idx + batch_size]
                batch_timeout = float(worker_timeout_s)
                budget_clipped = False
                if run_deadline is not None:
                    remaining = run_deadline - time.monotonic()
                    if remaining <= 1.0:
                        budget_reached = True
                        break
                    if remaining < batch_timeout:
                        batch_timeout = remaining
                        budget_clipped = True
                if worker_fn is not None:
                    batch_res = worker_fn(batch, model, float(threshold))
                else:
                    assert resolved_python is not None
                    try:
                        batch_res = run_gliner_worker_on_chunks(
                            batch,
                            python_path=resolved_python,
                            model=model,
                            threshold=float(threshold),
                            hf_home=hf_home,
                            timeout_s=batch_timeout,
                        )
                    except GlinerWorkerError as exc:
                        if exc.error_code == "worker_timeout" and budget_clipped and completed_chunked_files > 0:
                            budget_reached = True
                            break
                        raise
                if len(batch_res) != len(batch):
                    raise GlinerWorkerError("worker_invalid_json")
                group_detections.extend(batch_res)

            if budget_reached:
                break

            batch_new, cand_n, caught_n, rej_n = _collect_learned_names_for_chunks(
                group_chunks,
                group_detections,
                threshold=float(threshold),
                known_names_list=known_names_list,
                known_cf=known_cf,
            )
            gliner_candidates += cand_n
            already_caught += caught_n
            rejected_anti_fp += rej_n
            newly_learned.extend(batch_new)
            merged_store_names.extend(batch_new)

            if not zero_chunks_committed and zero_chunk_files:
                for rel, mtime_ns, size, sha, _ in zero_chunk_files:
                    updated_mtimes[rel] = {"mtime_ns": mtime_ns, "size": size, "sha256": sha}
                completed_files += len(zero_chunk_files)
                zero_chunks_committed = True

            for rel, mtime_ns, size, sha, _ in group:
                updated_mtimes[rel] = {"mtime_ns": mtime_ns, "size": size, "sha256": sha}
            completed_chunked_files += len(group)
            completed_files += len(group)
            completed_chunks += len(group_chunks)

            _checkpoint(_build_result(status="ok"))
    except GlinerLearnerSecurityError:
        raise
    except GlinerWorkerError as exc:
        err_result = _build_result(status="worker_error", detail=exc.error_code)
        if completed_chunked_files > 0:
            _checkpoint(err_result)
        return err_result
    except Exception:
        err_result = _build_result(status="worker_error", detail="worker_exec_error")
        if completed_chunked_files > 0:
            _checkpoint(err_result)
        return err_result

    if budget_reached:
        if completed_chunked_files == 0:
            return _build_result(status="worker_error", detail="worker_timeout")
        partial_result = _build_result(status="ok", detail="time_budget_reached")
        _checkpoint(partial_result)
        return partial_result

    return _build_result(status="ok")


__all__ = [
    "DEFAULT_CHUNK_OVERLAP_WORDS",
    "DEFAULT_CHUNK_WORDS",
    "DEFAULT_CONTROL_SETTINGS_RELPATH",
    "DEFAULT_GLINER_MODEL",
    "DEFAULT_GLINER_SCHEDULE_LABEL",
    "DEFAULT_GLINER_THRESHOLD",
    "DEFAULT_MAX_CHUNKS_PER_BATCH",
    "DEFAULT_MAX_FILE_BYTES",
    "DEFAULT_PREFETCH_TIMEOUT_S",
    "DEFAULT_STATE_RELPATH",
    "DEFAULT_STORE_FILENAME",
    "DEFAULT_STORE_RELPATH",
    "DEFAULT_TOTAL_TIMEOUT_S",
    "DEFAULT_WORKER_TIMEOUT_S",
    "GlinerLearnResult",
    "GlinerLearnerSecurityError",
    "GlinerWorkerError",
    "LEARNED_ENTITIES_SCHEMA_VERSION",
    "MAX_LEARNED_NAMES",
    "MAX_STORE_BYTES",
    "MAX_WORKER_STDERR_BYTES",
    "MAX_WORKER_STDOUT_BYTES",
    "PROSE_EXTENSIONS",
    "PrefetchFn",
    "SKIP_DIR_NAMES",
    "WorkerFn",
    "build_offline_gliner_env",
    "build_prefetch_gliner_env",
    "chunk_prose_words",
    "clear_learned_names_cache",
    "default_learned_entities_path",
    "discover_vault_roots_from_mirrors",
    "extract_prose_from_markdown",
    "get_gliner_learner_status",
    "is_gliner_auto_learn_enabled",
    "is_gliner_model_cached",
    "is_strict_path",
    "is_valid_learned_person_name",
    "load_learned_person_names",
    "load_learned_store_state",
    "normalize_candidate_name",
    "prefetch_gliner_model",
    "resolve_gliner_python",
    "resolve_hf_home",
    "run_default_gliner_learn",
    "run_gliner_learn",
    "run_gliner_worker_on_chunks",
    "save_learned_store_state",
]
