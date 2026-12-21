"""Tier 0 Schema-Only Local Execution (scrubbed schema + restricted read-only SQLite + templates + rubrics).

Strictly declarative and local-only:
- ZERO arbitrary Python execution (`eval` / `exec` / generated Python code is absent by design).
- ZERO real rows or raw identifying labels/names/secrets in outbound schema prompts.
- Results from SQLite, placeholder templates, and declarative rubrics remain strictly local.
"""

from __future__ import annotations

import datetime
import json
import math
import re
import sqlite3
import time
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from .contracts import (
    ContractValidationError,
    SchemaExecutionError,
    SchemaExecutionResult,
    SchemaLeakError,
    SqlPolicyViolationError,
)

# Strictly allowlisted pure read-only SQLite functions (excludes memory-amplifying
# functions such as zeroblob, randomblob, hex, printf, format, and load_extension).
ALLOWED_SQL_FUNCTIONS: frozenset[str] = frozenset({
    "abs",
    "avg",
    "cast",
    "coalesce",
    "count",
    "date",
    "datetime",
    "group_concat",
    "ifnull",
    "iif",
    "instr",
    "json_array_length",
    "json_extract",
    "json_type",
    "length",
    "like",
    "lower",
    "ltrim",
    "max",
    "min",
    "nullif",
    "replace",
    "round",
    "rtrim",
    "strftime",
    "substr",
    "substring",
    "sum",
    "time",
    "total",
    "trim",
    "typeof",
    "upper",
})

DEFAULT_MAX_SQLITE_RESULT_BYTES = 512_000
_SQLITE_LIMIT_LENGTH = 262_144
_SQLITE_LIMIT_SQL_LENGTH = 32_768
_SQLITE_LIMIT_EXPR_DEPTH = 64
_SQLITE_LIMIT_COMPOUND_SELECT = 16
_SQLITE_LIMIT_VDBE_OP = 250_000

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?)?$")
_MONTH_NAME_PATTERN = (
    r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
    r"Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)"
)
_DATE_LITERAL_RE = re.compile(
    rf"(?:"
    rf"(?<!\d)(?:19|20)\d{{2}}-\d{{2}}-\d{{2}}(?:[T ]\d{{2}}:\d{{2}}(?::\d{{2}})?(?:\.\d+)?(?:Z|[+-]\d{{2}}:?\d{{2}})?)?(?!\d)"
    rf"|(?<!\d)(?:19|20)\d{{2}}/\d{{1,2}}/\d{{1,2}}(?!\d)"
    rf"|(?<!\d)\d{{1,2}}[/-]\d{{1,2}}[/-](?:(?:19|20)\d{{2}}|\d{{2}})(?!\d)"
    rf"|(?<!\d)\d{{1,2}}\.\d{{1,2}}\.(?:19|20)\d{{2}}(?!\d)"
    rf"|\b\d{{1,2}}(?:st|nd|rd|th)?\s+{_MONTH_NAME_PATTERN}\s+(?:19|20)\d{{2}}\b"
    rf"|\b{_MONTH_NAME_PATTERN}\s+\d{{1,2}}(?:st|nd|rd|th)?,?\s+(?:19|20)\d{{2}}\b"
    rf")",
    re.IGNORECASE,
)
_MONEY_LITERAL_RE = re.compile(
    r"(?:"
    r"(?:[+-]\s*)?(?:[$€£¥]|(?<![A-Za-z0-9_])(?:USD|EUR|GBP|CHF|CAD|AUD|JPY)\b\s*)(?:[+-]\s*)?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?(?![A-Za-z0-9_])(?!\.\d)"
    r"|(?<![A-Za-z0-9_])(?<!\d\.)[+-]?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?\s*(?:USD|EUR|GBP|CHF|CAD|AUD|JPY)\b"
    r")",
    re.IGNORECASE,
)
_NUMERIC_LITERAL_RE = re.compile(
    r"(?:"
    r"(?<![A-Za-z0-9_])(?<!\d\.)[+-]?(?:\d{1,3}(?:,\d{3})+|\d+)\.\d+%?(?![A-Za-z0-9_])(?!\.\d)"
    r"|(?<![A-Za-z0-9_])[+-]?\d{1,3}(?:,\d{3})+%?(?![A-Za-z0-9_])"
    r"|(?<![A-Za-z0-9_])(?:[+-]\d+%?|\d+%)(?![A-Za-z0-9_])"
    r"|(?<![A-Za-z0-9_])\d{2,}(?![A-Za-z0-9_])"
    r")"
)
_ENTITY_NAME_COLUMN_RE = re.compile(
    r"(?:name|person|patient|client|customer|owner|author|employee|staff|member|user|"
    r"contact|holder|counterparty|vendor|supplier|doctor|physician|clinician|manager|"
    r"assignee|recipient|sender|beneficiary|payee|payer|party|entity|company|firm|"
    r"surname|nickname)",
    re.IGNORECASE,
)
_SHORT_AMBIGUOUS_WORDS: frozenset[str] = frozenset({
    "all", "an", "and", "any", "are", "as", "at", "avg", "be", "but", "by",
    "can", "col", "do", "eur", "for", "gbp", "get", "go", "had", "has", "he",
    "id", "if", "in", "is", "it", "max", "me", "min", "my", "no", "not",
    "of", "on", "or", "per", "row", "set", "so", "sum", "the", "to", "top",
    "up", "us", "usd", "via", "was", "we", "yes",
})
_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)")
_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_-])("
    r"gh[pousr]_[A-Za-z0-9_]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[bapser]-[A-Za-z0-9-]{10,}"
    r"|sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{16,}"
    r"|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|AIza[0-9A-Za-z_-]{30,}"
    r"|A(?:KIA|SIA)[0-9A-Z]{16}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r")(?![A-Za-z0-9_-])"
)
_LABELED_SECRET_RE = re.compile(
    r"\b(api[_-]?key|api[_-]?secret|client[_-]?secret|access[_-]?token|auth[_-]?token|"
    r"secret[_-]?key|private[_-]?key|password|passphrase)"
    r"([ \t]*[:=][ \t]*)"
    r"([^\s\"'`,;)}]{6,})",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_BSN_LABELED_RE = re.compile(r"(\b(?:bsn|burgerservicenummer)\b[ \t:=#-]{1,4})(\d{9})\b", re.IGNORECASE)
_PHONE_RE = re.compile(r"(?<!\d)(?:\+\d{1,3}[\s.-]?\(?\d{1,4}\)?(?:[\s.-]?\d{2,4}){2,4})(?!\d)")
_CARD_RE = re.compile(r"(?<!\d)(?:\d{4}[ -]){3}\d{4}(?!\d)")

# Multi-word capitalized personal name heuristic (e.g. "Alice Smith", "Dr. Clara Vance").
_PERSON_NAME_RE = re.compile(
    r"\b(?:(?:Dr|Mr|Mrs|Ms|Prof)\.\s+)?([A-Z][a-z]{1,24}(?:\s+(?:van|de|der|den|la|le|von))?\s+[A-Z][a-z]{1,24})\b"
)
_NON_PERSON_BIGRAMS: frozenset[str] = frozenset({
    "group by",
    "order by",
    "sort by",
    "average by",
    "total by",
    "count by",
    "sum by",
    "net margin",
    "gross margin",
    "profit margin",
    "annual revenue",
    "quarterly revenue",
    "monthly revenue",
    "tax year",
    "fiscal year",
    "blood panel",
    "lab results",
    "privacy gateway",
    "north america",
    "south america",
    "western europe",
    "united states",
    "united kingdom",
})

_GENERIC_COLUMN_HINTS: frozenset[str] = frozenset({
    "id",
    "date",
    "time",
    "year",
    "month",
    "quarter",
    "status",
    "category",
    "type",
    "region",
    "country",
    "department",
    "amount",
    "total",
    "revenue",
    "cost",
    "margin",
    "price",
    "quantity",
    "count",
    "score",
    "rate",
    "hours",
    "units",
})

_PLACEHOLDER_RE = re.compile(r"\{\{\s*(?:enclave:)?([A-Za-z0-9_.-]+)\s*\}\}")

_ALLOWED_RUBRIC_KEYS: frozenset[str] = frozenset({
    "filters",
    "filter_logic",
    "score_rules",
    "group_by",
    "aggregations",
    "select",
    "sort_by",
    "limit",
})
_ALLOWED_RUBRIC_OPS: frozenset[str] = frozenset({
    "eq",
    "ne",
    "gt",
    "gte",
    "lt",
    "lte",
    "in",
    "not_in",
    "contains",
    "startswith",
    "endswith",
    "is_null",
    "not_null",
})
_ALLOWED_AGG_OPS: frozenset[str] = frozenset({"count", "sum", "avg", "min", "max"})

_FORBIDDEN_SQL_PREFIXES: tuple[str, ...] = ("sqlite_",)


@dataclass(frozen=True)
class SanitizedColumnSchema:
    """Outbound-safe column metadata (uses neutral alias, never raw identifying label)."""

    alias: str
    inferred_type: str
    nullable: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "alias": self.alias,
            "inferred_type": self.inferred_type,
            "nullable": self.nullable,
        }


@dataclass(frozen=True)
class SanitizedTableSchema:
    """Outbound-safe table metadata with synthetic dummy rows only."""

    alias: str
    row_count: int
    row_count_bucket: str
    columns: tuple[SanitizedColumnSchema, ...]
    dummy_rows: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "alias": self.alias,
            "row_count": self.row_count,
            "row_count_bucket": self.row_count_bucket,
            "columns": [c.to_dict() for c in self.columns],
            "dummy_rows": [dict(r) for r in self.dummy_rows],
        }


@dataclass(frozen=True)
class SanitizedSchema:
    """Complete Tier 0 sanitized schema package separating outbound payload from local reverse maps."""

    sanitized_task: str
    tables: tuple[SanitizedTableSchema, ...]
    table_alias_map: dict[str, str] = field(default_factory=dict)
    column_alias_map: dict[str, dict[str, str]] = field(default_factory=dict)
    scrubbed_entities_count: dict[str, int] = field(default_factory=dict)

    def outbound_payload(self) -> dict[str, Any]:
        """Return ONLY the outbound-safe payload (never includes local reverse alias maps)."""
        return {
            "sanitized_task": self.sanitized_task,
            "tables": [t.to_dict() for t in self.tables],
        }


def _row_count_bucket(count: int) -> str:
    if count == 0:
        return "0"
    if count <= 10:
        return "1-10"
    if count <= 100:
        return "11-100"
    if count <= 1_000:
        return "101-1000"
    return "1000+"


def _infer_column_type(values: Sequence[Any]) -> tuple[str, bool]:
    non_null = [v for v in values if v is not None and v != ""]
    nullable = len(non_null) < len(values)
    if not non_null:
        return "string", True
    if all(isinstance(v, bool) for v in non_null):
        return "boolean", nullable
    if all(not isinstance(v, bool) and isinstance(v, int) for v in non_null):
        return "integer", nullable
    if all(not isinstance(v, bool) and isinstance(v, (int, float)) for v in non_null):
        return "float", nullable
    if all(
        isinstance(v, (datetime.date, datetime.datetime))
        or (isinstance(v, str) and bool(_ISO_DATE_RE.fullmatch(v.strip()) or _DATE_LITERAL_RE.fullmatch(v.strip())))
        for v in non_null
    ):
        return "date", nullable
    return "string", nullable


def _is_proper_case_short(value: str) -> bool:
    return 2 <= len(value) <= 3 and value.isalpha() and value[0].isupper() and value[1:].islower()


def _is_non_trivial_numeric_str(value: str) -> bool:
    cleaned = value.strip()
    if not cleaned:
        return False
    if cleaned in ("0", "1"):
        return False
    return bool(_MONEY_LITERAL_RE.fullmatch(cleaned) or _NUMERIC_LITERAL_RE.fullmatch(cleaned))


def _collect_cell_literals(
    raw_col: str,
    col_values: Sequence[Any],
) -> tuple[set[str], set[str]]:
    """Collect real cell values to scrub & leak-check (case-insensitive, case-sensitive)."""
    ci_cells: set[str] = set()
    cs_cells: set[str] = set()
    is_entity_col = bool(_ENTITY_NAME_COLUMN_RE.search(raw_col))

    for v in col_values:
        if v is None or isinstance(v, bool):
            continue
        if isinstance(v, datetime.datetime):
            ci_cells.add(v.isoformat())
            ci_cells.add(v.date().isoformat())
            continue
        if isinstance(v, datetime.date):
            ci_cells.add(v.isoformat())
            continue
        if isinstance(v, int):
            if abs(v) >= 10 or v < 0:
                ci_cells.add(str(v))
                if abs(v) >= 1000:
                    ci_cells.add(f"{v:,}")
            continue
        if isinstance(v, float):
            if not math.isfinite(v):
                continue
            ci_cells.add(str(v))
            if abs(v - round(v, 2)) < 1e-9:
                ci_cells.add(f"{v:.2f}")
            if abs(v) >= 1000:
                ci_cells.add(f"{v:,}")
                if abs(v - round(v, 2)) < 1e-9:
                    ci_cells.add(f"{v:,.2f}")
            if v.is_integer():
                iv = int(v)
                if abs(iv) >= 10 or iv < 0:
                    ci_cells.add(str(iv))
                    if abs(iv) >= 1000:
                        ci_cells.add(f"{iv:,}")
            continue
        if isinstance(v, str):
            s = v.strip()
            if not s:
                continue
            if _ISO_DATE_RE.fullmatch(s) or _DATE_LITERAL_RE.fullmatch(s):
                ci_cells.add(s)
                if len(s) >= 10 and _ISO_DATE_RE.fullmatch(s):
                    ci_cells.add(s[:10])
                continue
            if len(s) >= 4:
                ci_cells.add(s)
                continue
            if 2 <= len(s) <= 3:
                if _is_non_trivial_numeric_str(s):
                    ci_cells.add(s)
                elif s.lower() not in _SHORT_AMBIGUOUS_WORDS:
                    # Any non-ambiguous 2-3 char real cell (e.g., "LI", "eva", "Wu")
                    # is scrubbed & blocked case-insensitively regardless of column name or case.
                    ci_cells.add(s)
                elif is_entity_col:
                    # Even short ambiguous words (e.g., "max" or "Max") in an entity/name column
                    # are real personal identifiers. Match exact cell casing so lowercase "max"
                    # in patient_name is scrubbed & guarded while capitalized "Max" preserves
                    # lowercase SQL keywords like "find max ...".
                    cs_cells.add(s)
                    if s.islower():
                        cs_cells.add(s.capitalize())
                elif _is_proper_case_short(s) and s[0].isupper():
                    cs_cells.add(s)
    return ci_cells, cs_cells


def _compile_cell_pattern(term: str, *, case_sensitive: bool) -> re.Pattern[str]:
    escaped = re.escape(term)
    prefix = r"(?<![A-Za-z0-9_])(?<!\d\.)" if term[0].isdigit() else r"(?<![A-Za-z0-9_])"
    suffix = r"(?![A-Za-z0-9_])(?!\.\d)" if term[-1].isdigit() else r"(?![A-Za-z0-9_])"
    flags = 0 if case_sensitive else re.IGNORECASE
    return re.compile(f"{prefix}{escaped}{suffix}", flags)


def _generate_dummy_value(
    inferred_type: str,
    col_index: int,
    row_index: int,
    *,
    avoid_values: frozenset[str] = frozenset(),
) -> Any:
    n = row_index + 1
    if inferred_type == "boolean":
        return (row_index + col_index) % 2 == 0
    if inferred_type == "integer":
        val = 100 * n + col_index
        while str(val) in avoid_values or f"{val:,}" in avoid_values:
            val += 1000
        return val
    if inferred_type == "float":
        val_f = round(10.5 * n + 0.25 * col_index, 2)
        while str(val_f) in avoid_values or f"{val_f:.2f}" in avoid_values:
            val_f = round(val_f + 100.13, 2)
        return val_f
    if inferred_type == "date":
        year = 2025
        month = ((row_index + col_index) % 12) + 1
        day = ((row_index * 5 + 7) % 28) + 1
        candidate = f"{year}-{month:02d}-{day:02d}"
        while candidate in avoid_values:
            year -= 1
            candidate = f"{year}-{month:02d}-{day:02d}"
        return candidate
    return f"synthetic_val_{col_index}_{n}"


def _scrub_text_for_schema(
    text: str,
    *,
    table_replacements: Sequence[tuple[str, str]],
    column_replacements: Sequence[tuple[str, str]],
    cell_literals: Sequence[str],
    case_sensitive_cell_literals: Sequence[str],
    sensitive_terms: Sequence[str],
    counts: dict[str, int],
) -> str:
    """Deterministically scrub secrets, PII, dates, numbers, real identifiers, and names from `user_task`."""
    out = text

    def _bump(kind: str) -> None:
        counts[kind] = counts.get(kind, 0) + 1

    # 1. Hard-redact secrets first.
    out, n = _PEM_RE.subn("[SECRET_REDACTED]", out)
    if n:
        counts["SECRET"] = counts.get("SECRET", 0) + n
    out, n = _SECRET_RE.subn("[SECRET_REDACTED]", out)
    if n:
        counts["SECRET"] = counts.get("SECRET", 0) + n

    def _repl_labeled_secret(m: re.Match[str]) -> str:
        _bump("SECRET")
        return f"{m.group(1)}{m.group(2)}[SECRET_REDACTED]"

    out = _LABELED_SECRET_RE.sub(_repl_labeled_secret, out)

    # 2. Deterministically pseudonymize emails, IBANs, SSNs, BSNs, cards, phones.
    email_map: dict[str, str] = {}

    def _repl_email(m: re.Match[str]) -> str:
        raw = m.group(0).lower()
        if raw not in email_map:
            email_map[raw] = f"[EMAIL_{len(email_map) + 1}]"
        _bump("EMAIL")
        return email_map[raw]

    out = _EMAIL_RE.sub(_repl_email, out)
    out, n = _IBAN_RE.subn("[IBAN_REDACTED]", out)
    if n:
        counts["IBAN"] = counts.get("IBAN", 0) + n
    out, n = _SSN_RE.subn("[ID_REDACTED]", out)
    if n:
        counts["ID"] = counts.get("ID", 0) + n
    out, n = _BSN_LABELED_RE.subn(r"\1[ID_REDACTED]", out)
    if n:
        counts["ID"] = counts.get("ID", 0) + n
    out, n = _CARD_RE.subn("[CARD_REDACTED]", out)
    if n:
        counts["CARD"] = counts.get("CARD", 0) + n
    out, n = _PHONE_RE.subn("[PHONE_REDACTED]", out)
    if n:
        counts["PHONE"] = counts.get("PHONE", 0) + n

    # 3. Map original table names and column names mentioned in user_task to their neutral aliases.
    for orig, alias in table_replacements:
        pat = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(orig)}(?![A-Za-z0-9_])", re.IGNORECASE)
        out, n = pat.subn(alias, out)
        if n:
            counts["TABLE_ALIAS"] = counts.get("TABLE_ALIAS", 0) + n

    for orig, alias in column_replacements:
        pat = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(orig)}(?![A-Za-z0-9_])", re.IGNORECASE)
        out, n = pat.subn(alias, out)
        if n:
            counts["COLUMN_ALIAS"] = counts.get("COLUMN_ALIAS", 0) + n

    # 4. Scrub exact date/timestamp literals and currency/money literals directly.
    date_map: dict[str, str] = {}

    def _repl_date(m: re.Match[str]) -> str:
        raw = m.group(0).lower()
        if raw not in date_map:
            date_map[raw] = f"[DATE_{len(date_map) + 1}]"
        _bump("DATE")
        return date_map[raw]

    out = _DATE_LITERAL_RE.sub(_repl_date, out)

    amount_map: dict[str, str] = {}

    def _repl_money(m: re.Match[str]) -> str:
        raw = m.group(0).strip().lower()
        if raw not in amount_map:
            amount_map[raw] = f"[AMOUNT_{len(amount_map) + 1}]"
        _bump("AMOUNT")
        return amount_map[raw]

    out = _MONEY_LITERAL_RE.sub(_repl_money, out)

    # 5. Replace longer (>= 4 char) explicit sensitive terms and real cell literals (longest-first).
    value_map: dict[str, str] = {}
    for term in sorted(
        {t.strip() for t in (*sensitive_terms, *cell_literals) if isinstance(t, str) and len(t.strip()) >= 4},
        key=len,
        reverse=True,
    ):
        pat = _compile_cell_pattern(term, case_sensitive=False)
        if pat.search(out):
            key = term.lower()
            if key not in value_map:
                value_map[key] = f"[VALUE_{len(value_map) + 1}]"
            out, n = pat.subn(value_map[key], out)
            if n:
                counts["SENSITIVE_VALUE"] = counts.get("SENSITIVE_VALUE", 0) + n

    # 6. Pseudonymize multi-word capitalized personal names (before single-token short names so
    #    full names like "Eva Chen" are replaced as one unit rather than leaving the surname).
    person_map: dict[str, str] = {}

    def _repl_person(m: re.Match[str]) -> str:
        full = m.group(0)
        core = m.group(1)
        if core.lower() in _NON_PERSON_BIGRAMS:
            return full
        key = core.lower()
        if key not in person_map:
            person_map[key] = f"[PERSON_{len(person_map) + 1}]"
        _bump("PERSON")
        return person_map[key]

    out = _PERSON_NAME_RE.sub(_repl_person, out)

    # 7. Replace short (2-3 char) real cell literals & sensitive terms (short names, decimals, etc.).
    for term in sorted(
        {t.strip() for t in (*sensitive_terms, *cell_literals) if isinstance(t, str) and 2 <= len(t.strip()) < 4},
        key=len,
        reverse=True,
    ):
        pat = _compile_cell_pattern(term, case_sensitive=False)
        if pat.search(out):
            key = term.lower()
            if key not in value_map:
                value_map[key] = f"[VALUE_{len(value_map) + 1}]"
            out, n = pat.subn(value_map[key], out)
            if n:
                counts["SENSITIVE_VALUE"] = counts.get("SENSITIVE_VALUE", 0) + n

    for term in sorted(
        {t.strip() for t in case_sensitive_cell_literals if isinstance(t, str) and len(t.strip()) >= 2},
        key=len,
        reverse=True,
    ):
        pat = _compile_cell_pattern(term, case_sensitive=True)
        if pat.search(out):
            key = f"cs:{term}"
            if key not in value_map:
                value_map[key] = f"[VALUE_{len(value_map) + 1}]"
            out, n = pat.subn(value_map[key], out)
            if n:
                counts["SENSITIVE_VALUE"] = counts.get("SENSITIVE_VALUE", 0) + n

    # 8. Scrub any remaining non-trivial numeric literals (decimals, multi-digit, signed, percent).
    num_map: dict[str, str] = {}

    def _repl_num(m: re.Match[str]) -> str:
        raw = m.group(0)
        if raw not in num_map:
            num_map[raw] = f"[NUM_{len(num_map) + 1}]"
        _bump("NUMERIC")
        return num_map[raw]

    out = _NUMERIC_LITERAL_RE.sub(_repl_num, out)
    return out


def _verify_no_outbound_leaks(
    *,
    sanitized_task: str,
    sanitized_tables: Sequence[SanitizedTableSchema],
    raw_table_names: Sequence[str],
    raw_identifying_columns: Sequence[str],
    real_cell_values: Sequence[str],
    case_sensitive_cell_values: Sequence[str] = (),
    sensitive_terms: Sequence[str] = (),
) -> None:
    """Fail-closed outbound leak guard over the serialized schema payload."""
    text_chunks: list[str] = [sanitized_task]
    dummy_values: list[str] = []
    for tbl in sanitized_tables:
        text_chunks.append(tbl.alias)
        for col in tbl.columns:
            text_chunks.append(col.alias)
        for row in tbl.dummy_rows:
            for k, v in row.items():
                text_chunks.append(str(k))
                dummy_values.append(str(v))
    text_blob = "\n".join(text_chunks)
    blob = "\n".join([*text_chunks, *dummy_values])
    dummy_values_exact = set(dummy_values)
    dummy_values_lower = {v.lower() for v in dummy_values}

    if (
        _PEM_RE.search(blob)
        or _SECRET_RE.search(blob)
        or _EMAIL_RE.search(blob)
        or _IBAN_RE.search(blob)
        or _SSN_RE.search(blob)
        or _CARD_RE.search(blob)
        or _PHONE_RE.search(blob)
    ):
        raise SchemaLeakError("Outbound Tier 0 schema payload failed secret/PII leak guard.")

    if (
        _DATE_LITERAL_RE.search(sanitized_task)
        or _MONEY_LITERAL_RE.search(sanitized_task)
        or _NUMERIC_LITERAL_RE.search(sanitized_task)
    ):
        raise SchemaLeakError(
            "Outbound Tier 0 sanitized_task failed date/amount/numeric literal leak guard."
        )

    for term in sensitive_terms:
        cleaned = term.strip()
        if len(cleaned) >= 2 and _compile_cell_pattern(cleaned, case_sensitive=False).search(blob):
            raise SchemaLeakError("Outbound Tier 0 schema payload retained a caller-flagged sensitive term.")

    for tname in raw_table_names:
        if len(tname) >= 3 and not re.fullmatch(r"table_\d+", tname, re.IGNORECASE):
            if re.search(rf"(?<![A-Za-z0-9_]){re.escape(tname)}(?![A-Za-z0-9_])", blob, re.IGNORECASE):
                raise SchemaLeakError("Outbound Tier 0 schema payload leaked a raw table name.")

    for cname in raw_identifying_columns:
        if len(cname) >= 3 and not re.fullmatch(r"col_\d+", cname, re.IGNORECASE):
            if re.search(rf"(?<![A-Za-z0-9_]){re.escape(cname)}(?![A-Za-z0-9_])", blob, re.IGNORECASE):
                raise SchemaLeakError("Outbound Tier 0 schema payload leaked a raw column label.")

    for cell in real_cell_values:
        cleaned = cell.strip()
        if len(cleaned) >= 2 and (
            _compile_cell_pattern(cleaned, case_sensitive=False).search(text_blob)
            or cleaned.lower() in dummy_values_lower
        ):
            raise SchemaLeakError("Outbound Tier 0 schema payload leaked a real table cell value.")

    for cell in case_sensitive_cell_values:
        cleaned = cell.strip()
        if len(cleaned) >= 2 and (
            _compile_cell_pattern(cleaned, case_sensitive=True).search(text_blob)
            or cleaned in dummy_values_exact
        ):
            raise SchemaLeakError("Outbound Tier 0 schema payload leaked a short real table cell value.")


def extract_sanitized_schema(
    tables: Mapping[str, Sequence[Mapping[str, Any]]],
    user_task: str,
    *,
    dummy_row_count: int = 3,
    sensitive_terms: Sequence[str] = (),
    extra_leak_check_terms: Sequence[str] = (),
) -> SanitizedSchema:
    """Extract outbound-safe schema metadata, synthetic dummy rows, and scrubbed `user_task`.

    - Maps every table name to `table_N` and every column label to `col_M` while preserving
      local-only reverse maps (`table_alias_map`, `column_alias_map`).
    - Generates purely synthetic dummy rows matching inferred column types (zero real rows).
    - Deterministically scrubs secrets, PII, personal names (including 2-3 char short names),
      dates/timestamps, non-trivial numeric/money literals, real cell values, and table/column
      labels from `user_task`, then runs a fail-closed leak guard before returning.
    """
    if not isinstance(tables, Mapping) or not tables:
        raise ContractValidationError("tables must be a non-empty mapping of table_name -> rows.")
    if not isinstance(user_task, str) or not user_task.strip():
        raise ContractValidationError("user_task must be a non-empty string.")
    if isinstance(dummy_row_count, bool) or not isinstance(dummy_row_count, int) or not (1 <= dummy_row_count <= 10):
        raise ContractValidationError("dummy_row_count must be an integer between 1 and 10.")

    sanitized_tables: list[SanitizedTableSchema] = []
    table_alias_map: dict[str, str] = {}
    column_alias_map: dict[str, dict[str, str]] = {}
    table_replacements: list[tuple[str, str]] = []
    column_replacements: list[tuple[str, str]] = []
    raw_identifying_columns: list[str] = []
    real_cell_strings: set[str] = set()
    real_cell_cs_strings: set[str] = set()

    # Pre-pass: collect schema specs and real cell literals across all tables so synthetic
    # dummy rows never collide with any real table cell value.
    pending_tables: list[tuple[str, int, list[SanitizedColumnSchema]]] = []

    for t_idx, (raw_table_name, rows) in enumerate(tables.items(), start=1):
        if not isinstance(raw_table_name, str) or not raw_table_name.strip():
            raise ContractValidationError("Table names must be non-empty strings.")
        if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)):
            raise ContractValidationError(f"Rows for table {raw_table_name!r} must be a sequence of dicts.")

        table_alias = f"table_{t_idx}"
        table_alias_map[table_alias] = raw_table_name
        table_replacements.append((raw_table_name, table_alias))

        col_order: list[str] = []
        col_seen: set[str] = set()
        for row in rows:
            if not isinstance(row, Mapping):
                raise ContractValidationError(f"Row in table {raw_table_name!r} must be a mapping.")
            for col in row.keys():
                if not isinstance(col, str) or not col.strip():
                    raise ContractValidationError("Column names must be non-empty strings.")
                if col not in col_seen:
                    col_seen.add(col)
                    col_order.append(col)

        col_schemas: list[SanitizedColumnSchema] = []
        table_col_map: dict[str, str] = {}
        for c_idx, raw_col in enumerate(col_order, start=1):
            col_alias = f"col_{c_idx}"
            table_col_map[col_alias] = raw_col
            column_replacements.append((raw_col, col_alias))
            if raw_col.lower() not in _GENERIC_COLUMN_HINTS:
                raw_identifying_columns.append(raw_col)

            col_values = [row.get(raw_col) for row in rows]
            inferred_type, nullable = _infer_column_type(col_values)
            col_schemas.append(
                SanitizedColumnSchema(
                    alias=col_alias,
                    inferred_type=inferred_type,
                    nullable=nullable,
                )
            )
            ci_cells, cs_cells = _collect_cell_literals(raw_col, col_values)
            real_cell_strings.update(ci_cells)
            real_cell_cs_strings.update(cs_cells)

        column_alias_map[table_alias] = table_col_map
        pending_tables.append((table_alias, len(rows), col_schemas))

    avoid_dummy = frozenset(real_cell_strings | real_cell_cs_strings)
    for table_alias, row_len, col_schemas in pending_tables:
        dummy_rows: list[dict[str, Any]] = []
        for r_idx in range(dummy_row_count):
            dummy_row = {
                col.alias: _generate_dummy_value(
                    col.inferred_type,
                    c_idx,
                    r_idx,
                    avoid_values=avoid_dummy,
                )
                for c_idx, col in enumerate(col_schemas, start=1)
            }
            dummy_rows.append(dummy_row)

        sanitized_tables.append(
            SanitizedTableSchema(
                alias=table_alias,
                row_count=row_len,
                row_count_bucket=_row_count_bucket(row_len),
                columns=tuple(col_schemas),
                dummy_rows=tuple(dummy_rows),
            )
        )

    # Longest replacements first so compound identifiers match before substrings.
    table_replacements.sort(key=lambda item: len(item[0]), reverse=True)
    column_replacements.sort(key=lambda item: len(item[0]), reverse=True)

    counts: dict[str, int] = {}
    sanitized_task = _scrub_text_for_schema(
        user_task.strip(),
        table_replacements=table_replacements,
        column_replacements=column_replacements,
        cell_literals=sorted(real_cell_strings),
        case_sensitive_cell_literals=sorted(real_cell_cs_strings),
        sensitive_terms=sensitive_terms,
        counts=counts,
    )

    _verify_no_outbound_leaks(
        sanitized_task=sanitized_task,
        sanitized_tables=sanitized_tables,
        raw_table_names=list(tables.keys()),
        raw_identifying_columns=raw_identifying_columns,
        real_cell_values=sorted(real_cell_strings),
        case_sensitive_cell_values=sorted(real_cell_cs_strings),
        sensitive_terms=tuple(sensitive_terms) + tuple(extra_leak_check_terms),
    )

    return SanitizedSchema(
        sanitized_task=sanitized_task,
        tables=tuple(sanitized_tables),
        table_alias_map=table_alias_map,
        column_alias_map=column_alias_map,
        scrubbed_entities_count=counts,
    )


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _strip_sql_comments_and_validate_single_statement(sql: str) -> str:
    """Validate that `sql` is a single read-only SELECT/WITH statement with no multi-statement `;`."""
    if not isinstance(sql, str) or not sql.strip():
        raise SqlPolicyViolationError("SQL query must be a non-empty string.")

    # Lex SQL while preserving string literals and stripping comments.
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        # Single-quoted string literal
        if ch == "'":
            out.append(ch)
            i += 1
            while i < n:
                out.append(sql[i])
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        out.append(sql[i + 1])
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        # Double-quoted identifier
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                out.append(sql[i])
                if sql[i] == '"':
                    if i + 1 < n and sql[i + 1] == '"':
                        out.append(sql[i + 1])
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        # Line comment --
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            out.append(" ")
            continue
        # Block comment /* ... */
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            if end == -1:
                raise SqlPolicyViolationError("Unterminated SQL block comment.")
            i = end + 2
            out.append(" ")
            continue
        out.append(ch)
        i += 1

    cleaned = "".join(out).strip()
    if not cleaned:
        raise SqlPolicyViolationError("SQL query is empty after stripping comments.")

    # Allow at most one trailing semicolon; reject any interior semicolon (multi-statement injection).
    if cleaned.endswith(";"):
        cleaned = cleaned[:-1].strip()
    if ";" in _strip_quoted_literals(cleaned):
        raise SqlPolicyViolationError("Multi-statement SQL injection blocked: only a single SELECT is permitted.")

    first_word_match = re.match(r"^([A-Za-z_]+)", cleaned)
    first_word = first_word_match.group(1).upper() if first_word_match else ""
    if first_word not in ("SELECT", "WITH"):
        raise SqlPolicyViolationError(
            f"Only read-only SELECT/WITH statements are allowed, got {first_word or cleaned[:16]!r}."
        )
    if re.search(r"\bsqlite_(?:temp_)?(?:master|schema|sequence)\b", _strip_quoted_literals(cleaned), re.IGNORECASE):
        raise SqlPolicyViolationError("Access to SQLite internal catalog tables is forbidden.")
    return cleaned


def _strip_quoted_literals(sql: str) -> str:
    """Replace single-quoted string literals with empty quotes for safe lexical checks."""
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        if sql[i] == "'":
            out.append("''")
            i += 1
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
        else:
            out.append(sql[i])
            i += 1
    return "".join(out)


def _sqlite_column_affinity(inferred_type: str) -> str:
    if inferred_type in ("integer", "boolean"):
        return "INTEGER"
    if inferred_type == "float":
        return "REAL"
    return "TEXT"


def _normalize_sqlite_value(value: Any) -> Any:
    if value is None or isinstance(value, (int, float, str, bytes)):
        if isinstance(value, bool):
            return 1 if value else 0
        return value
    return str(value)


def _estimate_row_bytes(col_names: Sequence[str], row: Sequence[Any]) -> int:
    """Compute exact serialized UTF-8 JSON bytes for one SQLite result row (including JSON escapes)."""
    row_obj = {
        col: (val.hex() if isinstance(val, bytes) else val)
        for col, val in zip(col_names, row)
    }
    return len(
        json.dumps(row_obj, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    )


def _apply_sqlite_limits(conn: sqlite3.Connection) -> None:
    """Apply explicit SQLite allocation and complexity limits when supported by the runtime."""
    if not hasattr(conn, "setlimit"):
        return
    limit_specs = (
        ("SQLITE_LIMIT_LENGTH", _SQLITE_LIMIT_LENGTH),
        ("SQLITE_LIMIT_SQL_LENGTH", _SQLITE_LIMIT_SQL_LENGTH),
        ("SQLITE_LIMIT_EXPR_DEPTH", _SQLITE_LIMIT_EXPR_DEPTH),
        ("SQLITE_LIMIT_COMPOUND_SELECT", _SQLITE_LIMIT_COMPOUND_SELECT),
        ("SQLITE_LIMIT_VDBE_OP", _SQLITE_LIMIT_VDBE_OP),
    )
    for attr_name, limit_val in limit_specs:
        if hasattr(sqlite3, attr_name):
            conn.setlimit(getattr(sqlite3, attr_name), limit_val)


def execute_restricted_sqlite(
    tables: Mapping[str, Sequence[Mapping[str, Any]]],
    sql: str,
    *,
    max_rows: int = 500,
    timeout_ms: int = 2000,
    max_result_bytes: int = DEFAULT_MAX_SQLITE_RESULT_BYTES,
) -> SchemaExecutionResult:
    """Execute a single read-only SELECT query over `tables` in an isolated in-memory SQLite DB.

    Enforces:
    - Single-statement SELECT/WITH lexical check (blocks multi-statement injection).
    - `enable_load_extension(False)`, `PRAGMA query_only = ON`, and explicit SQLite limits
      (`SQLITE_LIMIT_LENGTH`, `SQLITE_LIMIT_SQL_LENGTH`, `SQLITE_LIMIT_EXPR_DEPTH`,
      `SQLITE_LIMIT_COMPOUND_SELECT`, `SQLITE_LIMIT_VDBE_OP` when available).
    - Strict `set_authorizer()` allowlist: permits ONLY `SQLITE_SELECT`, `SQLITE_READ` on loaded
      user tables (blocking `sqlite_master`/`sqlite_schema`/internal catalogs), and
      `SQLITE_FUNCTION` for `ALLOWED_SQL_FUNCTIONS` only (blocking `load_extension`,
      `zeroblob`, `randomblob`, `hex`, `printf`, `format`, `ATTACH`, `DETACH`, `PRAGMA`,
      `CREATE`, `DROP`, `INSERT`, `UPDATE`, `DELETE`, `ALTER`, `REINDEX`, `VACUUM`, `ANALYZE`,
      `RECURSIVE`, etc.).
    - Progress-handler timeout cap (`timeout_ms`), strict output row cap (`max_rows`), and
      hard cumulative serialized result-byte ceiling (`max_result_bytes`).
    - Returns `SchemaExecutionResult(mode="sqlite", local_only=True, ...)`.
    """
    if not isinstance(tables, Mapping) or not tables:
        raise ContractValidationError("tables must be a non-empty mapping.")
    if isinstance(max_rows, bool) or not isinstance(max_rows, int) or max_rows < 1 or max_rows > 50_000:
        raise ContractValidationError("max_rows must be an integer between 1 and 50000.")
    if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, (int, float)) or not math.isfinite(timeout_ms) or timeout_ms <= 0:
        raise ContractValidationError("timeout_ms must be a finite positive number.")
    if isinstance(max_result_bytes, bool) or not isinstance(max_result_bytes, int) or max_result_bytes < 1:
        raise ContractValidationError("max_result_bytes must be a positive integer.")

    cleaned_sql = _strip_sql_comments_and_validate_single_statement(sql)
    if len(cleaned_sql.encode("utf-8")) > _SQLITE_LIMIT_SQL_LENGTH:
        raise SchemaExecutionError(
            f"SQL query length exceeds maximum permitted {_SQLITE_LIMIT_SQL_LENGTH} bytes."
        )
    started = time.monotonic()

    conn = sqlite3.connect(":memory:")
    try:
        if hasattr(conn, "enable_load_extension"):
            conn.enable_load_extension(False)

        allowed_tables_lower: set[str] = set()
        for table_name, rows in tables.items():
            if not isinstance(table_name, str) or not table_name.strip():
                raise ContractValidationError("Table names must be non-empty strings.")
            if table_name.lower().startswith(_FORBIDDEN_SQL_PREFIXES):
                raise SqlPolicyViolationError(f"Reserved table name {table_name!r} is not permitted.")
            if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)):
                raise ContractValidationError(f"Rows for table {table_name!r} must be a sequence.")

            col_names: list[str] = []
            seen: set[str] = set()
            for row in rows:
                if not isinstance(row, Mapping):
                    raise ContractValidationError(f"Row in table {table_name!r} must be a mapping.")
                for col in row.keys():
                    if not isinstance(col, str) or not col.strip():
                        raise ContractValidationError("Column names must be non-empty strings.")
                    if col not in seen:
                        seen.add(col)
                        col_names.append(col)

            if not col_names:
                raise ContractValidationError(f"Table {table_name!r} has no columns to load.")

            col_defs: list[str] = []
            for col in col_names:
                inferred_type, _ = _infer_column_type([r.get(col) for r in rows])
                col_defs.append(f"{_quote_ident(col)} {_sqlite_column_affinity(inferred_type)}")

            conn.execute(f"CREATE TABLE {_quote_ident(table_name)} ({', '.join(col_defs)})")
            if rows:
                placeholders = ", ".join("?" for _ in col_names)
                col_list = ", ".join(_quote_ident(c) for c in col_names)
                insert_sql = f"INSERT INTO {_quote_ident(table_name)} ({col_list}) VALUES ({placeholders})"
                conn.executemany(
                    insert_sql,
                    [tuple(_normalize_sqlite_value(row.get(c)) for c in col_names) for row in rows],
                )
            allowed_tables_lower.add(table_name.lower())

        conn.commit()
        conn.execute("PRAGMA query_only = ON")

        denied_reasons: list[str] = []

        def _authorizer(
            action_code: int,
            arg1: str | None,
            arg2: str | None,
            dbname: str | None,
            source: str | None,
        ) -> int:
            if action_code == sqlite3.SQLITE_SELECT:
                return sqlite3.SQLITE_OK
            if action_code == sqlite3.SQLITE_READ:
                tbl = (arg1 or "").lower()
                if tbl.startswith(_FORBIDDEN_SQL_PREFIXES):
                    denied_reasons.append(f"SQLITE_READ blocked on internal table {arg1!r}.")
                    return sqlite3.SQLITE_DENY
                if tbl and tbl not in allowed_tables_lower:
                    denied_reasons.append(f"SQLITE_READ blocked on undeclared table {arg1!r}.")
                    return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK
            if action_code == sqlite3.SQLITE_FUNCTION:
                fn_name = (arg2 or "").lower()
                if fn_name in ALLOWED_SQL_FUNCTIONS:
                    return sqlite3.SQLITE_OK
                denied_reasons.append(f"SQL function {arg2!r} is not in the read-only allowlist.")
                return sqlite3.SQLITE_DENY
            denied_reasons.append(
                f"SQLite action code {action_code} ({arg1 or ''}, {arg2 or ''}) is denied by read-only policy."
            )
            return sqlite3.SQLITE_DENY

        timed_out = False
        deadline = time.monotonic() + (float(timeout_ms) / 1000.0)

        def _progress_handler() -> int:
            nonlocal timed_out
            if time.monotonic() > deadline:
                timed_out = True
                return 1
            return 0

        _apply_sqlite_limits(conn)
        conn.set_authorizer(_authorizer)
        conn.set_progress_handler(_progress_handler, 1000)

        kept_rows: list[tuple[Any, ...]] = []
        col_names: tuple[str, ...] = ()
        truncated = False
        result_bytes = 2  # outer JSON array framing: []

        try:
            cursor = conn.execute(cleaned_sql)
            col_names = tuple(desc[0] for desc in (cursor.description or ()))
            while True:
                row = cursor.fetchone()
                if row is None:
                    break
                if len(kept_rows) >= max_rows:
                    truncated = True
                    break
                row_bytes = _estimate_row_bytes(col_names, row) + (1 if kept_rows else 0)
                if result_bytes + row_bytes > max_result_bytes:
                    raise SchemaExecutionError(
                        f"Restricted SQLite query result exceeded max_result_bytes ceiling ({max_result_bytes} bytes)."
                    )
                result_bytes += row_bytes
                kept_rows.append(row)
        except MemoryError as exc:
            raise SchemaExecutionError(
                "Restricted SQLite query exceeded SQLite runtime or memory limits."
            ) from exc
        except sqlite3.OperationalError as exc:
            if timed_out:
                raise SchemaExecutionError(
                    f"Restricted SQLite query exceeded timeout of {timeout_ms}ms."
                ) from exc
            if denied_reasons or "not authorized" in str(exc).lower():
                detail = denied_reasons[0] if denied_reasons else str(exc)
                raise SqlPolicyViolationError(detail) from exc
            raise SchemaExecutionError(f"SQLite execution failed: {exc}") from exc
        except sqlite3.DatabaseError as exc:
            if denied_reasons or "not authorized" in str(exc).lower():
                detail = denied_reasons[0] if denied_reasons else str(exc)
                raise SqlPolicyViolationError(detail) from exc
            raise SchemaExecutionError(f"SQLite database error: {exc}") from exc

        if timed_out:
            raise SchemaExecutionError(f"Restricted SQLite query exceeded timeout of {timeout_ms}ms.")

        row_dicts = tuple(dict(zip(col_names, row)) for row in kept_rows)
        elapsed_ms = (time.monotonic() - started) * 1000.0

        return SchemaExecutionResult(
            mode="sqlite",
            local_only=True,
            columns=col_names,
            rows=row_dicts,
            truncated=truncated,
            row_count=len(row_dicts),
            elapsed_ms=elapsed_ms,
            metadata={
                "max_rows": max_rows,
                "timeout_ms": timeout_ms,
                "max_result_bytes": max_result_bytes,
                "result_bytes": result_bytes,
            },
        )
    finally:
        conn.close()


def render_placeholder_template(
    template: str,
    local_values: Mapping[str, Any],
    *,
    strict: bool = True,
) -> SchemaExecutionResult:
    """Strictly local single-pass substitution of `{{key}}` / `{{enclave:key}}` placeholders.

    Never uses `str.format()` (preventing attribute traversal) and never recursively expands
    substituted values. Returns `SchemaExecutionResult(mode="template", local_only=True, ...)`.
    """
    if not isinstance(template, str):
        raise ContractValidationError("template must be a string.")
    if not isinstance(local_values, Mapping):
        raise ContractValidationError("local_values must be a mapping.")
    if not isinstance(strict, bool):
        raise ContractValidationError("strict must be a bool.")

    started = time.monotonic()
    filled_keys: list[str] = []
    missing_keys: list[str] = []

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key in local_values:
            filled_keys.append(key)
            val = local_values[key]
            return "" if val is None else str(val)
        missing_keys.append(key)
        return match.group(0)

    rendered = _PLACEHOLDER_RE.sub(_replace, template)
    if strict and missing_keys:
        raise SchemaExecutionError(
            f"Missing local placeholder value(s): {', '.join(sorted(set(missing_keys)))}."
        )
    elapsed_ms = (time.monotonic() - started) * 1000.0
    return SchemaExecutionResult(
        mode="template",
        local_only=True,
        rendered_text=rendered,
        row_count=1,
        elapsed_ms=elapsed_ms,
        metadata={
            "placeholders_filled": len(filled_keys),
            "placeholder_keys": tuple(filled_keys),
            "missing_keys": tuple(missing_keys),
        },
    )


def _eval_condition(row: Mapping[str, Any], cond: Mapping[str, Any]) -> bool:
    if not isinstance(cond, Mapping):
        raise SchemaExecutionError("Rubric condition must be a dict.")
    field_name = cond.get("field")
    op = cond.get("op")
    if not isinstance(field_name, str) or not field_name.strip():
        raise SchemaExecutionError("Rubric condition requires a non-empty 'field' string.")
    if not isinstance(op, str) or op not in _ALLOWED_RUBRIC_OPS:
        raise SchemaExecutionError(
            f"Unsupported rubric operator {op!r}; allowed: {sorted(_ALLOWED_RUBRIC_OPS)}."
        )

    actual = row.get(field_name)
    expected = cond.get("value")

    if op == "is_null":
        return actual is None or actual == ""
    if op == "not_null":
        return actual is not None and actual != ""
    if op == "eq":
        return actual == expected
    if op == "ne":
        return actual != expected
    if op in ("gt", "gte", "lt", "lte"):
        if actual is None or expected is None:
            return False
        try:
            if op == "gt":
                return actual > expected
            if op == "gte":
                return actual >= expected
            if op == "lt":
                return actual < expected
            return actual <= expected
        except TypeError:
            return False
    if op == "in":
        if not isinstance(expected, (list, tuple, set, frozenset)):
            raise SchemaExecutionError("Rubric 'in' operator requires a sequence/set value.")
        return actual in expected
    if op == "not_in":
        if not isinstance(expected, (list, tuple, set, frozenset)):
            raise SchemaExecutionError("Rubric 'not_in' operator requires a sequence/set value.")
        return actual not in expected
    if op == "contains":
        return isinstance(actual, str) and isinstance(expected, str) and expected.lower() in actual.lower()
    if op == "startswith":
        return isinstance(actual, str) and isinstance(expected, str) and actual.lower().startswith(expected.lower())
    if op == "endswith":
        return isinstance(actual, str) and isinstance(expected, str) and actual.lower().endswith(expected.lower())
    raise SchemaExecutionError(f"Unhandled rubric operator {op!r}.")


def evaluate_declarative_rubric(
    rows: Sequence[Mapping[str, Any]],
    rules: Mapping[str, Any],
    *,
    max_rows: int = 500,
) -> SchemaExecutionResult:
    """Strictly declarative local filter, scoring, grouping, aggregation, and sorting over `rows`.

    Rejects any unknown or executable rule keys (zero `eval`/`exec`/Python code).
    Returns `SchemaExecutionResult(mode="rubric", local_only=True, ...)`.
    """
    if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)):
        raise ContractValidationError("rows must be a sequence of dicts.")
    if not isinstance(rules, Mapping):
        raise ContractValidationError("rules must be a mapping.")
    if isinstance(max_rows, bool) or not isinstance(max_rows, int) or max_rows < 1 or max_rows > 50_000:
        raise ContractValidationError("max_rows must be an integer between 1 and 50000.")

    unknown_keys = set(rules.keys()) - _ALLOWED_RUBRIC_KEYS
    if unknown_keys:
        raise SchemaExecutionError(
            f"Unsupported or non-declarative rubric rule key(s): {sorted(unknown_keys)}."
        )

    started = time.monotonic()
    working: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, Mapping):
            raise ContractValidationError("Each item in rows must be a mapping.")
        working.append(dict(row))

    # 1. Filters
    filters = rules.get("filters")
    if filters is not None:
        if not isinstance(filters, Sequence) or isinstance(filters, (str, bytes)):
            raise SchemaExecutionError("rules['filters'] must be a list of condition dicts.")
        logic = str(rules.get("filter_logic", "and")).strip().lower()
        if logic not in ("and", "or"):
            raise SchemaExecutionError("rules['filter_logic'] must be 'and' or 'or'.")
        filtered: list[dict[str, Any]] = []
        for row in working:
            outcomes = [_eval_condition(row, cond) for cond in filters]
            keep = all(outcomes) if logic == "and" else any(outcomes) if outcomes else True
            if keep:
                filtered.append(row)
        working = filtered

    # 2. Declarative scoring rules
    score_rules = rules.get("score_rules")
    if score_rules is not None:
        if not isinstance(score_rules, Sequence) or isinstance(score_rules, (str, bytes)):
            raise SchemaExecutionError("rules['score_rules'] must be a list of scoring dicts.")
        for row in working:
            total_score = 0.0
            matched: list[str] = []
            for idx, rule in enumerate(score_rules):
                if not isinstance(rule, Mapping):
                    raise SchemaExecutionError("Each score_rule must be a dict.")
                points = rule.get("points", 1.0)
                if isinstance(points, bool) or not isinstance(points, (int, float)) or not math.isfinite(points):
                    raise SchemaExecutionError("score_rule 'points' must be a finite number.")
                if _eval_condition(row, rule):
                    total_score += float(points)
                    matched.append(str(rule.get("name") or f"rule_{idx + 1}"))
            row["_score"] = round(total_score, 6)
            row["_matched_rules"] = tuple(matched)

    # 3. Grouping and aggregations
    group_by = rules.get("group_by")
    aggregations = rules.get("aggregations")
    if group_by is not None or aggregations is not None:
        if group_by is None:
            group_cols: tuple[str, ...] = ()
        elif isinstance(group_by, str):
            group_cols = (group_by,)
        elif isinstance(group_by, Sequence) and all(isinstance(g, str) for g in group_by):
            group_cols = tuple(group_by)
        else:
            raise SchemaExecutionError("rules['group_by'] must be a string or list of strings.")

        agg_specs = aggregations if aggregations is not None else [{"as": "count", "op": "count"}]
        if not isinstance(agg_specs, Sequence) or isinstance(agg_specs, (str, bytes)):
            raise SchemaExecutionError("rules['aggregations'] must be a list of aggregation dicts.")

        buckets: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
        for row in working:
            key = tuple(row.get(col) for col in group_cols)
            buckets.setdefault(key, []).append(row)
        if not buckets and not group_cols:
            buckets[()] = []

        aggregated: list[dict[str, Any]] = []
        for key, group_rows in buckets.items():
            out_row: dict[str, Any] = dict(zip(group_cols, key))
            for spec in agg_specs:
                if not isinstance(spec, Mapping):
                    raise SchemaExecutionError("Each aggregation spec must be a dict.")
                agg_op = spec.get("op")
                alias = spec.get("as")
                field_name = spec.get("field")
                if not isinstance(agg_op, str) or agg_op not in _ALLOWED_AGG_OPS:
                    raise SchemaExecutionError(
                        f"Unsupported aggregation op {agg_op!r}; allowed: {sorted(_ALLOWED_AGG_OPS)}."
                    )
                if not isinstance(alias, str) or not alias.strip():
                    raise SchemaExecutionError("Aggregation spec requires a non-empty 'as' alias.")
                if agg_op == "count":
                    if field_name:
                        out_row[alias] = sum(1 for r in group_rows if r.get(field_name) is not None)
                    else:
                        out_row[alias] = len(group_rows)
                    continue

                if not isinstance(field_name, str) or not field_name.strip():
                    raise SchemaExecutionError(f"Aggregation {agg_op!r} requires a 'field' string.")
                vals = [
                    r.get(field_name)
                    for r in group_rows
                    if r.get(field_name) is not None and not isinstance(r.get(field_name), bool)
                ]
                if not vals:
                    out_row[alias] = None
                elif agg_op == "sum":
                    out_row[alias] = round(sum(float(v) for v in vals), 6)
                elif agg_op == "avg":
                    out_row[alias] = round(sum(float(v) for v in vals) / len(vals), 6)
                elif agg_op == "min":
                    out_row[alias] = min(vals)
                elif agg_op == "max":
                    out_row[alias] = max(vals)
            aggregated.append(out_row)
        working = aggregated

    # 4. Sorting
    sort_by = rules.get("sort_by")
    if sort_by is not None:
        if isinstance(sort_by, str):
            sort_specs = [{"field": sort_by, "desc": False}]
        elif isinstance(sort_by, Sequence) and not isinstance(sort_by, (str, bytes)):
            sort_specs = list(sort_by)
        else:
            raise SchemaExecutionError("rules['sort_by'] must be a field name or list of sort specs.")
        # Multi-key stable sort (applied in reverse priority order).
        for spec in reversed(sort_specs):
            if isinstance(spec, str):
                s_field, desc = spec, False
            elif isinstance(spec, Mapping) and isinstance(spec.get("field"), str):
                s_field = spec["field"]
                desc = bool(spec.get("desc", False))
            else:
                raise SchemaExecutionError("Each sort_by item must be a field name or {'field': str, 'desc': bool}.")
            working.sort(
                key=lambda r, f=s_field: (r.get(f) is None, r.get(f)),
                reverse=desc,
            )

    # 5. Projection
    select = rules.get("select")
    if select is not None:
        if not isinstance(select, Sequence) or isinstance(select, (str, bytes)) or not all(isinstance(c, str) for c in select):
            raise SchemaExecutionError("rules['select'] must be a list of column name strings.")
        working = [{col: row.get(col) for col in select} for row in working]

    # 6. Limit + max_rows cap
    effective_limit = max_rows
    if "limit" in rules and rules["limit"] is not None:
        lim = rules["limit"]
        if isinstance(lim, bool) or not isinstance(lim, int) or lim < 1:
            raise SchemaExecutionError("rules['limit'] must be a positive integer.")
        effective_limit = min(lim, max_rows)

    truncated = len(working) > effective_limit
    final_rows = working[:effective_limit]
    columns: list[str] = []
    seen_cols: set[str] = set()
    for row in final_rows:
        for col in row.keys():
            if col not in seen_cols:
                seen_cols.add(col)
                columns.append(col)

    elapsed_ms = (time.monotonic() - started) * 1000.0
    return SchemaExecutionResult(
        mode="rubric",
        local_only=True,
        columns=tuple(columns),
        rows=tuple(final_rows),
        truncated=truncated,
        row_count=len(final_rows),
        elapsed_ms=elapsed_ms,
        metadata={"effective_limit": effective_limit},
    )
