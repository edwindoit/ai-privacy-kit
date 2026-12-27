"""Tier 0 Schema-Only Local Execution (scrubbed schema + restricted read-only SQLite + templates + rubrics).

Strictly declarative and local-only:
- ZERO arbitrary Python execution (`eval` / `exec` / generated Python code is absent by design).
- ZERO real rows or raw identifying labels/names/secrets in outbound schema prompts.
- Results from SQLite, placeholder templates, and declarative rubrics remain strictly local.
"""

from __future__ import annotations

import csv
import datetime
import errno
import io
import json
import math
import os
import posixpath
import re
import shutil
import sqlite3
import stat
import sys
import tempfile
import time
import urllib.parse
import xml.etree.ElementTree as ET
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from .contracts import (
    ContractValidationError,
    SchemaExecutionError,
    SchemaExecutionResult,
    SchemaLeakError,
    SqlPolicyViolationError,
    _reject_duplicate_json_keys,
    _reject_json_constant,
    parse_strict_json,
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
_MAX_CELL_NEST_DEPTH = 8
_MAX_CELL_NEST_NODES = 10_000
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
    alias_columns: bool = True

    @property
    def column_aliases(self) -> dict[str, dict[str, str]]:
        """Local-only table -> {alias: original_name} mapping (never serialized outbound)."""
        return {tbl: dict(cols) for tbl, cols in self.column_alias_map.items()}

    def outbound_payload(self) -> dict[str, Any]:
        """Return ONLY the outbound-safe payload (never includes local reverse alias maps)."""
        return {
            "sanitized_task": self.sanitized_task,
            "tables": [t.to_dict() for t in self.tables],
        }

    def to_prompt_dict(self) -> dict[str, Any]:
        """Alias for `outbound_payload()` suitable for prompt serialization (zero local maps)."""
        return self.outbound_payload()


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
    """Collect real cell values to scrub & leak-check (case-insensitive, case-sensitive).

    Recursively traverses nested `Mapping` (both keys and values, applying entity-name
    heuristics to nested dict keys) and `Sequence` (excluding `str`/`bytes`) cells,
    as well as compact JSON strings, within strict depth (`<= 8`) and node (`<= 10_000`) caps.
    """
    ci_cells: set[str] = set()
    cs_cells: set[str] = set()
    is_entity_col = bool(_ENTITY_NAME_COLUMN_RE.search(raw_col))
    nested_nodes = 0

    def _collect_scalar(v: Any, *, entity_col: bool, depth: int) -> None:
        nonlocal nested_nodes
        if v is None or isinstance(v, bool):
            return
        if isinstance(v, datetime.datetime):
            ci_cells.add(v.isoformat())
            ci_cells.add(v.date().isoformat())
            return
        if isinstance(v, datetime.date):
            ci_cells.add(v.isoformat())
            return
        if isinstance(v, int):
            if abs(v) >= 10 or v < 0:
                ci_cells.add(str(v))
                if abs(v) >= 1000:
                    ci_cells.add(f"{v:,}")
            return
        if isinstance(v, float):
            if not math.isfinite(v):
                return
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
            return
        if isinstance(v, str):
            s = v.strip()
            if not s:
                return
            if _ISO_DATE_RE.fullmatch(s) or _DATE_LITERAL_RE.fullmatch(s):
                ci_cells.add(s)
                if len(s) >= 10 and _ISO_DATE_RE.fullmatch(s):
                    ci_cells.add(s[:10])
                return
            if len(s) >= 4:
                ci_cells.add(s)
            elif 2 <= len(s) <= 3:
                if _is_non_trivial_numeric_str(s):
                    ci_cells.add(s)
                elif s.lower() not in _SHORT_AMBIGUOUS_WORDS:
                    # Any non-ambiguous 2-3 char real cell (e.g., "LI", "eva", "Wu")
                    # is scrubbed & blocked case-insensitively regardless of column name or case.
                    ci_cells.add(s)
                elif entity_col:
                    # Even short ambiguous words (e.g., "max" or "Max") in an entity/name column
                    # are real personal identifiers. Match exact cell casing so lowercase "max"
                    # in patient_name is scrubbed & guarded while capitalized "Max" preserves
                    # lowercase SQL keywords like "find max ...".
                    cs_cells.add(s)
                    if s.islower():
                        cs_cells.add(s.capitalize())
                elif _is_proper_case_short(s) and s[0].isupper():
                    cs_cells.add(s)

            # Also parse compact JSON-encoded nested dict/list strings so serialized JSON cells
            # have every nested key and scalar value scrubbed & leak-guarded.
            if (
                depth < _MAX_CELL_NEST_DEPTH
                and nested_nodes < _MAX_CELL_NEST_NODES
                and len(s) <= 262_144
                and (
                    (s.startswith("{") and s.endswith("}"))
                    or (s.startswith("[") and s.endswith("]"))
                )
            ):
                try:
                    parsed_nested = json.loads(s)
                except (ValueError, TypeError, RecursionError):
                    parsed_nested = None
                if isinstance(parsed_nested, (Mapping, list)):
                    nested_nodes += 1
                    if nested_nodes <= _MAX_CELL_NEST_NODES:
                        _walk(parsed_nested, entity_col=entity_col, depth=depth + 1)

    def _walk(v: Any, *, entity_col: bool, depth: int) -> None:
        nonlocal nested_nodes
        if v is None or isinstance(v, bool):
            return
        if isinstance(v, Mapping):
            if depth >= _MAX_CELL_NEST_DEPTH or nested_nodes >= _MAX_CELL_NEST_NODES:
                return
            for k, sub_v in v.items():
                nested_nodes += 1
                if nested_nodes > _MAX_CELL_NEST_NODES:
                    return
                key_is_entity = entity_col or (
                    isinstance(k, str) and bool(_ENTITY_NAME_COLUMN_RE.search(k))
                )
                _walk(k, entity_col=entity_col, depth=depth + 1)
                if nested_nodes >= _MAX_CELL_NEST_NODES:
                    return
                _walk(sub_v, entity_col=key_is_entity, depth=depth + 1)
            return
        if isinstance(v, Sequence) and not isinstance(v, (str, bytes, bytearray)):
            if depth >= _MAX_CELL_NEST_DEPTH or nested_nodes >= _MAX_CELL_NEST_NODES:
                return
            for item in v:
                nested_nodes += 1
                if nested_nodes > _MAX_CELL_NEST_NODES:
                    return
                _walk(item, entity_col=entity_col, depth=depth + 1)
            return
        _collect_scalar(v, entity_col=entity_col, depth=depth)

    for v in col_values:
        _walk(v, entity_col=is_entity_col, depth=0)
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

    # 3. Map original table names and column names mentioned in user_task to their neutral aliases
    #    in a single regex pass so literal `col_1` / `table_2` names never double-rewrite.
    alias_lookup: dict[str, tuple[str, str]] = {}
    for orig, alias in table_replacements:
        key = orig.lower()
        if key and key not in alias_lookup:
            alias_lookup[key] = (alias, "TABLE_ALIAS")
    for orig, alias in column_replacements:
        key = orig.lower()
        if key and key not in alias_lookup:
            alias_lookup[key] = (alias, "COLUMN_ALIAS")
    if alias_lookup:
        ordered_keys = sorted(alias_lookup.keys(), key=len, reverse=True)
        alias_pat = re.compile(
            rf"(?<![A-Za-z0-9_])(?:{'|'.join(re.escape(k) for k in ordered_keys)})(?![A-Za-z0-9_])",
            re.IGNORECASE,
        )

        def _repl_alias(m: re.Match[str]) -> str:
            alias_val, kind = alias_lookup[m.group(0).lower()]
            _bump(kind)
            return alias_val

        out = alias_pat.sub(_repl_alias, out)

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
    alias_columns: bool = True,
    all_raw_columns: Sequence[str] = (),
) -> None:
    """Fail-closed outbound leak guard over the serialized schema payload."""
    text_chunks: list[str] = [sanitized_task]
    schema_header_chunks: list[str] = []
    dummy_values: list[str] = []
    for tbl in sanitized_tables:
        text_chunks.append(tbl.alias)
        for col in tbl.columns:
            text_chunks.append(col.alias)
            schema_header_chunks.append(col.alias)
        for row in tbl.dummy_rows:
            for k, v in row.items():
                text_chunks.append(str(k))
                schema_header_chunks.append(str(k))
                dummy_values.append(str(v))
    text_blob = "\n".join(text_chunks)
    schema_headers_blob = "\n".join(schema_header_chunks)
    dummy_blob = "\n".join(dummy_values)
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

    if alias_columns:
        for cname in all_raw_columns:
            if not re.fullmatch(r"col_\d+", cname, re.IGNORECASE):
                pat = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(cname)}(?![A-Za-z0-9_])", re.IGNORECASE)
                if pat.search(schema_headers_blob) or (len(cname) >= 3 and pat.search(dummy_blob)):
                    raise SchemaLeakError("Outbound Tier 0 schema payload leaked an unaliased column name.")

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
    alias_columns: bool = True,
) -> SanitizedSchema:
    """Extract outbound-safe schema metadata, synthetic dummy rows, and scrubbed `user_task`.

    - Maps every table name to `table_N` and, when `alias_columns=True` (default), every
      column label to `col_M` while preserving local-only reverse maps (`table_alias_map`,
      `column_alias_map` / `column_aliases`). Pass `alias_columns=False` to opt out and keep
      original column names in outbound schema headers.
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
    if not isinstance(alias_columns, bool):
        raise ContractValidationError("alias_columns must be a bool.")

    sanitized_tables: list[SanitizedTableSchema] = []
    table_alias_map: dict[str, str] = {}
    column_alias_map: dict[str, dict[str, str]] = {}
    table_replacements: list[tuple[str, str]] = []
    column_replacements: list[tuple[str, str]] = []
    raw_identifying_columns: list[str] = []
    all_raw_columns: list[str] = []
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
            all_raw_columns.append(raw_col)
            if alias_columns:
                col_alias = f"col_{c_idx}"
                table_col_map[col_alias] = raw_col
                column_replacements.append((raw_col, col_alias))
                if raw_col.lower() not in _GENERIC_COLUMN_HINTS:
                    raw_identifying_columns.append(raw_col)
            else:
                col_alias = raw_col
                table_col_map[raw_col] = raw_col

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
        alias_columns=alias_columns,
        all_raw_columns=all_raw_columns,
    )

    return SanitizedSchema(
        sanitized_task=sanitized_task,
        tables=tuple(sanitized_tables),
        table_alias_map=table_alias_map,
        column_alias_map=column_alias_map,
        scrubbed_entities_count=counts,
        alias_columns=alias_columns,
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


def strip_sql_quoted_literals(sql: str) -> str:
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


_strip_quoted_literals = strip_sql_quoted_literals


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
    if isinstance(value, (Mapping, Sequence)) and not isinstance(value, (str, bytes, bytearray)):
        try:
            return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True, default=str)
        except (TypeError, ValueError):
            return str(value)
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


_COL_ALIAS_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_])(col_\d+)(?![A-Za-z0-9_])", re.IGNORECASE)


def _validate_column_aliases_mapping(
    column_aliases: Mapping[str, Mapping[str, str]],
) -> dict[str, dict[str, str]]:
    if not isinstance(column_aliases, Mapping):
        raise ContractValidationError("column_aliases must be a mapping of table -> {alias: original_name}.")
    normalized: dict[str, dict[str, str]] = {}
    for tbl, cmap in column_aliases.items():
        if not isinstance(tbl, str) or not tbl.strip():
            raise ContractValidationError("column_aliases table keys must be non-empty strings.")
        if not isinstance(cmap, Mapping):
            raise ContractValidationError(f"column_aliases[{tbl!r}] must be a mapping of alias -> original_name.")
        clean_map: dict[str, str] = {}
        for alias, orig in cmap.items():
            if not isinstance(alias, str) or not alias.strip():
                raise ContractValidationError(f"column_aliases[{tbl!r}] alias keys must be non-empty strings.")
            if not isinstance(orig, str) or not orig.strip():
                raise ContractValidationError(f"column_aliases[{tbl!r}][{alias!r}] original name must be a non-empty string.")
            clean_map[alias] = orig
        normalized[tbl] = clean_map
    return normalized


def _restore_aliased_result_columns(
    raw_columns: Sequence[str],
    cleaned_sql: str,
    column_aliases: Mapping[str, Mapping[str, str]],
) -> tuple[str, ...]:
    """Restore aliased column names (`col_1`, `SUM(col_2)`) back to original column labels locally."""
    if not raw_columns:
        return ()

    unambiguous: dict[str, str] = {}
    if column_aliases and any(
        alias != orig
        for cmap in column_aliases.values()
        for alias, orig in cmap.items()
    ):
        sql_unquoted = strip_sql_quoted_literals(cleaned_sql)
        referenced_tables = [
            tbl
            for tbl in column_aliases
            if re.search(rf"(?<![A-Za-z0-9_]){re.escape(tbl)}(?![A-Za-z0-9_])", sql_unquoted, re.IGNORECASE)
        ]
        active_tables = referenced_tables if referenced_tables else list(column_aliases.keys())

        candidates_by_alias: dict[str, set[str]] = {}
        for tbl in active_tables:
            for alias_col, orig_col in column_aliases.get(tbl, {}).items():
                if alias_col != orig_col:
                    candidates_by_alias.setdefault(alias_col.lower(), set()).add(orig_col)

        unambiguous = {
            alias_low: next(iter(origs))
            for alias_low, origs in candidates_by_alias.items()
            if len(origs) == 1
        }

    restored: list[str] = []
    seen_lower: set[str] = set()
    for raw_col in raw_columns:
        if unambiguous:
            low = raw_col.lower()
            if low in unambiguous:
                mapped = unambiguous[low]
            else:
                mapped = _COL_ALIAS_TOKEN_RE.sub(
                    lambda m: unambiguous.get(m.group(1).lower(), m.group(0)),
                    raw_col,
                )
        else:
            mapped = raw_col
        cand = mapped
        suffix = 2
        while cand.lower() in seen_lower:
            cand = f"{mapped}_{suffix}"
            suffix += 1
        seen_lower.add(cand.lower())
        restored.append(cand)
    return tuple(restored)


def execute_restricted_sqlite(
    tables: Mapping[str, Sequence[Mapping[str, Any]]],
    sql: str,
    *,
    max_rows: int = 500,
    timeout_ms: int = 2000,
    max_result_bytes: int = DEFAULT_MAX_SQLITE_RESULT_BYTES,
    column_aliases: Mapping[str, Mapping[str, str]] | None = None,
    schema: SanitizedSchema | None = None,
) -> SchemaExecutionResult:
    """Execute a single read-only SELECT query over `tables` in an isolated in-memory SQLite DB.

    When `schema` and/or `column_aliases` (`{table: {alias: original_name}}`) is supplied:
    - Local SQLite tables are loaded with their aliased column names (`col_1`, `col_2`, ...)
      (and aliased table names from `schema.table_alias_map` when `schema` is provided) so
      cloud-generated SQL over aliases executes cleanly locally.
    - Original human-readable column names are restored on `SchemaExecutionResult.columns`
      and row dicts before returning the local result.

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
    if schema is not None and not isinstance(schema, SanitizedSchema):
        raise ContractValidationError("schema must be a SanitizedSchema instance or None.")

    eff_table_map: dict[str, str] = {}
    eff_col_aliases: dict[str, dict[str, str]] = {}
    if schema is not None:
        for t_alias, orig_tname in schema.table_alias_map.items():
            eff_table_map[orig_tname] = t_alias
            eff_col_aliases[t_alias] = dict(schema.column_alias_map.get(t_alias, {}))
    if column_aliases is not None:
        norm_aliases = _validate_column_aliases_mapping(column_aliases)
        for tbl_key, cmap in norm_aliases.items():
            eff_col_aliases[tbl_key] = cmap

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
        loaded_col_aliases: dict[str, dict[str, str]] = {}
        sql_unquoted = strip_sql_quoted_literals(cleaned_sql)

        for raw_table_name, rows in tables.items():
            if not isinstance(raw_table_name, str) or not raw_table_name.strip():
                raise ContractValidationError("Table names must be non-empty strings.")
            if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)):
                raise ContractValidationError(f"Rows for table {raw_table_name!r} must be a sequence.")

            # Resolve load table name and optional column alias map (`alias -> orig_col`).
            load_table_name = raw_table_name
            col_map: dict[str, str] | None = None
            if raw_table_name in eff_table_map:
                load_table_name = eff_table_map[raw_table_name]
                col_map = eff_col_aliases.get(load_table_name) or eff_col_aliases.get(raw_table_name)
            elif raw_table_name in eff_col_aliases:
                col_map = eff_col_aliases[raw_table_name]
            elif schema is None and len(tables) == 1 and len(eff_col_aliases) == 1:
                only_alias_tbl, only_cmap = next(iter(eff_col_aliases.items()))
                if re.search(
                    rf"(?<![A-Za-z0-9_]){re.escape(only_alias_tbl)}(?![A-Za-z0-9_])",
                    sql_unquoted,
                    re.IGNORECASE,
                ):
                    load_table_name = only_alias_tbl
                col_map = only_cmap

            if load_table_name.lower().startswith(_FORBIDDEN_SQL_PREFIXES):
                raise SqlPolicyViolationError(f"Reserved table name {load_table_name!r} is not permitted.")

            raw_col_names: list[str] = []
            seen: set[str] = set()
            for row in rows:
                if not isinstance(row, Mapping):
                    raise ContractValidationError(f"Row in table {raw_table_name!r} must be a mapping.")
                for col in row.keys():
                    if not isinstance(col, str) or not col.strip():
                        raise ContractValidationError("Column names must be non-empty strings.")
                    if col not in seen:
                        seen.add(col)
                        raw_col_names.append(col)

            if col_map:
                loaded_col_aliases[load_table_name] = dict(col_map)
                load_col_specs: list[tuple[str, str]] = []  # (sqlite_col, source_row_key)
                mapped_origs_lower: set[str] = set()
                mapped_aliases_lower: set[str] = set()
                for alias_col, orig_col in col_map.items():
                    alias_low = alias_col.lower()
                    if alias_low in mapped_aliases_lower:
                        raise ContractValidationError(
                            f"Duplicate SQLite column alias {alias_col!r} in table {load_table_name!r}."
                        )
                    load_col_specs.append((alias_col, orig_col))
                    mapped_origs_lower.add(orig_col.lower())
                    mapped_aliases_lower.add(alias_low)
                for extra_col in raw_col_names:
                    extra_low = extra_col.lower()
                    if extra_low not in mapped_origs_lower and extra_low not in mapped_aliases_lower:
                        load_col_specs.append((extra_col, extra_col))
                        mapped_aliases_lower.add(extra_low)
                col_names = [spec[0] for spec in load_col_specs]
            else:
                col_names = raw_col_names
                load_col_specs = [(c, c) for c in col_names]

            if not col_names:
                raise ContractValidationError(f"Table {raw_table_name!r} has no columns to load.")

            def _row_val_for_spec(row_m: Mapping[str, Any], alias_c: str, orig_c: str) -> Any:
                if orig_c in row_m:
                    return row_m.get(orig_c)
                if alias_c in row_m:
                    return row_m.get(alias_c)
                orig_low = orig_c.lower()
                alias_low = alias_c.lower()
                for k, v in row_m.items():
                    if k.lower() == orig_low:
                        return v
                for k, v in row_m.items():
                    if k.lower() == alias_low:
                        return v
                return None

            col_defs: list[str] = []
            for alias_c, orig_c in load_col_specs:
                inferred_type, _ = _infer_column_type([_row_val_for_spec(r, alias_c, orig_c) for r in rows])
                col_defs.append(f"{_quote_ident(alias_c)} {_sqlite_column_affinity(inferred_type)}")

            conn.execute(f"CREATE TABLE {_quote_ident(load_table_name)} ({', '.join(col_defs)})")
            if rows:
                placeholders = ", ".join("?" for _ in col_names)
                col_list = ", ".join(_quote_ident(c) for c in col_names)
                insert_sql = f"INSERT INTO {_quote_ident(load_table_name)} ({col_list}) VALUES ({placeholders})"
                conn.executemany(
                    insert_sql,
                    [
                        tuple(_normalize_sqlite_value(_row_val_for_spec(row, alias_c, orig_c)) for alias_c, orig_c in load_col_specs)
                        for row in rows
                    ],
                )
            allowed_tables_lower.add(load_table_name.lower())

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
        raw_result_cols: tuple[str, ...] = ()
        truncated = False
        result_bytes = 2  # outer JSON array framing: []

        try:
            cursor = conn.execute(cleaned_sql)
            raw_result_cols = tuple(desc[0] for desc in (cursor.description or ()))
            while True:
                row = cursor.fetchone()
                if row is None:
                    break
                if len(kept_rows) >= max_rows:
                    truncated = True
                    break
                row_bytes = _estimate_row_bytes(raw_result_cols, row) + (1 if kept_rows else 0)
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

        output_cols = _restore_aliased_result_columns(
            raw_result_cols,
            cleaned_sql,
            loaded_col_aliases,
        )
        row_dicts = tuple(dict(zip(output_cols, row)) for row in kept_rows)
        elapsed_ms = (time.monotonic() - started) * 1000.0

        return SchemaExecutionResult(
            mode="sqlite",
            local_only=True,
            columns=output_cols,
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


# ---------------------------------------------------------------------------
# Hardened Stdlib Tabular Loader (.csv, .tsv, .json, .xlsx, .ods, .sqlite/.db)
# ---------------------------------------------------------------------------

DEFAULT_MAX_TABULAR_BYTES = 5 * 1024 * 1024  # 5 MiB
DEFAULT_MAX_SQLITE_BYTES = 10 * 1024 * 1024  # 10 MiB
MAX_SQLITE_TOTAL_CELL_BYTES = 16 * 1024 * 1024  # 16 MiB cumulative cell cap
DEFAULT_MAX_TABULAR_ROWS = 10_000
DEFAULT_MAX_TABULAR_COLS = 256
DEFAULT_MAX_TABULAR_SHEETS = 16
DEFAULT_MAX_SQLITE_TABLES = 20
DEFAULT_MAX_XLSX_UNCOMPRESSED_BYTES = 20 * 1024 * 1024  # 20 MiB
_MAX_XLSX_ARCHIVE_ENTRIES = 2048
_ODS_MAX_COMPRESSION_RATIO = 100.0
_ODS_RATIO_CHECK_MIN_BYTES = 32 * 1024
_SQLITE_MAGIC_HEADER = b"SQLite format 3\x00"
_SQLITE_SUFFIXES: frozenset[str] = frozenset({".sqlite", ".sqlite3", ".db"})

_SAFE_TABLE_NAME_RE = re.compile(r"[^A-Za-z0-9_]+")
_TABULAR_INT_RE = re.compile(r"^-?(?:0|[1-9]\d{0,11})$")
_TABULAR_FLOAT_RE = re.compile(r"^-?(?:0|[1-9]\d{0,11})\.\d+$")
_XLSX_CELL_REF_RE = re.compile(r"^([A-Za-z]{1,4})(\d+)$")
_XML_FORBIDDEN_DECL_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_XML_ENCODING_ATTR_RE = re.compile(r"(<\?xml\b[^>]*?)\s+encoding\s*=\s*(['\"])[^'\"]*\2", re.IGNORECASE)
_WIN_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


def _require_positive_bound(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ContractValidationError(f"{name} must be a positive integer, got {value!r}.")
    return value


def _sanitize_tabular_table_name(raw_name: str, *, fallback: str = "data") -> str:
    cleaned = _SAFE_TABLE_NAME_RE.sub("_", (raw_name or "").replace("\x00", "").strip()).strip("_")
    if not cleaned or cleaned.lower().startswith(_FORBIDDEN_SQL_PREFIXES):
        return fallback
    if cleaned[0].isdigit():
        cleaned = f"t_{cleaned}"
    return cleaned[:64]


def _deduplicate_headers(raw_headers: Sequence[Any]) -> list[str]:
    headers: list[str] = []
    seen_lower: set[str] = set()
    for idx, raw in enumerate(raw_headers, start=1):
        base = "" if raw is None else str(raw).replace("\x00", "").strip()
        if not base:
            base = f"col_{idx}"
        cand = base
        suffix = 2
        while cand.lower() in seen_lower:
            cand = f"{base}_{suffix}"
            suffix += 1
        seen_lower.add(cand.lower())
        headers.append(cand)
    return headers


def _coerce_csv_cell(raw: str | None) -> Any:
    if raw is None:
        return None
    cleaned = raw.replace("\x00", "")
    stripped = cleaned.strip()
    if stripped == "":
        return None
    if _TABULAR_INT_RE.fullmatch(stripped):
        return int(stripped)
    if _TABULAR_FLOAT_RE.fullmatch(stripped):
        val = float(stripped)
        if math.isfinite(val):
            return val
    return cleaned


def _detect_csv_delimiter(text: str) -> str:
    sample_lines: list[str] = []
    for line in text.splitlines():
        if line.strip():
            sample_lines.append(line)
            if len(sample_lines) >= 10:
                break
    if not sample_lines:
        return ","

    best_consistent: tuple[int, int, str] | None = None
    best_majority: tuple[int, int, str] | None = None
    sample_text = "\n".join(sample_lines)

    for priority, delim in enumerate((",", ";", "\t")):
        try:
            parsed = list(csv.reader(io.StringIO(sample_text, newline=""), delimiter=delim))
        except csv.Error:
            continue
        parsed = [row for row in parsed if any(cell.strip() for cell in row)]
        if not parsed:
            continue
        header_cols = len(parsed[0])
        if header_cols <= 1:
            continue
        matching = sum(1 for row in parsed if len(row) == header_cols)
        if matching == len(parsed):
            cand = (header_cols, -priority, delim)
            if best_consistent is None or cand > best_consistent:
                best_consistent = cand
        elif matching >= max(1, (len(parsed) + 1) // 2):
            cand = (header_cols, -priority, delim)
            if best_majority is None or cand > best_majority:
                best_majority = cand

    if best_consistent is not None:
        return best_consistent[2]
    if best_majority is not None:
        return best_majority[2]
    return ","


def _load_csv_bytes(
    raw_bytes: bytes,
    filename: str,
    *,
    max_rows: int,
    max_cols: int,
) -> dict[str, list[dict[str, Any]]]:
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ContractValidationError(f"CSV file {Path(filename).name!r} must be valid UTF-8: {exc}") from exc

    text = text.replace("\x00", "")
    delimiter = _detect_csv_delimiter(text)
    reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter)

    raw_header_row: list[str] | None = None
    try:
        for row in reader:
            if any(cell.strip() for cell in row):
                raw_header_row = row
                break
    except csv.Error as exc:
        raise ContractValidationError(f"Malformed CSV file {Path(filename).name!r}: {exc}") from exc

    if raw_header_row is None:
        raise ContractValidationError(f"CSV file {Path(filename).name!r} has no header columns.")
    if len(raw_header_row) > max_cols:
        raise ContractValidationError(
            f"CSV file {Path(filename).name!r} exceeds maximum allowed columns ({max_cols})."
        )

    headers = _deduplicate_headers(raw_header_row)
    seen_lower = {h.lower() for h in headers}
    rows: list[dict[str, Any]] = []

    try:
        for raw_row in reader:
            if not any(cell.strip() for cell in raw_row):
                continue
            if len(rows) >= max_rows:
                raise ContractValidationError(
                    f"CSV file {Path(filename).name!r} exceeds maximum allowed row count ({max_rows})."
                )
            # Trim empty trailing cells beyond header width; fail closed if non-empty width exceeds max_cols.
            effective_len = len(raw_row)
            while effective_len > len(headers) and raw_row[effective_len - 1].strip() == "":
                effective_len -= 1
            if effective_len > max_cols:
                raise ContractValidationError(
                    f"CSV file {Path(filename).name!r} row exceeds maximum allowed columns ({max_cols})."
                )
            while len(headers) < effective_len:
                idx = len(headers) + 1
                cand = f"col_{idx}"
                suffix = 2
                while cand.lower() in seen_lower:
                    cand = f"col_{idx}_{suffix}"
                    suffix += 1
                seen_lower.add(cand.lower())
                headers.append(cand)
            row_dict = {
                col: _coerce_csv_cell(raw_row[i] if i < effective_len else None)
                for i, col in enumerate(headers)
            }
            rows.append(row_dict)
    except csv.Error as exc:
        raise ContractValidationError(f"Malformed CSV file {Path(filename).name!r}: {exc}") from exc

    if not rows:
        raise ContractValidationError(f"CSV file {Path(filename).name!r} contains no data rows.")

    table_name = _sanitize_tabular_table_name(Path(filename).stem)
    return {table_name: rows}


def _sanitize_nested_json_cell(value: Any, *, table_label: str) -> Any:
    """Validate and clean nested JSON dicts/lists within strict depth & node caps."""
    nodes = 0

    def _clean(val: Any, depth: int) -> Any:
        nonlocal nodes
        nodes += 1
        if nodes > _MAX_CELL_NEST_NODES:
            raise ContractValidationError(
                f"JSON table {table_label!r} nested cell exceeds maximum node count ({_MAX_CELL_NEST_NODES})."
            )
        if val is None or isinstance(val, bool):
            return val
        if isinstance(val, int):
            return val
        if isinstance(val, float):
            if not math.isfinite(val):
                raise ContractValidationError(
                    f"JSON table {table_label!r} contains a non-finite float value."
                )
            return val
        if isinstance(val, str):
            return val.replace("\x00", "")
        if isinstance(val, Mapping):
            if depth >= _MAX_CELL_NEST_DEPTH:
                raise ContractValidationError(
                    f"JSON table {table_label!r} nested cell exceeds maximum depth ({_MAX_CELL_NEST_DEPTH})."
                )
            cleaned_map: dict[str, Any] = {}
            for k, sub_v in val.items():
                if not isinstance(k, str):
                    raise ContractValidationError(
                        f"JSON table {table_label!r} nested object contains a non-string key."
                    )
                cleaned_map[k.replace("\x00", "")] = _clean(sub_v, depth + 1)
            return cleaned_map
        if isinstance(val, list):
            if depth >= _MAX_CELL_NEST_DEPTH:
                raise ContractValidationError(
                    f"JSON table {table_label!r} nested cell exceeds maximum depth ({_MAX_CELL_NEST_DEPTH})."
                )
            return [_clean(item, depth + 1) for item in val]
        raise ContractValidationError(
            f"JSON table {table_label!r} contains unsupported nested value type {type(val).__name__!r}."
        )

    return _clean(value, 0)


def _validate_json_table_rows(
    raw_rows: Any,
    *,
    table_label: str,
    max_rows_remaining: int,
    max_cols: int,
) -> list[dict[str, Any]]:
    if not isinstance(raw_rows, list) or not raw_rows:
        raise ContractValidationError(
            f"JSON table {table_label!r} must be a non-empty list of row objects."
        )
    if len(raw_rows) > max_rows_remaining:
        raise ContractValidationError(
            f"JSON tabular data exceeds maximum allowed row count."
        )

    canonical_cols: dict[str, str] = {}
    cleaned_rows: list[dict[str, Any]] = []
    for row in raw_rows:
        if not isinstance(row, Mapping) or not row:
            raise ContractValidationError(
                f"Every row in JSON table {table_label!r} must be a non-empty object."
            )
        clean_row: dict[str, Any] = {}
        row_lower_seen: set[str] = set()
        for raw_key, val in row.items():
            if not isinstance(raw_key, str) or not raw_key.strip():
                raise ContractValidationError(
                    f"JSON table {table_label!r} contains an empty or non-string column key."
                )
            key = raw_key.replace("\x00", "").strip()
            low = key.lower()
            if low in row_lower_seen:
                raise ContractValidationError(
                    f"JSON table {table_label!r} has case-colliding column key {key!r}."
                )
            row_lower_seen.add(low)
            if low not in canonical_cols:
                canonical_cols[low] = key
                if len(canonical_cols) > max_cols:
                    raise ContractValidationError(
                        f"JSON table {table_label!r} exceeds maximum allowed columns ({max_cols})."
                    )
            canon_key = canonical_cols[low]
            if isinstance(val, str):
                clean_row[canon_key] = val.replace("\x00", "")
            elif isinstance(val, float) and not math.isfinite(val):
                raise ContractValidationError(
                    f"JSON table {table_label!r} contains a non-finite float value."
                )
            elif isinstance(val, (Mapping, list)):
                clean_nested = _sanitize_nested_json_cell(val, table_label=table_label)
                clean_row[canon_key] = json.dumps(
                    clean_nested,
                    ensure_ascii=False,
                    separators=(",", ":"),
                    sort_keys=True,
                )
            else:
                clean_row[canon_key] = val
        cleaned_rows.append(clean_row)
    return cleaned_rows


def _load_json_bytes(
    raw_bytes: bytes,
    filename: str,
    *,
    max_rows: int,
    max_cols: int,
    max_sheets: int,
) -> dict[str, list[dict[str, Any]]]:
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ContractValidationError(f"JSON file {Path(filename).name!r} must be valid UTF-8: {exc}") from exc

    try:
        parsed = parse_strict_json(text)
    except ValueError as exc:
        raise ContractValidationError(f"Invalid JSON file {Path(filename).name!r}: {exc}") from exc

    if isinstance(parsed, list):
        rows = _validate_json_table_rows(
            parsed,
            table_label=Path(filename).stem,
            max_rows_remaining=max_rows,
            max_cols=max_cols,
        )
        return {_sanitize_tabular_table_name(Path(filename).stem): rows}

    if isinstance(parsed, Mapping) and parsed:
        if len(parsed) > max_sheets:
            raise ContractValidationError(
                f"JSON file {Path(filename).name!r} exceeds maximum allowed tables ({max_sheets})."
            )
        tables: dict[str, list[dict[str, Any]]] = {}
        seen_lower: set[str] = set()
        total_rows = 0
        for idx, (raw_tname, raw_rows) in enumerate(parsed.items(), start=1):
            if not isinstance(raw_tname, str) or not raw_tname.strip():
                raise ContractValidationError("JSON table names must be non-empty strings.")
            rows = _validate_json_table_rows(
                raw_rows,
                table_label=raw_tname,
                max_rows_remaining=max_rows - total_rows,
                max_cols=max_cols,
            )
            total_rows += len(rows)
            base_name = _sanitize_tabular_table_name(raw_tname, fallback=f"table_{idx}")
            tname = base_name
            suffix = 2
            while tname.lower() in seen_lower:
                tname = f"{base_name}_{suffix}"
                suffix += 1
            seen_lower.add(tname.lower())
            tables[tname] = rows
        return tables

    raise ContractValidationError(
        "JSON file is not tabular (expected a non-empty list of row objects or a mapping of table names to non-empty row lists)."
    )


def _xml_local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[-1]
    return tag


def _validate_xlsx_zip_entries(
    infos: Sequence[zipfile.ZipInfo],
    *,
    max_uncompressed_bytes: int,
) -> dict[str, zipfile.ZipInfo]:
    if not infos:
        raise ContractValidationError("XLSX archive is empty.")
    if len(infos) > _MAX_XLSX_ARCHIVE_ENTRIES:
        raise ContractValidationError(
            f"XLSX archive exceeds maximum allowed entries ({_MAX_XLSX_ARCHIVE_ENTRIES})."
        )
    declared_total = 0
    entry_map: dict[str, zipfile.ZipInfo] = {}
    for info in infos:
        name = info.filename
        if not name or "\x00" in name:
            raise ContractValidationError("XLSX archive contains an invalid or NUL-containing entry path.")
        if name.startswith(("/", "\\")) or _WIN_DRIVE_PREFIX_RE.match(name):
            raise ContractValidationError(f"XLSX archive contains an absolute entry path: {name!r}.")
        parts = re.split(r"[/\\]+", name)
        if any(part == ".." for part in parts):
            raise ContractValidationError(f"XLSX archive contains path traversal entry: {name!r}.")
        if info.file_size < 0 or info.file_size > max_uncompressed_bytes:
            raise ContractValidationError(
                f"XLSX archive entry exceeds maximum uncompressed byte limit ({max_uncompressed_bytes})."
            )
        declared_total += info.file_size
        if declared_total > max_uncompressed_bytes:
            raise ContractValidationError(
                f"XLSX archive total declared size exceeds uncompressed byte limit ({max_uncompressed_bytes})."
            )
        norm_name = posixpath.normpath(name.replace("\\", "/"))
        if norm_name.startswith("../") or norm_name == ".." or norm_name.startswith("/"):
            raise ContractValidationError(f"XLSX archive contains unsafe normalized entry path: {name!r}.")
        entry_map[norm_name] = info
    return entry_map


def _parse_safe_xlsx_xml(xml_bytes: bytes, label: str) -> ET.Element:
    is_utf16 = False
    if xml_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        is_utf16 = True
        try:
            xml_text = xml_bytes.decode("utf-16")
        except UnicodeDecodeError as exc:
            raise ContractValidationError(f"Invalid UTF-16 XML in XLSX entry {label!r}: {exc}") from exc
    elif b"\x00" in xml_bytes[:128]:
        raise ContractValidationError(
            f"XLSX XML entry {label!r} contains unexpected NUL bytes."
        )
    else:
        try:
            xml_text = xml_bytes.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ContractValidationError(f"Invalid UTF-8 XML in XLSX entry {label!r}: {exc}") from exc

    if _XML_FORBIDDEN_DECL_RE.search(xml_text):
        raise ContractValidationError(
            f"XLSX XML entry {label!r} contains forbidden DOCTYPE or ENTITY declaration."
        )
    if is_utf16:
        xml_text = _XML_ENCODING_ATTR_RE.sub(r"\1", xml_text, count=1)
    try:
        return ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ContractValidationError(f"Malformed XML in XLSX entry {label!r}: {exc}") from exc


def _extract_xlsx_text_container(elem: ET.Element) -> str:
    """Extract text from OOXML `<si>` or `<is>` supporting both `<t>` and rich-text `<r><t>`."""
    parts: list[str] = []
    for child in elem:
        local = _xml_local_tag(child.tag)
        if local == "t":
            parts.append(child.text or "")
        elif local == "r":
            for run_child in child:
                if _xml_local_tag(run_child.tag) == "t":
                    parts.append(run_child.text or "")
    return "".join(parts).replace("\x00", "")


def _col_ref_to_index(cell_ref: str) -> int | None:
    m = _XLSX_CELL_REF_RE.fullmatch(cell_ref.strip())
    if not m:
        return None
    letters = m.group(1).upper()
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _coerce_xlsx_numeric(raw_text: str | None) -> Any:
    if raw_text is None:
        return None
    s = raw_text.replace("\x00", "").strip()
    if s == "":
        return None
    if _TABULAR_INT_RE.fullmatch(s):
        return int(s)
    try:
        fval = float(s)
    except ValueError:
        return s
    if not math.isfinite(fval):
        return None
    if "." not in s and "e" not in s.lower() and fval.is_integer():
        return int(fval)
    return fval


def _parse_xlsx_worksheet(
    ws_root: ET.Element,
    shared_strings: Sequence[str],
    *,
    max_rows_remaining: int,
    max_cols: int,
) -> list[dict[str, Any]]:
    sheet_data: ET.Element | None = None
    for elem in ws_root:
        if _xml_local_tag(elem.tag) == "sheetData":
            sheet_data = elem
            break
    if sheet_data is None:
        return []

    parsed_rows: list[dict[int, Any]] = []
    max_seen_col = -1
    raw_row_elements = 0
    max_raw_row_elements = max(1000, max_rows_remaining * 10 + 1000)

    for row_elem in sheet_data:
        if _xml_local_tag(row_elem.tag) != "row":
            continue
        raw_row_elements += 1
        if raw_row_elements > max_raw_row_elements:
            raise ContractValidationError("XLSX worksheet exceeds maximum allowed row elements.")

        row_cells: dict[int, Any] = {}
        next_col = 0
        for cell_elem in row_elem:
            if _xml_local_tag(cell_elem.tag) != "c":
                continue
            ref_attr = cell_elem.attrib.get("r")
            if ref_attr:
                parsed_idx = _col_ref_to_index(ref_attr)
                if parsed_idx is None:
                    raise ContractValidationError(f"Invalid XLSX cell reference {ref_attr!r}.")
                col_idx = parsed_idx
            else:
                col_idx = next_col
            next_col = col_idx + 1
            if col_idx < 0 or col_idx >= max_cols:
                raise ContractValidationError(
                    f"XLSX worksheet exceeds maximum allowed columns ({max_cols})."
                )

            cell_type = (cell_elem.attrib.get("t") or "").strip()
            val: Any = None
            if cell_type == "inlineStr":
                is_elem = next(
                    (ch for ch in cell_elem if _xml_local_tag(ch.tag) == "is"),
                    None,
                )
                if is_elem is not None:
                    txt = _extract_xlsx_text_container(is_elem)
                    val = txt if txt != "" else None
            else:
                v_elem = next(
                    (ch for ch in cell_elem if _xml_local_tag(ch.tag) == "v"),
                    None,
                )
                raw_v = (v_elem.text if v_elem is not None else None)
                if cell_type == "s":
                    if raw_v is not None and raw_v.strip() != "":
                        try:
                            ss_idx = int(raw_v.strip())
                        except ValueError as exc:
                            raise ContractValidationError(
                                f"Invalid XLSX shared string index {raw_v!r}."
                            ) from exc
                        if ss_idx < 0 or ss_idx >= len(shared_strings):
                            raise ContractValidationError(
                                f"XLSX shared string index {ss_idx} out of bounds."
                            )
                        txt = shared_strings[ss_idx]
                        val = txt if txt != "" else None
                elif cell_type == "b":
                    if raw_v is not None and raw_v.strip() != "":
                        low_b = raw_v.strip().lower()
                        if low_b in ("1", "true"):
                            val = True
                        elif low_b in ("0", "false"):
                            val = False
                        else:
                            raise ContractValidationError(f"Invalid XLSX boolean cell value {raw_v!r}.")
                elif cell_type in ("str", "e"):
                    if raw_v is not None:
                        txt = raw_v.replace("\x00", "")
                        val = txt if txt != "" else None
                else:
                    val = _coerce_xlsx_numeric(raw_v)

            if val is not None:
                row_cells[col_idx] = val
                if col_idx > max_seen_col:
                    max_seen_col = col_idx

        if not row_cells:
            continue
        if len(parsed_rows) >= 1 and (len(parsed_rows) - 1) >= max_rows_remaining:
            raise ContractValidationError("XLSX workbook exceeds maximum allowed data rows.")
        parsed_rows.append(row_cells)

    if len(parsed_rows) < 2 or max_seen_col < 0:
        return []

    num_cols = max_seen_col + 1
    header_row = parsed_rows[0]
    headers = _deduplicate_headers([header_row.get(i) for i in range(num_cols)])

    result_rows: list[dict[str, Any]] = []
    for rc in parsed_rows[1:]:
        result_rows.append({headers[i]: rc.get(i, None) for i in range(num_cols)})
    return result_rows


def _load_xlsx_bytes(
    raw_bytes: bytes,
    filename: str,
    *,
    max_rows: int,
    max_cols: int,
    max_sheets: int,
    max_uncompressed_bytes: int,
) -> dict[str, list[dict[str, Any]]]:
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes), "r")
    except (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, OSError) as exc:
        raise ContractValidationError(f"Invalid XLSX archive {Path(filename).name!r}: {exc}") from exc

    with zf:
        entry_map = _validate_xlsx_zip_entries(
            zf.infolist(),
            max_uncompressed_bytes=max_uncompressed_bytes,
        )
        actual_uncompressed = 0

        def _read_entry(norm_name: str) -> bytes:
            nonlocal actual_uncompressed
            info = entry_map[norm_name]
            chunks: list[bytes] = []
            try:
                with zf.open(info, "r") as stream:
                    while True:
                        piece = stream.read(65_536)
                        if not piece:
                            break
                        actual_uncompressed += len(piece)
                        if actual_uncompressed > max_uncompressed_bytes:
                            raise ContractValidationError(
                                f"XLSX archive exceeded maximum uncompressed byte limit "
                                f"({max_uncompressed_bytes}) while decompressing."
                            )
                        chunks.append(piece)
            except (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, RuntimeError, OSError) as exc:
                raise ContractValidationError(
                    f"Failed to read XLSX entry {norm_name!r}: {exc}"
                ) from exc
            return b"".join(chunks)

        # 1. Shared strings (optional)
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in entry_map:
            ss_root = _parse_safe_xlsx_xml(_read_entry("xl/sharedStrings.xml"), "xl/sharedStrings.xml")
            for child in ss_root:
                if _xml_local_tag(child.tag) == "si":
                    shared_strings.append(_extract_xlsx_text_container(child))

        # 2. Workbook relationships (optional)
        rels_map: dict[str, str] = {}
        if "xl/_rels/workbook.xml.rels" in entry_map:
            rels_root = _parse_safe_xlsx_xml(
                _read_entry("xl/_rels/workbook.xml.rels"),
                "xl/_rels/workbook.xml.rels",
            )
            for rel_elem in rels_root:
                if _xml_local_tag(rel_elem.tag) != "Relationship":
                    continue
                if (rel_elem.attrib.get("TargetMode") or "").strip().lower() == "external":
                    continue
                rel_id = (rel_elem.attrib.get("Id") or "").strip()
                target = (rel_elem.attrib.get("Target") or "").strip()
                if not rel_id or not target or "\\" in target or "\x00" in target:
                    continue
                if "://" in target or _WIN_DRIVE_PREFIX_RE.match(target) or ".." in target.split("/"):
                    continue
                if target.startswith("/"):
                    resolved = posixpath.normpath(target.lstrip("/"))
                else:
                    resolved = posixpath.normpath(f"xl/{target}")
                if resolved.startswith("../") or resolved == ".." or resolved.startswith("/"):
                    continue
                rels_map[rel_id] = resolved

        # 3. Resolve sheet list from xl/workbook.xml (fallback to xl/worksheets/sheet*.xml)
        sheet_specs: list[tuple[str, str]] = []
        if "xl/workbook.xml" in entry_map:
            wb_root = _parse_safe_xlsx_xml(_read_entry("xl/workbook.xml"), "xl/workbook.xml")
            sheet_elems: list[ET.Element] = []
            for elem in wb_root.iter():
                if _xml_local_tag(elem.tag) == "sheet":
                    sheet_elems.append(elem)
            if len(sheet_elems) > max_sheets:
                raise ContractValidationError(
                    f"XLSX workbook exceeds maximum allowed sheets ({max_sheets})."
                )
            for idx, s_elem in enumerate(sheet_elems, start=1):
                s_name = (s_elem.attrib.get("name") or f"sheet_{idx}").replace("\x00", "").strip()
                rid = ""
                for attr_k, attr_v in s_elem.attrib.items():
                    if attr_k == "r:id" or attr_k.endswith("}id"):
                        rid = attr_v.strip()
                        break
                target_path = rels_map.get(rid, "") if rid else ""
                if not target_path or target_path not in entry_map:
                    fallback_path = f"xl/worksheets/sheet{idx}.xml"
                    if fallback_path in entry_map:
                        target_path = fallback_path
                if target_path and target_path in entry_map:
                    sheet_specs.append((s_name or f"sheet_{idx}", target_path))
        else:
            ws_entries = sorted(
                name
                for name in entry_map
                if name.startswith("xl/worksheets/sheet") and name.endswith(".xml")
            )
            if len(ws_entries) > max_sheets:
                raise ContractValidationError(
                    f"XLSX workbook exceeds maximum allowed sheets ({max_sheets})."
                )
            for idx, ws_path in enumerate(ws_entries, start=1):
                sheet_specs.append((f"sheet_{idx}", ws_path))

        if not sheet_specs:
            raise ContractValidationError(
                f"XLSX workbook {Path(filename).name!r} contains no readable worksheets."
            )

        # 4. Parse worksheet XMLs with cumulative row cap
        non_empty_sheets: list[tuple[str, list[dict[str, Any]]]] = []
        total_rows = 0
        for s_name, ws_path in sheet_specs:
            ws_root = _parse_safe_xlsx_xml(_read_entry(ws_path), ws_path)
            sheet_rows = _parse_xlsx_worksheet(
                ws_root,
                shared_strings,
                max_rows_remaining=max_rows - total_rows,
                max_cols=max_cols,
            )
            if sheet_rows:
                total_rows += len(sheet_rows)
                non_empty_sheets.append((s_name, sheet_rows))

        if not non_empty_sheets:
            raise ContractValidationError(
                f"XLSX workbook {Path(filename).name!r} contains no tabular data rows."
            )

        return _name_multi_sheets(Path(filename).stem, non_empty_sheets)


def _name_multi_sheets(
    stem: str,
    non_empty_sheets: Sequence[tuple[str, list[dict[str, Any]]]],
) -> dict[str, list[dict[str, Any]]]:
    stem_clean = _sanitize_tabular_table_name(stem)
    if len(non_empty_sheets) == 1:
        return {stem_clean: non_empty_sheets[0][1]}
    tables: dict[str, list[dict[str, Any]]] = {}
    seen_lower: set[str] = set()
    for idx, (s_name, sheet_rows) in enumerate(non_empty_sheets, start=1):
        sheet_clean = _sanitize_tabular_table_name(s_name, fallback=f"sheet_{idx}")
        base_name = (
            stem_clean
            if sheet_clean.lower() == stem_clean.lower()
            else _sanitize_tabular_table_name(f"{stem_clean}__{sheet_clean}")
        )
        cand = base_name
        suffix = 2
        while cand.lower() in seen_lower:
            cand = f"{base_name}_{suffix}"
            suffix += 1
        seen_lower.add(cand.lower())
        tables[cand] = sheet_rows
    return tables


def _xml_attr_local(elem: ET.Element, local_name: str, default: str = "") -> str:
    for k, v in elem.attrib.items():
        if k == local_name or k.endswith(f"}}{local_name}"):
            return v
    return default


def _parse_ods_repeat(elem: ET.Element, attr: str) -> int:
    raw = _xml_attr_local(elem, attr, "1").strip()
    digits = raw[1:] if raw.startswith(("+", "-")) else raw
    if not digits or len(digits) > 9 or not digits.isdigit():
        raise ContractValidationError(f"Invalid ODS {attr}: {raw[:32]!r}.")
    val = int(raw)
    if val < 1:
        raise ContractValidationError(f"ODS {attr} must be >= 1.")
    return val


def _load_ods_bytes(
    raw_bytes: bytes,
    filename: str,
    *,
    max_rows: int,
    max_cols: int,
    max_sheets: int,
    max_uncompressed_bytes: int,
) -> dict[str, list[dict[str, Any]]]:
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes), "r")
    except (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, OSError) as exc:
        raise ContractValidationError(f"Invalid ODS archive {Path(filename).name!r}: {type(exc).__name__}") from exc

    archive_len = len(raw_bytes)
    with zf:
        entry_map = _validate_xlsx_zip_entries(zf.infolist(), max_uncompressed_bytes=max_uncompressed_bytes)
        for info in entry_map.values():
            mode = info.external_attr >> 16
            if mode and (stat.S_ISLNK(mode) or stat.S_ISCHR(mode) or stat.S_ISBLK(mode) or stat.S_ISFIFO(mode)):
                raise ContractValidationError("ODS archive contains a symlink or special device entry.")
            eff_comp = min(info.compress_size, archive_len)
            if info.file_size > _ODS_RATIO_CHECK_MIN_BYTES and (
                eff_comp <= 0 or (info.file_size / eff_comp) > _ODS_MAX_COMPRESSION_RATIO
            ):
                raise ContractValidationError("ODS archive exceeded safe compression ratio guard.")
        if "content.xml" not in entry_map:
            raise ContractValidationError(f"ODS archive {Path(filename).name!r} is missing content.xml.")

        info = entry_map["content.xml"]
        eff_comp = min(info.compress_size, archive_len)
        chunks: list[bytes] = []
        actual = 0
        try:
            with zf.open(info, "r") as stream:
                while piece := stream.read(65_536):
                    actual += len(piece)
                    if actual > max_uncompressed_bytes:
                        raise ContractValidationError("ODS archive exceeded uncompressed byte limit.")
                    if actual > _ODS_RATIO_CHECK_MIN_BYTES and (
                        eff_comp <= 0 or (actual / eff_comp) > _ODS_MAX_COMPRESSION_RATIO
                    ):
                        raise ContractValidationError("ODS archive exceeded safe compression ratio guard.")
                    chunks.append(piece)
        except ContractValidationError:
            raise
        except (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, RuntimeError, OSError) as exc:
            raise ContractValidationError(f"Failed to read ODS content.xml: {type(exc).__name__}") from exc

    root = _parse_safe_xlsx_xml(b"".join(chunks), "content.xml")
    table_elems = [el for el in root.iter() if _xml_local_tag(el.tag) == "table"]
    if not table_elems:
        raise ContractValidationError(f"ODS workbook {Path(filename).name!r} contains no tables.")
    if len(table_elems) > max_sheets:
        raise ContractValidationError(f"ODS workbook exceeds maximum allowed sheets ({max_sheets}).")

    non_empty_sheets: list[tuple[str, list[dict[str, Any]]]] = []
    total_rows = 0
    for s_idx, tbl_el in enumerate(table_elems, start=1):
        s_name = _xml_attr_local(tbl_el, "name", f"sheet_{s_idx}").replace("\x00", "").strip() or f"sheet_{s_idx}"
        parsed_rows: list[dict[int, Any]] = []
        max_seen_col = -1
        rows_remaining = max_rows - total_rows

        for row_el in tbl_el:
            if _xml_local_tag(row_el.tag) != "table-row":
                continue
            row_rep = _parse_ods_repeat(row_el, "number-rows-repeated")
            row_cells: dict[int, Any] = {}
            col_idx = 0
            for cell_el in row_el:
                if _xml_local_tag(cell_el.tag) not in ("table-cell", "covered-table-cell"):
                    continue
                col_rep = _parse_ods_repeat(cell_el, "number-columns-repeated")
                vtype = _xml_attr_local(cell_el, "value-type").strip().lower()
                val: Any = None
                if vtype in ("float", "currency", "percentage"):
                    val = _coerce_xlsx_numeric(_xml_attr_local(cell_el, "value") or None)
                elif vtype == "boolean":
                    b_raw = _xml_attr_local(cell_el, "boolean-value").strip().lower()
                    val = True if b_raw == "true" else (False if b_raw == "false" else None)
                elif vtype == "date":
                    val = _xml_attr_local(cell_el, "date-value").replace("\x00", "").strip() or None
                if val is None:
                    val = "\n".join(
                        "".join(p.itertext()).replace("\x00", "")
                        for p in cell_el
                        if _xml_local_tag(p.tag) == "p"
                    ).strip() or None
                if val is None:
                    col_idx = min(col_idx + col_rep, max_cols + 1)
                    continue
                if col_idx >= max_cols or col_idx + col_rep > max_cols:
                    raise ContractValidationError(f"ODS worksheet exceeds maximum allowed columns ({max_cols}).")
                for off in range(col_rep):
                    row_cells[col_idx + off] = val
                max_seen_col = max(max_seen_col, col_idx + col_rep - 1)
                col_idx += col_rep

            if not row_cells:
                continue
            extra_data = row_rep - 1 if not parsed_rows else row_rep
            if not parsed_rows:
                parsed_rows.append(row_cells)
            if extra_data > 0:
                if (len(parsed_rows) - 1) + extra_data > rows_remaining:
                    raise ContractValidationError("ODS workbook exceeds maximum allowed data rows.")
                parsed_rows.extend(dict(row_cells) for _ in range(extra_data))

        if len(parsed_rows) >= 2 and max_seen_col >= 0:
            num_cols = max_seen_col + 1
            headers = _deduplicate_headers([parsed_rows[0].get(i) for i in range(num_cols)])
            sheet_rows = [{headers[i]: rc.get(i, None) for i in range(num_cols)} for rc in parsed_rows[1:]]
            total_rows += len(sheet_rows)
            non_empty_sheets.append((s_name, sheet_rows))

    if not non_empty_sheets:
        raise ContractValidationError(f"ODS workbook {Path(filename).name!r} contains no tabular data rows.")
    return _name_multi_sheets(Path(filename).stem, non_empty_sheets)


def _coerce_sqlite_cell(val: Any) -> Any:
    if val is None or isinstance(val, (bool, int)):
        return val
    if isinstance(val, float):
        return val if math.isfinite(val) else None
    if isinstance(val, (bytes, bytearray)):
        return f"<blob:{len(val)}B>"
    return str(val).replace("\x00", "")


def _load_sqlite_bytes(
    raw_bytes: bytes,
    filename: str,
    *,
    max_rows: int,
    max_cols: int,
    max_tables: int,
    max_bytes: int = DEFAULT_MAX_SQLITE_BYTES,
) -> dict[str, list[dict[str, Any]]]:
    if len(raw_bytes) < 100 or raw_bytes[:16] != _SQLITE_MAGIC_HEADER:
        raise ContractValidationError(f"Invalid SQLite database header in {Path(filename).name!r}.")

    def _ro_authorizer(action: int, arg1: str | None, arg2: str | None, dbname: str | None, source: str | None) -> int:
        if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ):
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    cell_byte_cap = min(MAX_SQLITE_TOTAL_CELL_BYTES, max(65_536, max_bytes * 4))
    tmp_dir: Path | None = None
    conn: sqlite3.Connection | None = None
    try:
        if hasattr(sqlite3.Connection, "deserialize"):
            conn = sqlite3.connect(":memory:", check_same_thread=False)
            conn.deserialize(raw_bytes)
        else:
            tmp_dir = Path(tempfile.mkdtemp(prefix="apk_sqlite_ro_"))
            db_path = tmp_dir / "input.sqlite"
            fd = os.open(
                str(db_path),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            try:
                os.fchmod(fd, 0o600)
            except Exception:
                os.close(fd)
                raise
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw_bytes)
            conn = sqlite3.connect(f"file:{urllib.parse.quote(str(db_path))}?mode=ro&immutable=1", uri=True, check_same_thread=False)

        conn.execute("PRAGMA query_only = ON")
        conn.execute("PRAGMA trusted_schema = OFF")
        conn.execute("PRAGMA cell_size_check = ON")
        if hasattr(conn, "setlimit"):
            for lim_name, lim_val in (
                ("SQLITE_LIMIT_LENGTH", _SQLITE_LIMIT_LENGTH),
                ("SQLITE_LIMIT_SQL_LENGTH", _SQLITE_LIMIT_SQL_LENGTH),
                ("SQLITE_LIMIT_EXPR_DEPTH", _SQLITE_LIMIT_EXPR_DEPTH),
                ("SQLITE_LIMIT_COMPOUND_SELECT", _SQLITE_LIMIT_COMPOUND_SELECT),
                ("SQLITE_LIMIT_VDBE_OP", _SQLITE_LIMIT_VDBE_OP),
            ):
                if (lim_code := getattr(sqlite3, lim_name, None)) is not None:
                    conn.setlimit(lim_code, lim_val)

        deadline = time.monotonic() + 2.0
        conn.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 5000)

        vtab_names = {
            r[0].lower()
            for r in conn.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'table' AND sql IS NOT NULL "
                "AND lower(ltrim(sql)) LIKE 'create virtual table%'"
            ).fetchall()
            if isinstance(r[0], str) and r[0]
        }
        vtab_shadow_names = {
            f"{vt}{suf}"
            for vt in vtab_names
            for suf in ("_data", "_idx", "_content", "_docsize", "_config", "_node", "_rowid", "_parent", "_stat", "_segdir", "_segments")
        }
        master_rows = conn.execute(
            "SELECT name, sql FROM sqlite_master "
            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
            "AND sql IS NOT NULL AND lower(ltrim(sql)) NOT LIKE 'create virtual table%' "
            "ORDER BY name LIMIT ?",
            (max_tables + len(vtab_shadow_names) + 1,),
        ).fetchall()
        raw_tables = [
            r[0]
            for r in master_rows
            if isinstance(r[0], str)
            and r[0]
            and r[0].lower() not in vtab_shadow_names
            and isinstance(r[1], str)
            and not re.match(r"^\s*create\s+virtual\s+table\b", r[1], re.IGNORECASE)
        ]
        if not raw_tables:
            raise ContractValidationError(f"SQLite database {Path(filename).name!r} contains no user tables.")
        if len(raw_tables) > max_tables:
            raise ContractValidationError(f"SQLite database exceeds maximum allowed tables ({max_tables}).")

        # Inspect table_xinfo before attaching the zero-function authorizer so virtual generated columns
        # (which can amplify memory via replace/etc. without triggering SQLITE_FUNCTION) are rejected upfront.
        for raw_tname in raw_tables:
            escaped_tbl = raw_tname.replace('"', '""')
            xinfo = conn.execute(f'PRAGMA table_xinfo("{escaped_tbl}")').fetchall()
            if len(xinfo) > max_cols:
                raise ContractValidationError(f"SQLite table {raw_tname!r} exceeds maximum allowed columns ({max_cols}).")
            if any(len(col_meta) >= 7 and col_meta[6] == 2 for col_meta in xinfo):
                raise ContractValidationError(
                    f"SQLite table {raw_tname!r} contains virtual generated columns, which are blocked for security."
                )

        # Zero-function read-only authorizer for all table data reads.
        conn.set_authorizer(_ro_authorizer)

        tables: dict[str, list[dict[str, Any]]] = {}
        seen_lower: set[str] = set()
        total_rows = 0
        total_cell_bytes = 0
        for idx, raw_tname in enumerate(raw_tables, start=1):
            remaining = max_rows - total_rows
            cur = conn.execute(f'SELECT * FROM "{raw_tname.replace(chr(34), chr(34) * 2)}" LIMIT ?', (remaining + 1,))
            raw_cols = [d[0] for d in (cur.description or ())]
            if len(raw_cols) > max_cols:
                raise ContractValidationError(f"SQLite table {raw_tname!r} exceeds maximum allowed columns ({max_cols}).")
            if not raw_cols:
                continue
            headers = _deduplicate_headers(raw_cols)
            n_cols = len(headers)
            rows: list[dict[str, Any]] = []
            for rv in cur:
                if len(rows) >= remaining:
                    raise ContractValidationError(f"SQLite database exceeds maximum allowed row count ({max_rows}).")
                row_dict: dict[str, Any] = {}
                for i in range(n_cols):
                    raw_val = rv[i]
                    if isinstance(raw_val, (bytes, bytearray)):
                        coerced: Any = f"<blob:{len(raw_val)}B>"
                        total_cell_bytes += len(coerced) + min(len(raw_val), 65_536)
                    else:
                        coerced = _coerce_sqlite_cell(raw_val)
                        if isinstance(coerced, str):
                            total_cell_bytes += len(coerced.encode("utf-8"))
                        else:
                            total_cell_bytes += 8
                    if total_cell_bytes > cell_byte_cap:
                        raise ContractValidationError(
                            f"SQLite database exceeds maximum cumulative cell byte limit ({cell_byte_cap} bytes)."
                        )
                    row_dict[headers[i]] = coerced
                rows.append(row_dict)
            if not rows:
                continue
            total_rows += len(rows)
            base_name = _sanitize_tabular_table_name(raw_tname, fallback=f"table_{idx}")
            cand, suffix = base_name, 2
            while cand.lower() in seen_lower:
                cand = f"{base_name}_{suffix}"
                suffix += 1
            seen_lower.add(cand.lower())
            tables[cand] = rows
    except ContractValidationError:
        raise
    except sqlite3.DatabaseError as exc:
        raise ContractValidationError(f"Failed to read SQLite database {Path(filename).name!r}: {type(exc).__name__}") from exc
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        if tmp_dir is not None:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    if not tables:
        raise ContractValidationError(f"SQLite database {Path(filename).name!r} contains no data rows.")
    return tables


def load_tabular_bytes(
    raw_bytes: bytes,
    filename: str,
    *,
    max_bytes: int | None = None,
    max_rows: int = DEFAULT_MAX_TABULAR_ROWS,
    max_cols: int = DEFAULT_MAX_TABULAR_COLS,
    max_sheets: int = DEFAULT_MAX_TABULAR_SHEETS,
    max_uncompressed_bytes: int = DEFAULT_MAX_XLSX_UNCOMPRESSED_BYTES,
    max_tables: int = DEFAULT_MAX_SQLITE_TABLES,
) -> dict[str, list[dict[str, Any]]]:
    """Load local `.csv`, `.tsv`, `.json`, `.xlsx`, `.ods`, or read-only `.sqlite`/`.db` bytes.

    100% Python 3 stdlib only with strict size, row, column, sheet/table, zip-bomb,
    path-traversal, XXE/DOCTYPE/ENTITY, and read-only SQLite defenses.
    """
    if not isinstance(filename, str) or not filename.strip():
        raise ContractValidationError("filename must be a non-empty string.")
    suffix = Path(filename.strip()).suffix.lower()
    eff_max_bytes = (
        DEFAULT_MAX_SQLITE_BYTES if suffix in _SQLITE_SUFFIXES else DEFAULT_MAX_TABULAR_BYTES
    ) if max_bytes is None else max_bytes

    _require_positive_bound(eff_max_bytes, "max_bytes")
    _require_positive_bound(max_rows, "max_rows")
    _require_positive_bound(max_cols, "max_cols")
    _require_positive_bound(max_sheets, "max_sheets")
    _require_positive_bound(max_uncompressed_bytes, "max_uncompressed_bytes")
    _require_positive_bound(max_tables, "max_tables")

    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise ContractValidationError("raw_bytes must be bytes or bytearray.")
    data = bytes(raw_bytes)
    if not data:
        raise ContractValidationError("Tabular data bytes must not be empty.")
    if len(data) > eff_max_bytes:
        raise ContractValidationError(
            f"Tabular data exceeds maximum allowed size of {eff_max_bytes} bytes."
        )

    if suffix in (".csv", ".tsv"):
        return _load_csv_bytes(data, filename, max_rows=max_rows, max_cols=max_cols)
    if suffix == ".json":
        return _load_json_bytes(
            data,
            filename,
            max_rows=max_rows,
            max_cols=max_cols,
            max_sheets=max_sheets,
        )
    if suffix == ".xlsx":
        return _load_xlsx_bytes(
            data,
            filename,
            max_rows=max_rows,
            max_cols=max_cols,
            max_sheets=max_sheets,
            max_uncompressed_bytes=max_uncompressed_bytes,
        )
    if suffix == ".ods":
        return _load_ods_bytes(
            data,
            filename,
            max_rows=max_rows,
            max_cols=max_cols,
            max_sheets=max_sheets,
            max_uncompressed_bytes=max_uncompressed_bytes,
        )
    if suffix in _SQLITE_SUFFIXES:
        return _load_sqlite_bytes(
            data,
            filename,
            max_rows=max_rows,
            max_cols=max_cols,
            max_tables=max_tables,
            max_bytes=eff_max_bytes,
        )
    raise ContractValidationError(
        f"Unsupported tabular file extension {suffix!r}; expected .csv, .tsv, .json, .xlsx, .ods, .sqlite, .sqlite3, or .db."
    )


def _is_valid_macos_root_alias(path: Path) -> bool:
    """Allow only macOS root-owned OS compatibility symlinks (``/var``, ``/tmp``, ``/etc``)."""
    if sys.platform != "darwin":
        return False
    raw = str(path)
    if raw not in {"/var", "/tmp", "/etc"}:
        return False
    try:
        st = os.lstat(raw)
        if not stat.S_ISLNK(st.st_mode) or st.st_uid != 0:
            return False
        return os.readlink(raw) == f"private{raw}"
    except OSError:
        return False


def _open_tabular_parent_dir_nofollow(target: Path) -> tuple[int, str]:
    """Open ``target.parent`` step-by-step using ``O_RDONLY | O_DIRECTORY | O_NOFOLLOW`` + ``dir_fd``."""
    if not target.name or target.name in (".", ".."):
        raise ContractValidationError("Invalid tabular file path.")
    if ".." in target.parts:
        raise ContractValidationError("Refusing parent-traversal ('..') in tabular file path.")

    abs_target = target if target.is_absolute() else (Path.cwd() / target)
    parent_parts = list(abs_target.parent.parts)
    if not parent_parts:
        raise ContractValidationError("Invalid directory for tabular file path.")

    anchor = parent_parts[0]
    segs = parent_parts[1:]
    if (
        sys.platform == "darwin"
        and anchor == "/"
        and segs
        and _is_valid_macos_root_alias(Path("/") / segs[0])
    ):
        segs = ["private", *segs]

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        cur_fd = os.open(anchor, dir_flags)
    except OSError as exc:
        raise ContractValidationError(f"Unable to open tabular root directory ({type(exc).__name__}).") from exc

    try:
        for seg in segs:
            if seg in ("", "."):
                continue
            if seg == "..":
                raise ContractValidationError("Refusing parent-traversal ('..') in tabular file path.")
            try:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise ContractValidationError(
                        "Refusing symlink or non-directory component in tabular file path."
                    ) from exc
                raise ContractValidationError(
                    f"Unable to traverse tabular file directory ({type(exc).__name__})."
                ) from exc
            os.close(cur_fd)
            cur_fd = next_fd
    except Exception:
        os.close(cur_fd)
        raise

    return cur_fd, abs_target.name


def load_tabular_file(
    path: Path | str,
    *,
    max_bytes: int | None = None,
    max_rows: int = DEFAULT_MAX_TABULAR_ROWS,
    max_cols: int = DEFAULT_MAX_TABULAR_COLS,
    max_sheets: int = DEFAULT_MAX_TABULAR_SHEETS,
    max_uncompressed_bytes: int = DEFAULT_MAX_XLSX_UNCOMPRESSED_BYTES,
    max_tables: int = DEFAULT_MAX_SQLITE_TABLES,
) -> dict[str, list[dict[str, Any]]]:
    """Read a regular non-symlink tabular/SQLite file via step-by-step ``O_DIRECTORY | O_NOFOLLOW`` + ``dir_fd``."""
    if not isinstance(path, (Path, str)) or (isinstance(path, str) and not path.strip()):
        raise ContractValidationError("path must be a non-empty Path or string.")
    target = Path(path)
    if ".." in target.parts:
        raise ContractValidationError("Refusing parent-traversal ('..') in tabular file path.")
    suffix = target.suffix.lower()
    eff_max_bytes = (
        DEFAULT_MAX_SQLITE_BYTES if suffix in _SQLITE_SUFFIXES else DEFAULT_MAX_TABULAR_BYTES
    ) if max_bytes is None else _require_positive_bound(max_bytes, "max_bytes")

    parent_fd, leaf = _open_tabular_parent_dir_nofollow(target)

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        try:
            fd = os.open(leaf, flags, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EISDIR):
                raise ContractValidationError(f"Refusing symlink or non-regular tabular file {target.name!r}.") from exc
            raise ContractValidationError(
                f"Unable to open tabular file {target.name!r} ({type(exc).__name__})."
            ) from exc

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ContractValidationError(f"Tabular path {target.name!r} is not a regular file.")
            if st.st_size > eff_max_bytes:
                raise ContractValidationError(f"Tabular file exceeds max size ({eff_max_bytes} bytes).")
            chunks: list[bytes] = []
            total = 0
            cap = eff_max_bytes + 1
            while total < cap:
                piece = os.read(fd, min(65_536, cap - total))
                if not piece:
                    break
                chunks.append(piece)
                total += len(piece)
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)

    if total > eff_max_bytes:
        raise ContractValidationError(f"Tabular file exceeds max size ({eff_max_bytes} bytes).")
    return load_tabular_bytes(
        b"".join(chunks),
        target.name,
        max_bytes=eff_max_bytes,
        max_rows=max_rows,
        max_cols=max_cols,
        max_sheets=max_sheets,
        max_uncompressed_bytes=max_uncompressed_bytes,
        max_tables=max_tables,
    )
