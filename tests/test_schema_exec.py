"""Unit tests for Tier 0 Schema-Only column aliasing (`alias_columns`) and local SQL restoration."""

from __future__ import annotations

import io
import json
import os
import sqlite3
import stat
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core import (  # noqa: E402
    ContractValidationError,
    SchemaLeakError,
    execute_restricted_sqlite,
    extract_sanitized_schema,
    load_tabular_bytes,
    load_tabular_file,
)


class SchemaExecColumnAliasingTests(unittest.TestCase):
    """Verify default `alias_columns=True`, opt-out `alias_columns=False`, and local column restore."""

    def test_default_alias_columns_hides_revealing_columns_and_restores_locally(self) -> None:
        tables = {
            "clinical_payroll": [
                {"diagnosis_code": "E11", "salary_eur": 82000.0, "client_name": "Clara Vance"},
                {"diagnosis_code": "E11", "salary_eur": 90000.0, "client_name": "Jonas Mercer"},
                {"diagnosis_code": "I10", "salary_eur": 74000.0, "client_name": "Nora Lindqvist"},
            ]
        }
        sanitized = extract_sanitized_schema(
            tables,
            "Group clinical_payroll by diagnosis_code and compute average salary_eur",
        )
        self.assertTrue(sanitized.alias_columns)

        # Outbound prompt dicts (`to_prompt_dict()` & `outbound_payload()`) never contain revealing column names or local maps.
        prompt_dict = sanitized.to_prompt_dict()
        self.assertEqual(prompt_dict, sanitized.outbound_payload())
        prompt_json = json.dumps(prompt_dict)
        for sensitive_col in ("diagnosis_code", "salary_eur", "client_name", "clinical_payroll"):
            self.assertNotIn(sensitive_col, prompt_json)
        self.assertNotIn("column_alias_map", prompt_dict)
        self.assertNotIn("column_aliases", prompt_dict)
        self.assertNotIn("table_alias_map", prompt_dict)

        # Deterministic aliases col_1, col_2, col_3 appear in outbound schema and dummy rows.
        tbl = sanitized.tables[0]
        self.assertEqual(tbl.alias, "table_1")
        self.assertEqual([c.alias for c in tbl.columns], ["col_1", "col_2", "col_3"])
        for dummy in tbl.dummy_rows:
            self.assertEqual(list(dummy.keys()), ["col_1", "col_2", "col_3"])

        # Local-only reverse mapping retains original names.
        self.assertEqual(
            sanitized.column_aliases,
            {
                "table_1": {
                    "col_1": "diagnosis_code",
                    "col_2": "salary_eur",
                    "col_3": "client_name",
                }
            },
        )

        # Execute cloud-generated SQL referencing table_1 and col_1/col_2 via `schema=sanitized`.
        res_schema = execute_restricted_sqlite(
            tables,
            "SELECT col_1, AVG(col_2) AS avg_comp, COUNT(*) AS n FROM table_1 GROUP BY col_1 ORDER BY col_1",
            schema=sanitized,
        )
        self.assertTrue(res_schema.local_only)
        self.assertEqual(res_schema.columns, ("diagnosis_code", "avg_comp", "n"))
        self.assertEqual(res_schema.row_count, 2)
        self.assertEqual(res_schema.rows[0], {"diagnosis_code": "E11", "avg_comp": 86000.0, "n": 2})
        self.assertEqual(res_schema.rows[1], {"diagnosis_code": "I10", "avg_comp": 74000.0, "n": 1})

        # Unaliased SQL expressions like SUM(col_2) also restore readable original column names.
        res_expr = execute_restricted_sqlite(
            tables,
            "SELECT col_1, SUM(col_2) FROM table_1 GROUP BY col_1 ORDER BY col_1",
            schema=sanitized,
        )
        self.assertEqual(res_expr.columns, ("diagnosis_code", "SUM(salary_eur)"))
        self.assertEqual(res_expr.rows[0]["diagnosis_code"], "E11")
        self.assertAlmostEqual(res_expr.rows[0]["SUM(salary_eur)"], 172000.0)

        # Direct `column_aliases` dict keyed by raw table name also works without `schema`.
        res_map = execute_restricted_sqlite(
            tables,
            "SELECT col_1, col_2 FROM clinical_payroll ORDER BY col_2 DESC",
            column_aliases={
                "clinical_payroll": {
                    "col_1": "diagnosis_code",
                    "col_2": "salary_eur",
                    "col_3": "client_name",
                }
            },
        )
        self.assertEqual(res_map.columns, ("diagnosis_code", "salary_eur"))
        self.assertEqual(res_map.rows[0], {"diagnosis_code": "E11", "salary_eur": 90000.0})

        # Passing `column_aliases=sanitized.column_aliases` with raw `tables` and SQL over `table_1` works cleanly.
        res_alias_map = execute_restricted_sqlite(
            tables,
            "SELECT col_1, col_3 FROM table_1 ORDER BY col_2 ASC LIMIT 1",
            column_aliases=sanitized.column_aliases,
        )
        self.assertEqual(res_alias_map.columns, ("diagnosis_code", "client_name"))
        self.assertEqual(res_alias_map.rows[0], {"diagnosis_code": "I10", "client_name": "Nora Lindqvist"})

    def test_alias_columns_false_opt_out_preserves_original_column_names(self) -> None:
        tables = {
            "expenses": [
                {"category": "Travel", "amount_eur": 120.5},
                {"category": "Meals", "amount_eur": 45.0},
            ]
        }
        sanitized = extract_sanitized_schema(
            tables,
            "Sum amount_eur by category in expenses",
            alias_columns=False,
        )
        self.assertFalse(sanitized.alias_columns)
        prompt_dict = sanitized.to_prompt_dict()
        tbl = sanitized.tables[0]
        self.assertEqual(tbl.alias, "table_1")
        self.assertEqual([c.alias for c in tbl.columns], ["category", "amount_eur"])
        for dummy in tbl.dummy_rows:
            self.assertEqual(list(dummy.keys()), ["category", "amount_eur"])

        # Raw table name and real cell values are STILL scrubbed out of outbound payload!
        prompt_json = json.dumps(prompt_dict)
        self.assertNotIn("expenses", prompt_json)
        self.assertNotIn("Travel", prompt_json)
        self.assertNotIn("120.5", prompt_json)

        # Executing SQL over original column names works seamlessly with `schema=sanitized`.
        res = execute_restricted_sqlite(
            tables,
            "SELECT category, SUM(amount_eur) AS total FROM table_1 GROUP BY category ORDER BY category",
            schema=sanitized,
        )
        self.assertEqual(res.columns, ("category", "total"))
        self.assertEqual(res.rows[0], {"category": "Meals", "total": 45.0})
        self.assertEqual(res.rows[1], {"category": "Travel", "total": 120.5})

    def test_alias_columns_validation_and_leak_guard_still_blocks_pii_column_names(self) -> None:
        tables = {"records": [{"category": "alpha", "amount": 10}]}
        with self.assertRaises(ContractValidationError):
            extract_sanitized_schema(tables, "Sum amount", alias_columns="yes")  # type: ignore[arg-type]

        # Even when alias_columns=False, secrets/emails inside column names still fail closed.
        bad_tables = {"records": [{"alice@northstar.example": 10}]}
        with self.assertRaises(SchemaLeakError):
            extract_sanitized_schema(bad_tables, "Count rows", alias_columns=False)

        # Backward compatibility when neither `column_aliases` nor `schema` is provided.
        res_plain = execute_restricted_sqlite(tables, "SELECT category, amount FROM records")
        self.assertEqual(res_plain.columns, ("category", "amount"))
        self.assertEqual(res_plain.rows, ({"category": "alpha", "amount": 10},))

    def test_alias_collision_single_pass_case_insensitive_and_join_dedup(self) -> None:
        # 1. Single-pass regex alternation prevents literal `col_1` / `table_1` double-rewriting.
        colliding_tables = {
            "payroll_data": [
                {"salary_eur": 80000, "col_1": "alpha"},
                {"salary_eur": 90000, "col_1": "beta"},
            ],
            "table_1": [
                {"dept_name": "Ops", "col_1": "alpha"},
            ],
        }
        sanitized = extract_sanitized_schema(
            colliding_tables,
            "Join payroll_data and table_1 on col_1 and sum salary_eur",
        )
        # `payroll_data -> table_1` must NOT be rewritten again into `table_2`;
        # `salary_eur -> col_1` must NOT be rewritten again into `col_2`!
        self.assertEqual(
            sanitized.sanitized_task,
            "Join table_1 and table_2 on col_2 and sum col_1",
        )

        # 2. Case-insensitive mapped_aliases / mapped_origs prevents SQLite duplicate column crash.
        case_tables = {"t": [{"Salary": 100, "COL_1": "abc"}, {"Salary": 200, "COL_1": "def"}]}
        res_partial = execute_restricted_sqlite(
            case_tables,
            "SELECT col_1 FROM t ORDER BY col_1 DESC",
            column_aliases={"t": {"col_1": "Salary"}},
        )
        self.assertEqual(res_partial.columns, ("Salary",))
        self.assertEqual(res_partial.rows, ({"Salary": 200}, {"Salary": 100}))

        case_schema = extract_sanitized_schema(case_tables, "Read Salary and COL_1 from t")
        res_full = execute_restricted_sqlite(
            case_tables,
            "SELECT col_1, col_2 FROM table_1 ORDER BY col_1 ASC",
            schema=case_schema,
        )
        self.assertEqual(res_full.columns, ("Salary", "COL_1"))
        self.assertEqual(res_full.rows[0], {"Salary": 100, "COL_1": "abc"})

        # 3. Multi-table JOIN returning two ambiguous `col_1` columns MUST deduplicate output columns.
        join_tables = {
            "employees": [{"emp_id": 1, "dept_code": "A"}],
            "departments": [{"dept_id": 1, "label": "Eng"}],
        }
        join_schema = extract_sanitized_schema(
            join_tables,
            "Join employees and departments by id",
        )
        res_join = execute_restricted_sqlite(
            join_tables,
            "SELECT table_1.col_1, table_2.col_1 FROM table_1 JOIN table_2 ON table_1.col_1 = table_2.col_1",
            schema=join_schema,
        )
        self.assertEqual(res_join.columns, ("col_1", "col_1_2"))
        self.assertEqual(res_join.rows, ({"col_1": 1, "col_1_2": 1},))


def _make_ods(tables_xml: str, *, doctype: str = "") -> bytes:
    content = (
        f'<?xml version="1.0" encoding="UTF-8"?>{doctype}'
        '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"'
        ' xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0"'
        ' xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
        f"<office:body><office:spreadsheet>{tables_xml}</office:spreadsheet></office:body>"
        "</office:document-content>"
    ).encode("utf-8")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("content.xml", content)
    return buf.getvalue()


def _make_sqlite_bytes(setup_sql: str) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "sample.sqlite"
        conn = sqlite3.connect(str(db_path))
        try:
            conn.executescript(setup_sql)
            conn.commit()
        finally:
            conn.close()
        return db_path.read_bytes()


class SchemaExecOdsAndSqliteTests(unittest.TestCase):
    """Verify `.ods`, `.tsv`, and read-only `.sqlite`/`.db` loading & security guards."""

    def test_ods_multi_sheet_repeated_cells_and_sql_execution(self) -> None:
        ods_bytes = _make_ods(
            '<table:table table:name="Sales">'
            "<table:table-row>"
            '<table:table-cell office:value-type="string"><text:p>region</text:p></table:table-cell>'
            '<table:table-cell office:value-type="string"><text:p>revenue</text:p></table:table-cell>'
            '<table:table-cell office:value-type="string"><text:p>active</text:p></table:table-cell>'
            '<table:table-cell table:number-columns-repeated="1024"/>'
            "</table:table-row>"
            '<table:table-row table:number-rows-repeated="2">'
            '<table:table-cell office:value-type="string"><text:p>North</text:p></table:table-cell>'
            '<table:table-cell office:value-type="currency" office:value="150.5"><text:p>150.50</text:p></table:table-cell>'
            '<table:table-cell office:value-type="boolean" office:boolean-value="true"><text:p>TRUE</text:p></table:table-cell>'
            "</table:table-row>"
            '<table:table-row table:number-rows-repeated="1048500"><table:table-cell/></table:table-row>'
            "</table:table>"
            '<table:table table:name="Targets">'
            "<table:table-row>"
            '<table:table-cell office:value-type="string"><text:p>quarter</text:p></table:table-cell>'
            '<table:table-cell office:value-type="string"><text:p>goal</text:p></table:table-cell>'
            "</table:table-row>"
            "<table:table-row>"
            '<table:table-cell office:value-type="string"><text:p>Q1</text:p></table:table-cell>'
            '<table:table-cell office:value-type="float" office:value="500"><text:p>500</text:p></table:table-cell>'
            "</table:table-row>"
            "</table:table>"
        )
        tables = load_tabular_bytes(ods_bytes, "ledger.ods")
        self.assertEqual(sorted(tables.keys()), ["ledger__Sales", "ledger__Targets"])
        self.assertEqual(len(tables["ledger__Sales"]), 2)
        self.assertEqual(tables["ledger__Sales"][0], {"region": "North", "revenue": 150.5, "active": True})

        sanitized = extract_sanitized_schema(tables, "Sum revenue by region")
        res = execute_restricted_sqlite(
            tables,
            "SELECT col_1, SUM(col_2) AS total_rev FROM table_1 GROUP BY col_1",
            schema=sanitized,
        )
        self.assertEqual(res.rows, ({"region": "North", "total_rev": 301.0},))

    def test_ods_security_xxe_zip_bomb_and_repeat_bounds(self) -> None:
        xxe_ods = _make_ods(
            '<table:table table:name="S"><table:table-row><table:table-cell><text:p>a</text:p></table:table-cell></table:table-row></table:table>',
            doctype='<!DOCTYPE doc [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>',
        )
        with self.assertRaises(ContractValidationError):
            load_tabular_bytes(xxe_ods, "evil.ods")

        # Zip bomb compression ratio > 100x
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("content.xml", b"0" * (512 * 1024))
        with self.assertRaises(ContractValidationError):
            load_tabular_bytes(buf.getvalue(), "bomb.ods")

        # Excessive number-columns-repeated on non-empty cell rejected
        wide_ods = _make_ods(
            '<table:table table:name="Wide"><table:table-row>'
            '<table:table-cell table:number-columns-repeated="500" office:value-type="string"><text:p>X</text:p></table:table-cell>'
            "</table:table-row></table:table>"
        )
        with self.assertRaises(ContractValidationError):
            load_tabular_bytes(wide_ods, "wide.ods", max_cols=10)

        # Excessive number-rows-repeated on non-empty row rejected
        tall_ods = _make_ods(
            '<table:table table:name="Tall">'
            '<table:table-row><table:table-cell office:value-type="string"><text:p>col</text:p></table:table-cell></table:table-row>'
            '<table:table-row table:number-rows-repeated="50"><table:table-cell office:value-type="string"><text:p>v</text:p></table:table-cell></table:table-row>'
            "</table:table>"
        )
        with self.assertRaises(ContractValidationError):
            load_tabular_bytes(tall_ods, "tall.ods", max_rows=10)

    def test_sqlite_readonly_loading_bounds_and_symlink_rejection(self) -> None:
        db_bytes = _make_sqlite_bytes(
            """
            CREATE TABLE accounts (id INTEGER, owner TEXT, balance REAL, raw_blob BLOB);
            INSERT INTO accounts VALUES (1, 'Clara Vance', 1200.5, X'CAFEBABE');
            INSERT INTO accounts VALUES (2, 'Jonas Mercer', 800.0, NULL);
            CREATE TABLE regions (code TEXT, label TEXT);
            INSERT INTO regions VALUES ('EU', 'Europe');
            """
        )
        tables = load_tabular_bytes(db_bytes, "finance.sqlite")
        self.assertEqual(sorted(tables.keys()), ["accounts", "regions"])
        self.assertEqual(len(tables["accounts"]), 2)
        self.assertEqual(tables["accounts"][0]["raw_blob"], "<blob:4B>")

        sanitized = extract_sanitized_schema(tables, "Sum balance in accounts")
        self.assertNotIn("Clara Vance", json.dumps(sanitized.to_prompt_dict()))
        res = execute_restricted_sqlite(
            tables,
            "SELECT COUNT(*) AS n, SUM(col_3) AS total_bal FROM table_1",
            schema=sanitized,
        )
        self.assertEqual(res.rows, ({"n": 2, "total_bal": 2000.5},))

        # Magic header validation & row/table bounds
        with self.assertRaises(ContractValidationError):
            load_tabular_bytes(b"NOT_SQLITE_DATA" * 20, "bad.db")
        with self.assertRaises(ContractValidationError):
            load_tabular_bytes(db_bytes, "finance.db", max_tables=1)
        with self.assertRaises(ContractValidationError):
            load_tabular_bytes(db_bytes, "finance.sqlite3", max_rows=1)

        # File loader: O_NOFOLLOW symlink rejection & zero modification to source DB
        with tempfile.TemporaryDirectory() as tmp:
            db_file = Path(tmp) / "ledger.db"
            db_file.write_bytes(db_bytes)
            before_bytes = db_file.read_bytes()
            loaded = load_tabular_file(db_file)
            self.assertEqual(len(loaded["accounts"]), 2)
            self.assertEqual(db_file.read_bytes(), before_bytes)

            link_db = Path(tmp) / "link.db"
            os.symlink(db_file, link_db)
            with self.assertRaises(ContractValidationError):
                load_tabular_file(link_db)

    def test_tsv_loading_supported(self) -> None:
        tsv_bytes = b"region\tamount\nEU\t125\nUS\t275\n"
        tables = load_tabular_bytes(tsv_bytes, "summary.tsv")
        self.assertEqual(tables["summary"], [{"region": "EU", "amount": 125}, {"region": "US", "amount": 275}])

    def test_p1_4_sqlite_generated_virtual_column_bomb_and_virtual_tables_blocked(self) -> None:
        # 1. GENERATED ALWAYS AS (replace(...)) VIRTUAL memory-amplification bomb MUST be blocked fail-closed!
        bomb_db = _make_sqlite_bytes(
            """
            CREATE TABLE bomb (
                a TEXT,
                b TEXT GENERATED ALWAYS AS (replace(a, 'a', 'aaaaaaaaaa')) VIRTUAL,
                c TEXT GENERATED ALWAYS AS (replace(b, 'a', 'aaaaaaaaaa')) VIRTUAL
            );
            INSERT INTO bomb (a) VALUES ('aaaaaaaaaa');
            """
        )
        with self.assertRaises(ContractValidationError):
            load_tabular_bytes(bomb_db, "bomb.sqlite")

        # 2. Virtual tables are excluded upfront in sqlite_master.
        try:
            vtab_only_db = _make_sqlite_bytes(
                "CREATE VIRTUAL TABLE docs_fts USING fts5(body); INSERT INTO docs_fts VALUES ('hello');"
            )
        except sqlite3.OperationalError:
            vtab_only_db = None
        if vtab_only_db is not None:
            with self.assertRaises(ContractValidationError):
                load_tabular_bytes(vtab_only_db, "vtab_only.sqlite")

        # 3. Cumulative cell byte cap enforced during streaming iteration.
        large_text_db = _make_sqlite_bytes(
            """
            CREATE TABLE notes (id INT, body TEXT);
            INSERT INTO notes VALUES (1, '""" + ("X" * 30_000) + """');
            INSERT INTO notes VALUES (2, '""" + ("Y" * 30_000) + """');
            INSERT INTO notes VALUES (3, '""" + ("Z" * 30_000) + """');
            """
        )
        with mock.patch("gateway.core.schema_exec.MAX_SQLITE_TOTAL_CELL_BYTES", 50_000):
            with self.assertRaises(ContractValidationError):
                load_tabular_bytes(large_text_db, "big_cells.sqlite")

    def test_p2_2_load_tabular_file_traversal_sanitized_errors_and_ods_devices(self) -> None:
        # 1. Parent traversal '..' refused fail-closed.
        with self.assertRaises(ContractValidationError):
            load_tabular_file("../outside.csv")

        # 2. Missing file error sanitizes OSError (never leaks full parent temp directory path!).
        with tempfile.TemporaryDirectory(prefix="secret_host_marker_dir_") as tmp:
            missing = Path(tmp) / "missing_report.csv"
            with self.assertRaises(ContractValidationError) as ctx:
                load_tabular_file(missing)
            self.assertNotIn("secret_host_marker_dir_", str(ctx.exception))
            self.assertIn("FileNotFoundError", str(ctx.exception))

            # 3. Symlinked parent directory refused via O_DIRECTORY | O_NOFOLLOW.
            real_sub = Path(tmp) / "real_sub"
            real_sub.mkdir()
            (real_sub / "ok.csv").write_text("a,b\n1,2\n", encoding="utf-8")
            link_sub = Path(tmp) / "link_sub"
            os.symlink(real_sub, link_sub)
            with self.assertRaises(ContractValidationError):
                load_tabular_file(link_sub / "ok.csv")

        # 4. ODS archive with FIFO special device entry rejected.
        fifo_buf = io.BytesIO()
        with zipfile.ZipFile(fifo_buf, "w") as zf:
            zi = zipfile.ZipInfo("content.xml")
            zi.external_attr = (stat.S_IFIFO | 0o600) << 16
            zf.writestr(zi, b"<root/>")
        with self.assertRaises(ContractValidationError):
            load_tabular_bytes(fifo_buf.getvalue(), "fifo.ods")


if __name__ == "__main__":
    unittest.main()
