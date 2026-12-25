"""Unit tests for Tier 0 Schema-Only column aliasing (`alias_columns`) and local SQL restoration."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core import (  # noqa: E402
    ContractValidationError,
    SchemaLeakError,
    execute_restricted_sqlite,
    extract_sanitized_schema,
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


if __name__ == "__main__":
    unittest.main()
