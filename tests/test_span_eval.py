#!/usr/bin/env python3
"""Unit tests and fast CI gate for strict span-level pseudonymization evaluation."""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway import redactor  # noqa: E402
from gateway.privacy_bench import (  # noqa: E402
    ENTITY_LABELS,
    HARD_FLOOR_LABELS,
    SOFT_NLP_LABELS,
    SPAN_DOMAINS,
    SPAN_EVAL_SCHEMA_VERSION,
    SPAN_GOLD_CORPUS,
    GoldSpan,
    PredictedSpan,
    SpanGoldCase,
    compute_fbeta,
    compute_precision,
    compute_recall,
    evaluate_span_corpus,
    list_span_cases,
    parse_annotated_text,
    render_span_eval_table,
    score_case_spans,
    verify_masked_spans,
)
from gateway.privacy_bench import span_eval as span_eval_cli  # noqa: E402

_RFC2606_EXACT_DOMAINS = frozenset({"example.com", "example.org", "example.net"})
_RFC2606_SUFFIXES = (".example.com", ".example.org", ".example.net", ".example", ".invalid")
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")


def _is_rfc2606_host(host: str) -> bool:
    norm = host.strip().lower().rstrip(".")
    return norm in _RFC2606_EXACT_DOMAINS or norm.endswith(_RFC2606_SUFFIXES)


class TestSpanGoldCorpus(unittest.TestCase):
    def test_corpus_size_domain_and_label_coverage(self) -> None:
        self.assertGreaterEqual(len(SPAN_GOLD_CORPUS), 200)
        ids = [c.case_id for c in SPAN_GOLD_CORPUS]
        self.assertEqual(len(ids), len(set(ids)), "Duplicate case_id in SPAN_GOLD_CORPUS")

        by_domain: dict[str, int] = {}
        by_label: dict[str, int] = {}
        clean_count = 0

        for case in SPAN_GOLD_CORPUS:
            self.assertIn(case.domain, SPAN_DOMAINS)
            by_domain[case.domain] = by_domain.get(case.domain, 0) + 1
            if case.is_clean_negative:
                clean_count += 1
            prev_end = -1
            for sp in case.spans:
                self.assertIn(sp.label, ENTITY_LABELS)
                self.assertGreaterEqual(sp.start, 0)
                self.assertLess(sp.start, sp.end)
                self.assertLessEqual(sp.end, len(case.text))
                self.assertEqual(
                    case.text[sp.start : sp.end],
                    sp.text,
                    f"Offset mismatch in {case.case_id}: {sp}",
                )
                self.assertGreaterEqual(
                    sp.start,
                    prev_end,
                    f"Overlapping/unsorted spans in {case.case_id}: {sp}",
                )
                prev_end = sp.end
                by_label[sp.label] = by_label.get(sp.label, 0) + 1

        self.assertEqual(set(by_domain.keys()), set(SPAN_DOMAINS))
        for dom in SPAN_DOMAINS:
            self.assertGreaterEqual(by_domain[dom], 30, f"Domain {dom} under-represented")

        self.assertEqual(set(by_label.keys()), set(ENTITY_LABELS))
        for lbl in ENTITY_LABELS:
            self.assertGreaterEqual(by_label[lbl], 10, f"Label {lbl} under-represented")

        self.assertGreaterEqual(clean_count, 40, "Need substantial pure-clean negative docs")

    def test_corpus_checksums_and_public_purity(self) -> None:
        all_text = "\n".join(c.text for c in SPAN_GOLD_CORPUS)
        lowered = all_text.lower()
        for path_prefix in ("/" + "users/", "/" + "home/", "c:" + "\\users\\"):
            self.assertNotIn(path_prefix, lowered)

        for domain in _EMAIL_RE.findall(all_text):
            self.assertTrue(
                _is_rfc2606_host(domain),
                f"Non-RFC2606 email domain in span_corpus: {domain!r}",
            )

        for raw_url in _URL_RE.findall(all_text):
            host = urllib.parse.urlsplit(raw_url.rstrip(".,;:!?")).hostname or ""
            if host == "hooks.slack.com":
                # Synthetic Slack webhook pattern test (`T00000000/B00000000/...`)
                self.assertIn("T00000000/B00000000/SYNTHETIC", raw_url)
                continue
            self.assertTrue(
                _is_rfc2606_host(host),
                f"Non-RFC2606 URL host in span_corpus: {host!r} ({raw_url})",
            )

        iban_count = 0
        card_count = 0
        nat_count = 0
        for case in SPAN_GOLD_CORPUS:
            for sp in case.spans:
                if sp.label == "IBAN":
                    iban_count += 1
                    self.assertTrue(
                        redactor.is_valid_iban(sp.text),
                        f"{case.case_id}: invalid synthetic IBAN {sp.text!r}",
                    )
                elif sp.label == "CARD":
                    card_count += 1
                    self.assertTrue(
                        redactor.is_valid_luhn(sp.text),
                        f"{case.case_id}: invalid synthetic CARD {sp.text!r}",
                    )
                elif sp.label == "NATIONAL_ID":
                    nat_count += 1
                    self.assertTrue(
                        redactor.is_valid_bsn(sp.text) or redactor.is_valid_us_ssn(sp.text),
                        f"{case.case_id}: invalid synthetic NATIONAL_ID {sp.text!r}",
                    )

        self.assertGreaterEqual(iban_count, 15)
        self.assertGreaterEqual(card_count, 10)
        self.assertGreaterEqual(nat_count, 15)

    def test_parse_annotated_text_and_filtering_validation(self) -> None:
        text, spans = parse_annotated_text("Hi \u27e6PERSON|Elena Vance\u27e7 at \u27e6EMAIL|e@example.com\u27e7.")
        self.assertEqual(text, "Hi Elena Vance at e@example.com.")
        self.assertEqual(len(spans), 2)
        self.assertEqual((spans[0].start, spans[0].end, spans[0].label), (3, 14, "PERSON"))
        self.assertEqual((spans[1].start, spans[1].end, spans[1].label), (18, 31, "EMAIL"))

        for bad in (
            "Unclosed \u27e6PERSON|Alice",
            "Unmatched closing \u27e7 here",
            "Missing sep \u27e6PERSON\u27e7",
            "Empty val \u27e6PERSON|\u27e7",
            "Nested \u27e6PERSON|\u27e6LOC|X\u27e7\u27e7",
        ):
            with self.assertRaises(ValueError):
                parse_annotated_text(bad)

        fin_only = list_span_cases(domains=["financial_ids"])
        self.assertTrue(all(c.domain == "financial_ids" for c in fin_only))
        self.assertGreaterEqual(len(fin_only), 30)

        with self.assertRaises(ValueError):
            list_span_cases(domains=["not_a_domain"])
        with self.assertRaises(ValueError):
            list_span_cases(case_ids=["does_not_exist"])


class TestSpanEvaluatorMath(unittest.TestCase):
    def test_fbeta_precision_recall_edge_cases_when_tp_zero(self) -> None:
        # TP=0 edge cases must never divide by zero and must return 0.0
        for tp, fp, fn in ((0, 0, 0), (0, 5, 0), (0, 0, 5), (0, 3, 4)):
            p = compute_precision(tp, fp)
            r = compute_recall(tp, fn)
            self.assertEqual(p, 0.0)
            self.assertEqual(r, 0.0)
            self.assertEqual(compute_fbeta(p, r, beta=1.0), 0.0)
            self.assertEqual(compute_fbeta(p, r, beta=2.0), 0.0)

        # F2 weights recall 2x as heavily as precision: 5 * P * R / (4 * P + R)
        self.assertAlmostEqual(compute_fbeta(1.0, 0.5, beta=1.0), 2.0 / 3.0, places=9)
        self.assertAlmostEqual(compute_fbeta(1.0, 0.5, beta=2.0), 5.0 / 9.0, places=9)
        self.assertAlmostEqual(compute_fbeta(0.5, 1.0, beta=1.0), 2.0 / 3.0, places=9)
        self.assertAlmostEqual(compute_fbeta(0.5, 1.0, beta=2.0), 5.0 / 6.0, places=9)

        with self.assertRaises(ValueError):
            compute_fbeta(0.8, 0.8, beta=0.0)

    def test_exact_match_tp_partial_overlap_fn_plus_fp_and_label_mismatch_confusion(self) -> None:
        text = "Contact Elena Vance at Acme Parcel BV with DB_PASSWORD=myPass(word)123."
        case = SpanGoldCase(
            case_id="unit_01",
            domain="adversarial",
            language="en",
            text=text,
            spans=(
                GoldSpan(8, 19, "PERSON", "Elena Vance"),
                GoldSpan(23, 37, "ORG", "Acme Parcel BV"),
                GoldSpan(55, 70, "SECRET", "myPass(word)123"),
            ),
        )

        # 1) Exact match for PERSON -> TP
        # 2) Exact boundary, wrong label for ORG (predicted LOC) -> 1 FN (ORG) + 1 FP (LOC) + confusion
        # 3) Partial overlap for SECRET (only 'myPass(word' masked) -> 1 FN (SECRET) + 1 FP (SECRET), NEVER partial credit!
        # 4) Extra spurious FP (PHONE at 'Contact') -> 1 FP (PHONE)
        preds = (
            PredictedSpan(0, 7, "PHONE", "Contact", masked_verified=True),
            PredictedSpan(8, 19, "PERSON", "Elena Vance", masked_verified=True),
            PredictedSpan(23, 37, "LOC", "Acme Parcel BV", masked_verified=True),
            PredictedSpan(55, 66, "SECRET", "myPass(word", masked_verified=True),
        )

        counts, confusion, diags, unmasked_cnt = score_case_spans(case, preds)
        self.assertEqual(unmasked_cnt, 0)

        # PERSON: exact TP
        self.assertEqual(counts["PERSON"]["tp"], 1)
        self.assertEqual(counts["PERSON"]["fp"], 0)
        self.assertEqual(counts["PERSON"]["fn"], 0)
        self.assertEqual(confusion["PERSON"], {"PERSON": 1})

        # ORG -> predicted LOC: 1 FN on ORG, 1 FP on LOC, recorded in confusion matrix
        self.assertEqual(counts["ORG"]["tp"], 0)
        self.assertEqual(counts["ORG"]["fn"], 1)
        self.assertEqual(counts["ORG"]["label_mismatches"], 1)
        self.assertEqual(counts["LOC"]["fp"], 1)
        self.assertEqual(confusion["ORG"], {"LOC": 1})

        # SECRET partial overlap: strictly 1 FN + 1 FP, 0 TP, partial_overlaps=1
        self.assertEqual(counts["SECRET"]["tp"], 0)
        self.assertEqual(counts["SECRET"]["fn"], 1)
        self.assertEqual(counts["SECRET"]["fp"], 1)
        self.assertEqual(counts["SECRET"]["partial_overlaps"], 1)
        self.assertEqual(confusion["SECRET"], {"PARTIAL": 1})

        # Spurious FP on PHONE
        self.assertEqual(counts["PHONE"]["fp"], 1)
        self.assertTrue(any(d.kind == "LABEL_MISMATCH" for d in diags))
        self.assertTrue(any(d.kind == "PARTIAL" for d in diags))

    def test_verify_masked_spans_rejects_detected_but_unmasked_spans(self) -> None:
        text = "Hi Elena Vance, DB_PASSWORD=SynthSecret99."
        raw_spans = (
            PredictedSpan(3, 14, "PERSON", "Elena Vance"),
            PredictedSpan(28, 41, "SECRET", "SynthSecret99"),
        )

        # Valid masking: both removed/replaced
        good_masked = "Hi <<PERSON_a1b2c3_1>>, DB_PASSWORD=[SECRET_REDACTED]."
        verified_good = verify_masked_spans(text, good_masked, raw_spans)
        self.assertTrue(all(sp.masked_verified for sp in verified_good))

        # Multi-word replacement with spaces: still aligns and verifies cleanly
        spaced_masked = "Hi [REDACTED PERSON], DB_PASSWORD=[SECRET_REDACTED]."
        verified_spaced = verify_masked_spans(text, spaced_masked, raw_spans)
        self.assertTrue(all(sp.masked_verified for sp in verified_spaced))

        # Broken masker: returns spans in metadata but leaves SECRET raw in output!
        broken_masked = "Hi <<PERSON_a1b2c3_1>>, DB_PASSWORD=SynthSecret99."
        verified_broken = verify_masked_spans(text, broken_masked, raw_spans)
        self.assertTrue(verified_broken[0].masked_verified)
        self.assertFalse(verified_broken[1].masked_verified)

        # Scoring must NEVER grant TP to an unmasked span!
        case = SpanGoldCase(
            case_id="unit_unmasked",
            domain="code_config",
            language="code",
            text=text,
            spans=(
                GoldSpan(3, 14, "PERSON", "Elena Vance"),
                GoldSpan(28, 41, "SECRET", "SynthSecret99"),
            ),
        )
        counts, confusion, _, unmasked_cnt = score_case_spans(case, verified_broken)
        self.assertEqual(unmasked_cnt, 1)
        self.assertEqual(counts["PERSON"]["tp"], 1)
        self.assertEqual(counts["SECRET"]["tp"], 0)
        self.assertEqual(counts["SECRET"]["fn"], 1)
        self.assertEqual(confusion["SECRET"], {"MISSED": 1})

    def test_verify_masked_spans_catches_multiword_sep_and_adjacent_unmasked_spans(self) -> None:
        # P1 #1 regression 1: multi-word span containing interstitial sep (" ")
        text_mw = "Hi Elena Vance Acme."
        spans_mw = (
            PredictedSpan(3, 14, "PERSON", "Elena Vance"),
            PredictedSpan(15, 19, "ORG", "Acme"),
        )
        masked_mw = "Hi Elena Vance <<ORG_1>>."
        verified_mw = verify_masked_spans(text_mw, masked_mw, spans_mw)
        self.assertFalse(verified_mw[0].masked_verified)
        self.assertTrue(verified_mw[1].masked_verified)

        case_mw = SpanGoldCase(
            case_id="unit_mw_unmasked",
            domain="en_prose",
            language="en",
            text=text_mw,
            spans=(
                GoldSpan(3, 14, "PERSON", "Elena Vance"),
                GoldSpan(15, 19, "ORG", "Acme"),
            ),
        )
        counts_mw, _, _, unmasked_mw = score_case_spans(case_mw, verified_mw)
        self.assertEqual(unmasked_mw, 1)
        self.assertEqual(counts_mw["PERSON"]["tp"], 0)
        self.assertEqual(counts_mw["PERSON"]["fn"], 1)
        self.assertEqual(counts_mw["ORG"]["tp"], 1)

        # P1 #1 regression 2: adjacent spans with empty interstitial (sep == "")
        text_adj = "fooBAR"
        spans_adj = (
            PredictedSpan(0, 3, "PERSON", "foo"),
            PredictedSpan(3, 6, "ORG", "BAR"),
        )
        verified_adj_left = verify_masked_spans(text_adj, "foo<<ORG_1>>", spans_adj)
        self.assertFalse(verified_adj_left[0].masked_verified)
        self.assertTrue(verified_adj_left[1].masked_verified)

        verified_adj_right = verify_masked_spans(text_adj, "<<PERSON_1>>BAR", spans_adj)
        self.assertTrue(verified_adj_right[0].masked_verified)
        self.assertFalse(verified_adj_right[1].masked_verified)

        verified_adj_deleted = verify_masked_spans(text_adj, "foo", spans_adj)
        self.assertFalse(verified_adj_deleted[0].masked_verified)

        # Middle multi-word span left unmasked between two masked spans
        text_mid = "Hi Alice, Elena Vance, Acme."
        spans_mid = (
            PredictedSpan(3, 8, "PERSON", "Alice"),
            PredictedSpan(10, 21, "PERSON", "Elena Vance"),
            PredictedSpan(23, 27, "ORG", "Acme"),
        )
        verified_mid = verify_masked_spans(
            text_mid, "Hi <<P1>>, Elena Vance, <<O1>>.", spans_mid
        )
        self.assertTrue(verified_mid[0].masked_verified)
        self.assertFalse(verified_mid[1].masked_verified)
        self.assertTrue(verified_mid[2].masked_verified)

    def test_unknown_predicted_label_counted_as_fp_with_strict_conservation(self) -> None:
        from types import SimpleNamespace
        from gateway.core import airlock as core_airlock

        text = "Hi Elena Vance at Acme Corp."
        case = SpanGoldCase(
            case_id="unit_unknown_label",
            domain="en_prose",
            language="en",
            text=text,
            spans=(
                GoldSpan(3, 14, "PERSON", "Elena Vance"),
                GoldSpan(18, 27, "ORG", "Acme Corp"),
            ),
        )
        preds = (
            PredictedSpan(0, 2, "CUSTOM_PREFIX", "Hi", masked_verified=True),
            PredictedSpan(3, 14, "PERSON", "Elena Vance", masked_verified=True),
            PredictedSpan(18, 27, "CUSTOM_ORG", "Acme Corp", masked_verified=True),
        )
        counts, confusion, diags, unmasked_cnt = score_case_spans(case, preds)
        total_tp = sum(v["tp"] for v in counts.values())
        total_fp = sum(v["fp"] for v in counts.values())
        self.assertEqual(total_tp + total_fp + unmasked_cnt, len(preds))
        self.assertEqual(counts["CUSTOM_PREFIX"]["fp"], 1)
        self.assertEqual(counts["CUSTOM_ORG"]["fp"], 1)
        self.assertEqual(counts["ORG"]["fn"], 1)
        self.assertEqual(confusion["ORG"], {"CUSTOM_ORG": 1})
        self.assertTrue(any(d.kind == "FP" and d.label == "CUSTOM_PREFIX" for d in diags))

        # Also verify end-to-end aggregation through evaluate_span_corpus
        fake_res = SimpleNamespace(
            masked_text="<<CUSTOM_1>> <<PERSON_1>> at Acme Corp.",
            spans=(
                PredictedSpan(0, 2, "CUSTOM_PREFIX", "Hi", source="custom"),
                PredictedSpan(3, 14, "PERSON", "Elena Vance", source="custom"),
            ),
        )
        with mock.patch.object(core_airlock.AirlockSession, "mask", return_value=fake_res):
            report = evaluate_span_corpus(cases=[case])

        self.assertEqual(report.per_class["CUSTOM_PREFIX"].fp, 1)
        self.assertEqual(report.overall.tp, 1)
        self.assertEqual(report.overall.fp, 1)
        self.assertEqual(report.per_domain["en_prose"].fp, 1)
        c_res = report.case_results[0]
        self.assertEqual(c_res.tp + c_res.fp + c_res.unmasked_pred_count, c_res.pred_count)

    def test_airlock_security_error_fails_closed_on_positive_and_counts_fp_on_clean_negative(
        self,
    ) -> None:
        from gateway.core import airlock as core_airlock

        pos_case = SpanGoldCase(
            case_id="pos_leak_blocked",
            domain="code_config",
            language="code",
            text="Hi Elena Vance, DB_PASSWORD=SynthSecret99.",
            spans=(
                GoldSpan(3, 14, "PERSON", "Elena Vance"),
                GoldSpan(28, 41, "SECRET", "SynthSecret99"),
            ),
        )
        neg_case = SpanGoldCase(
            case_id="neg_leak_blocked",
            domain="code_config",
            language="code",
            text='db_password = os.environ.get("DB_PASSWORD")',
            spans=(),
        )

        with mock.patch.object(
            core_airlock.AirlockSession,
            "mask",
            side_effect=core_airlock.AirlockSecurityError("outbound leak check failed"),
        ) as mock_mask:
            report = evaluate_span_corpus(cases=[pos_case, neg_case])

        # Must never re-run mask() with strict_outbound_leak_check=False for credit
        self.assertEqual(mock_mask.call_count, 2)
        self.assertEqual(
            report.leak_guard_blocked_cases,
            ("pos_leak_blocked", "neg_leak_blocked"),
        )

        # Positive case: fails closed with TP=0, all gold spans counted as FN
        pos_res = report.case_results[0]
        self.assertTrue(pos_res.leak_guard_blocked)
        self.assertEqual(pos_res.pred_count, 0)
        self.assertEqual(pos_res.tp, 0)
        self.assertEqual(pos_res.fp, 0)
        self.assertEqual(pos_res.fn, 2)

        # Clean negative case: counted as FP under LEAK_GUARD (never hidden as FP=0)
        neg_res = report.case_results[1]
        self.assertTrue(neg_res.leak_guard_blocked)
        self.assertEqual(neg_res.pred_count, 1)
        self.assertEqual(neg_res.tp, 0)
        self.assertEqual(neg_res.fp, 1)
        self.assertEqual(neg_res.fn, 0)
        self.assertEqual(neg_res.tp + neg_res.fp + neg_res.unmasked_pred_count, neg_res.pred_count)

        # Aggregate report totals reflect both fail-closed FN and clean-negative FP
        self.assertEqual(report.overall.tp, 0)
        self.assertEqual(report.overall.fn, 2)
        self.assertEqual(report.overall.fp, 1)
        self.assertEqual(report.overall.recall, 0.0)
        self.assertEqual(report.overall.f2, 0.0)
        self.assertEqual(report.clean_case_count, 1)
        self.assertEqual(report.clean_case_fp_count, 1)
        self.assertEqual(report.per_domain["code_config"].fp, 1)
        self.assertEqual(report.per_domain["code_config"].clean_case_fp_count, 1)
        self.assertEqual(report.per_class["LEAK_GUARD"].fp, 1)
        self.assertTrue(
            any(
                d.kind == "FP" and d.label == "LEAK_GUARD" and d.case_id == "neg_leak_blocked"
                for d in report.top_fp_diagnostics
            )
        )


class TestFullSpanBenchmarkCIGate(unittest.TestCase):
    def test_full_corpus_benchmark_speed_conservation_and_honest_floors(self) -> None:
        report = evaluate_span_corpus()
        self.assertEqual(report.schema_version, SPAN_EVAL_SCHEMA_VERSION)
        self.assertGreaterEqual(report.case_count, 200)
        self.assertEqual(set(report.domains), set(SPAN_DOMAINS))

        # Fast CI gate requirement: < 2 seconds
        self.assertLess(
            report.latency.total_runtime_ms,
            2000.0,
            f"Benchmark took {report.latency.total_runtime_ms:.1f} ms (>= 2000 ms)",
        )

        # Conservation laws: every gold span and every predicted span accounted for exactly once
        for lbl in ENTITY_LABELS:
            m = report.per_class[lbl]
            self.assertEqual(m.tp + m.fn, m.support)
            if m.support > 0:
                self.assertEqual(sum(report.confusion_matrix[lbl].values()), m.support)
        for c_res in report.case_results:
            self.assertEqual(c_res.tp + c_res.fn, c_res.gold_count)
            self.assertEqual(c_res.tp + c_res.fp + c_res.unmasked_pred_count, c_res.pred_count)
        self.assertEqual(report.overall.fp, sum(r.fp for r in report.case_results))
        self.assertEqual(report.overall.fp, sum(d.fp for d in report.per_domain.values()))

        # Hard-Floor Recall >= 0.995, Hard-Floor Precision >= 0.99, and 0 LEAK_GUARD blocks (Phase 2 gate)
        for lbl in HARD_FLOOR_LABELS:
            self.assertGreaterEqual(
                report.per_class[lbl].recall,
                0.995,
                f"{lbl} recall dropped below 0.995: {report.per_class[lbl]}",
            )

        self.assertGreaterEqual(
            report.hard_floor.precision,
            0.99,
            f"Hard-Floor Precision {report.hard_floor.precision:.4f} < 0.99",
        )
        self.assertGreaterEqual(
            report.hard_floor.recall,
            0.995,
            f"Hard-Floor Recall {report.hard_floor.recall:.4f} < 0.995",
        )
        self.assertEqual(
            len(report.leak_guard_blocked_cases),
            0,
            f"Unexpected strict_outbound_leak_check blocks: {report.leak_guard_blocked_cases}",
        )

        # Honest measured floors for Soft NLP micro F2 and overall micro F2
        self.assertGreaterEqual(
            report.soft_nlp.f2,
            0.92,
            f"Soft NLP micro F2 regressed below 0.92: {report.soft_nlp.f2:.4f}",
        )
        self.assertGreaterEqual(
            report.overall.f2,
            0.95,
            f"Overall micro F2 regressed below 0.95: {report.overall.f2:.4f}",
        )

        # Clinical numeric guard and clean negative docs: zero false positives
        self.assertEqual(report.per_domain["clinical_medical"].clean_case_fp_count, 0)
        self.assertEqual(report.clean_case_fp_count, 0)

        table = render_span_eval_table(report)
        self.assertIn("HARD FLOOR (micro)", table)
        self.assertIn("SOFT NLP (micro)", table)
        self.assertIn("OVERALL (micro)", table)
        self.assertIn("Confusion Highlights", table)

    def test_cli_span_eval_json_pass_fail_and_subprocess_entrypoint(self) -> None:
        # 1. Domain with 100% hard-floor recall passes default 0.995 gate with exit code 0
        with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            rc = span_eval_cli.main(["--domain", "financial_ids", "--json"])
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["schema_version"], SPAN_EVAL_SCHEMA_VERSION)
        self.assertTrue(payload["gate"]["passed"])
        self.assertEqual(payload["gate"]["leak_guard_blocked_count"], 0)
        self.assertEqual(payload["hard_floor"]["recall"], 1.0)

        # 2. Full corpus passes the strict default Phase 2 gate (--min-hard-recall 0.995, 0 leak_guard blocks)
        with mock.patch("sys.stdout", new_callable=io.StringIO) as out2:
            rc2 = span_eval_cli.main(["--json"])
        self.assertEqual(rc2, 0)
        payload2 = json.loads(out2.getvalue())
        self.assertTrue(payload2["gate"]["passed"])
        self.assertGreaterEqual(payload2["hard_floor"]["recall"], 0.995)
        self.assertGreaterEqual(payload2["hard_floor"]["precision"], 0.99)
        self.assertEqual(payload2["gate"]["leak_guard_blocked_count"], 0)
        self.assertEqual(payload2["leak_guard_blocked_cases"], [])
        self.assertGreaterEqual(payload2["case_count"], 200)

        # 3. Impossible threshold (--min-f2 1.01) MUST exit non-zero
        with (
            mock.patch("sys.stdout", new_callable=io.StringIO) as out3,
            mock.patch("sys.stderr", new_callable=io.StringIO) as err3,
        ):
            rc3 = span_eval_cli.main(["--json", "--min-f2", "1.01"])
        self.assertNotEqual(rc3, 0)
        self.assertIn("GATE FAILED", err3.getvalue())
        payload3 = json.loads(out3.getvalue())
        self.assertFalse(payload3["gate"]["passed"])

        # 4. Invalid domain exits 2
        with mock.patch("sys.stderr", new_callable=io.StringIO) as err4:
            rc4 = span_eval_cli.main(["--domain", "unknown_xyz"])
        self.assertEqual(rc4, 2)
        self.assertIn("error:", err4.getvalue())

        # 5. Subprocess invocation via `python3 -m gateway.privacy_bench.span_eval`
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "gateway.privacy_bench.span_eval",
                "--domain",
                "financial_ids",
                "--json",
            ],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stderr: {proc.stderr}")
        sub_payload = json.loads(proc.stdout)
        self.assertEqual(sub_payload["schema_version"], SPAN_EVAL_SCHEMA_VERSION)
        self.assertTrue(sub_payload["gate"]["passed"])

        # 6. CLI parser help documents --min-hard-recall and --min-f2 gates
        help_text = span_eval_cli.build_span_eval_parser().format_help()
        self.assertIn("--min-hard-recall", help_text)
        self.assertIn("--min-f2", help_text)

    def test_subprocess_w_error_zero_runtime_warning_and_clean_stderr(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                "-W",
                "error",
                "-m",
                "gateway.privacy_bench.span_eval",
                "--domain",
                "financial_ids",
                "--json",
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stderr: {proc.stderr}")
        self.assertEqual(proc.stderr, "")
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["schema_version"], SPAN_EVAL_SCHEMA_VERSION)
        self.assertTrue(payload["gate"]["passed"])

    def test_cli_gate_fails_when_leak_guard_blocked_cases_non_empty(self) -> None:
        from gateway.core import airlock as core_airlock

        neg_case = SpanGoldCase(
            case_id="cli_leak_blocked_neg",
            domain="code_config",
            language="code",
            text='db_password = os.environ.get("DB_PASSWORD")',
            spans=(),
        )
        with mock.patch.object(
            core_airlock.AirlockSession,
            "mask",
            side_effect=core_airlock.AirlockSecurityError("synthetic outbound leak block"),
        ):
            blocked_report = evaluate_span_corpus(cases=[neg_case])

        self.assertEqual(blocked_report.leak_guard_blocked_cases, ("cli_leak_blocked_neg",))

        with (
            mock.patch.object(span_eval_cli, "evaluate_span_corpus", return_value=blocked_report),
            mock.patch("sys.stdout", new_callable=io.StringIO) as out,
            mock.patch("sys.stderr", new_callable=io.StringIO) as err,
        ):
            rc = span_eval_cli.main(["--json", "--min-hard-recall", "0.0", "--min-f2", "0.0"])

        self.assertEqual(rc, 1)
        self.assertIn("GATE FAILED:", err.getvalue())
        self.assertIn("leak_guard_blocked_cases", err.getvalue())
        payload = json.loads(out.getvalue())
        self.assertFalse(payload["gate"]["passed"])
        self.assertEqual(payload["gate"]["leak_guard_blocked_count"], 1)
        self.assertTrue(
            any("leak_guard_blocked_cases" in msg for msg in payload["gate"]["failures"])
        )


if __name__ == "__main__":
    unittest.main()
