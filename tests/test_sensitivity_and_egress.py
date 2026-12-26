#!/usr/bin/env python3
"""Unit tests for extracted sensitivity, frontmatter, local egress, hard-redaction, and sandbox contracts."""

from __future__ import annotations

import http.server
import io
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core import (  # noqa: E402
    DEFAULT_MAX_TURNS,
    DEFAULT_MAX_WALL_SECONDS,
    EgressBlockedError,
    ProposedAction,
    SandboxAgentResult,
    SandboxToolStep,
    SandboxWorkspace,
    SensitivityLevel,
    VaultClientError,
    VaultSecurityError,
    _ESCAPED_TOKEN_RE,
    _ShieldTracker,
    _rewrite_source_paths_to_mirror_paths,
    apply_custom_strip_terms,
    classify_text_sensitivity,
    format_limits_summary,
    hard_redact_irreversible,
    load_secret_key,
    normalize_custom_strip_terms,
    parse_frontmatter,
    post_local_json,
    resolve_local_endpoint,
    validate_local_endpoint_url,
    validate_positive_int,
    validate_positive_timeout,
)
from gateway.core.airlock import AirlockSecurityError, AirlockSession, _classify_airlock_security_reason  # noqa: E402
from gateway.core.contracts import ContractValidationError  # noqa: E402
from gateway.core.keystore import KeyStoreError  # noqa: E402
from gateway.core.masked_mirror import (  # noqa: E402
    ProjectMirrorConfig,
    ProjectPseudonymStore,
    classify_note_sensitivity_with_reason,
    sync_project_mirror,
)
from gateway.core.proxy import _group_strict_paths  # noqa: E402
from gateway.core.router import _detect_hard_strict_reason  # noqa: E402


class FrontmatterAndSensitivityTests(unittest.TestCase):
    def test_parse_frontmatter_scalars_lists_and_blocks(self) -> None:
        raw = (
            "---\n"
            'title: "Quarterly Architecture Plan"\n'
            "tags: [work, architecture, 'q4-plan']\n"
            "initiative: Beacon\n"
            "status: active\n"
            "sensitivity: high\n"
            "tldr: >\n"
            "  First summary line\n"
            "  second summary line\n"
            "related-notes:\n"
            "  - [[Note One]]\n"
            "  - [[Note Two]]\n"
            "---\n"
            "# Body\nHello world.\n"
        )
        meta, body = parse_frontmatter(raw)
        self.assertEqual(meta["title"], "Quarterly Architecture Plan")
        self.assertEqual(meta["tags"], ["work", "architecture", "q4-plan"])
        self.assertEqual(meta["initiative"], "Beacon")
        self.assertEqual(meta["status"], "active")
        self.assertEqual(meta["sensitivity"], "high")
        self.assertEqual(meta["tldr"], "First summary line second summary line")
        self.assertEqual(meta["related-notes"], ["[[Note One]]", "[[Note Two]]"])
        self.assertEqual(body, "# Body\nHello world.")

    def test_parse_frontmatter_handles_missing_or_unterminated_header(self) -> None:
        meta1, body1 = parse_frontmatter("Plain body without frontmatter")
        self.assertEqual(meta1["title"], "")
        self.assertEqual(body1, "Plain body without frontmatter")

        unterminated = "---\ntitle: Draft\nno closing fence"
        meta2, body2 = parse_frontmatter(unterminated)
        self.assertEqual(meta2["title"], "")
        self.assertEqual(body2, unterminated)

    def test_classify_text_sensitivity_strict_vs_b2b_calibration(self) -> None:
        # Strict folder always stays STRICT.
        self.assertEqual(
            classify_text_sensitivity("Routine note", rel_path="health/summary.md"),
            SensitivityLevel.STRICT,
        )
        # Hard secrets / IBAN / clinical dosages / personal Dutch health stay STRICT.
        self.assertEqual(
            classify_text_sensitivity("Transfer to NL91ABNA0417164300 today."),
            SensitivityLevel.STRICT,
        )
        self.assertEqual(
            classify_text_sensitivity("My ferritin was 18 ng/ml on the latest blood panel."),
            SensitivityLevel.STRICT,
        )
        self.assertEqual(
            classify_text_sensitivity("Uitslag van mijn bloedonderzoek via de huisarts."),
            SensitivityLevel.STRICT,
        )
        # B2B health-IT governance/architecture doc with >= 2 distinct cues calibrates STRICT -> HIGH.
        b2b_strict_calibrated = (
            "FHIR API governance specification and interoperability architecture for "
            "patient portal integration across healthcare standards."
        )
        self.assertEqual(
            classify_text_sensitivity(b2b_strict_calibrated, rel_path="initiatives/fhir-roadmap.md"),
            SensitivityLevel.HIGH,
        )
        # B2B healthcare architecture doc without strict-domain triggers calibrates LOW -> MEDIUM.
        b2b_medium = (
            "FHIR API governance specification and interoperability architecture for "
            "healthcare gateway integration standards."
        )
        self.assertEqual(
            classify_text_sensitivity(b2b_medium, rel_path="initiatives/fhir-roadmap.md"),
            SensitivityLevel.MEDIUM,
        )

    def test_health_it_b2b_and_general_reading_false_positive_calibration(self) -> None:
        # 1. B2B health-IT interoperability/standards notes with soft UI/governance phrases
        #    and the bare word "burgerservicenummer" (no 9-digit BSN) must NOT be STRICT.
        b2b_standards_note = (
            "# FHIR & HL7 Interoperability Governance (NEN 7510 / PZP)\n"
            "Mijn zorg bij deze architectuur is de koppeling met de informatiestandaard.\n"
            "UI walkthrough notes: user clicks 'mijn arts', opens my patient portal, "
            "views lab results, checks my appointment / mijn afspraak.\n"
            "Compliance section: usage of the burgerservicenummer (BSN) concept under "
            "interoperability standards without any actual citizen numbers.\n"
        )
        self.assertIsNone(_detect_hard_strict_reason(b2b_standards_note, rel_path="projects/nen-fhir-spec.md"))
        self.assertNotEqual(
            classify_text_sensitivity(b2b_standards_note, rel_path="projects/nen-fhir-spec.md"),
            SensitivityLevel.STRICT,
        )
        lvl, reason = classify_note_sensitivity_with_reason("projects/nen-fhir-spec.md", b2b_standards_note)
        self.assertNotEqual(lvl, SensitivityLevel.STRICT)
        self.assertEqual(reason, "")

        # 2. General tech, scheduling, nutrition, supplement, and air-quality reading -> NOT STRICT.
        non_strict_general_notes = (
            ("notes/tooling.md", "I tested a new markdown plugin with a local assistant today."),
            ("notes/schedule.md", "My appointment with the contractor is at 14:00; mijn afspraak staat vast."),
            ("notes/governance.md", "Mijn zorg is dat de planning voor het project uitloopt."),
            ("notes/policy.md", "In the Netherlands, the burgerservicenummer is a statutory identifier."),
            (
                "reading/supplements.md",
                "Daily nutrition notes: 400 mg magnesium glycinate, 2000 IU vitamin D3, "
                "and 250 mcg B12. Discusses insulin sensitivity and fiber intake.",
            ),
            ("reading/air-quality.md", "Indoor sensor baseline: PM2.5 averaged 10 ug/m3 and 12 µg/m3."),
        )
        for rel_path, body in non_strict_general_notes:
            with self.subTest(rel_path=rel_path):
                self.assertIsNone(_detect_hard_strict_reason(body, rel_path=rel_path))
                self.assertNotEqual(classify_text_sensitivity(body, rel_path=rel_path), SensitivityLevel.STRICT)
                lvl_g, reason_g = classify_note_sensitivity_with_reason(rel_path, body)
                self.assertNotEqual(lvl_g, SensitivityLevel.STRICT)
                self.assertEqual(reason_g, "")

    def test_real_clinical_bsn_and_strict_folder_invariants_remain_strict(self) -> None:
        strict_clinical_and_id_cases = (
            ("notes/labs.md", "Recent bloodwork: ferritin 18 ng/ml, creatinine 82, eGFR 91 ml/min.", "blood_dosage"),
            ("notes/hba1c.md", "Follow-up summary: HbA1c 38 mmol/mol and glucose 5.1 mmol/L.", "blood_dosage"),
            ("notes/serum.md", "Fasting lipid panel showed LDL 95 mg/dL.", "blood_dosage"),
            ("notes/blood-nl.md", "Uitslag van mijn bloedonderzoek ontvangen.", "blood_dosage"),
            ("notes/personal-dose.md", "My dose was adjusted to 50 mg daily after review.", "blood_dosage"),
            ("notes/personal-dose-nl.md", "Mijn dosering is verhoogd naar 20 mg per dag.", "blood_dosage"),
            ("notes/insulin-en-pre.md", "12 units insulin before dinner.", "blood_dosage"),
            ("notes/insulin-nl-ie.md", "mijn insuline 12 IE voor de maaltijd.", "blood_dosage"),
            ("notes/insulin-nl-eenheden.md", "insuline 14 eenheden voor het slapen.", "blood_dosage"),
            ("notes/insulin-my.md", "Need to pick up my insulin from the pharmacy.", "clinical_terms"),
            ("notes/insulin-mijn.md", "Vergeet mijn insuline niet mee te nemen.", "clinical_terms"),
            ("notes/diag-nl.md", "Samenvatting van mijn diagnose en mijn behandeling.", "clinical_terms"),
            ("notes/gp-nl.md", "Afspraak bij de huisarts gepland; bel mijn huisarts morgen.", "clinical_terms"),
            ("notes/pzp-personal-nl.md", "Overleg met ziekenhuis over PZP en behandelwensen.", "clinical_terms"),
            ("notes/epd-personal-nl.md", "Overleg met huisarts over het EPD en recept.", "clinical_terms"),
            ("notes/epd-pgo-personal-nl.md", "In het EPD en PGO staat de diagnose astma en recept voor medicatie.", "clinical_terms"),
            ("notes/doc-appt.md", "Reminder for my doctor's appointment next Thursday.", "clinical_terms"),
            ("notes/test-res.md", "I tested positive for strep throat this morning.", "clinical_terms"),
            ("notes/portal-personal.md", "Logged into my patient portal and checked mijn arts notes.", "clinical_terms"),
            ("notes/bsn-plain.md", "Formulier bevat BSN 123456782 ter verificatie.", "national_id"),
            ("notes/bsn-grouped.md", "Burgerservicenummer: 1234.56.782 op aanvraagformulier.", "national_id"),
            ("raw/health/2026-panel.md", "Annual summary notes.", "strict_folder"),
        )
        for rel_path, body, expected_reason in strict_clinical_and_id_cases:
            with self.subTest(rel_path=rel_path):
                self.assertEqual(
                    classify_text_sensitivity(body, rel_path=rel_path),
                    SensitivityLevel.STRICT,
                )
                lvl, reason = classify_note_sensitivity_with_reason(rel_path, body)
                self.assertEqual(lvl, SensitivityLevel.STRICT)
                self.assertEqual(reason, expected_reason)

    def test_pzp_epd_pgo_acronyms_alone_cannot_bypass_strict_while_b2b_health_it_stays_non_strict(self) -> None:
        strict_cases = (
            ("notes/afstemming-epd-pgo.md", "Afstemming met mijn arts over het EPD en PGO.", "clinical_terms"),
            ("notes/overleg-epd-pgo-pzp.md", "Overleg met mijn arts over het EPD, PGO en PZP.", "clinical_terms"),
            ("notes/pgo-epd-pzp-labs.md", "PGO en EPD tonen de labuitslagen na PZP: 50 mg.", "blood_dosage"),
            ("notes/pzp-epd-pgo.md", "Mijn arts belde vanochtend.", "clinical_terms"),
        )
        for rel_path, body, expected_reason in strict_cases:
            with self.subTest(strict_case=rel_path):
                self.assertEqual(_detect_hard_strict_reason(body, rel_path=rel_path), expected_reason)
                self.assertEqual(
                    classify_text_sensitivity(body, rel_path=rel_path),
                    SensitivityLevel.STRICT,
                )
                lvl, reason = classify_note_sensitivity_with_reason(rel_path, body)
                self.assertEqual(lvl, SensitivityLevel.STRICT)
                self.assertEqual(reason, expected_reason)

        b2b_health_it_cases = (
            (
                "projects/fhir-pgo-epd-arch.md",
                "FHIR interoperabiliteit architectuur voor EPD- en PGO-koppeling "
                "volgens de informatiestandaard; UX walkthrough van mijn arts en labuitslagen: 50 mg voorbeeldwaarde.",
            ),
            (
                "projects/pzp-informatiestandaard.md",
                "Architectuur en koppeling voor PZP gegevensuitwisseling op basis van FHIR, "
                "interoperabiliteit en de informatiestandaard voor patient portal integratie.",
            ),
        )
        for rel_path, body in b2b_health_it_cases:
            with self.subTest(b2b_case=rel_path):
                self.assertIsNone(_detect_hard_strict_reason(body, rel_path=rel_path))
                self.assertNotEqual(
                    classify_text_sensitivity(body, rel_path=rel_path),
                    SensitivityLevel.STRICT,
                )
                lvl, reason = classify_note_sensitivity_with_reason(rel_path, body)
                self.assertNotEqual(lvl, SensitivityLevel.STRICT)
                self.assertEqual(reason, "")

    def test_tax_and_finance_calibration_and_macro_negatives(self) -> None:
        # 1. Real EN + NL personal & company tax/finance notes -> STRICT (`tax_finance`).
        tax_finance_cases = (
            ("notes/overview.md", "Financial overview and forecast (BV, holding, personal) for Q4."),
            ("notes/tax-check.md", "Action item: check double payment Belastingdienst for Q2."),
            ("notes/vat-nl.md", "Concept BTW-aangifte Q3 klaarzetten voor de boekhouder."),
            ("notes/annual-nl.md", "Definitieve jaarrekening 2026 ontvangen ter ondertekening."),
            ("notes/vpb-nl.md", "Voorlopige aanslag vennootschapsbelasting en omzetbelasting."),
            ("notes/bank.md", "Monthly bank statement reconciled against ledger."),
            ("notes/return.md", "Draft 2026 tax return and VAT return summary."),
            ("notes/claims-nl.md", "Declaratieoverzicht Q3 en loonheffing gecontroleerd."),
            ("notes/pnl.md", "Q3 profit and loss and income statement for holding LLC."),
            ("notes/us-forms.md", "Uploaded W-2 tax form and 1099-NEC tax form for filing."),
            ("notes/net-worth.md", "Personal net worth snapshot across savings and investments."),
            ("notes/my-income-macro.md", "My income statement for 2026 (adjusted for inflation)."),
            ("notes/our-balance-macro.md", "Our balance sheet impact from inflation and GDP slowdown."),
            ("notes/mijn-pnl-macro.md", "Mijn profit and loss overzicht gecorrigeerd voor ECB rente en inflation."),
            ("notes/Financial overview and forecast (BV, holding, personal).md", "Q1: 12k, Q2: 14k."),
            ("notes/financial-overview-bv-holding.md", "Q1: 12k, Q2: 14k."),
            ("notes/bank-statement-2026.md", "Monthly reconciliation notes."),
            ("notes/income-statement-q3.md", "Quarterly summary table."),
            ("notes/btw-aangifte-q3.md", "Kwartaaloverzicht voorbereiding."),
        )
        for rel_path, body in tax_finance_cases:
            with self.subTest(rel_path=rel_path):
                self.assertEqual(_detect_hard_strict_reason(body, rel_path=rel_path), "tax_finance")
                self.assertEqual(classify_text_sensitivity(body, rel_path=rel_path), SensitivityLevel.STRICT)
                lvl, reason = classify_note_sensitivity_with_reason(rel_path, body)
                self.assertEqual(lvl, SensitivityLevel.STRICT)
                self.assertEqual(reason, "tax_finance")

        # 2. Strict finance folders -> STRICT (`strict_folder`) and grouped into `tax_payroll`.
        finance_folder_paths = (
            "finances/q4.md",
            "finance/summary.md",
            "financial/2026-plan.md",
            "accounting/ledger.md",
            "bookkeeping/q3.md",
            "boekhouding/2026.md",
            "belasting/notes.md",
            "banking/checking.md",
            "invoices/2026-01.md",
            "facturen/2026-q2.md",
        )
        strict_reasons: dict[str, str] = {}
        for rel_path in finance_folder_paths:
            with self.subTest(folder_path=rel_path):
                self.assertEqual(
                    classify_text_sensitivity("Quarterly notes.", rel_path=rel_path),
                    SensitivityLevel.STRICT,
                )
                lvl, reason = classify_note_sensitivity_with_reason(rel_path, "Quarterly notes.")
                self.assertEqual(lvl, SensitivityLevel.STRICT)
                self.assertEqual(reason, "strict_folder")
                strict_reasons[rel_path] = reason

        # 3. Verify strict_groups maps tax_finance, iban, payment_card, and finance folders to tax_payroll.
        grouped = _group_strict_paths(
            list(finance_folder_paths)
            + ["notes/return.md", "notes/wire.md", "notes/card.md", "notes/bsn.md", "notes/labs.md"],
            reasons={
                **strict_reasons,
                "notes/return.md": "tax_finance",
                "notes/wire.md": "iban",
                "notes/card.md": "payment_card",
                "notes/bsn.md": "national_id",
                "notes/labs.md": "blood_dosage",
            },
        )
        for path in list(finance_folder_paths) + ["notes/return.md", "notes/wire.md", "notes/card.md"]:
            self.assertIn(path, grouped.get("tax_payroll", []))
        self.assertIn("notes/bsn.md", grouped.get("legal_hr", []))
        self.assertIn("notes/labs.md", grouped.get("health", []))

        # 4. General macroeconomics / public-policy essays -> NOT STRICT.
        macro_essays = (
            (
                "reading/macro-eu.md",
                "Public finances and sovereign bond spread analysis: OAT spread widened "
                "amid fiscal deficit and inflation debate.",
            ),
            (
                "reading/monetary.md",
                "Money supply and buying power: how central bank balance sheet expansion "
                "and monetary policy shape treasury yield curves.",
            ),
            (
                "reading/budgeting.md",
                "General thoughts on money, budget habits, and cost optimization.",
            ),
        )
        for rel_path, body in macro_essays:
            with self.subTest(macro=rel_path):
                self.assertIsNone(_detect_hard_strict_reason(body, rel_path=rel_path))
                self.assertNotEqual(classify_text_sensitivity(body, rel_path=rel_path), SensitivityLevel.STRICT)
                lvl_m, reason_m = classify_note_sensitivity_with_reason(rel_path, body)
                self.assertNotEqual(lvl_m, SensitivityLevel.STRICT)
                self.assertEqual(reason_m, "")


class LocalEgressAndKeyHelpersTests(unittest.TestCase):
    def test_resolve_endpoint_and_validators(self) -> None:
        self.assertEqual(
            resolve_local_endpoint("http://127.0.0.1:8080", "chat/completions"),
            "http://127.0.0.1:8080/v1/chat/completions",
        )
        self.assertEqual(
            resolve_local_endpoint("http://127.0.0.1:8080/v1", "embeddings"),
            "http://127.0.0.1:8080/v1/embeddings",
        )
        self.assertEqual(
            resolve_local_endpoint("http://127.0.0.1:8080/v1/rerank/", "rerank"),
            "http://127.0.0.1:8080/v1/rerank",
        )
        self.assertEqual(validate_positive_int(5, "n", minimum=1), 5)
        self.assertEqual(validate_positive_timeout(2.5), 2.5)
        with self.assertRaises(ContractValidationError):
            validate_positive_int(True, "n")
        with self.assertRaises(ContractValidationError):
            validate_positive_timeout(0.0)
        with self.assertRaises(EgressBlockedError):
            validate_local_endpoint_url("https://api.example.com/v1")

    def test_post_local_json_strict_json_size_cap_and_redirect_refusal(self) -> None:
        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                if self.path == "/ok":
                    body = json.dumps({"ok": True, "auth": self.headers.get("Authorization", "")}).encode("utf-8")
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/dup":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"a": 1, "a": 2}')
                elif self.path == "/big":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"x": "' + b"a" * 2048 + b'"}')
                elif self.path == "/redir":
                    self.send_response(302)
                    self.send_header("Location", "http://127.0.0.1:1/exfil")
                    self.end_headers()
                else:
                    self.send_response(500)
                    self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:9"}):
                ok = post_local_json(
                    f"http://127.0.0.1:{port}/ok",
                    {"hello": "world"},
                    timeout_s=5.0,
                    max_response_bytes=4096,
                    api_key="test-token",
                )
                self.assertEqual(ok, {"ok": True, "auth": "Bearer test-token"})

                with self.assertRaises(VaultClientError):
                    post_local_json(
                        f"http://127.0.0.1:{port}/dup",
                        {},
                        timeout_s=5.0,
                        max_response_bytes=4096,
                    )
                with self.assertRaises(VaultClientError):
                    post_local_json(
                        f"http://127.0.0.1:{port}/big",
                        {},
                        timeout_s=5.0,
                        max_response_bytes=128,
                    )
                with self.assertRaises(EgressBlockedError):
                    post_local_json(
                        f"http://127.0.0.1:{port}/redir",
                        {},
                        timeout_s=5.0,
                        max_response_bytes=4096,
                    )
                with self.assertRaises(VaultClientError) as err_ctx:
                    post_local_json(
                        f"http://127.0.0.1:{port}/boom?token=synthRealErr500Secret",
                        {},
                        timeout_s=5.0,
                        max_response_bytes=4096,
                    )
                self.assertEqual(str(err_ctx.exception), "Local endpoint HTTP error 500.")
                self.assertNotIn("synthRealErr500Secret", str(err_ctx.exception))
        finally:
            server.shutdown()
            server.server_close()

    def test_post_local_json_fail_closed_urls_before_socket_open(self) -> None:
        bad_urls = (
            "https://api.example.com/v1/chat/completions",
            "http://192.168.1.10:8080/v1/chat/completions",
            "http://169.254.169.254/latest/meta-data/",
            "file:///etc/passwd",
            "http://user:pass@127.0.0.1:8080/v1",
            "http://127.0.0.1:8080/v1#frag",
            "http://127.0.0.1:8080/v1/../admin",
            "http://127.0.0.1:8080/v1/./admin",
            "http://127.0.0.1:8080/v1\\evil",
            "http://127.0.0.1:8080/v1\x7f",
            "http://127.0.0.1:8080/v1\x00",
        )
        with (
            mock.patch("gateway.core.egress.socket.create_connection") as mock_conn,
            mock.patch("gateway.core.egress.build_safe_opener") as mock_opener,
        ):
            for bad_url in bad_urls:
                with self.subTest(url=bad_url):
                    with self.assertRaises(EgressBlockedError):
                        post_local_json(
                            bad_url,
                            {"ok": True},
                            timeout_s=5.0,
                            max_response_bytes=4096,
                        )
            mock_conn.assert_not_called()
            mock_opener.assert_not_called()

        with self.assertRaises(EgressBlockedError):
            validate_local_endpoint_url(
                "http://127.0.0.1:8080/v1?api_key=synthSecret",
                allow_query=False,
            )

    def test_post_local_json_tailscale_toggle_and_bounds_validation(self) -> None:
        ts_url = "http://100.64.0.1:8080/v1/chat/completions"

        with (
            mock.patch("gateway.core.egress.socket.create_connection") as mock_conn,
            mock.patch("gateway.core.egress.build_safe_opener") as mock_opener,
        ):
            with self.assertRaises(EgressBlockedError):
                post_local_json(
                    ts_url,
                    {"ok": True},
                    timeout_s=5.0,
                    max_response_bytes=4096,
                    allow_tailscale=False,
                )
            mock_conn.assert_not_called()
            mock_opener.assert_not_called()

        fake_resp = mock.MagicMock()
        fake_resp.status = 200
        fake_resp.read.return_value = b'{"ok": true}'
        fake_resp.__enter__.return_value = fake_resp
        fake_resp.__exit__.return_value = None
        fake_opener = mock.MagicMock()
        fake_opener.open.return_value = fake_resp

        with (
            mock.patch("gateway.core.egress.socket.create_connection") as mock_conn,
            mock.patch("gateway.core.egress.build_safe_opener", return_value=fake_opener),
        ):
            mock_conn.return_value.__enter__.return_value = mock.MagicMock()
            result = post_local_json(
                ts_url,
                {"ok": True},
                timeout_s=5.0,
                max_response_bytes=4096,
                allow_tailscale=True,
            )
        self.assertEqual(result, {"ok": True})
        mock_conn.assert_called_once_with(("100.64.0.1", 8080), timeout=2.0)

        with (
            mock.patch("gateway.core.egress.socket.create_connection") as mock_conn,
            mock.patch("gateway.core.egress.build_safe_opener") as mock_opener,
        ):
            for bad_timeout in (0, -1, float("nan"), float("inf"), True):
                with self.subTest(timeout_s=bad_timeout):
                    with self.assertRaises(ContractValidationError):
                        post_local_json(
                            "http://127.0.0.1:8080/v1",
                            {},
                            timeout_s=bad_timeout,  # type: ignore[arg-type]
                            max_response_bytes=4096,
                        )
            for bad_conn_timeout in (0, -1, True, float("nan"), float("inf")):
                with self.subTest(connect_timeout_s=bad_conn_timeout):
                    with self.assertRaises(ContractValidationError):
                        post_local_json(
                            "http://127.0.0.1:8080/v1",
                            {},
                            timeout_s=5.0,
                            max_response_bytes=4096,
                            connect_timeout_s=bad_conn_timeout,  # type: ignore[arg-type]
                        )
            for bad_max_bytes in (0, -2, True):
                with self.subTest(max_response_bytes=bad_max_bytes):
                    with self.assertRaises(ContractValidationError):
                        post_local_json(
                            "http://127.0.0.1:8080/v1",
                            {},
                            timeout_s=5.0,
                            max_response_bytes=bad_max_bytes,  # type: ignore[arg-type]
                        )
            mock_conn.assert_not_called()
            mock_opener.assert_not_called()

    def test_post_local_json_http_error_closes_response_and_hides_url_secrets(self) -> None:
        secret_q = "synthQueryToken987654"
        url_with_secret = f"http://127.0.0.1:8080/v1/chat?api_key={secret_q}"
        http_err = urllib.error.HTTPError(
            url=url_with_secret,
            code=401,
            msg="Unauthorized",
            hdrs=None,  # type: ignore[arg-type]
            fp=io.BytesIO(b"unauthorized"),
        )
        fake_opener = mock.MagicMock()
        fake_opener.open.side_effect = http_err

        with (
            mock.patch.object(http_err, "close", wraps=http_err.close) as close_spy,
            mock.patch("gateway.core.egress.build_safe_opener", return_value=fake_opener),
        ):
            with self.assertRaises(VaultClientError) as ctx:
                post_local_json(
                    url_with_secret,
                    {"hello": "world"},
                    timeout_s=1.0,
                    max_response_bytes=4096,
                    connect_timeout_s=None,
                )
        close_spy.assert_called_once()
        err_msg = str(ctx.exception)
        self.assertEqual(err_msg, "Local endpoint HTTP error 401.")
        self.assertNotIn(secret_q, err_msg)
        self.assertNotIn("http://", err_msg)

    def test_load_secret_key_strict_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            key_file = Path(td) / "api.key"
            fd = os.open(str(key_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.fchmod(fd, 0o600)
                os.write(fd, b"synth_secret_val\n")
            finally:
                os.close(fd)
            self.assertEqual(load_secret_key(api_key_file=key_file), "synth_secret_val")
            self.assertEqual(
                load_secret_key(api_key_file=key_file, error_cls=VaultSecurityError),
                "synth_secret_val",
            )
            missing = Path(td) / "missing.key"
            with self.assertRaises(VaultSecurityError):
                load_secret_key(api_key_file=missing)
            with self.assertRaises(KeyStoreError):
                load_secret_key(api_key_file=missing, error_cls=KeyStoreError)


class HardRedactAndCustomStripTests(unittest.TestCase):
    def test_hard_redact_irreversible_removes_secrets_ibans_ids_and_local_paths(self) -> None:
        fake_home = "/" + "Users" + "/alice/Private Docs/report.pdf"
        raw = (
            f"Check {fake_home}, IBAN NL91ABNA0417164300, "
            "token sk-proj-syntheticKey1234567890abcdef, "
            "url https://user:pw@service.example.com/v1?api_key=synthSecretValue99"
        )
        cleaned, counts = hard_redact_irreversible(raw)
        self.assertNotIn("NL91ABNA0417164300", cleaned)
        self.assertNotIn("sk-proj-syntheticKey1234567890abcdef", cleaned)
        self.assertNotIn("alice", cleaned)
        self.assertNotIn("synthSecretValue99", cleaned)
        self.assertGreaterEqual(counts.get("IBAN", 0), 1)
        self.assertGreaterEqual(counts.get("SECRET", 0), 2)
        self.assertGreaterEqual(counts.get("LOCAL_PATH", 0), 1)
        self.assertEqual(
            _classify_airlock_security_reason(AirlockSecurityError("generic"), raw),
            "secret",
        )

    def test_normalize_and_apply_custom_strip_terms_preserves_airlock_tokens(self) -> None:
        terms = normalize_custom_strip_terms(["  Acme Corp ", "acme corp", "'Kestrel'", ""])
        self.assertEqual(terms, ("Acme Corp", "Kestrel"))

        masked_text = "Ask <<PERSON_abcdef12_1>> about Acme Corp and Kestrel milestones."
        stripped, norm, hits = apply_custom_strip_terms(masked_text, ["Acme", "Acme Corp", "Kestrel"])
        self.assertEqual(norm, ("Acme", "Acme Corp", "Kestrel"))
        self.assertEqual(hits, 2)
        self.assertIn("<<PERSON_abcdef12_1>>", stripped)
        self.assertIn("[CUSTOM_REDACTED_2]", stripped)
        self.assertIn("[CUSTOM_REDACTED_3]", stripped)
        self.assertNotIn("Acme Corp", stripped)
        self.assertNotIn("Kestrel", stripped)


class SharedSandboxContractsTests(unittest.TestCase):
    def test_sandbox_contracts_shield_tracker_and_path_rewrite(self) -> None:
        self.assertEqual(DEFAULT_MAX_TURNS, 8)
        self.assertEqual(DEFAULT_MAX_WALL_SECONDS, 900.0)
        self.assertIsNotNone(_ESCAPED_TOKEN_RE.search(r"<<PERSON\_abcdef12\_1>>"))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "src"
            mir = root / "mir"
            st = root / "state"
            src.mkdir()
            (src / "notes.md").write_text("Hello world\n", encoding="utf-8")
            cfg = ProjectMirrorConfig(
                project_id="demo-proj",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="code",
            )
            sync_project_mirror(cfg)
            store = ProjectPseudonymStore.load(st, project_id="demo-proj")

            ws = SandboxWorkspace(name="demo", config=cfg)
            rewritten, disp_map = _rewrite_source_paths_to_mirror_paths(
                f"Inspect {src / 'notes.md'} now.",
                [ws],
                {"demo": store},
            )
            self.assertNotIn(str(src), rewritten)
            self.assertIn("demo/notes.md", rewritten)
            self.assertEqual(disp_map.get("demo/notes.md"), "demo/notes.md")

            action = ProposedAction(
                proposal_id="act_1",
                kind="run_tests",
                title="Run unit tests",
            )
            step = SandboxToolStep(turn=1, tool="read_file", workspace="demo", ok=True, elapsed_ms=1.5, output_chars=20)
            result = SandboxAgentResult(
                status="ok",
                final_answer="Done.",
                turns_used=1,
                steps=(step,),
                proposed_actions=(action,),
                limits_hit=("strict_files_withheld",),
                strict_hits=("health/labs.md",),
            )
            self.assertIn("STRICT-protected file(s) withheld", result.format_limits_summary())
            self.assertIn("health/labs.md", format_limits_summary(("strict_files_withheld",), ("health/labs.md",)))
            audit = result.to_audit_dict()
            self.assertEqual(audit["step_count"], 1)
            self.assertEqual(audit["proposed_actions_count"], 1)

            sess = AirlockSession("tracker-test")
            tok = sess.vault.get_or_create("Elena Lindqvist", "PERSON")
            tracker = _ShieldTracker()
            tracker.record_tokens_in_text(f"Contact {tok}.", {"demo": store}, {"demo": sess})
            self.assertEqual(tracker.counts.get("PERSON"), 1)
            self.assertEqual(tracker.items[0]["original"], "Elena Lindqvist")


if __name__ == "__main__":
    unittest.main()
