#!/usr/bin/env python3
"""Unit tests for extracted sensitivity, frontmatter, local egress, hard-redaction, and sandbox contracts."""

from __future__ import annotations

import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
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
from gateway.core.masked_mirror import ProjectMirrorConfig, ProjectPseudonymStore, sync_project_mirror  # noqa: E402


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
        finally:
            server.shutdown()
            server.server_close()

    def test_load_secret_key_strict_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            key_file = Path(td) / "api.key"
            fd = os.open(str(key_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.fchmod(fd, 0o600)
                os.write(fd, b"synth_secret_val\n")
            finally:
                os.close(fd)
            self.assertEqual(
                load_secret_key(api_key_file=key_file, error_cls=VaultSecurityError),
                "synth_secret_val",
            )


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
