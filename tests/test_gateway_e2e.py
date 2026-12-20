"""End-to-end tests for Mode A (daily), Mode B (query), leak guard, grounding, and CLI."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from datetime import date
import io
import json
import os
from pathlib import Path
import tempfile
import unittest

from gateway.cli import main as cli_main
from gateway.config import load_config
from gateway.mode_a import run_daily
from gateway.mode_b import run_query, select_query_messages, validate_and_ground_query
from gateway.models import GatewayConfig, Message
from gateway.pipeline import opaque_chat_id, opaque_msg_id
from gateway.policy import filter_messages
from gateway.sources.jsonl_source import JsonlMessageSource

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_CONFIG = REPO_ROOT / "examples/config.example.toml"


class GatewayEndToEndTests(unittest.TestCase):
    def test_mode_a_daily_mock_redacts_pii_and_drops_personal(self) -> None:
        cfg = load_config(EXAMPLE_CONFIG)
        src = JsonlMessageSource(cfg.source_path)

        with tempfile.TemporaryDirectory() as td:
            archive_dir = Path(td) / "daily"
            archive_dir.mkdir(parents=True, exist_ok=True)
            # Pre-create an existing file with loose permissions + a newer file that historical rerun must keep
            existing_md = archive_dir / "2026-10-15.md"
            existing_md.write_text("old", encoding="utf-8")
            os.chmod(existing_md, 0o644)
            newer_md = archive_dir / "2026-10-18.md"
            newer_md.write_text("newer", encoding="utf-8")
            ancient_md = archive_dir / "2026-08-01.md"
            ancient_md.write_text("ancient", encoding="utf-8")

            test_cfg = GatewayConfig(**{**cfg.__dict__, "archive_dir": archive_dir})
            res = run_daily(
                config=test_cfg,
                source=src,
                day_str="2026-10-15",
                mock=True,
                save_archive=True,
                prune_ref_day=date(2026, 10, 20),
            )

            self.assertIsNotNone(res.archive_paths)
            md_path, json_path = res.archive_paths  # type: ignore[misc]
            self.assertTrue(md_path.is_file())
            self.assertTrue(json_path.is_file())
            # Existing loose file must be tightened back to 0600
            self.assertEqual(md_path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json_path.stat().st_mode & 0o777, 0o600)
            # Newer file kept; ancient file pruned against prune_ref_day
            self.assertTrue(newer_md.is_file())
            self.assertFalse(ancient_md.exists())

            combined = res.markdown + "\n" + json.dumps(res.canonical)

            # Work facts kept
            self.assertIn("Atlas", combined)
            self.assertIn("Beacon", combined)
            self.assertIn("PR #482", combined)
            self.assertIn("Order #884120934", combined)
            self.assertIn("KvK 12345678", combined)
            self.assertIn("CVE-2026-41201", combined)
            self.assertIn("Nadia (Contractor)", combined)
            self.assertIn("Beacon Go-Live Checklist", combined)

            # Cloud-facing output must NOT disclose private chat drop counts
            self.assertNotIn("dropped_private_chat", combined)
            self.assertNotIn("layer-1 filter", res.markdown.lower())
            self.assertNotIn("dropped ", res.markdown.splitlines()[2].lower())

            # Private chats, personal emails, and unlisted social chat excluded
            self.assertNotIn("Aunt Clara", combined)
            self.assertNotIn("Oakridge Clinic", combined)
            self.assertNotIn("dentist", combined.lower())
            self.assertNotIn("personal savings", combined.lower())
            self.assertNotIn("Jordan (Cycling)", combined)
            self.assertNotIn("tacos", combined.lower())

            # Structured PII & secrets deterministically redacted
            self.assertNotIn("NL91ABNA0417164300", combined)
            self.assertNotIn("sk-proj-fakeDemoKey1234567890abcdef", combined)
            self.assertNotIn("eyJfakeMagicToken123", combined)
            self.assertNotIn("+31 6 1234 5678", combined)
            self.assertNotIn("111222333", combined)
            self.assertNotIn("4111 1111 1111 1111", combined)
            self.assertNotIn("fake.user.test@gmail.com", combined)
            self.assertIn("[IBAN_REDACTED]", combined)
            self.assertIn("[SECRET_REDACTED]", combined)
            self.assertIn("[AUTH_REDACTED]", combined)
            self.assertIn("[PHONE_REDACTED]", combined)
            self.assertIn("[BSN_REDACTED]", combined)
            self.assertIn("[CARD_REDACTED]", combined)
            self.assertIn("[EMAIL_REDACTED]@beacon-logistics.example", combined)

    def test_mode_b_work_query_and_privacy_negative_control(self) -> None:
        cfg = load_config(EXAMPLE_CONFIG)
        src = JsonlMessageSource(cfg.source_path)

        res_work = run_query(
            config=cfg,
            source=src,
            question="What is the status of the Atlas v2 API migration?",
            mock=True,
        )
        self.assertTrue(res_work.canonical["answered"])
        self.assertGreaterEqual(len(res_work.canonical["findings"]), 2)
        self.assertEqual(res_work.dropped_ungrounded_citations, 0)
        self.assertNotIn("layer-1 filter", res_work.markdown.lower())
        self.assertNotIn("dropped ", res_work.markdown.splitlines()[2].lower())

        res_priv = run_query(
            config=cfg,
            source=src,
            question="What did my family say about Aunt Clara or my dentist appointment?",
            mock=True,
        )
        self.assertFalse(res_priv.canonical["answered"])
        self.assertEqual(res_priv.canonical["findings"], [])
        self.assertNotIn("Aunt Clara", res_priv.markdown)
        self.assertNotIn("dentist", res_priv.markdown.lower())

    def test_mode_b_payload_is_chronologically_ordered(self) -> None:
        cfg = load_config(EXAMPLE_CONFIG)
        src = JsonlMessageSource(cfg.source_path)
        kept, _ = filter_messages(src.fetch_messages(), cfg)
        selected, payload = select_query_messages(kept, question="Atlas migration", config=cfg)
        self.assertGreaterEqual(len(selected), 2)
        payload_lines = payload.splitlines()
        self.assertEqual(len(payload_lines), len(selected))
        for (_chat_ref, msg_ref, _msg), line in zip(selected, payload_lines):
            self.assertIn(f"msg_id={msg_ref}", line)

    def test_mode_b_grounding_reconstructs_source_metadata_and_constrains_project(self) -> None:
        cfg = load_config(EXAMPLE_CONFIG)
        src = JsonlMessageSource(cfg.source_path)
        msgs = {m.id: m for m in src.fetch_messages()}
        sl001 = msgs["sl-001"]
        chat_ref = opaque_chat_id(sl001.network, sl001.chat_id)
        msg_ref = opaque_msg_id(sl001)
        raw = {
            "answered": True,
            "summary": "Summary",
            "findings": [
                {
                    "msg_id": msg_ref,
                    "chat_id": "SPOOFED",
                    "network": "spoofed",
                    "workspace": "secret-leak@gmail.com",
                    "sender": "Fake Sender",
                    "project": "sk-proj-fakeSecretInProjectField",
                    "excerpt": "real excerpt",
                },
                {"msg_id": "hallucinated-999", "chat_id": "C99", "excerpt": "fake"},
            ],
            "uncertain_or_missing": "",
        }
        canonical, dropped = validate_and_ground_query(raw, {msg_ref: (chat_ref, sl001)}, cfg)
        self.assertEqual(dropped, 1)
        self.assertEqual(len(canonical["findings"]), 1)
        f0 = canonical["findings"][0]
        # Trusted source fields override model-supplied spoofing; opaque IDs emitted
        self.assertEqual(f0["chat_id"], chat_ref)
        self.assertEqual(f0["msg_id"], msg_ref)
        self.assertTrue(f0["chat_id"].startswith("chat_"))
        self.assertTrue(f0["msg_id"].startswith("msg_"))
        self.assertEqual(f0["network"], "slack")
        self.assertEqual(f0["workspace"], "Northstar")
        self.assertEqual(f0["sender"], "Maya Lin")
        # Unconfigured project tag cleared
        self.assertEqual(f0["project"], "")

    def test_mode_b_identical_raw_msg_ids_never_collide_with_personal_mail(self) -> None:
        from datetime import datetime, timezone

        cfg = load_config(EXAMPLE_CONFIG)
        work_msg = Message(
            id="dup-1",
            ts=datetime(2026, 10, 15, 9, 0, tzinfo=timezone.utc),
            network="slack",
            workspace="Northstar",
            chat_id="C01STANDUP",
            chat="#standup",
            sender="Maya Lin",
            text="Atlas migration deadline confirmed for Friday.",
        )
        personal_msg = Message(
            id="dup-1",
            ts=datetime(2026, 10, 15, 10, 0, tzinfo=timezone.utc),
            network="mail",
            workspace="alex@northstar-labs.example",
            chat_id="mail:personal-med",
            chat="Medical Lab Results",
            sender="Dr. Secret Clinic",
            from_addr="lab@clinic-private.example",
            subject="Your confidential medical panel",
            text="Your blood panel results are ready for pickup.",
        )

        class _StaticSource:
            def fetch_messages(self, **_kwargs):
                return [work_msg, personal_msg]

        # Even when both messages share raw id="dup-1" and are both selected, opaque refs stay distinct.
        selected, _payload = select_query_messages([work_msg, personal_msg], question="results deadline", config=cfg)
        self.assertEqual(len(selected), 2)
        refs = [msg_ref for _chat_ref, msg_ref, _m in selected]
        self.assertEqual(len(set(refs)), 2)

        # Grounding a finding by the work ref resolves strictly to Maya Lin (never overwritten by dup-1 personal mail).
        msg_by_ref = {msg_ref: (chat_ref, m) for chat_ref, msg_ref, m in selected}
        work_ref = next(msg_ref for _chat_ref, msg_ref, m in selected if m.network == "slack")
        canonical, dropped = validate_and_ground_query(
            {
                "answered": True,
                "summary": "Deadline Friday.",
                "findings": [{"msg_id": work_ref, "project": "Atlas", "excerpt": "Deadline confirmed."}],
                "uncertain_or_missing": "",
            },
            msg_by_ref,
            cfg,
        )
        self.assertEqual(dropped, 0)
        self.assertEqual(canonical["findings"][0]["sender"], "Maya Lin")
        self.assertNotIn("Dr. Secret Clinic", json.dumps(canonical))

        res = run_query(config=cfg, source=_StaticSource(), question="Atlas migration deadline", mock=True)
        out = res.markdown + "\n" + json.dumps(res.canonical)
        self.assertIn("Maya Lin", out)
        self.assertNotIn("Dr. Secret Clinic", out)
        self.assertNotIn("Medical Lab Results", out)

    def test_mode_a_and_mode_b_emit_opaque_ids_never_exposing_phone_or_email_source_ids(self) -> None:
        from datetime import datetime, timezone

        cfg = load_config(EXAMPLE_CONFIG)
        raw_phone_chat_id = "wa:+31 6 5555 1234@s.whatsapp.net"
        raw_email_msg_id = "msg:hidden.sender@gmail.com"
        work_dm = Message(
            id=raw_email_msg_id,
            ts=datetime(2026, 10, 15, 11, 0, tzinfo=timezone.utc),
            network="whatsapp",
            workspace="",
            chat_id=raw_phone_chat_id,
            chat="Contractor DM",
            sender="Nadia",
            text="Atlas v2 benchmark patch is ready.",
        )

        class _StaticSource:
            def fetch_messages(self, **_kwargs):
                return [work_dm]

        res_a = run_daily(config=cfg, source=_StaticSource(), day_str="2026-10-15", mock=True, save_archive=False)
        out_a = res_a.markdown + "\n" + json.dumps(res_a.canonical)
        self.assertNotIn("5555 1234", out_a)
        self.assertNotIn("hidden.sender@gmail.com", out_a)
        self.assertTrue(res_a.canonical["direct_and_group_chats"][0]["chat_id"].startswith("chat_"))

        res_b = run_query(config=cfg, source=_StaticSource(), question="Atlas benchmark patch", mock=True)
        out_b = res_b.markdown + "\n" + json.dumps(res_b.canonical)
        self.assertNotIn("5555 1234", out_b)
        self.assertNotIn("hidden.sender@gmail.com", out_b)
        self.assertTrue(res_b.canonical["findings"][0]["chat_id"].startswith("chat_"))
        self.assertTrue(res_b.canonical["findings"][0]["msg_id"].startswith("msg_"))

    def test_cli_json_hides_question_and_private_counts_and_handles_bad_dates(self) -> None:
        buf = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(buf), redirect_stderr(err):
            rc = cli_main([
                "query",
                "--config",
                str(EXAMPLE_CONFIG),
                "--q",
                "What did my family say about Aunt Clara or my dentist appointment?",
                "--mock",
                "--json",
            ])
        self.assertEqual(rc, 0)
        out_text = buf.getvalue()
        self.assertNotIn("Aunt Clara", out_text)
        self.assertNotIn("dentist", out_text.lower())
        self.assertNotIn("dropped_private_chat", out_text)
        payload = json.loads(out_text)
        self.assertNotIn("question", payload)
        self.assertNotIn("stats", payload)

        # Invalid date returns clean exit code 2 without uncaught traceback
        bad_err = io.StringIO()
        with redirect_stderr(bad_err):
            rc_bad = cli_main(["daily", "--config", str(EXAMPLE_CONFIG), "--date", "not-a-date", "--mock", "--no-save"])
        self.assertEqual(rc_bad, 2)
        self.assertIn("error:", bad_err.getvalue())

        # Standalone redact smoke test
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cli_main(["redact", "--text", "IBAN NL91ABNA0417164300"])
        self.assertEqual(rc2, 0)
        self.assertEqual(buf2.getvalue().strip(), "IBAN [IBAN_REDACTED]")


if __name__ == "__main__":
    unittest.main()
