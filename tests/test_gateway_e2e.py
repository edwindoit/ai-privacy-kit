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
from gateway.mode_b import SelectedMessage, extract_query_terms, render_query_markdown, run_query, select_query_messages, validate_and_ground_query
from gateway.models import GatewayConfig, GatewayConfigError, Message, PrivacyLeakError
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
            self.assertIn("[EMAIL_REDACTED]", combined)
            self.assertNotIn("[EMAIL_REDACTED]@", combined)
            self.assertNotIn("@beacon-logistics.example", combined)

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
        for item, line in zip(selected, payload_lines):
            self.assertIn(f"ref={item.ref}", line)
            self.assertNotIn("msg_id=", line)
            self.assertNotIn("chat_id=", line)

    def test_mode_b_grounding_reconstructs_source_metadata_and_constrains_project(self) -> None:
        cfg = load_config(EXAMPLE_CONFIG)
        src = JsonlMessageSource(cfg.source_path)
        msgs = {m.id: m for m in src.fetch_messages()}
        sl001 = msgs["sl-001"]
        chat_ref = opaque_chat_id(sl001.network, sl001.chat_id)
        msg_ref = opaque_msg_id(sl001)
        sel = SelectedMessage(ref="r1", chat_ref=chat_ref, msg_ref=msg_ref, message=sl001)
        raw = {
            "answered": True,
            "summary": "Summary",
            "findings": [
                {
                    "ref": "r1",
                    "chat_id": "SPOOFED",
                    "network": "spoofed",
                    "workspace": "secret-leak@gmail.com",
                    "sender": "Fake Sender",
                    "project": "sk-proj-fakeSecretInProjectField",
                    "excerpt": "real excerpt",
                },
                {"ref": "r1", "project": "Atlas", "excerpt": "duplicate ref"},
                {"ref": "r999", "project": "Atlas", "excerpt": "hallucinated ref"},
                {"msg_id": msg_ref, "chat_id": chat_ref, "project": "Atlas", "excerpt": "missing ref bypass"},
            ],
            "uncertain_or_missing": "",
        }
        canonical, dropped = validate_and_ground_query(raw, {"r1": sel}, cfg)
        self.assertEqual(dropped, 2)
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
        msg_refs = [item.msg_ref for item in selected]
        self.assertEqual(len(set(msg_refs)), 2)

        # Grounding a finding by the work ref resolves strictly to Maya Lin (never overwritten by dup-1 personal mail).
        by_ref = {item.ref: item for item in selected}
        work_item = next(item for item in selected if item.message.network == "slack")
        canonical, dropped = validate_and_ground_query(
            {
                "answered": True,
                "summary": "Deadline Friday.",
                "findings": [{"ref": work_item.ref, "project": "Atlas", "excerpt": "Deadline confirmed."}],
                "uncertain_or_missing": "",
            },
            by_ref,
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

    def test_mode_b_terms_and_unlisted_chat_isolation(self) -> None:
        from datetime import datetime, timezone

        cfg = load_config(EXAMPLE_CONFIG)

        # 1. Prompt-instruction filler words stripped; version tags (`v2`) and hyphenated subterms retained.
        verbose_q = (
            "What is the latest status on the Atlas-v2 OAuth migration? "
            "Include exact dates, channels/mail threads, senders, key points, decisions, blockers, and next steps."
        )
        self.assertEqual(extract_query_terms(verbose_q), ["atlas-v2", "atlas", "v2", "oauth", "migration"])

        # 2. Unlisted chat guard blocks version-only hits (`v2`), stopword-only queries, substring grep, and `person="v2"`.
        unlisted_car = Message(
            id="u-v2", ts=datetime(2026, 10, 15, 12, 0, tzinfo=timezone.utc),
            network="whatsapp", workspace="", chat_id="wa:unlisted-hobby", chat="Hobby Group",
            sender="Friend v2", text="New v2 version engine kit arrived",
        )
        self.assertEqual(select_query_messages([unlisted_car], question="Atlas-v2", config=cfg)[0], [])
        self.assertEqual(select_query_messages([unlisted_car], question="blockers", config=cfg)[0], [])
        self.assertEqual(select_query_messages([unlisted_car], question="", grep="ion", config=cfg)[0], [])
        self.assertEqual(select_query_messages([unlisted_car], question="", person="v2", config=cfg)[0], [])

        # 3. Workspace isolation: identical `chat_id` across two workspaces must NOT cross-admit unrelated messages.
        ws_a = Message(
            id="ws-a", ts=datetime(2026, 10, 15, 9, 0, tzinfo=timezone.utc),
            network="slack", workspace="Northstar", chat_id="C_SHARED", chat="#eng",
            sender="Maya Lin", text="Atlas migration milestone reached.",
        )
        ws_b = Message(
            id="ws-b", ts=datetime(2026, 10, 15, 9, 5, tzinfo=timezone.utc),
            network="slack", workspace="OtherWorkspace", chat_id="C_SHARED", chat="#eng",
            sender="Other User", text="Completely unrelated lunch menu.",
        )
        sel_ws, _ = select_query_messages([ws_a, ws_b], question="Atlas migration", config=cfg)
        self.assertEqual([item.message.id for item in sel_ws], ["ws-a"])

        # 4. Work-chat rule must match BOTH chat_id AND network across policy, pipeline, Mode A, and Mode B:
        #    an unlisted Telegram chat reusing a listed WhatsApp work chat_id must NOT suppress private markers
        #    or be classified as a Beacon work finding!
        from gateway.policy import compute_private_markers

        spoof_net = Message(
            id="tg-spoof", ts=datetime(2026, 10, 15, 10, 0, tzinfo=timezone.utc),
            network="telegram", workspace="", chat_id="wa:work-beacon-ops", chat="Unlisted TG",
            sender="Friend", text="Mercer Family weekend plans",
        )
        self.assertEqual(select_query_messages([spoof_net], question="blockers", config=cfg)[0], [])
        markers = compute_private_markers(cfg, [spoof_net])
        self.assertIn("Mercer Family", markers)

        class _SpoofSource:
            def fetch_messages(self, **_kw):
                return [spoof_net]

        res_b = run_query(config=cfg, source=_SpoofSource(), question="weekend plans", mock=True)
        self.assertFalse(res_b.canonical["answered"])
        self.assertEqual(res_b.canonical["findings"], [])
        self.assertNotIn("Mercer Family", res_b.markdown)

        res_a = run_daily(config=cfg, source=_SpoofSource(), day_str="2026-10-15", mock=True, save_archive=False)
        self.assertEqual(res_a.canonical["direct_and_group_chats"], [])
        self.assertNotIn("Mercer Family", res_a.markdown)

    def test_mode_b_budget_per_chat_cap_and_redaction_before_clipping(self) -> None:
        from datetime import datetime, timezone

        cfg = load_config(EXAMPLE_CONFIG)
        verbose_q = (
            "What is the latest status on the Atlas-v2 OAuth migration? "
            "Include exact dates, channels/mail threads, senders, key points, decisions, blockers, and next steps."
        )

        # 1. Multi-chat cap (`4_500`) prevents two verbose chats + meta-word noise channels from evicting a third chat.
        msgs: list[Message] = []
        for i in range(6):
            msgs.append(Message(
                id=f"c1-{i}", ts=datetime(2026, 10, 15, 9, i, tzinfo=timezone.utc),
                network="slack", workspace="Northstar", chat_id="C01BIG", chat="#eng-atlas",
                sender="Maya Lin", text=f"Atlas-v2 OAuth migration detail {i}: " + ("a" * 1100),
            ))
            msgs.append(Message(
                id=f"c2-{i}", ts=datetime(2026, 10, 15, 10, i, tzinfo=timezone.utc),
                network="slack", workspace="Northstar", chat_id="C02BIG", chat="#standup",
                sender="Devon Brooks", text=f"Atlas-v2 OAuth migration note {i}: " + ("b" * 1100),
            ))
        msgs.append(Message(
            id="noise-1", ts=datetime(2026, 10, 15, 11, 0, tzinfo=timezone.utc),
            network="slack", workspace="Northstar", chat_id="C03NOISE", chat="#general",
            sender="Colleague", text="Include exact dates, channels, senders, key points, blockers and next steps.",
        ))
        msgs.append(Message(
            id="dm-target", ts=datetime(2026, 10, 15, 18, 30, tzinfo=timezone.utc),
            network="slack", workspace="Northstar", chat_id="D09TARGET", chat="Priya Nair",
            sender="Alex Mercer", mine=True,
            text="Nudge on Atlas v2 OAuth rollout checklist before Monday.",
        ))
        selected, payload = select_query_messages(msgs, question=verbose_q, config=cfg)
        self.assertLessEqual(len(payload), cfg.query_char_budget)
        selected_ids = {item.message.id for item in selected}
        self.assertIn("dm-target", selected_ids)
        self.assertNotIn("noise-1", selected_ids)

        # 2. Exact per-chat cap holds even when chronological reordering shifts a chat past `r10`.
        cap_cfg = GatewayConfig(**{**cfg.__dict__, "query_multi_chat_char_cap": 1_500})
        reorder_msgs: list[Message] = []
        for i in range(12):
            reorder_msgs.append(Message(
                id=f"early-{i}", ts=datetime(2026, 10, 15, 8, i, tzinfo=timezone.utc),
                network="slack", workspace="Northstar", chat_id="C_EARLY", chat="#early",
                sender="Devon Brooks", text=f"Atlas early note {i} " + ("e" * 120),
            ))
        for i in range(6):
            reorder_msgs.append(Message(
                id=f"late-{i}", ts=datetime(2026, 10, 15, 18, i, tzinfo=timezone.utc),
                network="slack", workspace="Northstar", chat_id="C_LATE", chat="#late",
                sender="Maya Lin", text=f"Atlas OAuth migration late {i} " + ("l" * 240),
            ))
        sel_cap, cap_payload = select_query_messages(reorder_msgs, question="Atlas OAuth migration", config=cap_cfg)
        lines_by_chat: dict[str, list[str]] = {}
        for item, line in zip(sel_cap, cap_payload.splitlines()):
            lines_by_chat.setdefault(item.message.chat_id, []).append(line)
        for cid, chat_lines in lines_by_chat.items():
            self.assertLessEqual(len("\n".join(chat_lines)), 1_500, cid)

        # 3. Hard budget holds even for small direct config budgets (<200), and TOML rejects budgets < 200 fail-closed.
        small_cfg = GatewayConfig(**{**cfg.__dict__, "query_char_budget": 100})
        _sel_small, small_payload = select_query_messages([msgs[-1]], question="Atlas v2", config=small_cfg)
        self.assertLessEqual(len(small_payload), 100)
        with tempfile.TemporaryDirectory() as td:
            bad_toml = Path(td) / "bad.toml"
            bad_toml.write_text(
                EXAMPLE_CONFIG.read_text(encoding="utf-8").replace("query_char_budget = 28000", "query_char_budget = 100"),
                encoding="utf-8",
            )
            with self.assertRaises(GatewayConfigError):
                load_config(bad_toml)

        # 4. Complete sender/body/chat are redacted BEFORE clipping in BOTH prompt lines AND `--mock` excerpts,
        #    and whitespace-normalized `chat == chat_id` falls back neutrally.
        long_pii_msg = Message(
            id="pii-1", ts=datetime(2026, 10, 15, 13, 0, tzinfo=timezone.utc),
            network="mail", workspace="", chat_id="mail:raw  id  999", chat="mail:raw   id 999",
            sender="Very Long External Display Name Prefix <contact123@gmail.com>",
            text="Atlas contract " + ("x" * 155) + " mock_tail789@gmail.com " + ("y" * 1050) + " tail456@gmail.com",
        )
        _sel_pii, pii_payload = select_query_messages([long_pii_msg], question="Atlas contract", config=cfg)
        self.assertNotIn("raw", pii_payload)
        self.assertNotIn("contact123", pii_payload)
        self.assertNotIn("mock_tail789", pii_payload)
        self.assertNotIn("tail456", pii_payload)
        self.assertIn("Mail chat", pii_payload)

        class _PiiSource:
            def fetch_messages(self, **_kw):
                return [long_pii_msg]

        mock_res = run_query(config=cfg, source=_PiiSource(), question="Atlas contract", mock=True)
        mock_dump = mock_res.markdown + "\n" + json.dumps(mock_res.canonical)
        self.assertNotIn("mock_tail789", mock_dump)
        self.assertNotIn("contact123", mock_dump)

    def test_mode_b_compact_ref_cap_render_clips_and_parsed_leak_guard(self) -> None:
        from datetime import datetime, timezone

        cfg = load_config(EXAMPLE_CONFIG)
        target_msg = Message(
            id="dm-target", ts=datetime(2026, 10, 15, 18, 30, tzinfo=timezone.utc),
            network="slack", workspace="Northstar", chat_id="D09TARGET", chat="Priya Nair",
            sender="Alex Mercer", mine=True,
            text="Nudge on Atlas v2 OAuth rollout checklist before Monday.",
        )

        # 1. Parsed leak guard rejects excluded private IDs hidden inside unexpected extra JSON keys (Mode B + Mode A).
        class _LeakyClient:
            model = "fake-local"

            def complete_json(self, _prompt, **_kw):
                from gateway.llm_client import CompletionResult
                return CompletionResult(
                    parsed={
                        "answered": True,
                        "summary": "Clean summary",
                        "findings": [{"ref": "r1", "project": "Atlas", "excerpt": "Clean", "hidden": "wa:priv-family-01"}],
                        "uncertain_or_missing": "",
                    },
                    model="fake-local",
                    effort="medium",
                    latency_ms=10,
                )

        class _OneMsgSource:
            def fetch_messages(self, **_kw):
                return [target_msg]

        with self.assertRaises(PrivacyLeakError):
            run_query(config=cfg, source=_OneMsgSource(), question="Atlas v2", client=_LeakyClient())

        class _LeakyDailyClient:
            model = "fake-local"

            def complete_json(self, _prompt, **_kw):
                from gateway.llm_client import CompletionResult
                return CompletionResult(
                    parsed={"work_channels": [], "extra_hidden": "wa:priv-family-01"},
                    model="fake-local",
                    effort="high",
                    latency_ms=10,
                )

        with self.assertRaises(PrivacyLeakError):
            run_daily(config=cfg, source=_OneMsgSource(), day_str="2026-10-15", client=_LeakyDailyClient(), save_archive=False)

        # 2. Findings are capped at 8, and Markdown rendering enforces 1,200-char summary & 240-char excerpt caps.
        ten_msgs = [
            Message(
                id=f"m-{i}", ts=datetime(2026, 10, 15, 9, i, tzinfo=timezone.utc),
                network="slack", workspace="Northstar", chat_id="C01BIG", chat="#eng-atlas",
                sender="Maya Lin", text=f"Atlas item {i}",
            )
            for i in range(10)
        ]
        sel10, _ = select_query_messages(ten_msgs, question="Atlas", config=cfg)
        by_ref10 = {item.ref: item for item in sel10}
        can10, _ = validate_and_ground_query(
            {
                "answered": True,
                "summary": "S" * 1400,
                "findings": [{"ref": item.ref, "project": "Atlas", "excerpt": "E" * 300} for item in sel10],
                "uncertain_or_missing": "",
            },
            by_ref10,
            cfg,
        )
        self.assertEqual(len(can10["findings"]), 8)
        rendered = render_query_markdown(canonical=can10, backend="fake-local")
        self.assertIn("S" * 1199 + "…", rendered)
        self.assertNotIn("S" * 1200, rendered)
        self.assertIn("E" * 239 + "…", rendered)
        self.assertNotIn("E" * 240, rendered)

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

    def test_dual_model_config_and_cli_effort_none(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "dual.toml"
            cfg_path.write_text(
                EXAMPLE_CONFIG.read_text(encoding="utf-8")
                .replace('model = "muse-glimmer-1.5-30b-q4"',
                         'model = "muse-glimmer-1.5-30b-q4"\nquery_model = "fast-moe-q4"\nauto_swap_models = true')
                .replace('query_default_effort = "medium"', 'query_default_effort = "none"')
                .replace('jsonl_path = "synthetic_inbox.jsonl"',
                         f'jsonl_path = "{(REPO_ROOT / "examples/synthetic_inbox.jsonl").resolve()}"'),
                encoding="utf-8",
            )
            cfg = load_config(cfg_path)
            self.assertEqual(cfg.local_model, "muse-glimmer-1.5-30b-q4")
            self.assertEqual(cfg.local_query_model, "fast-moe-q4")
            self.assertEqual(cfg.effective_query_model, "fast-moe-q4")
            self.assertEqual(cfg.query_default_effort, "none")
            self.assertTrue(cfg.auto_swap_models)

            from gateway.cli import build_parser
            parser = build_parser()
            q_args = parser.parse_args(["query", "--config", str(cfg_path), "--q", "Beacon", "--effort", "none"])
            self.assertEqual(q_args.effort, "none")
            d_args = parser.parse_args(["daily", "--config", str(cfg_path), "--date", "2026-10-15", "--no-restore"])
            self.assertTrue(d_args.no_restore)

            # P1: CLI `daily` uses cfg.local_model (not effective_query_model) and swaps to/from query_model,
            # while CLI `query` and `health` use cfg.effective_query_model.
            from unittest import mock
            from gateway.llm_client import CompletionResult
            created_models: list[str] = []
            preload_calls: list[str] = []

            class RecordingClient:
                def __init__(self, base_url, model, **_kw):
                    self.base_url = base_url
                    self.model = model
                    created_models.append(model)

                def health(self):
                    return True, f"ok (model={self.model}, status=loaded)"

                def preload_model(self, model=None, **_kw):
                    preload_calls.append(model or self.model)
                    return True, "loaded"

                def complete_json(self, prompt_text, *, schema=None, effort="medium", max_tokens=None):
                    if schema and "answered" in schema.get("properties", {}):
                        return CompletionResult(
                            parsed={"answered": False, "summary": "", "findings": [], "uncertain_or_missing": ""},
                            model=self.model, effort=effort, latency_ms=5,
                        )
                    sec = next(iter((schema or {}).get("properties", {}).keys()))
                    return CompletionResult(parsed={sec: []}, model=self.model, effort=effort, latency_ms=5)

            with mock.patch("gateway.cli.LocalOpenAIClient", RecordingClient):
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(cli_main(["daily", "--config", str(cfg_path), "--date", "2026-10-15", "--no-save"]), 0)
                    self.assertEqual(cli_main(["query", "--config", str(cfg_path), "--q", "Beacon"]), 0)
                    self.assertEqual(cli_main(["health", "--config", str(cfg_path)]), 0)
            self.assertEqual(created_models, ["muse-glimmer-1.5-30b-q4", "fast-moe-q4", "fast-moe-q4"])
            self.assertEqual(preload_calls, ["muse-glimmer-1.5-30b-q4", "fast-moe-q4"])

            # P2: Positional GatewayConfig constructor compatibility (optional fields remain at end).
            pos_cfg = GatewayConfig(
                cfg.owner_name, cfg.owner_aliases, cfg.timezone, cfg.source_path, cfg.archive_dir,
                cfg.local_base_url, cfg.local_model, cfg.local_api_key_env, cfg.work_networks,
                cfg.work_chats, cfg.private_chats, cfg.social_channels, cfg.bot_senders,
                cfg.service_chats, cfg.preserve_emails, cfg.national_id_validators, cfg.projects,
                25_000, 28_000, 4_500, "medium", 30, (),
            )
            self.assertEqual(pos_cfg.effective_query_model, cfg.local_model)

            # Invalid query_model alias fails closed at config load.
            bad_cfg = Path(tmp) / "bad.toml"
            bad_cfg.write_text(
                cfg_path.read_text(encoding="utf-8").replace('query_model = "fast-moe-q4"', 'query_model = "bad model!"'),
                encoding="utf-8",
            )
            with self.assertRaises(GatewayConfigError):
                load_config(bad_cfg)

    def test_mode_b_privacy_first_prompt_and_double_pass_summary_cleanup(self) -> None:
        from gateway.llm_client import CompletionResult
        from gateway.mode_b import clean_query_summary
        from gateway.prompts import build_query_prompt

        prompt = build_query_prompt(owner_name="Alex", question="Beacon status", cheat_sheet="CS", payload="P")
        self.assertIn("1. STRICT PRIVACY GATE FIRST", prompt)
        self.assertLess(prompt.index("STRICT PRIVACY GATE FIRST"), prompt.index("HIGH-SIGNAL WORK RECALL"))

        # Summary cleanup strips known refs, preserves bare r4 and out-of-bundle revision tags, handles empty/punct not_found.
        self.assertEqual(
            clean_query_summary("Shipped r4 and spec (r12) for Beacon (r1).", True, known_refs={"r1"}),
            "Shipped r4 and spec (r12) for Beacon.",
        )
        self.assertEqual(clean_query_summary("", False), "No qualifying work messages matched this query.")
        self.assertEqual(clean_query_summary("(r1).", False, known_refs={"r1"}), "No qualifying work messages matched this query.")
        self.assertEqual(clean_query_summary("...", False), "No qualifying work messages matched this query.")

        # End-to-end double-pass redaction protects BOTH reassembled OTPs AND contiguous secrets/URLs split by refs.
        cfg = load_config(EXAMPLE_CONFIG)
        src = JsonlMessageSource(cfg.source_path)

        class FakeQueryClient:
            model = "fast-moe-q4"

            def __init__(self, summary_text: str) -> None:
                self.summary_text = summary_text

            def complete_json(self, prompt_text: str, *, schema=None, effort="none", max_tokens=None):
                return CompletionResult(
                    parsed={
                        "answered": True,
                        "summary": self.summary_text,
                        "findings": [{"ref": "r1", "project": "Beacon", "excerpt": "Beacon rollout ready."}],
                        "uncertain_or_missing": "",
                    },
                    model=self.model,
                    effort=effort,
                    latency_ms=10,
                )

        for summary_in, forbidden_sub, expected_marker in (
            ("Beacon OTP (r1) 123456 sent.", "123456", "[SECRET_REDACTED]"),
            ("Beacon password= (r1) abcDEF123 shared.", "abcDEF123", "[SECRET_REDACTED]"),
            ("Beacon(r1)password=abcDEF123 shared.", "abcDEF123", "[SECRET_REDACTED]"),
            ("Beacon[r1]OTP 123456 sent.", "123456", "[SECRET_REDACTED]"),
            ('Beacon password="ab(r1)cdef" shared.', "cdef", "[SECRET_REDACTED]"),
            ("Beacon password=abcd[r1]xyz123 shared.", "xyz123", "[SECRET_REDACTED]"),
            ("Beacon link https://example.test/?token=(r1)abcDEF123 sent.", "abcDEF123", "[AUTH_REDACTED]"),
        ):
            with self.subTest(summary_in=summary_in):
                res = run_query(
                    config=cfg,
                    source=src,
                    question="Beacon rollout",
                    effort="none",
                    client=FakeQueryClient(summary_in),  # type: ignore[arg-type]
                )
                self.assertNotIn(forbidden_sub, res.canonical["summary"])
                self.assertNotIn(forbidden_sub, res.markdown)
                self.assertIn(expected_marker, res.canonical["summary"])

        # Standalone prose refs ARE stripped cleanly, while non-standalone refs inside tokens are never split.
        res_prose = run_query(
            config=cfg,
            source=src,
            question="Beacon rollout",
            effort="none",
            client=FakeQueryClient("Beacon shipped (r1) yesterday, [r1] confirmed."),  # type: ignore[arg-type]
        )
        self.assertEqual(res_prose.canonical["summary"], "Beacon shipped yesterday, confirmed.")
        self.assertNotIn("(r1)", res_prose.markdown)
        self.assertNotIn("[r1]", res_prose.markdown)

        # A private marker split by `(r1)` is reassembled by cleanup and caught by the final leak guard.
        with self.assertRaises(PrivacyLeakError):
            run_query(
                config=cfg,
                source=src,
                question="Beacon rollout",
                effort="none",
                client=FakeQueryClient("Follow up with Oakridge (r1) Clinic."),  # type: ignore[arg-type]
            )

    def test_mode_a_auto_swaps_to_daily_model_and_restores_query_model(self) -> None:
        from dataclasses import replace
        from gateway.llm_client import CompletionResult
        from gateway.models import GatewayUnavailableError, ValidationError

        base_cfg = load_config(EXAMPLE_CONFIG)
        dual_cfg = replace(base_cfg, local_model="dense-reader-q4", local_query_model="fast-moe-q4", auto_swap_models=True)
        src = JsonlMessageSource(dual_cfg.source_path)

        class FakeSwapClient:
            def __init__(self, *, preload_ok: bool = True, fail_exc: Exception | None = None) -> None:
                self.model = "dense-reader-q4"
                self.preload_ok = preload_ok
                self.fail_exc = fail_exc
                self.events: list[str] = []

            def preload_model(self, model: str | None = None, **_kw):
                target = model or self.model
                self.events.append(f"preload:{target}")
                if target == self.model:
                    return (self.preload_ok, "loaded" if self.preload_ok else "unreachable")
                return (True, f"loaded ({target})")

            def complete_json(self, prompt_text: str, *, schema=None, effort="medium", max_tokens=None):
                self.events.append(f"complete:{self.model}:{effort}")
                if self.fail_exc is not None:
                    raise self.fail_exc
                sec = next(iter((schema or {}).get("properties", {}).keys()))
                return CompletionResult(parsed={sec: []}, model=self.model, effort=effort, latency_ms=5)

        # 1. Normal dual-model daily run: preloads daily model, runs chunks, restores query model.
        c_ok = FakeSwapClient()
        res = run_daily(config=dual_cfg, source=src, day_str="2026-10-15", client=c_ok, save_archive=False)  # type: ignore[arg-type]
        self.assertEqual(c_ok.events[0], "preload:dense-reader-q4")
        self.assertEqual(c_ok.events[-1], "preload:fast-moe-q4")
        self.assertEqual(res.restored_model, "fast-moe-q4")

        # 2. Mid-run non-unavailable exception (e.g. ValidationError) STILL restores query model in finally.
        c_err = FakeSwapClient(fail_exc=ValidationError("bad json"))
        with self.assertRaises(ValidationError):
            run_daily(config=dual_cfg, source=src, day_str="2026-10-15", client=c_err, save_archive=False)  # type: ignore[arg-type]
        self.assertEqual(c_err.events, ["preload:dense-reader-q4", "complete:dense-reader-q4:medium", "preload:fast-moe-q4"])

        # 3. Preload failed AND complete_json raised GatewayUnavailableError -> skips redundant restore on dead server.
        c_dead = FakeSwapClient(preload_ok=False, fail_exc=GatewayUnavailableError("down"))
        with self.assertRaises(GatewayUnavailableError):
            run_daily(config=dual_cfg, source=src, day_str="2026-10-15", client=c_dead, save_archive=False)  # type: ignore[arg-type]
        self.assertEqual(c_dead.events, ["preload:dense-reader-q4", "complete:dense-reader-q4:medium"])

        # 4. auto_swap=False (--no-restore), quiet day, and single-model config all skip swap.
        c_no = FakeSwapClient()
        res_no = run_daily(config=dual_cfg, source=src, day_str="2026-10-15", client=c_no, save_archive=False, auto_swap=False)  # type: ignore[arg-type]
        self.assertFalse(any(e.startswith("preload:") for e in c_no.events))
        self.assertIsNone(res_no.restored_model)

        c_quiet = FakeSwapClient()
        res_q = run_daily(config=dual_cfg, source=src, day_str="2026-04-01", client=c_quiet, save_archive=False)  # type: ignore[arg-type]
        self.assertEqual(c_quiet.events, [])
        self.assertIsNone(res_q.restored_model)

        c_single = FakeSwapClient()
        res_s = run_daily(config=base_cfg, source=src, day_str="2026-10-15", client=c_single, save_archive=False)  # type: ignore[arg-type]
        self.assertFalse(any(e.startswith("preload:") for e in c_single.events))
        self.assertIsNone(res_s.restored_model)

        # 5. Invalid effort fails fast BEFORE any swap occurs.
        c_bad_eff = FakeSwapClient()
        with self.assertRaises(GatewayConfigError):
            run_daily(config=dual_cfg, source=src, day_str="2026-10-15", client=c_bad_eff, effort="bogus", save_archive=False)  # type: ignore[arg-type]
        self.assertEqual(c_bad_eff.events, [])

    def test_mode_b_or_grep_matching_dedup_and_term_cap(self) -> None:
        from gateway.mode_b import MAX_QUERY_GREP_TERMS, parse_grep_filter

        cfg = load_config(EXAMPLE_CONFIG)
        src = JsonlMessageSource(cfg.source_path)

        # Single pipe-separated OR-grep matches messages across distinct topics without duplicating overlap.
        res_pipe = run_query(
            config=cfg,
            source=src,
            question="Status on OAuth callback and warehouse sync",
            grep="OAuth callback|warehouse sync",
            mock=True,
        )
        self.assertTrue(res_pipe.canonical["answered"])
        excerpts = " ".join(f["excerpt"] for f in res_pipe.canonical["findings"])
        self.assertIn("OAuth callback", excerpts)
        self.assertIn("Warehouse sync", excerpts)
        msg_ids = [f["msg_id"] for f in res_pipe.canonical["findings"]]
        self.assertEqual(len(msg_ids), len(set(msg_ids)))

        # Repeatable --grep deduplicates overlapping matches locally (sl-001 matches both "Atlas" and "PR #482").
        res_rep = run_query(
            config=cfg,
            source=src,
            question="Atlas PR #482",
            chat="C01STANDUP",
            grep=["Atlas", "PR #482|Atlas"],
            mock=True,
        )
        self.assertTrue(res_rep.canonical["answered"])
        rep_ids = [f["msg_id"] for f in res_rep.canonical["findings"]]
        self.assertEqual(len(rep_ids), len(set(rep_ids)))
        self.assertEqual(len(rep_ids), 2)  # sl-001 + sl-002 (deduplicated)

        # CLI repeatable --grep with | OR-terms works end-to-end.
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main([
                "query",
                "--config",
                str(EXAMPLE_CONFIG),
                "--q",
                "Check OAuth callback and warehouse sync",
                "--grep",
                "OAuth callback|nonexistent-term",
                "--grep",
                "warehouse sync",
                "--mock",
                "--json",
            ])
        self.assertEqual(rc, 0)
        cli_data = json.loads(buf.getvalue())["canonical"]
        self.assertTrue(cli_data["answered"])
        self.assertGreaterEqual(len(cli_data["findings"]), 2)

        # Term cap (12 passes, 13 fails closed) and empty OR segments fail closed.
        twelve = "|".join(f"term{i}" for i in range(MAX_QUERY_GREP_TERMS))
        self.assertEqual(len(parse_grep_filter(twelve)), MAX_QUERY_GREP_TERMS)
        thirteen = "|".join(f"term{i}" for i in range(MAX_QUERY_GREP_TERMS + 1))
        with self.assertRaises(GatewayConfigError):
            parse_grep_filter(thirteen)
        with self.assertRaises(GatewayConfigError):
            run_query(config=cfg, source=src, question="Atlas", grep=thirteen, mock=True)
        for bad_grep in ("", "   ", "Atlas|", "|Beacon", "Atlas||Beacon"):
            with self.subTest(bad_grep=bad_grep):
                with self.assertRaises(GatewayConfigError):
                    parse_grep_filter(bad_grep)

    def test_mode_b_repeatable_net_chat_from_contact_and_private_refusal(self) -> None:
        from gateway.mode_b import MAX_QUERY_CHATS, parse_chat_filter, parse_net_filter

        cfg = load_config(EXAMPLE_CONFIG)
        src = JsonlMessageSource(cfg.source_path)

        # Repeatable and comma-separated --net / --network.
        self.assertEqual(parse_net_filter(["slack,mail", "whatsapp", "mail"]), ["slack", "mail", "whatsapp"])
        res_nets = run_query(
            config=cfg,
            source=src,
            question="Beacon onboarding status",
            network=["slack,mail"],
            mock=True,
        )
        self.assertTrue(res_nets.canonical["answered"])
        found_nets = {f["network"] for f in res_nets.canonical["findings"]}
        self.assertTrue(found_nets.issubset({"slack", "mail"}))
        self.assertIn("slack", found_nets)
        self.assertIn("mail", found_nets)

        # Unknown --net and --workspace across multiple --net fail closed.
        with self.assertRaises(GatewayConfigError):
            run_query(config=cfg, source=src, question="Atlas", network="unknown_net", mock=True)
        with self.assertRaises(GatewayConfigError):
            run_query(config=cfg, source=src, question="Atlas", network=["slack,mail"], workspace="Northstar", mock=True)

        # Repeatable --chat returns union across specified work chats.
        res_chats = run_query(
            config=cfg,
            source=src,
            question="Atlas and Beacon status",
            chat=["C01STANDUP", "wa:work-beacon-ops"],
            mock=True,
        )
        self.assertTrue(res_chats.canonical["answered"])
        found_chats = {f["chat"] for f in res_chats.canonical["findings"]}
        self.assertIn("#standup", found_chats)
        self.assertIn("Beacon Rollout Group", found_chats)

        # --chat cap enforced fail-closed.
        with self.assertRaises(GatewayConfigError):
            parse_chat_filter([f"C{i:02d}" for i in range(MAX_QUERY_CHATS + 1)])

        # Fail-closed refusal on private --chat (by ID, by name, or mixed with allowed chat) and private --contact.
        for bad_kwargs in (
            {"chat": "wa:priv-family-01"},
            {"chat": "Mercer Family"},
            {"chat": ["C01STANDUP", "wa:priv-family-01"]},
            {"chat": ["C01STANDUP", "Sam (Home)"]},
            {"contact": "Mercer Family"},
            {"contact": "wa:priv-family-01"},
            {"contact": "Aunt Clara"},
        ):
            with self.subTest(bad_kwargs=bad_kwargs):
                with self.assertRaises(PrivacyLeakError) as ctx:
                    run_query(config=cfg, source=src, question="updates", mock=True, **bad_kwargs)
                self.assertNotIn("Mercer Family", str(ctx.exception))
                self.assertNotIn("wa:priv-family-01", str(ctx.exception))
                self.assertNotIn("Aunt Clara", str(ctx.exception))

        # CLI refuses private --chat with exit 2 and never echoes private identifiers.
        err = io.StringIO()
        with redirect_stderr(err):
            rc_priv = cli_main([
                "query",
                "--config",
                str(EXAMPLE_CONFIG),
                "--q",
                "status",
                "--chat",
                "C01STANDUP",
                "--chat",
                "wa:priv-family-01",
                "--mock",
            ])
        self.assertEqual(rc_priv, 2)
        self.assertNotIn("wa:priv-family-01", err.getvalue())

        # --from / --sender (name, address, 'me') and --contact.
        res_from = run_query(
            config=cfg,
            source=src,
            question="Beacon",
            from_sender="Priya Nair",
            mock=True,
        )
        self.assertTrue(res_from.canonical["answered"])
        self.assertTrue(all("Priya Nair" in f["sender"] for f in res_from.canonical["findings"]))

        res_me = run_query(
            config=cfg,
            source=src,
            question="Atlas",
            from_sender="me",
            mock=True,
        )
        self.assertTrue(res_me.canonical["answered"])
        self.assertTrue(all(f["mine"] for f in res_me.canonical["findings"]))

        res_contact = run_query(
            config=cfg,
            source=src,
            question="Beacon",
            contact="Priya Nair",
            mock=True,
        )
        self.assertTrue(res_contact.canonical["answered"])
        contact_nets = {f["network"] for f in res_contact.canonical["findings"]}
        self.assertIn("slack", contact_nets)
        self.assertIn("mail", contact_nets)

        res_contact_addr = run_query(
            config=cfg,
            source=src,
            question="Beacon Invoice",
            contact="ap@beacon-logistics.example",
            mock=True,
        )
        self.assertTrue(res_contact_addr.canonical["answered"])
        self.assertTrue(all(f["network"] == "mail" for f in res_contact_addr.canonical["findings"]))

        with self.assertRaises(GatewayConfigError):
            run_query(config=cfg, source=src, question="Atlas", from_sender="   ", mock=True)
        with self.assertRaises(GatewayConfigError):
            run_query(config=cfg, source=src, question="Atlas", contact="", mock=True)

        # CLI --network / --sender / --contact flags parse and run cleanly.
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_cli = cli_main([
                "query",
                "--config",
                str(EXAMPLE_CONFIG),
                "--q",
                "Beacon status",
                "--network",
                "slack",
                "--network",
                "mail",
                "--sender",
                "Priya Nair",
                "--mock",
                "--json",
            ])
        self.assertEqual(rc_cli, 0)
        cli_findings = json.loads(buf.getvalue())["canonical"]["findings"]
        self.assertGreaterEqual(len(cli_findings), 2)
        self.assertTrue(all("Priya Nair" in f["sender"] for f in cli_findings))

    def test_mode_b_include_flags_and_hard_excluded_private_chats_stay_dropped(self) -> None:
        cfg = load_config(EXAMPLE_CONFIG)

        rows = [
            {
                "id": "ign-work-1",
                "ts": "2026-10-15T10:00:00+02:00",
                "network": "slack",
                "workspace": "Northstar",
                "chat_id": "C09ARCHIVED",
                "chat": "#atlas-archive",
                "sender": "Maya Lin",
                "text": "Atlas legacy endpoint deprecation checklist finalized.",
                "ignored": True,
            },
            {
                "id": "ign-priv-1",
                "ts": "2026-10-15T10:05:00+02:00",
                "network": "whatsapp",
                "workspace": "",
                "chat_id": "wa:priv-family-01",
                "chat": "Mercer Family",
                "sender": "Mom",
                "text": "Atlas mention inside Aunt Clara private dinner chat.",
                "ignored": True,
            },
            {
                "id": "scr-mail-1",
                "ts": "2026-10-15T10:10:00+02:00",
                "network": "mail",
                "workspace": "alex@northstar-labs.example",
                "chat_id": "mail:scr-1",
                "chat": "New Vendor",
                "sender": "Elena Ruiz",
                "from_addr": "elena@partner.example.org",
                "subject": "Atlas compliance questionnaire",
                "text": "Please review the Atlas security questionnaire attached.",
                "screened": True,
            },
            {
                "id": "bulk-work-1",
                "ts": "2026-10-15T10:15:00+02:00",
                "network": "mail",
                "workspace": "alex@northstar-labs.example",
                "chat_id": "mail:bulk-1",
                "chat": "Partner Digest",
                "sender": "Account Team",
                "from_addr": "accounts@beacon-logistics.example",
                "subject": "Beacon rollout digest",
                "text": "Monthly Beacon warehouse sync SLA metrics summary.",
                "bulk": True,
            },
            {
                "id": "bulk-noreply-1",
                "ts": "2026-10-15T10:20:00+02:00",
                "network": "mail",
                "workspace": "alex@northstar-labs.example",
                "chat_id": "mail:bulk-2",
                "chat": "Promo Digest",
                "sender": "Newsletter <noreply@promo.example.com>",
                "from_addr": "noreply@promo.example.com",
                "subject": "Beacon promo newsletter",
                "text": "Automated bulk newsletter mentioning Beacon.",
                "bulk": True,
            },
        ]

        with tempfile.TemporaryDirectory() as td:
            jsonl_path = Path(td) / "flags_inbox.jsonl"
            jsonl_path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            src = JsonlMessageSource(jsonl_path)

            # By default, ignored/screened/bulk rows are omitted by the source.
            res_default = run_query(
                config=cfg,
                source=src,
                question="Atlas and Beacon updates",
                mock=True,
            )
            self.assertFalse(res_default.canonical["answered"])
            self.assertEqual(res_default.canonical["findings"], [])

            # With --include-ignored / --include-screened / --include-bulk, qualifying work rows appear,
            # while hard-excluded private chats and Layer-1 robot mail STILL stay dropped fail-closed!
            res_inc = run_query(
                config=cfg,
                source=src,
                question="Atlas and Beacon updates",
                include_ignored=True,
                include_screened=True,
                include_bulk=True,
                mock=True,
            )
            self.assertTrue(res_inc.canonical["answered"])
            combined = res_inc.markdown + "\n" + json.dumps(res_inc.canonical)
            self.assertIn("deprecation checklist", combined)
            self.assertIn("security questionnaire", combined)
            self.assertIn("SLA metrics summary", combined)
            # Hard-excluded private chat & automated noreply bulk mail MUST stay dropped.
            self.assertNotIn("Aunt Clara", combined)
            self.assertNotIn("Mercer Family", combined)
            self.assertNotIn("wa:priv-family-01", combined)
            self.assertNotIn("Promo Digest", combined)
            self.assertEqual(res_inc.stats.dropped_private_chat, 1)
            self.assertEqual(res_inc.stats.dropped_auto_mail, 1)

            # Also verify CLI flags parse and pass through.
            cfg_path = Path(td) / "cfg.toml"
            cfg_path.write_text(
                EXAMPLE_CONFIG.read_text(encoding="utf-8").replace(
                    'jsonl_path = "synthetic_inbox.jsonl"',
                    f'jsonl_path = "{jsonl_path.resolve()}"',
                ),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main([
                    "query",
                    "--config",
                    str(cfg_path),
                    "--q",
                    "Atlas and Beacon updates",
                    "--include-ignored",
                    "--include-screened",
                    "--include-bulk",
                    "--mock",
                    "--json",
                ])
            self.assertEqual(rc, 0)
            out_text = buf.getvalue()
            self.assertIn("deprecation checklist", out_text)
            self.assertNotIn("Aunt Clara", out_text)

    def test_mode_b_backwards_compatible_with_legacy_message_source_signature(self) -> None:
        from datetime import datetime, timezone

        cfg = load_config(EXAMPLE_CONFIG)
        m1 = Message(
            id="leg-1",
            ts=datetime(2026, 10, 15, 9, 0, tzinfo=timezone.utc),
            network="slack",
            workspace="Northstar",
            chat_id="C01STANDUP",
            chat="#standup",
            sender="Maya Lin",
            mine=False,
            text="Atlas v2 cutover ready.",
        )
        m2 = Message(
            id="leg-2",
            ts=datetime(2026, 10, 15, 9, 5, tzinfo=timezone.utc),
            network="slack",
            workspace="Northstar",
            chat_id="C01STANDUP",
            chat="#standup",
            sender="Alex Mercer",
            mine=True,
            text="Atlas v2 confirmed by me.",
        )

        class LegacyAdapter:
            """Implements only the original 7-kwarg MessageSource signature."""

            def fetch_messages(
                self,
                *,
                since=None,
                until=None,
                network=None,
                workspace=None,
                chat=None,
                person=None,
                grep=None,
            ):
                return [m1, m2]

        res = run_query(
            config=cfg,
            source=LegacyAdapter(),
            question="Atlas v2",
            from_sender="me",
            include_ignored=True,
            mock=True,
        )
        self.assertTrue(res.canonical["answered"])
        self.assertEqual(len(res.canonical["findings"]), 1)
        self.assertTrue(res.canonical["findings"][0]["mine"])


if __name__ == "__main__":
    unittest.main()
