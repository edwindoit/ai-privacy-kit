"""Unit tests for fail-closed TOML config loading and Layer-1 deterministic policy filtering."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from gateway.config import load_config
from gateway.models import GatewayConfigError
from gateway.policy import compute_private_markers, filter_messages
from gateway.sources.jsonl_source import JsonlMessageSource

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_CONFIG = REPO_ROOT / "examples/config.example.toml"


class PolicyTests(unittest.TestCase):
    def test_example_config_and_layer1_drops(self) -> None:
        cfg = load_config(EXAMPLE_CONFIG)
        src = JsonlMessageSource(cfg.source_path)
        raw = src.fetch_messages()
        kept, stats = filter_messages(raw, cfg)

        self.assertEqual(stats.raw_total, 18)
        self.assertEqual(stats.dropped_private_chat, 2)  # Mercer Family + Sam (Home)
        self.assertEqual(stats.dropped_slack_bot, 1)     # github-actions[bot]
        self.assertEqual(stats.dropped_slack_social, 1)  # #off-topic
        self.assertEqual(stats.dropped_auto_mail, 2)     # newsletter + calendar accept
        self.assertEqual(stats.kept_total, 12)

        kept_ids = {m.id for m in kept}
        # Private chats MUST be gone
        self.assertNotIn("wa-001", kept_ids)
        self.assertNotIn("tg-001", kept_ids)
        # Active Google Docs comment MUST be kept despite noreply address
        self.assertIn("em-003", kept_ids)

    def test_private_markers_avoid_work_corpus_collisions(self) -> None:
        cfg = load_config(EXAMPLE_CONFIG)
        src = JsonlMessageSource(cfg.source_path)
        kept, _ = filter_messages(src.fetch_messages(), cfg)
        markers = compute_private_markers(cfg, kept)

        self.assertIn("Oakridge Clinic", markers)
        self.assertIn("Aunt Clara", markers)
        self.assertIn("Mercer Family", markers)
        # Owner surname "Mercer" is in owner_aliases and must not become a marker
        self.assertNotIn("Mercer", markers)

    def test_private_markers_drop_shared_name_collision(self) -> None:
        cfg = load_config(EXAMPLE_CONFIG)
        src = JsonlMessageSource(cfg.source_path)
        kept, _ = filter_messages(src.fetch_messages(), cfg)
        # Simulate a private chat whose name shares a first name ("Maya") with colleague Maya Lin
        from gateway.models import ChatRule, GatewayConfig

        priv = dict(cfg.private_chats)
        priv["wa:priv-maya"] = ChatRule(chat_id="wa:priv-maya", network="whatsapp", name="Maya (Sister)")
        cfg2 = GatewayConfig(**{**cfg.__dict__, "private_chats": priv})
        markers = compute_private_markers(cfg2, kept)
        self.assertNotIn("Maya", markers)
        self.assertIn("Sister", markers)

    def test_explicit_markers_never_suppressed_and_inferred_ignores_personal_mail(self) -> None:
        cfg = load_config(EXAMPLE_CONFIG)
        src = JsonlMessageSource(cfg.source_path)
        kept, _ = filter_messages(src.fetch_messages(), cfg)
        from gateway.models import ChatRule, GatewayConfig

        priv = dict(cfg.private_chats)
        # "Oakridge" appears in personal dental email em-005 (NOT a trusted work channel/chat).
        priv["wa:priv-oakridge"] = ChatRule(chat_id="wa:priv-oakridge", network="whatsapp", name="Oakridge Dentist")
        # "Atlas" appears in trusted work channels, yet explicit extra_private_markers MUST remain mandatory.
        cfg2 = GatewayConfig(
            **{
                **cfg.__dict__,
                "private_chats": priv,
                "extra_private_markers": ("Atlas", "Oakridge Clinic"),
            }
        )
        markers = compute_private_markers(cfg2, kept)
        self.assertIn("Atlas", markers)
        self.assertIn("Oakridge Clinic", markers)
        self.assertIn("Oakridge", markers)

    def test_config_requires_policy_preserves_empty_work_networks_and_rejects_bad_validators(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            no_policy = Path(td) / "no_policy.toml"
            no_policy.write_text(
                '[owner]\nname = "A"\n[source]\njsonl_path = "x.jsonl"\n',
                encoding="utf-8",
            )
            with self.assertRaises(GatewayConfigError):
                load_config(no_policy)

            empty_nets = Path(td) / "empty_nets.toml"
            empty_nets.write_text(
                '[owner]\nname = "A"\n[source]\njsonl_path = "x.jsonl"\n[policy]\nwork_networks = []\n',
                encoding="utf-8",
            )
            loaded = load_config(empty_nets)
            self.assertEqual(loaded.work_networks, ())
            self.assertEqual(loaded.national_id_validators, ())

            bad_val = Path(td) / "bad_val.toml"
            bad_val.write_text(
                '[owner]\nname = "A"\n[source]\njsonl_path = "x.jsonl"\n[policy]\n[redaction]\nnational_id_validators = ["unknown_id"]\n',
                encoding="utf-8",
            )
            with self.assertRaises(GatewayConfigError):
                load_config(bad_val)

    def test_fail_closed_on_overlapping_work_and_private_chat_id(self) -> None:
        bad_toml = """
[owner]
name = "Test Owner"
timezone = "UTC"

[source]
jsonl_path = "synthetic_inbox.jsonl"

[[policy.work_chats]]
chat_id = "wa:same-id"
network = "whatsapp"
name = "Work"

[[policy.private_chats]]
chat_id = "wa:same-id"
network = "whatsapp"
name = "Private"
"""
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.toml"
            p.write_text(bad_toml, encoding="utf-8")
            with self.assertRaises(GatewayConfigError):
                load_config(p)


if __name__ == "__main__":
    unittest.main()
