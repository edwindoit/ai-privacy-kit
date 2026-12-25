"""100% synthetic tests for canonical ControlCenterSettings and LocalShieldEventLog."""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core.contracts import (  # noqa: E402
    AUDIT_SCHEMA_VERSION,
    ContractValidationError,
    FORCED_LOCAL_FALLBACK,
    Preset,
    RoutingDecision,
    SensitivityLevel,
    Tier,
    TrustGuarantee,
)
from gateway.core.control_center import (  # noqa: E402
    CURATED_ZDR_TEE_MODELS,
    ControlCenterSettings,
    ControlCenterStore,
    ControlCenterValidationError,
    DEFAULT_SANDBOX_SUBAGENT_MAX_PARALLEL,
    HARD_LOCKED_STRIP_ENTITIES,
    MAX_SANDBOX_SUBAGENT_MAX_PARALLEL,
    NORMIE_PRESETS,
    RECOMMENDED_TEE_MODEL,
    RETIRED_CONTROL_CENTER_KEYS,
    STRICT_FILE_POLICY_METADATA,
    VALID_BROWSER_INTERACTION_MODES,
    VALID_COMMS_PERSONAL_MODES,
    VALID_DESKTOP_CONTROL_MODES,
    VALID_NORMIE_PRESETS,
    VALID_RECONCILER_REVIEW_MODES,
    VALID_SANDBOX_ACTION_APPROVALS,
    VALID_SANDBOX_EDIT_APPROVALS,
    VALID_SANDBOX_GIT_MODES,
    VALID_SANDBOX_HARNESS_MODES,
    VALID_STRICT_FILE_POLICIES,
    compute_recommendations,
    probe_local_endpoints,
    resolve_effective_strict_file_policy,
)
from gateway.core.telemetry import (  # noqa: E402
    AuditLedger,
    LocalHiddenItem,
    LocalShieldEvent,
    LocalShieldEventLog,
    TelemetrySecurityError,
    build_audit_record,
    serialize_audit_entry,
)


class CanonicalControlCenterSettingsTests(unittest.TestCase):
    def test_defaults_and_roundtrip_all_nine_canonical_fields(self) -> None:
        s = ControlCenterSettings()
        self.assertTrue(s.sandbox_prefer_deterministic_tables)
        self.assertTrue(s.sandbox_allow_exec)
        self.assertTrue(s.sandbox_allow_subagents)
        self.assertEqual(s.sandbox_subagent_max_parallel, 3)
        self.assertEqual(s.sandbox_edit_approval, "ask")
        self.assertTrue(s.sandbox_allow_edits)
        self.assertEqual(s.sandbox_git_mode, "ask")
        self.assertEqual(s.sandbox_action_approval, "auto_safe")
        self.assertEqual(s.sandbox_harness_mode, "portable")
        self.assertTrue(s.mirror_auto_onboard_projects)
        self.assertEqual(s.comms_personal_mode, "on_demand")
        self.assertEqual(s.browser_interaction_mode, "read_only")
        self.assertEqual(s.desktop_control_mode, "off")
        self.assertEqual(s.sandbox_max_wall_seconds, 900)
        self.assertEqual(s.strict_file_policy, "auto_local")
        self.assertEqual(s.reconciler_review_mode, "auto")
        self.assertEqual(s.mirror_strict_allowlist, ())
        self.assertEqual(s.normie_preset, "balanced")

        d = s.to_dict()
        restored = ControlCenterSettings.from_dict(d)
        self.assertEqual(restored.sandbox_prefer_deterministic_tables, s.sandbox_prefer_deterministic_tables)
        self.assertEqual(restored.sandbox_allow_exec, s.sandbox_allow_exec)
        self.assertEqual(restored.sandbox_allow_subagents, s.sandbox_allow_subagents)
        self.assertEqual(restored.sandbox_subagent_max_parallel, s.sandbox_subagent_max_parallel)
        self.assertEqual(restored.sandbox_edit_approval, s.sandbox_edit_approval)
        self.assertEqual(restored.sandbox_git_mode, s.sandbox_git_mode)
        self.assertEqual(restored.sandbox_action_approval, s.sandbox_action_approval)
        self.assertEqual(restored.sandbox_harness_mode, "portable")
        self.assertEqual(restored.mirror_auto_onboard_projects, s.mirror_auto_onboard_projects)
        self.assertEqual(restored.comms_personal_mode, s.comms_personal_mode)
        self.assertEqual(restored.browser_interaction_mode, s.browser_interaction_mode)
        self.assertEqual(restored.desktop_control_mode, s.desktop_control_mode)
        self.assertEqual(restored.sandbox_max_wall_seconds, 900)
        self.assertEqual(restored.strict_file_policy, "auto_local")
        self.assertEqual(restored.reconciler_review_mode, "auto")
        self.assertEqual(restored.mirror_strict_allowlist, ())

    def test_backwards_compatibility_with_legacy_settings_json(self) -> None:
        legacy_payload = {
            "schema_version": "privacy_control_center.v1",
            "posture": "balanced",
            "default_preset": "safe-frontier",
            "sandbox_allow_edits": False,
            "custom_strip_terms": ["ProjectKestrel"],
        }
        loaded = ControlCenterSettings.from_dict(legacy_payload)
        self.assertFalse(loaded.sandbox_allow_edits)
        self.assertEqual(loaded.sandbox_edit_approval, "read_only")
        self.assertTrue(loaded.sandbox_prefer_deterministic_tables)
        self.assertTrue(loaded.sandbox_allow_exec)
        self.assertEqual(loaded.sandbox_git_mode, "ask")
        self.assertEqual(loaded.sandbox_action_approval, "auto_safe")
        self.assertEqual(loaded.sandbox_harness_mode, "portable")
        self.assertTrue(loaded.mirror_auto_onboard_projects)
        self.assertEqual(loaded.comms_personal_mode, "on_demand")
        self.assertEqual(loaded.browser_interaction_mode, "read_only")
        self.assertEqual(loaded.desktop_control_mode, "off")
        self.assertEqual(loaded.sandbox_max_wall_seconds, 900)
        self.assertEqual(loaded.strict_file_policy, "auto_local")
        self.assertEqual(loaded.reconciler_review_mode, "auto")
        self.assertEqual(loaded.mirror_strict_allowlist, ())

    def test_retired_keys_ignored_on_load_dropped_from_output_and_unknown_still_rejected(self) -> None:
        expected_retired = frozenset({
            "require_confirmation_gate",
            "browser_canvas_handoff_mode",
            "local_digest_model",
            "local_embed_url",
            "local_embed_model",
            "local_rerank_url",
            "local_rerank_model",
            "reranker_noise_floor",
            "strict_chunk_prune_threshold",
        })
        self.assertEqual(RETIRED_CONTROL_CENTER_KEYS, expected_retired)

        legacy_retired = {
            "require_confirmation_gate": False,
            "browser_canvas_handoff_mode": "allow_frontier",
            "local_digest_model": "old-digest-7b",
            "local_embed_url": "http://127.0.0.1:8081",
            "local_embed_model": "old-embed",
            "local_rerank_url": "http://127.0.0.1:8082",
            "local_rerank_model": "old-rerank",
            "reranker_noise_floor": 0.02,
            "strict_chunk_prune_threshold": 0.15,
        }

        # 1. Direct from_dict ignores all 9 retired keys and never emits them in to_dict()
        loaded = ControlCenterSettings.from_dict({**legacy_retired, "posture": "balanced", "qi_warning_threshold": 2})
        out_dict = loaded.to_dict()
        self.assertEqual(loaded.qi_warning_threshold, 2)
        for retired_key in expected_retired:
            self.assertNotIn(retired_key, out_dict)
            self.assertFalse(hasattr(loaded, retired_key))

        # 2. Genuinely unknown / typo keys still fail closed
        with self.assertRaises(ControlCenterValidationError):
            ControlCenterSettings.from_dict({**legacy_retired, "foo_bar_invalid": True})

        # 3. Loading a legacy control-center.json from disk succeeds cleanly and drops retired keys on persist/rollback
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "control-center.json"
            legacy_disk = {
                "schema_version": "privacy_control_center.v1",
                "settings": {
                    "posture": "balanced",
                    "custom_strip_terms": ["ProjectKestrel"],
                    **legacy_retired,
                },
                "history": [
                    {"posture": "strict", **legacy_retired},
                ],
            }
            fd = os.open(cfg_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                os.fchmod(fd, 0o600)
                os.write(fd, json.dumps(legacy_disk).encode("utf-8"))
            finally:
                os.close(fd)

            store = ControlCenterStore(cfg_path)
            cur = store.get().to_dict()
            self.assertEqual(cur["custom_strip_terms"], ["ProjectKestrel"])
            for retired_key in expected_retired:
                self.assertNotIn(retired_key, cur)

            # Updating and rolling back never re-introduces retired keys
            store.update({"qi_warning_threshold": 4, **legacy_retired})
            persisted = json.loads(cfg_path.read_text(encoding="utf-8"))
            for retired_key in expected_retired:
                self.assertNotIn(retired_key, persisted["settings"])
                for snap in persisted["history"]:
                    self.assertNotIn(retired_key, snap)

            rolled = store.rollback().to_dict()
            self.assertEqual(rolled["posture"], "balanced")
            for retired_key in expected_retired:
                self.assertNotIn(retired_key, rolled)

        # 4. probe_local_endpoints probes only local_chat and local_vision (zero 8081/8082 probes)
        probed_urls: list[str] = []

        class _FakeOpener:
            def open(self, req, timeout=None):  # noqa: ANN001, ARG002
                probed_urls.append(req.full_url)
                raise OSError("connection refused")

        health = probe_local_endpoints(ControlCenterSettings(), opener=_FakeOpener())  # type: ignore[arg-type]
        self.assertEqual(set(health.keys()), {"checked_at", "local_chat", "local_vision"})
        self.assertNotIn("local_embed", health)
        self.assertNotIn("local_rerank", health)
        self.assertTrue(all(":8081" not in u and ":8082" not in u for u in probed_urls), probed_urls)

    def test_wall_clock_strict_policy_and_allowlist_validation(self) -> None:
        # Valid wall-clock limits [30, 900]
        for valid_sec in (30, 120, 300, 600, 900):
            cfg = ControlCenterSettings.from_dict({"sandbox_max_wall_seconds": valid_sec})
            self.assertEqual(cfg.sandbox_max_wall_seconds, valid_sec)
        for bad_sec in (0, 29, 901, 1200, True, "900", 900.5):
            with self.assertRaises(ControlCenterValidationError, msg=f"Should reject {bad_sec!r}"):
                ControlCenterSettings.from_dict({"sandbox_max_wall_seconds": bad_sec})

        # Valid strict_file_policy values (including explicit route_zdr and ask_case_by_case opt-ins)
        self.assertEqual(
            set(VALID_STRICT_FILE_POLICIES),
            {"auto_local", "block_and_notify", "route_zdr", "ask_case_by_case", "allow_masked"},
        )
        self.assertEqual(set(STRICT_FILE_POLICY_METADATA.keys()), set(VALID_STRICT_FILE_POLICIES))
        self.assertTrue(STRICT_FILE_POLICY_METADATA["route_zdr"]["explicit_opt_in"])
        self.assertTrue(STRICT_FILE_POLICY_METADATA["ask_case_by_case"]["explicit_opt_in"])
        for pol in VALID_STRICT_FILE_POLICIES:
            cfg = ControlCenterSettings.from_dict({"strict_file_policy": pol})
            self.assertEqual(cfg.strict_file_policy, pol)
            self.assertEqual(ControlCenterSettings.from_dict(cfg.to_dict()).strict_file_policy, pol)
        for bad_pol in ("send_raw", "", 42, None, True):
            with self.assertRaises(ControlCenterValidationError):
                ControlCenterSettings.from_dict({"strict_file_policy": bad_pol})

        # Lockdown clamps cloud-capable strict_file_policy options -> block_and_notify
        for cloud_pol in ("allow_masked", "route_zdr", "ask_case_by_case"):
            locked = ControlCenterSettings.from_dict({"posture": "lockdown", "strict_file_policy": cloud_pol})
            self.assertEqual(locked.strict_file_policy, "block_and_notify", cloud_pol)
        locked_local = ControlCenterSettings.from_dict({"posture": "lockdown", "strict_file_policy": "auto_local"})
        self.assertEqual(locked_local.strict_file_policy, "auto_local")

        # route_zdr fails closed unless BOTH openweight_zdr_enabled=True AND zdr_upstream_configured=True
        zdr_off = ControlCenterSettings.from_dict({"strict_file_policy": "route_zdr", "openweight_zdr_enabled": False})
        self.assertEqual(zdr_off.effective_strict_file_policy(zdr_upstream_configured=True), "block_and_notify")
        self.assertEqual(resolve_effective_strict_file_policy(zdr_off, zdr_upstream_configured=False), "block_and_notify")

        zdr_on_no_upstream = ControlCenterSettings.from_dict(
            {"strict_file_policy": "route_zdr", "openweight_zdr_enabled": True, "openweight_zdr_model": "z-ai/glm-5.3"}
        )
        self.assertEqual(zdr_on_no_upstream.effective_strict_file_policy(zdr_upstream_configured=False), "block_and_notify")
        self.assertEqual(zdr_on_no_upstream.effective_strict_file_policy(zdr_upstream_configured=True), "route_zdr")

        # Default ZDR without strict_file_policy="route_zdr" keeps STRICT files local/blocked
        zdr_default = ControlCenterSettings.from_dict({"openweight_zdr_enabled": True})
        self.assertEqual(zdr_default.strict_file_policy, "auto_local")
        self.assertEqual(zdr_default.effective_strict_file_policy(zdr_upstream_configured=True), "auto_local")

        # Presets: maximum_privacy & strict default to block_and_notify + always; balanced & full_assistant -> auto_local + auto
        self.assertEqual(ControlCenterSettings.default_for_preset("maximum_privacy").strict_file_policy, "block_and_notify")
        self.assertEqual(ControlCenterSettings.default_for_posture("strict").strict_file_policy, "block_and_notify")
        self.assertEqual(ControlCenterSettings.default_for_preset("balanced").strict_file_policy, "auto_local")
        self.assertEqual(ControlCenterSettings.default_for_preset("full_assistant").strict_file_policy, "auto_local")

        # reconciler_review_mode validation, preset defaults, and persistence round-trip
        self.assertEqual(VALID_RECONCILER_REVIEW_MODES, ("off", "auto", "always"))
        self.assertEqual(ControlCenterSettings.default_for_preset("maximum_privacy").reconciler_review_mode, "always")
        self.assertEqual(ControlCenterSettings.default_for_posture("lockdown").reconciler_review_mode, "always")
        self.assertEqual(ControlCenterSettings.default_for_posture("strict").reconciler_review_mode, "always")
        self.assertEqual(ControlCenterSettings.default_for_preset("balanced").reconciler_review_mode, "auto")
        self.assertEqual(ControlCenterSettings.default_for_preset("full_assistant").reconciler_review_mode, "auto")
        for rec_mode in VALID_RECONCILER_REVIEW_MODES:
            cfg_rec = ControlCenterSettings.from_dict({"reconciler_review_mode": rec_mode})
            self.assertEqual(cfg_rec.reconciler_review_mode, rec_mode)
            self.assertEqual(ControlCenterSettings.from_dict(cfg_rec.to_dict()).reconciler_review_mode, rec_mode)
        for bad_rec in ("never", "manual", "", 99, None, False):
            with self.assertRaises(ControlCenterValidationError, msg=f"Should reject {bad_rec!r}"):
                ControlCenterSettings.from_dict({"reconciler_review_mode": bad_rec})
        with tempfile.TemporaryDirectory() as td:
            store_path = Path(td) / "cc-roundtrip.json"
            st1 = ControlCenterStore(path=store_path)
            st1.update({"reconciler_review_mode": "off", "strict_file_policy": "ask_case_by_case"})
            st2 = ControlCenterStore(path=store_path)
            self.assertEqual(st2.get().reconciler_review_mode, "off")
            self.assertEqual(st2.get().strict_file_policy, "ask_case_by_case")

            # Dangling symlink at control_settings_path must fail closed on read (never silently return defaults).
            dangling_path = Path(td) / "dangling-cc.json"
            dangling_path.symlink_to(Path(td) / "does-not-exist.json")
            with self.assertRaises(TelemetrySecurityError):
                ControlCenterStore(path=dangling_path)

        # Valid mirror_strict_allowlist normalization and deduplication
        allow_cfg = ControlCenterSettings.from_dict(
            {"mirror_strict_allowlist": ["./health/summary.md", "journal/2026-*.md", "health/summary.md"]}
        )
        self.assertEqual(allow_cfg.mirror_strict_allowlist, ("health/summary.md", "journal/2026-*.md"))

        # Valid mirror_strict_allowlist accepts 250+ entries (up to 1000) cleanly
        allow_250 = ControlCenterSettings.from_dict(
            {"mirror_strict_allowlist": [f"notes/f{i}.md" for i in range(250)]}
        )
        self.assertEqual(len(allow_250.mirror_strict_allowlist), 250)
        allow_1000 = ControlCenterSettings.from_dict(
            {"mirror_strict_allowlist": [f"notes/f{i}.md" for i in range(1000)]}
        )
        self.assertEqual(len(allow_1000.mirror_strict_allowlist), 1000)

        # Reject unsafe allowlist paths (traversal, absolute, tilde, drive, .git, control chars, >1000 entries)
        for bad_allow in (
            ["../outside.md"],
            ["health/../secrets.md"],
            ["/etc/passwd"],
            ["\\windows\\system.ini"],
            ["~/private.md"],
            ["C:/secret.txt"],
            [".git/config"],
            ["health/bad\x00file.md"],
            ["health/bad\nfile.md"],
            ["health/bad\x1bfile.md"],
            [f"notes/f{i}.md" for i in range(1001)],
        ):
            with self.assertRaises(ControlCenterValidationError, msg=f"Should reject {bad_allow!r}"):
                ControlCenterSettings.from_dict({"mirror_strict_allowlist": bad_allow})

    def test_control_center_store_persists_and_reloads_1000_allowlist_entries_across_10_updates(self) -> None:
        from unittest.mock import patch
        import gateway.core.control_center as cc_mod

        with tempfile.TemporaryDirectory() as td:
            settings_path = Path(td) / "control_center.json"
            store = ControlCenterStore(path=settings_path)
            # 1000 60-char allowlist entries across 10 consecutive updates (populates full history).
            for round_idx in range(10):
                entries = [
                    f"notes/group_{round_idx:02d}/item_{i:04d}_{'a' * 33}.md"
                    for i in range(1000)
                ]
                self.assertTrue(all(len(e) >= 60 for e in entries))
                store.update({"mirror_strict_allowlist": entries})

            self.assertLessEqual(settings_path.stat().st_size, cc_mod.MAX_SETTINGS_FILE_BYTES)
            reloaded = ControlCenterStore(path=settings_path)
            self.assertEqual(len(reloaded.get().mirror_strict_allowlist), 1000)
            self.assertEqual(
                reloaded.get().mirror_strict_allowlist[0],
                f"notes/group_09/item_0000_{'a' * 33}.md",
            )

            # History trimming fallback: if serialized JSON with full history exceeds MAX_SETTINGS_FILE_BYTES,
            # _persist_locked trims oldest history snapshots so the file ALWAYS stays reloadable.
            trim_path = Path(td) / "trimmed.json"
            trim_store = ControlCenterStore(path=trim_path)
            for idx in range(5):
                trim_store.update(
                    {
                        "mirror_strict_allowlist": [
                            f"notes/r{idx}/entry_{j:03d}_{'b' * 40}.md" for j in range(40)
                        ]
                    }
                )
            single_snapshot_size = len(
                json.dumps(
                    {
                        "schema_version": cc_mod.CONTROL_CENTER_SCHEMA_VERSION,
                        "settings": trim_store.get().to_dict(),
                        "history": [],
                    },
                    indent=2,
                ).encode("utf-8")
            )
            tight_limit = single_snapshot_size + 2048
            with patch.object(cc_mod, "MAX_SETTINGS_FILE_BYTES", tight_limit):
                trim_store.update(
                    {
                        "mirror_strict_allowlist": [
                            f"notes/r9/entry_{j:03d}_{'b' * 40}.md" for j in range(40)
                        ]
                    }
                )
                self.assertLessEqual(trim_path.stat().st_size, tight_limit)
                reloaded_trim = ControlCenterStore(path=trim_path)
                self.assertEqual(len(reloaded_trim.get().mirror_strict_allowlist), 40)

            # If even history=[] exceeds MAX_SETTINGS_FILE_BYTES, update fails closed with
            # ControlCenterValidationError and never corrupts the on-disk file or in-memory state.
            prev_before_fail = trim_store.get().mirror_strict_allowlist
            with patch.object(cc_mod, "MAX_SETTINGS_FILE_BYTES", 512):
                with self.assertRaises(ControlCenterValidationError):
                    trim_store.update({"mirror_strict_allowlist": ["notes/too-small-limit.md"]})
            self.assertEqual(trim_store.get().mirror_strict_allowlist, prev_before_fail)

    def test_sandbox_edit_approval_and_allow_edits_coherence(self) -> None:
        # Direct construction coherence
        s1 = ControlCenterSettings(sandbox_allow_edits=False)
        self.assertFalse(s1.sandbox_allow_edits)
        self.assertEqual(s1.sandbox_edit_approval, "read_only")

        s2 = ControlCenterSettings(sandbox_edit_approval="read_only")
        self.assertFalse(s2.sandbox_allow_edits)
        self.assertEqual(s2.sandbox_edit_approval, "read_only")

        s3 = ControlCenterSettings(sandbox_edit_approval="auto_apply")
        self.assertTrue(s3.sandbox_allow_edits)
        self.assertEqual(s3.sandbox_edit_approval, "auto_apply")

        # Partial patches keep both fields synchronized
        s4 = s3.apply_patch({"sandbox_allow_edits": False})
        self.assertFalse(s4.sandbox_allow_edits)
        self.assertEqual(s4.sandbox_edit_approval, "read_only")

        s5 = s4.apply_patch({"sandbox_allow_edits": True})
        self.assertTrue(s5.sandbox_allow_edits)
        self.assertEqual(s5.sandbox_edit_approval, "ask")

        s6 = s4.apply_patch({"sandbox_edit_approval": "auto_apply"})
        self.assertTrue(s6.sandbox_allow_edits)
        self.assertEqual(s6.sandbox_edit_approval, "auto_apply")

        # Full-form legacy save toggling only sandbox_allow_edits
        full_form = s3.to_dict()
        full_form["sandbox_allow_edits"] = False
        s7 = ControlCenterSettings.from_dict(full_form, defaults=s3)
        self.assertFalse(s7.sandbox_allow_edits)
        self.assertEqual(s7.sandbox_edit_approval, "read_only")

    def test_validation_rejects_invalid_enum_and_boolean_values(self) -> None:
        bad_patches = [
            {"sandbox_prefer_deterministic_tables": "yes"},
            {"sandbox_allow_exec": 1},
            {"mirror_auto_onboard_projects": "true"},
            {"sandbox_edit_approval": "yolo"},
            {"sandbox_git_mode": "force_push"},
            {"sandbox_action_approval": "allow_all"},
            {"sandbox_harness_mode": "unsafe_direct"},
            {"sandbox_harness_mode": 42},
            {"comms_personal_mode": "always"},
            {"browser_interaction_mode": "unrestricted"},
            {"desktop_control_mode": "full_root"},
            {"normie_preset": "unknown_preset"},
            {"normie_preset": 123},
        ]
        for patch in bad_patches:
            with self.assertRaises(ControlCenterValidationError, msg=f"Should reject {patch!r}"):
                ControlCenterSettings.from_dict(patch)

        # Every declared enum value is accepted cleanly.
        for val in VALID_SANDBOX_EDIT_APPROVALS:
            ControlCenterSettings.from_dict({"sandbox_edit_approval": val})
        for val in VALID_SANDBOX_GIT_MODES:
            ControlCenterSettings.from_dict({"sandbox_git_mode": val})
        for val in VALID_SANDBOX_ACTION_APPROVALS:
            ControlCenterSettings.from_dict({"sandbox_action_approval": val})
        for val in VALID_SANDBOX_HARNESS_MODES:
            cfg_h = ControlCenterSettings.from_dict({"sandbox_harness_mode": val})
            self.assertEqual(cfg_h.sandbox_harness_mode, val)
        # Lockdown clamps native_antigravity / auto back to portable (0 cloud bytes)
        locked_h = ControlCenterSettings.from_dict(
            {"posture": "lockdown", "sandbox_harness_mode": "native_antigravity"}
        )
        self.assertEqual(locked_h.sandbox_harness_mode, "portable")
        for val in VALID_COMMS_PERSONAL_MODES:
            ControlCenterSettings.from_dict({"comms_personal_mode": val})
        for val in VALID_BROWSER_INTERACTION_MODES:
            ControlCenterSettings.from_dict({"browser_interaction_mode": val})
        for val in VALID_DESKTOP_CONTROL_MODES:
            ControlCenterSettings.from_dict({"desktop_control_mode": val})

    def test_three_normie_presets_and_legacy_preset_aliases_keep_safety_floor(self) -> None:
        self.assertEqual(VALID_NORMIE_PRESETS, ("maximum_privacy", "balanced", "full_assistant"))
        self.assertEqual(set(NORMIE_PRESETS.keys()), set(VALID_NORMIE_PRESETS))

        max_priv = ControlCenterSettings.default_for_preset("maximum_privacy")
        self.assertEqual(max_priv.posture, "lockdown")
        self.assertEqual(max_priv.normie_preset, "maximum_privacy")
        self.assertEqual(max_priv.default_preset, Preset.LOCAL.value)
        self.assertFalse(max_priv.sandbox_allow_exec)
        self.assertFalse(max_priv.sandbox_allow_subagents)
        self.assertFalse(max_priv.sandbox_allow_edits)
        self.assertEqual(max_priv.sandbox_edit_approval, "read_only")
        self.assertEqual(max_priv.sandbox_git_mode, "off")
        self.assertEqual(max_priv.comms_personal_mode, "off")
        self.assertEqual(max_priv.browser_interaction_mode, "off")
        self.assertEqual(max_priv.desktop_control_mode, "off")

        bal = ControlCenterSettings.default_for_preset("balanced")
        self.assertEqual(bal.posture, "balanced")
        self.assertEqual(bal.normie_preset, "balanced")
        self.assertTrue(bal.sandbox_allow_exec)
        self.assertTrue(bal.sandbox_allow_subagents)
        self.assertEqual(bal.sandbox_subagent_max_parallel, 3)
        self.assertEqual(bal.sandbox_edit_approval, "ask")
        self.assertEqual(bal.sandbox_git_mode, "ask")
        self.assertEqual(bal.browser_interaction_mode, "read_only")
        self.assertEqual(bal.desktop_control_mode, "off")

        full_a = ControlCenterSettings.default_for_preset("full_assistant")
        conv = ControlCenterSettings.default_for_preset("convenience")
        self.assertEqual(full_a.posture, "fast")
        self.assertEqual(conv.posture, "fast")
        self.assertEqual(full_a.normie_preset, "full_assistant")
        self.assertEqual(full_a.sandbox_edit_approval, "auto_apply")
        self.assertTrue(full_a.sandbox_allow_subagents)
        self.assertEqual(full_a.sandbox_subagent_max_parallel, 3)
        self.assertEqual(full_a.sandbox_git_mode, "auto_commit")
        self.assertEqual(full_a.browser_interaction_mode, "interactive_confirm")
        self.assertEqual(full_a.desktop_control_mode, "interactive_confirm")
        self.assertEqual(conv.sandbox_edit_approval, "auto_apply")

        strict_p = ControlCenterSettings.default_for_preset("strict")
        self.assertEqual(strict_p.posture, "strict")
        self.assertEqual(strict_p.comms_personal_mode, "ask_first")
        self.assertEqual(strict_p.sandbox_action_approval, "ask_always")

        # Hard safety floor remains permanently locked to strip across all presets!
        for cfg in (max_priv, bal, full_a, conv, strict_p):
            for locked in HARD_LOCKED_STRIP_ENTITIES:
                self.assertEqual(cfg.entity_policies[locked], "strip")

        # Applying normie_preset via ControlCenterStore persists cleanly at 0600.
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "settings.json"
            store = ControlCenterStore(p)
            updated = store.update(
                {
                    "normie_preset": "full_assistant",
                    "sandbox_git_mode": "auto_commit_and_push",
                    "sandbox_harness_mode": "auto",
                }
            )
            self.assertEqual(updated.sandbox_git_mode, "auto_commit_and_push")
            self.assertEqual(updated.sandbox_harness_mode, "auto")
            self.assertEqual(updated.browser_interaction_mode, "interactive_confirm")
            self.assertEqual(stat.S_IMODE(os.lstat(p).st_mode), 0o600)

            reloaded = ControlCenterStore(p).get()
            self.assertEqual(reloaded.sandbox_git_mode, "auto_commit_and_push")
            self.assertEqual(reloaded.sandbox_harness_mode, "auto")
            self.assertEqual(reloaded.desktop_control_mode, "interactive_confirm")

    def test_subagent_policy_controls_validation_and_lockdown_clamping(self) -> None:
        self.assertEqual(DEFAULT_SANDBOX_SUBAGENT_MAX_PARALLEL, 3)
        self.assertEqual(MAX_SANDBOX_SUBAGENT_MAX_PARALLEL, 5)
        self.assertEqual(ControlCenterSettings().sandbox_subagent_max_parallel, 3)

        # Defaults & valid values 1..5
        for max_p in (1, 2, 3, 4, 5):
            cfg = ControlCenterSettings.from_dict(
                {"sandbox_allow_subagents": True, "sandbox_subagent_max_parallel": max_p}
            )
            self.assertTrue(cfg.sandbox_allow_subagents)
            self.assertEqual(cfg.sandbox_subagent_max_parallel, max_p)

        cfg_off = ControlCenterSettings.from_dict({"sandbox_allow_subagents": False})
        self.assertFalse(cfg_off.sandbox_allow_subagents)

        # Reject non-bool sandbox_allow_subagents
        for bad_bool in ("true", "false", 1, 0, None, []):
            with self.assertRaises(ControlCenterValidationError, msg=f"Should reject {bad_bool!r}"):
                ControlCenterSettings.from_dict({"sandbox_allow_subagents": bad_bool})

        # Reject bools, non-ints, and out-of-range values for sandbox_subagent_max_parallel (1..5 hard cap)
        for bad_max in (True, False, 0, -1, 6, 10, 2.5, "2", None):
            with self.assertRaises(ControlCenterValidationError, msg=f"Should reject {bad_max!r}"):
                ControlCenterSettings.from_dict({"sandbox_subagent_max_parallel": bad_max})

        # Lockdown / maximum_privacy forces sandbox_allow_subagents=False even if form passes True
        locked_override = ControlCenterSettings.from_dict(
            {"posture": "lockdown", "sandbox_allow_subagents": True}
        )
        self.assertFalse(locked_override.sandbox_allow_subagents)
        self.assertFalse(ControlCenterSettings.default_for_preset("maximum_privacy").sandbox_allow_subagents)
        self.assertFalse(ControlCenterSettings.default_for_posture("lockdown").sandbox_allow_subagents)
        self.assertTrue(ControlCenterSettings.default_for_preset("balanced").sandbox_allow_subagents)
        self.assertTrue(ControlCenterSettings.default_for_preset("full_assistant").sandbox_allow_subagents)

    def test_compute_recommendations_actionable_now_to_upgrade_and_plain_terms(self) -> None:
        import re

        retired_re = re.compile(
            r"airlock|control center|reconciler|hard safety floor|always stripped|name scorer|"
            r"clean room|masked sandbox|privacy mcp|sidecar|mirror diff|staged proposal|egress|"
            r"re-?hydrat|\b(?:your|the|this|own) gateway\b|STRICT (?:notes?|work|routing|files?)",
            re.I,
        )
        noisy_analytics = {
            "kpis": {"strict_total": 12, "strict_zero_egress_pct": 25.0},
            "block_reasons": [{"code": "outbound_leak_blocked", "count": 7}],
        }

        # 1. Obscure math tips & passive historical log counters are NOT emitted
        s_clean = ControlCenterSettings(
            custom_strip_terms=("ProjectKestrel",),
            strict_file_policy="auto_local",
            reconciler_review_mode="auto",
            mirror_auto_onboard_projects=True,
            sandbox_allow_subagents=True,
            airlock_mode="typed_token",
        )
        recs_clean = compute_recommendations(noisy_analytics, s_clean)
        clean_ids = {r["id"] for r in recs_clean}
        self.assertEqual(clean_ids, {"all_checks_healthy"})
        for forbidden_id in (
            "tighten_strict_pruning",
            "enable_confirm_gate_after_leaks",
            "review_leak_blocks",
            "leak_guard_stopped",
        ):
            self.assertNotIn(forbidden_id, clean_ids)

        # 2. Private Files paused on disabled ZDR + off toggles + plausible_surrogate
        s_needs_upgrades = ControlCenterSettings(
            posture="balanced",
            strict_file_policy="route_zdr",
            openweight_zdr_enabled=False,
            reconciler_review_mode="off",
            sandbox_allow_edits=True,
            mirror_auto_onboard_projects=False,
            sandbox_allow_subagents=False,
            airlock_mode="plausible_surrogate",
            custom_strip_terms=(),
        )
        recs = compute_recommendations(noisy_analytics, s_needs_upgrades)
        by_id = {r["id"]: r for r in recs}

        expected_ids = {
            "strict_route_zdr_disabled",
            "enable_local_review_checker",
            "enable_auto_masked_mirrors",
            "enable_readonly_subagents",
            "prefer_typed_token_mode",
            "add_custom_strip_terms",
        }
        self.assertTrue(expected_ids.issubset(by_id.keys()), by_id.keys())

        # Check backward-compatible keys, Now -> With this upgrade format, stage hint, valid patches, zero jargon
        required_keys = {"id", "severity", "category", "title", "detail", "impact", "action_label", "patch", "stage"}
        for rec in recs:
            self.assertTrue(required_keys.issubset(rec.keys()), rec)
            self.assertIn("Now:", rec["detail"], rec["id"])
            self.assertIn("With this upgrade:", rec["detail"], rec["id"])
            for txt_key in ("title", "detail", "impact", "action_label"):
                val = rec.get(txt_key)
                if val:
                    self.assertNotRegex(val, retired_re, f"{rec['id']}.{txt_key} matched retired jargon: {val}")
            if rec["patch"] is not None:
                patched = s_needs_upgrades.apply_patch(rec["patch"])
                self.assertIsInstance(patched, ControlCenterSettings)

        self.assertEqual(by_id["strict_route_zdr_disabled"]["patch"], {"strict_file_policy": "auto_local"})
        self.assertEqual(by_id["enable_local_review_checker"]["patch"], {"reconciler_review_mode": "auto"})
        self.assertEqual(by_id["enable_auto_masked_mirrors"]["patch"], {"mirror_auto_onboard_projects": True})
        self.assertEqual(by_id["enable_readonly_subagents"]["patch"], {"sandbox_allow_subagents": True})
        self.assertEqual(by_id["prefer_typed_token_mode"]["patch"], {"airlock_mode": "typed_token"})

        # 3. Private Files blocked completely -> suggests Local LLM (0 cloud bytes)
        s_block_strict = ControlCenterSettings(
            strict_file_policy="block_and_notify",
            custom_strip_terms=("ProjectKestrel",),
        )
        recs_block = compute_recommendations({}, s_block_strict)
        by_id_block = {r["id"]: r for r in recs_block}
        self.assertIn("strict_files_use_local_llm", by_id_block)
        self.assertEqual(by_id_block["strict_files_use_local_llm"]["patch"], {"strict_file_policy": "auto_local"})
        self.assertIn("Local LLM (0 cloud bytes)", by_id_block["strict_files_use_local_llm"]["detail"])

        # 3b. When local_chat_url is empty, strict_files_use_local_llm sets patch=None (opens config instead of blind switch)
        s_block_strict_no_local = ControlCenterSettings(
            strict_file_policy="block_and_notify",
            local_chat_url="",
            custom_strip_terms=("ProjectKestrel",),
        )
        recs_block_no_local = compute_recommendations({}, s_block_strict_no_local)
        by_id_block_no_local = {r["id"]: r for r in recs_block_no_local}
        self.assertIn("strict_files_use_local_llm", by_id_block_no_local)
        self.assertIsNone(by_id_block_no_local["strict_files_use_local_llm"]["patch"])
        self.assertIn("connect a Local LLM (0 cloud bytes)", by_id_block_no_local["strict_files_use_local_llm"]["detail"])

        # 4. Lockdown does NOT suggest turning on Auto Masked Mirrors or Subagents
        s_lockdown = ControlCenterSettings.default_for_posture("lockdown")
        recs_lock = compute_recommendations({}, s_lockdown)
        lock_ids = {r["id"] for r in recs_lock}
        self.assertNotIn("enable_auto_masked_mirrors", lock_ids)
        self.assertNotIn("enable_readonly_subagents", lock_ids)
        for rec in recs_lock:
            for txt_key in ("title", "detail", "impact", "action_label"):
                val = rec.get(txt_key)
                if val:
                    self.assertNotRegex(val, retired_re)


class LocalShieldEventLogTests(unittest.TestCase):
    def test_ring_buffer_eviction_snapshot_filter_thread_safety_and_clear(self) -> None:
        log = LocalShieldEventLog(max_events=5)
        self.assertEqual(len(log), 0)

        for idx in range(8):
            prod = ("sandbox", "connector", "ops")[idx % 3]
            ev = log.record(
                product=prod,  # type: ignore[arg-type]
                summary=f"Request #{idx} protected locally",
                model="frontier-airlock",
                bytes_outbound=100 * idx,
                hidden_items=[
                    {
                        "label": "PERSON",
                        "original": f"Elena Lindqvist {idx}",
                        "placeholder": f"<<PERSON_abc123_{idx + 1}>>",
                        "action": "masked",
                    },
                    LocalHiddenItem(
                        label="SECRET",
                        original=f"sk-proj-syntheticKey{idx:012d}",
                        placeholder="[SECRET_REDACTED]",
                        action="stripped",
                    ),
                ],
            )
            self.assertTrue(ev["event_id"])
            self.assertTrue(ev["timestamp"])
            self.assertEqual(ev["product"], prod)
            self.assertEqual(len(ev["hidden_items"]), 2)

        self.assertEqual(len(log), 5)
        snap_all = log.snapshot()
        self.assertEqual(len(snap_all), 5)
        # Newest-first ordering (#7 down to #3)
        self.assertIn("#7", snap_all[0]["summary"])
        self.assertIn("#3", snap_all[-1]["summary"])
        self.assertEqual(snap_all[0]["hidden_items"][0]["original"], "Elena Lindqvist 7")
        self.assertEqual(snap_all[0]["hidden_items"][1]["action"], "stripped")

        self.assertEqual(len(log.snapshot(limit=2)), 2)
        ops_only = log.snapshot(product="ops")
        self.assertTrue(all(e["product"] == "ops" for e in ops_only))

        # Concurrent writes stay thread-safe and bounded.
        errors: list[Exception] = []

        def _worker(tid: int) -> None:
            try:
                for j in range(10):
                    log.record(
                        product="sandbox",
                        summary=f"t{tid}-j{j}",
                        model="m",
                        bytes_outbound=j,
                        hidden_items=[{"label": "EMAIL", "original": "a@b.example", "placeholder": "<<EMAIL_a_1>>", "action": "masked"}],
                    )
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(t,)) for t in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(len(log), 5)

        cleared = log.clear()
        self.assertEqual(cleared, 5)
        self.assertEqual(len(log), 0)
        self.assertEqual(log.snapshot(), [])

    def test_optional_0600_nofollow_persistence_and_symlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            shield_path = root / "state" / "shield_events.json"
            log = LocalShieldEventLog(max_events=10, path=shield_path)
            log.record(
                LocalShieldEvent(
                    product="sandbox",
                    summary="Masked 1 person and stripped 1 IBAN",
                    model="frontier-airlock",
                    bytes_outbound=512,
                    hidden_items=(
                        LocalHiddenItem("PERSON", "Clara Vance", "<<PERSON_112233_1>>", "masked"),
                        LocalHiddenItem("IBAN", "NL91ABNA0417164300", "[IBAN_REDACTED]", "stripped"),
                    ),
                )
            )
            self.assertTrue(shield_path.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(shield_path).st_mode), 0o600)

            reloaded = LocalShieldEventLog(max_events=10, path=shield_path)
            items = reloaded.snapshot()
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["hidden_items"][0]["original"], "Clara Vance")
            self.assertEqual(items[0]["hidden_items"][1]["original"], "NL91ABNA0417164300")

            # clear() removes vivid items from disk too!
            reloaded.clear()
            raw_after = shield_path.read_text(encoding="utf-8")
            self.assertNotIn("Clara Vance", raw_after)
            self.assertNotIn("NL91ABNA0417164300", raw_after)
            self.assertEqual(LocalShieldEventLog(max_events=10, path=shield_path).snapshot(), [])

            # Symlink target must be refused fail-closed.
            sym_path = root / "evil_link.json"
            sym_path.symlink_to(shield_path)
            with self.assertRaises(TelemetrySecurityError):
                LocalShieldEventLog(max_events=10, path=sym_path)

    def test_audit_ledger_never_persists_raw_originals_or_hidden_items(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            audit_path = Path(td) / "audit.jsonl"
            ledger = AuditLedger(audit_path)
            decision = RoutingDecision(
                tier=Tier.TIER_3A_AIRLOCK,
                preset=Preset.SAFE_FRONTIER,
                reason="Airlock masked prompt cleanly.",
                leaves_machine_summary="512 bytes sent after Airlock masking.",
                fallback_policy=FORCED_LOCAL_FALLBACK,
                estimated_max_cost_usd=0.01,
                detected_sensitivity=SensitivityLevel.HIGH,
                trust_guarantee=TrustGuarantee.PSEUDONYMIZED_FRONTIER,
                selected_model="frontier-airlock",
            )
            rec = build_audit_record(
                request_id="req_strict_sep_1",
                routing=decision,
                outcome="ok",
                egress_bytes=512,
                entities_masked_counts={"PERSON": 1, "IBAN": 1},
                provider_calls_metadata=[
                    {
                        "provider_id": "frontier-airlock",
                        "original": "Clara Vance RAW_SHOULD_DROP",
                        "hidden_items": [
                            {
                                "label": "PERSON",
                                "original": "Clara Vance",
                                "placeholder": "<<PERSON_a1b2c3_1>>",
                                "action": "masked",
                            }
                        ],
                    }
                ],
            )
            ledger.record(rec)
            raw_jsonl = audit_path.read_text(encoding="utf-8")
            self.assertNotIn("Clara Vance", raw_jsonl)
            self.assertNotIn("RAW_SHOULD_DROP", raw_jsonl)
            self.assertNotIn("hidden_items", raw_jsonl)
            parsed = json.loads(raw_jsonl.strip())
            self.assertEqual(parsed["entities_masked_counts"], {"PERSON": 1, "IBAN": 1})

    def test_invalid_shield_event_fields_fail_closed(self) -> None:
        with self.assertRaises(ContractValidationError):
            LocalShieldEvent(product="invalid", summary="x")  # type: ignore[arg-type]
        with self.assertRaises(ContractValidationError):
            LocalHiddenItem(label="PERSON", original="Clara", placeholder="<<P>>", action="leaked")  # type: ignore[arg-type]
        with self.assertRaises(ContractValidationError):
            LocalShieldEventLog(max_events=0)

    def test_mirror_strict_additions_gliner_toggle_and_tee_default(self) -> None:
        base = ControlCenterSettings()
        self.assertEqual(base.mirror_strict_additions, ())
        self.assertTrue(base.gliner_auto_learn_enabled)
        self.assertEqual(RECOMMENDED_TEE_MODEL, "google/gemma-4-31b-it:tee")
        self.assertEqual(base.openweight_zdr_model, "google/gemma-4-31b-it:tee")
        self.assertGreaterEqual(len(CURATED_ZDR_TEE_MODELS), 1)
        self.assertEqual(CURATED_ZDR_TEE_MODELS[0]["id"], "google/gemma-4-31b-it:tee")
        self.assertTrue(CURATED_ZDR_TEE_MODELS[0]["tee_verified"])
        self.assertTrue(CURATED_ZDR_TEE_MODELS[0]["recommended"])

        # Normalization, deduplication, and 1000-entry cap for mirror_strict_additions
        patched = base.apply_patch(
            {
                "mirror_strict_additions": [
                    "./notes/private-drafts/**",
                    "docs/board-memo.md",
                    "notes/private-drafts/**",
                ],
                "gliner_auto_learn_enabled": False,
            }
        )
        self.assertEqual(
            patched.mirror_strict_additions,
            ("notes/private-drafts/**", "docs/board-memo.md"),
        )
        self.assertFalse(patched.gliner_auto_learn_enabled)

        # Round-trip through to_dict/from_dict and posture change preservation
        rebuilt = ControlCenterSettings.from_dict(patched.to_dict())
        self.assertEqual(rebuilt.mirror_strict_additions, patched.mirror_strict_additions)
        self.assertFalse(rebuilt.gliner_auto_learn_enabled)
        strict_posture = ControlCenterSettings.default_for_posture("strict", base=patched)
        self.assertEqual(strict_posture.mirror_strict_additions, patched.mirror_strict_additions)
        self.assertFalse(strict_posture.gliner_auto_learn_enabled)

        # Validation rejects unsafe patterns and non-bool gliner_auto_learn_enabled
        for bad_pat in (
            ["../outside.md"],
            ["/etc/passwd"],
            ["~/private.md"],
            [".git/HEAD"],
            ["bad\x00file.md"],
            ["a" * 261],
            [f"notes/f{i}.md" for i in range(1001)],
        ):
            with self.assertRaises(ControlCenterValidationError):
                ControlCenterSettings.from_dict({"mirror_strict_additions": bad_pat})

        for bad_bool in ("false", 0, 1, None, []):
            with self.assertRaises(ControlCenterValidationError):
                ControlCenterSettings.from_dict({"gliner_auto_learn_enabled": bad_bool})

        # Persistence in 0600 control-center.json
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "control-center.json"
            store = ControlCenterStore(path=cfg_path)
            store.update(
                {
                    "mirror_strict_additions": ["notes/private-drafts/**"],
                    "gliner_auto_learn_enabled": False,
                }
            )
            reloaded = ControlCenterStore(path=cfg_path).get()
            self.assertEqual(reloaded.mirror_strict_additions, ("notes/private-drafts/**",))
            self.assertFalse(reloaded.gliner_auto_learn_enabled)

            # v2_cli schema covers both new fields cleanly
            from gateway.v2_cli import build_control_settings_schema  # noqa: PLC0415

            schema = build_control_settings_schema(reloaded)
            self.assertIn("mirror_strict_additions", schema)
            self.assertEqual(schema["mirror_strict_additions"]["type"], "array")
            self.assertEqual(schema["mirror_strict_additions"]["current"], ["notes/private-drafts/**"])
            self.assertIn("gliner_auto_learn_enabled", schema)
            self.assertEqual(schema["gliner_auto_learn_enabled"]["type"], "boolean")
            self.assertFalse(schema["gliner_auto_learn_enabled"]["current"])

    def test_phase2_phase3_pseudonym_encryption_wire_remap_and_rotation_settings(self) -> None:
        from gateway.core.control_center import POSTURE_PRESETS  # noqa: PLC0415

        base = ControlCenterSettings()
        self.assertFalse(base.encrypt_pseudonym_maps)
        self.assertTrue(base.wire_token_remapping)
        self.assertEqual(base.mirror_rotation_days, 30)

        # POSTURE_PRESETS defaults for wire_token_remapping and mirror_rotation_days
        self.assertEqual(POSTURE_PRESETS["lockdown"]["mirror_rotation_days"], 14)
        self.assertEqual(POSTURE_PRESETS["strict"]["mirror_rotation_days"], 14)
        self.assertEqual(POSTURE_PRESETS["balanced"]["mirror_rotation_days"], 30)
        self.assertEqual(POSTURE_PRESETS["fast"]["mirror_rotation_days"], 30)
        for posture_name in ("lockdown", "strict", "balanced", "fast"):
            self.assertTrue(POSTURE_PRESETS[posture_name]["wire_token_remapping"])

        # Balanced / fast can disable wire_token_remapping and customize mirror_rotation_days
        patched = base.apply_patch(
            {
                "encrypt_pseudonym_maps": True,
                "wire_token_remapping": False,
                "mirror_rotation_days": 90,
            }
        )
        self.assertTrue(patched.encrypt_pseudonym_maps)
        self.assertFalse(patched.wire_token_remapping)
        self.assertEqual(patched.mirror_rotation_days, 90)

        # Round-trip to_dict / from_dict
        rebuilt = ControlCenterSettings.from_dict(patched.to_dict())
        self.assertTrue(rebuilt.encrypt_pseudonym_maps)
        self.assertFalse(rebuilt.wire_token_remapping)
        self.assertEqual(rebuilt.mirror_rotation_days, 90)

        # Posture switches preserve encrypt_pseudonym_maps, force wire_token_remapping in strict/lockdown,
        # and update mirror_rotation_days to posture defaults (14 in strict/lockdown, 30 in balanced/fast).
        strict_s = ControlCenterSettings.default_for_posture("strict", base=patched)
        self.assertTrue(strict_s.encrypt_pseudonym_maps)
        self.assertTrue(strict_s.wire_token_remapping)
        self.assertEqual(strict_s.mirror_rotation_days, 14)

        lockdown_s = ControlCenterSettings.default_for_posture("lockdown", base=patched)
        self.assertTrue(lockdown_s.encrypt_pseudonym_maps)
        self.assertTrue(lockdown_s.wire_token_remapping)
        self.assertEqual(lockdown_s.mirror_rotation_days, 14)

        fast_s = ControlCenterSettings.default_for_posture("fast", base=strict_s)
        self.assertTrue(fast_s.encrypt_pseudonym_maps)
        self.assertTrue(fast_s.wire_token_remapping)
        self.assertEqual(fast_s.mirror_rotation_days, 30)

        # Direct strict/lockdown instantiation or patch clamps wire_token_remapping=True
        self.assertTrue(ControlCenterSettings(posture="strict", wire_token_remapping=False).wire_token_remapping)
        self.assertTrue(ControlCenterSettings(posture="lockdown", wire_token_remapping=False).wire_token_remapping)
        self.assertTrue(strict_s.apply_patch({"wire_token_remapping": False}).wire_token_remapping)
        self.assertTrue(lockdown_s.apply_patch({"wire_token_remapping": False}).wire_token_remapping)

        # Manual-only 0 and max 365 are valid
        self.assertEqual(base.apply_patch({"mirror_rotation_days": 0}).mirror_rotation_days, 0)
        self.assertEqual(base.apply_patch({"mirror_rotation_days": 365}).mirror_rotation_days, 365)

        # Strict validation rejects non-bools and out-of-range rotation days
        for bad_bool in ("true", "false", 0, 1, None, []):
            with self.assertRaises(ControlCenterValidationError):
                ControlCenterSettings.from_dict({"encrypt_pseudonym_maps": bad_bool})
            with self.assertRaises(ControlCenterValidationError):
                ControlCenterSettings.from_dict({"wire_token_remapping": bad_bool})
        for bad_days in (-1, 366, True, False, 30.5, "30", None):
            with self.assertRaises(ControlCenterValidationError):
                ControlCenterSettings.from_dict({"mirror_rotation_days": bad_days})

        # Persistence in 0600 control-center.json + v2_cli schema 1:1 parity
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "control-center.json"
            store = ControlCenterStore(path=cfg_path)
            store.update(
                {
                    "encrypt_pseudonym_maps": True,
                    "wire_token_remapping": False,
                    "mirror_rotation_days": 14,
                }
            )
            reloaded = ControlCenterStore(path=cfg_path).get()
            self.assertTrue(reloaded.encrypt_pseudonym_maps)
            self.assertFalse(reloaded.wire_token_remapping)
            self.assertEqual(reloaded.mirror_rotation_days, 14)

            from gateway.v2_cli import build_control_settings_schema  # noqa: PLC0415

            schema = build_control_settings_schema(reloaded)
            self.assertEqual(schema["encrypt_pseudonym_maps"]["type"], "boolean")
            self.assertIs(schema["encrypt_pseudonym_maps"]["default"], False)
            self.assertIs(schema["encrypt_pseudonym_maps"]["current"], True)
            self.assertEqual(schema["wire_token_remapping"]["type"], "boolean")
            self.assertIs(schema["wire_token_remapping"]["default"], True)
            self.assertIs(schema["wire_token_remapping"]["current"], False)
            self.assertEqual(schema["mirror_rotation_days"]["type"], "integer")
            self.assertEqual(schema["mirror_rotation_days"]["min"], 0)
            self.assertEqual(schema["mirror_rotation_days"]["max"], 365)
            self.assertEqual(schema["mirror_rotation_days"]["default"], 30)
            self.assertEqual(schema["mirror_rotation_days"]["current"], 14)

            # P1 #1: reset() and rollback() preserve encrypt_pseudonym_maps atomically
            # without creating extra history drift or desyncing on-disk .enc/.json stores.
            store.update({"mirror_rotation_days": 60, "posture": "fast"})
            self.assertTrue(store.get().encrypt_pseudonym_maps)
            self.assertEqual(store.get().mirror_rotation_days, 60)
            self.assertEqual(store.get().posture, "fast")

            rolled1 = store.rollback()
            self.assertTrue(rolled1.encrypt_pseudonym_maps)
            self.assertEqual(rolled1.mirror_rotation_days, 14)

            # Rolling back across the snapshot where encrypt_pseudonym_maps was False STILL keeps True
            rolled2 = store.rollback()
            self.assertTrue(rolled2.encrypt_pseudonym_maps)
            self.assertEqual(rolled2.mirror_rotation_days, 30)

            # Reset restores defaults while preserving encrypt_pseudonym_maps=True (no extra history entry)
            store.update({"posture": "lockdown"})
            hist_before_reset = store.history_count()
            after_reset = store.reset()
            self.assertTrue(after_reset.encrypt_pseudonym_maps)
            self.assertEqual(after_reset.posture, "balanced")
            self.assertEqual(after_reset.mirror_rotation_days, 30)
            self.assertEqual(store.history_count(), min(hist_before_reset + 1, 10))
            self.assertTrue(ControlCenterStore(path=cfg_path).get().encrypt_pseudonym_maps)

            # And when encrypt_pseudonym_maps=False, rollback across a True snapshot preserves False
            store.update({"encrypt_pseudonym_maps": False})
            self.assertFalse(store.get().encrypt_pseudonym_maps)
            after_rb_false = store.rollback()
            self.assertFalse(after_rb_false.encrypt_pseudonym_maps)

    def test_tool_call_and_image_telemetry_sanitization_and_legacy_deserialization(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            audit_path = root / "audit_v2.jsonl"
            shield_path = root / "shield_v1.json"

            # 1. Legacy audit.jsonl row lacking Layer-B tool/image fields deserializes cleanly with 0 / {} defaults.
            legacy_row = {
                "schema_version": AUDIT_SCHEMA_VERSION,
                "trace_id": "tr_legacy_001",
                "timestamp": "2026-12-20T09:00:00Z",
                "request_id": "req_legacy_001",
                "pipeline_name": "privacy_proxy_v2",
                "preset": "safe-frontier",
                "selected_tier": "tier3a_airlock",
                "sensitivity": "high",
                "bytes_outbound": 256,
                "status": "ok",
                "leak_guard_passed": True,
                "entities_masked_counts": {"PERSON": 1},
            }
            audit_path.write_text(json.dumps(legacy_row) + "\n", encoding="utf-8")

            ledger = AuditLedger(audit_path)
            legacy_loaded = ledger.recent(limit=5)
            self.assertEqual(len(legacy_loaded), 1)
            self.assertEqual(legacy_loaded[0]["tool_calls_total"], 0)
            self.assertEqual(legacy_loaded[0]["tool_calls_restored"], 0)
            self.assertEqual(legacy_loaded[0]["tool_calls_kept_masked"], 0)
            self.assertEqual(legacy_loaded[0]["tool_sink_decisions"], {})
            self.assertEqual(legacy_loaded[0]["images_processed_local"], 0)

            # 2. Recording tool-call & local-image metadata persists counts while stripping smuggled args/secrets.
            decision = RoutingDecision(
                tier=Tier.TIER_3A_AIRLOCK,
                preset=Preset.SAFE_FRONTIER,
                reason="Airlock tool-call turn.",
                leaves_machine_summary="512 bytes sent after Airlock masking.",
                fallback_policy=FORCED_LOCAL_FALLBACK,
                estimated_max_cost_usd=0.01,
                detected_sensitivity=SensitivityLevel.HIGH,
                trust_guarantee=TrustGuarantee.PSEUDONYMIZED_FRONTIER,
                selected_model="frontier-airlock",
            )
            rec = build_audit_record(
                request_id="req_tools_002",
                routing=decision,
                outcome="ok",
                egress_bytes=512,
                entities_masked_counts={"PERSON": 2},
                provider_calls_metadata=[
                    {
                        "provider_id": "frontier-airlock",
                        "arguments": '{"secret":"RAW_ARGS_MUST_DROP"}',
                        "extracted_text": "RAW_OCR_MUST_DROP",
                    }
                ],
            )
            ledger.record(
                rec,
                tool_calls_total=3,
                tool_calls_restored=2,
                tool_calls_kept_masked=1,
                tool_sink_decisions={
                    "restored": 2,
                    "kept_masked_network_guard": 1,
                    "bad_smuggled_str": "RAW_SMUGGLED_PII",  # type: ignore[dict-item]
                    "INVALID KEY!!": 99,
                },
                images_processed_local=1,
            )
            raw_jsonl = audit_path.read_text(encoding="utf-8")
            self.assertNotIn("RAW_ARGS_MUST_DROP", raw_jsonl)
            self.assertNotIn("RAW_OCR_MUST_DROP", raw_jsonl)
            self.assertNotIn("RAW_SMUGGLED_PII", raw_jsonl)

            newest = ledger.recent(limit=5)[0]
            self.assertEqual(newest["tool_calls_total"], 3)
            self.assertEqual(newest["tool_calls_restored"], 2)
            self.assertEqual(newest["tool_calls_kept_masked"], 1)
            self.assertEqual(
                newest["tool_sink_decisions"],
                {"restored": 2, "kept_masked_network_guard": 1},
            )
            self.assertEqual(newest["images_processed_local"], 1)

            stats = ledger.summary_stats()
            self.assertEqual(stats["tool_calls_total"], 3)
            self.assertEqual(stats["tool_calls_restored"], 2)
            self.assertEqual(stats["tool_calls_kept_masked"], 1)
            self.assertEqual(stats["images_processed_local"], 1)
            self.assertEqual(
                stats["tool_sink_decisions"],
                {"restored": 2, "kept_masked_network_guard": 1},
            )

            # 3. LocalShieldEvent & LocalShieldEventLog persist strictly metadata-only tool_decisions + images_processed_local
            #    and load legacy shield_events.json rows cleanly.
            legacy_shield = {
                "schema_version": "local_shield_events.v1",
                "local_only": True,
                "max_events": 10,
                "events": [
                    {
                        "event_id": "sh_legacy_1",
                        "timestamp": "2026-12-20T09:00:00Z",
                        "product": "connector",
                        "summary": "Legacy event",
                        "model": "frontier-airlock",
                        "bytes_outbound": 100,
                        "hidden_items": [],
                    }
                ],
            }
            shield_path.write_text(json.dumps(legacy_shield) + "\n", encoding="utf-8")

            slog = LocalShieldEventLog(max_events=10, path=shield_path)
            self.assertEqual(len(slog), 1)
            self.assertEqual(slog.snapshot()[0]["tool_decisions"], [])
            self.assertEqual(slog.snapshot()[0]["images_processed_local"], 0)

            slog.record(
                product="connector",
                summary="Protected 1 item and evaluated 2 tool calls",
                model="frontier-airlock",
                bytes_outbound=512,
                tool_decisions=[
                    {
                        "tool_name": "WebFetch",
                        "canonical_tool_name": "webfetch",
                        "sink_policy": "none",
                        "decision": "kept_masked_network_guard",
                        "restored_count": 0,
                        "blocked_count": 1,
                        "mcp_server": None,
                        "matched_rule": "denied_tool:webfetch",
                        "arguments": "MUST_NEVER_PERSIST_ARGS",
                        "restored_arguments_json": "MUST_NEVER_PERSIST_RESTORED",
                    }
                ],
                images_processed_local=2,
            )
            disk_shield = shield_path.read_text(encoding="utf-8")
            self.assertNotIn("MUST_NEVER_PERSIST_ARGS", disk_shield)
            self.assertNotIn("MUST_NEVER_PERSIST_RESTORED", disk_shield)

            reloaded_slog = LocalShieldEventLog(max_events=10, path=shield_path)
            top = reloaded_slog.snapshot()[0]
            self.assertEqual(top["images_processed_local"], 2)
            self.assertEqual(len(top["tool_decisions"]), 1)
            self.assertEqual(top["tool_decisions"][0]["tool_name"], "WebFetch")
            self.assertEqual(top["tool_decisions"][0]["decision"], "kept_masked_network_guard")
            self.assertNotIn("arguments", top["tool_decisions"][0])

    def test_serialize_audit_entry_sums_multi_call_provider_metadata_accurately(self) -> None:
        """P2 #6: Omitted explicit kwargs sum tool/image counts and sink decisions across ALL provider_calls_metadata entries."""
        decision = RoutingDecision(
            tier=Tier.TIER_3A_AIRLOCK,
            preset=Preset.SAFE_FRONTIER,
            reason="Multi-call Airlock turn.",
            leaves_machine_summary="1024 bytes sent after Airlock masking.",
            fallback_policy=FORCED_LOCAL_FALLBACK,
            estimated_max_cost_usd=0.02,
            detected_sensitivity=SensitivityLevel.HIGH,
            trust_guarantee=TrustGuarantee.PSEUDONYMIZED_FRONTIER,
            selected_model="frontier-airlock",
        )
        rec = build_audit_record(
            request_id="req_multicall_001",
            routing=decision,
            outcome="ok",
            egress_bytes=1024,
            entities_masked_counts={"PERSON": 3},
            provider_calls_metadata=[
                {
                    "provider_id": "frontier-a",
                    "tool_calls_total": 2,
                    "tool_calls_restored": 1,
                    "tool_calls_kept_masked": 1,
                    "images_processed_local": 1,
                    "tool_sink_decisions": {
                        "restored": 1,
                        "kept_masked_network_guard": 1,
                    },
                },
                {
                    "provider_id": "frontier-b",
                    "tool_calls_total": 3,
                    "tool_calls_restored": 2,
                    "tool_calls_kept_masked": 1,
                    "images_processed_local": 2,
                    "tool_sink_decisions": {
                        "restored": 2,
                        "kept_masked_unknown_tool": 1,
                    },
                },
                {
                    "provider_id": "frontier-c",
                    "tool_calls_total": 1,
                    "tool_calls_restored": 0,
                    "tool_calls_kept_masked": 1,
                    "images_processed_local": 0,
                    "tool_sink_decisions": {
                        "kept_masked_network_guard": 1,
                    },
                },
            ],
        )

        # Fallback path: ALL 3 entries must be summed (not stopped after entry 0!)
        entry_summed = serialize_audit_entry(rec)
        self.assertEqual(entry_summed["tool_calls_total"], 6)
        self.assertEqual(entry_summed["tool_calls_restored"], 3)
        self.assertEqual(entry_summed["tool_calls_kept_masked"], 3)
        self.assertEqual(entry_summed["images_processed_local"], 3)
        self.assertEqual(
            entry_summed["tool_sink_decisions"],
            {
                "restored": 3,
                "kept_masked_network_guard": 2,
                "kept_masked_unknown_tool": 1,
            },
        )

        # Explicit kwargs path: explicit non-zero values take precedence over fallback without double-adding.
        entry_explicit = serialize_audit_entry(
            rec,
            tool_calls_total=10,
            tool_calls_restored=7,
            tool_calls_kept_masked=3,
            images_processed_local=4,
            tool_sink_decisions={"restored": 7, "kept_masked_network_guard": 3},
        )
        self.assertEqual(entry_explicit["tool_calls_total"], 10)
        self.assertEqual(entry_explicit["tool_calls_restored"], 7)
        self.assertEqual(entry_explicit["tool_calls_kept_masked"], 3)
        self.assertEqual(entry_explicit["images_processed_local"], 4)
        self.assertEqual(
            entry_explicit["tool_sink_decisions"],
            {"restored": 7, "kept_masked_network_guard": 3},
        )


if __name__ == "__main__":
    unittest.main()
