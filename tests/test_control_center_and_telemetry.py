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
    CURATED_TEE_PROVIDERS,
    CURATED_ZDR_TEE_MODELS,
    ControlCenterSettings,
    ControlCenterStore,
    ControlCenterValidationError,
    DEFAULT_SANDBOX_SUBAGENT_MAX_PARALLEL,
    DEFAULT_TEE_PROVIDER,
    DEFAULT_TEE_PROXY_URLS,
    DEFAULT_TINFOIL_TEE_MODEL,
    EXECUTION_LANES,
    HARD_LOCKED_STRIP_ENTITIES,
    IRREVERSIBLE_WRITE_ACTIONS,
    LOCAL_TEE_PROXY_PROVIDERS,
    MAX_SANDBOX_SUBAGENT_MAX_PARALLEL,
    RECOMMENDED_TEE_MODEL,
    RETIRED_CONTROL_CENTER_KEYS,
    SENSITIVE_SYSTEM_APPS_BLOCKLIST,
    VALID_BROWSER_INTERACTION_MODES,
    VALID_COMMS_PERSONAL_MODES,
    VALID_DEFAULT_ENGINES,
    VALID_DESKTOP_CONTROL_MODES,
    VALID_IMAGE_POLICY_MODES,
    VALID_PRIVATE_FILES_MODES,
    VALID_RECONCILER_REVIEW_MODES,
    VALID_SANDBOX_ACTION_APPROVALS,
    VALID_SANDBOX_EDIT_APPROVALS,
    VALID_SANDBOX_GIT_MODES,
    VALID_SANDBOX_HARNESS_MODES,
    VALID_TEE_PROVIDERS,
    VALID_TEE_TRUST_LEVELS,
    classify_tee_trust_level,
    compute_recommendations,
    is_irreversible_write_action,
    is_local_only_lockdown,
    is_sensitive_system_app,
    probe_local_endpoints,
    resolve_effective_strict_file_policy,
    validate_execution_lane,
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
    def test_defaults_and_roundtrip_all_canonical_core_fields(self) -> None:
        s = ControlCenterSettings()
        # 3 Core Settings + Decisions #1-#4 + Execution Lane defaults
        self.assertEqual(s.default_engine, "frontier_masked")
        self.assertEqual(s.private_files_mode, "local_only")
        self.assertTrue(s.mask_third_party_details)
        self.assertTrue(s.schema_exec_alias_columns)
        self.assertEqual(s.execution_lane, "masked_mirror")
        self.assertFalse(s.lockdown)
        self.assertEqual(s.image_policy_mode, "ask")
        self.assertEqual(s.browser_interaction_mode, "off")
        self.assertEqual(s.desktop_control_mode, "off")
        self.assertEqual(s.desktop_allowed_apps, ())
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
        self.assertEqual(s.sandbox_max_wall_seconds, 900)
        self.assertEqual(s.reconciler_review_mode, "auto")
        self.assertEqual(s.mirror_strict_allowlist, ())

        # Backward-compatible derived @property shims
        self.assertTrue(s.mirror_exclude_strict)
        self.assertEqual(s.strict_file_policy, "auto_local")
        self.assertEqual(s.default_preset, "safe-frontier")
        self.assertEqual(s.preferred_privacy_option, "masked_frontier")
        self.assertFalse(s.openweight_zdr_enabled)
        self.assertEqual(s.posture, "balanced")
        # Decision #1: PERSON/ORG/EMAIL/PHONE/LOC masked, DATE/AMOUNT plain, Hard Floor stripped
        self.assertEqual(s.entity_policies["PERSON"], "mask")
        self.assertEqual(s.entity_policies["ORG"], "mask")
        self.assertEqual(s.entity_policies["EMAIL"], "mask")
        self.assertEqual(s.entity_policies["PHONE"], "mask")
        self.assertEqual(s.entity_policies["LOC"], "mask")
        self.assertEqual(s.entity_policies["DATE"], "allow")
        self.assertEqual(s.entity_policies["AMOUNT"], "allow")
        for locked in HARD_LOCKED_STRIP_ENTITIES:
            self.assertEqual(s.entity_policies[locked], "strip")

        # Decision #1 build_airlock_config()
        ac_on = s.build_airlock_config()
        self.assertTrue(ac_on.hard_redact_secrets)
        self.assertEqual(set(ac_on.disabled_mask_labels), {"DATE", "AMOUNT"})
        s_off = s.apply_patch({"mask_third_party_details": False})
        ac_off = s_off.build_airlock_config()
        self.assertTrue(ac_off.hard_redact_secrets)
        self.assertEqual(
            set(ac_off.disabled_mask_labels),
            {"PERSON", "ORG", "EMAIL", "PHONE", "LOC", "DATE", "AMOUNT"},
        )
        for locked in HARD_LOCKED_STRIP_ENTITIES:
            self.assertEqual(s_off.entity_policies[locked], "strip")

        d = s.to_dict()
        restored = ControlCenterSettings.from_dict(d)
        self.assertEqual(restored.default_engine, s.default_engine)
        self.assertEqual(restored.private_files_mode, s.private_files_mode)
        self.assertEqual(restored.mask_third_party_details, s.mask_third_party_details)
        self.assertEqual(restored.schema_exec_alias_columns, s.schema_exec_alias_columns)
        self.assertEqual(restored.execution_lane, s.execution_lane)
        self.assertEqual(restored.image_policy_mode, s.image_policy_mode)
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
        self.assertEqual(restored.browser_interaction_mode, "off")
        self.assertEqual(restored.desktop_control_mode, "off")
        self.assertEqual(restored.sandbox_max_wall_seconds, 900)
        self.assertEqual(restored.strict_file_policy, "auto_local")
        self.assertEqual(restored.reconciler_review_mode, "auto")
        self.assertEqual(restored.mirror_strict_allowlist, ())

    def test_backwards_compatibility_and_safe_legacy_0600_migration(self) -> None:
        # Legacy balanced config with removed modes upgrades safely without crashing.
        legacy_payload = {
            "schema_version": "privacy_control_center.v1",
            "posture": "balanced",
            "default_preset": "safe-frontier",
            "strict_file_policy": "allow_masked",
            "mirror_exclude_strict": False,
            "sandbox_edit_approval": "auto_apply",
            "sandbox_git_mode": "auto_commit",
            "image_policy_mode": "balanced",
            "sandbox_allow_edits": False,
            "custom_strip_terms": ["ProjectKestrel"],
        }
        loaded = ControlCenterSettings.from_dict(legacy_payload)
        self.assertEqual(loaded.default_engine, "frontier_masked")
        # allow_masked / mirror_exclude_strict=False upgrades safely to local_only!
        self.assertEqual(loaded.private_files_mode, "local_only")
        self.assertTrue(loaded.mirror_exclude_strict)
        # auto_apply -> ask, auto_commit -> ask, balanced image -> ask
        self.assertEqual(loaded.sandbox_edit_approval, "ask")
        self.assertFalse(loaded.sandbox_allow_edits)
        self.assertEqual(loaded.sandbox_git_mode, "ask")
        self.assertEqual(loaded.image_policy_mode, "ask")
        self.assertEqual(loaded.browser_interaction_mode, "off")
        self.assertEqual(loaded.desktop_control_mode, "off")

        # NEVER silently downgrade local_only / lockdown / local to cloud!
        for local_legacy in (
            {"posture": "lockdown"},
            {"default_preset": "local"},
            {"preferred_privacy_option": "local_only"},
            {"preset": "maximum_privacy"},
            {"normie_preset": "maximum_privacy"},
        ):
            mig = ControlCenterSettings.from_dict(local_legacy)
            self.assertEqual(mig.default_engine, "local_only", local_legacy)
            self.assertEqual(mig.private_files_mode, "local_only", local_legacy)

        # Preserve strict/local_only image mode during migration (never downgrade to ask!)
        mig_img = ControlCenterSettings.from_dict({"image_policy_mode": "strict"})
        self.assertEqual(mig_img.image_policy_mode, "local_only")
        mig_img2 = ControlCenterSettings.from_dict({"image_policy_mode": "local_only"})
        self.assertEqual(mig_img2.image_policy_mode, "local_only")

        # Migrate route_zdr + openweight_zdr_enabled=True cleanly to tee_or_zdr, fail-closed when False
        mig_tee = ControlCenterSettings.from_dict(
            {"strict_file_policy": "route_zdr", "openweight_zdr_enabled": True}
        )
        self.assertEqual(mig_tee.private_files_mode, "tee_or_zdr")
        self.assertTrue(mig_tee.openweight_zdr_enabled)
        mig_tee_off = ControlCenterSettings.from_dict(
            {"strict_file_policy": "route_zdr", "openweight_zdr_enabled": False}
        )
        self.assertEqual(mig_tee_off.private_files_mode, "local_only")

        # Strict mode (live API updates) rejects removed unsafe values with ControlCenterValidationError
        base = ControlCenterSettings()
        for unsafe_patch in (
            {"sandbox_edit_approval": "auto_apply"},
            {"sandbox_git_mode": "auto_commit"},
            {"sandbox_git_mode": "auto_commit_and_push"},
            {"strict_file_policy": "allow_masked"},
            {"private_files_mode": "allow_masked"},
            {"mirror_exclude_strict": False},
            {"image_policy_mode": "balanced"},
            {"image_policy_mode": "permissive"},
        ):
            with self.assertRaises(ControlCenterValidationError, msg=f"Must reject {unsafe_patch!r}"):
                base.apply_patch(unsafe_patch, strict=True)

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
            "airlock_mode",
            "enable_date_perturbation",
            "enable_numeric_perturbation",
            "mirror_rotation_days",
            "wire_token_remapping",
            "qi_warning_threshold",
            "qi_block_threshold",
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
            "airlock_mode": "plausible_surrogate",
            "enable_date_perturbation": True,
            "enable_numeric_perturbation": True,
            "mirror_rotation_days": 14,
            "wire_token_remapping": True,
            "qi_warning_threshold": 3,
            "qi_block_threshold": 6,
        }

        # 1. Direct from_dict ignores all 16 retired keys (including all 7 deleted fluff keys)
        #    and coerces airlock_mode to "typed_token" without crashing or emitting them in to_dict().
        loaded = ControlCenterSettings.from_dict({**legacy_retired, "posture": "balanced", "sandbox_max_turns": 6})
        out_dict = loaded.to_dict()
        self.assertEqual(loaded.sandbox_max_turns, 6)
        self.assertEqual(loaded.airlock_mode, "typed_token")
        for retired_key in expected_retired:
            self.assertNotIn(retired_key, out_dict)
            if retired_key != "airlock_mode":
                self.assertFalse(hasattr(loaded, retired_key))

        # 1b. Any subset of the 7 newly deleted keys (including airlock_mode="plausible_surrogate") loads cleanly.
        for single_key in (
            "airlock_mode",
            "enable_date_perturbation",
            "enable_numeric_perturbation",
            "mirror_rotation_days",
            "wire_token_remapping",
            "qi_warning_threshold",
            "qi_block_threshold",
        ):
            s_single = ControlCenterSettings.from_dict({single_key: legacy_retired[single_key]})
            self.assertEqual(s_single.airlock_mode, "typed_token")
            self.assertNotIn(single_key, s_single.to_dict())

        # 2. Genuinely unknown / typo keys still fail closed
        with self.assertRaises(ControlCenterValidationError):
            ControlCenterSettings.from_dict({**legacy_retired, "foo_bar_invalid": True})

        # 3. Loading a legacy 0600 control-center.json from disk containing all 7 deleted keys succeeds cleanly
        #    and drops retired keys on persist/rollback.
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
            cur_settings = store.get()
            self.assertEqual(cur_settings.airlock_mode, "typed_token")
            cur = cur_settings.to_dict()
            self.assertEqual(cur["custom_strip_terms"], ["ProjectKestrel"])
            for retired_key in expected_retired:
                self.assertNotIn(retired_key, cur)

            # Updating and rolling back never re-introduces retired keys
            store.update({"sandbox_max_turns": 10, **legacy_retired})
            persisted = json.loads(cfg_path.read_text(encoding="utf-8"))
            for retired_key in expected_retired:
                self.assertNotIn(retired_key, persisted["settings"])
                for snap in persisted["history"]:
                    self.assertNotIn(retired_key, snap)

            rolled = store.rollback()
            self.assertEqual(rolled.default_engine, "frontier_masked")
            rolled_dict = rolled.to_dict()
            for retired_key in expected_retired:
                self.assertNotIn(retired_key, rolled_dict)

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

        # Valid private_files_mode values (Decision #2: only local_only or tee_or_zdr — NO allow_masked)
        self.assertEqual(VALID_PRIVATE_FILES_MODES, ("local_only", "tee_or_zdr"))
        self.assertEqual(VALID_DEFAULT_ENGINES, ("local_only", "tee_or_zdr", "frontier_masked"))
        self.assertEqual(VALID_IMAGE_POLICY_MODES, ("local_only", "ask"))
        for mode in VALID_PRIVATE_FILES_MODES:
            cfg = ControlCenterSettings.from_dict({"private_files_mode": mode})
            self.assertEqual(cfg.private_files_mode, mode)
            self.assertEqual(ControlCenterSettings.from_dict(cfg.to_dict()).private_files_mode, mode)
        for bad_pol in ("send_raw", "allow_masked", "", 42, None, True):
            with self.assertRaises(ControlCenterValidationError):
                ControlCenterSettings.from_dict({"private_files_mode": bad_pol}, strict=True)

        # Lockdown forces local_only for default_engine, private_files_mode, and image_policy_mode
        locked = ControlCenterSettings.from_dict(
            {"lockdown": True, "default_engine": "frontier_masked", "private_files_mode": "tee_or_zdr", "image_policy_mode": "ask"}
        )
        self.assertEqual(locked.default_engine, "local_only")
        self.assertEqual(locked.private_files_mode, "local_only")
        self.assertEqual(locked.image_policy_mode, "local_only")
        self.assertEqual(locked.browser_interaction_mode, "off")
        self.assertEqual(locked.desktop_control_mode, "off")
        self.assertTrue(locked.mask_third_party_details)
        self.assertEqual(locked.strict_file_policy, "auto_local")

        # tee_or_zdr fails closed to block_and_notify unless zdr_upstream_configured=True
        tee_cfg = ControlCenterSettings.from_dict({"private_files_mode": "tee_or_zdr"})
        self.assertEqual(tee_cfg.strict_file_policy, "tee_zdr")
        self.assertEqual(tee_cfg.effective_strict_file_policy(zdr_upstream_configured=False), "block_and_notify")
        self.assertEqual(resolve_effective_strict_file_policy(tee_cfg, zdr_upstream_configured=False), "block_and_notify")
        self.assertEqual(tee_cfg.effective_strict_file_policy(zdr_upstream_configured=True), "tee_zdr")

        # Lockdown defaults
        self.assertEqual(ControlCenterSettings.default_for_lockdown().private_files_mode, "local_only")
        self.assertEqual(ControlCenterSettings.default_for_lockdown().reconciler_review_mode, "always")

        # reconciler_review_mode validation and persistence round-trip
        self.assertEqual(VALID_RECONCILER_REVIEW_MODES, ("off", "auto", "always"))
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
            st1.update({"reconciler_review_mode": "off", "private_files_mode": "tee_or_zdr"})
            st2 = ControlCenterStore(path=store_path)
            self.assertEqual(st2.get().reconciler_review_mode, "off")
            self.assertEqual(st2.get().private_files_mode, "tee_or_zdr")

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

    def test_sandbox_edit_approval_and_allow_edits_invariants(self) -> None:
        # sandbox_edit_approval ONLY accepts "ask"; read-only is controlled via sandbox_allow_edits=False
        s1 = ControlCenterSettings(sandbox_allow_edits=False)
        self.assertFalse(s1.sandbox_allow_edits)
        self.assertEqual(s1.sandbox_edit_approval, "ask")

        with self.assertRaises(ControlCenterValidationError):
            ControlCenterSettings(sandbox_edit_approval="auto_apply")  # type: ignore[arg-type]

        s2 = ControlCenterSettings().apply_patch({"sandbox_allow_edits": False})
        self.assertFalse(s2.sandbox_allow_edits)
        self.assertEqual(s2.sandbox_edit_approval, "ask")

        s3 = s2.apply_patch({"sandbox_allow_edits": True})
        self.assertTrue(s3.sandbox_allow_edits)
        self.assertEqual(s3.sandbox_edit_approval, "ask")

        # Legacy from_dict (non-strict) migrates read_only -> sandbox_allow_edits=False, ask
        s4 = ControlCenterSettings.from_dict({"sandbox_edit_approval": "read_only"})
        self.assertFalse(s4.sandbox_allow_edits)
        self.assertEqual(s4.sandbox_edit_approval, "ask")

    def test_validation_rejects_invalid_enum_and_boolean_values(self) -> None:
        bad_patches = [
            {"sandbox_prefer_deterministic_tables": "yes"},
            {"sandbox_allow_exec": 1},
            {"mirror_auto_onboard_projects": "true"},
            {"schema_exec_alias_columns": "yes"},
            {"mask_third_party_details": 1},
            {"default_engine": "gpt_raw"},
            {"private_files_mode": "allow_masked"},
            {"execution_lane": "unrestricted_lane"},
            {"sandbox_edit_approval": "yolo"},
            {"sandbox_edit_approval": "auto_apply"},
            {"sandbox_git_mode": "force_push"},
            {"sandbox_git_mode": "auto_commit"},
            {"sandbox_git_mode": "auto_commit_and_push"},
            {"sandbox_action_approval": "allow_all"},
            {"sandbox_harness_mode": "unsafe_direct"},
            {"sandbox_harness_mode": 42},
            {"comms_personal_mode": "always"},
            {"browser_interaction_mode": "unrestricted"},
            {"desktop_control_mode": "full_root"},
            {"image_policy_mode": "balanced"},
            {"image_policy_mode": "permissive"},
        ]
        for patch in bad_patches:
            with self.assertRaises(ControlCenterValidationError, msg=f"Should reject {patch!r}"):
                ControlCenterSettings.from_dict(patch, strict=True)

        # Every declared enum value is accepted cleanly.
        for val in VALID_DEFAULT_ENGINES:
            ControlCenterSettings.from_dict({"default_engine": val}, strict=True)
        for val in VALID_PRIVATE_FILES_MODES:
            ControlCenterSettings.from_dict({"private_files_mode": val}, strict=True)
        for val in VALID_IMAGE_POLICY_MODES:
            ControlCenterSettings.from_dict({"image_policy_mode": val}, strict=True)
        for val in EXECUTION_LANES:
            ControlCenterSettings.from_dict({"execution_lane": val}, strict=True)
        for val in VALID_SANDBOX_EDIT_APPROVALS:
            ControlCenterSettings.from_dict({"sandbox_edit_approval": val}, strict=True)
        for val in VALID_SANDBOX_GIT_MODES:
            ControlCenterSettings.from_dict({"sandbox_git_mode": val}, strict=True)
        for val in VALID_SANDBOX_ACTION_APPROVALS:
            ControlCenterSettings.from_dict({"sandbox_action_approval": val}, strict=True)
        for val in VALID_SANDBOX_HARNESS_MODES:
            cfg_h = ControlCenterSettings.from_dict({"sandbox_harness_mode": val}, strict=True)
            self.assertEqual(cfg_h.sandbox_harness_mode, val)
        # Lockdown clamps native_antigravity / auto back to portable
        locked_h = ControlCenterSettings.from_dict(
            {"lockdown": True, "sandbox_harness_mode": "native_antigravity"}
        )
        self.assertEqual(locked_h.sandbox_harness_mode, "portable")
        for val in VALID_COMMS_PERSONAL_MODES:
            ControlCenterSettings.from_dict({"comms_personal_mode": val}, strict=True)
        for val in VALID_BROWSER_INTERACTION_MODES:
            ControlCenterSettings.from_dict({"browser_interaction_mode": val}, strict=True)
        for val in VALID_DESKTOP_CONTROL_MODES:
            ControlCenterSettings.from_dict({"desktop_control_mode": val}, strict=True)

    def test_three_execution_lanes_and_sensitive_app_blocklist(self) -> None:
        self.assertEqual(EXECUTION_LANES, ("masked_mirror", "local_hands", "single_target_cloud"))
        self.assertTrue(
            {"terminal", "iterm", "iterm2", "warp", "alacritty", "kitty", "finder", "bitwarden", "1password", "keychain access", "passwords", "system settings", "obsidian", "activity monitor", "disk utility", "console"}.issubset(
                SENSITIVE_SYSTEM_APPS_BLOCKLIST
            )
        )
        self.assertEqual(IRREVERSIBLE_WRITE_ACTIONS, frozenset({"pay", "send", "submit", "delete", "upload"}))

        # Case-insensitive, .app stripped, bundle-id checked
        for blocked_app in (
            "Terminal",
            "Terminal.app",
            "com.apple.Terminal",
            "iTerm2.app",
            "Warp",
            "Bitwarden.app",
            "1Password",
            "Keychain Access",
            "System Settings.app",
            "Obsidian",
            "Activity Monitor",
            "Disk Utility",
            "Console",
        ):
            self.assertTrue(is_sensitive_system_app(blocked_app), blocked_app)
        self.assertFalse(is_sensitive_system_app("Calculator"))
        self.assertFalse(is_sensitive_system_app("Notion"))

        for write_act in ("pay", "send", "submit", "delete", "upload", "Click Submit Invoice", "Upload receipt"):
            self.assertTrue(is_irreversible_write_action(write_act), write_act)
        self.assertFalse(is_irreversible_write_action("scroll_down"))

        # Lane 1 (masked_mirror): hard-blocks web_browse and desktop_act when a mirror is mounted
        lane1 = ControlCenterSettings(
            execution_lane="masked_mirror",
            browser_interaction_mode="read_only",
            desktop_control_mode="inspect",
        )
        d_browse = validate_execution_lane(lane1, tool="web_browse", has_mounted_mirror=True)
        self.assertFalse(d_browse.allowed)
        self.assertEqual(d_browse.reason_code, "lane_1_blocks_browser_desktop")
        self.assertEqual(d_browse.handoff_tool, "propose_action")

        d_desk = validate_execution_lane(lane1, tool="desktop_act", has_mounted_mirror=True)
        self.assertFalse(d_desk.allowed)
        self.assertEqual(d_desk.reason_code, "lane_1_blocks_browser_desktop")
        self.assertEqual(d_desk.handoff_tool, "propose_action")

        d_search = validate_execution_lane(lane1, tool="web_search", has_mounted_mirror=True)
        self.assertTrue(d_search.allowed)

        # Lane 2 (local_hands): local by default; optional TEE fallback requires hard SpendGuard cap; confirms writes
        lane2 = ControlCenterSettings(
            execution_lane="local_hands",
            browser_interaction_mode="interactive_confirm",
            desktop_control_mode="interactive_confirm",
            desktop_allowed_apps=("Calculator",),
        )
        self.assertTrue(validate_execution_lane(lane2, tool="desktop_act", target_app="Calculator").allowed)
        d_tee_nocap = validate_execution_lane(
            lane2, tool="web_browse", is_tee_fallback=True, spend_guard_configured=False
        )
        self.assertFalse(d_tee_nocap.allowed)
        self.assertEqual(d_tee_nocap.reason_code, "lane_2_requires_spend_guard")
        self.assertTrue(
            validate_execution_lane(
                lane2, tool="web_browse", is_tee_fallback=True, spend_guard_configured=True
            ).allowed
        )
        d_write = validate_execution_lane(
            lane2, tool="desktop_act", target_app="Calculator", action_kind="pay"
        )
        self.assertFalse(d_write.allowed)
        self.assertTrue(d_write.requires_confirmation)

        # Lane 3 (single_target_cloud): forbids mounted mirror, requires target allowlist, hard-blocks sensitive apps
        lane3_empty = ControlCenterSettings(execution_lane="single_target_cloud")
        d_mirror = validate_execution_lane(lane3_empty, tool="web_browse", has_mounted_mirror=True)
        self.assertFalse(d_mirror.allowed)
        self.assertEqual(d_mirror.reason_code, "lane_3_forbids_mirror_mount")

        d_notarget = validate_execution_lane(lane3_empty, tool="web_browse", has_mounted_mirror=False)
        self.assertFalse(d_notarget.allowed)
        self.assertEqual(d_notarget.reason_code, "lane_3_requires_explicit_target")

        # Even if Terminal or Bitwarden is explicitly put into desktop_allowed_apps, Lane 3 hard-blocks it!
        lane3_bad_app = ControlCenterSettings(
            execution_lane="single_target_cloud",
            desktop_control_mode="interactive_confirm",
            desktop_allowed_apps=("Terminal", "Bitwarden.app", "Calculator"),
        )
        for blocked in ("Terminal", "Bitwarden.app", "com.apple.Terminal"):
            d_blk = validate_execution_lane(
                lane3_bad_app, tool="desktop_act", has_mounted_mirror=False, target_app=blocked
            )
            self.assertFalse(d_blk.allowed, blocked)
            self.assertEqual(d_blk.reason_code, "lane_3_sensitive_app_blocked")

        # Allowed non-sensitive app works for multi-step reads/edits, still confirms irreversible writes
        d_l3_ok = validate_execution_lane(
            lane3_bad_app, tool="desktop_act", has_mounted_mirror=False, target_app="Calculator", action_kind="click"
        )
        self.assertTrue(d_l3_ok.allowed)
        self.assertFalse(d_l3_ok.requires_confirmation)
        d_l3_write = validate_execution_lane(
            lane3_bad_app, tool="desktop_act", has_mounted_mirror=False, target_app="Calculator", action_kind="upload"
        )
        self.assertFalse(d_l3_write.allowed)
        self.assertTrue(d_l3_write.requires_confirmation)

        # Persisting 0600 settings with desktop_allowed_apps and execution_lane works cleanly
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "settings.json"
            store = ControlCenterStore(p)
            updated = store.update(
                {
                    "execution_lane": "single_target_cloud",
                    "browser_allowed_domains": ["example.com"],
                    "desktop_allowed_apps": ["Calculator"],
                    "schema_exec_alias_columns": False,
                }
            )
            self.assertEqual(updated.execution_lane, "single_target_cloud")
            self.assertEqual(updated.browser_allowed_domains, ("example.com",))
            self.assertEqual(updated.desktop_allowed_apps, ("Calculator",))
            self.assertFalse(updated.schema_exec_alias_columns)
            self.assertEqual(stat.S_IMODE(os.lstat(p).st_mode), 0o600)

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

        # Lockdown forces sandbox_allow_subagents=False even if form passes True
        locked_override = ControlCenterSettings.from_dict(
            {"lockdown": True, "sandbox_allow_subagents": True}
        )
        self.assertFalse(locked_override.sandbox_allow_subagents)
        self.assertFalse(ControlCenterSettings.default_for_lockdown().sandbox_allow_subagents)
        self.assertTrue(ControlCenterSettings().sandbox_allow_subagents)

    def test_compute_recommendations_actionable_now_to_upgrade_and_plain_terms(self) -> None:
        import re

        retired_re = re.compile(
            r"airlock|control center|reconciler|hard safety floor|always stripped|name scorer|"
            r"clean room|masked sandbox|privacy mcp|sidecar|mirror diff|staged proposal|egress|"
            r"re-?hydrat|\b(?:your|the|this|own) gateway\b|STRICT (?:notes?|work|routing|files?)|"
            r"0 bytes out|0 cloud bytes",
            re.I,
        )
        noisy_analytics = {
            "kpis": {"strict_total": 12, "strict_zero_egress_pct": 25.0},
            "block_reasons": [{"code": "outbound_leak_blocked", "count": 7}],
        }

        # 1. Clean default settings emit all_checks_healthy with zero jargon
        s_clean = ControlCenterSettings(
            custom_strip_terms=("ProjectKestrel",),
            private_files_mode="local_only",
            reconciler_review_mode="auto",
            mirror_auto_onboard_projects=True,
            sandbox_allow_subagents=True,
        )
        recs_clean = compute_recommendations(noisy_analytics, s_clean)
        clean_ids = {r["id"] for r in recs_clean}
        self.assertEqual(clean_ids, {"all_checks_healthy"})

        # 2. Off toggles trigger actionable upgrades with valid patches and zero retired jargon
        s_needs_upgrades = ControlCenterSettings(
            mask_third_party_details=False,
            reconciler_review_mode="off",
            sandbox_allow_edits=True,
            mirror_auto_onboard_projects=False,
            sandbox_allow_subagents=False,
            custom_strip_terms=(),
        )
        recs = compute_recommendations(noisy_analytics, s_needs_upgrades)
        by_id = {r["id"]: r for r in recs}

        expected_ids = {
            "re_enable_direct_pii_masking",
            "enable_local_review_checker",
            "enable_auto_masked_mirrors",
            "enable_readonly_subagents",
            "add_custom_strip_terms",
        }
        self.assertTrue(expected_ids.issubset(by_id.keys()), by_id.keys())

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
                patched = s_needs_upgrades.apply_patch(rec["patch"], strict=True)
                self.assertIsInstance(patched, ControlCenterSettings)

        self.assertEqual(by_id["re_enable_direct_pii_masking"]["patch"], {"mask_third_party_details": True})
        self.assertEqual(by_id["enable_local_review_checker"]["patch"], {"reconciler_review_mode": "auto"})
        self.assertEqual(by_id["enable_auto_masked_mirrors"]["patch"], {"mirror_auto_onboard_projects": True})
        self.assertEqual(by_id["enable_readonly_subagents"]["patch"], {"sandbox_allow_subagents": True})

        # 3. Lockdown does NOT suggest turning on Auto Masked Mirrors or Subagents
        s_lockdown = ControlCenterSettings.default_for_lockdown()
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
            self.assertFalse(items[0]["hidden_items"][0]["is_fingerprint"])
            self.assertEqual(items[0]["hidden_items"][1]["original"], "NL91••••4300")
            self.assertTrue(items[0]["hidden_items"][1]["is_fingerprint"])
            self.assertNotIn("NL91ABNA0417164300", shield_path.read_text(encoding="utf-8"))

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
        self.assertEqual(DEFAULT_TEE_PROVIDER, "tinfoil")
        self.assertEqual(DEFAULT_TINFOIL_TEE_MODEL, "gemma4-31b")
        self.assertEqual(RECOMMENDED_TEE_MODEL, "google/gemma-4-31b-it:tee")
        self.assertEqual(base.tee_provider, "tinfoil")
        self.assertEqual(base.tee_proxy_url, "http://127.0.0.1:3301/v1")
        self.assertEqual(base.openweight_zdr_model, "gemma4-31b")
        self.assertEqual(base.tee_trust_level, "verified_e2ee_proxy")
        self.assertTrue(base.tee_verified)
        self.assertGreaterEqual(len(CURATED_ZDR_TEE_MODELS), 5)
        self.assertEqual(CURATED_ZDR_TEE_MODELS[0]["id"], "google/gemma-4-31b-it:tee")
        # Brief #7 truthful trust level: OpenRouter :tee is NEVER reported as tee_verified=True
        self.assertFalse(CURATED_ZDR_TEE_MODELS[0]["tee_verified"])
        self.assertEqual(CURATED_ZDR_TEE_MODELS[0]["tee_trust_level"], "provider_declared_tee")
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

        # Round-trip through to_dict/from_dict and lockdown preservation
        rebuilt = ControlCenterSettings.from_dict(patched.to_dict())
        self.assertEqual(rebuilt.mirror_strict_additions, patched.mirror_strict_additions)
        self.assertFalse(rebuilt.gliner_auto_learn_enabled)
        lockdown_s = ControlCenterSettings.default_for_lockdown(base=patched)
        self.assertEqual(lockdown_s.mirror_strict_additions, patched.mirror_strict_additions)
        self.assertFalse(lockdown_s.gliner_auto_learn_enabled)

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

    def test_pseudonym_encryption_settings_persistence_and_factual_advisor(self) -> None:
        from gateway.core.control_center import (  # noqa: PLC0415
            DEFAULT_ADVISOR_BENCHMARKS,
            DEFAULT_ENGINE_OPTIONS,
            is_pseudonym_encryption_available,
            run_ab_comparison,
        )

        expected_default = is_pseudonym_encryption_available()
        base = ControlCenterSettings()
        self.assertIs(base.encrypt_pseudonym_maps, expected_default)

        base_plain = ControlCenterSettings(encrypt_pseudonym_maps=False)
        self.assertFalse(base_plain.encrypt_pseudonym_maps)

        patched = base_plain.apply_patch({"encrypt_pseudonym_maps": True})
        self.assertTrue(patched.encrypt_pseudonym_maps)

        # Round-trip to_dict / from_dict
        rebuilt = ControlCenterSettings.from_dict(patched.to_dict())
        self.assertTrue(rebuilt.encrypt_pseudonym_maps)

        # Lockdown preserves encrypt_pseudonym_maps
        lockdown_s = ControlCenterSettings.default_for_lockdown(base=patched)
        self.assertTrue(lockdown_s.encrypt_pseudonym_maps)

        # Strict validation rejects non-bools
        for bad_bool in ("true", "false", 0, 1, None, []):
            with self.assertRaises(ControlCenterValidationError):
                ControlCenterSettings.from_dict({"encrypt_pseudonym_maps": bad_bool})

        # Persistence in 0600 control-center.json + v2_cli schema 1:1 parity
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "control-center.json"
            store = ControlCenterStore(path=cfg_path)
            store.update({"encrypt_pseudonym_maps": True})
            reloaded = ControlCenterStore(path=cfg_path).get()
            self.assertTrue(reloaded.encrypt_pseudonym_maps)

            from gateway.v2_cli import build_control_settings_schema  # noqa: PLC0415

            schema = build_control_settings_schema(reloaded)
            self.assertEqual(schema["encrypt_pseudonym_maps"]["type"], "boolean")
            self.assertIs(schema["encrypt_pseudonym_maps"]["default"], expected_default)
            self.assertIs(schema["encrypt_pseudonym_maps"]["current"], True)

            # P1 #1: reset() and rollback() preserve encrypt_pseudonym_maps atomically
            # without creating extra history drift or desyncing on-disk .enc/.json stores.
            store.update({"sandbox_max_turns": 10, "default_engine": "tee_or_zdr"})
            self.assertTrue(store.get().encrypt_pseudonym_maps)
            self.assertEqual(store.get().sandbox_max_turns, 10)
            self.assertEqual(store.get().default_engine, "tee_or_zdr")

            rolled1 = store.rollback()
            self.assertTrue(rolled1.encrypt_pseudonym_maps)
            self.assertEqual(rolled1.default_engine, "frontier_masked")

            # Rolling back across the snapshot where encrypt_pseudonym_maps was False STILL keeps True
            rolled2 = store.rollback()
            self.assertTrue(rolled2.encrypt_pseudonym_maps)

            # Reset restores defaults while preserving encrypt_pseudonym_maps=True (no extra history entry)
            store.update({"lockdown": True})
            hist_before_reset = store.history_count()
            after_reset = store.reset()
            self.assertTrue(after_reset.encrypt_pseudonym_maps)
            self.assertFalse(after_reset.lockdown)
            self.assertEqual(after_reset.default_engine, "frontier_masked")
            self.assertEqual(store.history_count(), min(hist_before_reset + 1, 10))
            self.assertTrue(ControlCenterStore(path=cfg_path).get().encrypt_pseudonym_maps)

            # And when encrypt_pseudonym_maps=False, rollback across a True snapshot preserves False
            store.update({"encrypt_pseudonym_maps": False})
            self.assertFalse(store.get().encrypt_pseudonym_maps)
            after_rb_false = store.rollback()
            self.assertFalse(after_rb_false.encrypt_pseudonym_maps)

        # Factual privacy labels only (zero synthetic X/10 privacy scores or star ratings, zero "0 bytes out")
        for card in DEFAULT_ENGINE_OPTIONS:
            self.assertNotIn("privacy_grade", card)
            self.assertIn("privacy_label", card)
            self.assertNotRegex(card["privacy_label"], r"/10|[★☆]|0 bytes out|0 cloud bytes")
        for row in DEFAULT_ADVISOR_BENCHMARKS:
            for col in ("local", "tee_or_zdr", "frontier_masked"):
                self.assertNotRegex(row[col], r"/10|[★☆]|0 bytes out|0 cloud bytes")
        ab = run_ab_comparison(base, ControlCenterSettings.default_for_lockdown())
        for side in (ab["a"], ab["b"]):
            self.assertNotIn("privacy_score", side)
            self.assertNotIn("utility_score", side)
            self.assertIn("local_only_pct", side)
            self.assertIn("strict_kept_local_pct", side)
            self.assertIn("facts_preserved_pct", side)
        self.assertEqual(ab["b"]["local_only_pct"], 100.0)
        self.assertEqual(ab["b"]["avg_outbound_bytes"], 0.0)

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

    def test_round1_p0_p1_p2_settings_validation_legacy_migration_and_lockdown_semantics(self) -> None:
        """P0-2/S1 + P1-1 + P2-1 regression tests on ControlCenterSettings & is_local_only_lockdown."""
        # 1. P0-2 / S1: strict=True REJECTS sensitive system apps (display name, bundle path, bundle ID).
        for bad_app in (
            "Terminal",
            "Terminal.app/",
            "/System/Applications/Utilities/Terminal.app/",
            "/Applications/Obsidian.app/Contents/MacOS/Electron",
            "/Applications/Bitwarden.app/Contents/MacOS/Electron",
            "/Applications/1Password.app/Contents/MacOS/op-ssh-sign",
            "com.apple.terminal",
            "com.googlecode.iterm2",
            "dev.warp.warp-stable",
            "com.apple.finder",
            "com.bitwarden.desktop",
            "com.1password.1password",
            "com.agilebits.onepassword7",
            "com.apple.keychainaccess",
            "com.apple.passwords",
            "com.apple.systempreferences",
            "md.obsidian",
            "com.apple.activitymonitor",
            "com.apple.diskutility",
            "com.apple.console",
        ):
            with self.assertRaises(ControlCenterValidationError, msg=f"strict=True must reject {bad_app!r}"):
                ControlCenterSettings.from_dict({"desktop_allowed_apps": [bad_app]}, strict=True)

        # 2. P0-2 / S1: strict=False (legacy 0600 load) silently strips sensitive apps without crashing!
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "legacy_apps.json"
            payload_bytes = json.dumps(
                {
                    "settings": {
                        "desktop_allowed_apps": [
                            "Terminal",
                            "/Applications/Bitwarden.app/Contents/MacOS/Electron",
                            "com.1password.1password",
                            "Calculator",
                        ],
                        "strict_file_policy": "block",
                        "preset": "local",
                    }
                }
            ).encode("utf-8")
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.fchmod(fd, 0o600)
                os.write(fd, payload_bytes)
            finally:
                os.close(fd)
            loaded = ControlCenterStore(p).get()
            self.assertEqual(loaded.desktop_allowed_apps, ("Calculator",))
            self.assertEqual(loaded.private_files_mode, "local_only")
            self.assertEqual(loaded.default_engine, "local_only")

        # 3. P1-1: Legacy strict_file_policy='block' & preset/posture local/local_only migrate safely!
        s_block = ControlCenterSettings.from_dict({"strict_file_policy": "block"}, strict=False)
        self.assertEqual(s_block.private_files_mode, "local_only")
        with self.assertRaises(ControlCenterValidationError):
            ControlCenterSettings.from_dict({"strict_file_policy": "allow_masked"}, strict=True)

        for legacy_local_payload in (
            {"preset": "local"},
            {"preset": "local_only"},
            {"posture": "local"},
            {"posture": "local_only"},
        ):
            migrated = ControlCenterSettings.from_dict(legacy_local_payload, strict=False)
            self.assertEqual(migrated.default_engine, "local_only", legacy_local_payload)

        # 4. P2-1: is_local_only_lockdown() is True ONLY when lockdown=True (NOT merely default_engine='local_only').
        self.assertTrue(is_local_only_lockdown(ControlCenterSettings(lockdown=True)))
        self.assertTrue(is_local_only_lockdown(ControlCenterSettings.default_for_lockdown()))
        self.assertFalse(is_local_only_lockdown(ControlCenterSettings(default_engine="local_only", lockdown=False)))
        self.assertFalse(
            is_local_only_lockdown(
                ControlCenterSettings(
                    execution_lane="local_hands",
                    default_engine="local_only",
                    lockdown=False,
                    browser_interaction_mode="read_only",
                    desktop_control_mode="inspect",
                )
            )
        )

    def test_p1_desktop_allowlist_path_smuggling_and_irreversible_inflections(self) -> None:
        """P1 regression: _app_matches_allowlist & validate_execution_lane reject path-segment / '..' smuggling; inflections."""
        from gateway.core.control_center import _app_matches_allowlist  # noqa: PLC0415

        rejected_paths = (
            "/Applications/Notes.app/../../Applications/Mail.app",
            "/Applications/Notes.app/Contents/MacOS/../../../Mail.app",
            "/Applications/Notes.app/./Contents/MacOS/Notes",
            "/tmp/Notes/Safari.app",
            "Notes/Google Chrome.app",
            "/Applications/Notes.app/Contents/Mail.app",
            "/Applications/Notes.app/Contents/MacOS/Mail.exe",
            "Notes\x00",
            "/Applications/Notes.app\n",
        )
        allowed_paths = (
            "Notes",
            "/Applications/Notes.app/",
            "/Applications/Notes.app/Contents/MacOS/Notes",
            "/Applications/Notes.app/Contents/MacOS/Electron",
        )

        for bad in rejected_paths:
            self.assertFalse(_app_matches_allowlist(bad, ("Notes",)), f"_app_matches_allowlist must reject {bad!r}")
        for good in allowed_paths:
            self.assertTrue(_app_matches_allowlist(good, ("Notes",)), f"_app_matches_allowlist must allow {good!r}")

        for lane in ("local_hands", "single_target_cloud"):
            settings = ControlCenterSettings(
                execution_lane=lane,  # type: ignore[arg-type]
                desktop_control_mode="interactive_confirm",
                desktop_allowed_apps=("Notes",),
            )
            for bad in rejected_paths:
                dec_bad = validate_execution_lane(
                    settings, tool="desktop_act", has_mounted_mirror=False, target_app=bad
                )
                self.assertFalse(dec_bad.allowed, f"Lane {lane} must reject {bad!r}")
            for good in allowed_paths:
                dec_good = validate_execution_lane(
                    settings, tool="desktop_act", has_mounted_mirror=False, target_app=good
                )
                self.assertTrue(dec_good.allowed, f"Lane {lane} must allow {good!r}: {dec_good.message}")

        # strict=True rejects traversal/nested-.app entries in desktop_allowed_apps
        for bad_cfg in (
            "/Applications/Notes.app/../../Applications/Mail.app",
            "/Applications/Notes.app/Contents/Mail.app",
            "Notes\x00",
        ):
            with self.assertRaises(ControlCenterValidationError, msg=f"strict=True must reject {bad_cfg!r}"):
                ControlCenterSettings.from_dict({"desktop_allowed_apps": [bad_cfg]}, strict=True)

        # English inflections in _IRREVERSIBLE_WRITE_RE trigger confirmation
        for inflected in (
            "submitting",
            "submitted",
            "deleting",
            "deleted",
            "Submitting tax return",
            "Form already submitted",
            "Deleting draft record",
            "Project deleted",
        ):
            self.assertTrue(is_irreversible_write_action(inflected), inflected)
        self.assertFalse(is_irreversible_write_action("displaying notes"))

    def test_brief7_tee_provider_config_ssrf_validation_legacy_migration_and_trust_levels(self) -> None:
        # 1. Curated catalog & provider constants
        self.assertEqual(
            VALID_TEE_PROVIDERS,
            ("tinfoil", "maple", "openrouter_tee", "custom_tee_proxy"),
        )
        self.assertEqual(
            LOCAL_TEE_PROXY_PROVIDERS,
            frozenset({"tinfoil", "maple", "custom_tee_proxy"}),
        )
        self.assertEqual(
            VALID_TEE_TRUST_LEVELS,
            ("verified_e2ee_proxy", "provider_declared_tee", "policy_zdr"),
        )
        self.assertEqual(CURATED_TEE_PROVIDERS["tinfoil"]["default_proxy_url"], "http://127.0.0.1:3301/v1")
        self.assertEqual(CURATED_TEE_PROVIDERS["tinfoil"]["default_model"], "gemma4-31b")
        self.assertEqual(
            CURATED_TEE_PROVIDERS["tinfoil"]["models"],
            ("gemma4-31b", "deepseek-v4-1-flash", "glm-5-3", "kimi-k3-1-pro", "gpt-oss-120b"),
        )
        self.assertEqual(CURATED_TEE_PROVIDERS["maple"]["default_proxy_url"], "http://127.0.0.1:8080/v1")
        self.assertEqual(CURATED_TEE_PROVIDERS["maple"]["default_model"], "deepseek-v4-1-flash")
        self.assertEqual(
            CURATED_TEE_PROVIDERS["maple"]["models"],
            ("deepseek-v4-1-flash", "glm-5-3-flash", "gemma4-31b", "kimi-k3-1-pro"),
        )
        self.assertEqual(
            CURATED_TEE_PROVIDERS["openrouter_tee"]["models"],
            (
                "google/gemma-4-31b-it:tee",
                "deepseek/deepseek-v4.1-flash-1214:tee",
                "z-ai/glm-5.3",
                "deepseek/deepseek-v4-pro",
                "moonshotai/kimi-k3.1-pro",
            ),
        )
        self.assertEqual(DEFAULT_TEE_PROXY_URLS["tinfoil"], "http://127.0.0.1:3301/v1")
        self.assertEqual(DEFAULT_TEE_PROXY_URLS["maple"], "http://127.0.0.1:8080/v1")

        # 2. Canonical classify_tee_trust_level truth table (NEVER verified for openrouter_tee!)
        self.assertEqual(classify_tee_trust_level("tinfoil", "gemma4-31b"), "verified_e2ee_proxy")
        self.assertEqual(classify_tee_trust_level("maple", "deepseek-v4-1-flash"), "verified_e2ee_proxy")
        self.assertEqual(classify_tee_trust_level("custom_tee_proxy", "any-model"), "verified_e2ee_proxy")
        self.assertEqual(classify_tee_trust_level("openrouter_tee", "google/gemma-4-31b-it:tee"), "provider_declared_tee")
        self.assertEqual(classify_tee_trust_level("openrouter_tee", "vendor/model:TEE"), "provider_declared_tee")
        self.assertEqual(classify_tee_trust_level("openrouter_tee", "z-ai/glm-5.3"), "policy_zdr")
        self.assertEqual(classify_tee_trust_level("openrouter_tee", ""), "policy_zdr")
        with self.assertRaises(ControlCenterValidationError):
            classify_tee_trust_level("invalid_provider", "gemma4-31b")

        # 3. SSRF, query/fragment smuggling, dot-segment traversal, and \x7f control char rejection;
        #    loopback & Tailscale accepted
        for bad_url in (
            "https://api.openai.com/v1",
            "http://192.168.1.20:3301/v1",
            "http://169.254.169.254/latest/meta-data",
            "http://user:pass@127.0.0.1:3301/v1",
            "file:///etc/passwd",
            "http://127.0.0.1:3301/admin#frag",
            "http://127.0.0.1:3301/admin?x=/v1/chat/completions",
            "http://127.0.0.1:3301/v1/../admin",
            "http://127.0.0.1:3301/v1/./admin",
            "http://127.0.0.1:3301/v1\x7f",
        ):
            with self.assertRaises(ControlCenterValidationError, msg=f"Must reject {bad_url!r}"):
                ControlCenterSettings(tee_provider="tinfoil", tee_proxy_url=bad_url)
            with self.assertRaises(ControlCenterValidationError, msg=f"Must reject custom {bad_url!r}"):
                ControlCenterSettings(tee_provider="custom_tee_proxy", tee_proxy_url=bad_url)

        # Shared endpoint normalizer rejects all smuggling/traversal/DEL vectors fail-closed
        from gateway.core.control_center import normalize_local_tee_proxy_endpoint
        from gateway.core.contracts import EgressBlockedError

        for bad_smuggle in (
            "http://127.0.0.1:3301/admin#frag",
            "http://127.0.0.1:3301/admin?x=/v1/chat/completions",
            "http://127.0.0.1:3301/v1/../admin",
            "http://127.0.0.1:3301/v1/./admin",
            "http://127.0.0.1:3301/v1\x7f",
        ):
            with self.assertRaises(EgressBlockedError, msg=f"Normalizer must reject {bad_smuggle!r}"):
                normalize_local_tee_proxy_endpoint(bad_smuggle, "/chat/completions", "tinfoil")
        self.assertEqual(
            normalize_local_tee_proxy_endpoint("http://127.0.0.1:3301/v1", "/chat/completions", "tinfoil"),
            ("http://127.0.0.1:3301/v1", "http://127.0.0.1:3301/v1/chat/completions"),
        )
        self.assertEqual(
            normalize_local_tee_proxy_endpoint("http://127.0.0.1:3301/v1/chat/completions", "/models", "tinfoil"),
            ("http://127.0.0.1:3301/v1", "http://127.0.0.1:3301/v1/models"),
        )

        # custom_tee_proxy requires a non-empty local/Tailscale URL
        with self.assertRaises(ControlCenterValidationError):
            ControlCenterSettings(tee_provider="custom_tee_proxy", tee_proxy_url="")

        # Loopback and Tailscale CGNAT/ULA accepted
        for good_url in (
            "http://127.0.0.1:3301/v1",
            "http://localhost:8080/v1",
            "http://[::1]:3301/v1",
            "http://100.64.10.2:3301/v1",
            "http://[fd7a:115c:a1e0::1]:8080/v1",
        ):
            s_ok = ControlCenterSettings(tee_provider="custom_tee_proxy", tee_proxy_url=good_url)
            self.assertEqual(s_ok.tee_proxy_url, good_url)
            self.assertEqual(s_ok.tee_trust_level, "verified_e2ee_proxy")
            self.assertTrue(s_ok.tee_verified)

        # Switching providers updates default tee_proxy_url & curated default model cleanly
        s_maple = ControlCenterSettings().apply_patch({"tee_provider": "maple"})
        self.assertEqual(s_maple.tee_provider, "maple")
        self.assertEqual(s_maple.tee_proxy_url, "http://127.0.0.1:8080/v1")
        self.assertEqual(s_maple.openweight_zdr_model, "deepseek-v4-1-flash")
        self.assertEqual(s_maple.tee_trust_level, "verified_e2ee_proxy")
        self.assertTrue(s_maple.tee_verified)

        s_or = s_maple.apply_patch({"tee_provider": "openrouter_tee"})
        self.assertEqual(s_or.tee_provider, "openrouter_tee")
        self.assertEqual(s_or.tee_proxy_url, "")
        self.assertEqual(s_or.openweight_zdr_model, "google/gemma-4-31b-it:tee")
        self.assertEqual(s_or.tee_trust_level, "provider_declared_tee")
        self.assertFalse(s_or.tee_verified)

        s_zdr = s_or.apply_patch({"openweight_zdr_model": "z-ai/glm-5.3"})
        self.assertEqual(s_zdr.tee_trust_level, "policy_zdr")
        self.assertFalse(s_zdr.tee_verified)

        # 4. Backward-compatible migration: existing 0600 control-center.json omitting tee_provider
        #    with openweight_zdr_enabled=True / default_engine='tee_or_zdr' / private_files_mode='tee_or_zdr'
        #    migrates cleanly to tee_provider='openrouter_tee'!
        for legacy_payload in (
            {"openweight_zdr_enabled": True},
            {"default_engine": "tee_or_zdr"},
            {"private_files_mode": "tee_or_zdr"},
            {"openweight_zdr_enabled": True, "openweight_zdr_model": "deepseek/deepseek-v4.1-flash-1214:tee"},
        ):
            migrated = ControlCenterSettings.from_dict(legacy_payload, strict=False)
            self.assertEqual(migrated.tee_provider, "openrouter_tee", legacy_payload)
            self.assertEqual(migrated.tee_proxy_url, "", legacy_payload)
            self.assertFalse(migrated.tee_verified, legacy_payload)
            self.assertEqual(migrated.tee_trust_level, "provider_declared_tee", legacy_payload)

        # Disk load via ControlCenterStore._load_locked() preserves existing OpenRouter configs!
        with tempfile.TemporaryDirectory(prefix="cc-tee-migrate-") as td:
            cfg_path = Path(td) / "control-center.json"
            fd = os.open(cfg_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.fchmod(fd, 0o600)
                os.write(
                    fd,
                    json.dumps(
                        {
                            "settings": {
                                "default_engine": "tee_or_zdr",
                                "openweight_zdr_enabled": True,
                                "openweight_zdr_model": "google/gemma-4-31b-it:tee",
                            }
                        }
                    ).encode("utf-8"),
                )
            finally:
                os.close(fd)
            store = ControlCenterStore(cfg_path)
            loaded = store.load()
            self.assertEqual(loaded.tee_provider, "openrouter_tee")
            self.assertEqual(loaded.tee_proxy_url, "")
            self.assertEqual(loaded.openweight_zdr_model, "google/gemma-4-31b-it:tee")
            self.assertEqual(loaded.tee_trust_level, "provider_declared_tee")
            self.assertFalse(loaded.tee_verified)

        # 5. P2 #6: Non-strict from_dict(..., defaults=existing, strict=False) and apply_patch(..., strict=False)
        #    MUST preserve an already-configured maple / custom_tee_proxy provider (never overwrite with openrouter_tee!)
        existing_maple = ControlCenterSettings(
            default_engine="frontier_masked",
            tee_provider="maple",
            tee_proxy_url="http://127.0.0.1:8080/v1",
            openweight_zdr_model="deepseek-v4-1-flash",
        )
        patched_maple = ControlCenterSettings.from_dict(
            {"default_engine": "tee_or_zdr"},
            defaults=existing_maple,
            strict=False,
        )
        self.assertEqual(patched_maple.tee_provider, "maple")
        self.assertEqual(patched_maple.tee_proxy_url, "http://127.0.0.1:8080/v1")
        self.assertEqual(patched_maple.openweight_zdr_model, "deepseek-v4-1-flash")
        self.assertTrue(patched_maple.tee_verified)

        patched_maple_2 = existing_maple.apply_patch(
            {"private_files_mode": "tee_or_zdr", "openweight_zdr_enabled": True},
            strict=False,
        )
        self.assertEqual(patched_maple_2.tee_provider, "maple")
        self.assertEqual(patched_maple_2.tee_proxy_url, "http://127.0.0.1:8080/v1")

        existing_custom = ControlCenterSettings(
            default_engine="frontier_masked",
            tee_provider="custom_tee_proxy",
            tee_proxy_url="http://127.0.0.1:9443/v1",
            openweight_zdr_model="custom-enclave-model",
        )
        patched_custom = ControlCenterSettings.from_dict(
            {"openweight_zdr_enabled": True, "default_engine": "tee_or_zdr"},
            defaults=existing_custom,
            strict=False,
        )
        self.assertEqual(patched_custom.tee_provider, "custom_tee_proxy")
        self.assertEqual(patched_custom.tee_proxy_url, "http://127.0.0.1:9443/v1")
        self.assertEqual(patched_custom.openweight_zdr_model, "custom-enclave-model")
        self.assertTrue(patched_custom.tee_verified)

    def test_wave4a_newmean_and_browser_desktop_access_controls_validation_and_persistence(self) -> None:
        from gateway.core import (
            DEFAULT_DESKTOP_BLOCKED_APPS,
            VALID_BROWSER_DESKTOP_ACCESS_MODES,
        )

        self.assertEqual(VALID_BROWSER_DESKTOP_ACCESS_MODES, ("ask_first", "blocklist", "allowlist_only"))
        self.assertEqual(
            DEFAULT_DESKTOP_BLOCKED_APPS,
            ("Bitwarden", "1Password", "Keychain Access", "Passwords", "Terminal", "Finder", "System Settings", "Obsidian"),
        )

        # 1. Safe defaults & exports
        s_def = ControlCenterSettings()
        self.assertTrue(s_def.newmean_pii_enabled)
        self.assertEqual(s_def.browser_desktop_access_mode, "ask_first")
        self.assertEqual(s_def.browser_blocked_domains, ())
        self.assertEqual(s_def.desktop_blocked_apps, DEFAULT_DESKTOP_BLOCKED_APPS)

        # 2. Valid updates & round-trip serialization
        patched = s_def.apply_patch(
            {
                "newmean_pii_enabled": False,
                "browser_desktop_access_mode": "blocklist",
                "browser_blocked_domains": ["bank.example", "BANK.EXAMPLE", "portal.test"],
                "desktop_blocked_apps": ["Bitwarden", "bitwarden", "Mail"],
            },
            strict=True,
        )
        self.assertFalse(patched.newmean_pii_enabled)
        self.assertEqual(patched.browser_desktop_access_mode, "blocklist")
        self.assertEqual(patched.browser_blocked_domains, ("bank.example", "portal.test"))
        self.assertEqual(patched.desktop_blocked_apps, ("Bitwarden", "Mail"))
        d = patched.to_dict()
        self.assertFalse(d["newmean_pii_enabled"])
        self.assertEqual(d["browser_desktop_access_mode"], "blocklist")
        self.assertEqual(d["browser_blocked_domains"], ["bank.example", "portal.test"])
        self.assertEqual(d["desktop_blocked_apps"], ["Bitwarden", "Mail"])

        # 3. Fail-closed validation rejects bad types, unknown modes, control chars, >200 domains, >100 apps, traversal
        with self.assertRaises(ControlCenterValidationError):
            ControlCenterSettings(newmean_pii_enabled="yes")  # type: ignore[arg-type]
        with self.assertRaises(ControlCenterValidationError):
            ControlCenterSettings(browser_desktop_access_mode="allow_all")
        with self.assertRaises(ControlCenterValidationError):
            ControlCenterSettings(browser_blocked_domains=("bad domain.example",))
        with self.assertRaises(ControlCenterValidationError):
            ControlCenterSettings(browser_blocked_domains=("bank.example\x00",))
        with self.assertRaises(ControlCenterValidationError):
            ControlCenterSettings(
                browser_blocked_domains=tuple(f"d{i}.example" for i in range(201))
            )
        with self.assertRaises(ControlCenterValidationError):
            ControlCenterSettings(desktop_blocked_apps=("Terminal\x00",))
        with self.assertRaises(ControlCenterValidationError):
            ControlCenterSettings(desktop_blocked_apps=("../Terminal.app",))
        with self.assertRaises(ControlCenterValidationError):
            ControlCenterSettings(desktop_blocked_apps=tuple(f"App{i}" for i in range(101)))

        # 4. Persistence + backward-compatible load of older control-center.json lacking the 4 new fields
        with tempfile.TemporaryDirectory(prefix="cc-wave4a-") as td:
            old_path = Path(td) / "old-control-center.json"
            fd = os.open(old_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.fchmod(fd, 0o600)
                os.write(
                    fd,
                    json.dumps(
                        {
                            "settings": {
                                "default_engine": "frontier_masked",
                                "private_files_mode": "local_only",
                                "mask_third_party_details": True,
                            }
                        }
                    ).encode("utf-8"),
                )
            finally:
                os.close(fd)
            store = ControlCenterStore(old_path)
            loaded = store.get()
            self.assertTrue(loaded.newmean_pii_enabled)
            self.assertEqual(loaded.browser_desktop_access_mode, "ask_first")
            self.assertEqual(loaded.browser_blocked_domains, ())
            self.assertEqual(loaded.desktop_blocked_apps, DEFAULT_DESKTOP_BLOCKED_APPS)

            store.update(
                {
                    "newmean_pii_enabled": False,
                    "browser_desktop_access_mode": "allowlist_only",
                    "browser_blocked_domains": ["ads.example"],
                    "desktop_blocked_apps": ["Keychain Access", "Terminal"],
                }
            )
            reloaded = ControlCenterStore(old_path).get()
            self.assertFalse(reloaded.newmean_pii_enabled)
            self.assertEqual(reloaded.browser_desktop_access_mode, "allowlist_only")
            self.assertEqual(reloaded.browser_blocked_domains, ("ads.example",))
            self.assertEqual(reloaded.desktop_blocked_apps, ("Keychain Access", "Terminal"))

    def test_domain_253_char_cap_and_runtime_enforcement_of_wave4a_settings(self) -> None:
        # 1. P2 #6: RFC 1035 253-char total domain length cap applies to both allowed and blocked domains
        ok_253 = ("a" * 63 + ".") * 3 + ("b" * 57) + ".com"  # 64*3 + 61 = 253
        too_long_254 = ("a" * 63 + ".") * 3 + ("b" * 58) + ".com"  # 254
        self.assertEqual(len(ok_253), 253)
        self.assertEqual(len(too_long_254), 254)
        self.assertEqual(ControlCenterSettings(browser_allowed_domains=(ok_253,)).browser_allowed_domains, (ok_253,))
        self.assertEqual(ControlCenterSettings(browser_blocked_domains=(ok_253,)).browser_blocked_domains, (ok_253,))
        with self.assertRaises(ControlCenterValidationError):
            ControlCenterSettings(browser_allowed_domains=(too_long_254,))
        with self.assertRaises(ControlCenterValidationError):
            ControlCenterSettings(browser_blocked_domains=(too_long_254,))

        # 2. P1 #4: newmean_pii_enabled propagates into build_airlock_config()
        self.assertTrue(ControlCenterSettings(newmean_pii_enabled=True).build_airlock_config().newmean_pii_enabled)
        self.assertFalse(ControlCenterSettings(newmean_pii_enabled=False).build_airlock_config().newmean_pii_enabled)

        # 3. P1 #4: browser_blocked_domains & desktop_blocked_apps enforced across ALL modes
        for mode in ("ask_first", "blocklist", "allowlist_only"):
            s = ControlCenterSettings(
                execution_lane="local_hands",
                browser_desktop_access_mode=mode,
                browser_allowed_domains=("bank.example", "docs.example"),
                browser_blocked_domains=("bank.example",),
                desktop_allowed_apps=("Calculator", "PrivateVaultApp"),
                desktop_blocked_apps=("PrivateVaultApp",),
            )
            # Exact domain, subdomain, schemeless host:port, and trailing-dot/path variants blocked
            for dom in (
                "bank.example",
                "https://login.bank.example/auth",
                "bank.example:443",
                "login.bank.example:8443",
                "BANK.EXAMPLE.:443/login",
                "https://bank.example:443/a",
            ):
                dec = validate_execution_lane(s, tool="web_browse", target_domain=dom)
                self.assertFalse(dec.allowed, f"mode={mode} must block {dom}")
                self.assertFalse(dec.requires_confirmation, f"mode={mode} must hard-block {dom}")
                self.assertEqual(dec.reason_code, "browser_domain_blocked")
            # Custom blocked app blocked by canonical identity and reverse-DNS bundle ID, plus sensitive system apps
            for app in (
                "PrivateVaultApp",
                "/Applications/PrivateVaultApp.app",
                "com.vendor.PrivateVaultApp",
                "com.vendor.private-vault-app",
                "com.vendor.PrivateVaultApp.helper",
            ):
                dec_app = validate_execution_lane(s, tool="desktop_act", target_app=app)
                self.assertFalse(dec_app.allowed, f"mode={mode} must block {app}")
                self.assertFalse(dec_app.requires_confirmation, f"mode={mode} must hard-block {app}")
                self.assertEqual(dec_app.reason_code, "desktop_app_blocked")
            dec_sens = validate_execution_lane(s, tool="desktop_act", target_app="Keychain Access")
            self.assertFalse(dec_sens.allowed)
            self.assertFalse(dec_sens.requires_confirmation)
            self.assertEqual(dec_sens.reason_code, "sensitive_system_app_blocked")

        # 3b. P1 #2: ask_first requires confirmation for unlisted targets (both empty and non-empty allowlists),
        # allows allowlisted targets, and preserves Lane 3's stricter hard-deny requirement.
        for lane in ("masked_mirror", "local_hands"):
            s_ask_empty = ControlCenterSettings(
                execution_lane=lane,  # type: ignore[arg-type]
                browser_desktop_access_mode="ask_first",
                browser_allowed_domains=(),
                desktop_allowed_apps=(),
                browser_blocked_domains=("bank.example",),
                desktop_blocked_apps=("PrivateVaultApp",),
            )
            dec_w_empty = validate_execution_lane(s_ask_empty, tool="web_browse", target_domain="other.example")
            self.assertFalse(dec_w_empty.allowed)
            self.assertTrue(dec_w_empty.requires_confirmation)
            self.assertEqual(dec_w_empty.reason_code, "ask_first_requires_confirmation")

            dec_d_empty = validate_execution_lane(s_ask_empty, tool="desktop_act", target_app="Calculator")
            self.assertFalse(dec_d_empty.allowed)
            self.assertTrue(dec_d_empty.requires_confirmation)
            self.assertEqual(dec_d_empty.reason_code, "ask_first_requires_confirmation")

            s_ask_nonempty = ControlCenterSettings(
                execution_lane=lane,  # type: ignore[arg-type]
                browser_desktop_access_mode="ask_first",
                browser_allowed_domains=("docs.example",),
                desktop_allowed_apps=("Calculator",),
                browser_blocked_domains=("bank.example",),
                desktop_blocked_apps=("PrivateVaultApp",),
            )
            self.assertTrue(validate_execution_lane(s_ask_nonempty, tool="web_browse", target_domain="api.docs.example").allowed)
            self.assertTrue(validate_execution_lane(s_ask_nonempty, tool="desktop_act", target_app="Calculator").allowed)

            dec_w_unlisted = validate_execution_lane(s_ask_nonempty, tool="web_browse", target_domain="other.example")
            self.assertFalse(dec_w_unlisted.allowed)
            self.assertTrue(dec_w_unlisted.requires_confirmation)
            self.assertEqual(dec_w_unlisted.reason_code, "ask_first_requires_confirmation")

            dec_d_unlisted = validate_execution_lane(s_ask_nonempty, tool="desktop_act", target_app="Notes")
            self.assertFalse(dec_d_unlisted.allowed)
            self.assertTrue(dec_d_unlisted.requires_confirmation)
            self.assertEqual(dec_d_unlisted.reason_code, "ask_first_requires_confirmation")

            # Allowlist matching must NEVER be loosened by reverse-DNS bundle-ID tails
            dec_d_rdns_allow = validate_execution_lane(
                s_ask_nonempty, tool="desktop_act", target_app="com.vendor.Calculator"
            )
            self.assertFalse(dec_d_rdns_allow.allowed)
            self.assertTrue(dec_d_rdns_allow.requires_confirmation)
            self.assertEqual(dec_d_rdns_allow.reason_code, "ask_first_requires_confirmation")

        # Lane 3 stays strictly hard-denied (requires_confirmation=False) even under ask_first
        s_l3_ask = ControlCenterSettings(
            execution_lane="single_target_cloud",
            browser_desktop_access_mode="ask_first",
            browser_allowed_domains=("docs.example",),
            desktop_allowed_apps=("Calculator",),
        )
        dec_l3_w = validate_execution_lane(s_l3_ask, tool="web_browse", target_domain="other.example")
        self.assertFalse(dec_l3_w.allowed)
        self.assertFalse(dec_l3_w.requires_confirmation)
        self.assertEqual(dec_l3_w.reason_code, "lane_3_target_not_allowlisted")

        dec_l3_d = validate_execution_lane(s_l3_ask, tool="desktop_act", target_app="Notes")
        self.assertFalse(dec_l3_d.allowed)
        self.assertFalse(dec_l3_d.requires_confirmation)
        self.assertEqual(dec_l3_d.reason_code, "lane_3_target_not_allowlisted")

        # 4. P1 #4: allowlist_only fails closed when allowlists are empty or target is unlisted
        s_empty_allow = ControlCenterSettings(
            execution_lane="local_hands",
            browser_desktop_access_mode="allowlist_only",
            browser_allowed_domains=(),
            desktop_allowed_apps=(),
        )
        self.assertFalse(validate_execution_lane(s_empty_allow, tool="web_browse", target_domain="docs.example").allowed)
        self.assertFalse(validate_execution_lane(s_empty_allow, tool="desktop_act", target_app="Calculator").allowed)

        s_nonempty_allow = ControlCenterSettings(
            execution_lane="local_hands",
            browser_desktop_access_mode="allowlist_only",
            browser_allowed_domains=("docs.example",),
            desktop_allowed_apps=("Calculator",),
        )
        self.assertTrue(validate_execution_lane(s_nonempty_allow, tool="web_browse", target_domain="api.docs.example").allowed)
        self.assertFalse(validate_execution_lane(s_nonempty_allow, tool="web_browse", target_domain="other.example").allowed)
        self.assertTrue(validate_execution_lane(s_nonempty_allow, tool="desktop_act", target_app="Calculator").allowed)
        self.assertFalse(validate_execution_lane(s_nonempty_allow, tool="desktop_act", target_app="Notes").allowed)

        # 5. P1 #4: blocklist mode allows unlisted targets in Lane 2, while still enforcing Lane 3 requirements
        s_blocklist_l2 = ControlCenterSettings(
            execution_lane="local_hands",
            browser_desktop_access_mode="blocklist",
            browser_blocked_domains=("bank.example",),
            desktop_blocked_apps=("PrivateVaultApp",),
        )
        self.assertTrue(validate_execution_lane(s_blocklist_l2, tool="web_browse", target_domain="other.example").allowed)
        self.assertTrue(validate_execution_lane(s_blocklist_l2, tool="desktop_act", target_app="Notes").allowed)

        s_blocklist_l3 = ControlCenterSettings(
            execution_lane="single_target_cloud",
            browser_desktop_access_mode="blocklist",
            browser_allowed_domains=(),
            desktop_allowed_apps=(),
        )
        self.assertFalse(validate_execution_lane(s_blocklist_l3, tool="web_browse", target_domain="other.example").allowed)

    def test_cloud_retention_checked_providers_validation_sorting_and_persistence(self) -> None:
        from gateway.core.control_center import (
            MAX_CLOUD_RETENTION_CHECKED_PROVIDERS,
            VALID_CLOUD_RETENTION_PROVIDER_IDS,
        )

        # 1. Default is empty tuple; omitted field in legacy JSON defaults cleanly to ()
        default_s = ControlCenterSettings()
        self.assertEqual(default_s.cloud_retention_checked_providers, ())
        self.assertEqual(default_s.to_dict()["cloud_retention_checked_providers"], [])
        self.assertEqual(
            ControlCenterSettings.from_dict({"default_engine": "frontier_masked"}).cloud_retention_checked_providers,
            (),
        )

        # 2. Deduplicated, lowercased, and sorted canonically
        s = ControlCenterSettings(
            cloud_retention_checked_providers=["OpenAI", "claude", "openai", "  google  ", "grok"]
        )
        self.assertEqual(
            s.cloud_retention_checked_providers,
            ("claude", "google", "grok", "openai"),
        )
        # Round-trip to_dict / from_dict
        rebuilt = ControlCenterSettings.from_dict(s.to_dict(), strict=True)
        self.assertEqual(rebuilt.cloud_retention_checked_providers, ("claude", "google", "grok", "openai"))

        # All allowlisted provider IDs are accepted
        all_s = ControlCenterSettings(
            cloud_retention_checked_providers=list(VALID_CLOUD_RETENTION_PROVIDER_IDS)
        )
        self.assertEqual(
            all_s.cloud_retention_checked_providers,
            tuple(sorted(VALID_CLOUD_RETENTION_PROVIDER_IDS)),
        )

        # 3. Fail-closed rejections with ContractValidationError
        for bad_val in (
            "claude",  # raw string rejected
            b"claude",
            123,
            True,
            None,
            {"claude": True},
            ["unknown_provider"],
            ["claude", ""],
            ["claude", 42],
            ["claude\n"],
            ["claude"] * (MAX_CLOUD_RETENTION_CHECKED_PROVIDERS + 1),
        ):
            with self.subTest(bad_val=bad_val):
                with self.assertRaises(ContractValidationError):
                    ControlCenterSettings(cloud_retention_checked_providers=bad_val)  # type: ignore[arg-type]
                with self.assertRaises(ContractValidationError):
                    ControlCenterSettings.from_dict(
                        {"cloud_retention_checked_providers": bad_val}, strict=True
                    )

        # 4. Persistence round-trip via 0600 ControlCenterStore
        with tempfile.TemporaryDirectory(prefix="apk-ctrl-retention-") as td:
            cfg_path = Path(td) / "control-center.json"
            store = ControlCenterStore(path=cfg_path)
            updated = store.update(
                {"cloud_retention_checked_providers": ["openrouter", "claude", "openrouter"]},
                strict=True,
            )
            self.assertEqual(updated.cloud_retention_checked_providers, ("claude", "openrouter"))
            reloaded = ControlCenterStore(path=cfg_path).get()
            self.assertEqual(reloaded.cloud_retention_checked_providers, ("claude", "openrouter"))
            with self.assertRaises(ContractValidationError):
                store.update({"cloud_retention_checked_providers": ["not_a_provider"]}, strict=True)


if __name__ == "__main__":
    unittest.main()
