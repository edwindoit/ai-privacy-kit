"""Comprehensive synthetic unit test suite for `gateway.core.masked_mirror`."""

from __future__ import annotations

import ast
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core import masked_mirror
from gateway.core.airlock import AirlockSecurityError, AirlockSession
from gateway.core.contracts import ContractValidationError, SensitivityLevel
from gateway.core.masked_mirror import (
    HARD_SAFETY_FLOOR_LABELS,
    MIRROR_BRANCH_NAME,
    MIRROR_STORE_SCHEMA_VERSION,
    MirrorConflictError,
    MirrorSecurityError,
    ProjectMirrorConfig,
    ProjectPseudonymStore,
    STANDARD_SENSITIVE_HOME_RELDIRS,
    apply_mirror_diff,
    build_seatbelt_sandbox_profile,
    classify_note_sensitivity,
    hard_redact_mirror_text,
    inspect_mirror_diff,
    run_in_masked_sandbox,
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

        allowed_sibling_modules = {"contracts", "airlock", "telemetry", "vault_index"}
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

            # Rotate generation & nonce.
            old_nonce = reloaded.session_nonce
            old_gen = reloaded.generation
            new_gen = reloaded.rotate()
            self.assertEqual(new_gen, old_gen + 1)
            self.assertNotEqual(reloaded.session_nonce, old_nonce)
            self.assertTrue(reloaded.needs_full_rebuild)
            self.assertEqual(reloaded.real_to_mask, {})
            self.assertEqual(reloaded.mask_to_real, {})
            self.assertEqual(reloaded.file_manifest, {})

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

            # Rotate pseudonym store and confirm full clean rebuild mints fresh nonces & filenames.
            store_after = ProjectPseudonymStore.load(cfg.state_dir, project_id=cfg.project_id)
            old_nonce = store_after.session_nonce
            store_after.rotate()
            res4 = sync_project_mirror(cfg)
            self.assertEqual(res4.generation, 2)
            self.assertTrue(res4.committed)
            store_gen2 = ProjectPseudonymStore.load(cfg.state_dir, project_id=cfg.project_id)
            self.assertNotEqual(store_gen2.session_nonce, old_nonce)
            new_nora_mir = store_gen2.real_relpath_to_mirror_relpath["people/Nora Lindqvist.md"]
            self.assertNotEqual(new_nora_mir, nora_mir_rel)
            self.assertFalse((cfg.mirror_root / nora_mir_rel).exists())
            self.assertTrue((cfg.mirror_root / new_nora_mir).is_file())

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

    def test_plausible_surrogate_and_ephemeral_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            src = root / "src"
            (src / "people").mkdir(parents=True)
            (src / "people" / "Henrik Solberg.md").write_text(
                "Contact: Henrik Solberg (henrik@northbridge.example).\n",
                encoding="utf-8",
            )
            cfg = ProjectMirrorConfig(
                project_id="surrogate-ephemeral",
                source_root=src,
                mirror_root=root / "mirror",
                state_dir=root / "state",
                profile="vault",
                mode="ephemeral",
                airlock_mode="plausible_surrogate",
            )
            res1 = sync_project_mirror(cfg)
            self.assertEqual(res1.generation, 1)
            store1 = ProjectPseudonymStore.load(cfg.state_dir, project_id=cfg.project_id)
            nonce1 = store1.session_nonce
            mir_rel1 = store1.real_relpath_to_mirror_relpath["people/Henrik Solberg.md"]
            mir_text = (cfg.mirror_root / mir_rel1).read_text(encoding="utf-8")
            self.assertNotIn("Henrik Solberg", mir_text)
            self.assertNotIn("henrik@northbridge.example", mir_text)
            self.assertIn(".example.invalid", mir_text)

            # Ephemeral re-sync rotates automatically.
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
            (src / "health" / "checkup.md").write_text("HbA1c 6.5%.\n", encoding="utf-8")
            (src / "mixed.md").write_text(
                f"API key: sk-proj-VaultHardFloorSecret999999\n"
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

            # 2. With exclude_strict=False, Hard Safety Floor STILL permanently strips all 5 categories!
            cfg_floor = ProjectMirrorConfig(
                project_id="hard-floor-vault",
                source_root=src,
                mirror_root=root / "mirror_floor",
                state_dir=root / "state_floor",
                profile="vault",
                exclude_strict=False,
            )
            res_floor = sync_project_mirror(cfg_floor)
            self.assertEqual(res_floor.blocked_files, ())
            mir_mixed = (cfg_floor.mirror_root / "mixed.md").read_text(encoding="utf-8")
            for secret in (
                "sk-proj-VaultHardFloorSecret999999",
                _make_valid_iban(),
                _make_valid_bsn(),
                _make_luhn_card(),
                "dana",
            ):
                self.assertNotIn(secret, mir_mixed)
            self.assertIn("[SECRET_REDACTED]", mir_mixed)
            self.assertIn("[IBAN_REDACTED]", mir_mixed)
            self.assertIn("[NATIONAL_ID_REDACTED]", mir_mixed)
            self.assertIn("[CARD_REDACTED]", mir_mixed)
            self.assertIn("[LOCAL_PATH_REDACTED]", mir_mixed)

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
                allow_network=False,
            )
            self.assertTrue(profile.startswith("(version 1)\n(allow default)\n"))
            self.assertIn("(deny network*)", profile)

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

            # Synthetic STRICT health & journal notes
            (src / "health" / "blood-panel.md").write_text(
                "Patient Elena Lindqvist (elena.lindqvist@clinic.example, IBAN NL91ABNA0417164300)\n"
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
            # Hard-locked secret/credential files that MUST NEVER be un-stricted
            (src / ".env").write_text("API_KEY=sk-proj-syntheticEnvSecret1234567890\n", encoding="utf-8")
            (src / ".env.local").write_text("TOKEN=ghp_SyntheticToken1234567890abcdef12\n", encoding="utf-8")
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

            # 1. Allowlisted health & journal notes were synced AND PII-masked (never raw PII/IBAN!)
            bp_meta = store.file_manifest["health/blood-panel.md"]
            self.assertFalse(bp_meta["excluded_strict"])
            self.assertTrue(bp_meta["strict_allowlisted"])
            bp_mir = (mir / bp_meta["mirror_relpath"]).read_text(encoding="utf-8")
            self.assertIn("Ferritin 42 ng/mL", bp_mir)
            self.assertNotIn("STRICT_EXCLUDED", bp_mir)
            self.assertNotIn("Elena Lindqvist", bp_mir)
            self.assertNotIn("elena.lindqvist@clinic.example", bp_mir)
            self.assertNotIn("NL91ABNA0417164300", bp_mir)
            self.assertIn("[IBAN_REDACTED]", bp_mir)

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


if __name__ == "__main__":
    unittest.main()
