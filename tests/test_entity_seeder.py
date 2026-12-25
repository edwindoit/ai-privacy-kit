#!/usr/bin/env python3
"""Comprehensive unit and adversarial security tests for `gateway.core.entity_seeder`."""

from __future__ import annotations

import ast
import hashlib
import hmac
import json
import os
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core import entity_seeder  # noqa: E402
from gateway.core.airlock import OptionalDependencyError  # noqa: E402
from gateway.core.entity_seeder import (  # noqa: E402
    SEED_STATE_ENC_FILENAME,
    SEED_STATE_JSON_FILENAME,
    SEED_STATE_SCHEMA_VERSION,
    EntitySeedManager,
    EntitySeederError,
    EntitySeederSecurityError,
    EntitySeederValidationError,
    SeedSourceSpec,
    derive_distinctive_person_parts,
    fingerprint_contacts_file,
    fingerprint_git_repo,
    fingerprint_markdown_vault,
    fingerprint_sqlite,
    hash_source_path,
    merge_known_entities,
    seed_from_contacts_file,
    seed_from_git_repo,
    seed_from_markdown_vault,
    seed_from_sqlite,
    validate_seeded_org_name,
    validate_seeded_person_name,
)
from gateway.core.keystore import (  # noqa: E402
    InMemoryKeyStore,
    KeyFileKeyStore,
    KeyStoreError,
)
from gateway.core.person_scorer import MultiLangPersonScorer  # noqa: E402


class _FakeAESGCM:
    """Deterministic authenticated cipher double mimicking `cryptography` AESGCM API."""

    def __init__(self, key: bytes) -> None:
        if len(key) != 32:
            raise ValueError("Expected 32-byte key")
        self._key = bytes(key)

    def _keystream(self, nonce: bytes, length: int) -> bytes:
        out = bytearray()
        counter = 0
        while len(out) < length:
            block = hashlib.sha256(self._key + nonce + counter.to_bytes(4, "big")).digest()
            out.extend(block)
            counter += 1
        return bytes(out[:length])

    def encrypt(self, nonce: bytes, data: bytes, associated_data: bytes | None) -> bytes:
        if len(nonce) != 12:
            raise ValueError("Nonce must be 12 bytes")
        ks = self._keystream(nonce, len(data))
        ct = bytes(a ^ b for a, b in zip(data, ks))
        aad = associated_data or b""
        tag = hmac.new(self._key, nonce + aad + ct, hashlib.sha256).digest()[:16]
        return ct + tag

    def decrypt(self, nonce: bytes, data: bytes, associated_data: bytes | None) -> bytes:
        if len(nonce) != 12 or len(data) < 16:
            raise ValueError("Invalid ciphertext or nonce")
        ct, tag = data[:-16], data[-16:]
        aad = associated_data or b""
        expected = hmac.new(self._key, nonce + aad + ct, hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(tag, expected):
            raise ValueError("Authentication tag mismatch")
        ks = self._keystream(nonce, len(ct))
        return bytes(a ^ b for a, b in zip(ct, ks))


def _git_run(repo: Path, args: list[str], extra_env: dict[str, str] | None = None) -> None:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", ""),
        "LC_ALL": "C.UTF-8",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
    }
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        env=env,
        capture_output=True,
        text=True,
        shell=False,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {args} failed ({proc.returncode}): {proc.stderr}")


def _git_commit(
    repo: Path,
    filename: str,
    content: str,
    *,
    author_name: str,
    author_email: str,
    committer_name: str | None = None,
    committer_email: str | None = None,
    message: str = "commit",
) -> None:
    (repo / filename).write_text(content, encoding="utf-8")
    _git_run(repo, ["add", filename])
    _git_run(
        repo,
        ["commit", "-m", message],
        extra_env={
            "GIT_AUTHOR_NAME": author_name,
            "GIT_AUTHOR_EMAIL": author_email,
            "GIT_COMMITTER_NAME": committer_name or author_name,
            "GIT_COMMITTER_EMAIL": committer_email or author_email,
        },
    )


class StaticSecurityAndPurityTests(unittest.TestCase):
    """Static AST hygiene checks on `gateway/core/entity_seeder.py`."""

    def test_zero_pathname_chmod_zero_shell_true_and_strict_dag(self) -> None:
        src_path = Path(entity_seeder.__file__).resolve()
        source = src_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(src_path))

        allowed_siblings = {"airlock", "contracts", "keystore", "person_scorer", "telemetry"}
        forbidden_siblings = {"proxy", "masked_mirror", "dashboard", "sandbox_agent", "privacy_mcp"}

        for node in ast.walk(tree):
            # Verify zero pathname `os.chmod(...)` calls
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr == "chmod":
                    self.fail("entity_seeder.py must never call pathname chmod; use os.fchmod on an open fd.")
            # Verify zero `shell=True` subprocess calls
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        self.fail("entity_seeder.py must never invoke subprocess with shell=True.")
            # Verify stdlib-only + strict acyclic sibling imports
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self.assertIn(top, sys.stdlib_module_names, f"Non-stdlib import: {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                if node.level > 1:
                    self.fail(f"Disallowed parent-level relative import (level={node.level})")
                elif node.level == 1:
                    mod = (node.module or "").split(".")[0]
                    self.assertNotIn(mod, forbidden_siblings)
                    self.assertIn(mod, allowed_siblings, f"Unexpected sibling import: .{mod}")
                elif node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    self.assertIn(top, sys.stdlib_module_names, f"Non-stdlib import: {node.module}")

        # Never invoke real OS keychain or open binaries directly
        self.assertNotIn("/usr/bin/security", source)
        self.assertNotIn("/usr/bin/open", source)


class PrecisionGuardrailTests(unittest.TestCase):
    """Verify strict zero-FP name/org validation, derived parts, and `MultiLangPersonScorer` recall."""

    def test_person_validator_rejects_anti_lexicon_and_code_tokens(self) -> None:
        rejected_candidates = [
            "",
            "   ",
            "A",
            "Li",
            "Bob",
            "Jan",
            "A" * 81,
            "One Two Three Four Five Six",
            "Admin",
            "Support",
            "Test",
            "Test User",
            "Main",
            "React",
            "Docker",
            "Unknown",
            "None",
            "Null",
            "Default",
            "System",
            "Guest",
            "User",
            "Owner",
            "Manager",
            "Team",
            "Sales",
            "Info",
            "Billing",
            "Privacy",
            "van",
            "de",
            "von",
            "Park",
            "White",
            "Green",
            "Long",
            "Short",
            "Young",
            "King",
            "Hill",
            "Stone",
            "Wood",
            "Black",
            "Brown",
            "Day",
            "May",
            "March",
            "April",
            "June",
            "August",
            "Airlock Mirror",
            "GitHub Actions",
            "San Francisco",
            "New York",
            "Den Haag",
            "Kamer van Koophandel",
            "Northwind B.V.",
            "Support Team",
            "Sales Manager",
            "Billing Department",
            "Green Park",
            "Long Short",
            "May March",
            "Elena van",
            "van Dijk",
            "myVariable",
            "UserService",
            "AirlockConfig",
            "snake_case",
            "first_name",
            "kebab-case",
            "privacy-kit",
            "MAX_ROWS",
            "API",
            "ADMIN",
            "foo=bar",
            "fn(Soren)",
            "obj{key}",
            "a<b",
            "*Soren*",
            "$Soren",
            "#Soren",
            "Soren%",
            "https://example.com/profile",
            "www.example.com",
            "soren@northwind.example",
            "/opt/data/notes.md",
            "C:\\temp\\file.txt",
            "entity_seeder.py",
            "notes.md",
            "config.json",
            "index.ts",
            "2026-12-25",
            "123456",
            "Soren123",
            "dependabot[bot]",
            "renovate[bot]",
            "Soren\nVeldhuizen",
            "Soren\x00Veldhuizen",
        ]
        for cand in rejected_candidates:
            self.assertIsNone(
                validate_seeded_person_name(cand),
                f"Expected person candidate to be REJECTED, got accepted: {cand!r}",
            )

    def test_person_validator_accepts_clean_names_and_normalizes(self) -> None:
        cases = {
            "Soren Veldhuizen": "Soren Veldhuizen",
            "Mireille Koster": "Mireille Koster",
            "Elena Lindqvist": "Elena Lindqvist",
            "Elena van Dijk": "Elena van Dijk",
            "Pieter van der Berg": "Pieter van der Berg",
            "J.P. van Dijk": "J.P. van Dijk",
            "Elena M. Visser": "Elena M. Visser",
            "Anne-Marie de Vries": "Anne-Marie de Vries",
            "Clara Park": "Clara Park",
            "Dr. Soren Veldhuizen": "Soren Veldhuizen",
            '"  Soren   Veldhuizen, "': "Soren Veldhuizen",
            "(Mireille Koster)": "Mireille Koster",
            "So\u0308ren Veldhuizen": "S\u00f6ren Veldhuizen",  # NFD -> NFC
        }
        for raw, expected in cases.items():
            self.assertEqual(validate_seeded_person_name(raw), expected, f"Failed for {raw!r}")

    def test_derive_distinctive_person_parts_blocks_particles_and_common_nouns(self) -> None:
        self.assertEqual(
            derive_distinctive_person_parts("Soren Veldhuizen"),
            ("Soren", "Veldhuizen"),
        )
        self.assertEqual(
            derive_distinctive_person_parts("Mireille Koster"),
            ("Mireille", "Koster"),
        )
        # `van` is a particle and `Dijk` is <5 / ambiguous surname -> only `Elena` derived
        self.assertEqual(derive_distinctive_person_parts("Elena van Dijk"), ("Elena",))
        self.assertEqual(derive_distinctive_person_parts("Pieter van der Berg"), ("Pieter",))

        forbidden_standalone = (
            "Park", "White", "Green", "Long", "Short", "Young", "King", "Hill",
            "Stone", "Wood", "Black", "Brown", "Day", "May", "March", "April",
            "June", "August",
        )
        for surname in forbidden_standalone:
            full = f"Soren {surname}"
            self.assertEqual(validate_seeded_person_name(full), full)
            parts = derive_distinctive_person_parts(full)
            self.assertEqual(parts, ("Soren",), f"Common noun {surname!r} leaked into derived parts: {parts}")

    def test_org_validator_precision(self) -> None:
        accepted = {
            "Northwind Logistics B.V.": "Northwind Logistics B.V.",
            "Solara Labs": "Solara Labs",
            "Koster & Partners": "Koster & Partners",
            "Meridian Health": "Meridian Health",
            "Northwind": "Northwind",
            '"Solara Labs,"': "Solara Labs",
        }
        for raw, expected in accepted.items():
            self.assertEqual(validate_seeded_org_name(raw), expected, f"Org rejected unexpectedly: {raw!r}")

        rejected = [
            "",
            "Admin",
            "Support",
            "Test",
            "Test User",
            "Main",
            "React",
            "Docker",
            "Unknown",
            "None",
            "Null",
            "Default",
            "System",
            "Guest",
            "User",
            "Owner",
            "Manager",
            "Team",
            "Sales",
            "Info",
            "Billing",
            "Privacy",
            "Support Group",
            "Test LLC",
            "Admin Systems",
            "Billing Services",
            "UserService",
            "AirlockConfig",
            "myVariable",
            "snake_case",
            "privacy-kit",
            "MAX_ROWS",
            "Inc",
            "B.V.",
            "https://northwind.example",
            "info@northwind.example",
            "/opt/northwind",
            "config.json",
            "gmail.com",
            "example.com",
        ]
        for raw in rejected:
            self.assertIsNone(validate_seeded_org_name(raw), f"Org accepted unexpectedly: {raw!r}")

    def test_seeded_rare_names_caught_by_person_scorer_in_lowercase_unanchored_text(self) -> None:
        seeded = [
            validate_seeded_person_name("Soren Veldhuizen"),
            *derive_distinctive_person_parts("Soren Veldhuizen"),
            validate_seeded_person_name("Mireille Koster"),
            *derive_distinctive_person_parts("Mireille Koster"),
        ]
        seeded_clean = [x for x in seeded if x]
        scorer = MultiLangPersonScorer(extra_known_names=seeded_clean)

        # Unanchored lowercase prose mentioning synthetic rare names + common non-names
        text = (
            "please check with soren veldhuizen and mireille koster before deploying "
            "the docker admin support panel in the park"
        )
        spans = scorer.score_person_spans(text)
        matched = [span_text for _, _, span_text, _ in spans]
        self.assertIn("soren veldhuizen", matched)
        self.assertIn("mireille koster", matched)
        for non_person in ("docker", "admin", "support", "panel", "park"):
            self.assertNotIn(non_person, [m.lower() for m in matched])

    def test_plural_surnames_role_words_and_unstructured_single_words_never_cause_lowercase_fps(
        self,
    ) -> None:
        plural_surnames = (
            "Powers", "Bridges", "Flowers", "Parks", "Marks", "Rivers",
            "Pages", "Lines", "Shields", "Frames", "Bonds", "Burns",
            "Halls", "Bells",
        )
        role_and_common_nouns = (
            "Developer", "Architect", "Maintainer", "Contributor", "Frontend",
            "Backend", "Mobile", "Laptop", "Cursor", "Milestone", "Welcome",
            "Specs", "Ideas", "Goals", "Plans", "Books", "Music", "Travel",
            "Money", "Taxes", "Kitchen",
        )

        for word in (*plural_surnames, *role_and_common_nouns):
            self.assertIsNone(
                validate_seeded_person_name(word),
                f"Single-word anti-lexicon/plural word must be rejected: {word!r}",
            )
            parts = derive_distinctive_person_parts(f"Soren {word}")
            self.assertNotIn(
                word,
                parts,
                f"Plural/common/role word leaked into derived parts: {word!r} -> {parts}",
            )

        # Multi-word pairs of role/common/plural nouns are also rejected.
        for bad_pair in (
            "Frontend Developer",
            "Backend Architect",
            "Core Maintainer",
            "Ideas Goals",
            "Plans Books",
            "Money Taxes",
            "Books Music",
            "Taxes Kitchen",
            "Powers Bridges",
            "Flowers Parks",
        ):
            self.assertIsNone(validate_seeded_person_name(bad_pair), f"Pair accepted: {bad_pair!r}")

        # Full multi-word names with plural surnames remain valid, but NEVER emit
        # standalone plural single-word masks that cause lowercase FPs in prose.
        seeded: list[str] = []
        for sur in plural_surnames:
            full = validate_seeded_person_name(f"Soren {sur}")
            self.assertEqual(full, f"Soren {sur}")
            assert full is not None
            seeded.append(full)
            derived = derive_distinctive_person_parts(full)
            self.assertEqual(derived, ("Soren",))
            seeded.extend(derived)

        scorer = MultiLangPersonScorer(extra_known_names=seeded)
        lowercase_noise = " ".join(w.lower() for w in (*plural_surnames, *role_and_common_nouns))
        self.assertEqual(
            scorer.score_person_spans(lowercase_noise),
            [],
            "Plural/role/common nouns must never trigger lowercase FP spans.",
        )

        # Multi-word full names still match accurately while bare plurals stay unmasked.
        mixed = "check with soren bridges and soren powers about the bridges and powers"
        matched = [span_text for _, _, span_text, _ in scorer.score_person_spans(mixed)]
        self.assertEqual(matched, ["soren bridges", "soren powers"])

        # Unstructured git handles and `## People` bullets reject single-word handles/titles.
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "handles-repo"
            repo.mkdir()
            _git_run(repo, ["init"])
            for idx, handle in enumerate(("Developer", "Cursor", "Kestrel", "Elena", "Frontend")):
                _git_commit(
                    repo,
                    f"f{idx}.txt",
                    f"{idx}\n",
                    author_name=handle,
                    author_email=f"u{idx}@gmail.com",
                )
            _git_commit(
                repo,
                "human.txt",
                "ok\n",
                author_name="Mireille Koster",
                author_email="mireille@gmail.com",
            )
            git_res = seed_from_git_repo(repo)
            self.assertIn("Mireille Koster", git_res.names)
            for rejected_handle in ("Developer", "Cursor", "Kestrel", "Elena", "Frontend"):
                self.assertNotIn(rejected_handle, git_res.names)

            vault = Path(td) / "vault-bullets"
            vault.mkdir()
            (vault / "note.md").write_text(
                "## People\n"
                "- Developer — builds platform\n"
                "- Milestone — Q4 ship\n"
                "- Welcome — onboarding guide\n"
                "- Specs — draft links\n"
                "- Kitchen — espresso\n"
                "- Kestrel — single handle\n"
                "- Mireille Koster — Lead\n",
                encoding="utf-8",
            )
            vault_res = seed_from_markdown_vault(vault)
            self.assertIn("Mireille Koster", vault_res.names)
            for bad_bullet in ("Developer", "Milestone", "Welcome", "Specs", "Kitchen", "Kestrel"):
                self.assertNotIn(bad_bullet, vault_res.names)


class GitRepoSeederTests(unittest.TestCase):
    """Verify git log extraction, bot filtering, HEAD fingerprint skip, and symlink refusal."""

    def test_git_extraction_filters_bots_and_free_mail_and_tracks_head_changes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "sample-repo"
            repo.mkdir()
            _git_run(repo, ["init"])

            # Empty repo returns empty result with `git:empty` fingerprint
            empty_res = seed_from_git_repo(repo)
            self.assertEqual(empty_res.names, ())
            self.assertEqual(empty_res.orgs, ())
            self.assertEqual(fingerprint_git_repo(repo), "git:empty")

            # Commit 1: human author + distinct human committer with corporate .example domains
            _git_commit(
                repo,
                "a.txt",
                "v1\n",
                author_name="Soren Veldhuizen",
                author_email="soren@northwind.example",
                committer_name="Mireille Koster",
                committer_email="mireille@solara-labs.example",
                message="feat: initial",
            )
            # Commit 2: human author on free mail providers -> name extracted, NO org from gmail/icloud/example.com
            _git_commit(
                repo,
                "b.txt",
                "v2\n",
                author_name="Elena Lindqvist",
                author_email="elena@gmail.com",
                committer_name="Elena van Dijk",
                committer_email="elena@example.com",
                message="feat: free mail",
            )
            # Commit 3-6: bots & synthetic identities -> ALL ignored
            _git_commit(
                repo,
                "c.txt",
                "v3\n",
                author_name="dependabot[bot]",
                author_email="dependabot@" + "users.noreply.github.com",
                committer_name="GitHub Actions",
                committer_email="noreply@example.com",
                message="chore: bump",
            )
            _git_commit(
                repo,
                "d.txt",
                "v4\n",
                author_name="Airlock Mirror",
                author_email="mirror@localhost.invalid",
                committer_name="renovate[bot]",
                committer_email="bot@renovate.example",
                message="chore: mirror sync",
            )
            _git_commit(
                repo,
                "e.txt",
                "v5\n",
                author_name="root",
                author_email="root@localhost.invalid",
                committer_name="admin",
                committer_email="admin@northwind.example",
                message="chore: sys",
            )
            _git_commit(
                repo,
                "f.txt",
                "v6\n",
                author_name="Test User",
                author_email="12345+dev@" + "users.noreply.github.com",
                committer_name="ci",
                committer_email="ci@northwind.example",
                message="chore: ci",
            )

            res = seed_from_git_repo(repo)
            self.assertIn("Soren Veldhuizen", res.names)
            self.assertIn("Veldhuizen", res.names)
            self.assertIn("Mireille Koster", res.names)
            self.assertIn("Elena Lindqvist", res.names)
            self.assertIn("Elena van Dijk", res.names)
            self.assertNotIn("van", res.names)
            self.assertNotIn("Dijk", res.names)

            for bad in ("dependabot[bot]", "Airlock Mirror", "GitHub Actions", "renovate[bot]", "root", "admin", "Test User", "ci"):
                self.assertNotIn(bad, res.names)
                self.assertNotIn(bad, res.orgs)

            self.assertIn("Northwind", res.orgs)
            self.assertIn("Solara Labs", res.orgs)
            for forbidden_org in ("Gmail", "Icloud", "Proton", "Example", "Github", "Localhost"):
                self.assertNotIn(forbidden_org, res.orgs)

            # Incremental EntitySeedManager HEAD fingerprint skip + refresh after new commit
            spec = SeedSourceSpec(kind="git", path=repo)
            mgr = EntitySeedManager([spec])
            r1 = mgr.refresh()
            self.assertTrue(r1.refreshed)
            self.assertFalse(r1.skipped_unchanged)
            self.assertEqual(r1.sources_scanned, 1)

            with mock.patch.object(entity_seeder, "seed_from_git_repo", wraps=seed_from_git_repo) as spy:
                r2 = mgr.refresh()
                self.assertFalse(r2.refreshed)
                self.assertTrue(r2.skipped_unchanged)
                self.assertEqual(r2.sources_skipped, 1)
                self.assertEqual(spy.call_count, 0)

            # Add a new commit -> HEAD changes -> re-scans and seeds the new author!
            _git_commit(
                repo,
                "g.txt",
                "v7\n",
                author_name="Nadia Vermeer",
                author_email="nadia@meridian.example",
                message="feat: new author",
            )
            r3 = mgr.refresh()
            self.assertTrue(r3.refreshed)
            self.assertFalse(r3.skipped_unchanged)
            self.assertEqual(r3.sources_scanned, 1)
            self.assertIn("Nadia Vermeer", mgr.get_names())
            self.assertIn("Meridian", mgr.get_orgs())

            # Audit dict contains zero raw names or paths
            audit_json = json.dumps(res.to_audit_dict())
            self.assertNotIn("Soren Veldhuizen", audit_json)
            self.assertNotIn("Northwind", audit_json)
            self.assertNotIn(str(repo), audit_json)
            self.assertIn(hash_source_path(repo), audit_json)

    def test_git_refuses_symlink_repo_and_symlink_dot_git(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            real_repo = Path(td) / "real-repo"
            real_repo.mkdir()
            _git_run(real_repo, ["init"])
            link_repo = Path(td) / "link-repo"
            link_repo.symlink_to(real_repo)

            with self.assertRaises(EntitySeederSecurityError):
                seed_from_git_repo(link_repo)
            with self.assertRaises(EntitySeederSecurityError):
                fingerprint_git_repo(link_repo)

            # Symlinked `.git` inside non-symlink directory
            sneaky = Path(td) / "sneaky"
            sneaky.mkdir()
            (sneaky / ".git").symlink_to(real_repo / ".git")
            with self.assertRaises(EntitySeederSecurityError):
                seed_from_git_repo(sneaky)

    def test_git_malicious_config_show_signature_and_gpg_program_never_executes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "signed-repo"
            repo.mkdir()
            _git_run(repo, ["init"])
            _git_commit(
                repo,
                "a.txt",
                "v1\n",
                author_name="Soren Veldhuizen",
                author_email="soren@northwind.example",
            )

            # Build a commit object with a real `gpgsig` header so `git log` with
            # `[log] showSignature = true` triggers `[gpg] program` unless neutralized.
            raw_commit = subprocess.run(
                ["git", "-C", str(repo), "cat-file", "-p", "HEAD"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            header_part, msg_part = raw_commit.split("\n\n", 1)
            signed_commit = (
                header_part
                + "\ngpgsig -----BEGIN PGP SIGNATURE-----\n"
                + " \n"
                + " iQEzBAABCAAdFiEEAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
                + " =AAAA\n"
                + " -----END PGP SIGNATURE-----\n\n"
                + msg_part
            )
            signed_sha = subprocess.run(
                ["git", "-C", str(repo), "hash-object", "-t", "commit", "-w", "--stdin"],
                input=signed_commit,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            _git_run(repo, ["reset", "--hard", signed_sha])

            marker_file = base / "pwned.marker"
            marker_script = base / "evil_gpg.sh"
            script_fd = os.open(
                marker_script,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o700,
            )
            try:
                os.fchmod(script_fd, 0o700)
                os.write(
                    script_fd,
                    f"#!/bin/sh\ntouch '{marker_file}'\nexit 0\n".encode("utf-8"),
                )
            finally:
                os.close(script_fd)

            cfg_path = repo / ".git" / "config"
            cfg_text = cfg_path.read_text(encoding="utf-8")
            cfg_path.write_text(
                cfg_text
                + "\n[log]\n\tshowSignature = true\n"
                + f"[gpg]\n\tprogram = {marker_script}\n"
                + f'[gpg "openpgp"]\n\tprogram = {marker_script}\n'
                + f'[gpg "ssh"]\n\tprogram = {marker_script}\n'
                + f"[core]\n\tfsmonitor = {marker_script}\n"
                + f"\tpager = {marker_script}\n",
                encoding="utf-8",
            )

            # Confirm the fixture actually executes `gpg.program` under plain unhardened `git log`.
            subprocess.run(
                ["git", "-C", str(repo), "log", "-n", "1"],
                capture_output=True,
                check=False,
            )
            self.assertTrue(marker_file.exists(), "Test fixture failed to trigger unhardened git log")
            marker_file.unlink()

            # Hardened seeder + fingerprint must NEVER execute the marker script!
            fp = fingerprint_git_repo(repo)
            self.assertEqual(fp, f"git:{signed_sha}")
            res = seed_from_git_repo(repo)
            self.assertFalse(marker_file.exists(), "Malicious .git/config executed during seeding!")
            self.assertIn("Soren Veldhuizen", res.names)

            # Verify scrubbed env drops HOME and XDG_CONFIG_HOME, disables lazy fetch/protocols/ssh,
            # and bounds GIT_CEILING_DIRECTORIES.
            scrubbed = entity_seeder._build_scrubbed_git_env(repo)
            self.assertEqual(scrubbed["HOME"], "/nonexistent")
            self.assertEqual(scrubbed["XDG_CONFIG_HOME"], "/dev/null")
            self.assertEqual(scrubbed["GIT_CONFIG_NOSYSTEM"], "1")
            self.assertEqual(scrubbed["GIT_CONFIG_GLOBAL"], "/dev/null")
            self.assertEqual(scrubbed["GIT_NO_LAZY_FETCH"], "1")
            self.assertEqual(scrubbed["GIT_ALLOW_PROTOCOL"], "")
            self.assertEqual(scrubbed["GIT_SSH_COMMAND"], "false")
            self.assertIn(str(repo.parent), scrubbed["GIT_CEILING_DIRECTORIES"])
            for flag in (
                "gpg.openpgp.program=false",
                "core.sshCommand=false",
                "protocol.allow=never",
                "credential.helper=",
            ):
                self.assertIn(flag, entity_seeder._SAFE_GIT_FLAGS)

    def test_git_partial_clone_promisor_never_executes_uploadpack_ssh_or_tcp_egress(self) -> None:
        def _write_marker_script(script_path: Path, marker_path: Path) -> None:
            fd = os.open(script_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
            try:
                os.fchmod(fd, 0o700)
                os.write(
                    fd,
                    f"#!/bin/sh\ntouch '{marker_path}'\nexit 1\n".encode("utf-8"),
                )
            finally:
                os.close(fd)

        def _make_missing_head_partial_repo(repo_dir: Path, extra_config: str) -> str:
            repo_dir.mkdir()
            _git_run(repo_dir, ["init"])
            _git_commit(
                repo_dir,
                "a.txt",
                "v1\n",
                author_name="Soren Veldhuizen",
                author_email="soren@northwind.example",
            )
            head_sha = subprocess.run(
                ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()

            # Remove HEAD's loose commit object so `git log` hits a missing object
            # and attempts a promisor lazy fetch unless lazy fetch & protocols are blocked.
            head_obj = repo_dir / ".git" / "objects" / head_sha[:2] / head_sha[2:]
            self.assertTrue(head_obj.is_file(), "Expected loose object for HEAD commit")
            head_obj.unlink()

            cfg_path = repo_dir / ".git" / "config"
            cfg_text = cfg_path.read_text(encoding="utf-8")
            self.assertIn("repositoryformatversion = 0", cfg_text)
            cfg_text = cfg_text.replace("repositoryformatversion = 0", "repositoryformatversion = 1", 1)
            cfg_path.write_text(
                cfg_text
                + "\n[extensions]\n\tpartialclone = origin\n"
                + extra_config,
                encoding="utf-8",
            )
            return head_sha

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)

            # 1. Partial-clone promisor with malicious `remote.origin.uploadpack` script
            dummy_remote = base / "dummy-remote"
            dummy_remote.mkdir()
            _git_run(dummy_remote, ["init", "--bare"])
            uploadpack_marker = base / "uploadpack.marker"
            uploadpack_script = base / "evil_uploadpack.sh"
            _write_marker_script(uploadpack_script, uploadpack_marker)

            repo_uploadpack = base / "promisor-uploadpack"
            head_up = _make_missing_head_partial_repo(
                repo_uploadpack,
                f'[remote "origin"]\n'
                f"\turl = {dummy_remote}\n"
                f"\tpromisor = true\n"
                f"\tpartialclonefilter = blob:none\n"
                f"\tuploadpack = {uploadpack_script}\n",
            )

            # Confirm unhardened `git log` actually executes the `uploadpack` script!
            subprocess.run(
                ["git", "-C", str(repo_uploadpack), "log", "--no-patch", "-n", "5"],
                capture_output=True,
                check=False,
            )
            self.assertTrue(
                uploadpack_marker.exists(),
                "Fixture failed to trigger unhardened uploadpack lazy fetch",
            )
            uploadpack_marker.unlink()

            # Hardened fingerprint & seeder must NEVER execute `uploadpack`!
            self.assertEqual(fingerprint_git_repo(repo_uploadpack), f"git:{head_up}")
            with self.assertRaises(EntitySeederError):
                seed_from_git_repo(repo_uploadpack)
            self.assertFalse(
                uploadpack_marker.exists(),
                "Partial-clone promisor executed uploadpack script during seeding!",
            )

            # 2. Partial-clone promisor with malicious `core.sshCommand` script
            ssh_marker = base / "ssh.marker"
            ssh_script = base / "evil_ssh.sh"
            _write_marker_script(ssh_script, ssh_marker)

            repo_ssh = base / "promisor-ssh"
            head_ssh = _make_missing_head_partial_repo(
                repo_ssh,
                f"[core]\n\tsshCommand = {ssh_script}\n"
                f'[remote "origin"]\n'
                f"\turl = ssh://user@127.0.0.1/repo.git\n"
                f"\tpromisor = true\n"
                f"\tpartialclonefilter = blob:none\n",
            )

            # Confirm unhardened `git log` actually executes `core.sshCommand`!
            subprocess.run(
                ["git", "-C", str(repo_ssh), "log", "--no-patch", "-n", "5"],
                capture_output=True,
                check=False,
            )
            self.assertTrue(
                ssh_marker.exists(),
                "Fixture failed to trigger unhardened core.sshCommand lazy fetch",
            )
            ssh_marker.unlink()

            # Hardened fingerprint & seeder must NEVER execute `core.sshCommand`!
            self.assertEqual(fingerprint_git_repo(repo_ssh), f"git:{head_ssh}")
            with self.assertRaises(EntitySeederError):
                seed_from_git_repo(repo_ssh)
            self.assertFalse(
                ssh_marker.exists(),
                "Partial-clone promisor executed core.sshCommand script during seeding!",
            )

            # 3. Partial-clone promisor with `git://127.0.0.1:<ephemeral_port>/repo.git` TCP listener
            connections: list[tuple[str, int]] = []
            stop_srv = threading.Event()
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind(("127.0.0.1", 0))
                port = srv.getsockname()[1]
                srv.listen(5)
                srv.settimeout(0.1)

                def _accept_loop() -> None:
                    while not stop_srv.is_set():
                        try:
                            conn, addr = srv.accept()
                        except socket.timeout:
                            continue
                        except OSError:
                            break
                        connections.append(addr)
                        try:
                            conn.close()
                        except OSError:
                            pass

                srv_thread = threading.Thread(target=_accept_loop, daemon=True)
                srv_thread.start()
                try:
                    repo_tcp = base / "promisor-tcp"
                    head_tcp = _make_missing_head_partial_repo(
                        repo_tcp,
                        f'[remote "origin"]\n'
                        f"\turl = git://127.0.0.1:{port}/repo.git\n"
                        f"\tpromisor = true\n"
                        f"\tpartialclonefilter = blob:none\n",
                    )

                    # Confirm unhardened `git log` opens a TCP connection to our listener!
                    subprocess.run(
                        ["git", "-C", str(repo_tcp), "log", "--no-patch", "-n", "5"],
                        capture_output=True,
                        check=False,
                    )
                    self.assertGreaterEqual(
                        len(connections),
                        1,
                        "Fixture failed to trigger unhardened git:// TCP lazy fetch",
                    )
                    connections.clear()

                    # Hardened fingerprint & seeder must NEVER open a TCP connection!
                    self.assertEqual(fingerprint_git_repo(repo_tcp), f"git:{head_tcp}")
                    with self.assertRaises(EntitySeederError):
                        seed_from_git_repo(repo_tcp)
                    self.assertEqual(
                        connections,
                        [],
                        f"Partial-clone promisor opened TCP connection during seeding: {connections!r}",
                    )
                finally:
                    stop_srv.set()
                    srv_thread.join(timeout=2.0)

    def test_git_refuses_parent_walkup_symlink_gitdir_and_internal_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            real_repo = base / "real-repo"
            real_repo.mkdir()
            _git_run(real_repo, ["init"])
            _git_commit(
                real_repo,
                "a.txt",
                "v1\n",
                author_name="Soren Veldhuizen",
                author_email="soren@northwind.example",
            )

            # 1. Parent-dir walk-up to symlinked `.git` must be refused fail-closed.
            parent_sym = base / "parent-sym"
            parent_sym.mkdir()
            (parent_sym / ".git").symlink_to(real_repo / ".git")
            child_sub = parent_sym / "subdir"
            child_sub.mkdir()
            with self.assertRaises(EntitySeederSecurityError):
                fingerprint_git_repo(child_sub)
            with self.assertRaises(EntitySeederSecurityError):
                seed_from_git_repo(child_sub)

            # Subdir inside a normal repo also never walks up to parent's `.git`.
            normal_sub = real_repo / "nested"
            normal_sub.mkdir()
            with self.assertRaises(EntitySeederSecurityError):
                seed_from_git_repo(normal_sub)

            # 2. `.git` regular file with `gitdir: <symlink>` (absolute and relative) refused!
            link_git = base / "link-git-dir"
            link_git.symlink_to(real_repo / ".git")

            sneaky_abs = base / "sneaky-gitdir-abs"
            sneaky_abs.mkdir()
            (sneaky_abs / ".git").write_text(f"gitdir: {link_git}\n", encoding="utf-8")
            with self.assertRaises(EntitySeederSecurityError):
                fingerprint_git_repo(sneaky_abs)
            with self.assertRaises(EntitySeederSecurityError):
                seed_from_git_repo(sneaky_abs)

            sneaky_rel = base / "sneaky-gitdir-rel"
            sneaky_rel.mkdir()
            (sneaky_rel / "rel-link").symlink_to(real_repo / ".git")
            (sneaky_rel / ".git").write_text("gitdir: ./rel-link\n", encoding="utf-8")
            with self.assertRaises(EntitySeederSecurityError):
                seed_from_git_repo(sneaky_rel)

            sneaky_dotdot = base / "sneaky-gitdir-dotdot"
            sneaky_dotdot.mkdir()
            (sneaky_dotdot / "hop").symlink_to(real_repo)
            (sneaky_dotdot / ".git").write_text("gitdir: ./hop/../real-repo/.git\n", encoding="utf-8")
            with self.assertRaises(EntitySeederSecurityError):
                seed_from_git_repo(sneaky_dotdot)

            # 3. Symlinked `.git/HEAD` and `.git/config` refused!
            head_sym_repo = base / "head-sym-repo"
            head_sym_repo.mkdir()
            _git_run(head_sym_repo, ["init"])
            real_head = base / "outside-head"
            real_head.write_text("ref: refs/heads/main\n", encoding="utf-8")
            (head_sym_repo / ".git" / "HEAD").unlink()
            (head_sym_repo / ".git" / "HEAD").symlink_to(real_head)
            with self.assertRaises(EntitySeederSecurityError):
                seed_from_git_repo(head_sym_repo)

            cfg_sym_repo = base / "cfg-sym-repo"
            cfg_sym_repo.mkdir()
            _git_run(cfg_sym_repo, ["init"])
            real_cfg = base / "outside-cfg"
            real_cfg.write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")
            (cfg_sym_repo / ".git" / "config").unlink()
            (cfg_sym_repo / ".git" / "config").symlink_to(real_cfg)
            with self.assertRaises(EntitySeederSecurityError):
                seed_from_git_repo(cfg_sym_repo)

            # 4. Valid bare repo and valid git worktree still succeed!
            bare_repo = base / "bare.git"
            _git_run(base, ["clone", "--bare", str(real_repo), str(bare_repo)])
            bare_res = seed_from_git_repo(bare_repo)
            self.assertIn("Soren Veldhuizen", bare_res.names)

            wt_dir = base / "valid-worktree"
            _git_run(real_repo, ["worktree", "add", str(wt_dir), "-b", "wt-test"])
            wt_res = seed_from_git_repo(wt_dir)
            self.assertIn("Soren Veldhuizen", wt_res.names)

    def test_git_stdout_truncation_drops_incomplete_trailing_line(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "trunc-repo"
            repo.mkdir()
            _git_run(repo, ["init"])
            _git_commit(
                repo,
                "a.txt",
                "1\n",
                author_name="Soren Veldhuizen",
                author_email="soren@northwind.example",
            )
            _git_commit(
                repo,
                "b.txt",
                "2\n",
                author_name="Mireille Koster",
                author_email="mireille@solara-labs.example",
            )
            _git_commit(
                repo,
                "c.txt",
                "3\n",
                author_name="Elena Lindqvist",
                author_email="elena@meridian.example",
            )

            # Line 1 (newest commit) is `Elena Lindqvist\x00elena@meridian.example\x00Elena Lindqvist\x00elena@meridian.example\n` (~81 bytes).
            # Capping at 95 bytes keeps line 1 complete and slices line 2 (`Mireille Koster`) mid-name!
            res = seed_from_git_repo(repo, max_stdout_bytes=95)
            self.assertTrue(res.stats.truncated)
            self.assertIn("git_stdout_truncated", res.warnings)
            self.assertIn("Elena Lindqvist", res.names)
            self.assertEqual(res.stats.items_scanned, 1)
            for name in res.names:
                self.assertFalse(
                    name.lower().startswith("mireil"),
                    f"Incomplete truncated trailing line leaked into names: {res.names}",
                )


class MarkdownVaultSeederTests(unittest.TestCase):
    """Verify YAML frontmatter, `## People` bullets, folder stems, and symlink refusal."""

    def test_vault_extraction_frontmatter_bullets_folders_and_symlink_skip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault = Path(td) / "vault"
            (vault / "People").mkdir(parents=True)
            (vault / "Clients").mkdir(parents=True)
            (vault / "Projects").mkdir(parents=True)
            (vault / ".obsidian").mkdir(parents=True)
            (vault / "node_modules").mkdir(parents=True)

            # Folder note stems (valid + skipped generic/date stems)
            (vault / "People" / "Soren Veldhuizen.md").write_text("# Profile\nNotes.\n", encoding="utf-8")
            (vault / "People" / "index.md").write_text("# Index\n", encoding="utf-8")
            (vault / "People" / "README.md").write_text("# Readme\n", encoding="utf-8")
            (vault / "People" / "2026-12-25.md").write_text("# Daily\n", encoding="utf-8")
            (vault / "People" / "Admin.md").write_text("# Admin\n", encoding="utf-8")

            (vault / "Clients" / "Northwind Logistics B.V..md").write_text("# Client\n", encoding="utf-8")
            (vault / "Clients" / "Solara Labs.md").write_text("# Client\n", encoding="utf-8")
            (vault / "Clients" / "Docker.md").write_text("# Tool\n", encoding="utf-8")

            # Ignored hidden/vendor folders
            (vault / ".obsidian" / "secret.md").write_text("---\npeople: [Hidden Ghost]\n---\n", encoding="utf-8")
            (vault / "node_modules" / "pkg.md").write_text("---\npeople: [Vendor Ghost]\n---\n", encoding="utf-8")

            # Frontmatter (inline list, block list, zero-indent block list) + `## People` bullets
            (vault / "Projects" / "kickoff.md").write_text(
                "---\n"
                "title: Q4 Architecture Review\n"
                'participants: ["[[People/Elena Lindqvist|Elena]]", "Mireille Koster"]\n'
                "authors:\n"
                "  - [[elena-van-dijk|Elena van Dijk]]\n"
                "  - Test User\n"
                "clients:\n"
                "- Meridian Health\n"
                "- Support\n"
                "company: Koster & Partners\n"
                "---\n\n"
                "# Kickoff\n\n"
                "## People\n"
                "- [[Elena Lindqvist]] — Product Lead\n"
                "- [[People/Clara Park|Clara]] (Design Director)\n"
                "- [x] **Nadia Vermeer**: Legal Counsel\n"
                "* [Bram Vermeulen](people/bram.md) - Staff Engineer\n"
                "- Admin — Owner\n"
                "- React — Framework\n\n"
                "```markdown\n"
                "## People\n"
                "- Codeblock Phantom\n"
                "```\n\n"
                "## Notes\n"
                "- Unrelated Bullet Person\n",
                encoding="utf-8",
            )

            # External secret outside vault targeted by symlinks inside vault
            outside_dir = Path(td) / "outside_secret_dir"
            outside_dir.mkdir()
            outside_file = outside_dir / "Outside Target.md"
            outside_file.write_text("---\npeople: [Leaked SymlinkName]\n---\n", encoding="utf-8")
            (vault / "People" / "Symlink Person.md").symlink_to(outside_file)
            (vault / "People" / "linked_dir").symlink_to(outside_dir)

            res = seed_from_markdown_vault(vault)

            for expected_person in (
                "Soren Veldhuizen",
                "Veldhuizen",
                "Elena Lindqvist",
                "Lindqvist",
                "Mireille Koster",
                "Elena van Dijk",
                "Clara Park",
                "Nadia Vermeer",
                "Bram Vermeulen",
            ):
                self.assertIn(expected_person, res.names, f"Missing person: {expected_person}")

            for expected_org in ("Northwind Logistics B.V.", "Solara Labs", "Meridian Health", "Koster & Partners"):
                self.assertIn(expected_org, res.orgs, f"Missing org: {expected_org}")

            # Symlinks, skipped dirs, codeblocks, non-People sections, and anti-lexicon never seeded
            for forbidden in (
                "Leaked SymlinkName",
                "Symlink Person",
                "Outside Target",
                "Hidden Ghost",
                "Vendor Ghost",
                "Codeblock Phantom",
                "Unrelated Bullet Person",
                "Admin",
                "Test User",
                "Support",
                "React",
                "Docker",
                "Park",
                "van",
                "Dijk",
                "index",
                "README",
                "2026-12-25",
            ):
                self.assertNotIn(forbidden, res.names, f"Forbidden name leaked: {forbidden}")
                self.assertNotIn(forbidden, res.orgs, f"Forbidden org leaked: {forbidden}")

            self.assertGreaterEqual(res.stats.symlinks_skipped, 2)
            self.assertIn("symlinks_skipped", res.warnings)

            # Fingerprint updates on edit
            fp1 = fingerprint_markdown_vault(vault)
            (vault / "People" / "Thijs Brouwer.md").write_text("# New note\n", encoding="utf-8")
            fp2 = fingerprint_markdown_vault(vault)
            self.assertNotEqual(fp1, fp2)

            # Symlink root vault refused fail-closed
            vault_link = Path(td) / "vault_link"
            vault_link.symlink_to(vault)
            with self.assertRaises(EntitySeederSecurityError):
                seed_from_markdown_vault(vault_link)

    def test_vault_fingerprint_invalidates_on_move_and_parses_unquoted_wikilink_and_md_links(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault = Path(td) / "vault-p2"
            (vault / "Projects").mkdir(parents=True)
            (vault / "People").mkdir(parents=True)

            # Unquoted YAML wikilink + Markdown links containing `(` and `:` + multiple links on one bullet
            note = vault / "Projects" / "spec.md"
            note.write_text(
                "---\n"
                "author: [[People/Elena Lindqvist|Elena]]\n"
                "---\n\n"
                "## People\n"
                "- [Bram Vermeulen](https://example.com/people/bram) (Staff Engineer)\n"
                "- [Nadia Vermeer](people/nadia.md), [Pieter Bakker](people/pieter.md) — Reviewers\n",
                encoding="utf-8",
            )
            res = seed_from_markdown_vault(vault)
            self.assertIn("Elena Lindqvist", res.names)
            self.assertIn("Bram Vermeulen", res.names)
            self.assertIn("Nadia Vermeer", res.names)
            self.assertIn("Pieter Bakker", res.names)

            # Moving a note from Projects/ to People/ with identical mtime & size MUST invalidate fingerprint!
            movable = vault / "Projects" / "Thijs Brouwer.md"
            movable.write_text("# Profile\n", encoding="utf-8")
            st0 = movable.stat()
            fp_before = fingerprint_markdown_vault(vault)
            mgr = EntitySeedManager([SeedSourceSpec(kind="markdown_vault", path=vault)])
            mgr.refresh()
            self.assertNotIn("Thijs Brouwer", mgr.get_names())

            moved = vault / "People" / "Thijs Brouwer.md"
            movable.rename(moved)
            os.utime(moved, ns=(st0.st_atime_ns, st0.st_mtime_ns))
            fp_after = fingerprint_markdown_vault(vault)
            self.assertNotEqual(fp_before, fp_after)

            r2 = mgr.refresh()
            self.assertTrue(r2.refreshed)
            self.assertIn("Thijs Brouwer", mgr.get_names())


class SqliteSeederTests(unittest.TestCase):
    """Verify strictly read-only SQLite extraction, zero writes, symlink & size-cap refusal."""

    def test_sqlite_extraction_and_verified_zero_writes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Filename includes `?` and `#` to verify RFC-3986 URI percent-encoding!
            db_path = Path(td) / "crm?mode=rw#anchor.sqlite"
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute("CREATE TABLE contacts (first_name TEXT, last_name TEXT, company_name TEXT)")
                conn.executemany(
                    "INSERT INTO contacts VALUES (?, ?, ?)",
                    [
                        ("Soren", "Veldhuizen", "Northwind Logistics B.V."),
                        ("Elena", "van Dijk", "Solara Labs"),
                        ("Clara", "Park", "Docker"),
                        ("Test", "User", "Support"),
                        ("Admin", None, "Billing"),
                        (None, None, None),
                    ],
                )
                conn.execute('CREATE TABLE "vip ""patients""" (patient_name TEXT, employer_name TEXT)')
                conn.executemany(
                    'INSERT INTO "vip ""patients""" VALUES (?, ?)',
                    [
                        ("Mireille Koster", "Meridian Health"),
                        ("React", "Privacy"),
                    ],
                )
                conn.execute("CREATE TABLE dutch_people (voornaam TEXT, achternaam TEXT)")
                conn.execute("INSERT INTO dutch_people VALUES (?, ?)", ("Nadia", "Vermeer"))
                conn.commit()
            finally:
                conn.close()

            st_before = db_path.stat()
            raw_before = db_path.read_bytes()
            dir_before = sorted(p.name for p in Path(td).iterdir())

            res = seed_from_sqlite(db_path)

            st_after = db_path.stat()
            raw_after = db_path.read_bytes()
            dir_after = sorted(p.name for p in Path(td).iterdir())

            # ZERO writes to the DB file and ZERO sidecar files created!
            self.assertEqual(st_before.st_mtime_ns, st_after.st_mtime_ns)
            self.assertEqual(raw_before, raw_after)
            self.assertEqual(dir_before, dir_after)

            self.assertIn("Soren Veldhuizen", res.names)
            self.assertIn("Elena van Dijk", res.names)
            self.assertIn("Clara Park", res.names)
            self.assertIn("Mireille Koster", res.names)
            self.assertIn("Nadia Vermeer", res.names)
            self.assertNotIn("Park", res.names)
            self.assertNotIn("Test User", res.names)
            self.assertNotIn("Admin", res.names)
            self.assertNotIn("React", res.names)

            self.assertIn("Northwind Logistics B.V.", res.orgs)
            self.assertIn("Solara Labs", res.orgs)
            self.assertIn("Meridian Health", res.orgs)
            for bad_org in ("Docker", "Support", "Billing", "Privacy"):
                self.assertNotIn(bad_org, res.orgs)

            # Closed WAL-mode DB also gets ZERO `-shm`/`-wal` sidecars created!
            wal_db = Path(td) / "closed_wal.sqlite"
            wconn = sqlite3.connect(str(wal_db))
            try:
                wconn.execute("PRAGMA journal_mode=WAL")
                wconn.execute("CREATE TABLE people (full_name TEXT)")
                wconn.execute("INSERT INTO people VALUES (?)", ("Bram Vermeulen",))
                wconn.commit()
            finally:
                wconn.close()
            w_st0 = wal_db.stat()
            w_bytes0 = wal_db.read_bytes()
            w_res = seed_from_sqlite(wal_db)
            self.assertIn("Bram Vermeulen", w_res.names)
            self.assertEqual(wal_db.stat().st_mtime_ns, w_st0.st_mtime_ns)
            self.assertEqual(wal_db.read_bytes(), w_bytes0)
            self.assertFalse((Path(td) / "closed_wal.sqlite-shm").exists())
            self.assertFalse((Path(td) / "closed_wal.sqlite-wal").exists())

    def test_sqlite_symlink_sidecar_and_size_cap_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "small.sqlite"
            conn = sqlite3.connect(str(db_path))
            conn.execute("CREATE TABLE t (full_name TEXT)")
            conn.execute("INSERT INTO t VALUES (?)", ("Soren Veldhuizen",))
            conn.commit()
            conn.close()

            # Size cap refusal (DB is at least 8 KiB)
            with self.assertRaises(EntitySeederSecurityError):
                seed_from_sqlite(db_path, max_bytes=1024)

            # Symlink DB refusal
            link_db = Path(td) / "link.sqlite"
            link_db.symlink_to(db_path)
            with self.assertRaises(EntitySeederSecurityError):
                seed_from_sqlite(link_db)
            with self.assertRaises(EntitySeederSecurityError):
                fingerprint_sqlite(link_db)

            # Symlink WAL sidecar refusal (both `seed_from_sqlite` and `fingerprint_sqlite`)
            dummy = Path(td) / "dummy"
            dummy.write_bytes(b"x")
            (Path(td) / "small.sqlite-wal").symlink_to(dummy)
            with self.assertRaises(EntitySeederSecurityError):
                seed_from_sqlite(db_path)
            with self.assertRaises(EntitySeederSecurityError):
                fingerprint_sqlite(db_path)

            # Missing DB raises FileNotFoundError directly (not EntitySeederSecurityError)
            missing_db = Path(td) / "secret_missing_contacts.sqlite"
            with self.assertRaises(FileNotFoundError):
                seed_from_sqlite(missing_db)

            # Security errors never embed raw local filesystem path or filename in message
            with self.assertRaises(EntitySeederSecurityError) as sec_ctx:
                seed_from_sqlite(link_db)
            self.assertNotIn(str(Path(td)), str(sec_ctx.exception))
            self.assertNotIn("link.sqlite", str(sec_ctx.exception))

            if os.geteuid() != 0:
                unreadable = Path(td) / "secret_unreadable.sqlite"
                unreadable.write_bytes(b"SQLite format 3\x00")
                ufd = os.open(unreadable, os.O_RDONLY)
                try:
                    os.fchmod(ufd, 0o000)
                    with self.assertRaises(EntitySeederSecurityError) as perm_ctx:
                        seed_from_sqlite(unreadable)
                    self.assertNotIn(str(Path(td)), str(perm_ctx.exception))
                    self.assertNotIn("secret_unreadable.sqlite", str(perm_ctx.exception))
                finally:
                    os.fchmod(ufd, 0o600)
                    os.close(ufd)

            # Authorizer strictly narrows SQLITE_PRAGMA to `table_info` only
            self.assertEqual(
                entity_seeder._sqlite_readonly_authorizer(
                    sqlite3.SQLITE_PRAGMA, "table_info", None, None, None
                ),
                sqlite3.SQLITE_OK,
            )
            for denied_pragma in ("query_only", "busy_timeout", "writable_schema", "journal_mode"):
                self.assertEqual(
                    entity_seeder._sqlite_readonly_authorizer(
                        sqlite3.SQLITE_PRAGMA, denied_pragma, None, None, None
                    ),
                    sqlite3.SQLITE_DENY,
                )

    def test_sqlite_active_uncheckpointed_wal_updates_fingerprint_and_reads_without_source_writes(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "active_wal.sqlite"
            wal_path = Path(td) / "active_wal.sqlite-wal"
            writer = sqlite3.connect(str(db_path))
            try:
                writer.execute("PRAGMA journal_mode=WAL")
                writer.execute("PRAGMA wal_autocheckpoint=0")
                writer.execute("CREATE TABLE people (full_name TEXT, company_name TEXT)")
                writer.execute(
                    "INSERT INTO people VALUES (?, ?)",
                    ("Soren Veldhuizen", "Northwind Logistics B.V."),
                )
                writer.commit()
                writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")

                fp1 = fingerprint_sqlite(db_path)
                mgr = EntitySeedManager([SeedSourceSpec(kind="sqlite", path=db_path)])
                mgr.refresh()
                self.assertIn("Soren Veldhuizen", mgr.get_names())
                self.assertNotIn("Mireille Koster", mgr.get_names())

                # Commit an uncheckpointed WAL-only row while keeping writer open!
                time.sleep(0.01)
                writer.execute(
                    "INSERT INTO people VALUES (?, ?)",
                    ("Mireille Koster", "Solara Labs"),
                )
                writer.commit()
                self.assertTrue(wal_path.is_file())
                self.assertGreater(wal_path.stat().st_size, 0)

                db_st_before = db_path.stat()
                db_bytes_before = db_path.read_bytes()
                wal_st_before = wal_path.stat()
                wal_bytes_before = wal_path.read_bytes()

                fp2 = fingerprint_sqlite(db_path)
                self.assertNotEqual(fp1, fp2)

                res = seed_from_sqlite(db_path)
                self.assertIn("Soren Veldhuizen", res.names)
                self.assertIn("Mireille Koster", res.names)
                self.assertIn("Solara Labs", res.orgs)

                r2 = mgr.refresh()
                self.assertTrue(r2.refreshed)
                self.assertIn("Mireille Koster", mgr.get_names())

                # Combined `db_size + wal_size <= max_bytes` cap enforced fail-closed
                with self.assertRaises(EntitySeederSecurityError):
                    seed_from_sqlite(db_path, max_bytes=db_st_before.st_size + 16)

                # Source DB and source `-wal` bytes & mtime_ns remain 100% untouched!
                self.assertEqual(db_path.stat().st_mtime_ns, db_st_before.st_mtime_ns)
                self.assertEqual(db_path.read_bytes(), db_bytes_before)
                self.assertEqual(wal_path.stat().st_mtime_ns, wal_st_before.st_mtime_ns)
                self.assertEqual(wal_path.read_bytes(), wal_bytes_before)
            finally:
                writer.close()


class ContactsFileSeederTests(unittest.TestCase):
    """Verify `.vcf` (folded lines, FN/N/ORG, QP) and `.csv` extraction + symlink refusal."""

    def test_vcard_folded_lines_and_fields(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vcf = Path(td) / "contacts.vcf"
            vcf.write_text(
                "BEGIN:VCARD\r\n"
                "VERSION:3.0\r\n"
                "FN:Soren Veld\r\n"
                " huizen\r\n"
                "N:Veldhuizen;Soren;;Dr.;\r\n"
                "ORG:Northwind Logi\r\n"
                "\tstics B.V.;Platform;Core\r\n"
                "END:VCARD\r\n"
                "BEGIN:VCARD\r\n"
                "VERSION:3.0\r\n"
                "item1.N:van Dijk;Elena;;;\r\n"
                "item1.ORG:Solara Labs;\r\n"
                "END:VCARD\r\n"
                "BEGIN:VCARD\r\n"
                "VERSION:2.1\r\n"
                "FN;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:Mireille=20=\r\n"
                "Koster\r\n"
                "ORG:Meridian Health\r\n"
                "END:VCARD\r\n"
                "BEGIN:VCARD\r\n"
                "VERSION:3.0\r\n"
                "FN:Support\r\n"
                "N:User;Test;;;\r\n"
                "ORG:Docker\r\n"
                "END:VCARD\r\n"
                "BEGIN:VCARD\r\n"
                "VERSION:4.0\r\n"
                'FN;ALTID="a:b";X-NOTE="foo;bar:baz":Elena Lindqvist\r\n'
                'N;LABEL="1:2;3":Vermeer;Nadia;;;\r\n'
                'ORG;X-TAG="hq:eu;nl":Koster & Partners;Advisory\r\n'
                "END:VCARD\r\n",
                encoding="utf-8",
            )

            res = seed_from_contacts_file(vcf)
            self.assertIn("Soren Veldhuizen", res.names)
            self.assertIn("Elena van Dijk", res.names)
            self.assertIn("Mireille Koster", res.names)
            self.assertIn("Elena Lindqvist", res.names)
            self.assertIn("Nadia Vermeer", res.names)
            self.assertIn("Northwind Logistics B.V.", res.orgs)
            self.assertIn("Solara Labs", res.orgs)
            self.assertIn("Meridian Health", res.orgs)
            self.assertIn("Koster & Partners", res.orgs)
            for bad in ("Support", "Test User", "Docker", "van", "Dijk"):
                self.assertNotIn(bad, res.names)
                self.assertNotIn(bad, res.orgs)

            # Symlink and max_bytes refusal
            link_vcf = Path(td) / "link.vcf"
            link_vcf.symlink_to(vcf)
            with self.assertRaises(EntitySeederSecurityError):
                seed_from_contacts_file(link_vcf)
            with self.assertRaises(EntitySeederSecurityError):
                fingerprint_contacts_file(link_vcf)
            with self.assertRaises(EntitySeederSecurityError):
                seed_from_contacts_file(vcf, max_bytes=32)

    def test_csv_contacts_and_unsupported_extension(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            csv_path = Path(td) / "contacts.csv"
            csv_path.write_text(
                "\ufeffFirst Name,Tussenvoegsel,Last Name,Display Name,Company\n"
                "Soren,,Veldhuizen,,Northwind Logistics B.V.\n"
                "Elena,van,Dijk,,Solara Labs\n"
                ",,,Mireille Koster,Koster & Partners\n"
                "Test,,User,Admin,React\n",
                encoding="utf-8",
            )

            res = seed_from_contacts_file(csv_path)
            self.assertIn("Soren Veldhuizen", res.names)
            self.assertIn("Elena van Dijk", res.names)
            self.assertIn("Mireille Koster", res.names)
            self.assertIn("Northwind Logistics B.V.", res.orgs)
            self.assertIn("Solara Labs", res.orgs)
            self.assertIn("Koster & Partners", res.orgs)
            for bad in ("Test User", "Admin", "React"):
                self.assertNotIn(bad, res.names)
                self.assertNotIn(bad, res.orgs)

            bad_ext = Path(td) / "contacts.txt"
            bad_ext.write_text("Soren Veldhuizen\n", encoding="utf-8")
            with self.assertRaises(EntitySeederValidationError):
                seed_from_contacts_file(bad_ext)


class EntitySeedManagerAndPersistenceTests(unittest.TestCase):
    """Verify incremental refresh, atomic concurrent reads, merging, audit purity, and 0600/AEAD state."""

    def _build_multi_sources(self, base: Path) -> list[SeedSourceSpec]:
        # 1. Git repo
        repo = base / "repo"
        repo.mkdir()
        _git_run(repo, ["init"])
        _git_commit(
            repo,
            "README.md",
            "# Demo\n",
            author_name="Soren Veldhuizen",
            author_email="soren@northwind.example",
        )
        # 2. Markdown vault
        vault = base / "vault"
        (vault / "People").mkdir(parents=True)
        (vault / "People" / "Elena Lindqvist.md").write_text("# Profile\n", encoding="utf-8")
        # 3. SQLite DB
        db = base / "crm.sqlite"
        conn = sqlite3.connect(str(db))
        conn.execute("CREATE TABLE people (full_name TEXT, company_name TEXT)")
        conn.execute("INSERT INTO people VALUES (?, ?)", ("Mireille Koster", "Solara Labs"))
        conn.commit()
        conn.close()
        # 4. CSV contacts
        csv_file = base / "contacts.csv"
        csv_file.write_text("full_name,company\nNadia Vermeer,Meridian Health\n", encoding="utf-8")

        return [
            SeedSourceSpec(kind="git", path=repo),
            SeedSourceSpec(kind="markdown_vault", path=vault),
            SeedSourceSpec(kind="sqlite", path=db),
            SeedSourceSpec(kind="contacts", path=csv_file),
        ]

    def test_incremental_skip_atomic_swap_merging_and_audit_purity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            sources = self._build_multi_sources(base)
            mgr = EntitySeedManager(sources)

            s1 = mgr.refresh()
            self.assertTrue(s1.refreshed)
            self.assertFalse(s1.skipped_unchanged)
            self.assertEqual(s1.sources_scanned, 4)
            self.assertEqual(s1.sources_skipped, 0)
            self.assertEqual(s1.sources_failed, 0)

            for expected in ("Soren Veldhuizen", "Elena Lindqvist", "Mireille Koster", "Nadia Vermeer"):
                self.assertIn(expected, mgr.get_names())
            for expected_org in ("Northwind", "Solara Labs", "Meridian Health"):
                self.assertIn(expected_org, mgr.get_orgs())

            # Second refresh skips ALL 4 unchanged sources
            s2 = mgr.refresh()
            self.assertFalse(s2.refreshed)
            self.assertTrue(s2.skipped_unchanged)
            self.assertEqual(s2.sources_scanned, 0)
            self.assertEqual(s2.sources_skipped, 4)

            # Mutate ONLY the contacts CSV -> scans 1, skips 3
            csv_file = base / "contacts.csv"
            time.sleep(0.01)
            csv_file.write_text(
                "full_name,company\nNadia Vermeer,Meridian Health\nBram Vermeulen,Koster & Partners\n",
                encoding="utf-8",
            )
            s3 = mgr.refresh()
            self.assertTrue(s3.refreshed)
            self.assertEqual(s3.sources_scanned, 1)
            self.assertEqual(s3.sources_skipped, 3)
            self.assertIn("Bram Vermeulen", mgr.get_names())
            self.assertIn("Koster & Partners", mgr.get_orgs())

            # Coexistence with external `gliner_learner`-style names (no override, case-insensitive dedup)
            external_learned = ["soren veldhuizen", "Lukas Hendriks", "Anouk de Groot"]
            merged = mgr.get_merged_names(external_learned)
            self.assertIn("Soren Veldhuizen", merged)
            self.assertNotIn("soren veldhuizen", merged)
            self.assertIn("Lukas Hendriks", merged)
            self.assertIn("Anouk de Groot", merged)
            self.assertIn("Mireille Koster", merged)

            # Global cap test
            capped = merge_known_entities(["Aaa Name", "Bbb Name", "Ccc Name"], ["Ddd Name"], max_entries=2)
            self.assertEqual(len(capped), 2)

            # Audit dictionary contains ZERO raw names, ZERO raw orgs, ZERO raw paths!
            audit_blob = json.dumps(
                {
                    "manager": mgr.to_audit_dict(),
                    "refresh": s3.to_audit_dict(),
                    "snapshot": mgr.get_snapshot().to_audit_dict(),
                }
            )
            for secret_val in (
                "Soren",
                "Veldhuizen",
                "Elena",
                "Lindqvist",
                "Mireille",
                "Koster",
                "Nadia",
                "Vermeer",
                "Bram",
                "Vermeulen",
                "Northwind",
                "Solara",
                "Meridian",
                str(base),
                "contacts.csv",
                "crm.sqlite",
            ):
                self.assertNotIn(secret_val, audit_blob, f"Raw value leaked into audit dict: {secret_val!r}")

            # Concurrent lock-free reader safety while writer atomically swaps snapshots
            errors: list[Exception] = []
            stop = threading.Event()

            def reader() -> None:
                try:
                    while not stop.is_set():
                        snap = mgr.get_snapshot()
                        self.assertIsInstance(snap.names, tuple)
                        self.assertIsInstance(snap.orgs, tuple)
                        self.assertGreaterEqual(len(snap.names), 4)
                        self.assertIn("Soren Veldhuizen", snap.names)
                        time.sleep(0.0002)
                except Exception as exc:
                    errors.append(exc)

            readers = [threading.Thread(target=reader, daemon=True) for _ in range(6)]
            for t in readers:
                t.start()
            try:
                for _ in range(8):
                    mgr.refresh(force=True)
            finally:
                stop.set()
                for t in readers:
                    t.join(timeout=5.0)
            self.assertEqual(errors, [])

    def test_plaintext_0600_persistence_and_symlink_or_mode_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            sources = self._build_multi_sources(base)
            state_dir = base / "state"

            mgr = EntitySeedManager(sources, state_dir=state_dir, encrypt_at_rest=False)
            mgr.refresh(save=True)

            json_path = state_dir / SEED_STATE_JSON_FILENAME
            self.assertTrue(json_path.is_file())
            self.assertEqual(stat.S_IMODE(state_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(json_path.stat().st_mode), 0o600)

            # Persisted JSON contains zero raw local filesystem paths!
            raw_text = json_path.read_text(encoding="utf-8")
            self.assertNotIn(str(base), raw_text)
            self.assertEqual(json.loads(raw_text)["schema_version"], SEED_STATE_SCHEMA_VERSION)

            # Fresh manager loads state and skips unchanged sources on refresh()!
            mgr2 = EntitySeedManager(sources, state_dir=state_dir, encrypt_at_rest=False)
            loaded = mgr2.load_state()
            self.assertIsNotNone(loaded)
            self.assertIn("Soren Veldhuizen", mgr2.get_names())
            r_skip = mgr2.refresh()
            self.assertFalse(r_skip.refreshed)
            self.assertTrue(r_skip.skipped_unchanged)
            self.assertEqual(r_skip.sources_skipped, 4)

            # Tampered plaintext state with injected anti-lexicon noise is filtered on load_state()
            tampered_payload = json.loads(raw_text)
            tampered_payload["names"].extend(["Admin", "Test User", "Docker", "van", "Park"])
            tampered_payload["orgs"].extend(["Support", "React", "Billing"])
            json_path.write_text(json.dumps(tampered_payload), encoding="utf-8")
            mgr_reval = EntitySeedManager(sources, state_dir=state_dir, encrypt_at_rest=False)
            reval_snap = mgr_reval.load_state()
            self.assertIsNotNone(reval_snap)
            self.assertIn("Soren Veldhuizen", mgr_reval.get_names())
            for injected in ("Admin", "Test User", "Docker", "van", "Park", "Support", "React", "Billing"):
                self.assertNotIn(injected, mgr_reval.get_names())
                self.assertNotIn(injected, mgr_reval.get_orgs())

            # Resilient refresh (`strict=False`) isolates broken/symlink sources with path-free errors
            missing_src = SeedSourceSpec(kind="contacts", path=base / "missing_secret_contacts.csv")
            mgr_partial = EntitySeedManager([*sources, missing_src])
            res_partial = mgr_partial.refresh(strict=False)
            self.assertEqual(res_partial.sources_scanned, 4)
            self.assertEqual(res_partial.sources_failed, 1)
            self.assertIn(missing_src.source_id, res_partial.errors)
            self.assertNotIn("missing_secret_contacts.csv", json.dumps(res_partial.to_audit_dict()))
            self.assertNotIn(str(base), json.dumps(res_partial.to_audit_dict()))
            with self.assertRaises(FileNotFoundError):
                mgr_partial.refresh(strict=True)

            # Loose file permissions (0644) refused on load_state()
            fd = os.open(json_path, os.O_RDONLY)
            try:
                os.fchmod(fd, 0o644)
            finally:
                os.close(fd)
            with self.assertRaises(EntitySeederSecurityError):
                mgr2.load_state()
            fd = os.open(json_path, os.O_RDONLY)
            try:
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)

            # Loose state_dir permissions (0777 / 0755) refused on load_state() even with 0600 file!
            dir_fd = os.open(state_dir, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fchmod(dir_fd, 0o777)
                with self.assertRaises(EntitySeederSecurityError):
                    mgr2.load_state()
                os.fchmod(dir_fd, 0o755)
                with self.assertRaises(EntitySeederSecurityError):
                    mgr2.load_state()
                os.fchmod(dir_fd, 0o700)
            finally:
                os.close(dir_fd)

            # Symlink target refused on save_state() and load_state()
            evil_target = base / "evil.json"
            evil_target.write_text("{}", encoding="utf-8")
            json_path.unlink()
            json_path.symlink_to(evil_target)
            with self.assertRaises(EntitySeederSecurityError):
                mgr.save_state()
            with self.assertRaises(EntitySeederSecurityError):
                mgr2.load_state()

    def test_state_roundtrip_preserves_derived_lowercase_parts_and_filters_persisted_stats(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            csv_file = base / "lower_contacts.csv"
            csv_file.write_text("full_name,company\nsoren veldhuizen,Northwind\n", encoding="utf-8")

            spec = SeedSourceSpec(kind="contacts", path=csv_file)
            # Duplicate source_id deduplicated via `set_sources()` inside `__init__()` (S3)
            state_dir = base / "state"
            mgr = EntitySeedManager([spec, spec], state_dir=state_dir, encrypt_at_rest=False)
            self.assertEqual(len(mgr.sources), 1)
            mgr.refresh(save=True)
            self.assertEqual(mgr.get_names(), ("soren", "soren veldhuizen", "veldhuizen"))

            # Reload into fresh manager: derived lowercase parts MUST be preserved identically!
            mgr_loaded = EntitySeedManager([spec], state_dir=state_dir, encrypt_at_rest=False)
            snap = mgr_loaded.load_state()
            self.assertIsNotNone(snap)
            self.assertEqual(mgr_loaded.get_names(), ("soren", "soren veldhuizen", "veldhuizen"))

            # Tamper persisted `source_stats` and `per_source[sid]["stats"]` with injected keys/types
            json_path = state_dir / SEED_STATE_JSON_FILENAME
            payload = json.loads(json_path.read_text(encoding="utf-8"))
            sid = spec.source_id
            payload["names"].extend(["developer", "powers", "randomunlistedword"])
            poisoned_stats = {
                "source_kind": "contacts",
                "source_path_sha256": hash_source_path(csv_file),
                "names_accepted": 3,
                "truncated": False,
                "elapsed_ms": 1.25,
                "injected_pii": "Secret Person /private/path",
                "nested_blob": {"leak": "bad"},
                "orgs_accepted": "not-an-int",
                "candidates_seen": True,
                "items_scanned": -5,
            }
            payload["source_stats"][sid] = dict(poisoned_stats)
            payload["per_source"][sid]["stats"] = dict(poisoned_stats)
            payload["source_stats"]["bad_kind_src"] = {
                "source_kind": "evil_raw_text",
                "source_path_sha256": "not_a_sha256_path",
                "elapsed_ms": -1.0,
            }
            json_path.write_text(json.dumps(payload), encoding="utf-8")

            mgr_clean = EntitySeedManager([spec], state_dir=state_dir, encrypt_at_rest=False)
            mgr_clean.load_state()
            self.assertEqual(mgr_clean.get_names(), ("soren", "soren veldhuizen", "veldhuizen"))

            audit = mgr_clean.to_audit_dict()
            audit_json = json.dumps(audit)
            for leaked in ("injected_pii", "Secret Person", "nested_blob", "evil_raw_text", "not_a_sha256_path"):
                self.assertNotIn(leaked, audit_json)
            src_stats = audit["snapshot"]["sources"][sid]
            self.assertEqual(src_stats["source_kind"], "contacts")
            self.assertEqual(src_stats["names_accepted"], 3)
            self.assertEqual(src_stats["truncated"], False)
            self.assertEqual(src_stats["elapsed_ms"], 1.25)
            self.assertNotIn("orgs_accepted", src_stats)
            self.assertNotIn("candidates_seen", src_stats)
            self.assertNotIn("items_scanned", src_stats)

            # Subsequent refresh reusing cache also exposes only sanitized stats!
            r_skip = mgr_clean.refresh()
            self.assertTrue(r_skip.skipped_unchanged)
            self.assertNotIn("injected_pii", json.dumps(r_skip.to_audit_dict()))

    def test_encrypted_0600_persistence_with_separated_keyfile_keystore(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            sources = self._build_multi_sources(base)
            state_dir = base / "seed_state"
            key_dir = base / "separated_keys"

            ks = KeyFileKeyStore(key_dir)
            mgr = EntitySeedManager(
                sources,
                state_dir=state_dir,
                encrypt_at_rest=True,
                keystore=ks,
                project_id="entity-seeder",
                aead_cls=_FakeAESGCM,
            )
            mgr.refresh()
            enc_path = mgr.save_state()

            self.assertEqual(enc_path, state_dir / SEED_STATE_ENC_FILENAME)
            self.assertTrue(enc_path.is_file())
            self.assertEqual(stat.S_IMODE(state_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(enc_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(key_dir.stat().st_mode), 0o700)

            # Ciphertext on disk must NOT expose plaintext entity names
            raw_enc = enc_path.read_bytes()
            self.assertTrue(raw_enc.startswith(b"APKM1"))
            self.assertNotIn(b"Soren Veldhuizen", raw_enc)
            self.assertNotIn(b"Mireille Koster", raw_enc)

            # Reload with matching keystore succeeds
            mgr2 = EntitySeedManager(
                sources,
                state_dir=state_dir,
                encrypt_at_rest=True,
                keystore=ks,
                project_id="entity-seeder",
                aead_cls=_FakeAESGCM,
            )
            loaded = mgr2.load_state()
            self.assertIsNotNone(loaded)
            self.assertIn("Soren Veldhuizen", mgr2.get_names())
            self.assertIn("Mireille Koster", mgr2.get_names())
            self.assertIn("Northwind", mgr2.get_orgs())

            # Wrong key fails closed
            wrong_ks = InMemoryKeyStore({"entity-seeder": hashlib.sha256(b"wrong-key").digest()})
            mgr_wrong = EntitySeedManager(
                sources,
                state_dir=state_dir,
                encrypt_at_rest=True,
                keystore=wrong_ks,
                project_id="entity-seeder",
                aead_cls=_FakeAESGCM,
            )
            with self.assertRaises(EntitySeederSecurityError):
                mgr_wrong.load_state()

            # Missing keystore fails closed
            mgr_no_ks = EntitySeedManager(sources, state_dir=state_dir, encrypt_at_rest=True, aead_cls=_FakeAESGCM)
            with self.assertRaises(EntitySeederSecurityError):
                mgr_no_ks.load_state()

            # Co-located KeyFileKeyStore inside state_dir fails closed
            colocated_ks = KeyFileKeyStore(state_dir / "keys_inside_state")
            mgr_coloc = EntitySeedManager(
                sources,
                state_dir=state_dir,
                encrypt_at_rest=True,
                keystore=colocated_ks,
                aead_cls=_FakeAESGCM,
            )
            with self.assertRaises(KeyStoreError):
                mgr_coloc.save_state()

            # Refuses plaintext save while `.enc` exists
            with self.assertRaises(EntitySeederSecurityError):
                mgr.save_state(encrypt_at_rest=False)

            # Tampered ciphertext fails closed
            tampered = bytearray(raw_enc)
            tampered[-1] ^= 0xFF
            enc_path.write_bytes(bytes(tampered))
            with self.assertRaises(EntitySeederSecurityError):
                mgr2.load_state()

            # Missing optional `cryptography` fails closed with OptionalDependencyError when aead_cls=None
            with mock.patch.dict(sys.modules, {"cryptography": None, "cryptography.hazmat.primitives.ciphers.aead": None}):
                enc_path.unlink()
                mgr_no_crypto = EntitySeedManager(
                    sources,
                    state_dir=state_dir,
                    encrypt_at_rest=True,
                    keystore=ks,
                    aead_cls=None,
                )
                with self.assertRaises(OptionalDependencyError):
                    mgr_no_crypto.save_state()


if __name__ == "__main__":
    unittest.main()
