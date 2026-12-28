#!/usr/bin/env python3
"""Unit tests for portable local GLiNER prose learner (`gateway.core.gliner_learner`)."""

from __future__ import annotations

import fcntl
import json
import os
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

from gateway.core.control_center import ControlCenterStore  # noqa: E402
from gateway.core.gliner_learner import (  # noqa: E402
    DEFAULT_GLINER_MODEL,
    LEARNED_ENTITIES_SCHEMA_VERSION,
    GlinerLearnerSecurityError,
    build_offline_gliner_env,
    build_prefetch_gliner_env,
    chunk_prose_words,
    clear_learned_names_cache,
    default_learned_entities_path,
    discover_vault_roots_from_mirrors,
    extract_prose_from_markdown,
    get_gliner_learner_status,
    is_gliner_model_cached,
    is_valid_learned_person_name,
    load_learned_person_names,
    normalize_candidate_name,
    prefetch_gliner_model,
    resolve_gliner_python,
    run_default_gliner_learn,
    run_gliner_learn,
    run_gliner_worker_on_chunks,
    save_learned_store_state,
)
from gateway.core.masked_mirror import (  # noqa: E402
    MirrorProjectRegistry,
    ProjectMirrorConfig,
    sync_project_mirror,
)


def _make_executable_stub(path: Path, body: str = "#!/bin/sh\nexit 0\n") -> Path:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o700)
    try:
        os.write(fd, body.encode("utf-8"))
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)
    return path


class GlinerLearnerProseAndHygieneTests(unittest.TestCase):
    def test_extract_prose_strips_frontmatter_code_urls_and_emails(self) -> None:
        raw = (
            "---\n"
            "title: Private Meeting\n"
            "owner: Secret Frontmatter\n"
            "---\n\n"
            "# Weekly Sync\n\n"
            "Met with [[People/Bettina Lindqvist|Bettina Lindqvist]] about [roadmap](https://example.org/plan).\n"
            "Contact: bettina@acme-work.example or https://internal.example.com/secret\n"
            "Inline `AirlockSession` and `user_id = 42`.\n\n"
            "```python\n"
            "def hidden_code_symbol():\n"
            "    return 'Should Never Be Scanned'\n"
            "```\n\n"
            "<!-- hidden comment -->\n"
            "~~~bash\n"
            "echo ignored\n"
            "~~~\n\n"
            "Follow up with Tadeusz Kowalczyk next week.\n"
        )
        prose = extract_prose_from_markdown(raw)
        self.assertNotIn("Secret Frontmatter", prose)
        self.assertNotIn("hidden_code_symbol", prose)
        self.assertNotIn("Should Never Be Scanned", prose)
        self.assertNotIn("AirlockSession", prose)
        self.assertNotIn("https://", prose)
        self.assertNotIn("bettina@acme-work.example", prose)
        self.assertNotIn("hidden comment", prose)
        self.assertNotIn("echo ignored", prose)
        self.assertIn("Bettina Lindqvist", prose)
        self.assertIn("Tadeusz Kowalczyk", prose)

    def test_chunk_prose_words_overlapping_bounded_chunks(self) -> None:
        words = [f"word{i}" for i in range(95)]
        chunks = chunk_prose_words(" ".join(words), max_words=40, overlap_words=10)
        self.assertEqual(len(chunks), 3)
        self.assertEqual(len(chunks[0].split()), 40)
        self.assertEqual(chunks[0].split()[-10:], chunks[1].split()[:10])
        self.assertEqual(chunks[-1].split()[-1], "word94")

    def test_anti_fp_hygiene_and_honorific_normalization(self) -> None:
        self.assertEqual(normalize_candidate_name("Dr. Bettina Lindqvist,"), "Bettina Lindqvist")
        self.assertEqual(normalize_candidate_name("Mevr. Bram van der Berg"), "Bram van der Berg")

        for good in (
            "Bettina Lindqvist",
            "Bram van der Berg",
            "Jean-Luc Moreau",
            "Sean O'Connor",
            "Fiona McAllister",
            "Tadeusz Kowalczyk",
        ):
            self.assertTrue(is_valid_learned_person_name(good), f"Expected valid: {good}")

        for bad in (
            "Bettina",
            "API Gateway",
            "FastAPI Server",
            "AirlockSession Manager",
            "Action Items",
            "Monday January",
            "Den Haag",
            "New York",
            "Good Morning",
            "PERSON_1 Test",
            "sk-1234567890",
            "user_name test",
            "Acme Corp",
            "John 123",
            "Dear Friends",
        ):
            self.assertFalse(is_valid_learned_person_name(bad), f"Expected rejected: {bad}")


class GlinerLearnerStoreLockAndSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        clear_learned_names_cache()

    def tearDown(self) -> None:
        clear_learned_names_cache()

    def test_default_learned_entities_path_uses_state_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            st = Path(tmp) / "custom-state"
            self.assertEqual(default_learned_entities_path(st), st / "learned_entities.json")

    def test_store_0600_nofollow_cache_and_symlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            store_path = base / "state" / "learned_entities.json"
            self.assertEqual(load_learned_person_names(store_path), ())

            save_learned_store_state(
                store_path,
                names=["Bettina Lindqvist", "Bettina Lindqvist", "API Server", "Tadeusz Kowalczyk"],
            )
            st_file = os.lstat(store_path)
            st_dir = os.lstat(store_path.parent)
            self.assertEqual(stat.S_IMODE(st_file.st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(st_dir.st_mode), 0o700)

            loaded = load_learned_person_names(store_path)
            self.assertEqual(loaded, ("Bettina Lindqvist", "Tadeusz Kowalczyk"))
            # Second read hits cache cleanly.
            self.assertEqual(load_learned_person_names(store_path), loaded)

            # Symlink store target fails closed.
            sym_store = base / "sym_learned.json"
            sym_store.symlink_to(store_path)
            with self.assertRaises(GlinerLearnerSecurityError):
                load_learned_person_names(sym_store)

            # Status fails closed on symlink store.
            st_info = get_gliner_learner_status(store_path=sym_store, python_path=None)
            self.assertFalse(st_info["can_run_now"])

    def test_companion_lock_contention_returns_already_running(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            vault = base / "vault"
            vault.mkdir()
            (vault / "note.md").write_text("Met with Bettina Lindqvist today.", encoding="utf-8")
            store_path = base / "learned_entities.json"
            lock_path = base / ".learned_entities.json.lock"

            fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                res = run_gliner_learn(
                    vault_roots=[vault],
                    store_path=store_path,
                    worker_fn=lambda chunks, model, th: [[] for _ in chunks],
                )
                self.assertEqual(res.status, "already_running")
                self.assertEqual(res.detail, "already_running")
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

    def test_resolve_gliner_python_rejects_symlinks_and_world_writable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            good_exe = _make_executable_stub(base / "py_good")
            self.assertEqual(resolve_gliner_python(good_exe), Path(os.path.realpath(str(good_exe))))

            # Reject leaf symlink.
            sym_exe = base / "py_sym"
            sym_exe.symlink_to(good_exe)
            self.assertIsNone(resolve_gliner_python(sym_exe))

            # Reject world-writable binary (use descriptor fchmod, never pathname os.chmod).
            ww_exe = _make_executable_stub(base / "py_ww")
            fd = os.open(str(ww_exe), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                os.fchmod(fd, 0o777)
            finally:
                os.close(fd)
            self.assertIsNone(resolve_gliner_python(ww_exe))

            # Reject group-writable binary.
            gw_exe = _make_executable_stub(base / "py_gw")
            fd = os.open(str(gw_exe), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                os.fchmod(fd, 0o775)
            finally:
                os.close(fd)
            self.assertIsNone(resolve_gliner_python(gw_exe))

            # Reject non-executable regular file.
            nx_exe = base / "py_nx"
            nx_exe.write_text("#!/bin/sh\n", encoding="utf-8")
            self.assertIsNone(resolve_gliner_python(nx_exe))

            # Default resolution checks importlib.util.find_spec("gliner").
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("AI_PRIVACY_KIT_GLINER_PYTHON", None)
                with mock.patch("importlib.util.find_spec", return_value=None):
                    self.assertIsNone(resolve_gliner_python(None))
                with mock.patch("importlib.util.find_spec", return_value=object()):
                    resolved_sys = resolve_gliner_python(None)
                    self.assertIsNotNone(resolved_sys)
                    sys_exe_path = Path(sys.executable)
                    if (
                        sys_exe_path.parent.name == "bin"
                        and (sys_exe_path.parent.parent / "pyvenv.cfg").is_file()
                    ):
                        self.assertEqual(resolved_sys, sys_exe_path)
                    else:
                        self.assertEqual(resolved_sys, Path(os.path.realpath(sys.executable)))

    def test_verified_venv_symlink_preserves_venv_path_end_to_end(self) -> None:
        from gateway.core import gliner_learner as gl_mod

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # Simulate a Homebrew-like base interpreter behind an intermediate package symlink.
            cellar_bin = base / "cellar" / "py" / "bin"
            cellar_bin.mkdir(parents=True, mode=0o700)
            real_py = _make_executable_stub(cellar_bin / "python3.15")
            opt_dir = base / "opt"
            opt_dir.mkdir(mode=0o700)
            opt_link = opt_dir / "python@3.15"
            os.symlink(str(base / "cellar" / "py"), str(opt_link))

            # Create a trusted uv/pipx/venv layout with a 0600 pyvenv.cfg.
            venv_root = base / "uv-tool-venv"
            venv_bin = venv_root / "bin"
            venv_bin.mkdir(parents=True, mode=0o700)
            cfg_path = venv_root / "pyvenv.cfg"
            fd = os.open(str(cfg_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                os.write(fd, f"home = {cellar_bin}\ninclude-system-site-packages = false\n".encode("utf-8"))
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)

            venv_py = venv_bin / "python"
            os.symlink(str(opt_link / "bin" / "python3.15"), str(venv_py))

            # 1. Explicit python_path returns <venv>/bin/python (NOT realpath!).
            resolved_explicit = resolve_gliner_python(venv_py)
            self.assertEqual(resolved_explicit, venv_py)
            self.assertNotEqual(resolved_explicit, Path(os.path.realpath(str(venv_py))))

            # 2. AI_PRIVACY_KIT_GLINER_PYTHON returns <venv>/bin/python.
            with mock.patch.dict(os.environ, {"AI_PRIVACY_KIT_GLINER_PYTHON": str(venv_py)}, clear=False):
                self.assertEqual(resolve_gliner_python(None), venv_py)

            # 3. sys.executable inside a verified venv returns <venv>/bin/python (NOT dereferenced!).
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("AI_PRIVACY_KIT_GLINER_PYTHON", None)
                with (
                    mock.patch("importlib.util.find_spec", return_value=object()),
                    mock.patch.object(sys, "executable", str(venv_py)),
                ):
                    self.assertEqual(resolve_gliner_python(None), venv_py)
                    self.assertEqual(gl_mod._validate_sys_executable_for_gliner(), venv_py)

            # 4. Both prefetch_gliner_model() and run_gliner_worker_on_chunks() accept and pass <venv>/bin/python!
            seen_pys: list[Path] = []

            def _fake_run(*, py: Path, script: str, stdin_bytes: bytes, env, timeout_s: float, error_prefix: str):
                seen_pys.append(py)
                if error_prefix == "prefetch":
                    return {"status": "ok", "model": DEFAULT_GLINER_MODEL}
                return {"status": "ok", "model": DEFAULT_GLINER_MODEL, "results": [[]]}

            with mock.patch.object(gl_mod, "_run_bounded_python_subprocess", side_effect=_fake_run):
                pf = prefetch_gliner_model(python_path=venv_py, hf_home=base / "hf")
                self.assertEqual(pf["status"], "ok")
                wk = run_gliner_worker_on_chunks(["Met with Bettina Lindqvist."], python_path=venv_py, hf_home=base / "hf")
                self.assertEqual(wk, [[]])
            self.assertEqual(seen_pys, [venv_py, venv_py])

            # 5. Real Python subprocess spawned via verified venv symlink discovers pyvenv.cfg (sys.prefix == venv_root).
            real_venv_root = base / "real-venv"
            real_venv_bin = real_venv_root / "bin"
            real_venv_bin.mkdir(parents=True, mode=0o700)
            real_cfg = real_venv_root / "pyvenv.cfg"
            fd_cfg = os.open(
                str(real_cfg),
                os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            try:
                os.write(
                    fd_cfg,
                    f"home = {Path(os.path.realpath(sys.executable)).parent}\ninclude-system-site-packages = false\n".encode("utf-8"),
                )
                os.fchmod(fd_cfg, 0o600)
            finally:
                os.close(fd_cfg)
            real_venv_py = real_venv_bin / "python"
            os.symlink(sys.executable, str(real_venv_py))
            resolved_real_venv = resolve_gliner_python(real_venv_py)
            self.assertEqual(resolved_real_venv, real_venv_py)
            probe = gl_mod._run_bounded_python_subprocess(
                py=resolved_real_venv,
                script="import json, os, sys; print(json.dumps({'status': 'ok', 'prefix': os.path.realpath(sys.prefix)}))",
                stdin_bytes=b"",
                env=build_offline_gliner_env(resolved_real_venv, hf_home=base / "hf"),
                timeout_s=10.0,
                error_prefix="worker",
            )
            self.assertEqual(probe["prefix"], os.path.realpath(str(real_venv_root)))

    def test_venv_symlink_validation_fails_closed_on_all_attack_vectors(self) -> None:
        from gateway.core import gliner_learner as gl_mod

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            real_py = _make_executable_stub(base / "real_python")

            def _make_venv(name: str, *, cfg_mode: int = 0o600, cfg_symlink: bool = False) -> tuple[Path, Path, Path]:
                vroot = base / name
                vbin = vroot / "bin"
                vbin.mkdir(parents=True, mode=0o700)
                cfg = vroot / "pyvenv.cfg"
                if cfg_symlink:
                    backing = base / f"{name}_backing.cfg"
                    fd_b = os.open(str(backing), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    try:
                        os.write(fd_b, b"home = /usr/bin\n")
                        os.fchmod(fd_b, 0o600)
                    finally:
                        os.close(fd_b)
                    os.symlink(str(backing), str(cfg))
                else:
                    fd_c = os.open(str(cfg), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    try:
                        os.write(fd_c, b"home = /usr/bin\n")
                        os.fchmod(fd_c, cfg_mode)
                    finally:
                        os.close(fd_c)
                vpy = vbin / "python"
                return vroot, cfg, vpy

            def _assert_rejected(candidate: Path | str) -> None:
                self.assertIsNone(resolve_gliner_python(candidate))
                with mock.patch.dict(os.environ, {"AI_PRIVACY_KIT_GLINER_PYTHON": str(candidate)}, clear=False):
                    self.assertIsNone(resolve_gliner_python(None))
                with self.assertRaises(GlinerLearnerSecurityError):
                    prefetch_gliner_model(python_path=candidate, hf_home=base / "hf")
                with self.assertRaises(GlinerLearnerSecurityError):
                    run_gliner_worker_on_chunks(["Test chunk."], python_path=candidate, hf_home=base / "hf")

            # 1. Non-venv symlink (even inside a `bin/` directory without pyvenv.cfg).
            non_venv_bin = base / "plain" / "bin"
            non_venv_bin.mkdir(parents=True, mode=0o700)
            non_venv_sym = non_venv_bin / "python"
            os.symlink(str(real_py), str(non_venv_sym))
            _assert_rejected(non_venv_sym)

            # 2. Loose group-writable pyvenv.cfg (0o620) MUST fail closed (including sys.executable!).
            _, _, loose_cfg_py = _make_venv("venv-loose-cfg", cfg_mode=0o620)
            os.symlink(str(real_py), str(loose_cfg_py))
            _assert_rejected(loose_cfg_py)
            with mock.patch.object(sys, "executable", str(loose_cfg_py)):
                self.assertIsNone(gl_mod._validate_sys_executable_for_gliner())

            # 3. Symlinked pyvenv.cfg MUST fail closed (including sys.executable!).
            _, _, sym_cfg_py = _make_venv("venv-sym-cfg", cfg_symlink=True)
            os.symlink(str(real_py), str(sym_cfg_py))
            _assert_rejected(sym_cfg_py)
            with mock.patch.object(sys, "executable", str(sym_cfg_py)):
                self.assertIsNone(gl_mod._validate_sys_executable_for_gliner())

            # 4. Symlink loop MUST fail closed.
            _, _, loop_py = _make_venv("venv-loop")
            loop_b = loop_py.parent / "python3"
            os.symlink(str(loop_b), str(loop_py))
            os.symlink(str(loop_py), str(loop_b))
            _assert_rejected(loop_py)

            # 5. World-writable immediate parent on an intermediate symlink hop MUST fail closed.
            ww_hop_dir = base / "ww-hop-dir"
            ww_hop_dir.mkdir(mode=0o700)
            ww_hop_link = ww_hop_dir / "hop_python"
            os.symlink(str(real_py), str(ww_hop_link))
            fd_ww = os.open(str(ww_hop_dir), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                os.fchmod(fd_ww, 0o777)
            finally:
                os.close(fd_ww)
            _, _, ww_venv_py = _make_venv("venv-ww-hop")
            os.symlink(str(ww_hop_link), str(ww_venv_py))
            _assert_rejected(ww_venv_py)

            # 6. Leaf symlink target with trailing '/' MUST fail closed.
            _, _, slash_py = _make_venv("venv-trailing-slash")
            os.symlink(f"{real_py}/", str(slash_py))
            _assert_rejected(slash_py)

            # 7. Untrusted owner UID MUST fail closed.
            _, _, good_venv_py = _make_venv("venv-untrusted-uid")
            os.symlink(str(real_py), str(good_venv_py))
            self.assertEqual(resolve_gliner_python(good_venv_py), good_venv_py)
            with mock.patch("os.geteuid", return_value=65530):
                _assert_rejected(good_venv_py)

            # 8. Sticky world-writable (0o1777) immediate parent on a symlink hop MUST fail closed.
            sticky_dir = base / "sticky-hop-dir"
            sticky_dir.mkdir(mode=0o700)
            sticky_link = sticky_dir / "hop_python"
            os.symlink(str(real_py), str(sticky_link))
            fd_sticky = os.open(str(sticky_dir), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                os.fchmod(fd_sticky, 0o1777)
            finally:
                os.close(fd_sticky)
            _, _, sticky_venv_py = _make_venv("venv-sticky-hop")
            os.symlink(str(sticky_link), str(sticky_venv_py))
            _assert_rejected(sticky_venv_py)

            # 9. Symlink depth cap: 16 hops allowed, 17 hops rejected.
            hop_dir = base / "hops"
            hop_dir.mkdir(mode=0o700)
            prev = real_py
            for idx in range(1, 17):
                nxt = hop_dir / f"h{idx}"
                os.symlink(str(prev), str(nxt))
                prev = nxt
            _, _, ok16_py = _make_venv("venv-16-hops")
            os.symlink(str(hop_dir / "h15"), str(ok16_py))
            self.assertEqual(resolve_gliner_python(ok16_py), ok16_py)
            _, _, bad17_py = _make_venv("venv-17-hops")
            os.symlink(str(hop_dir / "h16"), str(bad17_py))
            _assert_rejected(bad17_py)

            # 10. os.path.realpath mismatch MUST fail closed.
            _orig_realpath = os.path.realpath
            with mock.patch(
                "os.path.realpath",
                side_effect=lambda p, *a, **kw: "/usr/bin/false"
                if str(p) == str(good_venv_py)
                else _orig_realpath(p, *a, **kw),
            ):
                _assert_rejected(good_venv_py)

            # 11. Malformed paths (trailing /, /., ~, control chars, whitespace, .., metachars) MUST fail closed
            #     for BOTH direct executables and venv symlinks, as well as AI_PRIVACY_KIT_GLINER_PYTHON.
            for target_exe in (real_py, good_venv_py):
                for bad_str in (
                    f"{target_exe}/",
                    f"{target_exe}/.",
                    f"{target_exe}/..",
                    f"{target_exe}\n",
                    f"\t{target_exe}",
                    f" {target_exe} ",
                    f"{target_exe}\x07",
                    f"{target_exe};id",
                    f"{target_exe.parent}/../{target_exe.parent.name}/{target_exe.name}",
                ):
                    self.assertIsNone(resolve_gliner_python(bad_str), f"should reject {bad_str!r}")
                    with mock.patch.dict(os.environ, {"AI_PRIVACY_KIT_GLINER_PYTHON": bad_str}, clear=False):
                        self.assertIsNone(resolve_gliner_python(), f"env should reject {bad_str!r}")
            with mock.patch.dict(os.environ, {"HOME": str(real_py.parent)}, clear=False):
                self.assertIsNone(resolve_gliner_python(f"~/{real_py.name}"))
                self.assertIsNone(resolve_gliner_python(f"~/{good_venv_py.name}"))


class GlinerLearnerTwoPhaseAndMultiVaultTests(unittest.TestCase):
    def setUp(self) -> None:
        clear_learned_names_cache()

    def tearDown(self) -> None:
        clear_learned_names_cache()

    def test_phase0_prefetch_vs_phase1_offline_env_and_stdin_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            vault = base / "vault"
            vault.mkdir()
            secret_prose_marker = "CONFIDENTIAL_VAULT_SENTENCE_99182"
            (vault / "client_memo.md").write_text(
                f"During lunch {secret_prose_marker} Orinthia Frolak attended the workshop.\n",
                encoding="utf-8",
            )
            hf_home = base / "hf-cache"
            store_path = base / "state" / "learned_entities.json"
            fake_py = _make_executable_stub(base / "fake_python")

            # Verify env builders directly with poisoned proxy vars.
            with mock.patch.dict(
                os.environ,
                {
                    "HTTP_PROXY": "http://127.0.0.1:9999",
                    "HTTPS_PROXY": "http://127.0.0.1:9999",
                    "ALL_PROXY": "socks5://127.0.0.1:9999",
                    "http_proxy": "http://127.0.0.1:9999",
                    "https_proxy": "http://127.0.0.1:9999",
                },
            ):
                p0_env = build_prefetch_gliner_env(fake_py, hf_home=hf_home)
                self.assertEqual(p0_env["HF_HUB_DISABLE_TELEMETRY"], "1")
                self.assertEqual(p0_env["DO_NOT_TRACK"], "1")
                self.assertNotIn("HF_HUB_OFFLINE", p0_env)

                p1_env = build_offline_gliner_env(fake_py, hf_home=hf_home)
                self.assertEqual(p1_env["HF_HUB_OFFLINE"], "1")
                self.assertEqual(p1_env["TRANSFORMERS_OFFLINE"], "1")
                self.assertEqual(p1_env["HF_DATASETS_OFFLINE"], "1")
                self.assertEqual(p1_env["HF_HUB_DISABLE_TELEMETRY"], "1")
                self.assertEqual(p1_env["DO_NOT_TRACK"], "1")
                for pk in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
                    self.assertNotIn(pk, p1_env)

            # Intercept subprocess.Popen to verify Phase 0 gets ZERO vault data and Phase 1 is strictly offline.
            recorded_calls: list[dict[str, object]] = []

            class _FakePipe:
                def __init__(self, data: bytes = b"") -> None:
                    self._buf = bytearray(data)
                    self.written = bytearray()
                    self.closed = False

                def read(self, n: int = -1) -> bytes:
                    if not self._buf:
                        return b""
                    if n < 0 or n >= len(self._buf):
                        out = bytes(self._buf)
                        self._buf.clear()
                        return out
                    out = bytes(self._buf[:n])
                    del self._buf[:n]
                    return out

                def write(self, data: bytes) -> int:
                    self.written.extend(data)
                    return len(data)

                def flush(self) -> None:
                    return None

                def close(self) -> None:
                    self.closed = True

            class _FakePopen:
                def __init__(self, args, **kwargs) -> None:
                    self.args = args
                    self.kwargs = kwargs
                    self.pid = 424242
                    self.returncode = 0
                    self.stdin = _FakePipe()
                    is_prefetch = "local_files_only=False" in args[2]
                    if is_prefetch:
                        resp = json.dumps({"status": "ok", "model": DEFAULT_GLINER_MODEL}).encode("utf-8")
                    else:
                        resp = json.dumps(
                            {
                                "status": "ok",
                                "model": DEFAULT_GLINER_MODEL,
                                "results": [
                                    [
                                        {
                                            "text": "Orinthia Frolak",
                                            "label": "person",
                                            "score": 0.94,
                                            "start": 0,
                                            "end": 15,
                                        }
                                    ]
                                ],
                            }
                        ).encode("utf-8")
                    self.stdout = _FakePipe(resp)
                    self.stderr = _FakePipe(b"")
                    recorded_calls.append({"args": args, "env": dict(kwargs.get("env") or {}), "proc": self})

                def poll(self) -> int:
                    return 0

                def wait(self, timeout=None) -> int:
                    return 0

                def kill(self) -> None:
                    return None

            with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:9999"}):
                with mock.patch.object(subprocess, "Popen", side_effect=_FakePopen):
                    res = run_gliner_learn(
                        vault_roots=[vault],
                        store_path=store_path,
                        python_path=fake_py,
                        hf_home=hf_home,
                        allow_model_download=True,
                    )

            self.assertEqual(res.status, "ok")
            self.assertEqual(res.newly_learned_names, ("Orinthia Frolak",))
            self.assertEqual(len(recorded_calls), 2)

            # Phase 0 assertions: zero vault paths, zero filenames, zero vault text!
            p0 = recorded_calls[0]
            p0_stdin = bytes(p0["proc"].stdin.written).decode("utf-8")  # type: ignore[attr-defined]
            p0_payload = json.loads(p0_stdin)
            self.assertEqual(p0_payload, {"model": DEFAULT_GLINER_MODEL})
            self.assertNotIn(secret_prose_marker, p0_stdin)
            self.assertNotIn("client_memo.md", p0_stdin)
            self.assertNotIn(str(vault), p0_stdin)
            self.assertEqual(p0["env"]["HF_HUB_DISABLE_TELEMETRY"], "1")  # type: ignore[index]
            self.assertEqual(p0["env"]["DO_NOT_TRACK"], "1")  # type: ignore[index]

            # Phase 1 assertions: strictly offline, proxies stripped, person-only.
            p1 = recorded_calls[1]
            p1_script = p1["args"][2]  # type: ignore[index]
            p1_stdin = bytes(p1["proc"].stdin.written).decode("utf-8")  # type: ignore[attr-defined]
            p1_payload = json.loads(p1_stdin)
            self.assertIn("local_files_only=True", p1_script)
            self.assertEqual(p1_payload["labels"], ["person"])
            self.assertEqual(p1["env"]["HF_HUB_OFFLINE"], "1")  # type: ignore[index]
            self.assertEqual(p1["env"]["TRANSFORMERS_OFFLINE"], "1")  # type: ignore[index]
            self.assertEqual(p1["env"]["HF_DATASETS_OFFLINE"], "1")  # type: ignore[index]
            self.assertNotIn("HTTP_PROXY", p1["env"])  # type: ignore[operator]

            # When model is already cached, Phase 0 MUST NOT run.
            snap_dir = hf_home / "hub" / f"models--{DEFAULT_GLINER_MODEL.replace('/', '--')}" / "snapshots" / "rev1"
            snap_dir.mkdir(parents=True)
            (snap_dir / "gliner_config.json").write_text("{}", encoding="utf-8")
            (snap_dir / "pytorch_model.bin").write_bytes(b"weights")
            self.assertTrue(is_gliner_model_cached(DEFAULT_GLINER_MODEL, hf_home=hf_home))

            recorded_calls.clear()
            with mock.patch.object(subprocess, "Popen", side_effect=_FakePopen):
                res2 = run_gliner_learn(
                    vault_roots=[vault],
                    store_path=store_path,
                    python_path=fake_py,
                    hf_home=hf_home,
                    force=True,
                    allow_model_download=True,
                )
            self.assertEqual(res2.status, "ok")
            self.assertEqual(len(recorded_calls), 1)
            self.assertEqual(recorded_calls[0]["env"]["HF_HUB_OFFLINE"], "1")  # type: ignore[index]

            # When NOT cached and allow_model_download=False, Phase 0 MUST NOT run.
            empty_hf = base / "hf-empty"
            self.assertFalse(is_gliner_model_cached(DEFAULT_GLINER_MODEL, hf_home=empty_hf))
            recorded_calls.clear()
            with mock.patch.object(subprocess, "Popen", side_effect=_FakePopen):
                res3 = run_gliner_learn(
                    vault_roots=[vault],
                    store_path=store_path,
                    python_path=fake_py,
                    hf_home=empty_hf,
                    force=True,
                    allow_model_download=False,
                )
            self.assertEqual(res3.status, "ok")
            self.assertEqual(len(recorded_calls), 1)
            self.assertEqual(recorded_calls[0]["env"]["HF_HUB_OFFLINE"], "1")  # type: ignore[index]

    def test_differential_check_vs_person_scorer_and_multi_vault_registry_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            mirrors_root = base / "mirrors"
            vault_a = base / "vault-a"
            vault_b = base / "vault-b"
            code_repo = base / "code-repo"
            for d in (vault_a, vault_b, code_repo):
                d.mkdir()

            # Vault A: regular note + STRICT note + hard-locked .env + code file + symlink.
            (vault_a / "notes.md").write_text(
                "Spoke with Sarah Miller; Zephyra Klovar attended the session.\n",
                encoding="utf-8",
            )
            (vault_a / "manual_secret.md").write_text(
                "Secret person Hidden PrivateName must never be scanned.\n",
                encoding="utf-8",
            )
            (vault_a / ".env").write_text("API_KEY=secret\n", encoding="utf-8")
            (vault_a / "helper.py").write_text("name = 'CodeOnly Person'\n", encoding="utf-8")
            (vault_a / "link.md").symlink_to(vault_a / "notes.md")

            # Vault B: second onboarded vault (avoid STRICT filename like 'journal').
            (vault_b / "agenda_log.txt").write_text(
                "Orinthia Frolak attended the workshop at noon.\n",
                encoding="utf-8",
            )

            # Code repo: should be ignored by discover_vault_roots_from_mirrors.
            (code_repo / "README.md").write_text(
                "Maintained by Ignored CodeAuthor.\n",
                encoding="utf-8",
            )

            reg = MirrorProjectRegistry.load_or_create(mirrors_root)
            for pid, src, prof in (
                ("vault-a", vault_a, "vault"),
                ("vault-b", vault_b, "vault"),
                ("code-repo", code_repo, "code"),
            ):
                reg.upsert(
                    ProjectMirrorConfig(
                        project_id=pid,
                        source_root=src,
                        mirror_root=mirrors_root / "worktrees" / pid,
                        state_dir=mirrors_root / "state" / pid,
                        profile=prof,  # type: ignore[arg-type]
                    )
                )
            reg.save()

            found = discover_vault_roots_from_mirrors(mirrors_root)
            self.assertEqual([pid for pid, _ in found], ["vault-a", "vault-b"])

            # Mark manual_secret.md as STRICT in Control Center settings.
            ctrl_path = base / "state" / "control-center.json"
            ControlCenterStore(path=ctrl_path).update({"mirror_strict_additions": ["manual_secret.md"]})
            store_path = base / "state" / "learned_entities.json"

            seen_chunks: list[str] = []

            def _stub_worker(chunks, model, threshold):
                seen_chunks.extend(chunks)
                out = []
                for ch in chunks:
                    dets = []
                    if "Sarah Miller" in ch:
                        idx = ch.index("Sarah Miller")
                        dets.append({"text": "Sarah Miller", "label": "person", "score": 0.95, "start": idx, "end": idx + 12})
                    if "Zephyra Klovar" in ch:
                        idx = ch.index("Zephyra Klovar")
                        dets.append({"text": "Zephyra Klovar", "label": "person", "score": 0.91, "start": idx, "end": idx + 14})
                    if "Orinthia Frolak" in ch:
                        idx = ch.index("Orinthia Frolak")
                        dets.append({"text": "Orinthia Frolak", "label": "person", "score": 0.89, "start": idx, "end": idx + 15})
                    # Add a false-positive candidate to verify anti-FP filter.
                    dets.append({"text": "FastAPI Server", "label": "person", "score": 0.99, "start": 0, "end": 14})
                    out.append(dets)
                return out

            res = run_gliner_learn(
                mirrors_root=mirrors_root,
                store_path=store_path,
                control_settings_path=ctrl_path,
                worker_fn=_stub_worker,
            )
            self.assertEqual(res.status, "ok")
            self.assertEqual(res.files_scanned, 2)
            self.assertGreaterEqual(res.files_skipped_strict, 1)
            self.assertGreaterEqual(res.files_skipped_non_prose, 1)
            # Manual STRICT file and code repo MUST NOT appear in scanned chunks.
            joined = "\n".join(seen_chunks)
            self.assertNotIn("Hidden PrivateName", joined)
            self.assertNotIn("Ignored CodeAuthor", joined)
            self.assertNotIn("CodeOnly Person", joined)
            # Sarah Miller is already caught by person_scorer; Orinthia Frolak & Zephyra Klovar are newly learned!
            self.assertGreaterEqual(res.already_caught, 1)
            self.assertGreaterEqual(res.rejected_anti_fp, 2)
            self.assertEqual(res.newly_learned_names, ("Orinthia Frolak", "Zephyra Klovar"))
            self.assertEqual(load_learned_person_names(store_path), ("Orinthia Frolak", "Zephyra Klovar"))

            # Metadata-only wrapper never leaks raw names or paths.
            meta = run_default_gliner_learn(
                mirrors_root=mirrors_root,
                store_path=store_path,
                control_settings_path=ctrl_path,
                worker_fn=_stub_worker,
            )
            self.assertTrue(meta["ok"])
            self.assertEqual(meta["status"], "no_changes")
            self.assertNotIn("Orinthia Frolak", json.dumps(meta))
            self.assertNotIn("Zephyra Klovar", json.dumps(meta))
            self.assertNotIn(str(base), json.dumps(meta))

    def test_sync_project_mirror_uses_learned_names_on_vault_only_not_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            unusual_name = "Xylophia Qwertzberg"

            # 1. Vault mirror: initial sync without learned name, then incremental sync WITH learned name.
            vault_src = base / "vault-src"
            vault_src.mkdir()
            (vault_src / "memo.md").write_text(
                f"Today we reviewed quarterly goals with {unusual_name} at noon.\n",
                encoding="utf-8",
            )
            vault_cfg = ProjectMirrorConfig(
                project_id="vault-learned",
                source_root=vault_src,
                mirror_root=base / "mirrors" / "worktrees" / "vault-learned",
                state_dir=base / "mirrors" / "state" / "vault-learned",
                profile="vault",
                seed_entities=False,
            )
            r1 = sync_project_mirror(vault_cfg)
            self.assertEqual(r1.synced_files, 1)
            mirror_file_1 = (vault_cfg.mirror_root / "memo.md").read_text(encoding="utf-8")
            self.assertIn(unusual_name, mirror_file_1)

            # Passing learned_person_names changes policy_fp and masks the name cleanly!
            r2 = sync_project_mirror(vault_cfg, learned_person_names=[unusual_name])
            self.assertEqual(r2.synced_files, 1)
            mirror_file_2 = (vault_cfg.mirror_root / "memo.md").read_text(encoding="utf-8")
            self.assertNotIn(unusual_name, mirror_file_2)
            self.assertIn("<<PERSON_", mirror_file_2)

            # 2. Code mirror: learned_person_names MUST be completely ignored (zero masking, zero policy_fp churn).
            code_src = base / "code-src"
            code_src.mkdir()
            (code_src / "app.py").write_text(
                f"# Note about {unusual_name}\nVALUE = 1\n",
                encoding="utf-8",
            )
            code_cfg = ProjectMirrorConfig(
                project_id="code-learned",
                source_root=code_src,
                mirror_root=base / "mirrors" / "worktrees" / "code-learned",
                state_dir=base / "mirrors" / "state" / "code-learned",
                profile="code",
                seed_entities=False,
            )
            c1 = sync_project_mirror(code_cfg)
            self.assertEqual(c1.synced_files, 1)
            c2 = sync_project_mirror(code_cfg, learned_person_names=[unusual_name])
            self.assertEqual(c2.synced_files, 0)
            self.assertEqual(c2.unchanged_files, 1)
            code_mirror_text = (code_cfg.mirror_root / "app.py").read_text(encoding="utf-8")
            self.assertIn(unusual_name, code_mirror_text)

    def test_lockdown_blocks_phase0_model_download_even_when_allow_download_true(self) -> None:
        from unittest import mock
        from gateway.core import gliner_learner as gl_mod
        from gateway.core.control_center import ControlCenterStore

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            vault = base / "vault"
            vault.mkdir()
            (vault / "note.md").write_text(
                "Met with Orinthia Frolak yesterday to plan the workshop.\n",
                encoding="utf-8",
            )
            store_path = base / "state" / "learned_entities.json"
            ctrl_path = base / "state" / "control-center.json"
            hf_home = base / "empty-hf-cache"
            hf_home.mkdir()

            ctrl_store = ControlCenterStore(path=ctrl_path)
            ctrl_store.update({"lockdown": True})

            prefetch_calls: list[tuple[str, Path]] = []

            def _spy_prefetch(model_id: str, hf_dir: Path) -> None:
                prefetch_calls.append((model_id, hf_dir))

            fake_py = Path(os.path.realpath(sys.executable))
            with (
                mock.patch.object(gl_mod, "resolve_gliner_python", return_value=fake_py),
                mock.patch.object(
                    gl_mod,
                    "run_gliner_worker_on_chunks",
                    return_value=[[{"text": "Orinthia Frolak", "label": "person", "score": 0.95}]],
                ),
            ):
                res_locked = run_gliner_learn(
                    vault_roots=[vault],
                    store_path=store_path,
                    control_settings_path=ctrl_path,
                    hf_home=hf_home,
                    allow_model_download=True,
                    force=True,
                    prefetch_fn=_spy_prefetch,
                )
            self.assertEqual(res_locked.status, "ok")
            self.assertEqual(prefetch_calls, [], "Phase-0 HF prefetch MUST NOT run under lockdown=True")

            # Sanity check: with lockdown=False, Phase-0 prefetch runs when model is uncached.
            ctrl_store.update({"lockdown": False})
            with (
                mock.patch.object(gl_mod, "resolve_gliner_python", return_value=fake_py),
                mock.patch.object(
                    gl_mod,
                    "run_gliner_worker_on_chunks",
                    return_value=[[{"text": "Orinthia Frolak", "label": "person", "score": 0.95}]],
                ),
            ):
                res_unlocked = run_gliner_learn(
                    vault_roots=[vault],
                    store_path=store_path,
                    control_settings_path=ctrl_path,
                    hf_home=hf_home,
                    allow_model_download=True,
                    force=True,
                    prefetch_fn=_spy_prefetch,
                )
            self.assertEqual(res_unlocked.status, "ok")
            self.assertEqual(len(prefetch_calls), 1)

    def test_bounded_subprocess_drains_large_stderr_without_aborting_and_caps_stdout(self) -> None:
        from unittest import mock
        from gateway.core import gliner_learner as gl_mod

        py = Path(os.path.realpath(sys.executable))
        env = build_offline_gliner_env(py)

        # > 64 KiB on stderr (e.g. noisy HF progress bars/warnings) MUST succeed without SIGKILL.
        noisy_stderr_script = (
            "import json, sys\n"
            "sys.stderr.write('W' * (128 * 1024))\n"
            "sys.stderr.flush()\n"
            "print(json.dumps({'status': 'ok', 'cwd_in_sys_path': '' in sys.path}))\n"
        )
        res = gl_mod._run_bounded_python_subprocess(
            py=py,
            script=noisy_stderr_script,
            stdin_bytes=b"",
            env=env,
            timeout_s=10.0,
            error_prefix="worker",
        )
        self.assertEqual(res["status"], "ok")
        # PYTHONSAFEPATH=1 / -P blocks CWD module shadowing.
        self.assertFalse(res["cwd_in_sys_path"])

        # > MAX_WORKER_STDOUT_BYTES on stdout MUST still fail closed.
        big_stdout_script = (
            "import sys\n"
            "sys.stdout.write('X' * 16384)\n"
            "sys.stdout.flush()\n"
        )
        with mock.patch.object(gl_mod, "MAX_WORKER_STDOUT_BYTES", 4096):
            with self.assertRaises(gl_mod.GlinerWorkerError) as cm:
                gl_mod._run_bounded_python_subprocess(
                    py=py,
                    script=big_stdout_script,
                    stdin_bytes=b"",
                    env=env,
                    timeout_s=10.0,
                    error_prefix="worker",
                )
        self.assertEqual(cm.exception.error_code, "worker_output_too_large")

    def test_prefetch_and_offline_env_set_pythonsafepath_and_validate_sys_executable_ancestors(self) -> None:
        from unittest import mock
        from gateway.core import gliner_learner as gl_mod

        py = Path(os.path.realpath(sys.executable))
        self.assertEqual(build_prefetch_gliner_env(py).get("PYTHONSAFEPATH"), "1")
        self.assertEqual(build_offline_gliner_env(py).get("PYTHONSAFEPATH"), "1")

        # Symlinked sys.executable inside a world-writable directory MUST be rejected.
        with tempfile.TemporaryDirectory() as tmp:
            bad_dir = Path(tmp).resolve() / "ww-bin"
            bad_dir.mkdir(mode=0o755)
            fd = os.open(str(bad_dir), os.O_RDONLY)
            try:
                os.fchmod(fd, 0o777)
            finally:
                os.close(fd)
            bad_link = bad_dir / "python3"
            os.symlink(str(py), str(bad_link))
            with mock.patch.object(sys, "executable", str(bad_link)):
                self.assertIsNone(gl_mod._validate_sys_executable_for_gliner())


if __name__ == "__main__":
    unittest.main()
