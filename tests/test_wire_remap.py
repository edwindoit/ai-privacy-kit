#!/usr/bin/env python3
"""Comprehensive tests for Per-Session Wire-Edge Token Remapping (`core/wire_remap.py`)
and end-to-end integration with `MaskedSandboxAgent`, `PrivacyMcpHandlers`, and encrypted mirrors.
"""

from __future__ import annotations

import json
import random
import re
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, Mapping, Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core.airlock import AirlockConfig, AirlockSession, TYPED_TOKEN_RE  # noqa: E402
from gateway.core.control_center import ControlCenterSettings  # noqa: E402
from gateway.core.keystore import InMemoryKeyStore  # noqa: E402
from gateway.core.masked_mirror import (  # noqa: E402
    ProjectMirrorConfig,
    ProjectPseudonymStore,
    apply_mirror_diff,
    inspect_mirror_diff,
    sync_project_mirror,
)
from gateway.core.privacy_mcp import PrivacyMcpHandlers, SubagentRequest, SubagentResult  # noqa: E402
from gateway.core.sandbox_agent import (  # noqa: E402
    MaskedSandboxAgent,
    SandboxAgentConfig,
    SandboxWorkspace,
)
from gateway.core.wire_remap import (  # noqa: E402
    StreamingWireRemapper,
    WIRE_ID_MAX,
    WIRE_ID_MIN,
    WireRemapError,
    WireTokenRemapper,
)


class _StubAEAD:
    """Deterministic stdlib-only AEAD stand-in for encrypted mirror integration tests."""

    def __init__(self, key: bytes) -> None:
        self._key = key

    def encrypt(self, nonce: bytes, data: bytes, associated_data: bytes | None) -> bytes:
        import hashlib
        import hmac

        aad = associated_data or b""
        stream = bytearray()
        counter = 0
        while len(stream) < len(data):
            block = hashlib.sha256(self._key + nonce + counter.to_bytes(4, "big")).digest()
            stream.extend(block)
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
            block = hashlib.sha256(self._key + nonce + counter.to_bytes(4, "big")).digest()
            stream.extend(block)
            counter += 1
        return bytes(a ^ b for a, b in zip(ct, stream))


class WireTokenRemapperUnitTests(unittest.TestCase):
    """Core bijection, unlinkability, URL/bare handling, streaming, and thread-safety tests."""

    def test_cross_session_unlinkability_and_within_session_consistency(self) -> None:
        disk_nonce = "a1b2c3d4e5f6"
        disk_text = (
            f"Meeting with <<PERSON_{disk_nonce}_48291>> from <<ORG_{disk_nonce}_19302>> "
            f"in <<LOC_{disk_nonce}_77104>>. Follow-up assigned to <<PERSON_{disk_nonce}_48291>>."
        )

        remapper_a = WireTokenRemapper(disk_nonces=[disk_nonce])
        remapper_b = WireTokenRemapper(disk_nonces=[disk_nonce])

        self.assertNotEqual(remapper_a.wire_nonce, disk_nonce)
        self.assertNotEqual(remapper_b.wire_nonce, disk_nonce)
        self.assertNotEqual(remapper_a.wire_nonce, remapper_b.wire_nonce)

        wire_a = remapper_a.remap_outbound(disk_text)
        wire_b = remapper_b.remap_outbound(disk_text)

        # Disk nonce MUST NEVER appear in either outbound wire payload.
        self.assertNotIn(disk_nonce, wire_a)
        self.assertNotIn(disk_nonce, wire_b)

        # Zero shared wire tokens across Session A and Session B (cross-session / cross-provider unlinkability).
        tokens_a = set(TYPED_TOKEN_RE.findall(wire_a))
        tokens_b = set(TYPED_TOKEN_RE.findall(wire_b))
        self.assertEqual(len(tokens_a), 3)
        self.assertEqual(len(tokens_b), 3)
        self.assertEqual(tokens_a & tokens_b, set())

        # Within-session consistency: repeated entity maps to exact same wire token.
        person_wire_a = remapper_a.disk_to_wire[f"<<PERSON_{disk_nonce}_48291>>"]
        self.assertEqual(wire_a.count(person_wire_a), 2)
        # Numeric wire IDs strictly in 1000..99999 and distinct from disk ID.
        for tok in tokens_a | tokens_b:
            num = int(tok.rstrip(">").rsplit("_", 1)[1])
            self.assertGreaterEqual(num, WIRE_ID_MIN)
            self.assertLessEqual(num, WIRE_ID_MAX)

        # Idempotency: calling remap_outbound on already-remapped text leaves wire tokens unchanged.
        self.assertEqual(remapper_a.remap_outbound(wire_a), wire_a)

        # Exact round-trip inbound back to persistent disk tokens.
        self.assertEqual(remapper_a.remap_inbound(wire_a), disk_text)
        self.assertEqual(remapper_b.remap_inbound(wire_b), disk_text)

        # Session B MUST NOT remap Session A's wire tokens.
        self.assertEqual(remapper_b.remap_inbound(wire_a), wire_a)

    def test_permanent_redactions_and_unknown_wire_tokens_untouched(self) -> None:
        disk_nonce = "deadbeef0102"
        remapper = WireTokenRemapper(disk_nonces=[disk_nonce])

        sample = (
            f"Owner: <<PERSON_{disk_nonce}_51234>>, key=[SECRET_REDACTED], "
            "iban=[IBAN_REDACTED], bsn=[NATIONAL_ID_REDACTED], card=[CARD_REDACTED], "
            "path=[LOCAL_PATH_REDACTED]."
        )
        wire = remapper.remap_outbound(sample)
        for marker in (
            "[SECRET_REDACTED]",
            "[IBAN_REDACTED]",
            "[NATIONAL_ID_REDACTED]",
            "[CARD_REDACTED]",
            "[LOCAL_PATH_REDACTED]",
        ):
            self.assertIn(marker, wire)

        # Unknown / hallucinated wire token with our own wire_nonce MUST NOT be fabricated or altered.
        unknown_wire = f"<<PERSON_{remapper.wire_nonce}_99991>>"
        self.assertNotIn(unknown_wire, remapper.wire_to_disk)
        reply = f"Known: {remapper.disk_to_wire[f'<<PERSON_{disk_nonce}_51234>>']}, unknown: {unknown_wire}, [SECRET_REDACTED]."
        restored = remapper.remap_inbound(reply)
        self.assertIn(f"<<PERSON_{disk_nonce}_51234>>", restored)
        self.assertIn(unknown_wire, restored)
        self.assertIn("[SECRET_REDACTED]", restored)

    def test_url_encoded_bare_filename_and_markdown_escaped_roundtrip(self) -> None:
        disk_nonce = "0123456789ab"
        remapper = WireTokenRemapper(disk_nonces=[disk_nonce])

        disk_payload = (
            f"Link: https://notes.example/%3C%3CPERSON_{disk_nonce}_24680%3E%3E "
            f"and lowercase %3c%3cORG_{disk_nonce}_13579%3e%3e. "
            f"File: people/PERSON_{disk_nonce}_24680.md and "
            f"[note](vault/2026%20PERSON_{disk_nonce}_24680%20brief.md) "
            f"and [[PERSON_{disk_nonce}_24680]]."
        )
        wire = remapper.remap_outbound(disk_payload)
        self.assertNotIn(disk_nonce, wire)
        self.assertIn(remapper.wire_nonce, wire)
        self.assertIn("%3C%3CPERSON_", wire)
        self.assertIn("%3c%3cORG_", wire)

        # Inbound round-trip restores wrapped, URL-encoded, bare filename, %20-adjacent, and wikilink tokens.
        self.assertEqual(remapper.remap_inbound(wire), disk_payload)

        # Markdown-escaped inbound wire tokens also restore cleanly.
        p_wire = remapper.disk_to_wire[f"<<PERSON_{disk_nonce}_24680>>"]
        p_wire_id = p_wire.rstrip(">").rsplit("_", 1)[1]
        escaped_in = rf"Confirmed with <<PERSON\_{remapper.wire_nonce}\_{p_wire_id}>>."
        self.assertEqual(
            remapper.remap_inbound(escaped_in),
            f"Confirmed with <<PERSON_{disk_nonce}_24680>>.",
        )

    def test_underscore_adjacent_bare_filenames_and_boundary_guards(self) -> None:
        disk_nonce = "a1b2c3d4e5f6"
        remapper = WireTokenRemapper(disk_nonces=[disk_nonce])

        # Underscore-adjacent mirror filenames produced by `_mask_to_filename_safe()` MUST remap
        # outbound (no persistent disk_nonce leak) and round-trip inbound cleanly.
        underscore_payload = (
            f"notes/Client_PERSON_{disk_nonce}_62456.md\n"
            f"notes/PERSON_{disk_nonce}_62456_2026.md\n"
            f"notes/Meeting_PERSON_{disk_nonce}_62456_Q1.md\n"
            f"notes/PERSON_{disk_nonce}_62456_ORG_{disk_nonce}_19302.md\n"
            f"notes/Client_NATIONAL_ID_{disk_nonce}_54321_2026.md"
        )
        wire_out = remapper.remap_outbound(underscore_payload)
        self.assertNotIn(disk_nonce, wire_out)
        self.assertIn(remapper.wire_nonce, wire_out)
        self.assertEqual(remapper.remap_inbound(wire_out), underscore_payload)

        # Streaming parity: 1-char chunks and exhaustive 2-way splits outbound + inbound.
        def _stream(rm: WireTokenRemapper, direction: str, text: str, chunks: list[str]) -> str:
            sr = rm.new_stream_remapper(direction=direction)  # type: ignore[arg-type]
            parts = [sr.feed(c) for c in chunks]
            parts.append(sr.finish())
            return "".join(parts)

        self.assertEqual(_stream(remapper, "outbound", underscore_payload, list(underscore_payload)), wire_out)
        self.assertEqual(_stream(remapper, "inbound", wire_out, list(wire_out)), underscore_payload)
        for idx in range(len(underscore_payload) + 1):
            self.assertEqual(
                _stream(remapper, "outbound", underscore_payload, [underscore_payload[:idx], underscore_payload[idx:]]),
                wire_out,
                f"Underscore outbound split failed at idx={idx}",
            )
        for idx in range(len(wire_out) + 1):
            self.assertEqual(
                _stream(remapper, "inbound", wire_out, [wire_out[:idx], wire_out[idx:]]),
                underscore_payload,
                f"Underscore inbound split failed at idx={idx}",
            )

        # Boundary guards: alphanumeric chars immediately left or right MUST NOT match or corrupt tokens.
        r2 = WireTokenRemapper(disk_nonces=[disk_nonce])
        boundary_negatives = (
            f"MYPERSON_{disk_nonce}_123 "
            f"9PERSON_{disk_nonce}_123 "
            f"PERSON_{disk_nonce}_123456 "
            f"PERSON_{disk_nonce}_123A"
        )
        self.assertEqual(r2.remap_outbound(boundary_negatives), boundary_negatives)
        self.assertEqual(_stream(r2, "outbound", boundary_negatives, list(boundary_negatives)), boundary_negatives)

        # Distinct IDs `123` vs `1234`: registering only `123` must NEVER corrupt `1234` inbound.
        w_123 = r2.remap_outbound(f"PERSON_{disk_nonce}_123")
        self.assertNotIn(disk_nonce, w_123)
        w_123_plus_digit = f"{w_123}4"
        self.assertEqual(r2.remap_inbound(w_123_plus_digit), w_123_plus_digit)
        self.assertEqual(_stream(r2, "inbound", w_123_plus_digit, list(w_123_plus_digit)), w_123_plus_digit)
        # Meanwhile `PERSON_<disk_nonce>_123` and `PERSON_<disk_nonce>_1234` map to distinct wire IDs.
        pair_txt = f"PERSON_{disk_nonce}_123 vs PERSON_{disk_nonce}_1234"
        w_pair = r2.remap_outbound(pair_txt)
        self.assertNotIn(disk_nonce, w_pair)
        self.assertEqual(r2.remap_inbound(w_pair), pair_txt)
        self.assertEqual(_stream(r2, "outbound", pair_txt, list(pair_txt)), w_pair)
        self.assertEqual(_stream(r2, "inbound", w_pair, list(w_pair)), pair_txt)

    def test_nonce_collision_validation(self) -> None:
        with self.assertRaises(ValueError):
            WireTokenRemapper(disk_nonces=["abcdef123456"], wire_nonce="abcdef123456")
        with self.assertRaises(ValueError):
            WireTokenRemapper(avoid_nonces=["abcdef123456"], wire_nonce="abcdef123456")
        remapper = WireTokenRemapper(wire_nonce="fedcba654321")
        with self.assertRaises(ValueError):
            remapper.register_disk_nonce("fedcba654321")

    def test_streaming_remapper_1char_and_exhaustive_two_way_splits(self) -> None:
        disk_nonce = "cafe0123babe"
        remapper = WireTokenRemapper(disk_nonces=[disk_nonce])

        disk_text = (
            f"Hi <<PERSON_{disk_nonce}_11223>><<ORG_{disk_nonce}_44556>>! "
            f"URL %3C%3CLOC_{disk_nonce}_77889%3E%3E, "
            f"file people/PERSON_{disk_nonce}_11223.md, "
            f"urlpath vault/2026%20PERSON_{disk_nonce}_11223%20notes.md, "
            f"keep 5 < 10 and 100% done and [SECRET_REDACTED]."
        )
        expected_wire = remapper.remap_outbound(disk_text)
        self.assertNotIn(disk_nonce, expected_wire)

        def _run_stream(direction: str, text: str, chunks: list[str]) -> str:
            sr = remapper.new_stream_remapper(direction=direction)  # type: ignore[arg-type]
            out: list[str] = []
            for ch in chunks:
                out.append(sr.feed(ch))
                self.assertLessEqual(sr.pending_buffer_len, sr.max_holdback_chars)
            out.append(sr.finish())
            self.assertTrue(sr.finished)
            self.assertEqual(sr.pending_buffer_len, 0)
            return "".join(out)

        # 1. 1-character chunks outbound & inbound.
        self.assertEqual(_run_stream("outbound", disk_text, list(disk_text)), expected_wire)
        self.assertEqual(_run_stream("inbound", expected_wire, list(expected_wire)), disk_text)

        # 2. Exhaustive 2-way split at EVERY single character boundary index.
        for idx in range(len(disk_text) + 1):
            self.assertEqual(
                _run_stream("outbound", disk_text, [disk_text[:idx], disk_text[idx:]]),
                expected_wire,
                f"Outbound split failed at idx={idx}",
            )
        for idx in range(len(expected_wire) + 1):
            self.assertEqual(
                _run_stream("inbound", expected_wire, [expected_wire[:idx], expected_wire[idx:]]),
                disk_text,
                f"Inbound split failed at idx={idx}",
            )

        # 3. Random chunk sizes (20 deterministic seeds).
        rng = random.Random(20261225)
        for _ in range(20):
            chunks: list[str] = []
            pos = 0
            while pos < len(expected_wire):
                step = rng.randint(1, 9)
                chunks.append(expected_wire[pos : pos + step])
                pos += step
            self.assertEqual(_run_stream("inbound", expected_wire, chunks), disk_text)

    def test_streaming_remapper_finish_vs_abort(self) -> None:
        remapper = WireTokenRemapper(disk_nonces=["abcdef012345"])
        sr_ok = remapper.new_stream_remapper("outbound")
        part1 = sr_ok.feed("Prefix <<PER")
        self.assertEqual(part1, "Prefix ")
        self.assertEqual(sr_ok.pending_buffer_len, len("<<PER"))
        part2 = sr_ok.finish()
        self.assertEqual(part1 + part2, "Prefix <<PER")

        sr_abort = remapper.new_stream_remapper("outbound")
        emitted = sr_abort.feed("Prefix <<PER")
        self.assertEqual(emitted, "Prefix ")
        self.assertGreater(sr_abort.pending_buffer_len, 0)
        sr_abort.abort()
        self.assertTrue(sr_abort.aborted)
        self.assertEqual(sr_abort.pending_buffer_len, 0)
        self.assertEqual(sr_abort.finish(), "")
        with self.assertRaises(WireRemapError):
            sr_abort.feed("SON_abcdef012345_12345>>")

    def test_thread_safety_concurrent_bijection(self) -> None:
        disk_nonce = "112233445566"
        remapper = WireTokenRemapper(disk_nonces=[disk_nonce])
        tokens = [f"<<PERSON_{disk_nonce}_{1000 + i}>>" for i in range(60)]
        errors: list[Exception] = []
        results: list[dict[str, str]] = []
        res_lock = threading.Lock()

        def _worker(seed: int) -> None:
            try:
                rng = random.Random(seed)
                local_tokens = list(tokens)
                rng.shuffle(local_tokens)
                seen: dict[str, str] = {}
                for tok in local_tokens:
                    w = remapper.remap_outbound(tok)
                    seen[tok] = w
                    back = remapper.remap_inbound(w)
                    if back != tok:
                        raise AssertionError(f"Round-trip mismatch: {tok} -> {w} -> {back}")
                with res_lock:
                    results.append(seen)
            except Exception as exc:  # noqa: BLE001
                with res_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        self.assertEqual(len(results), 8)
        first = results[0]
        for other in results[1:]:
            self.assertEqual(other, first)
        self.assertEqual(len(remapper.disk_to_wire), len(tokens))
        self.assertEqual(len(remapper.wire_to_disk), len(tokens))


class WireRemapperSandboxAndMcpIntegrationTests(unittest.TestCase):
    """End-to-end tests with MaskedSandboxAgent, PrivacyMcpHandlers, and encrypted mirrors."""

    def test_masked_sandbox_agent_wire_remapping_edits_and_encrypted_mirror(self) -> None:
        with tempfile.TemporaryDirectory(prefix="apk-wire-sbx-") as td:
            root = Path(td)
            src = root / "vault_src"
            mir = root / "vault_mir"
            st_dir = root / "vault_state"
            src.mkdir()
            (src / "people").mkdir()
            (src / "people" / "Elena Vance.md").write_text(
                "Profile for Elena Vance at Meridian Grid Systems.\nStatus: draft\n",
                encoding="utf-8",
            )

            ks = InMemoryKeyStore()
            cfg = ProjectMirrorConfig(
                project_id="enc-vault",
                source_root=src,
                mirror_root=mir,
                state_dir=st_dir,
                profile="vault",
                mode="persistent",
            )
            sync_project_mirror(cfg, encrypt_at_rest=True, keystore=ks, aead_cls=_StubAEAD)
            self.assertTrue((st_dir / ProjectPseudonymStore.ENCRYPTED_FILENAME).exists())
            self.assertFalse((st_dir / ProjectPseudonymStore.FILENAME).exists())

            store = ProjectPseudonymStore.load(st_dir, project_id="enc-vault", keystore=ks, aead_cls=_StubAEAD)
            disk_nonce = store.session_nonce

            seen_wire_payloads_run1: list[str] = []
            seen_wire_nonces: list[str] = []

            def fake_llm_run1(sys_p: str, msgs: Sequence[Mapping[str, str]]) -> str:
                joined = sys_p + "\n" + "\n".join(m["content"] for m in msgs)
                seen_wire_payloads_run1.append(joined)
                # Persistent disk nonce MUST NEVER leak to frontier LLM!
                self.assertNotIn(disk_nonce, joined)
                self.assertNotIn("Elena Vance", joined)

                if len(seen_wire_payloads_run1) == 1:
                    return json.dumps({
                        "tool_calls": [{"tool": "find_files", "args": {"workspace": "vault"}}]
                    })
                if len(seen_wire_payloads_run1) == 2:
                    # Extract wire filename from tool result (contains wire_nonce, NOT disk_nonce!).
                    m_path = re.search(r"people/PERSON_([0-9a-f]{12})_\d+\.md", joined)
                    self.assertIsNotNone(m_path, f"Expected wire filename in tool output: {joined}")
                    assert m_path is not None
                    seen_wire_nonces.append(m_path.group(1))
                    wire_relpath = m_path.group(0)
                    return json.dumps({
                        "tool_calls": [
                            {"tool": "read_file", "args": {"workspace": "vault", "path": wire_relpath}}
                        ]
                    })
                if len(seen_wire_payloads_run1) == 3:
                    m_path = re.search(r"people/PERSON_[0-9a-f]{12}_\d+\.md", joined)
                    m_person = re.search(r"<<PERSON_[0-9a-f]{12}_\d+>>", joined)
                    assert m_path is not None and m_person is not None
                    wire_relpath = m_path.group(0)
                    wire_person = m_person.group(0)
                    return json.dumps({
                        "tool_calls": [
                            {
                                "tool": "edit_file",
                                "args": {
                                    "workspace": "vault",
                                    "path": wire_relpath,
                                    "old_text": "Status: draft",
                                    "new_text": f"Status: reviewed by {wire_person}",
                                },
                            }
                        ]
                    })
                m_person = re.search(r"<<PERSON_[0-9a-f]{12}_\d+>>", joined)
                m_org = re.search(r"<<ORG_[0-9a-f]{12}_\d+>>", joined)
                assert m_person is not None and m_org is not None
                return json.dumps({
                    "final_answer": f"Updated profile for {m_person.group(0)} at {m_org.group(0)}."
                })

            agent = MaskedSandboxAgent(
                [SandboxWorkspace("vault", cfg)],
                llm_fn=fake_llm_run1,
                config=SandboxAgentConfig(
                    max_turns=6,
                    allow_edits=True,
                    allow_unsandboxed_fallback=(sys.platform != "darwin"),
                    wire_token_remapping=True,
                ),
                keystore=ks,
                aead_cls=_StubAEAD,
            )
            res1 = agent.run("Please review Elena Vance's profile.")
            self.assertEqual(res1.status, "ok", res1.error)
            self.assertEqual(res1.unrestored_tokens, ())
            self.assertIn("Elena Vance", res1.final_answer)
            self.assertIn("Meridian Grid Systems", res1.final_answer)
            self.assertNotIn(disk_nonce, res1.masked_final_answer)
            self.assertTrue(res1.edited_files)

            # Inspect and apply diff on encrypted mirror — edit MUST restore real text cleanly!
            diff_rep = inspect_mirror_diff(cfg, keystore=ks, aead_cls=_StubAEAD)
            self.assertEqual(len(diff_rep.files), 1)
            self.assertFalse(diff_rep.files[0].has_unresolved_placeholders)
            self.assertIn("Status: reviewed by Elena Vance", diff_rep.files[0].restored_content or "")

            apply_res = apply_mirror_diff(cfg, keystore=ks, aead_cls=_StubAEAD)
            self.assertEqual(apply_res.applied_files, ("people/Elena Vance.md",))
            real_text = (src / "people" / "Elena Vance.md").read_text(encoding="utf-8")
            self.assertIn("Status: reviewed by Elena Vance", real_text)

            # Second independent run on the SAME persistent mirror MUST get a fresh distinct wire_nonce!
            seen_run2_nonces: list[str] = []

            def fake_llm_run2(sys_p: str, msgs: Sequence[Mapping[str, str]]) -> str:
                joined = sys_p + "\n" + "\n".join(m["content"] for m in msgs)
                self.assertNotIn(disk_nonce, joined)
                m_tok = re.search(r"<<PERSON_([0-9a-f]{12})_\d+>>", joined)
                if m_tok:
                    seen_run2_nonces.append(m_tok.group(1))
                return json.dumps({"final_answer": f"Checked {m_tok.group(0) if m_tok else 'note'}."})

            agent2 = MaskedSandboxAgent(
                [SandboxWorkspace("vault", cfg)],
                llm_fn=fake_llm_run2,
                config=SandboxAgentConfig(
                    max_turns=2,
                    allow_unsandboxed_fallback=(sys.platform != "darwin"),
                    wire_token_remapping=True,
                ),
                keystore=ks,
                aead_cls=_StubAEAD,
            )
            res2 = agent2.run("Check Elena Vance status.")
            self.assertEqual(res2.status, "ok", res2.error)
            self.assertEqual(res2.unrestored_tokens, ())
            self.assertIn("Elena Vance", res2.final_answer)
            self.assertTrue(seen_wire_nonces and seen_run2_nonces)
            self.assertNotEqual(seen_wire_nonces[0], seen_run2_nonces[0])

    def test_privacy_mcp_handlers_shared_wire_remapper_and_encrypted_keystore(self) -> None:
        with tempfile.TemporaryDirectory(prefix="apk-wire-mcp-") as td:
            root = Path(td)
            src = root / "vault_src"
            mir = root / "vault_mir"
            st_dir = root / "vault_state"
            src.mkdir()
            (src / "note.md").write_text("Client: Clara Vance at Meridian Grid Systems.\n", encoding="utf-8")

            ks = InMemoryKeyStore()
            cfg = ProjectMirrorConfig(
                project_id="mcp-enc",
                source_root=src,
                mirror_root=mir,
                state_dir=st_dir,
                profile="vault",
            )
            sync_project_mirror(cfg, encrypt_at_rest=True, keystore=ks, aead_cls=_StubAEAD)
            store = ProjectPseudonymStore.load(st_dir, project_id="mcp-enc", keystore=ks, aead_cls=_StubAEAD)

            shared_sess = AirlockSession("mcp-wire-sess", config=AirlockConfig(mode="typed_token"))
            wire_remapper = WireTokenRemapper(
                disk_nonces=[store.session_nonce, shared_sess.vault.session_nonce]
            )
            seen_queries: list[str] = []

            def fake_comms(query: str, top_k: int, scope: str = "work") -> list[dict[str, Any]]:
                seen_queries.append(query)
                return [
                    {
                        "source": "slack",
                        "chat": "work-channel",
                        "sender": "Clara Vance",
                        "text": "Clara Vance confirmed Meridian Grid Systems deployment.",
                    }
                ]

            def fake_subagent(req: SubagentRequest) -> SubagentResult:
                return SubagentResult(
                    summary="Reviewed notes for Clara Vance at Meridian Grid Systems.",
                    status="ok",
                    model_used="neon",
                    role=req.role,
                )

            handlers = PrivacyMcpHandlers(
                settings=ControlCenterSettings(sandbox_allow_subagents=True),
                airlock_session=shared_sess,
                wire_remapper=wire_remapper,
                keystore=ks,
                aead_cls=_StubAEAD,
                workspaces=[SandboxWorkspace("vault", cfg)],
                comms_search_fn=fake_comms,
                spawn_subagent_fn=fake_subagent,
            )

            # 1. search_comms returns wire-remapped tokens (NOT session_nonce or disk_nonce).
            r1 = handlers.call_tool("search_comms", {"query": "deployment", "scope": "work"})
            self.assertTrue(r1.ok, r1.text)
            self.assertNotIn("Clara Vance", r1.text)
            self.assertNotIn(shared_sess.vault.session_nonce, r1.text)
            self.assertNotIn(store.session_nonce, r1.text)
            self.assertIn(wire_remapper.wire_nonce, r1.text)

            m_wire_person = re.search(rf"<<PERSON_{wire_remapper.wire_nonce}_\d+>>", r1.text)
            self.assertIsNotNone(m_wire_person, f"Expected wire PERSON token in {r1.text}")
            assert m_wire_person is not None
            wire_person_tok = m_wire_person.group(0)

            # 2. Agent passes WIRE token back into follow-up search_comms query -> local connector gets real name!
            r2 = handlers.call_tool("search_comms", {"query": f"status for {wire_person_tok}", "scope": "work"})
            self.assertTrue(r2.ok, r2.text)
            self.assertEqual(seen_queries[-1], "status for Clara Vance")
            self.assertIn(wire_person_tok, r2.text)

            # 3. spawn_subagent output is also wire-remapped consistently with the same wire_remapper!
            r3 = handlers.call_tool(
                "spawn_subagent",
                {"role": "researcher", "task": f"Summarize {wire_person_tok}"},
            )
            self.assertTrue(r3.ok, r3.text)
            self.assertNotIn("Clara Vance", r3.text)
            self.assertNotIn(shared_sess.vault.session_nonce, r3.text)
            self.assertIn(wire_person_tok, r3.text)

            # 4. Encrypted workspace store loaded cleanly via keystore.
            loaded_stores = handlers._all_loaded_stores()
            self.assertEqual(len(loaded_stores), 1)
            self.assertTrue(loaded_stores[0].encrypt_at_rest)


if __name__ == "__main__":
    unittest.main()
