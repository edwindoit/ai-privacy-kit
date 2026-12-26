"""Unit tests for irreversible secret/PII fingerprinting in `LocalShieldEventLog` (`telemetry.py`)."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core import (  # noqa: E402
    ModelVerificationResult,
    verify_local_model_file,
)
from gateway.core.telemetry import (  # noqa: E402
    LOCAL_SHIELD_SCHEMA_VERSION,
    LocalHiddenItem,
    LocalShieldEvent,
    LocalShieldEventLog,
    SENSITIVE_FINGERPRINT_LABELS,
    TelemetrySecurityError,
    mask_sensitive_fingerprint,
)


class SensitiveFingerprintTelemetryTests(unittest.TestCase):
    def test_mask_sensitive_fingerprint_formats_and_idempotency(self) -> None:
        self.assertEqual(
            SENSITIVE_FINGERPRINT_LABELS,
            frozenset({
                "SECRET",
                "ENCODED_SECRET",
                "IBAN",
                "NATIONAL_ID",
                "CARD",
                "API_KEY",
                "PASSWORD",
                "TOKEN",
                "SSN",
                "BSN",
                "CREDIT_CARD",
            }),
        )

        # ENCODED_SECRET preserves Wall-2 metadata fingerprints and strips raw payloads completely.
        self.assertEqual(
            mask_sensitive_fingerprint("ENCODED_SECRET", "encoded_secret:base64(len=64)"),
            "encoded_secret:base64(len=64)",
        )
        self.assertEqual(
            mask_sensitive_fingerprint("SECRET", "encoded_secret:base64(len=64)"),
            "encoded_secret:base64(len=64)",
        )
        raw_enc_fp = mask_sensitive_fingerprint("ENCODED_SECRET", "c2stcHJvai0xMjM0NTY3ODkwYWJj")
        self.assertEqual(raw_enc_fp, "encoded_secret:unknown(len=28)")
        self.assertNotIn("c2st", raw_enc_fp)
        self.assertNotIn("YWJj", raw_enc_fp)

        # SECRET / API_KEY / TOKEN / PASSWORD (>=12 chars vs <12 chars)
        sk_val = "sk" + "-proj-syntheticKey123456789f2a"
        fp_sk = mask_sensitive_fingerprint("SECRET", sk_val)
        self.assertEqual(fp_sk, "sk-...9f2a")
        self.assertEqual(mask_sensitive_fingerprint("SECRET", fp_sk), fp_sk)  # idempotent!

        gh_val = "ghp" + "_SyntheticTokenValue123456789a1b2"
        fp_gh = mask_sensitive_fingerprint("API_KEY", gh_val)
        self.assertEqual(fp_gh, "••••...a1b2")
        self.assertEqual(mask_sensitive_fingerprint("API_KEY", fp_gh), fp_gh)

        pw_val = "sk-NotProviderPassword9876"
        fp_pw = mask_sensitive_fingerprint("PASSWORD", pw_val)
        self.assertEqual(fp_pw, "••••...9876")
        self.assertEqual(mask_sensitive_fingerprint("PASSWORD", fp_pw), fp_pw)

        self.assertEqual(mask_sensitive_fingerprint("SECRET", "short12345"), "••••••")
        self.assertEqual(mask_sensitive_fingerprint("TOKEN", "sk-12345678"), "••••••")
        self.assertEqual(mask_sensitive_fingerprint("PASSWORD", "p@ss!"), "••••••")

        # IBAN (>=10 cleaned vs <10)
        fp_iban = mask_sensitive_fingerprint("IBAN", "NL91 ABNA 0417 1643 00")
        self.assertEqual(fp_iban, "NL91••••4300")
        self.assertEqual(mask_sensitive_fingerprint("IBAN", fp_iban), fp_iban)
        self.assertEqual(mask_sensitive_fingerprint("IBAN", "NL91ABNA"), "••••••")

        # NATIONAL_ID / SSN / BSN (>=8 cleaned vs <8)
        fp_bsn = mask_sensitive_fingerprint("BSN", "111222333")
        self.assertEqual(fp_bsn, "•••••2333")
        self.assertEqual(mask_sensitive_fingerprint("BSN", fp_bsn), fp_bsn)

        fp_ssn = mask_sensitive_fingerprint("SSN", "123-45-6789")
        self.assertEqual(fp_ssn, "•••••6789")
        self.assertEqual(mask_sensitive_fingerprint("NATIONAL_ID", fp_ssn), fp_ssn)
        self.assertEqual(mask_sensitive_fingerprint("NATIONAL_ID", "1234567"), "••••••")

        # CARD / CREDIT_CARD (>=12 digits vs <12)
        fp_card = mask_sensitive_fingerprint("CARD", "4111 1111 1111 4242")
        self.assertEqual(fp_card, "•••• 4242")
        self.assertEqual(mask_sensitive_fingerprint("CREDIT_CARD", fp_card), fp_card)
        self.assertEqual(mask_sensitive_fingerprint("CARD", "4111-1111"), "••••••")

        # Non-sensitive labels stay unchanged
        self.assertEqual(mask_sensitive_fingerprint("PERSON", "Clara Vance"), "Clara Vance")

    def test_shield_event_log_never_persists_or_returns_raw_secrets_ibans_bsns_or_cards(self) -> None:
        raw_sk = "sk" + "-proj-NeverPersistRawSecret9988779f2a"
        raw_iban = "NL91ABNA0417164300"
        raw_bsn = "111222333"
        raw_ssn = "123-45-6789"
        raw_card = "4111 1111 1111 4242"
        raw_short_pw = "tinyPw9!"

        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "shield_events.jsonl"
            log = LocalShieldEventLog(max_events=20, path=log_path)
            recorded = log.record(
                LocalShieldEvent(
                    product="sandbox",
                    summary="Protected sensitive items locally",
                    model="frontier-airlock",
                    bytes_outbound=256,
                    hidden_items=(
                        LocalHiddenItem("SECRET", raw_sk, "[SECRET_REDACTED]", "stripped"),
                        LocalHiddenItem("IBAN", raw_iban, "[IBAN_REDACTED]", "stripped"),
                        LocalHiddenItem("BSN", raw_bsn, "[NATIONAL_ID_REDACTED]", "stripped"),
                        LocalHiddenItem("SSN", raw_ssn, "[NATIONAL_ID_REDACTED]", "stripped"),
                        LocalHiddenItem("CARD", raw_card, "[CARD_REDACTED]", "stripped"),
                        LocalHiddenItem("PASSWORD", raw_short_pw, "[SECRET_REDACTED]", "stripped"),
                        LocalHiddenItem("PERSON", "Clara Vance", "<<PERSON_1>>", "masked"),
                    ),
                )
            )

            disk_raw = log_path.read_text(encoding="utf-8")
            api_raw = json.dumps({"recorded": recorded, "snapshot": log.snapshot()})
            for forbidden in (raw_sk, raw_iban, raw_bsn, raw_ssn, raw_card, "4111 1111", raw_short_pw):
                self.assertNotIn(forbidden, disk_raw, f"Raw secret {forbidden!r} leaked onto disk!")
                self.assertNotIn(forbidden, api_raw, f"Raw secret {forbidden!r} leaked in API dict!")

            # Reload from disk and verify fingerprints remain intact and idempotent.
            reloaded = LocalShieldEventLog(max_events=20, path=log_path)
            items_by_label = {it["label"]: it for it in reloaded.snapshot()[0]["hidden_items"]}
            self.assertEqual(items_by_label["SECRET"]["original"], "sk-...9f2a")
            self.assertTrue(items_by_label["SECRET"]["is_fingerprint"])
            self.assertEqual(items_by_label["IBAN"]["original"], "NL91••••4300")
            self.assertTrue(items_by_label["IBAN"]["is_fingerprint"])
            self.assertEqual(items_by_label["BSN"]["original"], "•••••2333")
            self.assertEqual(items_by_label["SSN"]["original"], "•••••6789")
            self.assertEqual(items_by_label["CARD"]["original"], "•••• 4242")
            self.assertEqual(items_by_label["PASSWORD"]["original"], "••••••")
            self.assertEqual(items_by_label["PERSON"]["original"], "Clara Vance")
            self.assertFalse(items_by_label["PERSON"]["is_fingerprint"])

    def test_legacy_unsanitized_json_and_jsonl_files_are_fingerprinted_on_load(self) -> None:
        raw_sk = "sk" + "-proj-LegacyDiskHoneypotSecret12349f2a"
        raw_iban = "NL91ABNA0417164300"
        raw_card = "4539-1488-0343-6467"

        with tempfile.TemporaryDirectory() as td:
            # 1. Legacy JSON wrapper containing raw unsanitized secrets
            legacy_json = Path(td) / "legacy.json"
            legacy_json.write_text(
                json.dumps({
                    "schema_version": LOCAL_SHIELD_SCHEMA_VERSION,
                    "local_only": True,
                    "max_events": 10,
                    "events": [
                        {
                            "event_id": "sh_legacy_1",
                            "timestamp": "2026-12-01T10:00:00Z",
                            "product": "sandbox",
                            "summary": "Legacy event",
                            "hidden_items": [
                                {"label": "SECRET", "original": raw_sk, "placeholder": "[SECRET_REDACTED]", "action": "stripped"},
                                {"label": "IBAN", "original": raw_iban, "placeholder": "[IBAN_REDACTED]", "action": "stripped"},
                            ],
                        }
                    ],
                }),
                encoding="utf-8",
            )
            log_json = LocalShieldEventLog(max_events=10, path=legacy_json)
            snap_json = log_json.snapshot()
            snap_json_str = json.dumps(snap_json)
            self.assertNotIn(raw_sk, snap_json_str)
            self.assertNotIn(raw_iban, snap_json_str)
            self.assertEqual(snap_json[0]["hidden_items"][0]["original"], "sk-...9f2a")
            self.assertEqual(snap_json[0]["hidden_items"][1]["original"], "NL91••••4300")
            self.assertTrue(snap_json[0]["hidden_items"][0]["is_fingerprint"])

            # 2. Legacy multi-line JSONL file containing raw unsanitized secrets
            legacy_jsonl = Path(td) / "legacy.jsonl"
            line1 = json.dumps({
                "event_id": "sh_jsonl_1",
                "timestamp": "2026-12-01T10:00:00Z",
                "product": "connector",
                "summary": "Legacy jsonl 1",
                "hidden_items": [
                    {"label": "CARD", "original": raw_card, "placeholder": "[CARD_REDACTED]", "action": "stripped"},
                ],
            })
            line2 = json.dumps({
                "event_id": "sh_jsonl_2",
                "timestamp": "2026-12-01T10:01:00Z",
                "product": "ops",
                "summary": "Legacy jsonl 2",
                "hidden_items": [
                    {"label": "SECRET", "original": raw_sk, "placeholder": "[SECRET_REDACTED]", "action": "stripped"},
                ],
            })
            legacy_jsonl.write_text(f"{line1}\n{line2}\n", encoding="utf-8")
            log_jsonl = LocalShieldEventLog(max_events=10, path=legacy_jsonl)
            snap_jsonl = log_jsonl.snapshot()
            self.assertEqual(len(snap_jsonl), 2)
            snap_jsonl_str = json.dumps(snap_jsonl)
            self.assertNotIn(raw_sk, snap_jsonl_str)
            self.assertNotIn(raw_card, snap_jsonl_str)
            self.assertEqual(snap_jsonl[0]["hidden_items"][0]["original"], "sk-...9f2a")
            self.assertEqual(snap_jsonl[1]["hidden_items"][0]["original"], "•••• 6467")

            # P2-2: Legacy raw secrets MUST be purged from disk immediately upon constructing
            # LocalShieldEventLog(path), without waiting for a future record() call!
            legacy_json_disk = legacy_json.read_text(encoding="utf-8")
            self.assertNotIn(raw_sk, legacy_json_disk)
            self.assertNotIn(raw_iban, legacy_json_disk)
            self.assertIn("sk-...9f2a", legacy_json_disk)
            self.assertIn("NL91••••4300", legacy_json_disk)

            legacy_jsonl_disk = legacy_jsonl.read_text(encoding="utf-8")
            self.assertNotIn(raw_sk, legacy_jsonl_disk)
            self.assertNotIn(raw_card, legacy_jsonl_disk)
            self.assertIn("sk-...9f2a", legacy_jsonl_disk)
            self.assertIn("•••• 6467", legacy_jsonl_disk)

    def test_sanitize_audit_text_scrubs_slack_webhook_via_shared_secret_helper(self) -> None:
        from gateway.core.telemetry import sanitize_audit_text

        synth_slack = (
            "https://hooks.slack.com/services/"
            + "T00000099/B00000088/SynthAuditWebhook123456"
        )
        scrubbed = sanitize_audit_text(f"Posted alert to {synth_slack}")
        self.assertNotIn("SynthAuditWebhook123456", scrubbed)
        self.assertNotIn(synth_slack, scrubbed)
        self.assertIn("[SECRET_REDACTED]", scrubbed)


class VerifyLocalModelFileTests(unittest.TestCase):
    """Tests for pure-stdlib pinned SHA-256 & exact-size local model verifier."""

    def test_valid_model_file_passes_including_multichunk_and_uppercase_hash(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            model_path = Path(td) / "weights.onnx"
            payload = (b"synthetic-model-chunk-" * 5000) + b"end"  # > 64 KiB
            model_path.write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()

            res = verify_local_model_file(
                model_path,
                expected_sha256=digest.upper(),
                expected_size_bytes=len(payload),
            )
            self.assertIsInstance(res, ModelVerificationResult)
            self.assertTrue(res.verified)
            self.assertEqual(res.sha256, digest)
            self.assertEqual(res.size_bytes, len(payload))
            self.assertEqual(res.to_dict()["sha256"], digest)

            # Without expected_size_bytes still verifies SHA-256 cleanly.
            res_nosize = verify_local_model_file(model_path, expected_sha256=digest)
            self.assertTrue(res_nosize.verified)
            self.assertEqual(res_nosize.size_bytes, len(payload))

    def test_fails_closed_on_wrong_hash_wrong_size_symlinks_dir_fifo_and_bad_args(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            secret_marker = "SYNTHETIC_WEIGHT_CONTENT_NEVER_ECHO"
            payload = secret_marker.encode("utf-8")
            model_path = root / "model.bin"
            model_path.write_bytes(payload)
            good_hash = hashlib.sha256(payload).hexdigest()
            wrong_hash = "0" * 64

            # Wrong SHA-256 -> TelemetrySecurityError, never echoes file content.
            with self.assertRaises(TelemetrySecurityError) as ctx_hash:
                verify_local_model_file(model_path, expected_sha256=wrong_hash, expected_size_bytes=len(payload))
            self.assertNotIn(secret_marker, str(ctx_hash.exception))

            # Wrong size -> TelemetrySecurityError before hashing, never echoes file content.
            with self.assertRaises(TelemetrySecurityError) as ctx_size:
                verify_local_model_file(model_path, expected_sha256=good_hash, expected_size_bytes=len(payload) + 1)
            self.assertNotIn(secret_marker, str(ctx_size.exception))

            # Symlink target file -> TelemetrySecurityError.
            file_link = root / "link.bin"
            file_link.symlink_to(model_path)
            with self.assertRaises(TelemetrySecurityError):
                verify_local_model_file(file_link, expected_sha256=good_hash)

            # Symlink parent directory -> TelemetrySecurityError.
            real_sub = root / "real_dir"
            real_sub.mkdir()
            (real_sub / "sub.bin").write_bytes(payload)
            dir_link = root / "link_dir"
            dir_link.symlink_to(real_sub)
            with self.assertRaises(TelemetrySecurityError):
                verify_local_model_file(dir_link / "sub.bin", expected_sha256=good_hash)

            # Directory instead of regular file -> TelemetrySecurityError.
            with self.assertRaises(TelemetrySecurityError):
                verify_local_model_file(real_sub, expected_sha256=good_hash)

            # Trailing directory separator on str path (POSIX ENOTDIR) -> TelemetrySecurityError.
            with self.assertRaises(TelemetrySecurityError):
                verify_local_model_file(f"{model_path}/", expected_sha256=good_hash)
            with self.assertRaises(TelemetrySecurityError):
                verify_local_model_file(f"{model_path}\\", expected_sha256=good_hash)

            # Missing file -> TelemetrySecurityError.
            with self.assertRaises(TelemetrySecurityError):
                verify_local_model_file(root / "missing.bin", expected_sha256=good_hash)

            # Named pipe (FIFO) -> TelemetrySecurityError without blocking.
            if hasattr(os, "mkfifo"):
                fifo_path = root / "pipe.bin"
                os.mkfifo(fifo_path)
                with self.assertRaises(TelemetrySecurityError):
                    verify_local_model_file(fifo_path, expected_sha256=good_hash)

            # Strict parameter validation.
            for bad_hash in ("", "abc", "g" * 64, "0" * 63, "0" * 65, f" {good_hash}"):
                with self.assertRaises(ValueError):
                    verify_local_model_file(model_path, expected_sha256=bad_hash)
            for bad_size in (-1, True, False, "10"):
                with self.assertRaises(ValueError):
                    verify_local_model_file(
                        model_path,
                        expected_sha256=good_hash,
                        expected_size_bytes=bad_size,  # type: ignore[arg-type]
                    )


class AtomicWriteNofollowTests(unittest.TestCase):
    """Tests for `atomic_write_nofollow` dir_mode sanitization and BaseException cleanup."""

    def test_dir_mode_is_sanitized_and_temp_file_cleaned_on_base_exception(self) -> None:
        import stat
        from unittest import mock

        from gateway.core.telemetry import atomic_write_nofollow

        with tempfile.TemporaryDirectory() as td:
            sub = Path(td) / "strict_dir"
            target = sub / "state.json"
            atomic_write_nofollow(target, b"{}", file_mode=0o600, dir_mode=0o4777)
            dir_perm = stat.S_IMODE(os.stat(sub).st_mode)
            self.assertEqual(dir_perm & 0o7022, 0, f"Unsafe dir bits survived: {oct(dir_perm)}")
            self.assertEqual(dir_perm, 0o755)

            # BaseException (e.g. KeyboardInterrupt) during os.replace/os.rename must unlink temp file.
            target2 = sub / "state2.json"
            with (
                mock.patch("gateway.core.telemetry.os.replace", side_effect=KeyboardInterrupt("abort")),
                mock.patch("gateway.core.telemetry.os.rename", side_effect=KeyboardInterrupt("abort")),
            ):
                with self.assertRaises(KeyboardInterrupt):
                    atomic_write_nofollow(target2, b"payload")
            leftover = [p.name for p in sub.iterdir() if p.name.startswith(".tmp.")]
            self.assertEqual(leftover, [], f"Temp files leaked after KeyboardInterrupt: {leftover}")


if __name__ == "__main__":
    unittest.main()
