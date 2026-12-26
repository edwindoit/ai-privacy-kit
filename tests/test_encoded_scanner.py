"""Comprehensive unit tests for pure-stdlib encoded-secret & encoded-PII scanning."""

from __future__ import annotations

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core import (  # noqa: E402
    EncodedSecretHit,
    format_encoded_secret_fingerprint,
    redact_encoded_secrets,
    scan_encoded_secrets,
)
from gateway.core.airlock import (  # noqa: E402
    AirlockConfig,
    AirlockSecurityError,
    AirlockSession,
    HeuristicEntityDetector,
    format_encoded_span_fingerprint,
)
from gateway.core.telemetry import (  # noqa: E402
    LocalHiddenItem,
    LocalShieldEvent,
    LocalShieldEventLog,
)


def _format_xxd(data: bytes) -> str:
    lines: list[str] = []
    for off in range(0, len(data), 16):
        chunk = data[off : off + 16]
        groups: list[str] = []
        for i in range(0, len(chunk), 2):
            groups.append(chunk[i : i + 2].hex())
        hex_col = " ".join(groups).ljust(39)
        ascii_col = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
        lines.append(f"{off:08x}: {hex_col}  {ascii_col}")
    return "\n".join(lines)


def _format_hexdump_c(data: bytes) -> str:
    lines: list[str] = []
    for off in range(0, len(data), 16):
        chunk = data[off : off + 16]
        left = " ".join(f"{b:02x}" for b in chunk[:8])
        right = " ".join(f"{b:02x}" for b in chunk[8:])
        hex_col = f"{left:<23}  {right:<23}"
        ascii_col = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
        lines.append(f"{off:08x}  {hex_col}  |{ascii_col}|")
    lines.append(f"{len(data):08x}")
    return "\n".join(lines)


def _format_od_x1(data: bytes) -> str:
    lines: list[str] = []
    for off in range(0, len(data), 16):
        chunk = data[off : off + 16]
        cols = "  ".join(f"{b:02x}" for b in chunk)
        lines.append(f"{off:07o}    {cols}")
    lines.append(f"{len(data):07o}")
    return "\n".join(lines)


def _format_od_c(data: bytes) -> str:
    esc = {0: "\\0", 7: "\\a", 8: "\\b", 9: "\\t", 10: "\\n", 11: "\\v", 12: "\\f", 13: "\\r"}
    lines: list[str] = []
    for off in range(0, len(data), 16):
        chunk = data[off : off + 16]
        cells: list[str] = []
        for b in chunk:
            if b == 0x20:
                cells.append("    ")
            elif b in esc:
                cells.append(f"{esc[b]:>4}")
            elif 0x21 <= b <= 0x7E:
                cells.append(f"{chr(b):>4}")
            else:
                cells.append(f" {b:03o}")
        lines.append(f"{off:07o} " + "".join(cells))
    lines.append(f"{len(data):07o}")
    return "\n".join(lines)


def _wrap_lines(text: str, width: int) -> str:
    return "\n".join(text[i : i + width] for i in range(0, len(text), width))


class EncodedSecretScannerTests(unittest.TestCase):
    def setUp(self) -> None:
        # Synthetic provider-prefixed secret literals split across concatenation to stay push-protection safe.
        self.api_key = "sk" + "-proj-" + "SyntheticEncodedSecretKey9876543210"
        self.gh_key = "ghp" + "_" + "SyntheticEncodedTokenA1b2C3d4E5f6G7h8"
        self.pem_key = (
            "-----BEGIN " + "PRIVATE KEY-----\n"
            + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQSynthetic001\n"
            + "-----END " + "PRIVATE KEY-----\n"
        )

    def test_all_encoded_secret_formats_caught_and_permanently_redacted_never_restored(self) -> None:
        b64_api = base64.b64encode(self.api_key.encode("utf-8")).decode("ascii")
        b64url_gh = base64.urlsafe_b64encode(self.gh_key.encode("utf-8")).decode("ascii").rstrip("=")
        wrapped_b64_pem = _wrap_lines(
            base64.b64encode(self.pem_key.encode("utf-8")).decode("ascii"),
            64,
        )
        double_b64 = base64.b64encode(b64_api.encode("ascii")).decode("ascii")
        hex_of_b64 = b64_api.encode("ascii").hex()
        plain_hex = self.api_key.encode("utf-8").hex()
        wrapped_hex = _wrap_lines(plain_hex, 36)
        prefixed_hex = "0x" + plain_hex
        xxd_dump = _format_xxd(self.api_key.encode("utf-8"))
        hexdump_c = _format_hexdump_c(self.api_key.encode("utf-8"))
        od_x1_dump = _format_od_x1(self.api_key.encode("utf-8"))
        od_c_dump = _format_od_c(f"key={self.api_key}\n".encode("utf-8"))
        space_hex_bytes = " ".join(f"{b:02x}" for b in self.api_key.encode("utf-8"))
        ox_hex_array = ", ".join(f"0x{b:02x}" for b in self.api_key.encode("utf-8"))
        dec_byte_list = ", ".join(str(b) for b in self.api_key.encode("utf-8"))

        cases = [
            ("base64_api_key", f"Payload: {b64_api} end", b64_api, 1),
            ("base64url_unpadded_gh", f"Token: {b64url_gh}.", b64url_gh, 1),
            ("wrapped_b64_pem", f"Key block:\n{wrapped_b64_pem}\nDone.", wrapped_b64_pem, 1),
            ("double_base64", f"Nested: {double_b64}", double_b64, 2),
            ("hex_of_base64", f"HexB64: {hex_of_b64}", hex_of_b64, 2),
            ("plain_hex", f"Hex: {plain_hex}", plain_hex, 1),
            ("wrapped_hex", f"Dump:\n{wrapped_hex}\nEnd.", wrapped_hex, 1),
            ("0x_contiguous_hex", f"Raw: {prefixed_hex}", prefixed_hex, 1),
            ("xxd_dump", f"xxd:\n{xxd_dump}\nTail.", xxd_dump, 1),
            ("hexdump_c", f"hexdump:\n{hexdump_c}\nTail.", hexdump_c, 1),
            ("od_x1", f"od -t x1:\n{od_x1_dump}\nTail.", od_x1_dump, 1),
            ("od_c", f"od -c:\n{od_c_dump}\nTail.", od_c_dump, 1),
            ("space_hex_bytes", f"Bytes: {space_hex_bytes}.", space_hex_bytes, 1),
            ("0x_hex_array", f"const buf = [{ox_hex_array}];", ox_hex_array, 1),
            ("decimal_byte_list", f"bytes([{dec_byte_list}])", dec_byte_list, 1),
        ]

        for name, sample, raw_encoded, expected_depth in cases:
            with self.subTest(case=name):
                hits = scan_encoded_secrets(sample)
                self.assertTrue(hits, f"Expected encoded secret hit for {name}")
                self.assertEqual(hits[0].label, "SECRET")
                self.assertTrue(hits[0].is_hard_secret)
                self.assertEqual(hits[0].depth, expected_depth)
                # Wall-2 invariant: decoded plaintext must NEVER appear on hit or repr(hit).
                hit_repr = repr(hits[0]) + " " + hits[0].fingerprint
                self.assertNotIn(self.api_key, hit_repr)
                self.assertNotIn(self.gh_key, hit_repr)
                self.assertNotIn("PRIVATE KEY", hit_repr)
                self.assertTrue(hits[0].fingerprint.startswith("encoded_secret:"))

                # AirlockSession must permanently redact with [SECRET_REDACTED] and NEVER restore!
                session = AirlockSession(f"sess-enc-{name}")
                res = session.mask(sample)
                self.assertIn("[SECRET_REDACTED]", res.masked_text)
                self.assertNotIn(raw_encoded, res.masked_text)
                self.assertNotIn(self.api_key, res.masked_text)
                self.assertNotIn(self.gh_key, res.masked_text)
                self.assertEqual(res.permanent_counts.get("SECRET", 0), 1)
                self.assertEqual(session.vault.size, 0, f"Hard-Floor encoded secret must never be vaulted ({name})")
                restored = session.rehydrate(res.masked_text)
                self.assertIn("[SECRET_REDACTED]", restored)
                self.assertNotIn(raw_encoded, restored)
                self.assertNotIn(self.api_key, restored)

                # Independent outbound leak guard blocks raw encoded payload fail-closed.
                with self.assertRaises(AirlockSecurityError) as err_ctx:
                    session.verify_no_outbound_leaks(sample)
                self.assertNotIn(self.api_key, str(err_ctx.exception))
                self.assertNotIn(self.gh_key, str(err_ctx.exception))

    def test_depth_cap_stops_at_depth_2(self) -> None:
        b1 = base64.b64encode(self.api_key.encode("utf-8")).decode("ascii")
        b2 = base64.b64encode(b1.encode("ascii")).decode("ascii")
        b3 = base64.b64encode(b2.encode("ascii")).decode("ascii")
        self.assertEqual(len(scan_encoded_secrets(b2, max_depth=2)), 1)
        self.assertEqual(scan_encoded_secrets(b3, max_depth=2), [])

    def test_encoded_hard_floor_iban_bsn_ssn_card_and_labeled_secret(self) -> None:
        payloads = [
            "NL91ABNA0417164300",
            "BSN: 111222333",
            "SSN 123-45-6789",
            "Card 4111 1111 1111 1111",
            "client_secret=SuperSensitiveToken998877",
        ]
        for secret in payloads:
            b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii")
            with self.subTest(secret=secret):
                hits = scan_encoded_secrets(f"encoded={b64}")
                self.assertEqual(len(hits), 1)
                self.assertEqual(hits[0].label, "SECRET")
                self.assertTrue(hits[0].is_hard_secret)
                red = redact_encoded_secrets(f"encoded={b64}")
                self.assertEqual(red, "encoded=[SECRET_REDACTED]")

    def test_base64_of_already_vaulted_and_seeded_person_or_org_is_caught_and_masked(self) -> None:
        # 1. Multi-turn: vault person in turn 1, then smuggle base64(person) in turn 2.
        session = AirlockSession("sess-vaulted-b64")
        t1 = session.mask("Patient: Clara Vance visited yesterday.")
        self.assertNotIn("Clara Vance", t1.masked_text)
        self.assertIn("Clara Vance", session.vault.real_to_mask)

        b64_name = base64.b64encode(b"Clara Vance").decode("ascii")
        b64_sentence = base64.b64encode(b"Follow-up note for clara vance in archive").decode("ascii")
        t2 = session.mask(f"Ref A: {b64_name} and Ref B: {b64_sentence}")
        self.assertNotIn(b64_name, t2.masked_text)
        self.assertNotIn(b64_sentence, t2.masked_text)
        self.assertNotIn("Clara Vance", t2.masked_text)

        # Outbound leak guard must fail closed if raw base64(vaulted_name) is passed directly.
        with self.assertRaises(AirlockSecurityError) as ctx:
            session.verify_no_outbound_leaks(f"Unmasked ref {b64_name}")
        self.assertNotIn("Clara Vance", str(ctx.exception))

        # 2. Seeded extra_known_names / extra_known_orgs (len >= 6) are caught even on turn 1.
        cfg = AirlockConfig(
            extra_known_names=("Nora Lindqvist",),
            extra_known_orgs=("Helios Robotics",),
        )
        sess_seed = AirlockSession("sess-seeded-b64", config=cfg)
        b64_org = base64.b64encode(b"Helios Robotics").decode("ascii")
        res_seed = sess_seed.mask(f"Vendor blob: {b64_org}")
        self.assertNotIn(b64_org, res_seed.masked_text)

        # Short (<6 char) or non-word-boundary matches must NOT false-positive.
        b64_embedded = base64.b64encode(b"prefixClaraVancesuffix").decode("ascii")
        self.assertEqual(
            scan_encoded_secrets(b64_embedded, known_pii_values={"Clara Vance": "PERSON"}),
            [],
        )

    def test_benign_non_secret_false_positive_guards(self) -> None:
        git_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        git_sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        sample_uuid = "550e8400-e29b-41d4-a716-446655440000"
        b64_hello = base64.b64encode(b"hello world").decode("ascii")
        b64_benign_long = base64.b64encode(
            b"hello world from a completely benign synthetic document"
        ).decode("ascii")
        # Non-printable binary / PNG header + random binary payload.
        png_bytes = (
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10"
            b"\x08\x06\x00\x00\x00\x1f\xf3\xffa\x00\x00\x00\x19IDATx\x9cc\xf8\xcf\xc0"
            b"\x80\x07\x8c\x18\xfe\x83\x01\x00\x9d\xf5\x03\x02\xab\xcd\xef\x99\x00\x00IEND\xaeB`\x82"
        )
        b64_png = base64.b64encode(png_bytes).decode("ascii")
        hex_png = png_bytes.hex()
        benign_xxd = _format_xxd(b"hello world harmless test payload")
        benign_dec = ", ".join(str(b) for b in b"hello world harmless")

        benign_text = (
            f"Commit SHA-256: {git_sha256}\n"
            f"Commit SHA-1: {git_sha1}\n"
            f"Request UUID: {sample_uuid}\n"
            f"Greeting b64: {b64_hello}\n"
            f"Doc b64: {b64_benign_long}\n"
            f"PNG b64: {b64_png}\n"
            f"PNG hex: {hex_png}\n"
            f"Benign xxd:\n{benign_xxd}\n"
            f"Benign dec: [{benign_dec}]\n"
        )

        self.assertEqual(scan_encoded_secrets(benign_text), [])
        self.assertEqual(redact_encoded_secrets(benign_text), benign_text)

        session = AirlockSession("sess-benign-fp")
        res = session.mask(benign_text)
        self.assertNotIn("[SECRET_REDACTED]", res.masked_text)
        for token in (git_sha256, git_sha1, sample_uuid, b64_hello, b64_benign_long, b64_png, hex_png):
            self.assertIn(token, res.masked_text)

    def test_wall2_no_honeypot_local_shield_event_log_metadata_only(self) -> None:
        b64_secret = base64.b64encode(self.api_key.encode("utf-8")).decode("ascii")
        session = AirlockSession("sess-wall2")
        res = session.mask(f"Leak attempt: {b64_secret}")
        self.assertEqual(len(res.spans), 1)
        fp = format_encoded_span_fingerprint(res.spans[0])
        self.assertEqual(fp, f"encoded_secret:base64(len={len(b64_secret)})")
        self.assertEqual(
            format_encoded_secret_fingerprint("base64", len(b64_secret)),
            fp,
        )

        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "shield.json"
            log = LocalShieldEventLog(max_events=10, path=log_path)
            log.record(
                LocalShieldEvent(
                    product="connector",
                    summary="Blocked encoded secret before cloud send",
                    model="frontier-airlock",
                    bytes_outbound=64,
                    hidden_items=(
                        LocalHiddenItem(
                            label="ENCODED_SECRET",
                            original=fp or "",
                            placeholder="[SECRET_REDACTED]",
                            action="stripped",
                            is_fingerprint=True,
                        ),
                    ),
                )
            )
            disk_raw = log_path.read_text(encoding="utf-8")
            snap_raw = json.dumps(log.snapshot())
            for blob in (disk_raw, snap_raw):
                self.assertIn(f"encoded_secret:base64(len={len(b64_secret)})", blob)
                self.assertNotIn(self.api_key, blob)
                self.assertNotIn(b64_secret, blob)

    def test_enable_encoded_scanner_toggle_and_budget_caps(self) -> None:
        b64_api = base64.b64encode(self.api_key.encode("utf-8")).decode("ascii")
        cfg_off = AirlockConfig(enable_encoded_scanner=False)
        sess_off = AirlockSession("sess-enc-off", config=cfg_off)
        res_off = sess_off.mask(f"Encoded: {b64_api}")
        self.assertIn(b64_api, res_off.masked_text)

        # HeuristicEntityDetector direct standalone call also catches encoded secrets by default.
        det_spans = HeuristicEntityDetector().detect(f"Encoded: {b64_api}")
        self.assertTrue(any(sp.source == "encoded_scanner:base64" and sp.label == "SECRET" for sp in det_spans))

        # Tight candidate & byte caps never crash and stay strictly bounded.
        many_blocks = " ".join(
            base64.b64encode(f"benign payload number {i:04d} harmless".encode("utf-8")).decode("ascii")
            for i in range(60)
        )
        hits = scan_encoded_secrets(
            many_blocks + " " + b64_api,
            max_candidate_blocks=10,
            max_block_decoded_bytes=1024,
            max_total_decoded_bytes=2048,
        )
        self.assertIsInstance(hits, list)

        with self.assertRaises(ValueError):
            scan_encoded_secrets(b64_api, max_depth=3)
        with self.assertRaises(ValueError):
            AirlockConfig(enable_encoded_scanner="yes")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
