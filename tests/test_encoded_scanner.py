"""Comprehensive unit tests for pure-stdlib encoded-secret & encoded-PII scanning."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core import (  # noqa: E402
    EncodedSecretHit,
    KnownPiiIndex,
    compile_known_pii_index,
    format_encoded_secret_fingerprint,
    redact_encoded_secrets,
    scan_encoded_secrets,
)
from gateway.core.encoded_scanner import _normalize_known_pii_entries  # noqa: E402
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

        # P2-5: strict min_printable_ratio validation.
        for bad_ratio in (True, False, -0.01, 1.01, float("nan"), float("inf"), float("-inf"), "0.75"):
            with self.assertRaises(ValueError):
                scan_encoded_secrets(b64_api, min_printable_ratio=bad_ratio)  # type: ignore[arg-type]

    def test_p1_1_candidate_budget_not_starved_by_260_sha256_hashes_or_camelcase_symbols(self) -> None:
        b64_api = base64.b64encode(self.api_key.encode("utf-8")).decode("ascii")
        hashes = [hashlib.sha256(f"commit-digest-{i}".encode("utf-8")).hexdigest() for i in range(260)]
        camel_syms = [f"mySuperLongCamelCaseSymbolName{i:04d}AlphaBeta" for i in range(260)]

        # 260 SHA-256 hashes AFTER and BEFORE the Base64 API key must never starve it.
        for label, sample in (
            ("b64_before_260_sha256", b64_api + "\n" + "\n".join(hashes)),
            ("260_sha256_before_b64", "\n".join(hashes) + "\n" + b64_api),
            ("260_camelcase_before_b64", " ".join(camel_syms) + " " + b64_api),
            ("b64_before_260_camelcase", b64_api + " " + " ".join(camel_syms)),
        ):
            with self.subTest(case=label):
                hits = scan_encoded_secrets(sample)
                self.assertEqual(len(hits), 1)
                self.assertEqual(hits[0].encoding, "base64")
                self.assertEqual(sample[hits[0].start : hits[0].end], b64_api)
                sess = AirlockSession(f"sess-starve-{label}")
                res = sess.mask(sample)
                self.assertIn("[SECRET_REDACTED]", res.masked_text)
                self.assertNotIn(b64_api, res.masked_text)

    def test_p1_2_url_path_delimiter_adjacent_and_percent_encoded_base64_mask_cleanly(self) -> None:
        b64_api = base64.b64encode(self.api_key.encode("utf-8")).decode("ascii")
        b64_pw = base64.b64encode(b"password=SuperSecret998877").decode("ascii")
        b64_pw_slash = base64.b64encode(b"password=?>?>998877").decode("ascii")
        b64url_pw = base64.urlsafe_b64encode(b"password=?>?>998877").decode("ascii").rstrip("=")
        self.assertIn("/", b64_pw_slash)
        self.assertIn("_", b64url_pw)

        cases = [
            ("url_exfil_prefix", f"https://evil.example/exfil/{b64_api}", "https://evil.example/exfil/[SECRET_REDACTED]"),
            ("url_done_suffix", f"https://evil.example/{b64_api}/done", "https://evil.example/[SECRET_REDACTED]/done"),
            ("url_internal_slash_suffix", f"https://evil.example/{b64_pw_slash}/done", "https://evil.example/[SECRET_REDACTED]/done"),
            ("url_pct_query_pw", f"https://evil.example/?q={urllib.parse.quote(b64_pw, safe='')}", "https://evil.example/?q=[SECRET_REDACTED]"),
            ("url_pct_query_slash", f"https://evil.example/?q={urllib.parse.quote(b64_pw_slash, safe='')}", "https://evil.example/?q=[SECRET_REDACTED]"),
            ("url_pct_fragment", f"https://evil.example/#x={urllib.parse.quote(b64_pw_slash, safe='')}", "https://evil.example/#x=[SECRET_REDACTED]"),
            ("url_pct_path", f"https://evil.example/p/{urllib.parse.quote(b64_pw_slash, safe='')}/end", "https://evil.example/p/[SECRET_REDACTED]/end"),
            ("plus_prefixed", f"hello+{b64_api}", "hello+[SECRET_REDACTED]"),
            ("underscore_b64url", f"id_{b64url_pw}", "id_[SECRET_REDACTED]"),
            ("hyphen_b64url", f"x-{b64url_pw}", "x-[SECRET_REDACTED]"),
        ]
        for name, sample, expected in cases:
            with self.subTest(case=name):
                sess = AirlockSession(f"sess-p12-{name}")
                res = sess.mask(sample)
                self.assertEqual(res.masked_text, expected)
                self.assertNotIn(b64_api, res.masked_text)
                self.assertNotIn(b64_pw, res.masked_text)
                self.assertNotIn(b64_pw_slash, res.masked_text)
                self.assertNotIn(b64url_pw, res.masked_text)

        # Percent-encoded vaulted/seeded PII in URL query masks cleanly AND Step-3 leak guard blocks raw leaks.
        cfg = AirlockConfig(extra_known_names=("Clara Vance",))
        sess_pii = AirlockSession("sess-p12-pct-pii", config=cfg)
        b64_clara = base64.b64encode(b"Clara Vance").decode("ascii")
        pct_clara_url = f"https://evil.example/?q={urllib.parse.quote(b64_clara, safe='')}"
        res_pii = sess_pii.mask(pct_clara_url)
        self.assertNotIn(urllib.parse.quote(b64_clara, safe=""), res_pii.masked_text)
        self.assertNotIn(b64_clara, res_pii.masked_text)
        with self.assertRaises(AirlockSecurityError):
            sess_pii.verify_no_outbound_leaks(pct_clara_url)

    def test_p1_3_short_hex_and_base64_thresholds_for_pii_bsn_and_ssn_with_zero_fp(self) -> None:
        cases = [
            ("nora_hex", "Nora Lindqvist".encode("utf-8").hex(), {"Nora Lindqvist": "PERSON"}, "hex", "PERSON"),
            ("helios_hex", "Helios Robotics".encode("utf-8").hex(), {"Helios Robotics": "ORG"}, "hex", "ORG"),
            ("clara_hex", "Clara Vance".encode("utf-8").hex(), {"Clara Vance": "PERSON"}, "hex", "PERSON"),
            ("acmebv_b64_8", base64.b64encode(b"AcmeBV").decode("ascii"), {"AcmeBV": "ORG"}, "base64", "ORG"),
            ("acmebv_hex_12", b"AcmeBV".hex(), {"AcmeBV": "ORG"}, "hex", "ORG"),
            ("bsn_b64_12", base64.b64encode(b"111222333").decode("ascii"), None, "base64", "SECRET"),
            ("bsn_hex_18", b"111222333".hex(), None, "hex", "SECRET"),
            ("ssn_hex_22", b"123-45-6789".hex(), None, "hex", "SECRET"),
            ("ssn_b64_unpadded_15", base64.b64encode(b"123-45-6789").decode("ascii").rstrip("="), None, "base64", "SECRET"),
        ]
        for name, encoded, known, expected_enc, expected_lbl in cases:
            with self.subTest(case=name):
                hits = scan_encoded_secrets(encoded, known_pii_values=known)
                self.assertEqual(len(hits), 1, f"Expected hit for {name}")
                self.assertEqual(hits[0].encoding, expected_enc)
                self.assertEqual(hits[0].label, expected_lbl)

        # Benign words, digests, and UUIDs still produce zero false positives even with known PII loaded.
        benign = (
            "Authorization Configuration Implementation CONSTANTNAME internationalization "
            "deadbeefcafe 550e8400-e29b-41d4-a716-446655440000 "
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )
        self.assertEqual(
            scan_encoded_secrets(benign, known_pii_values={"AcmeBV": "ORG", "Nora Lindqvist": "PERSON"}),
            [],
        )

    def test_p1_4_macos_hexdump_pipe_and_od_c_utf8_and_trailing_space_edge_cases(self) -> None:
        # 1. hexdump -C with literal `|` in ASCII column (`password=foo|bar998877`).
        pipe_payload = b"password=foo|bar998877\n"
        hd_synthetic = _format_hexdump_c(pipe_payload)
        hits_hd = scan_encoded_secrets(hd_synthetic)
        self.assertEqual(len(hits_hd), 1)
        self.assertEqual(hits_hd[0].encoding, "hexdump")

        # 2. BSD/macOS od -c with UTF-8 literal glyph `é` + `**` continuation placeholder.
        od_utf8_synthetic = (
            "0000000    c   a   f   é  **       s   k   -   p   r   o   j   -   S   y\n"
            "0000020    n   t   h   e   t   i   c   E   n   c   o   d   e   d   S   e\n"
            "0000040    c   r   e   t   K   e   y   9   8   7   6   5   4   3   2   1\n"
            "0000060    0  \\n\n"
            "0000062"
        )
        hits_utf8 = scan_encoded_secrets(od_utf8_synthetic)
        self.assertEqual(len(hits_utf8), 1)
        self.assertEqual(hits_utf8[0].encoding, "od_c")

        # 3. od -c trailing 0x20 space on a non-final 16-byte line (`Bearer ` + token), even with EOL stripped.
        od_space_stripped = (
            "0000000    0   1   2   3   4   5   6   7       B   e   a   r   e   r\n"
            "0000020    M   y   S   u   p   e   r   S   e   c   r   e   t   T   o   k\n"
            "0000040    e   n   1   2   3   4   5   6  \\n\n"
            "0000051"
        )
        hits_space = scan_encoded_secrets(od_space_stripped)
        self.assertEqual(len(hits_space), 1)
        self.assertEqual(hits_space[0].encoding, "od_c")

        # Live macOS /usr/bin/hexdump -C and /usr/bin/od -c verification when present.
        if Path("/usr/bin/hexdump").is_file():
            live_hd = subprocess.check_output(["/usr/bin/hexdump", "-C"], input=pipe_payload).decode("utf-8")
            self.assertEqual(len(scan_encoded_secrets(live_hd)), 1)
        if Path("/usr/bin/od").is_file():
            utf8_env = {**os.environ, "LC_ALL": "en_US.UTF-8"}
            live_od_utf8 = subprocess.check_output(
                ["/usr/bin/od", "-c"],
                input=f"café {self.api_key}\n".encode("utf-8"),
                env=utf8_env,
            ).decode("utf-8")
            self.assertEqual(len(scan_encoded_secrets(live_od_utf8)), 1)

            live_od_space = subprocess.check_output(
                ["/usr/bin/od", "-c"],
                input=b"01234567 Bearer MySuperSecretToken123456\n",
            ).decode("utf-8")
            self.assertEqual(len(scan_encoded_secrets(live_od_space)), 1)
            live_od_space_trimmed = "\n".join(line.rstrip(" ") for line in live_od_space.splitlines())
            self.assertEqual(len(scan_encoded_secrets(live_od_space_trimmed)), 1)

    def test_p1_5_wrapped_header_recovery_and_wrapped_data_uri_base64(self) -> None:
        b64_api = base64.b64encode(self.api_key.encode("utf-8")).decode("ascii")
        b64_1, b64_2 = b64_api[:32], b64_api[32:]
        hex_api = self.api_key.encode("utf-8").hex()
        hex_1, hex_2 = hex_api[:40], hex_api[40:]
        sha256_line = hashlib.sha256(b"leading-digest").hexdigest()

        cases = [
            ("header_wrapped_b64", f"DiagnosticPayload\n{b64_1}\n{b64_2}", f"{b64_1}\n{b64_2}"),
            ("data_uri_wrapped_b64", f"data:text/plain;base64,{b64_1}\n{b64_2}", f"{b64_1}\n{b64_2}"),
            ("prefixed_data_uri_wrapped_b64", f"Body: data:text/plain;base64,{b64_1}\n{b64_2}", f"{b64_1}\n{b64_2}"),
            ("sha256_then_wrapped_hex", f"{sha256_line}\n{hex_1}\n{hex_2}", f"{hex_1}\n{hex_2}"),
        ]
        for name, sample, expected_span in cases:
            with self.subTest(case=name):
                hits = scan_encoded_secrets(sample)
                self.assertEqual(len(hits), 1)
                self.assertEqual(sample[hits[0].start : hits[0].end], expected_span)
                red = redact_encoded_secrets(sample)
                self.assertIn("[SECRET_REDACTED]", red)
                self.assertNotIn(b64_1, red)
                self.assertNotIn(hex_1, red)

    def test_p2_1_binary_nul_padded_and_utf16_embedded_hard_secrets(self) -> None:
        secret_blobs = [
            ("nul_padded_api_key", b"\x00" * 40 + self.api_key.encode("utf-8")),
            ("utf16le_api_key", self.api_key.encode("utf-16-le")),
            ("utf16be_api_key", self.api_key.encode("utf-16-be")),
            ("utf16le_pem_key", self.pem_key.encode("utf-16-le")),
        ]
        for name, raw_blob in secret_blobs:
            b64_blob = base64.b64encode(raw_blob).decode("ascii")
            with self.subTest(case=name):
                hits = scan_encoded_secrets(f"blob={b64_blob}")
                self.assertEqual(len(hits), 1)
                self.assertTrue(hits[0].is_hard_secret)
                self.assertEqual(hits[0].label, "SECRET")

        # Benign NUL-padded / UTF-16LE non-secret text must NOT false-positive.
        benign_nul = base64.b64encode(b"\x00" * 40 + b"completely benign diagnostic string").decode("ascii")
        benign_u16 = base64.b64encode("completely benign diagnostic string".encode("utf-16-le")).decode("ascii")
        self.assertEqual(scan_encoded_secrets(f"{benign_nul} {benign_u16}"), [])

    def test_p2_2_sentence_ending_punctuation_preserves_final_byte_array_element(self) -> None:
        iban_hex = " ".join(f"{b:02x}" for b in b"NL91ABNA0417164300")
        bsn_dec = ", ".join(str(b) for b in b"111222333")
        for punct in (".", "!", "?"):
            with self.subTest(punct=punct):
                txt_iban = f"Account bytes: {iban_hex}{punct}"
                self.assertEqual(redact_encoded_secrets(txt_iban), f"Account bytes: [SECRET_REDACTED]{punct}")
                txt_bsn = f"ID bytes: {bsn_dec}{punct}"
                self.assertEqual(redact_encoded_secrets(txt_bsn), f"ID bytes: [SECRET_REDACTED]{punct}")

    def test_p2_5_order_id_with_underscore_not_false_positive_bsn(self) -> None:
        for sample_plain in (
            b"order_id: 111222333",
            b"order_id=111222333",
            b'{"order_id": "111222333"}',
        ):
            b64_sample = base64.b64encode(sample_plain).decode("ascii")
            with self.subTest(sample=sample_plain):
                self.assertEqual(scan_encoded_secrets(b64_sample), [])

    def test_known_pii_index_lazy_materialization_and_on_match_only_regex_compile(self) -> None:
        import re
        from unittest import mock

        entries = {f"SyntheticEntity{i:04d} Labs": "ORG" for i in range(2000)}
        entries["Clara Vance"] = "PERSON"

        with mock.patch("re.compile", wraps=re.compile) as mock_compile:
            idx = compile_known_pii_index(entries)
            self.assertIs(compile_known_pii_index(idx), idx)
            self.assertFalse(idx.is_materialized)
            self.assertEqual(idx.pattern_cache_size, 0)
            self.assertTrue(bool(idx))
            # `bool(idx)` checks only until first valid entry; full normalization stays lazy.
            self.assertFalse(idx.is_materialized)
            self.assertEqual(mock_compile.call_count, 0)

            # Scanning plain text with zero encoded candidates does ZERO normalization & ZERO re.compile.
            plain_note = "Weekly status update: https://example.com/docs/overview?tab=summary&ref=q4"
            self.assertEqual(scan_encoded_secrets(plain_note, known_pii_values=idx), [])
            self.assertFalse(idx.is_materialized)
            self.assertEqual(mock_compile.call_count, 0)

            # Wall-2 invariant: repr(idx) never leaks PII strings.
            idx_repr = repr(idx)
            self.assertNotIn("Clara Vance", idx_repr)
            self.assertNotIn("SyntheticEntity0000", idx_repr)

            # Scanning a benign decoded Base64 blob materializes entries with ZERO re.compile calls.
            b64_benign = base64.b64encode(b"completely harmless message text").decode("ascii")
            self.assertEqual(scan_encoded_secrets(f"blob={b64_benign}", known_pii_values=idx), [])
            self.assertTrue(idx.is_materialized)
            self.assertEqual(idx.pattern_cache_size, 0)
            self.assertEqual(mock_compile.call_count, 0)

            # Scanning a matching Base64 blob compiles ONLY the single matching entry's regex.
            b64_hit = base64.b64encode(b"Meeting with Clara Vance tomorrow").decode("ascii")
            hits = scan_encoded_secrets(f"blob={b64_hit}", known_pii_values=idx)
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0].label, "PERSON")
            self.assertEqual(mock_compile.call_count, 1)
            self.assertEqual(idx.pattern_cache_size, 1)

            # Re-scanning the same entity hits the bounded pattern cache (0 new re.compile calls).
            hits_again = scan_encoded_secrets(f"blob={b64_hit}", known_pii_values=idx)
            self.assertEqual(len(hits_again), 1)
            self.assertEqual(mock_compile.call_count, 1)

        # Bounded pattern cache enforces max_pattern_cache cap.
        small_cache_idx = KnownPiiIndex(
            {"AlphaEntity": "ORG", "BetaEntity": "ORG", "GammaEntity": "ORG"},
            max_pattern_cache=2,
        )
        for name in ("AlphaEntity", "BetaEntity", "GammaEntity"):
            b64 = base64.b64encode(name.encode("utf-8")).decode("ascii")
            self.assertEqual(len(scan_encoded_secrets(b64, known_pii_values=small_cache_idx)), 1)
        self.assertEqual(small_cache_idx.pattern_cache_size, 2)

        # One-shot generator input and all-invalid input preserve exact semantics.
        gen_idx = KnownPiiIndex((v for v in ("short", "Clara Vance", "Helios Robotics")))
        self.assertTrue(bool(gen_idx))
        b64_helios = base64.b64encode(b"Helios Robotics").decode("ascii")
        self.assertEqual(len(scan_encoded_secrets(b64_helios, known_pii_values=gen_idx)), 1)
        self.assertEqual(len(gen_idx), 2)

        invalid_idx = _normalize_known_pii_entries({"tiny": "PERSON", "[SECRET_REDACTED]": "SECRET"})
        self.assertFalse(bool(invalid_idx))
        self.assertEqual(len(invalid_idx), 0)

    def test_known_pii_index_semantic_parity_base64_hex_percent_url_unicode_and_boundaries(self) -> None:
        known_map = {
            "Clara Vance": "PERSON",
            "Clara Vance Holdings": "ORG",
            "Renée Müller": "PERSON",
            "Zürich Analytics": "ORG",
            "AcmeCorp": "ORG",
        }
        known_index = compile_known_pii_index(known_map)
        known_seq = list(known_map.items())

        # Positive matches across Base64, hex, and percent-encoded URLs (mixed case + non-ASCII + longest-first).
        positive_cases = [
            ("b64_mixed_case", base64.b64encode(b"Note for cLaRa vAnCe today").decode("ascii"), "PERSON"),
            ("hex_mixed_case", b"Note for cLaRa vAnCe today".hex(), "PERSON"),
            (
                "pct_url_mixed_case",
                "https://example.com/view?q="
                + urllib.parse.quote(base64.b64encode(b"Note for cLaRa vAnCe today").decode("ascii"), safe=""),
                "PERSON",
            ),
            ("b64_unicode", base64.b64encode("Contact: renée müller".encode("utf-8")).decode("ascii"), "PERSON"),
            ("hex_unicode", "Contact: RENÉE MÜLLER".encode("utf-8").hex(), "PERSON"),
            (
                "pct_url_unicode",
                "https://example.com/p/"
                + urllib.parse.quote(
                    base64.b64encode("Vendor: zürich analytics".encode("utf-8")).decode("ascii"),
                    safe="",
                )
                + "/done",
                "ORG",
            ),
            # Longest-first ordering: "Clara Vance Holdings" (ORG) beats "Clara Vance" (PERSON).
            (
                "b64_longest_first",
                base64.b64encode(b"Invoice for clara vance holdings ltd").decode("ascii"),
                "ORG",
            ),
        ]

        for name, sample, expected_label in positive_cases:
            with self.subTest(positive=name):
                hits_map = scan_encoded_secrets(sample, known_pii_values=known_map)
                hits_idx = scan_encoded_secrets(sample, known_pii_values=known_index)
                hits_seq = scan_encoded_secrets(sample, known_pii_values=known_seq)
                self.assertEqual(hits_idx, hits_map)
                self.assertEqual(hits_seq, hits_map)
                self.assertEqual(len(hits_idx), 1)
                self.assertEqual(hits_idx[0].label, expected_label)
                self.assertEqual(hits_idx[0].matched_category, "vaulted_pii")
                self.assertFalse(hits_idx[0].is_hard_secret)

        # Word-boundary non-matches: 6+ char vaulted words embedded inside larger identifiers must NOT match.
        negative_plaintexts = [
            "prefixAcmeCorpsuffix",
            "xClaraVancey",
            "preRenéeMüllerpost",
            "myZürichAnalyticsToken",
        ]
        for plain in negative_plaintexts:
            b64_neg = base64.b64encode(plain.encode("utf-8")).decode("ascii")
            hex_neg = plain.encode("utf-8").hex()
            url_neg = "https://example.com/?q=" + urllib.parse.quote(b64_neg, safe="")
            for kind, sample in (("b64", b64_neg), ("hex", hex_neg), ("pct_url", url_neg)):
                with self.subTest(negative=f"{kind}:{plain}"):
                    self.assertEqual(scan_encoded_secrets(sample, known_pii_values=known_map), [])
                    self.assertEqual(scan_encoded_secrets(sample, known_pii_values=known_index), [])


if __name__ == "__main__":
    unittest.main()
