"""Unit tests for deterministic structured PII & secret redaction and leak guards."""

from __future__ import annotations

import unittest

from gateway.core.contracts import PrivacyLeakError
from gateway.redactor import (
    IBAN_LENGTHS,
    assert_no_leaks,
    is_valid_bsn,
    is_valid_iban,
    is_valid_luhn,
    is_valid_nl_bsn,
    is_valid_us_ssn,
    redact_canonical,
    redact_pii_and_secrets,
)


class RedactorTests(unittest.TestCase):
    def test_iban_checksum_and_prose_boundary(self) -> None:
        self.assertTrue(is_valid_iban("NL91ABNA0417164300"))
        self.assertTrue(is_valid_iban("NL91 ABNA 0417 1643 00"))
        self.assertFalse(is_valid_iban("NL00ABNA0417164300"))
        self.assertFalse(is_valid_iban("de89deadbeef1234567890"))  # lowercase hex digest
        self.assertFalse(is_valid_iban("de92deadbeef1234567890"))  # MOD-97 lowercase hex digest

        text = "Transfer to NL91 ABNA 0417 1643 00 before Friday please."
        out = redact_pii_and_secrets(text)
        self.assertEqual(out, "Transfer to [IBAN_REDACTED] before Friday please.")

    def test_unspaced_lowercase_ibans_redacted_while_hex_hashes_stay_intact(self) -> None:
        lowercase_ibans = (
            "de89370400440532013000",
            "be68539007547034",
            "ee382200221020145685",
            "ae070331234567890123456",
            "ba391290079401028494",
            "ad1200012030200359100100",
        )
        for iban in lowercase_ibans:
            with self.subTest(lowercase_iban=iban):
                self.assertTrue(is_valid_iban(iban))
                out = redact_pii_and_secrets(f"Pay {iban} today.")
                self.assertEqual(out, "Pay [IBAN_REDACTED] today.")

        hex_hashes = (
            "de89deadbeef1234567890",
            "de92deadbeef1234567890",
        )
        for digest in hex_hashes:
            with self.subTest(hex_hash=digest):
                self.assertFalse(is_valid_iban(digest))
                text = f"Digest {digest} verified."
                self.assertEqual(redact_pii_and_secrets(text), text)

    def test_luhn_cards_and_non_pii_business_ids(self) -> None:
        self.assertTrue(is_valid_luhn("4111 1111 1111 1111"))
        self.assertFalse(is_valid_luhn("4111 1111 1111 1112"))

        text = (
            "Card 4111 1111 1111 1111 failed. "
            "Order #884120934, KvK 12345678, AGB 98765432, PR #482, CVE-2026-41201, "
            "and IP 192.168.10.25 stay intact."
        )
        out = redact_pii_and_secrets(text)
        self.assertIn("Card [CARD_REDACTED] failed.", out)
        self.assertIn("Order #884120934", out)
        self.assertIn("KvK 12345678", out)
        self.assertIn("AGB 98765432", out)
        self.assertIn("PR #482", out)
        self.assertIn("CVE-2026-41201", out)
        self.assertIn("192.168.10.25", out)

    def test_national_id_plugins(self) -> None:
        self.assertIs(is_valid_bsn, is_valid_nl_bsn)
        self.assertTrue(is_valid_bsn("111222333"))
        self.assertFalse(is_valid_bsn("111222334"))
        self.assertTrue(is_valid_nl_bsn("111222333"))
        self.assertFalse(is_valid_nl_bsn("111222334"))
        self.assertIn("NL", IBAN_LENGTHS)
        self.assertTrue(is_valid_us_ssn("123-45-6789"))
        self.assertFalse(is_valid_us_ssn("666-45-6789"))
        self.assertFalse(is_valid_us_ssn("900-12-3456"))

        sample = "NL BSN 111222333, US 123-45-6789, Order 111222333."
        out_both = redact_pii_and_secrets(sample, national_id_validators=("nl_bsn", "us_ssn"))
        self.assertEqual(out_both, "NL BSN [BSN_REDACTED], US [SSN_REDACTED], Order 111222333.")

        out_default = redact_pii_and_secrets(
            "BSN 111222333 and alice@example.com",
            preserve_emails=frozenset(),
        )
        self.assertEqual(out_default, "BSN [BSN_REDACTED] and [EMAIL_REDACTED]")

        out_none = redact_pii_and_secrets(sample, national_id_validators=())
        self.assertIn("111222333", out_none)
        self.assertIn("123-45-6789", out_none)

    def test_provider_secrets_pem_headers_and_otps(self) -> None:
        fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2"
        fake_sk = "sk-proj-" + "fakeDemoKey1234567890"
        text = (
            f"Tokens: {fake_gh} and {fake_sk}. "
            "Header: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456. "
            "Prose: Bearer authentication stays untouched. "
            "Your verification code is 482910. "
            "739104 is your login code. "
            "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----"
        )
        out = redact_pii_and_secrets(text)
        self.assertNotIn(fake_gh, out)
        self.assertNotIn(fake_sk, out)
        self.assertNotIn("eyJhbGci", out)
        self.assertNotIn("482910", out)
        self.assertNotIn("739104", out)
        self.assertNotIn("MIIEvQIB", out)
        self.assertIn("Bearer authentication stays untouched.", out)
        self.assertIn("[SECRET_REDACTED]", out)

    def test_urls_magic_links_and_markdown_links(self) -> None:
        text = (
            "Magic: [Verify](https://app.northstar-labs.example/auth/verify?token=abc123&next=/home) "
            "SPA: https://portal.example/#/reset?idToken=xyz999 "
            "Clean: https://status.beacon-logistics.example/v2/hooks/111222333 "
            "Creds: https://admin:s3cr3t@internal.example/api"
        )
        out = redact_pii_and_secrets(text)
        self.assertIn("[Verify](https://app.northstar-labs.example/auth/verify?[AUTH_REDACTED])", out)
        self.assertIn("https://portal.example/?[AUTH_REDACTED]", out)
        # Clean URL numeric path segment must NOT be redacted as a BSN/phone!
        self.assertIn("https://status.beacon-logistics.example/v2/hooks/111222333", out)
        self.assertIn("https://[AUTH_REDACTED]@internal.example/api", out)
        self.assertNotIn("abc123", out)
        self.assertNotIn("xyz999", out)
        self.assertNotIn("s3cr3t", out)

    def test_third_party_email_domains_masked_preserve_emails_and_idempotency(self) -> None:
        preserve = frozenset({"alex@northstar-labs.example"})
        text = (
            "From alex@northstar-labs.example to maria.gomez@beacon-logistics.example, "
            "cc legal@client-company.example, mailto:cfo@partner-corp.example, "
            "and personal maria.private@gmail.com; file ref notes@v2.py stays."
        )
        once = redact_pii_and_secrets(text, preserve_emails=preserve)
        twice = redact_pii_and_secrets(once, preserve_emails=preserve)
        self.assertEqual(once, twice)
        self.assertIn("alex@northstar-labs.example", once)
        self.assertNotIn("beacon-logistics.example", once)
        self.assertNotIn("client-company.example", once)
        self.assertNotIn("partner-corp.example", once)
        self.assertNotIn("[EMAIL_REDACTED]@", once)
        self.assertIn("to [EMAIL_REDACTED], cc [EMAIL_REDACTED], mailto:[EMAIL_REDACTED]", once)
        self.assertIn("personal [EMAIL_REDACTED];", once)
        self.assertIn("notes@v2.py", once)

    def test_phone_numbers_and_dates(self) -> None:
        text = "Call +31 6 1234 5678 or 06-12345678 on 2026-10-15."
        out = redact_pii_and_secrets(text)
        self.assertEqual(out, "Call [PHONE_REDACTED] or [PHONE_REDACTED] on 2026-10-15.")

    def test_redact_canonical_redacts_every_field_including_ids_and_workspace(self) -> None:
        obj = {
            "chat_id": "wa:+31 6 1234 5678",
            "msg_id": "msg:alice.personal@gmail.com",
            "workspace": "private.user@gmail.com",
            "summary": "Pay NL91ABNA0417164300 and call +31 6 1234 5678.",
        }
        red = redact_canonical(obj)
        self.assertNotIn("+31 6 1234 5678", red["chat_id"])
        self.assertNotIn("alice.personal@gmail.com", red["msg_id"])
        self.assertEqual(red["workspace"], "[EMAIL_REDACTED]")
        self.assertEqual(red["summary"], "Pay [IBAN_REDACTED] and call [PHONE_REDACTED].")

    def test_encoded_secrets_redacted_and_benign_digests_preserved(self) -> None:
        import base64

        fake_sk = "sk" + "-proj-" + "RedactorEncodedSecret1234567890"
        b64_sk = base64.b64encode(fake_sk.encode("utf-8")).decode("ascii")
        double_b64 = base64.b64encode(b64_sk.encode("ascii")).decode("ascii")
        hex_sk = fake_sk.encode("utf-8").hex()
        hex_of_b64 = b64_sk.encode("ascii").hex()
        dec_bytes = ", ".join(str(b) for b in fake_sk.encode("utf-8"))
        space_hex = " ".join(f"{b:02x}" for b in fake_sk.encode("utf-8"))
        git_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        sample_uuid = "550e8400-e29b-41d4-a716-446655440000"
        benign_b64 = base64.b64encode(b"hello world").decode("ascii")

        text = (
            f"b64={b64_sk} "
            f"b64x2={double_b64} "
            f"hex={hex_sk} "
            f"hexb64={hex_of_b64} "
            f"dec=[{dec_bytes}] "
            f"sphex={space_hex} "
            f"sha={git_sha256} uuid={sample_uuid} ok={benign_b64}"
        )
        once = redact_pii_and_secrets(text)
        twice = redact_pii_and_secrets(once)
        self.assertEqual(once, twice)
        for secret_blob in (b64_sk, double_b64, hex_sk, hex_of_b64, dec_bytes, space_hex, fake_sk):
            self.assertNotIn(secret_blob, once)
        self.assertIn("[SECRET_REDACTED]", once)
        self.assertIn(git_sha256, once)
        self.assertIn(sample_uuid, once)
        self.assertIn(benign_b64, once)

    def test_full_jwt_with_secret_claim_redacted_whole_before_encoded_scanner(self) -> None:
        import base64

        header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode("ascii").rstrip("=")
        payload = (
            base64.urlsafe_b64encode(
                b'{"sub":"usr-42","password":"JwtInnerSecretValue9988","bsn":"111222333"}'
            )
            .decode("ascii")
            .rstrip("=")
        )
        sig = "SyntheticSignaturePart1234567890"
        jwt_tok = f"{header}.{payload}.{sig}"
        out = redact_pii_and_secrets(f"Token: {jwt_tok} done.")
        self.assertEqual(out, "Token: [SECRET_REDACTED] done.")
        self.assertNotIn(header, out)
        self.assertNotIn(payload, out)
        self.assertNotIn(sig, out)

    def test_fail_closed_leak_guard(self) -> None:
        assert_no_leaks('{"ok": true}', "Clean work digest", ["wa:priv-family-01"], ["Aunt Clara"])
        with self.assertRaises(PrivacyLeakError) as ctx:
            assert_no_leaks('{"summary": "Mentioned Aunt Clara"}', "Clean", ["wa:priv-family-01"], ["Aunt Clara"])
        # Error text must report counts only, never echo private markers!
        self.assertNotIn("Aunt Clara", str(ctx.exception))

    def test_preserve_code_syntax_parity_and_adversarial_secret_redaction(self) -> None:
        code_lines = [
            "api_key = os.environ.get(cfg.frontier_api_key_env)",
            "api_key = config.resolve_api_key()",
            "api_key = load_secret_key(api_key_file=key_file)",
            "api_key = load_secret_key(api_key_file=Path(raw_kf).expanduser())",
            "api_key = raw_key.strip()",
            "api_key = _resolve_key(self._api_key, self._api_key_file)",
            'client_secret = installed.get("client_secret")',
            'refresh_token = value.get("refresh_token")',
            "refresh_token = _exchange(\n    tok)",
            "call(api_key=api_key, refresh_token=refresh_token)",
            'f"password={_SYNTH_PASSWORD}"',
        ]
        for line in code_lines:
            with self.subTest(code_line=line):
                self.assertEqual(redact_pii_and_secrets(line, preserve_code_syntax=True), line)

        # Default preserve_code_syntax=False stays strict on non-code text!
        self.assertIn("[SECRET_REDACTED]", redact_pii_and_secrets("password=my.Pass(word)"))
        self.assertIn("[SECRET_REDACTED]", redact_pii_and_secrets('f"password={_SYNTH_PASSWORD}"'))
        self.assertIn("[SECRET_REDACTED]", redact_pii_and_secrets("api_key=api_key"))

        # Quoted secrets, provider secrets in calls, and adversarial unquoted secrets stay redacted even in code mode!
        fake_sk = "sk" + "-proj-RedactorCodeSecret1234567890"
        fake_ghp = "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"
        for sample, raw_frag in (
            ('api_key = "my_real_secret_123"', "my_real_secret_123"),
            ('password = "config.resolve_api_key()"', "config.resolve_api_key()"),
            ('api_key = "api_key"', '"api_key"'),
            (f'api_key = os.getenv("{fake_sk}")', fake_sk),
            (f"api_key = config.{fake_ghp}", fake_ghp),
            ("api_key = settings.a.123", "settings.a.123"),
            ("api_key = settings.a..b", "settings.a..b"),
            ("password=myPass(123456", "myPass(123456"),
            ("password=my_obj.get_pw(SuperSecret99!)", "SuperSecret99!"),
            ("password=my.Pass(word)", "my.Pass(word)"),
            ("password=foo.bar(MyRealSecretPassword)", "MyRealSecretPassword"),
            ("password=_mySecret(val)", "_mySecret(val)"),
            ("password=_secret()", "_secret()"),
            ("password=my.Pass(RealPass123", "RealPass123"),
            ("password=a.b(c=MyRealSecret99\n", "MyRealSecret99"),
            ("password={SuperSecret99}", "SuperSecret99"),
            ("password=dict[MyRealSecretPassword123]", "MyRealSecretPassword123"),
            ("password=(a.MyRealSecretPassword123, b)", "MyRealSecretPassword123"),
            ("password=foo((a=b))", "foo((a=b))"),
            ("password=Tr0ub4dor&a=3!Synth", "Tr0ub4dor&a=3!Synth"),
            ("password={SuperSecret99!}", "SuperSecret99!"),
            ("password=password", "password=password"),
            ("password=AbCdEf", "AbCdEf"),
            ("api_key=MyPass", "MyPass"),
            ("password = secret_val(abc)", "secret_val(abc)"),
            ("password = myPass()", "myPass()"),
            ("# api_key = obj.get(my_secret)", "obj.get(my_secret)"),
            ("// api_key = obj.get(my_secret)", "obj.get(my_secret)"),
        ):
            with self.subTest(adversarial=sample):
                red = redact_pii_and_secrets(sample, preserve_code_syntax=True)
                self.assertIn("[SECRET_REDACTED]", red)
                self.assertNotIn(raw_frag, red)


if __name__ == "__main__":
    unittest.main()
