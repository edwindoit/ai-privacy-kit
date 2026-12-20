"""Unit tests for the bounded text-only local LLM client."""

from __future__ import annotations

import unittest

from gateway.llm_client import LocalOpenAIClient, host_allowed, strip_thinking_and_parse_json
from gateway.models import GatewayConfigError, GatewayRefusalError, ValidationError


class LocalClientTests(unittest.TestCase):
    def test_host_allowlist_loopback_and_tailscale_only(self) -> None:
        self.assertTrue(host_allowed("127.0.0.1"))
        self.assertTrue(host_allowed("::1"))
        self.assertTrue(host_allowed("localhost"))
        self.assertTrue(host_allowed("100.64.0.42"))  # Tailscale CGNAT 100.64.0.0/10
        self.assertFalse(host_allowed("api.openai.com"))
        self.assertFalse(host_allowed("8.8.8.8"))
        self.assertFalse(host_allowed("192.168.1.50"))
        self.assertTrue(host_allowed("192.168.1.50", allow_any_host=True))

    def test_client_refuses_public_host_by_default(self) -> None:
        with self.assertRaises(GatewayConfigError):
            LocalOpenAIClient("https://api.openai.com", "gpt-test")

    def test_strip_thinking_and_parse_json(self) -> None:
        raw = '<think>Analyzing thread carefully...</think>\n```json\n{"answered": true, "findings": []}\n```'
        parsed = strip_thinking_and_parse_json(raw)
        self.assertEqual(parsed, {"answered": True, "findings": []})

    def test_rejects_unclosed_thinking_block(self) -> None:
        with self.assertRaises(ValidationError):
            strip_thinking_and_parse_json("<think>Still thinking when token limit hit...")

    def test_detects_refusal(self) -> None:
        with self.assertRaises(GatewayRefusalError):
            strip_thinking_and_parse_json("I cannot assist with that request.")


if __name__ == "__main__":
    unittest.main()
