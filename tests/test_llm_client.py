"""Unit tests for the bounded text-only local LLM client."""

from __future__ import annotations

import json
import unittest
from unittest import mock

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

    def test_client_refuses_public_host_and_invalid_model_by_default(self) -> None:
        with self.assertRaises(GatewayConfigError):
            LocalOpenAIClient("https://api.openai.com", "gpt-test")
        with self.assertRaises(GatewayConfigError):
            LocalOpenAIClient("http://127.0.0.1:8080", "bad model; rm -rf")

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

    def test_effort_none_disables_thinking_and_rejects_unknown_effort(self) -> None:
        client = LocalOpenAIClient("http://127.0.0.1:8080", "fast-moe-q4")
        seen_bodies: list[dict] = []

        def fake_req(method: str, path: str, *, body=None, timeout=None):
            seen_bodies.append(body)
            return 200, json.dumps({
                "choices": [{"finish_reason": "stop", "message": {"content": '{"ok": true}'}}],
            })

        with mock.patch.object(client, "_request_json", side_effect=fake_req):
            res_none = client.complete_json("hi", effort="none")
            res_low = client.complete_json("hi", effort="low")
        self.assertEqual(res_none.effort, "none")
        self.assertNotIn("reasoning_effort", seen_bodies[0])
        self.assertEqual(seen_bodies[0]["chat_template_kwargs"], {"enable_thinking": False})
        self.assertNotIn("tools", seen_bodies[0])
        self.assertEqual(res_low.effort, "low")
        self.assertEqual(seen_bodies[1]["reasoning_effort"], "low")
        self.assertNotIn("chat_template_kwargs", seen_bodies[1])

        with self.assertRaises(GatewayConfigError):
            client.complete_json("hi", effort="extreme")

    def test_health_handles_malformed_models_payload_and_safe_errors(self) -> None:
        client = LocalOpenAIClient("http://127.0.0.1:8080", "fast-moe-q4")
        for bad_payload in (
            "[]",
            "null",
            '{"data": true}',
            "not-json",
            json.dumps({"data": [{"id": "fast-moe-q4", "status": None}]}),
            json.dumps({"data": [{"id": "fast-moe-q4", "status": []}]}),
            json.dumps({"data": [{"id": "fast-moe-q4", "status": {}}]}),
            json.dumps({"data": [{"id": "fast-moe-q4", "status": "UNTRUSTED_STATE_TEXT"}]}),
            json.dumps({"data": [{"id": "fast-moe-q4", "status": {"value": "CUSTOM_LEAK"}}]}),
        ):
            with mock.patch.object(client, "_request_json", return_value=(200, bad_payload)):
                ok, detail = client.health()
            self.assertFalse(ok, bad_payload)
            self.assertIn("/v1/models", detail)
            self.assertNotIn("UNTRUSTED_STATE_TEXT", detail)
            self.assertNotIn("CUSTOM_LEAK", detail)

        # Plain "failed" status string returns a non-empty diagnostic.
        plain_failed = json.dumps({"data": [{"id": "fast-moe-q4", "status": "failed"}]})
        with mock.patch.object(client, "_request_json", return_value=(200, plain_failed)):
            ok, detail = client.health()
        self.assertFalse(ok)
        self.assertIn("failed", detail)

        # Healthy response uses fixed status values and does not echo base_url.
        ok_payload = json.dumps({"data": [{"id": "fast-moe-q4", "status": {"value": "loaded"}}]})
        with mock.patch.object(client, "_request_json", return_value=(200, ok_payload)):
            ok, detail = client.health()
        self.assertTrue(ok)
        self.assertNotIn("127.0.0.1", detail)
        self.assertIn("status=loaded", detail)

        # Unchecked non-integer exit_code string must not be echoed in error output.
        bad_ec = json.dumps({
            "data": [{"id": "fast-moe-q4", "status": {"value": "failed", "failed": True, "exit_code": "SECRET_ERR"}}],
        })
        with mock.patch.object(client, "_request_json", return_value=(200, bad_ec)):
            ok, detail = client.health()
        self.assertFalse(ok)
        self.assertNotIn("SECRET_ERR", detail)

        # Non-200 completion errors and arbitrary finish_reason values do not echo server text.
        from gateway.models import GatewayError
        with mock.patch.object(client, "_request_json", return_value=(500, "INTERNAL_SECRET_BODY_TEXT")):
            with self.assertRaises(GatewayError) as ctx:
                client.complete_json("hi", effort="none")
        self.assertEqual(str(ctx.exception), "local server HTTP 500")
        self.assertNotIn("INTERNAL_SECRET_BODY_TEXT", str(ctx.exception))

        bad_fr = json.dumps({"choices": [{"finish_reason": "SECRET_REASON_TEXT", "message": {"content": "{}"}}]})
        with mock.patch.object(client, "_request_json", return_value=(200, bad_fr)):
            with self.assertRaises(ValidationError) as ctx_fr:
                client.complete_json("hi", effort="none")
        self.assertEqual(str(ctx_fr.exception), "truncated or non-stop completion")
        self.assertNotIn("SECRET_REASON_TEXT", str(ctx_fr.exception))

    def test_preload_model_lifecycle(self) -> None:
        client = LocalOpenAIClient("http://127.0.0.1:8080", "dense-reader-q4")
        ok_bad, detail_bad = client.preload_model("bad model name")
        self.assertFalse(ok_bad)
        self.assertIn("invalid model alias", detail_bad)

        # Already loaded: single GET /v1/models.
        with mock.patch.object(
            client,
            "_request_json",
            return_value=(200, json.dumps({"data": [{"id": "fast-moe-q4", "status": {"value": "loaded"}}]})),
        ) as req_loaded:
            ok, detail = client.preload_model("fast-moe-q4")
        self.assertTrue(ok, detail)
        self.assertIn("already loaded", detail)
        self.assertEqual(req_loaded.call_count, 1)

        # Unloaded -> POST /models/load -> poll loading -> loaded.
        calls: list[tuple[str, str, object]] = []
        seq = iter([
            (200, json.dumps({"data": [{"id": "dense-reader-q4", "status": {"value": "unloaded"}}]})),
            (200, json.dumps({"success": True})),
            (200, json.dumps({"data": [{"id": "dense-reader-q4", "status": {"value": "loading"}}]})),
            (200, json.dumps({"data": [{"id": "dense-reader-q4", "status": {"value": "loaded"}}]})),
        ])
        clock = [0.0]

        def fake_swap(method: str, path: str, *, body=None, timeout=None):
            calls.append((method, path, body))
            return next(seq)

        with mock.patch.object(client, "_request_json", side_effect=fake_swap):
            ok, detail = client.preload_model(
                "dense-reader-q4",
                timeout=30.0,
                sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s),
                monotonic_fn=lambda: clock[0],
            )
        self.assertTrue(ok, detail)
        self.assertEqual([c[:2] for c in calls], [
            ("GET", "/v1/models"),
            ("POST", "/models/load"),
            ("GET", "/v1/models"),
            ("GET", "/v1/models"),
        ])
        self.assertEqual(calls[1][2], {"model": "dense-reader-q4"})

        # Sleeping -> 1-token chat wake without chat_template_kwargs.
        sleep_calls: list[tuple[str, str, object]] = []
        sleep_seq = iter([
            (200, json.dumps({"data": [{"id": "fast-moe-q4", "status": {"value": "sleeping"}}]})),
            (200, json.dumps({"choices": [{"message": {"content": "ok"}}]})),
        ])
        with mock.patch.object(
            client,
            "_request_json",
            side_effect=lambda m, p, *, body=None, timeout=None: (sleep_calls.append((m, p, body)), next(sleep_seq))[1],
        ):
            ok, detail = client.preload_model("fast-moe-q4")
        self.assertTrue(ok, detail)
        self.assertEqual(sleep_calls[1][:2], ("POST", "/v1/chat/completions"))
        self.assertNotIn("chat_template_kwargs", sleep_calls[1][2])
        self.assertEqual(sleep_calls[1][2]["max_tokens"], 1)

        # Sleeping non-503 failure returns immediately without polling until deadline.
        err_seq = iter([
            (200, json.dumps({"data": [{"id": "fast-moe-q4", "status": {"value": "sleeping"}}]})),
            (500, '{"error": "boom"}'),
        ])
        with mock.patch.object(client, "_request_json", side_effect=lambda *a, **kw: next(err_seq)) as err_mock:
            ok, detail = client.preload_model("fast-moe-q4", timeout=30.0)
        self.assertFalse(ok)
        self.assertIn("wake HTTP 500", detail)
        self.assertEqual(err_mock.call_count, 2)

        # HTTP 404 on /models/load falls back to 1-token wake.
        f404_seq = iter([
            (200, json.dumps({"data": [{"id": "fast-moe-q4", "status": {"value": "unloaded"}}]})),
            (404, '{"error": "not found"}'),
            (200, json.dumps({"choices": [{"message": {"content": "ok"}}]})),
        ])
        with mock.patch.object(client, "_request_json", side_effect=lambda *a, **kw: next(f404_seq)):
            ok, detail = client.preload_model("fast-moe-q4")
        self.assertTrue(ok, detail)

        # Timeout while stuck loading.
        to_clock = [0.0]
        with mock.patch.object(
            client,
            "_request_json",
            return_value=(200, json.dumps({"data": [{"id": "dense-reader-q4", "status": {"value": "loading"}}]})),
        ):
            ok, detail = client.preload_model(
                "dense-reader-q4",
                timeout=1.5,
                sleep_fn=lambda s: to_clock.__setitem__(0, to_clock[0] + s),
                monotonic_fn=lambda: to_clock[0],
            )
        self.assertFalse(ok)
        self.assertIn("timed out", detail)


if __name__ == "__main__":
    unittest.main()
