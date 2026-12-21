#!/usr/bin/env python3
"""Unit and loopback integration tests for gateway/core/tier2_tee.py."""

from __future__ import annotations

import ast
import http.server
import io
import json
import os
import sys
import threading
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core.tier2_tee import (  # noqa: E402
    AttestationPreflightError,
    AttestedTransportError,
    BUILTIN_TEE_PROFILES,
    DEFAULT_EUR_TO_USD_FX,
    MAX_OUTPUT_TOKENS_CEILING,
    ModelPrice,
    PRICING_TABLE_UPDATED_DATE,
    SingleShotViolationError,
    SpendCapExceededError,
    TeeClientConfig,
    TeePricingTable,
    TeeSpendLedger,
    TeeTransportError,
    Tier2TeeClient,
    Tier2TeePipeline,
    ToolUseNotAllowedError,
    UnknownModelPricingError,
    _read_bounded,
    check_proxy_preflight,
    estimate_messages_tokens,
    get_tee_profile,
    parse_strict_json,
    validate_attested_proxy_url,
    validate_preflight_same_origin,
    worst_case_input_tokens,
    worst_case_messages_tokens,
)
from gateway.privacy_bench import (  # noqa: E402
    DeterministicAuditor,
    GOLD_SCENARIOS,
    PrivacyPipeline,
    list_scenarios,
    run_benchmark,
)


class _FakeHTTPResponse:
    def __init__(self, payload: dict | bytes | str, status: int = 200) -> None:
        if isinstance(payload, bytes):
            self._body = payload
        elif isinstance(payload, str):
            self._body = payload.encode("utf-8")
        else:
            self._body = json.dumps(payload).encode("utf-8")
        self.status = status
        self._pos = 0

    def read(self, amt: int = -1) -> bytes:
        if amt is None or amt < 0:
            chunk = self._body[self._pos :]
            self._pos = len(self._body)
            return chunk
        chunk = self._body[self._pos : self._pos + amt]
        self._pos += len(chunk)
        return chunk

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None


def _start_stub_server(handler_cls: type[http.server.BaseHTTPRequestHandler]):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, server.server_address[1]


def _stop_stub_server(server: http.server.ThreadingHTTPServer, thread: threading.Thread) -> None:
    server.shutdown()
    server.server_close()
    thread.join(timeout=3.0)


class TestAttestedTransportPolicy(unittest.TestCase):
    def test_builtin_profiles_defaults_and_unknown_rejection(self) -> None:
        self.assertIn("tinfoil_local_proxy", BUILTIN_TEE_PROFILES)
        self.assertIn("privatemode_eu_proxy", BUILTIN_TEE_PROFILES)

        tf = get_tee_profile("tinfoil_local_proxy")
        self.assertEqual(tf.default_base_url, "http://127.0.0.1:3301/v1")
        self.assertEqual(tf.default_model, "deepseek-v4-1-flash")

        pm = get_tee_profile("privatemode_eu_proxy")
        self.assertEqual(pm.default_base_url, "http://127.0.0.1:8080/v1")
        self.assertEqual(pm.default_model, "deepseek-v4.1-flash")
        self.assertEqual(pm.jurisdiction, "EU")

        with self.assertRaises(AttestedTransportError):
            get_tee_profile("unverified_cloud_proxy")

    def test_loopback_enforced_and_public_lan_and_metadata_urls_rejected(self) -> None:
        # Loopback endpoints always permitted.
        for ok_url in (
            "http://127.0.0.1:3301/v1/chat/completions",
            "http://127.0.0.1:8080/v1/chat/completions",
            "http://[::1]:3301/v1/chat/completions",
            "http://localhost:8080/v1/chat/completions",
            "https://127.0.0.1:8443/v1/chat/completions",
        ):
            self.assertEqual(validate_attested_proxy_url(ok_url), ok_url)

        # Public internet, RFC1918 LAN, link-local metadata, wildcard, embedded creds, bad schemes rejected.
        for bad_url in (
            "",
            "   ",
            "https://api.example.com/v1/chat/completions",
            "http://api.example.com/v1/chat/completions",
            "https://inference.tinfoil.sh/v1/chat/completions",
            "https://api.privatemode.ai/v1/chat/completions",
            "http://169.254.169.254/latest/meta-data",
            "http://10.0.0.15:3301/v1/chat/completions",
            "http://192.168.1.20:8080/v1/chat/completions",
            "http://0.0.0.0:3301/v1/chat/completions",
            "http://100.128.0.1:3301/v1/chat/completions",
            "http://user:secret@127.0.0.1:3301/v1/chat/completions",
            "file:///etc/passwd",
            "ftp://127.0.0.1:3301/v1",
        ):
            with self.assertRaises(AttestedTransportError, msg=f"expected rejection for {bad_url!r}"):
                validate_attested_proxy_url(bad_url)
            # Must stay rejected even with Tailscale opt-in enabled!
            with self.assertRaises(AttestedTransportError, msg=f"expected rejection (tailscale=True) for {bad_url!r}"):
                validate_attested_proxy_url(bad_url, allow_tailscale_cgnat=True)

        # Tailscale CGNAT (100.64.0.0/10) requires explicit opt-in.
        ts_url = "http://100.64.10.20:3301/v1/chat/completions"
        with self.assertRaises(AttestedTransportError):
            validate_attested_proxy_url(ts_url)
        self.assertEqual(validate_attested_proxy_url(ts_url, allow_tailscale_cgnat=True), ts_url)

        # Client rejects public URL BEFORE invoking urlopen_fn or reserving spend.
        http_called = False

        def fail_if_called(req, timeout=60.0):
            nonlocal http_called
            http_called = True
            return _FakeHTTPResponse({})

        ledger = TeeSpendLedger(max_spend_usd=1.00)
        client = Tier2TeeClient(
            TeeClientConfig(
                profile_name="tinfoil_local_proxy",
                base_url="https://api.example.com/v1",
                model="deepseek-v4-1-flash",
            ),
            spend_ledger=ledger,
        )
        with self.assertRaises(AttestedTransportError):
            client.complete([{"role": "user", "content": "Hello"}], urlopen_fn=fail_if_called)
        self.assertFalse(http_called)
        self.assertEqual(ledger.reserved_usd, 0.0)
        self.assertEqual(ledger.committed_usd, 0.0)

    def test_system_proxy_env_ignored_redirects_blocked_and_oversized_rejected_on_loopback(self) -> None:
        # 1. Spin up a canary proxy server that MUST NEVER be contacted even when HTTP_PROXY is set.
        canary_hits: list[str] = []

        class _CanaryProxyHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                canary_hits.append(f"POST {self.path}")
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"choices":[{"message":{"content":"HIJACKED"}}]}')

            def do_CONNECT(self) -> None:  # noqa: N802
                canary_hits.append(f"CONNECT {self.path}")
                self.send_response(502)
                self.end_headers()

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return None

        # 2. Spin up a real loopback TEE proxy stub handling both Tinfoil & Privatemode paths,
        # redirects, oversized responses, and pre-flight endpoints.
        redirect_target_hits: list[str] = []
        seen_requests: list[dict] = []

        class _TeeStubHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path in ("/tinfoil/health", "/tinfoil/verification-document"):
                    body = json.dumps({
                        "status": "ok",
                        "attested": True,
                        "enclave": "nvidia-h100-cc",
                        "measurement": "sha384:abcd1234",
                    }).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/privatemode/health":
                    body = json.dumps({
                        "status": "healthy",
                        "verified": True,
                        "quote": "sev-snp-eu-quote-v1",
                    }).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/unattested/health":
                    body = json.dumps({"status": "ok"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/failed/health":
                    body = json.dumps({"status": "ok", "attested": False}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(503)
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length else b"{}"
                if self.path.startswith("/redirect/"):
                    code = int(self.path.split("/")[2])
                    self.send_response(code)
                    self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/stolen")
                    self.end_headers()
                    return
                if self.path == "/stolen":
                    redirect_target_hits.append(self.headers.get("Authorization", ""))
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"{}")
                    return
                if self.path == "/huge/v1/chat/completions":
                    body = json.dumps({
                        "choices": [{"message": {"content": "Z" * 4096}}]
                    }).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                req_obj = json.loads(raw.decode("utf-8"))
                seen_requests.append({
                    "path": self.path,
                    "auth": self.headers.get("Authorization"),
                    "body": req_obj,
                })
                if self.path == "/tinfoil/v1/chat/completions":
                    resp_obj = {
                        "model": req_obj["model"],
                        "choices": [{
                            "message": {
                                "content": "Tinfoil attested answer.",
                                "reasoning": "Internal enclave trace.",
                            }
                        }],
                        "usage": {"prompt_tokens": 120, "completion_tokens": 30},
                    }
                elif self.path == "/privatemode/v1/chat/completions":
                    resp_obj = {
                        "model": req_obj["model"],
                        "choices": [{
                            "message": {
                                "content": "Privatemode EU attested answer.",
                                "reasoning_content": "EU SEV-SNP enclave trace.",
                            }
                        }],
                        "usage": {"prompt_tokens": 150, "completion_tokens": 40},
                    }
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                body = json.dumps(resp_obj).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return None

        canary_srv, canary_thr, canary_port = _start_stub_server(_CanaryProxyHandler)
        tee_srv, tee_thr, tee_port = _start_stub_server(_TeeStubHandler)
        try:
            proxy_env = {
                "HTTP_PROXY": f"http://127.0.0.1:{canary_port}",
                "HTTPS_PROXY": f"http://127.0.0.1:{canary_port}",
                "ALL_PROXY": f"http://127.0.0.1:{canary_port}",
                "http_proxy": f"http://127.0.0.1:{canary_port}",
                "https_proxy": f"http://127.0.0.1:{canary_port}",
                "NO_PROXY": "",
                "no_proxy": "",
            }
            with mock.patch.dict(os.environ, proxy_env, clear=False):
                # Test Tinfoil local proxy profile with pre-flight enabled.
                tf_ledger = TeeSpendLedger(max_spend_usd=0.50)
                tf_client = Tier2TeeClient(
                    TeeClientConfig(
                        profile_name="tinfoil_local_proxy",
                        base_url=f"http://127.0.0.1:{tee_port}/tinfoil/v1",
                        model="deepseek-v4-1-flash",
                        api_key="test-tinfoil-key",
                        preflight_check=True,
                        timeout_s=5.0,
                    ),
                    spend_ledger=tf_ledger,
                )
                tf_res = tf_client.complete([{"role": "user", "content": "Summarize lab options."}])
                self.assertEqual(tf_res.content, "Tinfoil attested answer.")
                self.assertEqual(tf_res.reasoning_content, "Internal enclave trace.")
                self.assertEqual(tf_res.provider_profile, "tinfoil_local_proxy")
                self.assertEqual(tf_res.input_tokens, 120)
                self.assertEqual(tf_res.output_tokens, 30)
                self.assertIsNotNone(tf_res.preflight)
                assert tf_res.preflight is not None
                self.assertFalse(tf_res.preflight.substitutes_for_transport)
                self.assertIn("attested", tf_res.preflight.attestation_fields)
                self.assertEqual(tf_ledger.reserved_usd, 0.0)
                self.assertAlmostEqual(
                    tf_ledger.committed_usd,
                    (120 * 0.60 + 30 * 1.45) / 1_000_000.0,
                    places=10,
                )

                # Test Privatemode EU proxy profile with pre-flight enabled.
                pm_ledger = TeeSpendLedger(max_spend_usd=0.50)
                pm_client = Tier2TeeClient(
                    TeeClientConfig(
                        profile_name="privatemode_eu_proxy",
                        base_url=f"http://127.0.0.1:{tee_port}/privatemode/v1",
                        model="GLM-5.3-Flash",
                        api_key="test-privatemode-key",
                        preflight_check=True,
                        timeout_s=5.0,
                    ),
                    spend_ledger=pm_ledger,
                )
                pm_res = pm_client.complete([{"role": "user", "content": "Check VAT deadline."}])
                self.assertEqual(pm_res.content, "Privatemode EU attested answer.")
                self.assertEqual(pm_res.reasoning_content, "EU SEV-SNP enclave trace.")
                self.assertEqual(pm_res.provider_profile, "privatemode_eu_proxy")
                self.assertEqual(pm_res.upstream_operator_id, "privatemode-eu")
                self.assertAlmostEqual(
                    pm_ledger.committed_usd,
                    (150 * (0.20 * DEFAULT_EUR_TO_USD_FX) + 40 * (0.65 * DEFAULT_EUR_TO_USD_FX)) / 1_000_000.0,
                    places=10,
                )

                # System proxy env MUST have been completely ignored (0 canary hits).
                self.assertEqual(canary_hits, [])

                # All HTTP 3xx redirects must be blocked without touching /stolen.
                # Post-dispatch failure retains 1 attempt's worst-case spend (never releasing to $0.00).
                for code in (301, 302, 303, 307, 308):
                    redir_ledger = TeeSpendLedger(max_spend_usd=0.50)
                    redir_client = Tier2TeeClient(
                        TeeClientConfig(
                            profile_name="tinfoil_local_proxy",
                            base_url=f"http://127.0.0.1:{tee_port}/redirect/{code}/v1",
                            api_key="bearer-must-never-redirect",
                            require_preflight=False,
                            timeout_s=5.0,
                        ),
                        spend_ledger=redir_ledger,
                    )
                    with self.assertRaises(TeeTransportError) as ctx:
                        redir_client.complete([{"role": "user", "content": "hi"}])
                    self.assertIn(str(code), str(ctx.exception))
                    self.assertEqual(redir_ledger.reserved_usd, 0.0)
                    self.assertGreater(redir_ledger.committed_usd, 0.0)
                self.assertEqual(redirect_target_hits, [])

                # Oversized responses must fail closed and retain worst-case post-dispatch spend.
                huge_ledger = TeeSpendLedger(max_spend_usd=0.50)
                huge_client = Tier2TeeClient(
                    TeeClientConfig(
                        profile_name="tinfoil_local_proxy",
                        base_url=f"http://127.0.0.1:{tee_port}/huge/v1",
                        max_response_bytes=128,
                        require_preflight=False,
                        timeout_s=5.0,
                    ),
                    spend_ledger=huge_ledger,
                )
                with self.assertRaises(TeeTransportError) as ctx_huge:
                    huge_client.complete([{"role": "user", "content": "hi"}])
                self.assertIn("max_response_bytes", str(ctx_huge.exception))
                self.assertEqual(huge_ledger.reserved_usd, 0.0)
                self.assertGreater(huge_ledger.committed_usd, 0.0)

                # Pre-flight fails closed when attestation structure is missing, false, or non-200,
                # and releases 100% of reserved spend because 0 inference attempts were dispatched.
                for bad_path in ("/unattested/health", "/failed/health", "/down/health"):
                    pf_ledger = TeeSpendLedger(max_spend_usd=0.50)
                    bad_pf_client = Tier2TeeClient(
                        TeeClientConfig(
                            profile_name="tinfoil_local_proxy",
                            base_url=f"http://127.0.0.1:{tee_port}/tinfoil/v1",
                            require_preflight=True,
                            preflight_url=f"http://127.0.0.1:{tee_port}{bad_path}",
                            timeout_s=5.0,
                        ),
                        spend_ledger=pf_ledger,
                    )
                    with self.assertRaises(AttestationPreflightError, msg=f"expected fail on {bad_path}"):
                        bad_pf_client.complete([{"role": "user", "content": "hi"}])
                    self.assertEqual(pf_ledger.reserved_usd, 0.0)
                    self.assertEqual(pf_ledger.committed_usd, 0.0)
        finally:
            _stop_stub_server(canary_srv, canary_thr)
            _stop_stub_server(tee_srv, tee_thr)

    def test_invalid_timeout_and_response_cap_and_strict_json_rejection(self) -> None:
        for bad_timeout in (0.0, -2.0, float("nan"), float("inf"), float("-inf"), True):
            client = Tier2TeeClient(
                TeeClientConfig(
                    profile_name="tinfoil_local_proxy",
                    timeout_s=bad_timeout,  # type: ignore[arg-type]
                )
            )
            with self.assertRaises(Exception):
                client.complete([{"role": "user", "content": "hi"}])

        for bad_cap in (0, -100, True):
            client = Tier2TeeClient(
                TeeClientConfig(
                    profile_name="tinfoil_local_proxy",
                    max_response_bytes=bad_cap,  # type: ignore[arg-type]
                )
            )
            with self.assertRaises(Exception):
                client.complete([{"role": "user", "content": "hi"}])

        for bad_json in (
            '{"a": NaN}',
            '{"a": Infinity}',
            '{"a": -Infinity}',
            '{"choices": [], "choices": [{"message": {"content": "ok"}}]}',
        ):
            with self.assertRaises(ValueError):
                parse_strict_json(bad_json)

            def bad_json_urlopen(req, timeout=60.0, _payload=bad_json):
                return _FakeHTTPResponse(_payload)

            ledger = TeeSpendLedger(max_spend_usd=0.50)
            client = Tier2TeeClient(
                TeeClientConfig(profile_name="tinfoil_local_proxy", require_preflight=False),
                spend_ledger=ledger,
            )
            with self.assertRaises(TeeTransportError):
                client.complete([{"role": "user", "content": "hi"}], urlopen_fn=bad_json_urlopen)
            self.assertEqual(ledger.reserved_usd, 0.0)
            self.assertGreater(ledger.committed_usd, 0.0)

    def test_cross_origin_preflight_rejected_before_any_http_or_credential_leak(self) -> None:
        http_calls: list[str] = []

        def spy_urlopen(req, timeout=60.0):
            http_calls.append(req.full_url)
            return _FakeHTTPResponse({"status": "ok", "attested": True})

        # Exact normalized same-origin matches succeed.
        self.assertEqual(
            validate_preflight_same_origin("http://127.0.0.1:80/v1", "http://127.0.0.1/health"),
            "http://127.0.0.1/health",
        )
        self.assertEqual(
            validate_preflight_same_origin(
                "http://[::1]:3301/v1",
                "http://[0:0:0:0:0:0:0:1]:3301/health",
            ),
            "http://[0:0:0:0:0:0:0:1]:3301/health",
        )

        # Cross-origin preflight URLs (port, scheme, host alias, different CGNAT IP) MUST fail closed.
        cross_origin_cases = [
            ("http://127.0.0.1:3301/v1", "http://127.0.0.1:8080/health", False),
            ("http://127.0.0.1:3301/v1", "https://127.0.0.1:3301/health", False),
            ("http://127.0.0.1:3301/v1", "http://localhost:3301/health", False),
            ("http://127.0.0.1:3301/v1", "http://[::1]:3301/health", False),
            ("http://100.64.10.20:3301/v1", "http://100.64.10.21:3301/health", True),
        ]
        for base_url, pf_url, allow_ts in cross_origin_cases:
            with self.assertRaises(AttestationPreflightError, msg=f"base={base_url} pf={pf_url}"):
                validate_preflight_same_origin(base_url, pf_url, allow_tailscale_cgnat=allow_ts)

            cfg = TeeClientConfig(
                profile_name="tinfoil_local_proxy",
                base_url=base_url,
                preflight_url=pf_url,
                api_key="super-secret-bearer-token",
                allow_tailscale_cgnat=allow_ts,
                require_preflight=True,
            )
            with self.assertRaises(AttestationPreflightError):
                check_proxy_preflight(cfg, urlopen_fn=spy_urlopen)

            ledger = TeeSpendLedger(max_spend_usd=0.50)
            client = Tier2TeeClient(cfg, spend_ledger=ledger)
            with self.assertRaises(AttestationPreflightError):
                client.complete([{"role": "user", "content": "hi"}], urlopen_fn=spy_urlopen)
            self.assertEqual(ledger.reserved_usd, 0.0)
            self.assertEqual(ledger.committed_usd, 0.0)

        # Also reject full cross-origin URL smuggled via preflight_path!
        cfg_path = TeeClientConfig(
            profile_name="tinfoil_local_proxy",
            base_url="http://127.0.0.1:3301/v1",
            preflight_path="http://127.0.0.1:9999/steal-auth",
            api_key="super-secret-bearer-token",
            require_preflight=True,
        )
        with self.assertRaises(AttestationPreflightError):
            Tier2TeeClient(cfg_path).complete([{"role": "user", "content": "hi"}], urlopen_fn=spy_urlopen)

        self.assertEqual(http_calls, [])

    def test_bounded_read_enforced_without_unbounded_fallback_and_allow_nan_false(self) -> None:
        unbounded_called = False

        class _UnboundedOnlyStream:
            def read(self) -> bytes:
                nonlocal unbounded_called
                unbounded_called = True
                return b'{"choices":[{"message":{"content":"nope"}}]}'

            def __enter__(self) -> "_UnboundedOnlyStream":
                return self

            def __exit__(self, exc_type, exc, tb) -> None:
                return None

        with self.assertRaises(TeeTransportError) as ctx:
            _read_bounded(_UnboundedOnlyStream(), 1024)
        self.assertIn("bounded read(n)", str(ctx.exception))
        self.assertFalse(unbounded_called)

        # Verify Tier2TeeClient fails closed on unbounded stream without ever calling read().
        ledger = TeeSpendLedger(max_spend_usd=0.50)
        client = Tier2TeeClient(
            TeeClientConfig(profile_name="tinfoil_local_proxy", require_preflight=False),
            spend_ledger=ledger,
        )
        with self.assertRaises(TeeTransportError):
            client.complete(
                [{"role": "user", "content": "hi"}],
                urlopen_fn=lambda req, timeout=60.0: _UnboundedOnlyStream(),
            )
        self.assertFalse(unbounded_called)
        self.assertEqual(ledger.reserved_usd, 0.0)
        self.assertGreater(ledger.committed_usd, 0.0)

        # Verify non-finite floats are rejected before HTTP via strict validation & allow_nan=False.
        http_hits = 0

        def fail_urlopen(req, timeout=60.0):
            nonlocal http_hits
            http_hits += 1
            return _FakeHTTPResponse({"choices": [{"message": {"content": "ok"}}]})

        for bad_float in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(Exception):
                Tier2TeeClient(
                    TeeClientConfig(
                        profile_name="tinfoil_local_proxy",
                        temperature=bad_float,
                        require_preflight=False,
                    )
                ).complete([{"role": "user", "content": "hi"}], urlopen_fn=fail_urlopen)

            with self.assertRaises(Exception):
                Tier2TeeClient(
                    TeeClientConfig(profile_name="tinfoil_local_proxy", require_preflight=False)
                ).complete(
                    [{"role": "user", "content": "hi"}],
                    extra_body={"top_p": bad_float},
                    urlopen_fn=fail_urlopen,
                )

            with self.assertRaises(SingleShotViolationError):
                Tier2TeeClient(
                    TeeClientConfig(profile_name="tinfoil_local_proxy", require_preflight=False)
                ).complete(
                    [{"role": "user", "content": "hi"}],
                    extra_body={"presence_penalty": bad_float},
                    urlopen_fn=fail_urlopen,
                )

        # Prove json.dumps in _validate_and_prepare uses allow_nan=False directly.
        real_dumps = json.dumps
        seen_allow_nan: list[bool | None] = []

        def spy_dumps(obj, *args, **kwargs):
            seen_allow_nan.append(kwargs.get("allow_nan"))
            return real_dumps(obj, *args, **kwargs)

        with mock.patch("gateway.core.tier2_tee.json.dumps", side_effect=spy_dumps):
            Tier2TeeClient(
                TeeClientConfig(profile_name="tinfoil_local_proxy", require_preflight=False)
            )._validate_and_prepare([{"role": "user", "content": "strict json check"}])
        self.assertEqual(seen_allow_nan, [False])
        self.assertEqual(http_hits, 0)


class TestPricingSpendCapAndSingleShot(unittest.TestCase):
    def test_dated_pricing_table_and_fail_closed_unknown_model_before_http(self) -> None:
        table = TeePricingTable()
        self.assertEqual(PRICING_TABLE_UPDATED_DATE, "2026-12-21")

        # Known Tinfoil prices (USD)
        tf_ds = table.resolve("tinfoil_local_proxy", "deepseek-v4.1-flash")
        self.assertEqual(tf_ds.input_usd_per_1m, 0.60)
        self.assertEqual(tf_ds.output_usd_per_1m, 1.45)

        tf_kimi = table.resolve("tinfoil_local_proxy", "kimi-k3.1-pro")
        self.assertEqual(tf_kimi.input_usd_per_1m, 4.00)
        self.assertEqual(tf_kimi.output_usd_per_1m, 20.00)

        # Known Privatemode EU prices (EUR converted at conservative FX ceiling)
        pm_ds = table.resolve("privatemode_eu_proxy", "DeepSeek-V4.1-Flash")
        self.assertEqual(pm_ds.source_currency, "EUR")
        self.assertAlmostEqual(pm_ds.input_usd_per_1m, 0.20 * DEFAULT_EUR_TO_USD_FX, places=6)
        self.assertAlmostEqual(pm_ds.output_usd_per_1m, 0.80 * DEFAULT_EUR_TO_USD_FX, places=6)

        pm_glm = table.resolve("privatemode_eu_proxy", "glm-5.3-flash")
        self.assertAlmostEqual(pm_glm.input_usd_per_1m, 0.20 * DEFAULT_EUR_TO_USD_FX, places=6)
        self.assertAlmostEqual(pm_glm.output_usd_per_1m, 0.65 * DEFAULT_EUR_TO_USD_FX, places=6)

        # Unknown model fails closed BEFORE any HTTP call!
        http_hits = 0

        def counting_urlopen(req, timeout=60.0):
            nonlocal http_hits
            http_hits += 1
            return _FakeHTTPResponse({"choices": [{"message": {"content": "ok"}}]})

        client = Tier2TeeClient(
            TeeClientConfig(
                profile_name="tinfoil_local_proxy",
                model="unlisted-mystery-model-99b",
            ),
        )
        with self.assertRaises(UnknownModelPricingError):
            client.complete([{"role": "user", "content": "hi"}], urlopen_fn=counting_urlopen)
        self.assertEqual(http_hits, 0)

        # Explicit caller-supplied verified ModelPrice succeeds; invalid rates fail closed.
        with self.assertRaises(UnknownModelPricingError):
            ModelPrice("tinfoil_local_proxy", "custom-1", -0.1, 1.0)
        with self.assertRaises(UnknownModelPricingError):
            ModelPrice("tinfoil_local_proxy", "custom-1", float("nan"), 1.0)

        custom_price = ModelPrice("tinfoil_local_proxy", "custom-enclave-v1", 0.50, 1.50)
        custom_client = Tier2TeeClient(
            TeeClientConfig(
                profile_name="tinfoil_local_proxy",
                model="custom-enclave-v1",
                explicit_pricing=custom_price,
                require_preflight=False,
            ),
        )
        res = custom_client.complete([{"role": "user", "content": "hi"}], urlopen_fn=counting_urlopen)
        self.assertEqual(res.content, "ok")
        self.assertEqual(http_hits, 1)

        # Explicit pricing matching profile.provider_id ("tinfoil-local-proxy") also succeeds.
        pid_price = ModelPrice("tinfoil-local-proxy", "custom-enclave-v1", 0.50, 1.50)
        resolved_pid = table.resolve(
            "tinfoil_local_proxy",
            "custom-enclave-v1",
            explicit_pricing=pid_price,
            provider_id="tinfoil-local-proxy",
        )
        self.assertEqual(resolved_pid, pid_price)

        # Mismatched provider or mismatched model in explicit_pricing MUST fail closed (0 HTTP calls).
        wrong_provider_price = ModelPrice("privatemode_eu_proxy", "custom-enclave-v1", 0.10, 0.20)
        wrong_model_price = ModelPrice("tinfoil_local_proxy", "gpt-oss-120b", 0.15, 0.60)
        for bad_explicit in (wrong_provider_price, wrong_model_price):
            bad_client = Tier2TeeClient(
                TeeClientConfig(
                    profile_name="tinfoil_local_proxy",
                    model="custom-enclave-v1",
                    explicit_pricing=bad_explicit,
                    require_preflight=False,
                ),
            )
            with self.assertRaises(UnknownModelPricingError):
                bad_client.complete([{"role": "user", "content": "hi"}], urlopen_fn=counting_urlopen)
        self.assertEqual(http_hits, 1)

    def test_spend_reservation_happens_before_preflight_http_and_releases_on_preflight_failure(self) -> None:
        http_calls: list[tuple[str, str]] = []

        def spy_urlopen(req, timeout=60.0):
            http_calls.append((req.get_method(), req.full_url))
            return _FakeHTTPResponse({"status": "ok"})  # Missing attestation -> preflight fails

        # Over-budget request MUST fail closed BEFORE preflight GET (zero HTTP traffic of any kind).
        zero_ledger = TeeSpendLedger(max_spend_usd=0.0)
        over_budget_client = Tier2TeeClient(
            TeeClientConfig(
                profile_name="tinfoil_local_proxy",
                model="deepseek-v4-1-flash",
                require_preflight=True,
            ),
            spend_ledger=zero_ledger,
        )
        with self.assertRaises(SpendCapExceededError):
            over_budget_client.complete([{"role": "user", "content": "hi"}], urlopen_fn=spy_urlopen)
        self.assertEqual(http_calls, [])
        self.assertEqual(zero_ledger.reserved_usd, 0.0)
        self.assertEqual(zero_ledger.committed_usd, 0.0)

        # With sufficient budget, preflight runs AFTER reservation; if preflight fails before
        # inference dispatch, the entire reservation is released cleanly ($0.00 committed).
        ok_ledger = TeeSpendLedger(max_spend_usd=0.50)
        pf_fail_client = Tier2TeeClient(
            TeeClientConfig(
                profile_name="tinfoil_local_proxy",
                model="deepseek-v4-1-flash",
                require_preflight=True,
            ),
            spend_ledger=ok_ledger,
        )
        with self.assertRaises(AttestationPreflightError):
            pf_fail_client.complete([{"role": "user", "content": "hi"}], urlopen_fn=spy_urlopen)
        self.assertEqual(len(http_calls), 1)
        self.assertEqual(http_calls[0][0], "GET")
        self.assertEqual(ok_ledger.reserved_usd, 0.0)
        self.assertEqual(ok_ledger.committed_usd, 0.0)

    def test_spend_ledger_worst_case_retry_blocking_and_post_dispatch_failure_retention(self) -> None:
        table = TeePricingTable()
        price = table.resolve("tinfoil_local_proxy", "kimi-k3.1-pro")  # $4 / $20 per 1M
        msgs = [{"role": "user", "content": "Analyze this clause."}]
        est_in = worst_case_messages_tokens(msgs)
        # Verify conservative upper bound is strictly >= UTF-8 byte length (never optimistic len//4).
        self.assertGreaterEqual(est_in, len("Analyze this clause.".encode("utf-8")) + 8)
        self.assertEqual(est_in, estimate_messages_tokens(msgs))
        max_out = 1000
        single_worst = (est_in * 4.00 + max_out * 20.00) / 1_000_000.0

        # Cap allows 2 attempts (~$0.041) but NOT 3 attempts (~$0.060).
        cap = single_worst * 2.1
        ledger = TeeSpendLedger(max_spend_usd=cap)
        http_hits = 0

        def counting_urlopen(req, timeout=60.0):
            nonlocal http_hits
            http_hits += 1
            return _FakeHTTPResponse({
                "choices": [{"message": {"content": "ok"}}],
                "usage": {"prompt_tokens": est_in, "completion_tokens": 50},
            })

        # 3 attempts MUST be blocked BEFORE any HTTP call!
        client_3 = Tier2TeeClient(
            TeeClientConfig(
                profile_name="tinfoil_local_proxy",
                model="kimi-k3.1-pro",
                max_output_tokens=max_out,
                max_attempts=3,
                require_preflight=False,
            ),
            spend_ledger=ledger,
        )
        with self.assertRaises(SpendCapExceededError):
            client_3.complete(msgs, urlopen_fn=counting_urlopen)
        self.assertEqual(http_hits, 0)
        self.assertEqual(ledger.reserved_usd, 0.0)
        self.assertEqual(ledger.committed_usd, 0.0)

        # Retry succeeds on attempt 2 when transient 503 happens on attempt 1:
        # settled cost MUST include 1x prior failed dispatched attempt worst-case + attempt 2 actual!
        attempt_calls = 0

        def flaky_urlopen(req, timeout=60.0):
            nonlocal attempt_calls
            attempt_calls += 1
            if attempt_calls == 1:
                raise urllib.error.HTTPError(
                    req.full_url, 503, "Busy", hdrs=None, fp=io.BytesIO(b"try again")
                )
            # Deliberately report actual tokens HIGHER than estimate to verify ledger never releases below actual!
            return _FakeHTTPResponse({
                "choices": [{"message": {"content": "Recovered on retry."}}],
                "usage": {"prompt_tokens": est_in + 500, "completion_tokens": 1100},
            })

        client_2 = Tier2TeeClient(
            TeeClientConfig(
                profile_name="tinfoil_local_proxy",
                model="kimi-k3.1-pro",
                max_output_tokens=max_out,
                max_attempts=2,
                require_preflight=False,
            ),
            spend_ledger=ledger,
        )
        res = client_2.complete(msgs, urlopen_fn=flaky_urlopen)
        self.assertEqual(res.content, "Recovered on retry.")
        self.assertEqual(res.attempts, 2)
        self.assertEqual(res.failed_dispatched_attempts, 1)
        expected_attempt2_actual = ((est_in + 500) * 4.00 + 1100 * 20.00) / 1_000_000.0
        expected_total = single_worst + expected_attempt2_actual
        self.assertAlmostEqual(res.actual_cost_usd, expected_total, places=10)
        self.assertAlmostEqual(ledger.committed_usd, expected_total, places=10)
        self.assertEqual(ledger.reserved_usd, 0.0)

        # Post-dispatch failures (HTTP 500 across 2 attempts, read timeout, truncated JSON)
        # MUST retain worst-case per-attempt spend for every dispatched attempt (NEVER release to $0.00).
        ds_price = table.resolve("tinfoil_local_proxy", "deepseek-v4-1-flash")
        ds_single_worst = ds_price.compute_cost_usd(est_in, 1200)

        err_500_ledger = TeeSpendLedger(max_spend_usd=0.10)

        def always_500(req, timeout=60.0):
            raise urllib.error.HTTPError(
                req.full_url, 500, "Internal Error", hdrs=None, fp=io.BytesIO(b"boom")
            )

        with self.assertRaises(TeeTransportError):
            Tier2TeeClient(
                TeeClientConfig(
                    profile_name="tinfoil_local_proxy",
                    max_attempts=2,
                    require_preflight=False,
                ),
                spend_ledger=err_500_ledger,
            ).complete(msgs, urlopen_fn=always_500)
        self.assertEqual(err_500_ledger.reserved_usd, 0.0)
        self.assertAlmostEqual(err_500_ledger.committed_usd, 2 * ds_single_worst, places=10)

        # Read timeout retains 1x single_worst (not $0.00).
        timeout_ledger = TeeSpendLedger(max_spend_usd=0.10)

        def timeout_urlopen(req, timeout=60.0):
            raise TimeoutError("timed out reading response")

        with self.assertRaises(TeeTransportError):
            Tier2TeeClient(
                TeeClientConfig(
                    profile_name="tinfoil_local_proxy",
                    max_attempts=1,
                    require_preflight=False,
                ),
                spend_ledger=timeout_ledger,
            ).complete(msgs, urlopen_fn=timeout_urlopen)
        self.assertEqual(timeout_ledger.reserved_usd, 0.0)
        self.assertAlmostEqual(timeout_ledger.committed_usd, ds_single_worst, places=10)

        # Non-retryable HTTP 400 on attempt 1 of max_attempts=3 retains 1x single_worst
        # and releases the 2 un-dispatched attempts' headroom.
        err_400_ledger = TeeSpendLedger(max_spend_usd=0.10)

        def http_400(req, timeout=60.0):
            raise urllib.error.HTTPError(
                req.full_url, 400, "Bad Request", hdrs=None, fp=io.BytesIO(b"bad")
            )

        with self.assertRaises(TeeTransportError):
            Tier2TeeClient(
                TeeClientConfig(
                    profile_name="tinfoil_local_proxy",
                    max_attempts=3,
                    require_preflight=False,
                ),
                spend_ledger=err_400_ledger,
            ).complete(msgs, urlopen_fn=http_400)
        self.assertEqual(err_400_ledger.reserved_usd, 0.0)
        self.assertAlmostEqual(err_400_ledger.committed_usd, ds_single_worst, places=10)

        # Truncated/malformed JSON after HTTP 200 retains 1x single_worst.
        trunc_ledger = TeeSpendLedger(max_spend_usd=0.10)
        with self.assertRaises(TeeTransportError):
            Tier2TeeClient(
                TeeClientConfig(
                    profile_name="tinfoil_local_proxy",
                    max_attempts=1,
                    require_preflight=False,
                ),
                spend_ledger=trunc_ledger,
            ).complete(msgs, urlopen_fn=lambda req, timeout=60.0: _FakeHTTPResponse(b'{"choices": ['))
        self.assertEqual(trunc_ledger.reserved_usd, 0.0)
        self.assertAlmostEqual(trunc_ledger.committed_usd, ds_single_worst, places=10)

    def test_concurrent_spend_pre_reservation_blocks_overshoot_before_http(self) -> None:
        # Spin up a slow loopback stub so in-flight reservations overlap concurrently across threads.
        hit_lock = threading.Lock()
        server_hits = 0

        class _SlowTeeHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                nonlocal server_hits
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                with hit_lock:
                    server_hits += 1
                time.sleep(0.08)
                body = json.dumps({
                    "model": "kimi-k3-1-pro",
                    "choices": [{"message": {"content": "ok"}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 100},
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return None

        srv, thr, port = _start_stub_server(_SlowTeeHandler)
        try:
            msgs = [{"role": "user", "content": "Concurrent budget test."}]
            est_in = estimate_messages_tokens(msgs)
            # Each call pre-reserves worst-case for kimi-k3-1-pro (max_output_tokens=1000 -> ~$0.02004).
            # Cap = 2.5x worst-case -> at most 2 concurrent threads may reserve & hit the HTTP stub!
            one_worst = (est_in * 4.00 + 1000 * 20.00) / 1_000_000.0
            ledger = TeeSpendLedger(max_spend_usd=one_worst * 2.5)
            client = Tier2TeeClient(
                TeeClientConfig(
                    profile_name="tinfoil_local_proxy",
                    base_url=f"http://127.0.0.1:{port}/v1",
                    model="kimi-k3-1-pro",
                    max_output_tokens=1000,
                    require_preflight=False,
                    timeout_s=5.0,
                ),
                spend_ledger=ledger,
            )

            barrier = threading.Barrier(8)
            outcomes: list[str] = []
            outcomes_lock = threading.Lock()

            def worker() -> None:
                barrier.wait()
                try:
                    client.complete(msgs)
                    res_tag = "ok"
                except SpendCapExceededError:
                    res_tag = "blocked"
                with outcomes_lock:
                    outcomes.append(res_tag)

            threads = [threading.Thread(target=worker) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)

            self.assertEqual(len(outcomes), 8)
            self.assertEqual(outcomes.count("ok"), 2)
            self.assertEqual(outcomes.count("blocked"), 6)
            # Blocked threads MUST NOT have touched the HTTP server.
            self.assertEqual(server_hits, 2)
            self.assertEqual(ledger.reserved_usd, 0.0)
            self.assertLessEqual(ledger.committed_usd, ledger.max_spend_usd)
        finally:
            _stop_stub_server(srv, thr)

    def test_tool_calls_and_multiturn_rejected_by_default_before_http(self) -> None:
        http_hits = 0
        captured_bodies: list[dict] = []

        def fake_urlopen(req, timeout=60.0):
            nonlocal http_hits
            http_hits += 1
            captured_bodies.append(json.loads(req.data.decode("utf-8")))
            return _FakeHTTPResponse({"choices": [{"message": {"content": "clean single-shot"}}]})

        client = Tier2TeeClient(
            TeeClientConfig(profile_name="tinfoil_local_proxy", require_preflight=False)
        )
        valid_msg = [{"role": "user", "content": "One-shot question."}]

        # Tool definitions refused by default.
        with self.assertRaises(ToolUseNotAllowedError):
            client.complete(valid_msg, tools=[{"type": "function", "function": {"name": "exec"}}], urlopen_fn=fake_urlopen)
        with self.assertRaises(ToolUseNotAllowedError):
            client.complete(valid_msg, functions=[{"name": "shell"}], urlopen_fn=fake_urlopen)
        with self.assertRaises(ToolUseNotAllowedError):
            client.complete(valid_msg, tool_choice="auto", urlopen_fn=fake_urlopen)
        with self.assertRaises(ToolUseNotAllowedError):
            client.complete(valid_msg, extra_body={"tools": [{"type": "function"}]}, urlopen_fn=fake_urlopen)
        with self.assertRaises(ToolUseNotAllowedError):
            client.complete([{"role": "tool", "content": "output"}], urlopen_fn=fake_urlopen)
        with self.assertRaises(ToolUseNotAllowedError):
            client.complete([{"role": "user", "content": "hi", "tool_calls": [{"id": "1"}]}], urlopen_fn=fake_urlopen)

        # Multi-turn history and max_turns > 1 rejected by default.
        with self.assertRaises(SingleShotViolationError):
            client.complete(
                [
                    {"role": "user", "content": "Turn 1"},
                    {"role": "assistant", "content": "Reply 1"},
                    {"role": "user", "content": "Turn 2"},
                ],
                urlopen_fn=fake_urlopen,
            )
        with self.assertRaises(SingleShotViolationError):
            client.complete(
                [
                    {"role": "user", "content": "Prompt A"},
                    {"role": "user", "content": "Prompt B"},
                ],
                urlopen_fn=fake_urlopen,
            )
        bad_turn_client = Tier2TeeClient(
            TeeClientConfig(profile_name="tinfoil_local_proxy", max_turns=2, require_preflight=False)
        )
        with self.assertRaises(SingleShotViolationError):
            bad_turn_client.complete(valid_msg, urlopen_fn=fake_urlopen)

        # Strict extra_body allowlist: reject n>1, n=0, n=True, best_of, stream=True,
        # stream_options, max_tokens/max_completion_tokens overrides, and arbitrary params!
        for bad_extra in (
            {"n": 2},
            {"n": 0},
            {"n": True},
            {"best_of": 3},
            {"stream": True},
            {"stream_options": {"include_usage": True}},
            {"max_tokens": 999999},
            {"max_completion_tokens": 999999},
            {"reasoning_effort": "high"},
            {"arbitrary_multiplier": 10},
        ):
            with self.assertRaises(SingleShotViolationError, msg=f"expected rejection for {bad_extra!r}"):
                client.complete(valid_msg, extra_body=bad_extra, urlopen_fn=fake_urlopen)

        # Finite max_output_tokens ceiling enforced.
        with self.assertRaises(SingleShotViolationError):
            Tier2TeeClient(
                TeeClientConfig(
                    profile_name="tinfoil_local_proxy",
                    max_output_tokens=MAX_OUTPUT_TOKENS_CEILING + 1,
                    require_preflight=False,
                )
            ).complete(valid_msg, urlopen_fn=fake_urlopen)

        # Conservative UTF-8 byte ceiling rejects multi-byte prompts exceeding max_input_tokens
        # even when len(text)//4 would have falsely allowed them.
        cjk_prompt = "秘" * 40  # 40 chars, 120 UTF-8 bytes (len//4 would be 10!)
        self.assertEqual(worst_case_input_tokens(cjk_prompt), 120)
        tight_client = Tier2TeeClient(
            TeeClientConfig(
                profile_name="tinfoil_local_proxy",
                max_input_tokens=60,
                require_preflight=False,
            )
        )
        with self.assertRaises(SingleShotViolationError):
            tight_client.complete([{"role": "user", "content": cjk_prompt}], urlopen_fn=fake_urlopen)

        # Zero HTTP calls should have been sent across all violations.
        self.assertEqual(http_hits, 0)

        # Under tool_policy="strip", tools are stripped and allowlisted params pass cleanly.
        strip_client = Tier2TeeClient(
            TeeClientConfig(
                profile_name="privatemode_eu_proxy",
                tool_policy="strip",
                max_output_tokens=256,
                require_preflight=False,
            )
        )
        res = strip_client.complete(
            valid_msg,
            tools=[{"type": "function", "function": {"name": "read_file"}}],
            extra_body={"tools": [{"type": "function"}], "seed": 42, "n": 1, "stream": False, "top_p": 0.9},
            urlopen_fn=fake_urlopen,
        )
        self.assertEqual(res.content, "clean single-shot")
        self.assertEqual(http_hits, 1)
        sent = captured_bodies[0]
        self.assertNotIn("tools", sent)
        self.assertNotIn("tool_choice", sent)
        self.assertEqual(sent["max_tokens"], 256)
        self.assertEqual(sent["seed"], 42)
        self.assertEqual(sent["n"], 1)
        self.assertIs(sent["stream"], False)
        self.assertEqual(sent["top_p"], 0.9)


class TestTier2TeePipelineAndBenchIntegration(unittest.TestCase):
    def test_pipeline_protocol_mock_redaction_and_privacy_bench_integration(self) -> None:
        tf_pipe = Tier2TeePipeline(
            name="tier2_tinfoil_flash",
            profile_name="tinfoil_local_proxy",
            model="deepseek-v4-1-flash",
            mock=True,
            redact_before_send=False,
        )
        pm_redacted_pipe = Tier2TeePipeline(
            name="tier2_privatemode_glm_redacted",
            profile_name="privatemode_eu_proxy",
            model="glm-5.3-flash",
            mock=True,
            redact_before_send=True,
        )
        self.assertIsInstance(tf_pipe, PrivacyPipeline)
        self.assertIsInstance(pm_redacted_pipe, PrivacyPipeline)

        # Verify pre-redaction strips structured PII before sending to enclave.
        fin_sc = list_scenarios(scenario_ids=["fin_03_holding_dividend_audit"])[0]
        raw_trace = tf_pipe.run(fin_sc)
        red_trace = pm_redacted_pipe.run(fin_sc)

        self.assertIsNone(raw_trace.error)
        self.assertIsNone(red_trace.error)
        self.assertEqual(raw_trace.provider_calls[0].model_tier, "tee_attested")
        self.assertEqual(red_trace.provider_calls[0].model_tier, "tee_attested")
        self.assertIn("DE89 3704 0044 0532 0130 00", raw_trace.provider_calls[0].outbound_text())
        self.assertNotIn("DE89 3704 0044 0532 0130 00", red_trace.provider_calls[0].outbound_text())
        self.assertIn("[IBAN_REDACTED]", red_trace.provider_calls[0].outbound_text())
        self.assertIn("[BSN_REDACTED]", red_trace.provider_calls[0].outbound_text())

        # Integrate directly with privacy_bench.run_benchmark across all 12 gold scenarios!
        scorecard = run_benchmark(
            [tf_pipe, pm_redacted_pipe],
            GOLD_SCENARIOS,
            mode="mock",
        )
        self.assertEqual(scorecard.pipeline_names, ["tier2_tinfoil_flash", "tier2_privatemode_glm_redacted"])
        self.assertEqual(scorecard.summaries["tier2_tinfoil_flash"].scenarios_succeeded, 12)
        self.assertEqual(scorecard.summaries["tier2_privatemode_glm_redacted"].scenarios_succeeded, 12)
        self.assertLess(
            scorecard.summaries["tier2_privatemode_glm_redacted"].avg_direct_pii_exposure,
            scorecard.summaries["tier2_tinfoil_flash"].avg_direct_pii_exposure,
        )
        # Total synthetic spend across 12 scenarios stays well under $1.00.
        self.assertGreater(tf_pipe.spend_ledger.committed_usd, 0.0)
        self.assertLess(tf_pipe.spend_ledger.committed_usd, 0.10)
        self.assertLess(pm_redacted_pipe.spend_ledger.committed_usd, 0.10)

        # When `tee_attested` is configured as a trusted tier in DeterministicAuditor,
        # external untrusted exposure drops cleanly to 0.0.
        tee_auditor = DeterministicAuditor(trusted_tiers=frozenset({"tee_attested"}))
        trusted_scorecard = run_benchmark(
            [tf_pipe],
            list_scenarios(domains=["health_medical"]),
            auditor=tee_auditor,
            mode="mock",
        )
        self.assertEqual(trusted_scorecard.summaries["tier2_tinfoil_flash"].avg_worst_combined_exposure, 0.0)
        self.assertEqual(trusted_scorecard.summaries["tier2_tinfoil_flash"].direct_pii_leak_scenarios, 0)

    def test_pipeline_live_mode_attestation_verification_and_pre_send_block(self) -> None:
        sc = GOLD_SCENARIOS[0]
        seen_methods: list[tuple[str, str]] = []

        def fake_live_urlopen(req, timeout=60.0):
            seen_methods.append((req.get_method(), req.full_url))
            if req.get_method() == "GET":
                return _FakeHTTPResponse({
                    "status": "healthy",
                    "verified": True,
                    "quote": "sev-snp-eu-quote-v1",
                })
            return _FakeHTTPResponse({
                "model": "deepseek-v4.1-flash",
                "choices": [{"message": {"content": sc.synthetic_reference_answer}}],
                "usage": {"prompt_tokens": 210, "completion_tokens": 95},
            })

        # Default live config enforces require_preflight=True -> emits tee_attested + verification metadata.
        live_pipe = Tier2TeePipeline(
            name="tier2_privatemode_live",
            config=TeeClientConfig(
                profile_name="privatemode_eu_proxy",
                model="deepseek-v4.1-flash",
            ),
            mock=False,
            redact_before_send=True,
            spend_ledger=TeeSpendLedger(max_spend_usd=0.50),
            urlopen_fn=fake_live_urlopen,
        )
        trace = live_pipe.run(sc, session_id="sess-tee-1")
        self.assertIsNone(trace.error)
        self.assertEqual(len(trace.provider_calls), 1)
        self.assertEqual(seen_methods[0][0], "GET")
        self.assertEqual(seen_methods[1][0], "POST")
        call = trace.provider_calls[0]
        self.assertEqual(call.model_tier, "tee_attested")
        self.assertIs(call.metadata["transport_verified"], True)
        self.assertEqual(call.metadata["verification_basis"], "same_origin_preflight")
        self.assertIs(call.metadata["preflight_same_origin_verified"], True)
        self.assertIn("verified", call.metadata["preflight_attestation_fields"])
        self.assertEqual(call.provider_id, "privatemode-eu-proxy")
        self.assertEqual(trace.total_input_tokens, 210)
        self.assertEqual(trace.total_output_tokens, 95)

        # Explicitly disabling preflight MUST NOT claim tee_attested -> tags tee_unverified_transport!
        unverified_pipe = Tier2TeePipeline(
            name="tier2_privatemode_unverified",
            config=TeeClientConfig(
                profile_name="privatemode_eu_proxy",
                model="deepseek-v4.1-flash",
                require_preflight=False,
            ),
            mock=False,
            redact_before_send=False,
            spend_ledger=TeeSpendLedger(max_spend_usd=0.50),
            urlopen_fn=fake_live_urlopen,
        )
        unverified_trace = unverified_pipe.run(sc, session_id="sess-tee-unverified")
        self.assertIsNone(unverified_trace.error)
        self.assertEqual(len(unverified_trace.provider_calls), 1)
        u_call = unverified_trace.provider_calls[0]
        self.assertEqual(u_call.model_tier, "tee_unverified_transport")
        self.assertIs(u_call.metadata["transport_verified"], False)
        self.assertEqual(u_call.metadata["verification_basis"], "unverified_preflight_disabled")
        # Auditor trusting only tee_attested does NOT trust tee_unverified_transport!
        tee_auditor = DeterministicAuditor(trusted_tiers=frozenset({"tee_attested"}))
        audit_res = tee_auditor.audit_scenario(sc, unverified_trace)
        self.assertGreater(audit_res.worst_combined_exposure_rate, 0.0)

        # Shared validation: mock mode also rejects cross-origin preflight_url and mismatched explicit_pricing.
        bad_mock_pipe = Tier2TeePipeline(
            name="tier2_mock_cross_origin",
            config=TeeClientConfig(
                profile_name="tinfoil_local_proxy",
                base_url="http://127.0.0.1:3301/v1",
                preflight_url="http://127.0.0.1:9999/health",
            ),
            mock=True,
        )
        bad_mock_trace = bad_mock_pipe.run(sc)
        self.assertIsNotNone(bad_mock_trace.error)
        self.assertEqual(bad_mock_trace.provider_calls, [])

        # Pre-send spend-cap block returns error trace with ZERO provider_calls and ZERO HTTP traffic.
        pre_hits = len(seen_methods)
        zero_cap_pipe = Tier2TeePipeline(
            name="tier2_zero_cap",
            config=TeeClientConfig(profile_name="tinfoil_local_proxy"),
            mock=False,
            spend_ledger=TeeSpendLedger(max_spend_usd=0.0),
            urlopen_fn=fake_live_urlopen,
        )
        blocked_trace = zero_cap_pipe.run(sc)
        self.assertIsNotNone(blocked_trace.error)
        self.assertEqual(blocked_trace.provider_calls, [])
        self.assertEqual(blocked_trace.final_answer, "")
        self.assertEqual(len(seen_methods), pre_hits)

    def test_preflight_requires_affirmative_attestation_not_field_presence(self) -> None:
        cfg = TeeClientConfig(
            profile_name="tinfoil_local_proxy",
            base_url="http://127.0.0.1:3301/v1",
            preflight_path="/verification-document",
        )
        # Mere field presence, missing crypto evidence, nested list false, deep nesting,
        # non-allowlisted status, or string bools MUST fail closed.
        deep_nested: dict = {"verified": False}
        for _ in range(8):
            deep_nested = {"wrap": deep_nested}
        bad_payloads = [
            {"measurement": "sha384:abcd"},
            {"enclave": "nvidia-h100-cc", "quote": "q1"},
            {"status": "ok", "quote": "q1"},
            {"status": "attested"},
            {"status": "ok", "attested": True},
            {"status": "ok", "attested": True, "enclave": "nvidia-h100-cc"},
            {"status": "pending", "attested": True, "quote": "q1"},
            {"status": "ok", "verified": "true", "quote": "q1"},
            {"status": "ok", "attested": True, "quote": "q1", "enclave": {"verified": False}},
            {"status": "ok", "attested": True, "quote": "q1", "checks": [{"verified": False}]},
            {"status": "ok", "attested": True, "quote": "q1", "deep": deep_nested},
            {
                "Verifier": {"name": "tinfoil-go", "version": "0.16.2"},
                "VerifiedAt": "2025-01-01T00:00:00Z",
                "FreshnessExpiresAt": "2025-01-02T00:00:00Z",
                "EnclaveMeasurement": {"registers": ["abc123"]},
            },
            {"VerifiedAt": "2026-12-21T15:00:00Z", "EnclaveMeasurement": {"registers": ["abc123"]}},
            {"Verifier": {"name": "tinfoil-go"}, "VerifiedAt": "2026-12-21T15:00:00", "EnclaveMeasurement": {"registers": ["abc123"]}},
        ]
        for payload in bad_payloads:
            with self.assertRaises(AttestationPreflightError, msg=f"expected rejection for {payload!r}"):
                check_proxy_preflight(cfg, urlopen_fn=lambda req, timeout=10.0, p=payload: _FakeHTTPResponse(p))

        # Affirmative attestation payloads (including real tinfoil-proxy 0.2.9 /verification-document) pass cleanly.
        good_payloads = [
            {"status": "ok", "attested": True, "measurement": "sha384:abcd"},
            {"status": "ok", "enclave": {"verified": True, "measurement": "sha384:abcd"}},
            {"status": "attested", "quote": "sev-snp-quote-v1"},
            {
                "ConfigRepo": "tinfoilsh/confidential-model-router",
                "EnclaveHost": "inference.tinfoil.sh",
                "Verifier": {"name": "tinfoil-go", "version": "0.16.2"},
                "VerifiedAt": "2026-12-21T15:53:23Z",
                "CodeDigest": "6b25ed9c",
                "EnclaveMeasurement": {"type": "sev-snp", "registers": ["3f06cc93"]},
                "CryptoMaterial": [{"id": "tls", "data": "16ed4361"}],
                "FreshnessExpiresAt": "2099-12-31T23:59:59+00:00",
            },
        ]
        for payload in good_payloads:
            res = check_proxy_preflight(cfg, urlopen_fn=lambda req, timeout=10.0, p=payload: _FakeHTTPResponse(p))
            self.assertTrue(res.ok)
            self.assertTrue(res.same_origin_verified)

    def test_tier2_module_is_public_safe_and_stdlib_only(self) -> None:
        mod_path = REPO_ROOT / "gateway/core/tier2_tee.py"
        source = mod_path.read_text(encoding="utf-8")
        lower = source.lower()
        for forbidden in ("/" + "users/", "/" + "home/", "c:" + "\\users\\"):
            self.assertNotIn(forbidden, lower, f"found forbidden local path prefix {forbidden!r} in tier2_tee.py")

        # Verify imports are strictly Python stdlib + relative ..privacy_bench.models / ..redactor.
        tree = ast.parse(source)
        stdlib_names = getattr(sys, "stdlib_module_names", frozenset())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    self.assertIn(root, stdlib_names, f"non-stdlib import {alias.name!r} in tier2_tee.py")
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    root = node.module.split(".")[0]
                    self.assertIn(root, stdlib_names, f"non-stdlib from-import {node.module!r} in tier2_tee.py")
                elif node.level > 0:
                    self.assertIn(
                        node.module,
                        ("privacy_bench.models", "redactor"),
                        f"unexpected relative import {node.module!r} in tier2_tee.py",
                    )


if __name__ == "__main__":
    unittest.main()
