#!/usr/bin/env python3
"""Comprehensive unit tests for `gateway.core` (Wave 2 Track A)."""

from __future__ import annotations

import ast
import dataclasses
import http.server
import io
import json
import math
import os
import re
import struct
import sys
import threading
import unittest
import urllib.request
import zipfile
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway import core  # noqa: E402
from gateway.core import (  # noqa: E402
    AUDIT_SCHEMA_VERSION,
    BudgetExceededError,
    ContractValidationError,
    EgressBlockedError,
    EgressPolicyError,
    FORCED_LOCAL_FALLBACK,
    GatewayAuditRecord,
    LocalUnavailableError,
    ModelPricing,
    NoRedirectHandler,
    Preset,
    PRIVACY_MCP_PROTOCOL_VERSIONS,
    PRIVACY_MCP_TOOL_NAMES,
    PrivacyMcpHandlers,
    PrivacyMcpServer,
    PrivacyRouter,
    RequestEnvelope,
    RoutingDecision,
    SchemaExecutionError,
    SchemaExecutionResult,
    SchemaLeakError,
    SensitivityLevel,
    SpendBudget,
    SpendError,
    SpendGuard,
    SpendReservation,
    SqlPolicyViolationError,
    Tier,
    TierAvailability,
    USER_PRESETS,
    UnknownPricingError,
    VALID_PRESETS,
    VALID_SANDBOX_HARNESS_MODES,
    build_safe_opener,
    classify_sensitivity,
    enforce_local_fallback_policy,
    evaluate_declarative_rubric,
    execute_restricted_sqlite,
    extract_sanitized_schema,
    load_tabular_bytes,
    render_placeholder_template,
    validate_egress_url,
)

CORE_DIR = Path(core.__file__).resolve().parent
TRACK_A_MODULES = (
    "__init__",
    "contracts",
    "diagnostics",
    "diff_risk",
    "document_reader",
    "egress",
    "encoded_scanner",
    "gliner_learner",
    "router",
    "schema_exec",
    "masked_mirror",
    "privacy_mcp",
    "reconciler_review",
    "rules_inheritance",
    "sandbox_bridge",
    "sandbox_cli",
    "tee_subagent",
    "vision_reader",
    "web_search",
    "browser_agent",
    "desktop_agent",
    "keystore",
    "launcher",
    "tool_restore",
)


class CoreDagAndPurityTests(unittest.TestCase):
    """Verify strict acyclic DAG, stdlib-only imports, and zero private strings/paths in `core/`."""

    def test_core_modules_form_strict_acyclic_dag(self) -> None:
        allowed_internal_deps: dict[str, set[str]] = {
            "contracts": set(),
            "diagnostics": {
                "airlock",
                "contracts",
                "control_center",
                "egress",
                "entity_seeder",
                "keystore",
                "launcher",
                "masked_mirror",
                "proxy",
                "router",
                "telemetry",
                "tool_restore",
            },
            "diff_risk": {"router"},
            "document_reader": {"contracts", "telemetry"},
            "egress": {"contracts"},
            "encoded_scanner": {"router"},
            "gliner_learner": {
                "contracts",
                "control_center",
                "masked_mirror",
                "person_scorer",
                "router",
                "telemetry",
            },
            "keystore": {"contracts", "telemetry"},
            "launcher": {"contracts", "egress", "proxy", "telemetry"},
            "router": {"contracts", "egress"},
            "schema_exec": {"contracts"},
            "masked_mirror": {"airlock", "contracts", "diff_risk", "entity_seeder", "keystore", "router", "telemetry"},
            "privacy_mcp": {
                "airlock",
                "contracts",
                "control_center",
                "desktop_agent",
                "document_reader",
                "keystore",
                "masked_mirror",
                "schema_exec",
                "telemetry",
                "tee_subagent",
                "vision_reader",
                "web_search",
            },
            "reconciler_review": {"contracts", "diff_risk", "egress", "keystore"},
            "rules_inheritance": {"airlock", "contracts", "masked_mirror", "telemetry"},
            "sandbox_bridge": {
                "airlock",
                "contracts",
                "control_center",
                "diff_risk",
                "egress",
                "keystore",
                "masked_mirror",
                "privacy_mcp",
                "reconciler_review",
                "sandbox_cli",
                "telemetry",
                "tee_subagent",
                "tool_restore",
                "vision_reader",
            },
            "sandbox_cli": {
                "contracts",
                "control_center",
                "document_reader",
                "keystore",
                "masked_mirror",
                "privacy_mcp",
                "telemetry",
            },
            "tee_subagent": {
                "airlock",
                "contracts",
                "control_center",
                "egress",
                "keystore",
                "masked_mirror",
                "telemetry",
            },
            "vision_reader": {"airlock", "contracts", "egress", "keystore", "telemetry"},
            "tool_restore": {"airlock", "contracts", "telemetry", "vision_reader"},
            "web_search": {"airlock", "contracts", "egress", "keystore", "telemetry"},
            "browser_agent": {"contracts", "egress", "keystore", "telemetry"},
            "desktop_agent": {"airlock", "contracts", "telemetry"},
            "__init__": {
                "airlock",
                "browser_agent",
                "contracts",
                "control_center",
                "dashboard",
                "desktop_agent",
                "diagnostics",
                "diff_risk",
                "document_reader",
                "egress",
                "encoded_scanner",
                "entity_seeder",
                "gliner_learner",
                "keystore",
                "launcher",
                "masked_mirror",
                "privacy_mcp",
                "reconciler_review",
                "router",
                "sandbox_bridge",
                "sandbox_cli",
                "schema_exec",
                "telemetry",
                "tee_subagent",
                "tool_restore",
                "vision_reader",
                "web_search",
            },
        }
        for mod_name in TRACK_A_MODULES:
            path = CORE_DIR / f"{mod_name}.py"
            self.assertTrue(path.is_file(), f"Missing core module: {path}")
            tree = ast.parse(path.read_text(encoding="utf-8"))
            found_internal: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    if node.level > 1:
                        self.fail(f"{mod_name}.py must not perform parent-package relative imports (level={node.level})")
                    if node.level == 1:
                        if node.module:
                            found_internal.add(node.module.split(".")[0])
                        else:
                            found_internal.update(alias.name for alias in node.names)
                    elif node.level == 0 and node.module:
                        top = node.module.split(".")[0]
                        self.assertIn(
                            top,
                            sys.stdlib_module_names,
                            f"{mod_name}.py imports non-stdlib module {node.module!r}",
                        )
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertIn(
                            top,
                            sys.stdlib_module_names,
                            f"{mod_name}.py imports non-stdlib module {alias.name!r}",
                        )

            unexpected = found_internal - allowed_internal_deps[mod_name]
            self.assertEqual(
                unexpected,
                set(),
                f"{mod_name}.py violated core DAG; unexpected internal imports: {sorted(unexpected)}",
            )

    def test_core_exports_privacy_mcp_and_harness_modes(self) -> None:
        self.assertTrue(callable(PrivacyMcpServer))
        self.assertTrue(callable(PrivacyMcpHandlers))
        self.assertEqual(PRIVACY_MCP_PROTOCOL_VERSIONS, ("2025-03-26", "2024-11-05"))
        self.assertEqual(len(PRIVACY_MCP_TOOL_NAMES), 14)
        self.assertIn("read_document", PRIVACY_MCP_TOOL_NAMES)
        self.assertIn("sandbox_exec", PRIVACY_MCP_TOOL_NAMES)
        self.assertIn("spawn_subagent", PRIVACY_MCP_TOOL_NAMES)
        self.assertIn("ask_private_files", PRIVACY_MCP_TOOL_NAMES)
        self.assertEqual(VALID_SANDBOX_HARNESS_MODES, ("portable", "native_antigravity", "auto"))

    def test_core_modules_contain_zero_private_strings_or_paths(self) -> None:
        # Ensure `core/` is 100% generic and ready to mirror byte-for-byte to public repos.
        forbidden_patterns = (
            r"/" + r"(?:Users|home)/",
            r"routing\.toml",
            r"infra\.routines",
        )
        compiled = [re.compile(pat, re.IGNORECASE) for pat in forbidden_patterns]
        for mod_name in TRACK_A_MODULES:
            source = (CORE_DIR / f"{mod_name}.py").read_text(encoding="utf-8")
            for pat in compiled:
                self.assertIsNone(
                    pat.search(source),
                    f"Purity violation: {mod_name}.py matched forbidden private pattern {pat.pattern!r}",
                )


class ContractsTests(unittest.TestCase):
    """Validate core enums, dataclasses, strict schemas, and absence of raw STRICT bypass flags."""

    def test_enums_and_presets_complete(self) -> None:
        self.assertEqual(
            {t.name for t in Tier},
            {
                "TIER_0_SCHEMA_EXEC",
                "TIER_1_LOCAL",
                "TIER_3A_AIRLOCK",
            },
        )
        self.assertEqual(USER_PRESETS, ("local", "safe-frontier"))
        self.assertEqual(VALID_PRESETS, ("auto", "local", "safe-frontier"))
        self.assertEqual([p.value for p in Preset], ["auto", "local", "safe-frontier"])
        self.assertEqual(
            [s.value for s in SensitivityLevel],
            ["low", "medium", "high", "strict"],
        )
        self.assertLess(SensitivityLevel.LOW.rank, SensitivityLevel.MEDIUM.rank)
        self.assertLess(SensitivityLevel.MEDIUM.rank, SensitivityLevel.HIGH.rank)
        self.assertLess(SensitivityLevel.HIGH.rank, SensitivityLevel.STRICT.rank)

    def test_request_envelope_has_no_raw_strict_bypass_field_and_rejects_bypass_metadata(self) -> None:
        field_names = {f.name for f in dataclasses.fields(RequestEnvelope)}
        for forbidden in (
            "allow_raw_egress",
            "unsafe_allow_raw_egress",
            "bypass_strict",
            "raw_strict_bypass",
            "skip_egress_guard",
        ):
            self.assertNotIn(forbidden, field_names)
            with self.assertRaises(ContractValidationError):
                RequestEnvelope(request_id="req-1", prompt="Hello", metadata={forbidden: True})

    def test_request_envelope_validation(self) -> None:
        env = RequestEnvelope(request_id="req-1", prompt="Summarize", preset="safe-frontier", sensitivity="high")
        self.assertEqual(env.preset, Preset.SAFE_FRONTIER)
        self.assertEqual(env.sensitivity, SensitivityLevel.HIGH)

        with self.assertRaises(ContractValidationError):
            RequestEnvelope(request_id="", prompt="Hello")
        with self.assertRaises(ContractValidationError):
            RequestEnvelope(request_id="req-2", prompt="   ")
        with self.assertRaises(ContractValidationError):
            RequestEnvelope(request_id="req-3", prompt="Hello", preset="raw-cloud")
        with self.assertRaises(ContractValidationError):
            RequestEnvelope(request_id="req-4", prompt="Hello", sensitivity="top-secret")
        with self.assertRaises(ContractValidationError):
            RequestEnvelope(request_id="req-5", prompt="Hello", max_latency_ms=0)
        with self.assertRaises(ContractValidationError):
            RequestEnvelope(request_id="req-6", prompt="Hello", max_latency_ms=True)  # type: ignore[arg-type]

    def test_routing_decision_and_audit_record_validation(self) -> None:
        # Local-only decisions must have fallback_policy == "none".
        with self.assertRaises(ContractValidationError):
            RoutingDecision(
                tier=Tier.TIER_1_LOCAL,
                preset=Preset.LOCAL,
                reason="local",
                leaves_machine_summary="zero egress",
                fallback_policy="frontier",
                estimated_max_cost_usd=0.0,
            )

        decision = RoutingDecision(
            tier=Tier.TIER_1_LOCAL,
            preset=Preset.LOCAL,
            reason="On-device local model",
            leaves_machine_summary="Zero bytes leave local hardware.",
            fallback_policy="none",
            estimated_max_cost_usd=0.0,
            detected_sensitivity=SensitivityLevel.STRICT,
        )
        audit = GatewayAuditRecord(
            trace_id="tr_abcdef123456",
            timestamp_iso="2026-12-21T12:00:00Z",
            request_id="req-1",
            routing=decision,
            outcome="ok",
        )
        self.assertEqual(audit.schema_version, "gateway_audit.v2")
        self.assertEqual(audit.to_dict()["schema_version"], AUDIT_SCHEMA_VERSION)

        # Reject wrong schema version.
        with self.assertRaises(ContractValidationError):
            GatewayAuditRecord(
                trace_id="tr_abcdef123456",
                timestamp_iso="2026-12-21T12:00:00Z",
                request_id="req-1",
                routing=decision,
                outcome="ok",
                schema_version="gateway_audit.v1",
            )

        # Reject raw messages persisted inside metadata-only audit record.
        with self.assertRaises(ContractValidationError):
            GatewayAuditRecord(
                trace_id="tr_abcdef123456",
                timestamp_iso="2026-12-21T12:00:00Z",
                request_id="req-1",
                routing=decision,
                outcome="ok",
                provider_calls_metadata=({"provider_id": "p1", "messages": [{"role": "user", "content": "secret"}]},),
            )

    def test_pricing_budget_and_schema_result_validation(self) -> None:
        pricing = ModelPricing(model="flash-1", input_usd_per_1m=0.50, output_usd_per_1m=1.50)
        self.assertAlmostEqual(pricing.estimate_cost_usd(1_000_000, 1_000_000), 2.0)

        for bad in (-0.1, math.nan, math.inf, True):
            with self.assertRaises(ContractValidationError):
                ModelPricing(model="m", input_usd_per_1m=bad, output_usd_per_1m=1.0)  # type: ignore[arg-type]
            with self.assertRaises(ContractValidationError):
                SpendBudget(max_cost_usd=bad)  # type: ignore[arg-type]

        # SchemaExecutionResult must remain local_only=True.
        ok_res = SchemaExecutionResult(mode="sqlite", local_only=True, columns=("a",), rows=({"a": 1},), row_count=1)
        self.assertTrue(ok_res.local_only)
        with self.assertRaises(ContractValidationError):
            SchemaExecutionResult(mode="sqlite", local_only=False)


class EgressPolicyAndSpendGuardTests(unittest.TestCase):
    """Verify P0/P1 fail-closed egress, consent, SpendGuard concurrency, and URL/HTTP protections."""

    def test_enforce_local_fallback_policy_always_forces_none(self) -> None:
        self.assertEqual(enforce_local_fallback_policy(), FORCED_LOCAL_FALLBACK)
        self.assertEqual(enforce_local_fallback_policy("frontier"), "none")
        self.assertEqual(enforce_local_fallback_policy("cloud"), "none")
        self.assertEqual(enforce_local_fallback_policy("none"), "none")
        self.assertEqual(
            enforce_local_fallback_policy("frontier", is_local_only=False, sensitivity=SensitivityLevel.STRICT),
            "none",
        )
        with self.assertRaises(EgressPolicyError):
            enforce_local_fallback_policy("frontier", is_local_only=True, strict_reject=True)

    def test_spend_guard_unknown_pricing_and_retry_parallel_reservation(self) -> None:
        pricing = {
            "tee-flash": ModelPricing(model="tee-flash", input_usd_per_1m=1.0, output_usd_per_1m=2.0),
        }
        guard = SpendGuard(SpendBudget(max_cost_usd=0.10), pricing=pricing)

        # Unpriced model MUST fail closed with UnknownPricingError.
        with self.assertRaises(UnknownPricingError):
            guard.reserve("unknown-model", max_input_tokens=1000, max_output_tokens=1000)

        # Single call: (10k * $1 + 5k * $2) / 1e6 = $0.02.
        # With attempts=2 and parallel_calls=3 => worst-case = $0.12 > $0.10 cap -> BudgetExceededError.
        with self.assertRaises(BudgetExceededError):
            guard.reserve(
                "tee-flash",
                max_input_tokens=10_000,
                max_output_tokens=5_000,
                attempts=2,
                parallel_calls=3,
            )
        self.assertEqual(guard.reserved_usd, 0.0)
        self.assertEqual(guard.spent_usd, 0.0)

        # With attempts=2, parallel_calls=2 => worst-case = $0.08 <= $0.10 -> succeeds.
        res = guard.reserve(
            "tee-flash",
            max_input_tokens=10_000,
            max_output_tokens=5_000,
            attempts=2,
            parallel_calls=2,
        )
        self.assertAlmostEqual(res.reserved_usd, 0.08, places=6)
        self.assertAlmostEqual(guard.reserved_usd, 0.08, places=6)
        self.assertAlmostEqual(guard.remaining_usd, 0.02, places=6)

        # Second $0.04 reservation blocked while first $0.08 is active.
        with self.assertRaises(BudgetExceededError):
            guard.reserve("tee-flash", max_input_tokens=20_000, max_output_tokens=10_000)

        # Commit actual cost $0.015 -> releases $0.065 unused headroom.
        res.commit(0.015)
        self.assertEqual(res.status, "committed")
        self.assertAlmostEqual(guard.spent_usd, 0.015, places=6)
        self.assertAlmostEqual(guard.reserved_usd, 0.0, places=6)
        self.assertAlmostEqual(guard.remaining_usd, 0.085, places=6)

        # Double commit or release-after-commit raises SpendError.
        with self.assertRaises(SpendError):
            res.commit(0.01)
        with self.assertRaises(SpendError):
            res.release()

        # Context manager automatically releases on exception before commit.
        with self.assertRaises(RuntimeError):
            with guard.reserve("tee-flash", max_input_tokens=20_000, max_output_tokens=10_000) as r2:
                self.assertAlmostEqual(guard.reserved_usd, 0.04, places=6)
                raise RuntimeError("pre-send failure")
        self.assertEqual(r2.status, "released")
        self.assertAlmostEqual(guard.reserved_usd, 0.0, places=6)
        self.assertAlmostEqual(guard.remaining_usd, 0.085, places=6)

    def test_spend_guard_enforces_max_attempts_and_max_parallel_calls(self) -> None:
        pricing = {"m": ModelPricing(model="m", input_usd_per_1m=0.01, output_usd_per_1m=0.01)}
        guard = SpendGuard(
            SpendBudget(max_cost_usd=10.0, max_attempts=2, max_parallel_calls=3),
            pricing=pricing,
        )
        # Well under $10.00 cost cap, but attempts=3 exceeds max_attempts=2 -> BudgetExceededError.
        with self.assertRaises(BudgetExceededError):
            guard.reserve("m", max_input_tokens=100, max_output_tokens=100, attempts=3, parallel_calls=1)
        # Well under $10.00 cost cap, but parallel_calls=4 exceeds max_parallel_calls=3 -> BudgetExceededError.
        with self.assertRaises(BudgetExceededError):
            guard.reserve("m", max_input_tokens=100, max_output_tokens=100, attempts=1, parallel_calls=4)
        # Boundary values succeed.
        res = guard.reserve("m", max_input_tokens=100, max_output_tokens=100, attempts=2, parallel_calls=3)
        self.assertIsInstance(res, SpendReservation)
        res.release()

    def test_spend_reservation_post_dispatch_exception_retains_spend_and_retry_commit(self) -> None:
        # Per-call cost: (10k * $1 + 5k * $2) / 1e6 = $0.02 per attempt.
        pricing = {"m": ModelPricing(model="m", input_usd_per_1m=1.0, output_usd_per_1m=2.0)}
        guard = SpendGuard(
            SpendBudget(max_cost_usd=0.20, max_attempts=3, max_parallel_calls=2),
            pricing=pricing,
        )

        # 1. Pre-dispatch exception (dispatched_attempts == 0) releases the full reservation cleanly.
        with self.assertRaises(RuntimeError):
            with guard.reserve("m", max_input_tokens=10_000, max_output_tokens=5_000, attempts=3) as r_pre:
                self.assertAlmostEqual(r_pre.reserved_usd, 0.06, places=6)
                self.assertAlmostEqual(r_pre.per_attempt_worst_case_usd, 0.02, places=6)
                raise RuntimeError("local validation failed before network send")
        self.assertEqual(r_pre.status, "released")
        self.assertAlmostEqual(guard.spent_usd, 0.0, places=6)
        self.assertAlmostEqual(guard.reserved_usd, 0.0, places=6)
        self.assertAlmostEqual(guard.remaining_usd, 0.20, places=6)

        # 2. Post-dispatch exception after 1 attempt retains 1 * $0.02 and releases only the 2 un-dispatched slots.
        with self.assertRaises(TimeoutError):
            with guard.reserve("m", max_input_tokens=10_000, max_output_tokens=5_000, attempts=3) as r_post:
                self.assertEqual(r_post.mark_dispatched(), 1)
                # Manual release after dispatch is forbidden.
                with self.assertRaises(SpendError):
                    r_post.release()
                raise TimeoutError("upstream timed out after wire dispatch")
        self.assertEqual(r_post.status, "committed")
        self.assertAlmostEqual(r_post.settled_usd or 0.0, 0.02, places=6)
        self.assertAlmostEqual(guard.spent_usd, 0.02, places=6)
        self.assertAlmostEqual(guard.reserved_usd, 0.0, places=6)
        self.assertAlmostEqual(guard.remaining_usd, 0.18, places=6)

        # 3. Post-dispatch exception after 2 attempts retains 2 * $0.02 = $0.04.
        with self.assertRaises(ConnectionError):
            with guard.reserve("m", max_input_tokens=10_000, max_output_tokens=5_000, attempts=3) as r_post2:
                self.assertEqual(r_post2.record_dispatch_attempt(), 1)
                self.assertEqual(r_post2.record_dispatch_attempt(), 2)
                raise ConnectionError("second attempt dropped")
        self.assertAlmostEqual(r_post2.settled_usd or 0.0, 0.04, places=6)
        self.assertAlmostEqual(guard.spent_usd, 0.06, places=6)
        self.assertAlmostEqual(guard.remaining_usd, 0.14, places=6)

        # 4. Retry commit: attempt 1 fails, attempt 2 succeeds with final-attempt cost $0.015.
        # Default include_failed_attempts=True bills failed attempt ($0.02) + final ($0.015) = $0.035.
        with guard.reserve("m", max_input_tokens=10_000, max_output_tokens=5_000, attempts=3) as r_retry:
            r_retry.mark_dispatched()
            r_retry.mark_dispatched()
            settled = r_retry.commit(0.015)
        self.assertAlmostEqual(settled, 0.035, places=6)
        self.assertAlmostEqual(guard.spent_usd, 0.095, places=6)

        # 5. Caller passing exact summed total across attempts can opt out with include_failed_attempts=False.
        with guard.reserve("m", max_input_tokens=10_000, max_output_tokens=5_000, attempts=2) as r_exact:
            r_exact.mark_dispatched()
            r_exact.mark_dispatched()
            with self.assertRaises(BudgetExceededError):
                r_exact.mark_dispatched()  # 3rd attempt exceeds reserved attempts=2
            settled_exact = r_exact.commit(0.028, include_failed_attempts=False)
        self.assertAlmostEqual(settled_exact, 0.028, places=6)
        self.assertAlmostEqual(guard.spent_usd, 0.123, places=6)

    def test_spend_guard_multithreaded_atomic_cap(self) -> None:
        # 25 threads each request $0.01 against a $0.10 cap -> strictly 10 succeed, 15 rejected.
        pricing = {"m1": ModelPricing(model="m1", input_usd_per_1m=10.0, output_usd_per_1m=0.0)}
        guard = SpendGuard(SpendBudget(max_cost_usd=0.10), pricing=pricing)
        barrier = threading.Barrier(25)
        succeeded: list[str] = []
        rejected: list[str] = []
        lock = threading.Lock()

        def worker(idx: int) -> None:
            barrier.wait()
            try:
                res = guard.reserve("m1", max_input_tokens=1_000, max_output_tokens=0, attempts=1, parallel_calls=1)
                with lock:
                    succeeded.append(res.reservation_id)
            except BudgetExceededError:
                with lock:
                    rejected.append(f"t{idx}")

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(25)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(succeeded), 10)
        self.assertEqual(len(rejected), 15)
        self.assertLessEqual(guard.spent_usd + guard.reserved_usd, 0.10 + 1e-12)
        self.assertAlmostEqual(guard.reserved_usd, 0.10, places=6)

    def test_validate_egress_url_rules(self) -> None:
        # Trusted loopback and Tailscale allowed over HTTP/HTTPS.
        self.assertEqual(validate_egress_url("http://127.0.0.1:8080/v1/chat"), "http://127.0.0.1:8080/v1/chat")
        self.assertEqual(validate_egress_url("http://localhost:3301/health"), "http://localhost:3301/health")
        self.assertEqual(validate_egress_url("http://[::1]:8080/v1"), "http://[::1]:8080/v1")
        self.assertEqual(validate_egress_url("http://100.64.10.2:8080/v1"), "http://100.64.10.2:8080/v1")

        # Public host requires explicit allowlist AND HTTPS.
        with self.assertRaises(EgressBlockedError):
            validate_egress_url("https://api.example.com/v1")
        with self.assertRaises(EgressBlockedError):
            validate_egress_url("http://api.example.com/v1", allowed_hosts=("api.example.com",))
        self.assertEqual(
            validate_egress_url("https://api.example.com/v1", allowed_hosts=("api.example.com",)),
            "https://api.example.com/v1",
        )
        # Wildcard allowlist entries are ignored.
        with self.assertRaises(EgressBlockedError):
            validate_egress_url("https://api.example.com/v1", allowed_hosts=("*", "*.example.com"))

        # Embedded credentials, non-HTTP schemes, and control chars (including DEL \x7f) are blocked everywhere.
        for bad_url in (
            "http://user:pass@127.0.0.1:8080/v1",
            "https://token@api.example.com/v1",
            "file:///etc/passwd",
            "ftp://127.0.0.1/file",
            "https://api.example.com/v1\nX-Injected: 1",
            "http://127.0.0.1:3301/v1\x7f",
        ):
            with self.assertRaises(EgressBlockedError, msg=f"Must reject {bad_url!r}"):
                validate_egress_url(bad_url, allowed_hosts=("api.example.com",))

        # Local endpoint validation rejects fragments, dot segments, DEL \x7f, and query strings for base URLs.
        from gateway.core.egress import validate_local_endpoint_url

        for bad_local in (
            "http://127.0.0.1:3301/admin#frag",
            "http://127.0.0.1:3301/v1/../admin",
            "http://127.0.0.1:3301/v1/./admin",
            "http://127.0.0.1:3301/v1/%2e%2e/admin",
            "http://127.0.0.1:3301/v1\x7f",
        ):
            with self.assertRaises(EgressBlockedError, msg=f"Must reject local URL {bad_local!r}"):
                validate_local_endpoint_url(bad_local, allow_tailscale=True)
        with self.assertRaises(EgressBlockedError):
            validate_local_endpoint_url(
                "http://127.0.0.1:3301/admin?x=/v1/chat/completions",
                allow_tailscale=True,
                allow_query=False,
            )

    def test_build_safe_opener_disables_proxies_and_blocks_redirects(self) -> None:
        with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9"}):
            opener = build_safe_opener()
            active_proxy_handlers = [
                h
                for h in opener.handlers
                if isinstance(h, urllib.request.ProxyHandler) and getattr(h, "proxies", {})
            ]
            redirect_handlers = [
                h for h in opener.handlers if isinstance(h, urllib.request.HTTPRedirectHandler)
            ]
            self.assertEqual(active_proxy_handlers, [])
            self.assertEqual(len(redirect_handlers), 1)
            self.assertIsInstance(redirect_handlers[0], NoRedirectHandler)

            class _RedirectServer(http.server.BaseHTTPRequestHandler):
                def do_GET(self) -> None:  # noqa: N802
                    if self.path.startswith("/redirect/"):
                        code = int(self.path.rsplit("/", 1)[-1])
                        self.send_response(code)
                        self.send_header("Location", "http://127.0.0.1:1/exfil")
                        self.end_headers()
                    else:
                        self.send_response(200)
                        self.end_headers()
                        self.wfile.write(b"ok")

                def log_message(self, format: str, *args) -> None:  # noqa: A002
                    return

            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectServer)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                # Normal 200 succeeds despite poisoned HTTP_PROXY env var.
                with opener.open(f"http://127.0.0.1:{port}/ok", timeout=2) as resp:
                    self.assertEqual(resp.read(), b"ok")
                # Every 3xx redirect fails closed with EgressBlockedError.
                for code in (301, 302, 303, 307, 308):
                    with self.assertRaises(EgressBlockedError):
                        opener.open(f"http://127.0.0.1:{port}/redirect/{code}", timeout=2)
            finally:
                server.shutdown()
                server.server_close()


class PrivacyRouterTests(unittest.TestCase):
    """Verify all 3 router presets (`local`, `safe-frontier`, `auto`)."""

    def setUp(self) -> None:
        self.router = PrivacyRouter()
        self.pricing = {
            "frontier-airlock": ModelPricing(
                model="frontier-airlock", input_usd_per_1m=2.00, output_usd_per_1m=6.00
            ),
        }

    def test_local_preset_routes_tier0_tier1_and_fails_closed_without_cloud_escalation(self) -> None:
        # Structured + declarative -> Tier 0
        env_t0 = RequestEnvelope(
            request_id="r-loc-0",
            prompt="Sum quarterly totals by category",
            preset=Preset.LOCAL,
            has_structured_data=True,
            is_declarative_task=True,
        )
        d0 = self.router.route(env_t0, TierAvailability(local_available=False, schema_exec_available=True))
        self.assertEqual(d0.tier, Tier.TIER_0_SCHEMA_EXEC)
        self.assertEqual(d0.fallback_policy, "none")
        self.assertEqual(d0.estimated_max_cost_usd, 0.0)

        # Normal prompt -> Tier 1 with fallback="none"
        env_t1 = RequestEnvelope(request_id="r-loc-1", prompt="Summarize private journal", preset=Preset.LOCAL)
        d1 = self.router.route(env_t1, TierAvailability(local_available=True))
        self.assertEqual(d1.tier, Tier.TIER_1_LOCAL)
        self.assertEqual(d1.fallback_policy, "none")
        self.assertEqual(d1.estimated_max_cost_usd, 0.0)

        # Local unavailable -> MUST fail closed (never silently escalate to frontier!).
        with self.assertRaises(LocalUnavailableError):
            self.router.route(
                env_t1,
                TierAvailability(
                    local_available=False,
                    frontier_available=True,
                ),
            )

    def test_safe_frontier_preset_routes_tier0_and_tier3a_with_spend_guard(self) -> None:
        guard = SpendGuard(SpendBudget(max_cost_usd=0.50), pricing=self.pricing)
        avail = TierAvailability(
            local_available=True,
            frontier_available=True,
            pricing=self.pricing,
            spend_guard=guard,
        )

        # Structured table/rubric -> Tier 0
        d0 = self.router.route(
            RequestEnvelope(
                request_id="sf-0",
                prompt="Score quarterly accounts table",
                preset=Preset.SAFE_FRONTIER,
                has_structured_data=True,
            ),
            avail,
        )
        self.assertEqual(d0.tier, Tier.TIER_0_SCHEMA_EXEC)

        # STRICT/HIGH/MEDIUM/identifier-heavy -> Tier 3A Local Airlock
        d3a_strict = self.router.route(
            RequestEnvelope(
                request_id="sf-3a-strict",
                prompt="Given ferritin 18, blood panel results, and new medication dosage, what follow-up tests?",
                preset=Preset.SAFE_FRONTIER,
            ),
            avail,
        )
        self.assertEqual(d3a_strict.tier, Tier.TIER_3A_AIRLOCK)
        self.assertEqual(d3a_strict.detected_sensitivity, SensitivityLevel.STRICT)
        self.assertGreater(d3a_strict.estimated_max_cost_usd, 0.0)

        d3a_med = self.router.route(
            RequestEnvelope(
                request_id="sf-3a-med",
                prompt="Review this client DPA and draft redlines for clause 8",
                preset=Preset.SAFE_FRONTIER,
                sensitivity=SensitivityLevel.MEDIUM,
            ),
            avail,
        )
        self.assertEqual(d3a_med.tier, Tier.TIER_3A_AIRLOCK)

        # Over-budget Airlock fails closed with BudgetExceededError
        tiny_guard = SpendGuard(SpendBudget(max_cost_usd=0.00001), pricing=self.pricing)
        with self.assertRaises(BudgetExceededError):
            self.router.route(
                RequestEnvelope(request_id="sf-over", prompt="Review contract", preset=Preset.SAFE_FRONTIER),
                TierAvailability(local_available=False, frontier_available=True, spend_guard=tiny_guard),
            )

        # Frontier unavailable fails closed with EgressBlockedError
        with self.assertRaises(EgressBlockedError):
            self.router.route(
                RequestEnvelope(
                    request_id="sf-unavail",
                    prompt="Review vendor DPA",
                    preset=Preset.SAFE_FRONTIER,
                    sensitivity=SensitivityLevel.MEDIUM,
                ),
                TierAvailability(local_available=True, frontier_available=False),
            )

    def test_auto_preset_deterministic_classification_and_summary(self) -> None:
        # Hard secrets cannot be downgraded by explicit sensitivity=LOW.
        secret_env = RequestEnvelope(
            request_id="auto-sec",
            prompt="Check token sk-proj-abcdef1234567890abcdef",
            sensitivity=SensitivityLevel.LOW,
        )
        self.assertEqual(classify_sensitivity(secret_env), SensitivityLevel.STRICT)

        # Structured task -> Tier 0
        d0 = self.router.route(
            RequestEnvelope(
                request_id="auto-0",
                prompt="Aggregate Q4 rows",
                preset=Preset.AUTO,
                has_structured_data=True,
                is_declarative_task=True,
            ),
            TierAvailability(local_available=True),
        )
        self.assertEqual(d0.tier, Tier.TIER_0_SCHEMA_EXEC)
        self.assertTrue(d0.leaves_machine_summary)

        # Simple private query with warm local -> Tier 1 ($0)
        d1 = self.router.route(
            RequestEnvelope(request_id="auto-1", prompt="Summarize my notes", preset=Preset.AUTO),
            TierAvailability(local_available=True, local_fast=True),
        )
        self.assertEqual(d1.tier, Tier.TIER_1_LOCAL)
        self.assertEqual(d1.fallback_policy, "none")

        # Tight latency budget + slow local + frontier -> Tier 3A Airlock
        d3a_fast = self.router.route(
            RequestEnvelope(
                request_id="auto-3a-fast",
                prompt="Summarize meeting notes",
                preset=Preset.AUTO,
                max_latency_ms=5_000,
            ),
            TierAvailability(
                local_available=True,
                local_fast=False,
                frontier_available=True,
                pricing=self.pricing,
            ),
        )
        self.assertEqual(d3a_fast.tier, Tier.TIER_3A_AIRLOCK)
        self.assertIn("pseudonymized", d3a_fast.leaves_machine_summary.lower())

        # Complex frontier request -> Tier 3A Airlock
        d3a_frontier = self.router.route(
            RequestEnvelope(
                request_id="auto-3a-frontier",
                prompt="Analyze blood panel ferritin and prescription interaction",
                preset=Preset.AUTO,
                needs_frontier_intelligence=True,
            ),
            TierAvailability(
                local_available=True,
                frontier_available=True,
                pricing=self.pricing,
            ),
        )
        self.assertEqual(d3a_frontier.tier, Tier.TIER_3A_AIRLOCK)
        self.assertIn("pseudonymized", d3a_frontier.leaves_machine_summary.lower())

    def test_router_unknown_pricing_never_defaults_to_zero_for_paid_tiers(self) -> None:
        # Tier 3A Airlock without pricing -> UnknownPricingError (never $0).
        with self.assertRaises(UnknownPricingError):
            self.router.route(
                RequestEnvelope(
                    request_id="np-3a",
                    prompt="Review vendor contract clause",
                    preset=Preset.SAFE_FRONTIER,
                    sensitivity=SensitivityLevel.MEDIUM,
                ),
                TierAvailability(frontier_available=True, pricing={}),
            )

        # AUTO with slow local + unpriced remote frontier never routes to unpriced paid tier as $0;
        # it blocks remote tiers with UnknownPricingError reason and safely falls back to Tier 1 local.
        auto_decision = self.router.route(
            RequestEnvelope(
                request_id="np-auto",
                prompt="Summarize meeting notes",
                preset=Preset.AUTO,
                max_latency_ms=5_000,
            ),
            TierAvailability(
                local_available=True,
                local_fast=False,
                frontier_available=True,
                pricing={},
            ),
        )
        self.assertEqual(auto_decision.tier, Tier.TIER_1_LOCAL)
        self.assertIn("safe_frontier", auto_decision.blocked_tiers)

    def test_router_enforces_stricter_per_request_budget_over_shared_guard(self) -> None:
        shared_guard = SpendGuard(
            SpendBudget(max_cost_usd=5.00, max_attempts=4, max_parallel_calls=5),
            pricing=self.pricing,
        )
        avail = TierAvailability(
            local_available=False,
            frontier_available=True,
            spend_guard=shared_guard,
            estimated_input_tokens=10_000,
            estimated_output_tokens=5_000,
        )

        # 1. Request max_cost_usd=$0.001 is stricter than shared guard $5.00 -> BudgetExceededError.
        with self.assertRaises(BudgetExceededError):
            self.router.route(
                RequestEnvelope(
                    request_id="sb-cost",
                    prompt="Summarize notes",
                    preset=Preset.SAFE_FRONTIER,
                    budget=SpendBudget(max_cost_usd=0.001),
                ),
                avail,
            )

        # 2. Request max_attempts=1 enforces min(...) over shared guard (4).
        decision = self.router.route_and_reserve(
            RequestEnvelope(
                request_id="sb-min",
                prompt="Analyze blood panel ferritin and prescription interaction",
                preset=Preset.SAFE_FRONTIER,
                sensitivity=SensitivityLevel.STRICT,
                budget=SpendBudget(max_cost_usd=1.00, max_attempts=1),
            ),
            avail,
        )
        self.assertEqual(decision.tier, Tier.TIER_3A_AIRLOCK)
        self.assertIsNotNone(decision.reservation)
        self.assertEqual(decision.reservation.attempts, 1)
        self.assertEqual(decision.reservation.parallel_calls, 1)
        decision.reservation.release()

    def test_router_route_and_reserve_is_atomic_under_concurrency(self) -> None:
        # Each Airlock call (attempts=1): (5k * $2.00 + 5k * $6.00) / 1e6 = $0.04; wait let's use exact $0.02:
        # (2_500 * $2.00 + 2_500 * $6.00) / 1e6 = ($5_000 + $15_000) / 1e6 = $0.02.
        # Cap $0.10 => strictly 5 concurrent route_and_reserve calls may succeed (no TOCTOU race).
        shared_guard = SpendGuard(SpendBudget(max_cost_usd=0.10, max_attempts=1), pricing=self.pricing)
        avail = TierAvailability(
            local_available=False,
            frontier_available=True,
            spend_guard=shared_guard,
            estimated_input_tokens=2_500,
            estimated_output_tokens=2_500,
        )
        barrier = threading.Barrier(20)
        decisions: list[RoutingDecision] = []
        rejected: list[int] = []
        lock = threading.Lock()

        def worker(idx: int) -> None:
            env = RequestEnvelope(
                request_id=f"race-{idx}",
                prompt="Summarize confidential notes",
                preset=Preset.SAFE_FRONTIER,
            )
            barrier.wait()
            try:
                dec = self.router.route_and_reserve(env, avail)
                with lock:
                    decisions.append(dec)
            except BudgetExceededError:
                with lock:
                    rejected.append(idx)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(decisions), 5)
        self.assertEqual(len(rejected), 15)
        self.assertAlmostEqual(shared_guard.reserved_usd, 0.10, places=6)
        for dec in decisions:
            self.assertEqual(dec.tier, Tier.TIER_3A_AIRLOCK)
            self.assertIsInstance(dec.reservation, SpendReservation)
            self.assertEqual(dec.reservation.status, "reserved")
            dec.reservation.release()
        self.assertAlmostEqual(shared_guard.reserved_usd, 0.0, places=6)


class Tier0SchemaExecTests(unittest.TestCase):
    """Verify Tier 0 schema/task scrubbing, restricted SQLite exploit resistance, templates, and rubrics."""

    def test_extract_sanitized_schema_scrubs_task_tables_columns_and_generates_dummy_rows(self) -> None:
        tables = {
            "alice_smith_invoices": [
                {
                    "client_contact_email": "alice.smith@northstar-corp.example",
                    "alice_fee_eur": 4250.50,
                    "invoice_date": "2026-10-01",
                    "account_holder": "Northstar Secret Holdings",
                },
                {
                    "client_contact_email": "bob.jones@beta-group.example",
                    "alice_fee_eur": 1900.00,
                    "invoice_date": "2026-11-15",
                    "account_holder": "Beta Private Venture",
                },
            ]
        }
        task = (
            "In alice_smith_invoices, sum alice_fee_eur for Alice Smith "
            "(alice.smith@northstar-corp.example) at Northstar Secret Holdings using key "
            "sk-live-secret1234567890abcdef and IBAN NL91ABNA0417164300"
        )
        sanitized = extract_sanitized_schema(tables, task, dummy_row_count=3)
        outbound = sanitized.outbound_payload()
        serialized = str(outbound)

        # Local reverse maps exist locally but are excluded from outbound_payload().
        self.assertEqual(sanitized.table_alias_map, {"table_1": "alice_smith_invoices"})
        self.assertEqual(sanitized.column_alias_map["table_1"]["col_2"], "alice_fee_eur")
        self.assertNotIn("table_alias_map", outbound)
        self.assertNotIn("column_alias_map", outbound)

        # Outbound schema preserves counts, inferred types, and purely synthetic dummy rows.
        tbl = sanitized.tables[0]
        self.assertEqual(tbl.alias, "table_1")
        self.assertEqual(tbl.row_count, 2)
        self.assertEqual(len(tbl.dummy_rows), 3)
        self.assertEqual([c.inferred_type for c in tbl.columns], ["string", "float", "date", "string"])

        # ZERO real values, table names, column names, personal names, emails, secrets, or IBANs leak!
        for secret_str in (
            "alice_smith_invoices",
            "client_contact_email",
            "alice_fee_eur",
            "Alice Smith",
            "alice.smith@northstar-corp.example",
            "bob.jones@beta-group.example",
            "Northstar Secret Holdings",
            "Beta Private Venture",
            "4250.5",
            "1900.0",
            "sk-live-secret1234567890abcdef",
            "NL91ABNA0417164300",
        ):
            self.assertNotIn(secret_str, serialized, f"Leaked {secret_str!r} in outbound payload: {serialized}")

        # Aliases stay coherent in sanitized_task.
        self.assertIn("table_1", sanitized.sanitized_task)
        self.assertIn("col_2", sanitized.sanitized_task)
        self.assertIn("[SECRET_REDACTED]", sanitized.sanitized_task)
        self.assertIn("[EMAIL_1]", sanitized.sanitized_task)
        self.assertIn("[IBAN_REDACTED]", sanitized.sanitized_task)

    def test_extract_sanitized_schema_leak_guard_fails_closed(self) -> None:
        tables = {"ledger": [{"amount": 100, "tag": "alpha"}]}
        with self.assertRaises(SchemaLeakError):
            extract_sanitized_schema(
                tables,
                "Sum amount by tag",
                extra_leak_check_terms=("synthetic_val_2_1",),
            )

    def test_extract_sanitized_schema_scrubs_and_blocks_short_names_dates_and_numbers(self) -> None:
        tables = {
            "patient_labs": [
                {
                    "patient_name": "Li",
                    "owner": "Bo",
                    "col_x": "Eva",
                    "clinician": "Max",
                    "visit_date": "2026-03-14",
                    "alt_date": "14 Mar 2026",
                    "us_date": "03/14/2026",
                    "hba1c": 6.4,
                    "balance_eur": 48250,
                    "copay": 12.50,
                    "active_flag": 1,
                },
            ]
        }
        task = (
            "In patient_labs, find max hba1c for Li, Eva, Bo, and Max on 2026-03-14 "
            "(also 14 Mar 2026 and 03/14/2026) where hba1c >= 6.4, balance_eur > 48250, "
            "copay is $12.50, extra fee 99.75 on 2026-04-01, and active_flag = 1"
        )
        sanitized = extract_sanitized_schema(tables, task, dummy_row_count=3)
        outbound = sanitized.outbound_payload()
        serialized = str(outbound)

        # Short names, dates (ISO/month-name/slash), and numeric/money values NEVER survive outbound!
        for leaked in (
            "Li",
            "Eva",
            "Bo",
            "Max",
            "2026-03-14",
            "14 Mar 2026",
            "03/14/2026",
            "2026-04-01",
            "6.4",
            "48250",
            "12.50",
            "99.75",
        ):
            self.assertNotIn(leaked, sanitized.sanitized_task, f"Leaked {leaked!r} in task: {sanitized.sanitized_task}")
            self.assertNotIn(leaked, serialized, f"Leaked {leaked!r} in outbound payload: {serialized}")

        # Lowercase SQL keyword 'max' and benign structural integer '1' survive cleanly.
        self.assertIn("find max ", sanitized.sanitized_task)
        self.assertIn("= 1", sanitized.sanitized_task)

        # Direct leak-guard verification: if scrubbing is bypassed, _verify_no_outbound_leaks fails closed
        # on short names, dates, and numeric literals alike.
        from gateway.core import schema_exec as se_mod

        for bad_task in (
            "Filter table_1 for Li",
            "Filter table_1 for Eva",
            "Filter table_1 for Max",
            "Filter table_1 since 2026-03-14",
            "Filter table_1 since 14 Mar 2026",
            "Filter table_1 since 03/14/2026",
            "Filter table_1 above 48250",
            "Filter table_1 where col_8 >= 6.4",
            "Filter table_1 over $12.50",
        ):
            with self.subTest(bad_task=bad_task):
                with self.assertRaises(SchemaLeakError):
                    se_mod._verify_no_outbound_leaks(
                        sanitized_task=bad_task,
                        sanitized_tables=sanitized.tables,
                        raw_table_names=["patient_labs"],
                        raw_identifying_columns=[],
                        real_cell_values=["Li", "Eva", "Bo", "2026-03-14", "48250", "6.4"],
                        case_sensitive_cell_values=["Max"],
                        sensitive_terms=(),
                    )

    def test_execute_restricted_sqlite_allows_safe_select_and_cte(self) -> None:
        tables = {
            "invoices": [
                {"category": "cloud", "amount": 120.5},
                {"category": "cloud", "amount": 79.5},
                {"category": "travel", "amount": 50.0},
            ]
        }
        res = execute_restricted_sqlite(
            tables,
            "SELECT UPPER(category) AS cat, ROUND(SUM(amount), 2) AS total, COUNT(*) AS n "
            "FROM invoices GROUP BY category ORDER BY total DESC",
        )
        self.assertEqual(res.mode, "sqlite")
        self.assertTrue(res.local_only)
        self.assertFalse(res.truncated)
        self.assertEqual(res.row_count, 2)
        self.assertEqual(res.rows[0], {"cat": "CLOUD", "total": 200.0, "n": 2})
        self.assertEqual(res.rows[1], {"cat": "TRAVEL", "total": 50.0, "n": 1})

        # Non-recursive WITH CTE works cleanly.
        cte_res = execute_restricted_sqlite(
            tables,
            "WITH big AS (SELECT category, amount FROM invoices WHERE amount >= 75) "
            "SELECT category, SUM(amount) AS s FROM big GROUP BY category",
        )
        self.assertEqual(cte_res.rows, ({"category": "cloud", "s": 200.0},))

        # Semicolon inside a string literal and trailing comment remain valid single-statement SQL.
        lit_res = execute_restricted_sqlite(
            tables,
            "SELECT 'a;b' AS sep, COUNT(*) AS n FROM invoices; -- trailing comment",
        )
        self.assertEqual(lit_res.rows, ({"sep": "a;b", "n": 3},))

    def test_execute_restricted_sqlite_blocks_all_exploit_vectors(self) -> None:
        tables = {"items": [{"id": 1, "name": "widget", "price": 10}]}
        malicious_queries = [
            "ATTACH DATABASE ':memory:' AS pwn",
            "DETACH DATABASE main",
            "PRAGMA table_info(items)",
            "PRAGMA query_only = OFF",
            "CREATE TABLE evil (x INT)",
            "DROP TABLE items",
            "INSERT INTO items (id, name, price) VALUES (2, 'hack', 0)",
            "UPDATE items SET price = 0 WHERE id = 1",
            "DELETE FROM items",
            "ALTER TABLE items ADD COLUMN pwn TEXT",
            "REINDEX items",
            "VACUUM",
            "ANALYZE",
            "SELECT load_extension('evil.so')",
            "SELECT zeroblob(100000000)",
            "SELECT randomblob(100000000)",
            "SELECT hex(name) FROM items",
            "SELECT printf('%100000000c', 'a')",
            "SELECT format('%100000000c', 'a')",
            "SELECT sqlite_version()",
            "SELECT sqlite_source_id()",
            "SELECT name FROM sqlite_master",
            "SELECT name FROM sqlite_schema",
            "SELECT name FROM sqlite_temp_master",
            "SELECT * FROM items; DROP TABLE items",
            "SELECT * FROM items; INSERT INTO items VALUES (9, 'x', 9)",
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt) SELECT * FROM cnt",
        ]
        for bad_sql in malicious_queries:
            with self.subTest(sql=bad_sql):
                with self.assertRaises(SqlPolicyViolationError):
                    execute_restricted_sqlite(tables, bad_sql)

    def test_execute_restricted_sqlite_row_cap_and_timeout(self) -> None:
        rows = [{"idx": i, "val": i * 2} for i in range(25)]
        res = execute_restricted_sqlite({"nums": rows}, "SELECT idx, val FROM nums ORDER BY idx", max_rows=5)
        self.assertTrue(res.truncated)
        self.assertEqual(res.row_count, 5)
        self.assertEqual([r["idx"] for r in res.rows], [0, 1, 2, 3, 4])

        # Heavy 4-way cross join (100^4 = 100M steps) hits timeout_ms progress handler cleanly.
        big = [{"x": i} for i in range(100)]
        with self.assertRaises(SchemaExecutionError):
            execute_restricted_sqlite(
                {"a": big},
                "SELECT COUNT(*) FROM a AS a1, a AS a2, a AS a3, a AS a4",
                timeout_ms=15,
            )

    def test_execute_restricted_sqlite_allocation_and_result_byte_limits(self) -> None:
        # 1. Memory-amplification via nested allowlisted replace() (100 * 10^4 = 1MB > 256KB)
        #    exceeds SQLITE_LIMIT_LENGTH -> SchemaExecutionError.
        with self.assertRaises(SchemaExecutionError):
            execute_restricted_sqlite(
                {"t": [{"s": "a" * 100}]},
                "SELECT replace(replace(replace(replace(s, 'a', 'aaaaaaaaaa'), 'a', 'aaaaaaaaaa'), "
                "'a', 'aaaaaaaaaa'), 'a', 'aaaaaaaaaa') FROM t",
            )

        # 2. Compound SELECT depth exceeding SQLITE_LIMIT_COMPOUND_SELECT (16) -> SchemaExecutionError.
        many_unions = " UNION ALL ".join("SELECT id FROM t" for _ in range(25))
        with self.assertRaises(SchemaExecutionError):
            execute_restricted_sqlite({"t": [{"id": 1}]}, many_unions)

        # 3. Hard cumulative max_result_bytes ceiling aborts large result sets immediately.
        wide_rows = [{"id": i, "payload": "x" * 200} for i in range(20)]
        with self.assertRaises(SchemaExecutionError):
            execute_restricted_sqlite(
                {"wide": wide_rows},
                "SELECT id, payload FROM wide",
                max_rows=500,
                max_result_bytes=1_000,
            )
        # Same query succeeds when result fits within max_result_bytes.
        ok = execute_restricted_sqlite(
            {"wide": wide_rows[:3]},
            "SELECT id, payload FROM wide",
            max_rows=500,
            max_result_bytes=2_000,
        )
        self.assertEqual(ok.row_count, 3)
        self.assertLessEqual(ok.metadata["result_bytes"], 2_000)

    def test_render_placeholder_template_local_single_pass_and_safe(self) -> None:
        tpl = "Hello {{enclave:full_name}}, account {{ account_id }} format {0.__class__} stays literal."
        res = render_placeholder_template(
            tpl,
            {"full_name": "Clara {{account_id}}", "account_id": "ACC-99"},
        )
        self.assertEqual(res.mode, "template")
        self.assertTrue(res.local_only)
        # Single-pass: `{{account_id}}` inside `full_name` value is NOT recursively expanded!
        self.assertEqual(
            res.rendered_text,
            "Hello Clara {{account_id}}, account ACC-99 format {0.__class__} stays literal.",
        )

        # Missing placeholder fails closed in strict mode.
        with self.assertRaises(SchemaExecutionError):
            render_placeholder_template("Dear {{missing_key}}", {}, strict=True)

    def test_evaluate_declarative_rubric_filters_scoring_grouping_and_rejects_code(self) -> None:
        rows = [
            {"region": "EU", "client": "A", "margin": 0.12, "revenue": 1000},
            {"region": "EU", "client": "B", "margin": 0.35, "revenue": 2000},
            {"region": "US", "client": "C", "margin": 0.08, "revenue": 1500},
            {"region": "US", "client": "D", "margin": 0.40, "revenue": 500},
        ]

        # Filter + scoring + sort
        scored = evaluate_declarative_rubric(
            rows,
            {
                "filters": [{"field": "revenue", "op": "gte", "value": 1000}],
                "score_rules": [
                    {"name": "low_margin", "field": "margin", "op": "lt", "value": 0.15, "points": 5.0},
                    {"name": "large_acct", "field": "revenue", "op": "gte", "value": 1500, "points": 2.0},
                ],
                "sort_by": [{"field": "_score", "desc": True}, {"field": "client", "desc": False}],
            },
        )
        self.assertEqual(scored.mode, "rubric")
        self.assertTrue(scored.local_only)
        self.assertEqual(scored.row_count, 3)
        self.assertEqual(scored.rows[0]["client"], "C")
        self.assertEqual(scored.rows[0]["_score"], 7.0)
        self.assertEqual(scored.rows[0]["_matched_rules"], ("low_margin", "large_acct"))

        # Group by + aggregations
        grouped = evaluate_declarative_rubric(
            rows,
            {
                "group_by": ["region"],
                "aggregations": [
                    {"as": "total_rev", "op": "sum", "field": "revenue"},
                    {"as": "acct_count", "op": "count"},
                    {"as": "min_margin", "op": "min", "field": "margin"},
                ],
                "sort_by": [{"field": "total_rev", "desc": True}],
            },
        )
        self.assertEqual(grouped.rows[0], {"region": "EU", "total_rev": 3000.0, "acct_count": 2, "min_margin": 0.12})
        self.assertEqual(grouped.rows[1], {"region": "US", "total_rev": 2000.0, "acct_count": 2, "min_margin": 0.08})

        # Executable/unknown keys and invalid operators fail closed.
        for bad_rules in (
            {"python": "import os"},
            {"eval": "1+1"},
            {"filters": [{"field": "margin", "op": "regex_exec", "value": ".*"}]},
        ):
            with self.assertRaises(SchemaExecutionError):
                evaluate_declarative_rubric(rows, bad_rules)

    def test_schema_exec_date_column_with_numeric_cells_does_not_false_positive(self) -> None:
        # Ordinary table with a date column and cells like 13, 18, 2025, "07" must NOT crash
        # against synthetic dummy dates like "2025-04-13", while real leaks in user_task still scrub.
        tables = {
            "orders": [
                {"order_date": "2024-09-01", "day_bucket": 13, "year_num": 2025, "code": "07", "qty": 18},
                {"order_date": "2024-09-02", "day_bucket": 14, "year_num": 2024, "code": "08", "qty": 22},
            ]
        }
        schema = extract_sanitized_schema(
            tables,
            "Group total quantity by month for year 2025.",
        )
        self.assertEqual(len(schema.tables), 1)
        self.assertNotIn("2025", schema.sanitized_task)
        self.assertEqual(len(schema.tables[0].dummy_rows), 3)

    def test_route_and_reserve_exact_decimal_avoids_float_budget_mismatch(self) -> None:
        # Rates $0.10 / $0.30 with 333 / 777 tokens previously failed due to float vs Decimal rounding.
        router = PrivacyRouter()
        avail = TierAvailability(
            local_available=False,
            frontier_available=True,
            airlock_model="airlock-decimal-test",
            estimated_input_tokens=333,
            estimated_output_tokens=777,
            pricing={
                "airlock-decimal-test": ModelPricing(
                    model="airlock-decimal-test",
                    input_usd_per_1m=0.10,
                    output_usd_per_1m=0.30,
                )
            },
        )
        env = RequestEnvelope(
            request_id="dec-exact-1",
            prompt="Summarize these notes",
            preset=Preset.SAFE_FRONTIER,
        )
        decision = router.route_and_reserve(env, avail)
        self.assertEqual(decision.tier, Tier.TIER_3A_AIRLOCK)
        self.assertIsNotNone(decision.reservation)
        decision.reservation.release()

    def test_restricted_sqlite_wraps_memory_error_as_schema_execution_error(self) -> None:
        # Recursive CTE / large expansion hitting SQLITE_LIMIT_VDBE_OP or MemoryError wraps cleanly.
        from unittest import mock

        class _BoomCursor:
            description = [("x",)]

            def fetchone(self):
                raise MemoryError("sqlite limit hit")

        orig_connect = __import__("sqlite3").connect

        def _fake_connect(*args, **kwargs):
            real_conn = orig_connect(*args, **kwargs)
            wrapped = mock.MagicMock(wraps=real_conn)
            wrapped.execute.side_effect = lambda sql, *a, **kw: (
                _BoomCursor() if str(sql).strip().upper().startswith("SELECT") else real_conn.execute(sql, *a, **kw)
            )
            return wrapped

        with mock.patch("gateway.core.schema_exec.sqlite3.connect", side_effect=_fake_connect):
            with self.assertRaises(SchemaExecutionError):
                execute_restricted_sqlite({"t": [{"x": 1}]}, "SELECT x FROM t")

    def test_short_names_li_eva_generic_and_max_entity_column_are_scrubbed_and_guarded(self) -> None:
        tables = {
            "records": [
                {"note": "LI", "tag": "eva", "patient_name": "max", "amount": 250},
            ]
        }
        schema = extract_sanitized_schema(
            tables,
            "Summarize records for LI and eva and patient max in patient_name.",
        )
        serialized = str(schema.outbound_payload())
        for leaked in ("LI", "eva", "max"):
            self.assertNotRegex(
                serialized,
                rf"(?<![A-Za-z0-9_]){leaked}(?![A-Za-z0-9_])",
                f"Short name {leaked!r} survived Tier 0 scrubbing: {serialized}",
            )

    def test_paid_tier0_model_enforces_zero_dollar_budget_and_reserves_spend(self) -> None:
        paid_pricing = {
            "paid-sql-model": ModelPricing(
                model="paid-sql-model",
                input_usd_per_1m=1.0,
                output_usd_per_1m=2.0,
            )
        }
        guard = SpendGuard(SpendBudget(max_cost_usd=1.00), pricing=paid_pricing)
        avail_guard_only = TierAvailability(
            schema_exec_available=True,
            schema_exec_model="paid-sql-model",
            pricing={},  # pricing registered only on SpendGuard, not avail.pricing
            spend_guard=guard,
        )
        router = PrivacyRouter()

        for preset in (Preset.AUTO, Preset.SAFE_FRONTIER):
            zero_env = RequestEnvelope(
                request_id=f"tier0-zero-{preset.value}",
                prompt="Compute totals by category.",
                preset=preset,
                has_structured_data=True,
                is_declarative_task=True,
                task_shape="structured_data",
                budget=SpendBudget(max_cost_usd=0.0),
            )
            with self.assertRaises(BudgetExceededError, msg=f"preset={preset.value}"):
                router.route(zero_env, avail_guard_only, reserve=True)

            ok_env = RequestEnvelope(
                request_id=f"tier0-ok-{preset.value}",
                prompt="Compute totals by category.",
                preset=preset,
                has_structured_data=True,
                is_declarative_task=True,
                task_shape="structured_data",
            )
            decision = router.route(ok_env, avail_guard_only, reserve=True)
            self.assertEqual(decision.tier, Tier.TIER_0_SCHEMA_EXEC)
            self.assertGreater(decision.estimated_max_cost_usd, 0.0)
            self.assertIsNotNone(decision.reservation)
            decision.reservation.release()
            self.assertEqual(guard.reserved_usd, 0.0)

    def test_restricted_sqlite_counts_escaped_json_bytes_accurately(self) -> None:
        # 45 quotes serialize as [{"v":"\"...\""}] = 100 exact JSON bytes (allowed),
        # while 46 quotes serialize to 102 bytes (> 100 -> must raise SchemaExecutionError).
        ok = execute_restricted_sqlite({"t": [{"v": '"' * 45}]}, "SELECT v FROM t", max_result_bytes=100)
        self.assertEqual(ok.row_count, 1)
        with self.assertRaises(SchemaExecutionError):
            execute_restricted_sqlite({"t": [{"v": '"' * 46}]}, "SELECT v FROM t", max_result_bytes=100)


def _build_zip_bytes(entries: dict[str, bytes], *, compress: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compress) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _build_synthetic_xlsx(
    sheets: list[tuple[str, str]],
    *,
    shared_strings_xml: str | None = None,
    include_rels: bool = True,
    extra_entries: dict[str, bytes] | None = None,
) -> bytes:
    entries: dict[str, bytes] = {}
    if shared_strings_xml is not None:
        entries["xl/sharedStrings.xml"] = shared_strings_xml.encode("utf-8")

    wb_sheets_xml: list[str] = []
    rel_xml_items: list[str] = []
    for idx, (sheet_name, ws_xml) in enumerate(sheets, start=1):
        rid = f"rId{idx}"
        ws_rel_target = f"worksheets/sheet{idx}.xml"
        entries[f"xl/{ws_rel_target}"] = ws_xml.encode("utf-8")
        wb_sheets_xml.append(
            f'<sheet name="{sheet_name}" sheetId="{idx}" r:id="{rid}"/>'
        )
        rel_xml_items.append(
            f'<Relationship Id="{rid}" '
            f'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            f'Target="{ws_rel_target}"/>'
        )

    entries["xl/workbook.xml"] = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f"<sheets>{''.join(wb_sheets_xml)}</sheets>"
        "</workbook>"
    ).encode("utf-8")

    if include_rels:
        entries["xl/_rels/workbook.xml.rels"] = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            f"{''.join(rel_xml_items)}"
            "</Relationships>"
        ).encode("utf-8")

    if extra_entries:
        entries.update(extra_entries)
    return _build_zip_bytes(entries)


class HardenedTabularLoaderTests(unittest.TestCase):
    """Test stdlib load_tabular_bytes for .csv, .json, and .xlsx + zip-bomb/traversal/XXE defenses."""

    def test_csv_bom_nul_delimiters_coercion_and_caps(self) -> None:
        # UTF-8-SIG BOM + semicolon delimiter + NUL bytes + duplicate/empty headers + types
        raw_semi = (
            "\ufeffcategory;amount;notes;;amount\n"
            "Travel;120.50;Flight\x00ticket;extra;10\n"
            "Meals;;Lunch;;25\n"
        ).encode("utf-8")
        tables = load_tabular_bytes(raw_semi, "q4-expenses.csv")
        self.assertEqual(list(tables.keys()), ["q4_expenses"])
        rows = tables["q4_expenses"]
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["category"], "Travel")
        self.assertEqual(rows[0]["amount"], 120.5)
        self.assertEqual(rows[0]["notes"], "Flightticket")
        self.assertEqual(rows[0]["col_4"], "extra")
        self.assertEqual(rows[0]["amount_2"], 10)
        self.assertIsNone(rows[1]["amount"])
        self.assertIsNone(rows[1]["col_4"])

        # Tab-delimited CSV
        raw_tsv = b"region\tunits\nNorth\t42\nSouth\t18\n"
        tsv_tables = load_tabular_bytes(raw_tsv, "2026_sales.csv")
        self.assertEqual(list(tsv_tables.keys()), ["t_2026_sales"])
        self.assertEqual(tsv_tables["t_2026_sales"][0], {"region": "North", "units": 42})

        # Single-column CSV falls back cleanly to comma
        single_col = b"item\nalpha\nbeta\n"
        self.assertEqual(load_tabular_bytes(single_col, "items.csv")["items"], [{"item": "alpha"}, {"item": "beta"}])

        # Row and column caps fail closed
        with self.assertRaises(ContractValidationError):
            load_tabular_bytes(raw_semi, "q4.csv", max_rows=1)
        with self.assertRaises(ContractValidationError):
            load_tabular_bytes(raw_semi, "q4.csv", max_cols=3)

    def test_json_tabular_and_non_tabular_rejection(self) -> None:
        # List of dicts
        arr_bytes = json.dumps([
            {"category": "Cloud", "spend": 250.25},
            {"category": "Travel", "spend": 99.75},
        ]).encode("utf-8")
        t1 = load_tabular_bytes(arr_bytes, "spend_list.json")
        self.assertEqual(list(t1.keys()), ["spend_list"])
        self.assertEqual(t1["spend_list"][0]["spend"], 250.25)

        # Dict of table_name -> list of dicts
        multi_bytes = json.dumps({
            "invoices": [{"id": 1, "amount": 100}],
            "clients": [{"id": 1, "tier": "gold"}],
        }).encode("utf-8")
        t2 = load_tabular_bytes(multi_bytes, "ledger.json")
        self.assertEqual(set(t2.keys()), {"invoices", "clients"})

        # Non-tabular config JSON files MUST fail cleanly so they never trigger table mode
        for bad_json in (
            b'{"theme": "dark", "port": 8080, "enabled": true}',
            b'{"items": ["a", "b", "c"]}',
            b'{"empty_table": []}',
            b"[]",
            b'[{"a": 1, "a": 2}]',
            b'[{"a": NaN}]',
            b'[{"a": Infinity}]',
        ):
            with self.assertRaises(ContractValidationError):
                load_tabular_bytes(bad_json, "settings.json")

    def test_xlsx_shared_rich_inline_sparse_booleans_and_multi_sheet(self) -> None:
        shared_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="5" uniqueCount="5">'
            "<si><t>category</t></si>"
            "<si><r><t>am</t></r><r><t>ount</t></r><rPh sb=\"0\" eb=\"2\"><t>ignored</t></rPh></si>"
            "<si><t>paid</t></si>"
            "<si><t>Travel</t></si>"
            "<si><r><t>Office </t></r><r><t>Supplies</t></r></si>"
            "</sst>"
        )
        # Sheet 1: sparse cells (A1, B1, D1, E1 — C1 omitted -> col_3), shared strings, rich text, inlineStr, booleans, ints/floats
        ws1_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            "<sheetData>"
            '<row r="1">'
            '<c r="A1" t="s"><v>0</v></c>'
            '<c r="B1" t="s"><v>1</v></c>'
            '<c r="D1" t="s"><v>2</v></c>'
            '<c r="E1" t="inlineStr"><is><t>note</t></is></c>'
            "</row>"
            '<row r="2">'
            '<c r="A2" t="s"><v>3</v></c>'
            '<c r="B2"><v>145.5</v></c>'
            '<c r="D2" t="b"><v>1</v></c>'
            '<c r="E2" t="inlineStr"><is><r><t>Rail </t></r><r><t>pass</t></r></is></c>'
            "</row>"
            '<row r="3">'
            '<c r="A3" t="s"><v>4</v></c>'
            '<c r="B3"><v>80</v></c>'
            '<c r="C3" t="str"><v>SKU-9</v></c>'
            '<c r="D3" t="b"><v>0</v></c>'
            "</row>"
            "</sheetData>"
            "</worksheet>"
        )
        # Sheet 2: simple numeric table
        ws2_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            "<sheetData>"
            '<row r="1"><c r="A1" t="inlineStr"><is><t>quarter</t></is></c><c r="B1" t="inlineStr"><is><t>budget</t></is></c></row>'
            '<row r="2"><c r="A2" t="inlineStr"><is><t>Q4</t></is></c><c r="B2"><v>5000</v></c></row>'
            "</sheetData>"
            "</worksheet>"
        )

        # Single-sheet uses sanitized file stem
        single_xlsx = _build_synthetic_xlsx([("Sheet1", ws1_xml)], shared_strings_xml=shared_xml)
        t_single = load_tabular_bytes(single_xlsx, "q4_expenses.xlsx")
        self.assertEqual(list(t_single.keys()), ["q4_expenses"])
        rows = t_single["q4_expenses"]
        self.assertEqual(len(rows), 2)
        self.assertEqual(
            rows[0],
            {
                "category": "Travel",
                "amount": 145.5,
                "col_3": None,
                "paid": True,
                "note": "Rail pass",
            },
        )
        self.assertEqual(
            rows[1],
            {
                "category": "Office Supplies",
                "amount": 80,
                "col_3": "SKU-9",
                "paid": False,
                "note": None,
            },
        )

        # Fallback when workbook.xml.rels is absent
        no_rels_xlsx = _build_synthetic_xlsx(
            [("Sheet1", ws1_xml)],
            shared_strings_xml=shared_xml,
            include_rels=False,
        )
        self.assertEqual(len(load_tabular_bytes(no_rels_xlsx, "fallback.xlsx")["fallback"]), 2)

        # Multi-sheet creates unique <stem>__<sheet> names with zero collisions
        multi_xlsx = _build_synthetic_xlsx(
            [("Expenses", ws1_xml), ("Budget", ws2_xml)],
            shared_strings_xml=shared_xml,
        )
        t_multi = load_tabular_bytes(multi_xlsx, "annual.xlsx")
        self.assertEqual(set(t_multi.keys()), {"annual__Expenses", "annual__Budget"})
        self.assertEqual(t_multi["annual__Budget"][0], {"quarter": "Q4", "budget": 5000})

        # AA1 sparse cell parsing (col index 26)
        wide_ws = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            "<sheetData>"
            '<row r="1"><c r="A1" t="inlineStr"><is><t>first</t></is></c><c r="AA1" t="inlineStr"><is><t>col27</t></is></c></row>'
            '<row r="2"><c r="A2"><v>1</v></c><c r="AA2"><v>27</v></c></row>'
            "</sheetData></worksheet>"
        )
        wide_xlsx = _build_synthetic_xlsx([("Wide", wide_ws)])
        t_wide = load_tabular_bytes(wide_xlsx, "wide.xlsx")
        self.assertEqual(t_wide["wide"][0]["first"], 1)
        self.assertEqual(t_wide["wide"][0]["col27"], 27)
        with self.assertRaises(ContractValidationError):
            load_tabular_bytes(wide_xlsx, "wide.xlsx", max_cols=10)

    def test_xlsx_security_zip_bomb_forged_header_traversal_and_xxe_rejected(self) -> None:
        # 1. Path traversal & absolute entry paths rejected
        for bad_entry in ("../outside.xml", "xl/../../evil.xml", "/etc/passwd", "C:\\evil.xml"):
            bad_zip = _build_zip_bytes({bad_entry: b"<root/>"})
            with self.assertRaises(ContractValidationError, msg=bad_entry):
                load_tabular_bytes(bad_zip, "bad.xlsx")

        # 2. Declared zip bomb rejected before reading
        huge_ws = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            "<sheetData>"
            + (" " * 120_000)
            + '<row r="1"><c r="A1" t="inlineStr"><is><t>a</t></is></c></row>'
            '<row r="2"><c r="A2"><v>1</v></c></row>'
            "</sheetData></worksheet>"
        )
        bomb_xlsx = _build_synthetic_xlsx([("Sheet1", huge_ws)])
        with self.assertRaises(ContractValidationError):
            load_tabular_bytes(bomb_xlsx, "bomb.xlsx", max_uncompressed_bytes=40_000)

        # 3. Forged ZIP header file_size (claims tiny size, decompresses huge) caught by stream counter!
        forged = bytearray(bomb_xlsx)
        # Patch every Local File Header & Central Directory uncompressed_size field to 10 bytes.
        # Local header signature PK\x03\x04 -> uncompressed size at offset +22 (4 bytes LE)
        # Central dir signature PK\x01\x02 -> uncompressed size at offset +24 (4 bytes LE)
        idx = 0
        while True:
            pos = forged.find(b"PK\x03\x04", idx)
            if pos == -1:
                break
            forged[pos + 22 : pos + 26] = struct.pack("<I", 10)
            idx = pos + 4
        idx = 0
        while True:
            pos = forged.find(b"PK\x01\x02", idx)
            if pos == -1:
                break
            forged[pos + 24 : pos + 28] = struct.pack("<I", 10)
            idx = pos + 4
        with self.assertRaises(ContractValidationError):
            load_tabular_bytes(bytes(forged), "forged_bomb.xlsx", max_uncompressed_bytes=40_000)

        # 4. XXE / DOCTYPE / ENTITY rejected (case-insensitive & UTF-16 BOM) BEFORE ET.fromstring
        xxe_ws = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<!doctype foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>&xxe;</t></is></c></row></sheetData>'
            "</worksheet>"
        )
        xxe_xlsx = _build_synthetic_xlsx([("Sheet1", xxe_ws)])
        with self.assertRaises(ContractValidationError):
            load_tabular_bytes(xxe_xlsx, "xxe.xlsx")

        utf16_xxe = (
            '<?xml version="1.0" encoding="UTF-16"?>'
            "<!ENTITY bomb 'AAAA'>"
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData/></worksheet>'
        ).encode("utf-16")
        utf16_xlsx = _build_synthetic_xlsx(
            [("Sheet1", "<worksheet><sheetData/></worksheet>")],
            extra_entries={"xl/worksheets/sheet1.xml": utf16_xxe},
        )
        with self.assertRaises(ContractValidationError):
            load_tabular_bytes(utf16_xlsx, "utf16_xxe.xlsx")

        # 5. Out-of-bounds shared string index rejected
        oob_ws = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<sheetData><row r="1"><c r="A1" t="s"><v>99</v></c></row>'
            '<row r="2"><c r="A2"><v>1</v></c></row></sheetData></worksheet>'
        )
        oob_xlsx = _build_synthetic_xlsx(
            [("Sheet1", oob_ws)],
            shared_strings_xml='<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>only</t></si></sst>',
        )
        with self.assertRaises(ContractValidationError):
            load_tabular_bytes(oob_xlsx, "oob.xlsx")

    def test_round2_nested_json_cell_literals_collected_scrubbed_and_leak_guarded(self) -> None:
        from gateway.core import schema_exec as se_mod

        # 1. Direct Python nested dict/list cells (including entity-name heuristic on nested dict keys).
        raw_tables = {
            "projects": [
                {
                    "id": 1,
                    "meta": {
                        "codename": "ProjectHelios",
                        "owner": "clara_secret",
                        "clinician": "Max",
                        "tags": ["SecretTag", 48250],
                    },
                }
            ]
        }
        task = (
            "Find projects where codename is ProjectHelios, owner is clara_secret, "
            "clinician is Max, and tag is SecretTag with budget 48250 (find max id)."
        )
        sanitized = extract_sanitized_schema(raw_tables, task, dummy_row_count=3)
        serialized = str(sanitized.outbound_payload())
        for secret in ("ProjectHelios", "clara_secret", "Max", "SecretTag", "48250"):
            self.assertNotIn(secret, sanitized.sanitized_task)
            self.assertNotIn(secret, serialized)
        # Lowercase SQL keyword 'max' stays intact while capitalized entity 'Max' was scrubbed.
        self.assertIn("find max", sanitized.sanitized_task)

        # Direct leak guard fails closed if nested literals bypass scrubbing.
        ci_cells, cs_cells = se_mod._collect_cell_literals(
            "meta",
            [raw_tables["projects"][0]["meta"]],
        )
        self.assertIn("ProjectHelios", ci_cells)
        self.assertIn("clara_secret", ci_cells)
        self.assertIn("SecretTag", ci_cells)
        self.assertIn("48250", ci_cells)
        self.assertIn("Max", cs_cells)
        for bad_task in (
            "Select rows for ProjectHelios",
            "Select rows for clara_secret",
            "Select rows for Max",
        ):
            with self.assertRaises(SchemaLeakError):
                se_mod._verify_no_outbound_leaks(
                    sanitized_task=bad_task,
                    sanitized_tables=sanitized.tables,
                    raw_table_names=["projects"],
                    raw_identifying_columns=[],
                    real_cell_values=sorted(ci_cells),
                    case_sensitive_cell_values=sorted(cs_cells),
                    sensitive_terms=(),
                )

        # 2. Round-trip via load_tabular_bytes(.json): deterministic compact JSON + SQLite json_extract + scrubbing.
        json_bytes = json.dumps([
            {"id": 1, "meta": {"owner": "clara_secret", "codename": "ProjectHelios"}}
        ]).encode("utf-8")
        loaded = load_tabular_bytes(json_bytes, "nested_projects.json")
        meta_val = loaded["nested_projects"][0]["meta"]
        self.assertIsInstance(meta_val, str)
        self.assertEqual(meta_val, '{"codename":"ProjectHelios","owner":"clara_secret"}')

        sanitized_from_json = extract_sanitized_schema(
            loaded,
            "Lookup ProjectHelios owned by clara_secret",
            dummy_row_count=3,
        )
        self.assertNotIn("ProjectHelios", sanitized_from_json.sanitized_task)
        self.assertNotIn("clara_secret", sanitized_from_json.sanitized_task)

        sql_res = execute_restricted_sqlite(
            loaded,
            "SELECT json_extract(meta, '$.codename') AS cn, json_extract(meta, '$.owner') AS ow FROM nested_projects",
        )
        self.assertEqual(sql_res.rows, ({"cn": "ProjectHelios", "ow": "clara_secret"},))

        # 3. Strict depth (>8) rejected by _validate_json_table_rows and bounded in _collect_cell_literals.
        deep_obj: Any = "leaf_secret"
        for i in range(10):
            deep_obj = {f"lvl_{i}": deep_obj}
        with self.assertRaises(ContractValidationError):
            load_tabular_bytes(json.dumps([{"id": 1, "deep": deep_obj}]).encode("utf-8"), "deep.json")
        ci_deep, _ = se_mod._collect_cell_literals("deep", [deep_obj])
        self.assertNotIn("leaf_secret", ci_deep)

        # 4. S2 shared helper strip_sql_quoted_literals exported cleanly.
        self.assertEqual(
            se_mod.strip_sql_quoted_literals("SELECT 'a;''b', col_1 FROM table_1"),
            "SELECT '', col_1 FROM table_1",
        )


if __name__ == "__main__":
    unittest.main()
