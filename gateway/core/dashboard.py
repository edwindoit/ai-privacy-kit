"""Privacy Shield Analytics & Blocked-Egress Dashboard (Python 3 stdlib only).

Turns metadata-only `gateway_audit.v2` records from `AuditLedger` into:
1. Structured protection & blocked-egress analytics (`compute_dashboard_analytics`),
   quantifying everything hard-blocked, permanently stripped, reversibly masked,
   or kept 100% local (`0 bytes` egress / `0 real rows` sent).
2. A self-contained, zero-CDN, CSP-hardened interactive HTML dashboard
   (`render_dashboard_html`, `export_dashboard_html`) served live from the local
   gateway (`GET /dashboard`) or exported to a single `0600` HTML file.
3. A 100% synthetic RFC 2606 demo dataset (`build_synthetic_demo_entries`) for
   public previews and documentation without touching any real user data.

Privacy invariants:
- NEVER reads, stores, or renders raw prompts, raw replies, secrets, or raw PII.
- Every input record passes through defense-in-depth metadata sanitization before
  analytics aggregation or JSON serialization.
- Strict Content-Security-Policy (`default-src 'none'`, exact SHA-256 script hash,
  `connect-src 'self'`, zero external network calls).
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import stat
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from .contracts import AUDIT_SCHEMA_VERSION, ContractValidationError
from .telemetry import (
    AuditLedger,
    TelemetrySecurityError,
    _sanitize_metadata_value,
    open_parent_dir_nofollow,
    sanitize_audit_text,
    sanitize_error_code,
)

DASHBOARD_SCHEMA_VERSION = "privacy_dashboard.v1"
DEFAULT_DASHBOARD_LIMIT = 500
MAX_DASHBOARD_EVENTS = 1000

PERMANENT_REMOVAL_LABELS: frozenset[str] = frozenset({
    "SECRET",
    "IBAN",
    "NATIONAL_ID",
    "CARD",
    "LOCAL_PATH",
    "CUSTOM_REDACTED",
    "AUTH",
})

REVERSIBLE_MASK_LABELS: frozenset[str] = frozenset({
    "PERSON",
    "EMAIL",
    "PHONE",
    "ORG",
    "LOC",
    "DATE",
    "AMOUNT",
})

_BLOCK_REASON_LABELS: dict[str, str] = {
    "outbound_leak_blocked": "Outbound Leak Guard Blocked",
    "outbound_sha256_mismatch": "Manifest SHA-256 Mismatch Blocked",
    "local_only_policy": "Local-Only Preset Blocked Cloud",
    "sql_policy_violation": "Unsafe SQL Blocked Locally",
    "vault_security_error": "Symlink / Path Boundary Refused",
    "upstream_egress_blocked": "Untrusted Egress Host Blocked",
    "local_egress_blocked": "Local Egress Policy Blocked",
    "private_chat_refused": "Private Chat Policy Refused",
    "budget_exceeded": "Spend Budget Cap Blocked",
    "approval_not_found": "Expired / Unknown Airlock Approval",
    "invalid_vault_target_model": "Disallowed Target Model Blocked",
    "strict_tier_blocked": "Strict Sensitivity Cloud Block",
}


def _safe_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return default
    iv = int(val)
    return iv if iv >= 0 else default


def _safe_float(val: Any, default: float = 0.0) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return default
    fv = float(val)
    return fv if fv == fv and abs(fv) != float("inf") else default


def _extract_day_bucket(timestamp_str: str) -> str:
    raw = (timestamp_str or "").strip()
    if len(raw) >= 10 and raw[4:5] == "-" and raw[7:8] == "-":
        return raw[:10]
    return "unknown"


def _extract_prevention_details(entry: Mapping[str, Any]) -> dict[str, Any]:
    """Extract permanent-removal, reversible-mask, custom-strip, and local-row counts."""
    perm: dict[str, int] = {}
    rev: dict[str, int] = {}
    custom_strip_hits = 0
    table_rows_kept_local = 0
    private_messages_filtered = 0
    gate_action = ""
    blocked_reason = ""
    product = ""

    raw_masked = entry.get("entities_masked_counts")
    if isinstance(raw_masked, Mapping):
        for raw_k, raw_v in raw_masked.items():
            cnt = _safe_int(raw_v)
            if cnt <= 0:
                continue
            key = sanitize_audit_text(str(raw_k), max_length=32).upper()
            if not key:
                continue
            if key in PERMANENT_REMOVAL_LABELS:
                perm[key] = perm.get(key, 0) + cnt
            else:
                rev[key] = rev.get(key, 0) + cnt

    calls_meta = entry.get("provider_calls_metadata")
    if isinstance(calls_meta, Sequence) and not isinstance(calls_meta, (str, bytes)):
        for call in calls_meta:
            if not isinstance(call, Mapping):
                continue
            raw_perm = call.get("permanently_removed_counts")
            if isinstance(raw_perm, Mapping):
                for pk, pv in raw_perm.items():
                    cnt = _safe_int(pv)
                    if cnt <= 0:
                        continue
                    key = sanitize_audit_text(str(pk), max_length=32).upper()
                    if key:
                        perm[key] = perm.get(key, 0) + cnt
            c_hits = _safe_int(call.get("custom_strip_hits"))
            if c_hits > 0:
                custom_strip_hits += c_hits
                perm["CUSTOM_REDACTED"] = perm.get("CUSTOM_REDACTED", 0) + c_hits
            rows_local = _safe_int(call.get("table_rows_kept_local"))
            if rows_local > 0:
                table_rows_kept_local += rows_local
            msgs_filt = _safe_int(call.get("private_messages_filtered"))
            if msgs_filt > 0:
                private_messages_filtered += msgs_filt
            if not gate_action and isinstance(call.get("gate_action"), str):
                gate_action = sanitize_audit_text(call["gate_action"], max_length=32).lower()
            if not blocked_reason and isinstance(call.get("blocked_reason"), str):
                blocked_reason = sanitize_error_code(call["blocked_reason"]) or ""
            if not product and isinstance(call.get("product"), str):
                product = sanitize_audit_text(call["product"], max_length=32).lower()

    if not product:
        tier = str(entry.get("selected_tier") or "").lower()
        pipeline = str(entry.get("pipeline_name") or "").lower()
        providers = [str(p).lower() for p in (entry.get("provider_ids") or ()) if isinstance(p, str)]
        if tier == "tier0_schema_exec" or "schema" in pipeline:
            product = "schema_sql"
        elif "private_connector" in pipeline or "omni_query" in pipeline:
            product = "private_connector"
        elif "private_ops" in pipeline or "omni_daily" in pipeline:
            product = "private_ops"
        elif any("vault" in p for p in providers) or gate_action in ("staged", "strip", "local", "cancel"):
            product = "second_brain_airlock"
        else:
            product = "airlock_proxy"

    return {
        "permanently_removed": perm,
        "reversibly_masked": rev,
        "custom_strip_hits": custom_strip_hits,
        "table_rows_kept_local": table_rows_kept_local,
        "private_messages_filtered": private_messages_filtered,
        "gate_action": gate_action,
        "blocked_reason": blocked_reason,
        "product": product,
    }


def _classify_event_verdict(
    *,
    status: str,
    tier: str,
    bytes_outbound: int,
    leak_guard_passed: bool,
    gate_action: str,
) -> str:
    if status.startswith("blocked_") or not leak_guard_passed:
        return "blocked"
    if status in ("error", "unavailable"):
        return "error"
    if tier == "tier0_schema_exec":
        return "schema_sql"
    if bytes_outbound == 0 or tier == "tier1_local" or gate_action in ("staged", "strip", "local", "cancel"):
        return "kept_local"
    return "airlock_cloud"


def compute_dashboard_analytics(
    entries: Sequence[Mapping[str, Any]],
    *,
    max_events: int = MAX_DASHBOARD_EVENTS,
) -> dict[str, Any]:
    """Aggregate blocked, stripped, masked, and local-only protection analytics.

    Accepts raw or pre-sanitized `gateway_audit.v2` entries in any chronological order
    and produces a strictly sanitized analytics dictionary with ZERO raw prompts or PII.
    """
    if isinstance(max_events, bool) or not isinstance(max_events, int) or max_events < 1:
        raise ContractValidationError("max_events must be a positive integer.")

    sanitized_entries: list[dict[str, Any]] = []
    for raw in entries:
        if not isinstance(raw, Mapping):
            continue
        clean = _sanitize_metadata_value(dict(raw))
        if isinstance(clean, dict):
            sanitized_entries.append(clean)

    # Sort oldest -> newest for deterministic daily timeline, then emit newest-first log.
    sanitized_entries.sort(key=lambda item: str(item.get("timestamp") or ""))

    perm_totals: Counter[str] = Counter()
    rev_totals: Counter[str] = Counter()
    by_block_reason: Counter[str] = Counter()
    by_tier: Counter[str] = Counter()
    by_sensitivity: Counter[str] = Counter()
    by_provider: Counter[str] = Counter()
    by_product: Counter[str] = Counter()
    by_verdict: Counter[str] = Counter()

    daily_map: dict[str, dict[str, int]] = defaultdict(
        lambda: {
            "total": 0,
            "blocked": 0,
            "kept_local": 0,
            "airlock_cloud": 0,
            "schema_sql": 0,
            "error": 0,
            "items_protected": 0,
            "permanently_removed": 0,
            "reversibly_masked": 0,
            "bytes_outbound": 0,
        }
    )

    total_requests = len(sanitized_entries)
    hard_blocked_requests = 0
    zero_egress_requests = 0
    cloud_protected_requests = 0
    schema_sql_requests = 0
    error_requests = 0
    strict_total = 0
    strict_zero_egress = 0
    total_bytes_outbound = 0
    total_actual_cost_usd = 0.0
    total_table_rows_kept_local = 0
    total_private_messages_filtered = 0
    total_custom_stripped = 0
    leak_guard_failures = 0

    events_chronological: list[dict[str, Any]] = []

    for item in sanitized_entries:
        ts = sanitize_audit_text(str(item.get("timestamp") or ""), max_length=40)
        trace_id = sanitize_audit_text(str(item.get("trace_id") or item.get("request_id") or ""), max_length=64)
        status = sanitize_audit_text(str(item.get("status") or item.get("outcome") or "unknown"), max_length=40)
        tier = sanitize_audit_text(str(item.get("selected_tier") or "unknown"), max_length=40)
        preset = sanitize_audit_text(str(item.get("preset") or "unknown"), max_length=32)
        sensitivity = sanitize_audit_text(str(item.get("sensitivity") or "unknown"), max_length=24).lower()
        selected_model = sanitize_audit_text(str(item.get("selected_model") or ""), max_length=64)
        trust_guarantee = sanitize_audit_text(str(item.get("trust_guarantee") or ""), max_length=48)
        error_code = sanitize_error_code(item.get("error_code")) if item.get("error_code") else None
        leak_guard_passed = bool(item.get("leak_guard_passed", True))
        bytes_outbound = _safe_int(item.get("bytes_outbound", item.get("egress_bytes", 0)))
        latency_ms = round(_safe_float(item.get("latency_ms", 0.0)), 1)
        actual_cost = round(_safe_float(item.get("actual_cost_usd", 0.0)), 6)
        summary = sanitize_audit_text(str(item.get("leaves_machine_summary") or ""), max_length=280)

        raw_providers = item.get("provider_ids")
        providers = [
            sanitize_audit_text(str(p), max_length=48)
            for p in (raw_providers if isinstance(raw_providers, list) else [])
            if isinstance(p, str) and p.strip()
        ]
        raw_warnings = item.get("warnings")
        warnings = [
            sanitize_audit_text(str(w), max_length=180)
            for w in (raw_warnings if isinstance(raw_warnings, list) else [])
            if isinstance(w, str) and w.strip()
        ]

        routing_obj = item.get("routing") if isinstance(item.get("routing"), Mapping) else {}
        raw_blocked_tiers = routing_obj.get("blocked_tiers") if isinstance(routing_obj, Mapping) else {}
        blocked_tiers = (
            {
                sanitize_audit_text(str(k), max_length=40): sanitize_audit_text(str(v), max_length=140)
                for k, v in raw_blocked_tiers.items()
                if str(k).strip()
            }
            if isinstance(raw_blocked_tiers, Mapping)
            else {}
        )

        details = _extract_prevention_details(item)
        perm_counts: dict[str, int] = details["permanently_removed"]
        rev_counts: dict[str, int] = details["reversibly_masked"]
        perm_sum = sum(perm_counts.values())
        rev_sum = sum(rev_counts.values())
        items_protected = perm_sum + rev_sum

        for k, v in perm_counts.items():
            perm_totals[k] += v
        for k, v in rev_counts.items():
            rev_totals[k] += v

        total_custom_stripped += details["custom_strip_hits"]
        total_table_rows_kept_local += details["table_rows_kept_local"]
        total_private_messages_filtered += details["private_messages_filtered"]
        total_bytes_outbound += bytes_outbound
        total_actual_cost_usd += actual_cost

        verdict = _classify_event_verdict(
            status=status,
            tier=tier,
            bytes_outbound=bytes_outbound,
            leak_guard_passed=leak_guard_passed,
            gate_action=details["gate_action"],
        )

        by_verdict[verdict] += 1
        by_tier[tier] += 1
        by_sensitivity[sensitivity] += 1
        by_product[details["product"]] += 1
        for pid in providers:
            by_provider[pid] += 1

        if bytes_outbound == 0:
            zero_egress_requests += 1
        if sensitivity == "strict":
            strict_total += 1
            if bytes_outbound == 0:
                strict_zero_egress += 1
        if not leak_guard_passed:
            leak_guard_failures += 1

        if verdict == "blocked":
            hard_blocked_requests += 1
            reason_key = error_code or details["blocked_reason"] or status
            by_block_reason[reason_key] += 1
        elif verdict == "schema_sql":
            schema_sql_requests += 1
        elif verdict == "airlock_cloud":
            cloud_protected_requests += 1
        elif verdict == "error":
            error_requests += 1

        day = _extract_day_bucket(ts)
        bucket = daily_map[day]
        bucket["total"] += 1
        bucket[verdict] += 1
        bucket["items_protected"] += items_protected
        bucket["permanently_removed"] += perm_sum
        bucket["reversibly_masked"] += rev_sum
        bucket["bytes_outbound"] += bytes_outbound

        events_chronological.append(
            {
                "timestamp": ts,
                "day": day,
                "trace_id": trace_id,
                "verdict": verdict,
                "status": status,
                "tier": tier,
                "preset": preset,
                "sensitivity": sensitivity,
                "product": details["product"],
                "gate_action": details["gate_action"],
                "selected_model": selected_model,
                "trust_guarantee": trust_guarantee,
                "providers": providers,
                "bytes_outbound": bytes_outbound,
                "latency_ms": latency_ms,
                "actual_cost_usd": actual_cost,
                "leak_guard_passed": leak_guard_passed,
                "error_code": error_code,
                "blocked_reason": details["blocked_reason"] or error_code,
                "permanently_removed": perm_counts,
                "reversibly_masked": rev_counts,
                "items_protected": items_protected,
                "table_rows_kept_local": details["table_rows_kept_local"],
                "private_messages_filtered": details["private_messages_filtered"],
                "warnings": warnings,
                "blocked_tiers": blocked_tiers,
                "summary": summary,
            }
        )

    perm_total_all = sum(perm_totals.values())
    rev_total_all = sum(rev_totals.values())
    total_items_protected = perm_total_all + rev_total_all

    local_protection_pct = (
        round((zero_egress_requests / total_requests) * 100.0, 1) if total_requests else 0.0
    )
    strict_zero_egress_pct = (
        round((strict_zero_egress / strict_total) * 100.0, 1) if strict_total else 100.0
    )
    leak_guard_interception_rate = (
        round(((total_requests - leak_guard_failures) / total_requests) * 100.0, 1)
        if total_requests
        else 100.0
    )

    daily_series = [
        {"day": day, **daily_map[day]}
        for day in sorted(daily_map.keys())
        if day != "unknown"
    ]
    if "unknown" in daily_map:
        daily_series.append({"day": "unknown", **daily_map["unknown"]})

    block_reasons_list = [
        {
            "code": code,
            "label": _BLOCK_REASON_LABELS.get(code, code.replace("_", " ").title()),
            "count": count,
        }
        for code, count in by_block_reason.most_common()
    ]

    recent_events = list(reversed(events_chronological[-max_events:]))

    return {
        "schema_version": DASHBOARD_SCHEMA_VERSION,
        "audit_schema_version": AUDIT_SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "kpis": {
            "total_requests": total_requests,
            "hard_blocked_requests": hard_blocked_requests,
            "zero_egress_requests": zero_egress_requests,
            "cloud_protected_requests": cloud_protected_requests,
            "schema_sql_requests": schema_sql_requests,
            "error_requests": error_requests,
            "total_items_protected": total_items_protected,
            "permanently_removed_total": perm_total_all,
            "reversibly_masked_total": rev_total_all,
            "custom_stripped_total": total_custom_stripped,
            "table_rows_kept_local": total_table_rows_kept_local,
            "private_messages_filtered": total_private_messages_filtered,
            "total_bytes_outbound": total_bytes_outbound,
            "total_actual_cost_usd": round(total_actual_cost_usd, 6),
            "local_protection_pct": local_protection_pct,
            "strict_total": strict_total,
            "strict_zero_egress": strict_zero_egress,
            "strict_zero_egress_pct": strict_zero_egress_pct,
            "leak_guard_failures": leak_guard_failures,
            "leak_guard_pass_pct": leak_guard_interception_rate,
        },
        "permanently_removed_by_type": dict(perm_totals.most_common()),
        "reversibly_masked_by_type": dict(rev_totals.most_common()),
        "block_reasons": block_reasons_list,
        "by_verdict": dict(by_verdict),
        "by_tier": dict(by_tier.most_common()),
        "by_sensitivity": dict(by_sensitivity),
        "by_provider": dict(by_provider.most_common()),
        "by_product": dict(by_product.most_common()),
        "daily_series": daily_series,
        "recent_events": recent_events,
    }


def build_synthetic_demo_entries() -> list[dict[str, Any]]:
    """Return a 100% synthetic RFC 2606 audit ledger dataset showcasing all protections."""
    base_day = datetime(2026, 12, 16, 9, 15, 0, tzinfo=timezone.utc)

    def _ts(day_offset: int, hour: int, minute: int) -> str:
        dt = base_day + timedelta(days=day_offset, hours=hour - 9, minutes=minute)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.000000Z")

    return [
        {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "trace_id": "demo_0001_leak_block",
            "timestamp": _ts(0, 9, 18),
            "request_id": "req_demo_001",
            "pipeline_name": "privacy_proxy_v2",
            "preset": "safe-frontier",
            "selected_tier": "tier1_local",
            "sensitivity": "strict",
            "trust_guarantee": "local_zero_egress",
            "selected_model": "vault-airlock-sonnet",
            "provider_ids": [],
            "entities_masked_counts": {},
            "bytes_outbound": 0,
            "estimated_cost_usd": 0.0,
            "actual_cost_usd": 0.0,
            "latency_ms": 420.5,
            "fallback_policy": "none",
            "leaves_machine_summary": "Zero bytes left this machine; outbound leak guard blocked unmasked secret before dispatch.",
            "status": "blocked_leak",
            "error_code": "outbound_leak_blocked",
            "leak_guard_passed": False,
            "warnings": ["Blocked before any cloud bytes left this host."],
            "provider_calls_metadata": [
                {
                    "product": "second_brain_airlock",
                    "blocked_reason": "secret",
                    "permanently_removed_counts": {"SECRET": 2, "IBAN": 1},
                }
            ],
            "routing": {
                "tier": "tier1_local",
                "preset": "safe-frontier",
                "reason": "Outbound leak guard blocked payload fail-closed.",
                "blocked_tiers": {"tier3a_airlock": "outbound_leak_blocked"},
            },
        },
        {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "trace_id": "demo_0002_schema_sql",
            "timestamp": _ts(0, 11, 5),
            "request_id": "req_demo_002",
            "pipeline_name": "privacy_proxy_v2",
            "preset": "safe-frontier",
            "selected_tier": "tier0_schema_exec",
            "sensitivity": "strict",
            "trust_guarantee": "schema_only_egress",
            "selected_model": "claude-sonnet",
            "provider_ids": ["frontier-subscription"],
            "entities_masked_counts": {"PERSON": 2, "EMAIL": 1},
            "bytes_outbound": 1840,
            "estimated_cost_usd": 0.0,
            "actual_cost_usd": 0.0,
            "latency_ms": 2840.2,
            "fallback_policy": "none",
            "leaves_machine_summary": "Only sanitized table schema and 3 synthetic sample rows sent; 0 real rows left this machine and SQL executed locally.",
            "status": "ok",
            "error_code": None,
            "leak_guard_passed": True,
            "warnings": [],
            "provider_calls_metadata": [
                {
                    "provider_id": "frontier-subscription",
                    "product": "schema_sql",
                    "gate_action": "send",
                    "table_rows_kept_local": 482,
                    "permanently_removed_counts": {"IBAN": 1, "LOCAL_PATH": 1},
                }
            ],
            "routing": {"tier": "tier0_schema_exec", "preset": "safe-frontier"},
        },
        {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "trace_id": "demo_0003_private_ops",
            "timestamp": _ts(1, 8, 30),
            "request_id": "req_demo_003",
            "pipeline_name": "private_ops_daily",
            "preset": "local",
            "selected_tier": "tier1_local",
            "sensitivity": "high",
            "trust_guarantee": "local_zero_egress",
            "selected_model": "local-digest-model",
            "provider_ids": ["local-llm"],
            "entities_masked_counts": {"PHONE": 5, "EMAIL": 9},
            "bytes_outbound": 0,
            "estimated_cost_usd": 0.0,
            "actual_cost_usd": 0.0,
            "latency_ms": 18400.0,
            "fallback_policy": "none",
            "leaves_machine_summary": "0 bytes left this machine; daily work digest summarized locally and personal chats dropped before inference.",
            "status": "ok",
            "error_code": None,
            "leak_guard_passed": True,
            "warnings": [],
            "provider_calls_metadata": [
                {
                    "provider_id": "local-llm",
                    "product": "private_ops",
                    "private_messages_filtered": 146,
                    "permanently_removed_counts": {"SECRET": 1, "NATIONAL_ID": 1},
                }
            ],
            "routing": {"tier": "tier1_local", "preset": "local"},
        },
        {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "trace_id": "demo_0004_airlock_staged",
            "timestamp": _ts(1, 14, 12),
            "request_id": "req_demo_004",
            "pipeline_name": "privacy_proxy_v2",
            "preset": "safe-frontier",
            "selected_tier": "tier1_local",
            "sensitivity": "high",
            "trust_guarantee": "local_zero_egress",
            "selected_model": "vault-airlock-sonnet",
            "provider_ids": ["local-vault-gate"],
            "entities_masked_counts": {"PERSON": 7, "EMAIL": 4, "AMOUNT": 6, "DATE": 5, "LOC": 3},
            "bytes_outbound": 0,
            "estimated_cost_usd": 0.0,
            "actual_cost_usd": 0.0,
            "latency_ms": 4120.0,
            "fallback_policy": "none",
            "leaves_machine_summary": "Zero bytes left this machine; Departure Manifest staged locally for user review.",
            "status": "ok",
            "error_code": None,
            "leak_guard_passed": True,
            "warnings": [],
            "provider_calls_metadata": [
                {
                    "provider_id": "local-vault-gate",
                    "product": "second_brain_airlock",
                    "gate_action": "staged",
                    "permanently_removed_counts": {"IBAN": 2, "LOCAL_PATH": 3, "SECRET": 1},
                }
            ],
            "routing": {"tier": "tier1_local", "preset": "safe-frontier"},
        },
        {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "trace_id": "demo_0005_airlock_strip",
            "timestamp": _ts(1, 14, 13),
            "request_id": "req_demo_005",
            "pipeline_name": "privacy_proxy_v2",
            "preset": "safe-frontier",
            "selected_tier": "tier1_local",
            "sensitivity": "high",
            "trust_guarantee": "local_zero_egress",
            "selected_model": "vault-airlock-sonnet",
            "provider_ids": ["local-vault-gate"],
            "entities_masked_counts": {"PERSON": 7, "EMAIL": 4, "AMOUNT": 6, "DATE": 5, "LOC": 3},
            "bytes_outbound": 0,
            "estimated_cost_usd": 0.0,
            "actual_cost_usd": 0.0,
            "latency_ms": 28.4,
            "fallback_policy": "none",
            "leaves_machine_summary": "Zero bytes left this machine; custom strip terms applied locally before approval.",
            "status": "ok",
            "error_code": None,
            "leak_guard_passed": True,
            "warnings": [],
            "provider_calls_metadata": [
                {
                    "provider_id": "local-vault-gate",
                    "product": "second_brain_airlock",
                    "gate_action": "strip",
                    "custom_strip_hits": 4,
                    "permanently_removed_counts": {"IBAN": 2, "LOCAL_PATH": 3, "SECRET": 1},
                }
            ],
            "routing": {"tier": "tier1_local", "preset": "safe-frontier"},
        },
        {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "trace_id": "demo_0006_airlock_send",
            "timestamp": _ts(1, 14, 14),
            "request_id": "req_demo_006",
            "pipeline_name": "privacy_proxy_v2",
            "preset": "safe-frontier",
            "selected_tier": "tier3a_airlock",
            "sensitivity": "high",
            "trust_guarantee": "pseudonymized_frontier",
            "selected_model": "claude-sonnet",
            "provider_ids": ["frontier-subscription"],
            "entities_masked_counts": {"PERSON": 7, "EMAIL": 4, "AMOUNT": 6, "DATE": 5, "LOC": 3},
            "bytes_outbound": 3420,
            "estimated_cost_usd": 0.0,
            "actual_cost_usd": 0.0,
            "latency_ms": 6210.5,
            "fallback_policy": "none",
            "leaves_machine_summary": "Only user-approved hard-redacted and pseudonymized payload left this machine; re-hydrated locally.",
            "status": "ok",
            "error_code": None,
            "leak_guard_passed": True,
            "warnings": [],
            "provider_calls_metadata": [
                {
                    "provider_id": "frontier-subscription",
                    "product": "second_brain_airlock",
                    "gate_action": "send",
                    "custom_strip_hits": 4,
                    "permanently_removed_counts": {"IBAN": 2, "LOCAL_PATH": 3, "SECRET": 1},
                }
            ],
            "routing": {"tier": "tier3a_airlock", "preset": "safe-frontier"},
        },
        {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "trace_id": "demo_0007_policy_block",
            "timestamp": _ts(2, 10, 42),
            "request_id": "req_demo_007",
            "pipeline_name": "privacy_proxy_v2",
            "preset": "local",
            "selected_tier": "tier1_local",
            "sensitivity": "strict",
            "trust_guarantee": "local_zero_egress",
            "selected_model": "vault-airlock-opus",
            "provider_ids": [],
            "entities_masked_counts": {},
            "bytes_outbound": 0,
            "estimated_cost_usd": 0.0,
            "actual_cost_usd": 0.0,
            "latency_ms": 12.1,
            "fallback_policy": "none",
            "leaves_machine_summary": "Zero bytes left this machine; local-only preset refused cloud send command.",
            "status": "blocked_policy",
            "error_code": "local_only_policy",
            "leak_guard_passed": True,
            "warnings": [],
            "provider_calls_metadata": [
                {"product": "second_brain_airlock", "blocked_reason": "local_only_policy"}
            ],
            "routing": {
                "tier": "tier1_local",
                "preset": "local",
                "blocked_tiers": {"tier3a_airlock": "local_only_policy"},
            },
        },
        {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "trace_id": "demo_0008_sql_block",
            "timestamp": _ts(3, 15, 20),
            "request_id": "req_demo_008",
            "pipeline_name": "privacy_proxy_v2",
            "preset": "safe-frontier",
            "selected_tier": "tier0_schema_exec",
            "sensitivity": "high",
            "trust_guarantee": "schema_only_egress",
            "selected_model": "claude-sonnet",
            "provider_ids": ["frontier-subscription"],
            "entities_masked_counts": {},
            "bytes_outbound": 1210,
            "estimated_cost_usd": 0.0,
            "actual_cost_usd": 0.0,
            "latency_ms": 2110.0,
            "fallback_policy": "none",
            "leaves_machine_summary": "0 real table rows left this machine; restricted SQLite guard blocked unsafe PRAGMA statement.",
            "status": "blocked_policy",
            "error_code": "sql_policy_violation",
            "leak_guard_passed": True,
            "warnings": ["Unsafe SQL statement rejected before execution."],
            "provider_calls_metadata": [
                {
                    "provider_id": "frontier-subscription",
                    "product": "schema_sql",
                    "table_rows_kept_local": 768,
                    "blocked_reason": "sql_policy_violation",
                }
            ],
            "routing": {"tier": "tier0_schema_exec", "preset": "safe-frontier"},
        },
        {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "trace_id": "demo_0009_private_connector",
            "timestamp": _ts(4, 11, 15),
            "request_id": "req_demo_009",
            "pipeline_name": "private_connector_query",
            "preset": "safe-frontier",
            "selected_tier": "tier1_local",
            "sensitivity": "high",
            "trust_guarantee": "local_zero_egress",
            "selected_model": "local-query-model",
            "provider_ids": ["local-llm"],
            "entities_masked_counts": {"PERSON": 5, "EMAIL": 3, "ORG": 2},
            "bytes_outbound": 0,
            "estimated_cost_usd": 0.0,
            "actual_cost_usd": 0.0,
            "latency_ms": 14200.0,
            "fallback_policy": "none",
            "leaves_machine_summary": "0 bytes left this machine; work messages queried locally and Airlock-pseudonymized for downstream cloud agent.",
            "status": "ok",
            "error_code": None,
            "leak_guard_passed": True,
            "warnings": [],
            "provider_calls_metadata": [
                {
                    "provider_id": "local-llm",
                    "product": "private_connector",
                    "private_messages_filtered": 89,
                    "permanently_removed_counts": {"CARD": 1, "SECRET": 2},
                }
            ],
            "routing": {"tier": "tier1_local", "preset": "safe-frontier"},
        },
        {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "trace_id": "demo_0010_local_answer",
            "timestamp": _ts(5, 16, 40),
            "request_id": "req_demo_010",
            "pipeline_name": "privacy_proxy_v2",
            "preset": "safe-frontier",
            "selected_tier": "tier1_local",
            "sensitivity": "strict",
            "trust_guarantee": "local_zero_egress",
            "selected_model": "local",
            "provider_ids": ["local-vault-answerer"],
            "entities_masked_counts": {"PERSON": 3, "DATE": 4, "AMOUNT": 5},
            "bytes_outbound": 0,
            "estimated_cost_usd": 0.0,
            "actual_cost_usd": 0.0,
            "latency_ms": 8410.0,
            "fallback_policy": "none",
            "leaves_machine_summary": "Zero bytes left this machine; user chose 'local' to answer strictly on-device.",
            "status": "ok",
            "error_code": None,
            "leak_guard_passed": True,
            "warnings": [],
            "provider_calls_metadata": [
                {
                    "provider_id": "local-vault-answerer",
                    "product": "second_brain_airlock",
                    "gate_action": "local",
                    "permanently_removed_counts": {"NATIONAL_ID": 2, "IBAN": 1},
                }
            ],
            "routing": {"tier": "tier1_local", "preset": "safe-frontier"},
        },
        {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "trace_id": "demo_0011_airlock_cloud",
            "timestamp": _ts(6, 13, 5),
            "request_id": "req_demo_011",
            "pipeline_name": "privacy_proxy_v2",
            "preset": "safe-frontier",
            "selected_tier": "tier3a_airlock",
            "sensitivity": "high",
            "trust_guarantee": "pseudonymized_frontier",
            "selected_model": "gemini-neon",
            "provider_ids": ["frontier-subscription"],
            "entities_masked_counts": {"PERSON": 6, "EMAIL": 3, "LOC": 9, "DATE": 4, "AMOUNT": 3, "ORG": 2},
            "bytes_outbound": 4890,
            "estimated_cost_usd": 0.0,
            "actual_cost_usd": 0.0,
            "latency_ms": 5180.0,
            "fallback_policy": "none",
            "leaves_machine_summary": "Only hard-redacted and pseudonymized text left this machine; 27 entities masked locally and restored on stream.",
            "status": "ok",
            "error_code": None,
            "leak_guard_passed": True,
            "warnings": [],
            "provider_calls_metadata": [
                {
                    "provider_id": "frontier-subscription",
                    "product": "second_brain_airlock",
                    "gate_action": "send",
                    "permanently_removed_counts": {"LOCAL_PATH": 4, "SECRET": 1},
                }
            ],
            "routing": {"tier": "tier3a_airlock", "preset": "safe-frontier"},
        },
        {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "trace_id": "demo_0012_private_chat_refused",
            "timestamp": _ts(6, 16, 52),
            "request_id": "req_demo_012",
            "pipeline_name": "private_connector_query",
            "preset": "safe-frontier",
            "selected_tier": "tier1_local",
            "sensitivity": "strict",
            "trust_guarantee": "local_zero_egress",
            "selected_model": "local-query-model",
            "provider_ids": [],
            "entities_masked_counts": {},
            "bytes_outbound": 0,
            "estimated_cost_usd": 0.0,
            "actual_cost_usd": 0.0,
            "latency_ms": 4.2,
            "fallback_policy": "none",
            "leaves_machine_summary": "Zero bytes left this machine; hard-excluded private chat query refused by Layer-1 policy.",
            "status": "blocked_policy",
            "error_code": "private_chat_refused",
            "leak_guard_passed": True,
            "warnings": [],
            "provider_calls_metadata": [
                {"product": "private_connector", "blocked_reason": "private_chat_refused"}
            ],
            "routing": {
                "tier": "tier1_local",
                "preset": "safe-frontier",
                "blocked_tiers": {"tier1_local": "private_chat_refused"},
            },
        },
    ]


def _escape_json_for_script_tag(payload: Any) -> str:
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


_DASHBOARD_CSS = """
:root {
  --bg: #0b1017;
  --surface: #121924;
  --surface-2: #182232;
  --border: #243247;
  --text: #e7eef8;
  --muted: #8fa3bd;
  --emerald: #22c55e;
  --emerald-soft: rgba(34, 197, 94, 0.14);
  --teal: #14b8a6;
  --sky: #38bdf8;
  --sky-soft: rgba(56, 189, 248, 0.14);
  --violet: #a78bfa;
  --violet-soft: rgba(167, 139, 250, 0.15);
  --amber: #f59e0b;
  --amber-soft: rgba(245, 158, 11, 0.15);
  --coral: #f43f5e;
  --coral-soft: rgba(244, 63, 94, 0.15);
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
}
* { box-sizing: border-box; }
html, body {
  margin: 0; padding: 0;
  background: var(--bg); color: var(--text);
  font-family: var(--sans); font-size: 14px; line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
.wrap { max-width: 1260px; margin: 0 auto; padding: 24px 20px 48px; }
header.top {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
  gap: 14px; padding-bottom: 18px; border-bottom: 1px solid var(--border); margin-bottom: 20px;
}
.brand { display: flex; align-items: center; gap: 12px; }
.shield-icon {
  width: 40px; height: 40px; border-radius: 10px;
  background: linear-gradient(135deg, rgba(34,197,94,0.22), rgba(20,184,166,0.12));
  border: 1px solid rgba(34,197,94,0.38);
  display: flex; align-items: center; justify-content: center; flex-shrink: 0;
}
h1 { margin: 0; font-size: 20px; font-weight: 700; letter-spacing: -0.02em; }
.subtitle { color: var(--muted); font-size: 12.5px; margin-top: 2px; }
.header-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.pill {
  display: inline-flex; align-items: center; gap: 6px;
  padding: 5px 10px; border-radius: 999px; font-size: 12px; font-weight: 600;
  background: var(--surface-2); border: 1px solid var(--border); color: var(--muted);
}
.pill.live { color: var(--emerald); border-color: rgba(34,197,94,0.35); background: var(--emerald-soft); }
.pill.demo { color: var(--amber); border-color: rgba(245,158,11,0.35); background: var(--amber-soft); }
.dot { width: 7px; height: 7px; border-radius: 50%; background: currentColor; display: inline-block; }
button.btn {
  background: var(--surface-2); color: var(--text); border: 1px solid var(--border);
  border-radius: 8px; padding: 6px 12px; font-size: 12.5px; font-weight: 600;
  cursor: pointer; transition: border-color 0.15s, background 0.15s;
}
button.btn:hover { border-color: var(--sky); background: #1e2a3d; }
button.btn.active { border-color: var(--emerald); background: var(--emerald-soft); color: var(--emerald); }

.kpi-grid {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 12px; margin-bottom: 18px;
}
.kpi {
  background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
  padding: 15px 16px; position: relative; overflow: hidden;
}
.kpi::before {
  content: ""; position: absolute; top: 0; left: 0; right: 0; height: 2.5px;
  background: var(--accent, var(--emerald));
}
.kpi-label { font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); font-weight: 600; }
.kpi-val { font-size: 28px; font-weight: 700; margin: 4px 0 3px; letter-spacing: -0.02em; font-variant-numeric: tabular-nums; }
.kpi-sub { font-size: 12px; color: var(--muted); }

.grid-2 { display: grid; grid-template-columns: 1.25fr 1fr; gap: 14px; margin-bottom: 16px; }
.grid-3 { display: grid; grid-template-columns: 1.15fr 1fr 0.95fr; gap: 14px; margin-bottom: 18px; }
@media (max-width: 960px) { .grid-2, .grid-3 { grid-template-columns: 1fr; } }

.card {
  background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
  padding: 16px 18px;
}
.card-head { display: flex; justify-content: space-between; align-items: baseline; gap: 8px; margin-bottom: 12px; }
.card-title { font-size: 14px; font-weight: 700; margin: 0; }
.card-hint { font-size: 11.5px; color: var(--muted); }

.legend { display: flex; flex-wrap: wrap; gap: 12px; font-size: 11.5px; color: var(--muted); margin-bottom: 8px; }
.legend span { display: inline-flex; align-items: center; gap: 5px; }
.swatch { width: 10px; height: 10px; border-radius: 3px; display: inline-block; }

.bar-group-title {
  font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em;
  color: var(--muted); font-weight: 700; margin: 10px 0 7px;
}
.bar-group-title:first-child { margin-top: 0; }
.bar-row {
  display: grid; grid-template-columns: 132px 1fr 48px; align-items: center; gap: 8px;
  margin-bottom: 6px; padding: 3px 6px; border-radius: 6px; cursor: pointer;
  transition: background 0.12s;
}
.bar-row:hover { background: rgba(255,255,255,0.04); }
.bar-row.selected { background: rgba(56,189,248,0.14); outline: 1px solid rgba(56,189,248,0.45); }
.bar-name { font-family: var(--mono); font-size: 11.5px; color: var(--text); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.bar-track { height: 9px; background: var(--surface-2); border-radius: 999px; overflow: hidden; }
.bar-fill { height: 100%; border-radius: 999px; min-width: 4px; }
.bar-num { text-align: right; font-family: var(--mono); font-size: 12px; font-weight: 600; color: var(--text); font-variant-numeric: tabular-nums; }

.reason-row {
  display: flex; justify-content: space-between; align-items: center; gap: 8px;
  padding: 7px 10px; border-radius: 8px; background: var(--surface-2);
  border: 1px solid rgba(244,63,94,0.22); margin-bottom: 7px; cursor: pointer;
}
.reason-row:hover { border-color: var(--coral); }
.reason-label { font-size: 12.5px; font-weight: 600; }
.reason-code { font-family: var(--mono); font-size: 11px; color: var(--muted); }
.reason-count { font-family: var(--mono); font-size: 13px; font-weight: 700; color: var(--coral); }

.stat-pair {
  display: flex; justify-content: space-between; align-items: center;
  padding: 6px 0; border-bottom: 1px solid rgba(255,255,255,0.05); font-size: 12.5px;
}
.stat-pair:last-child { border-bottom: none; }
.stat-k { color: var(--muted); }
.stat-v { font-family: var(--mono); font-weight: 600; }

.toolbar {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
  gap: 10px; margin-bottom: 12px;
}
.filters { display: flex; flex-wrap: wrap; gap: 6px; }
.chip {
  background: var(--surface-2); border: 1px solid var(--border); color: var(--muted);
  border-radius: 999px; padding: 5px 11px; font-size: 12px; font-weight: 600; cursor: pointer;
}
.chip:hover { color: var(--text); border-color: #3a4f6d; }
.chip.active { background: var(--sky-soft); border-color: var(--sky); color: var(--sky); }
.search-box {
  background: var(--surface-2); border: 1px solid var(--border); color: var(--text);
  border-radius: 8px; padding: 6px 11px; font-size: 12.5px; min-width: 220px; outline: none;
}
.search-box:focus { border-color: var(--sky); }

.table-wrap { overflow-x: auto; }
table.log { width: 100%; border-collapse: collapse; font-size: 12.5px; }
table.log th {
  text-align: left; padding: 8px 10px; color: var(--muted); font-size: 11px;
  text-transform: uppercase; letter-spacing: 0.05em; border-bottom: 1px solid var(--border);
  white-space: nowrap;
}
table.log td {
  padding: 9px 10px; border-bottom: 1px solid rgba(255,255,255,0.05); vertical-align: top;
}
table.log tr.ev-row { cursor: pointer; transition: background 0.1s; }
table.log tr.ev-row:hover { background: rgba(255,255,255,0.03); }
table.log tr.detail-row td { background: #0e1520; padding: 12px 14px; }
.mono { font-family: var(--mono); font-size: 11.5px; }

.badge {
  display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px;
  font-weight: 700; letter-spacing: 0.02em; white-space: nowrap;
}
.b-blocked { background: var(--coral-soft); color: var(--coral); border: 1px solid rgba(244,63,94,0.35); }
.b-local { background: var(--emerald-soft); color: var(--emerald); border: 1px solid rgba(34,197,94,0.35); }
.b-cloud { background: var(--sky-soft); color: var(--sky); border: 1px solid rgba(56,189,248,0.35); }
.b-schema { background: var(--violet-soft); color: var(--violet); border: 1px solid rgba(167,139,250,0.35); }
.b-error { background: var(--amber-soft); color: var(--amber); border: 1px solid rgba(245,158,11,0.35); }

.sens-strict { color: var(--coral); font-weight: 700; }
.sens-high { color: var(--amber); font-weight: 600; }
.sens-medium { color: var(--sky); }
.sens-low { color: var(--muted); }

.tags { display: flex; flex-wrap: wrap; gap: 4px; }
.etag {
  font-family: var(--mono); font-size: 10.5px; padding: 1px 6px; border-radius: 5px;
  border: 1px solid var(--border); background: var(--surface-2); white-space: nowrap;
}
.etag.perm { border-color: rgba(244,63,94,0.4); color: #fda4af; background: rgba(244,63,94,0.1); }
.etag.rev { border-color: rgba(34,197,94,0.35); color: #86efac; background: rgba(34,197,94,0.09); }
.etag.local-data { border-color: rgba(167,139,250,0.4); color: #d8b4fe; background: rgba(167,139,250,0.1); }

.receipt {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 10px 18px; font-size: 12px;
}
.receipt dt { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; }
.receipt dd { margin: 2px 0 0; font-family: var(--mono); word-break: break-word; }
.empty { color: var(--muted); font-size: 13px; padding: 18px 8px; text-align: center; }
footer.foot {
  margin-top: 24px; padding-top: 14px; border-top: 1px solid var(--border);
  color: var(--muted); font-size: 11.5px; display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px;
}
"""

_DASHBOARD_JS = r"""
(function () {
  "use strict";

  var dataEl = document.getElementById("dashboard-data");
  var state = JSON.parse(dataEl ? dataEl.textContent : "{}");
  var filterVerdict = "all";
  var filterEntity = "";
  var filterSearch = "";
  var expandedTrace = "";
  var autoTimer = null;

  var VERDICT_META = {
    blocked: { label: "BLOCKED", cls: "b-blocked" },
    kept_local: { label: "LOCAL 0 B", cls: "b-local" },
    schema_sql: { label: "SCHEMA 0-ROW", cls: "b-schema" },
    airlock_cloud: { label: "AIRLOCK", cls: "b-cloud" },
    error: { label: "ERROR", cls: "b-error" }
  };

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        if (k === "class") node.className = attrs[k];
        else if (k === "text") node.textContent = attrs[k];
        else if (k === "style") node.setAttribute("style", attrs[k]);
        else if (k.indexOf("on") === 0 && typeof attrs[k] === "function") {
          node.addEventListener(k.slice(2), attrs[k]);
        } else {
          node.setAttribute(k, attrs[k]);
        }
      });
    }
    if (children) {
      (Array.isArray(children) ? children : [children]).forEach(function (c) {
        if (c === null || c === undefined) return;
        node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
      });
    }
    return node;
  }

  function fmtBytes(b) {
    var n = Number(b || 0);
    if (n === 0) return "0 B";
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
    return (n / 1048576).toFixed(2) + " MB";
  }

  function fmtNum(n) {
    return Number(n || 0).toLocaleString();
  }

  function fmtTime(iso) {
    if (!iso) return "-";
    return iso.replace("T", " ").replace(/\.\d+Z$/, "Z").slice(0, 19);
  }

  function renderKpis(kpis) {
    var grid = document.getElementById("kpi-grid");
    grid.textContent = "";
    var cards = [
      {
        label: "Hard-Blocked & Refused",
        val: fmtNum(kpis.hard_blocked_requests),
        sub: "0 bytes leaked · Leak guard pass " + kpis.leak_guard_pass_pct + "%",
        accent: "var(--coral)"
      },
      {
        label: "Items Prevented from Cloud",
        val: fmtNum(kpis.total_items_protected),
        sub: fmtNum(kpis.permanently_removed_total) + " hard-stripped · " + fmtNum(kpis.reversibly_masked_total) + " Airlock-masked",
        accent: "var(--emerald)"
      },
      {
        label: "Kept 100% Local (0 B)",
        val: fmtNum(kpis.zero_egress_requests) + " (" + kpis.local_protection_pct + "%)",
        sub: "Strict docs 0-egress: " + kpis.strict_zero_egress + "/" + kpis.strict_total + " (" + kpis.strict_zero_egress_pct + "%)",
        accent: "var(--teal)"
      },
      {
        label: "Rows & Messages Kept Local",
        val: fmtNum((kpis.table_rows_kept_local || 0) + (kpis.private_messages_filtered || 0)),
        sub: fmtNum(kpis.table_rows_kept_local || 0) + " table rows · " + fmtNum(kpis.private_messages_filtered || 0) + " private msgs filtered",
        accent: "var(--violet)"
      },
      {
        label: "Airlock Cloud Requests",
        val: fmtNum((kpis.cloud_protected_requests || 0) + (kpis.schema_sql_requests || 0)),
        sub: fmtBytes(kpis.total_bytes_outbound) + " sanitized total · " + fmtNum(kpis.total_requests) + " total events",
        accent: "var(--sky)"
      }
    ];
    cards.forEach(function (c) {
      grid.appendChild(
        el("div", { class: "kpi", style: "--accent:" + c.accent }, [
          el("div", { class: "kpi-label", text: c.label }),
          el("div", { class: "kpi-val", text: c.val }),
          el("div", { class: "kpi-sub", text: c.sub })
        ])
      );
    });
  }

  function renderTimeline(series) {
    var box = document.getElementById("timeline-box");
    box.textContent = "";
    if (!series || !series.length) {
      box.appendChild(el("div", { class: "empty", text: "No audit events recorded yet." }));
      return;
    }
    var visible = series.slice(-14);
    var maxTotal = 1;
    visible.forEach(function (d) { if (d.total > maxTotal) maxTotal = d.total; });

    var W = 620, H = 190, padL = 34, padR = 14, padT = 14, padB = 30;
    var plotW = W - padL - padR, plotH = H - padT - padB;
    var svgNS = "http://www.w3.org/2000/svg";
    var svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("viewBox", "0 0 " + W + " " + H);
    svg.setAttribute("style", "width:100%;height:auto;display:block;");

    [0, 0.5, 1].forEach(function (frac) {
      var y = padT + plotH * (1 - frac);
      var line = document.createElementNS(svgNS, "line");
      line.setAttribute("x1", padL); line.setAttribute("x2", W - padR);
      line.setAttribute("y1", y); line.setAttribute("y2", y);
      line.setAttribute("stroke", "#243247"); line.setAttribute("stroke-dasharray", frac === 0 ? "" : "3,3");
      svg.appendChild(line);
      var lbl = document.createElementNS(svgNS, "text");
      lbl.setAttribute("x", padL - 6); lbl.setAttribute("y", y + 4);
      lbl.setAttribute("text-anchor", "end"); lbl.setAttribute("fill", "#8fa3bd");
      lbl.setAttribute("font-size", "10"); lbl.setAttribute("font-family", "ui-monospace, monospace");
      lbl.textContent = String(Math.round(maxTotal * frac));
      svg.appendChild(lbl);
    });

    var step = plotW / visible.length;
    var barW = Math.max(12, Math.min(38, step * 0.58));
    var stacks = [
      { key: "kept_local", color: "#22c55e" },
      { key: "schema_sql", color: "#a78bfa" },
      { key: "airlock_cloud", color: "#38bdf8" },
      { key: "blocked", color: "#f43f5e" },
      { key: "error", color: "#f59e0b" }
    ];

    visible.forEach(function (d, idx) {
      var x = padL + idx * step + (step - barW) / 2;
      var curY = padT + plotH;
      var g = document.createElementNS(svgNS, "g");
      var title = document.createElementNS(svgNS, "title");
      title.textContent =
        d.day + ": " + d.total + " reqs (" +
        d.blocked + " blocked, " + d.kept_local + " local, " +
        d.airlock_cloud + " airlock, " + d.schema_sql + " schema SQL, " +
        d.items_protected + " items protected)";
      g.appendChild(title);

      stacks.forEach(function (st) {
        var val = d[st.key] || 0;
        if (!val) return;
        var h = Math.max(2, (val / maxTotal) * plotH);
        curY -= h;
        var rect = document.createElementNS(svgNS, "rect");
        rect.setAttribute("x", x); rect.setAttribute("y", curY);
        rect.setAttribute("width", barW); rect.setAttribute("height", h);
        rect.setAttribute("rx", "2"); rect.setAttribute("fill", st.color);
        g.appendChild(rect);
      });

      var xLbl = document.createElementNS(svgNS, "text");
      xLbl.setAttribute("x", x + barW / 2); xLbl.setAttribute("y", H - 10);
      xLbl.setAttribute("text-anchor", "middle"); xLbl.setAttribute("fill", "#8fa3bd");
      xLbl.setAttribute("font-size", "10"); xLbl.setAttribute("font-family", "ui-monospace, monospace");
      xLbl.textContent = d.day.length >= 10 ? d.day.slice(5) : d.day;
      g.appendChild(xLbl);
      svg.appendChild(g);
    });

    box.appendChild(svg);
  }

  function renderEntityBars(permMap, revMap) {
    var box = document.getElementById("entity-bars");
    box.textContent = "";

    var allVals = [];
    Object.keys(permMap || {}).forEach(function (k) { allVals.push(permMap[k]); });
    Object.keys(revMap || {}).forEach(function (k) { allVals.push(revMap[k]); });
    var maxVal = Math.max.apply(null, allVals.length ? allVals : [1]);

    function addGroup(titleText, mapObj, color) {
      var keys = Object.keys(mapObj || {});
      box.appendChild(el("div", { class: "bar-group-title", text: titleText }));
      if (!keys.length) {
        box.appendChild(el("div", { class: "card-hint", text: "None recorded yet." }));
        return;
      }
      keys.forEach(function (k) {
        var count = mapObj[k];
        var pct = Math.max(4, Math.round((count / maxVal) * 100));
        var row = el("div", {
          class: "bar-row" + (filterEntity === k ? " selected" : ""),
          onclick: function () {
            filterEntity = filterEntity === k ? "" : k;
            renderEntityBars(state.analytics.permanently_removed_by_type, state.analytics.reversibly_masked_by_type);
            renderLog();
          }
        }, [
          el("div", { class: "bar-name", text: k }),
          el("div", { class: "bar-track" }, el("div", { class: "bar-fill", style: "width:" + pct + "%;background:" + color })),
          el("div", { class: "bar-num", text: fmtNum(count) })
        ]);
        box.appendChild(row);
      });
    }

    addGroup("Permanently Stripped (Never Sent, Never Restorable)", permMap, "var(--coral)");
    addGroup("Reversibly Masked (Airlock Tokens)", revMap, "var(--emerald)");
  }

  function renderBlockReasonsAndBreakdowns(analytics) {
    var rBox = document.getElementById("block-reasons");
    rBox.textContent = "";
    var reasons = analytics.block_reasons || [];
    if (!reasons.length) {
      rBox.appendChild(el("div", { class: "empty", text: "No hard blocks recorded yet — all requests passed cleanly." }));
    } else {
      reasons.forEach(function (r) {
        rBox.appendChild(
          el("div", {
            class: "reason-row",
            onclick: function () {
              filterVerdict = "blocked";
              filterSearch = r.code;
              document.getElementById("search-input").value = r.code;
              syncFilterChips();
              renderLog();
            }
          }, [
            el("div", null, [
              el("div", { class: "reason-label", text: r.label }),
              el("div", { class: "reason-code", text: r.code })
            ]),
            el("div", { class: "reason-count", text: fmtNum(r.count) })
          ])
        );
      });
    }

    var tBox = document.getElementById("tier-breakdown");
    tBox.textContent = "";
    var tierNames = {
      tier0_schema_exec: "Tier 0 · Schema-Only Table SQL",
      tier1_local: "Tier 1 · Local Zero-Egress",
      tier3a_airlock: "Tier 3A · Airlock Masked Frontier"
    };
    Object.keys(analytics.by_tier || {}).forEach(function (k) {
      tBox.appendChild(
        el("div", { class: "stat-pair" }, [
          el("span", { class: "stat-k", text: tierNames[k] || k }),
          el("span", { class: "stat-v", text: fmtNum(analytics.by_tier[k]) })
        ])
      );
    });
    if (analytics.by_product && Object.keys(analytics.by_product).length) {
      tBox.appendChild(el("div", { class: "bar-group-title", text: "By Product Surface" }));
      Object.keys(analytics.by_product).forEach(function (p) {
        tBox.appendChild(
          el("div", { class: "stat-pair" }, [
            el("span", { class: "stat-k", text: p.replace(/_/g, " ") }),
            el("span", { class: "stat-v", text: fmtNum(analytics.by_product[p]) })
          ])
        );
      });
    }

    var sBox = document.getElementById("sens-breakdown");
    sBox.textContent = "";
    ["strict", "high", "medium", "low"].forEach(function (lvl) {
      var cnt = (analytics.by_sensitivity || {})[lvl] || 0;
      if (!cnt) return;
      sBox.appendChild(
        el("div", { class: "stat-pair" }, [
          el("span", { class: "sens-" + lvl, text: lvl.toUpperCase() }),
          el("span", { class: "stat-v", text: fmtNum(cnt) })
        ])
      );
    });
    var provs = analytics.by_provider || {};
    if (Object.keys(provs).length) {
      sBox.appendChild(el("div", { class: "bar-group-title", text: "Providers / Gate Handlers" }));
      Object.keys(provs).forEach(function (pr) {
        sBox.appendChild(
          el("div", { class: "stat-pair" }, [
            el("span", { class: "stat-k mono", text: pr }),
            el("span", { class: "stat-v", text: fmtNum(provs[pr]) })
          ])
        );
      });
    }
  }

  function eventMatches(ev) {
    if (filterVerdict === "blocked" && ev.verdict !== "blocked") return false;
    if (filterVerdict === "kept_local" && ev.bytes_outbound !== 0) return false;
    if (filterVerdict === "perm_stripped" && !Object.keys(ev.permanently_removed || {}).length) return false;
    if (filterVerdict === "airlock_cloud" && ev.verdict !== "airlock_cloud") return false;
    if (filterVerdict === "schema_sql" && ev.verdict !== "schema_sql") return false;
    if (filterVerdict === "strict" && ev.sensitivity !== "strict") return false;

    if (filterEntity) {
      var hasP = ev.permanently_removed && ev.permanently_removed[filterEntity] > 0;
      var hasR = ev.reversibly_masked && ev.reversibly_masked[filterEntity] > 0;
      if (!hasP && !hasR) return false;
    }

    if (filterSearch) {
      var q = filterSearch.toLowerCase();
      var hay = [
        ev.trace_id, ev.status, ev.tier, ev.sensitivity, ev.product,
        ev.selected_model, ev.error_code, ev.blocked_reason, ev.summary,
        (ev.providers || []).join(" "),
        Object.keys(ev.permanently_removed || {}).join(" "),
        Object.keys(ev.reversibly_masked || {}).join(" ")
      ].join(" ").toLowerCase();
      if (hay.indexOf(q) === -1) return false;
    }
    return true;
  }

  function renderLog() {
    var tbody = document.getElementById("log-body");
    tbody.textContent = "";
    var events = (state.analytics && state.analytics.recent_events) || [];
    var filtered = events.filter(eventMatches);
    var countEl = document.getElementById("log-count");
    countEl.textContent =
      "Showing " + filtered.length + " of " + events.length + " events" +
      (filterEntity ? " · filtered by " + filterEntity : "");

    if (!filtered.length) {
      tbody.appendChild(
        el("tr", null, el("td", { colspan: "7", class: "empty", text: "No events match the active filters." }))
      );
      return;
    }

    filtered.forEach(function (ev) {
      var vm = VERDICT_META[ev.verdict] || { label: ev.status, cls: "b-local" };
      var tagNodes = [];
      Object.keys(ev.permanently_removed || {}).forEach(function (k) {
        tagNodes.push(el("span", { class: "etag perm", text: ev.permanently_removed[k] + "x " + k }));
      });
      Object.keys(ev.reversibly_masked || {}).forEach(function (k) {
        tagNodes.push(el("span", { class: "etag rev", text: ev.reversibly_masked[k] + "x " + k }));
      });
      if (ev.table_rows_kept_local > 0) {
        tagNodes.push(el("span", { class: "etag local-data", text: ev.table_rows_kept_local + " rows local" }));
      }
      if (ev.private_messages_filtered > 0) {
        tagNodes.push(el("span", { class: "etag local-data", text: ev.private_messages_filtered + " msgs filtered" }));
      }
      if (!tagNodes.length && ev.error_code) {
        tagNodes.push(el("span", { class: "etag perm", text: ev.error_code }));
      }

      var row = el("tr", {
        class: "ev-row",
        onclick: function () {
          expandedTrace = expandedTrace === ev.trace_id ? "" : ev.trace_id;
          renderLog();
        }
      }, [
        el("td", { class: "mono", text: fmtTime(ev.timestamp) }),
        el("td", null, el("span", { class: "badge " + vm.cls, text: vm.label })),
        el("td", null, el("span", { class: "sens-" + (ev.sensitivity || "low"), text: (ev.sensitivity || "-").toUpperCase() })),
        el("td", null, el("div", { class: "tags" }, tagNodes.length ? tagNodes : [el("span", { class: "card-hint", text: "-" })])),
        el("td", { class: "mono", text: fmtBytes(ev.bytes_outbound) }),
        el("td", { class: "mono", text: ev.latency_ms ? Math.round(ev.latency_ms) + " ms" : "-" }),
        el("td", { text: ev.summary || ev.status })
      ]);
      tbody.appendChild(row);

      if (expandedTrace === ev.trace_id) {
        var dl = el("dl", { class: "receipt" }, [
          el("div", null, [el("dt", { text: "Trace ID" }), el("dd", { text: ev.trace_id || "-" })]),
          el("div", null, [el("dt", { text: "Tier & Trust Guarantee" }), el("dd", { text: (ev.tier || "-") + " · " + (ev.trust_guarantee || "-") })]),
          el("div", null, [el("dt", { text: "Model / Providers" }), el("dd", { text: (ev.selected_model || "-") + " · " + ((ev.providers || []).join(", ") || "none") })]),
          el("div", null, [el("dt", { text: "Product & Action" }), el("dd", { text: (ev.product || "-") + (ev.gate_action ? " (" + ev.gate_action + ")" : "") })]),
          el("div", null, [el("dt", { text: "Error / Block Code" }), el("dd", { text: ev.error_code || "none (leak guard passed: " + ev.leak_guard_passed + ")" })]),
          el("div", null, [el("dt", { text: "Warnings / Blocked Tiers" }), el("dd", { text: ((ev.warnings || []).join("; ") || "none") + (Object.keys(ev.blocked_tiers || {}).length ? " | " + JSON.stringify(ev.blocked_tiers) : "") })])
        ]);
        tbody.appendChild(el("tr", { class: "detail-row" }, el("td", { colspan: "7" }, dl)));
      }
    });
  }

  function syncFilterChips() {
    var nodes = document.querySelectorAll(".chip[data-filter]");
    nodes.forEach(function (n) {
      if (n.getAttribute("data-filter") === filterVerdict) n.classList.add("active");
      else n.classList.remove("active");
    });
  }

  function renderAll() {
    var analytics = state.analytics || {};
    renderKpis(analytics.kpis || {});
    renderTimeline(analytics.daily_series || []);
    renderEntityBars(analytics.permanently_removed_by_type || {}, analytics.reversibly_masked_by_type || {});
    renderBlockReasonsAndBreakdowns(analytics);
    renderLog();
    var genEl = document.getElementById("generated-at");
    if (genEl && analytics.generated_at) genEl.textContent = "Updated " + fmtTime(analytics.generated_at);
  }

  function refreshLive() {
    if (!state.live_api_path) return;
    var btn = document.getElementById("refresh-btn");
    if (btn) btn.textContent = "Refreshing...";
    fetch(state.live_api_path + "?limit=500", { credentials: "same-origin" })
      .then(function (resp) {
        if (!resp.ok) throw new Error("HTTP " + resp.status);
        return resp.json();
      })
      .then(function (payload) {
        if (payload && payload.dashboard) {
          state.analytics = payload.dashboard;
          renderAll();
        }
        if (btn) btn.textContent = "Refresh Now";
      })
      .catch(function () {
        if (btn) btn.textContent = "Refresh Failed";
      });
  }

  document.querySelectorAll(".chip[data-filter]").forEach(function (chip) {
    chip.addEventListener("click", function () {
      filterVerdict = chip.getAttribute("data-filter");
      syncFilterChips();
      renderLog();
    });
  });

  var searchInput = document.getElementById("search-input");
  if (searchInput) {
    searchInput.addEventListener("input", function () {
      filterSearch = searchInput.value.trim();
      renderLog();
    });
  }

  var clearBtn = document.getElementById("clear-filters");
  if (clearBtn) {
    clearBtn.addEventListener("click", function () {
      filterVerdict = "all";
      filterEntity = "";
      filterSearch = "";
      if (searchInput) searchInput.value = "";
      syncFilterChips();
      renderEntityBars(state.analytics.permanently_removed_by_type || {}, state.analytics.reversibly_masked_by_type || {});
      renderLog();
    });
  }

  var refreshBtn = document.getElementById("refresh-btn");
  if (refreshBtn && state.live_api_path) {
    refreshBtn.addEventListener("click", refreshLive);
  }

  var autoBtn = document.getElementById("auto-btn");
  if (autoBtn && state.live_api_path) {
    autoBtn.addEventListener("click", function () {
      if (autoTimer) {
        clearInterval(autoTimer);
        autoTimer = null;
        autoBtn.classList.remove("active");
        autoBtn.textContent = "Auto-Refresh: Off";
      } else {
        autoTimer = setInterval(refreshLive, 15000);
        autoBtn.classList.add("active");
        autoBtn.textContent = "Auto-Refresh: 15s";
      }
    });
  }

  syncFilterChips();
  renderAll();
})();
"""


def dashboard_csp_header() -> str:
    """Return the exact strict Content-Security-Policy header matching `_DASHBOARD_JS`."""
    digest = hashlib.sha256(_DASHBOARD_JS.encode("utf-8")).digest()
    script_hash = base64.b64encode(digest).decode("ascii")
    return (
        f"default-src 'none'; "
        f"script-src 'sha256-{script_hash}'; "
        f"style-src 'unsafe-inline'; "
        f"img-src 'self' data:; "
        f"connect-src 'self'; "
        f"base-uri 'none'; "
        f"form-action 'none'; "
        f"frame-ancestors 'none'"
    )


def render_dashboard_html(
    entries: Sequence[Mapping[str, Any]],
    *,
    title: str = "Privacy Shield — Blocked & Prevented Egress Dashboard",
    subtitle: str = "Metadata-only audit analytics (gateway_audit.v2) · Zero raw prompts, secrets, or PII stored",
    live_api_path: str | None = None,
    is_demo: bool = False,
    max_events: int = MAX_DASHBOARD_EVENTS,
) -> str:
    """Render a self-contained, zero-CDN, CSP-hardened Privacy Shield HTML dashboard."""
    analytics = compute_dashboard_analytics(entries, max_events=max_events)
    safe_live_path = (
        live_api_path.strip()
        if isinstance(live_api_path, str) and live_api_path.strip().startswith("/")
        else None
    )
    payload = {
        "analytics": analytics,
        "live_api_path": safe_live_path,
        "is_demo": bool(is_demo),
    }
    csp = dashboard_csp_header()
    safe_title = html.escape(title, quote=True)
    safe_sub = html.escape(subtitle, quote=True)
    data_json = _escape_json_for_script_tag(payload)

    if is_demo:
        mode_pill = '<span class="pill demo"><span class="dot"></span>Synthetic Demo Data</span>'
    elif safe_live_path:
        mode_pill = '<span class="pill live"><span class="dot"></span>Live Local Gateway</span>'
    else:
        mode_pill = '<span class="pill"><span class="dot"></span>Local Snapshot</span>'

    live_buttons = (
        '<button id="refresh-btn" class="btn" type="button">Refresh Now</button>'
        '<button id="auto-btn" class="btn" type="button">Auto-Refresh: Off</button>'
        if safe_live_path
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{html.escape(csp, quote=True)}">
<title>{safe_title}</title>
<style>{_DASHBOARD_CSS}</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="brand">
      <div class="shield-icon" aria-hidden="true">
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#22c55e" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
          <path d="m9 12 2 2 4-4"></path>
        </svg>
      </div>
      <div>
        <h1>{safe_title}</h1>
        <div class="subtitle">{safe_sub}</div>
      </div>
    </div>
    <div class="header-actions">
      {mode_pill}
      <span id="generated-at" class="pill">Metadata-Only</span>
      {live_buttons}
    </div>
  </header>

  <section id="kpi-grid" class="kpi-grid" aria-label="Key privacy metrics"></section>

  <section class="grid-2">
    <div class="card">
      <div class="card-head">
        <h2 class="card-title">Daily Protection &amp; Egress Timeline</h2>
        <span class="card-hint">Hover bars for exact counts</span>
      </div>
      <div class="legend">
        <span><i class="swatch" style="background:#22c55e"></i>Kept Local (0 B)</span>
        <span><i class="swatch" style="background:#a78bfa"></i>Schema-Only SQL (0 Rows)</span>
        <span><i class="swatch" style="background:#38bdf8"></i>Airlock Cloud</span>
        <span><i class="swatch" style="background:#f43f5e"></i>Hard Blocked</span>
        <span><i class="swatch" style="background:#f59e0b"></i>Error</span>
      </div>
      <div id="timeline-box"></div>
    </div>

    <div class="card">
      <div class="card-head">
        <h2 class="card-title">What Was Prevented From Reaching Frontier Models</h2>
        <span class="card-hint">Click any category to filter log</span>
      </div>
      <div id="entity-bars"></div>
    </div>
  </section>

  <section class="grid-3">
    <div class="card">
      <div class="card-head">
        <h2 class="card-title">Hard-Block &amp; Refusal Reasons</h2>
        <span class="card-hint">Click to inspect</span>
      </div>
      <div id="block-reasons"></div>
    </div>

    <div class="card">
      <div class="card-head">
        <h2 class="card-title">Protection by Tier &amp; Product</h2>
        <span class="card-hint">Routing enforcement</span>
      </div>
      <div id="tier-breakdown"></div>
    </div>

    <div class="card">
      <div class="card-head">
        <h2 class="card-title">Sensitivity &amp; Providers</h2>
        <span class="card-hint">Classification split</span>
      </div>
      <div id="sens-breakdown"></div>
    </div>
  </section>

  <section class="card">
    <div class="card-head">
      <h2 class="card-title">Audit &amp; Prevention Log (&ldquo;What Left This Machine&rdquo;)</h2>
      <span id="log-count" class="card-hint"></span>
    </div>
    <div class="toolbar">
      <div class="filters">
        <button class="chip" data-filter="all" type="button">All</button>
        <button class="chip" data-filter="blocked" type="button">Blocked Only</button>
        <button class="chip" data-filter="kept_local" type="button">Kept Local (0 B)</button>
        <button class="chip" data-filter="perm_stripped" type="button">Permanently Stripped</button>
        <button class="chip" data-filter="airlock_cloud" type="button">Airlock Cloud</button>
        <button class="chip" data-filter="schema_sql" type="button">Schema SQL</button>
        <button class="chip" data-filter="strict" type="button">Strict Only</button>
      </div>
      <div style="display:flex;gap:6px;align-items:center;">
        <input id="search-input" class="search-box" type="search" placeholder="Search trace, code, entity, summary...">
        <button id="clear-filters" class="btn" type="button">Reset</button>
      </div>
    </div>
    <div class="table-wrap">
      <table class="log">
        <thead>
          <tr>
            <th>Time (UTC)</th>
            <th>Verdict</th>
            <th>Sensitivity</th>
            <th>Prevented / Masked</th>
            <th>Outbound</th>
            <th>Latency</th>
            <th>What Left This Machine</th>
          </tr>
        </thead>
        <tbody id="log-body"></tbody>
      </table>
    </div>
  </section>

  <footer class="foot">
    <span>AI Privacy Kit · Local Privacy Shield Dashboard ({DASHBOARD_SCHEMA_VERSION})</span>
    <span>100% offline · zero external assets · strict CSP · click any row to inspect its sanitized receipt</span>
  </footer>
</div>

<script id="dashboard-data" type="application/json">{data_json}</script>
<script>{_DASHBOARD_JS}</script>
</body>
</html>
"""


def export_dashboard_html(
    entries: Sequence[Mapping[str, Any]],
    out_path: Path | str,
    *,
    title: str = "Privacy Shield — Blocked & Prevented Egress Dashboard",
    subtitle: str = "Metadata-only audit analytics (gateway_audit.v2) · Zero raw prompts, secrets, or PII stored",
    live_api_path: str | None = None,
    is_demo: bool = False,
    max_events: int = MAX_DASHBOARD_EVENTS,
    file_mode: int = 0o600,
) -> tuple[Path, dict[str, Any]]:
    """Safely render and write the HTML dashboard using `O_NOFOLLOW` + atomic rename."""
    if not isinstance(out_path, (Path, str)) or not str(out_path).strip():
        raise ContractValidationError("out_path must be a non-empty Path or string.")
    target = Path(out_path).expanduser()
    html_text = render_dashboard_html(
        entries,
        title=title,
        subtitle=subtitle,
        live_api_path=live_api_path,
        is_demo=is_demo,
        max_events=max_events,
    )
    analytics = compute_dashboard_analytics(entries, max_events=max_events)
    raw_bytes = html_text.encode("utf-8")

    parent_fd, leaf_name = open_parent_dir_nofollow(
        target,
        create_missing=True,
        error_cls=TelemetrySecurityError,
        label="dashboard html output",
    )
    tmp_name = f".{leaf_name}.tmp.{os.getpid()}"
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(tmp_name, flags, file_mode, dir_fd=parent_fd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise TelemetrySecurityError("Dashboard output target is not a regular file.")
            os.fchmod(fd, file_mode)
            view = memoryview(raw_bytes)
            written = 0
            while written < len(raw_bytes):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise TelemetrySecurityError("Short write while saving dashboard HTML.")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_name, leaf_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
    except Exception:
        try:
            os.unlink(tmp_name, dir_fd=parent_fd)
        except OSError:
            pass
        raise
    finally:
        os.close(parent_fd)

    return target, analytics


def load_ledger_dashboard_entries(
    ledger_or_path: AuditLedger | Path | str,
    *,
    limit: int = DEFAULT_DASHBOARD_LIMIT,
) -> list[dict[str, Any]]:
    """Read up to `limit` sanitized entries from an `AuditLedger` or JSONL path."""
    ledger = (
        ledger_or_path
        if isinstance(ledger_or_path, AuditLedger)
        else AuditLedger(ledger_or_path)
    )
    return ledger.recent(limit=min(max(1, int(limit)), MAX_DASHBOARD_EVENTS))


__all__ = [
    "DASHBOARD_SCHEMA_VERSION",
    "DEFAULT_DASHBOARD_LIMIT",
    "MAX_DASHBOARD_EVENTS",
    "PERMANENT_REMOVAL_LABELS",
    "REVERSIBLE_MASK_LABELS",
    "build_synthetic_demo_entries",
    "compute_dashboard_analytics",
    "dashboard_csp_header",
    "export_dashboard_html",
    "load_ledger_dashboard_entries",
    "render_dashboard_html",
]
