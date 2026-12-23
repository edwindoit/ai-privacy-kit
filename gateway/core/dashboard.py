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
            product = "vault_airlock"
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
                    "product": "vault_airlock",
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
                    "product": "vault_airlock",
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
                    "product": "vault_airlock",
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
                    "product": "vault_airlock",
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
                {"product": "vault_airlock", "blocked_reason": "local_only_policy"}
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
                    "product": "vault_airlock",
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
                    "product": "vault_airlock",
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

.tab-nav {
  display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 18px;
  border-bottom: 1px solid var(--border); padding-bottom: 12px;
}
.tab-btn {
  display: inline-flex; align-items: center; gap: 7px;
  background: var(--surface); color: var(--muted); border: 1px solid var(--border);
  border-radius: 9px; padding: 8px 14px; font-size: 13px; font-weight: 600;
  cursor: pointer; transition: border-color 0.15s, color 0.15s, background 0.15s;
}
.tab-btn:hover { color: var(--text); border-color: #3a4f6d; }
.tab-btn.active {
  background: var(--emerald-soft); border-color: rgba(34,197,94,0.45); color: var(--emerald);
}
.tab-count {
  font-family: var(--mono); font-size: 11px; padding: 1px 6px; border-radius: 999px;
  background: rgba(255,255,255,0.08); color: var(--text);
}
.tab-panel { display: none; }
.tab-panel.active { display: block; }

.banner-note {
  background: rgba(56,189,248,0.08); border: 1px solid rgba(56,189,248,0.28);
  border-radius: 10px; padding: 10px 14px; margin-bottom: 14px; font-size: 12.5px; color: #bae6fd;
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px;
}
.banner-toast {
  position: sticky; top: 10px; z-index: 20; margin-bottom: 12px;
  padding: 10px 14px; border-radius: 10px; font-size: 12.5px; font-weight: 600;
  display: none;
}
.banner-toast.ok { display: block; background: rgba(34,197,94,0.16); border: 1px solid rgba(34,197,94,0.45); color: #bbf7d0; }
.banner-toast.err { display: block; background: rgba(244,63,94,0.16); border: 1px solid rgba(244,63,94,0.45); color: #fecdd3; }

.posture-grid {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 10px; margin-bottom: 16px;
}
.posture-card {
  background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px;
  padding: 13px 14px; cursor: pointer; text-align: left; color: var(--text);
  transition: border-color 0.15s, background 0.15s;
}
.posture-card:hover { border-color: var(--sky); }
.posture-card.active {
  border-color: var(--emerald); background: rgba(34,197,94,0.11);
  box-shadow: 0 0 0 1px rgba(34,197,94,0.28);
}
.posture-title { font-size: 13.5px; font-weight: 700; margin-bottom: 4px; }
.posture-desc { font-size: 12px; color: var(--muted); line-height: 1.4; }

.lock-box {
  background: rgba(34,197,94,0.06); border: 1px solid rgba(34,197,94,0.28);
  border-radius: 10px; padding: 12px 14px; margin-bottom: 16px;
}
.lock-grid {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 10px; margin-top: 8px;
}
.lock-item { background: rgba(11,16,23,0.55); border: 1px solid rgba(34,197,94,0.22); border-radius: 8px; padding: 9px 11px; }
.lock-item-h { font-size: 12px; font-weight: 700; color: #86efac; }
.lock-item-d { font-size: 11.5px; color: var(--muted); margin-top: 3px; }

.policy-table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
.policy-table th, .policy-table td { padding: 8px 8px; border-bottom: 1px solid rgba(255,255,255,0.05); text-align: left; }
.policy-table th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
.seg-group { display: inline-flex; gap: 4px; }
.seg-btn {
  background: var(--bg); color: var(--muted); border: 1px solid var(--border);
  border-radius: 6px; padding: 4px 9px; font-size: 11.5px; font-weight: 600; cursor: pointer;
}
.seg-btn:hover { color: var(--text); border-color: #3a4f6d; }
.seg-btn.act-strip { background: var(--coral-soft); border-color: rgba(244,63,94,0.5); color: #fda4af; }
.seg-btn.act-mask { background: var(--emerald-soft); border-color: rgba(34,197,94,0.5); color: #86efac; }
.seg-btn.act-allow { background: var(--amber-soft); border-color: rgba(245,158,11,0.5); color: #fcd34d; }
.seg-btn:disabled { opacity: 0.7; cursor: not-allowed; }

.field-row { margin-bottom: 12px; }
.field-label { display: flex; justify-content: space-between; font-size: 12px; font-weight: 600; margin-bottom: 5px; }
.field-help { font-size: 11.5px; color: var(--muted); margin-top: 3px; }
.text-input, .select-input, .textarea-input {
  width: 100%; background: var(--surface-2); color: var(--text);
  border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px;
  font-family: var(--sans); font-size: 13px; outline: none;
}
.textarea-input { font-family: var(--mono); font-size: 12px; min-height: 92px; resize: vertical; line-height: 1.45; }
.text-input:focus, .select-input:focus, .textarea-input:focus { border-color: var(--sky); }
.range-input { width: 100%; accent-color: var(--emerald); cursor: pointer; }
.check-row {
  display: flex; align-items: center; gap: 8px; padding: 7px 10px; border-radius: 8px;
  background: var(--surface-2); border: 1px solid var(--border); margin-bottom: 8px; font-size: 12.5px; cursor: pointer;
}
.check-row input { accent-color: var(--emerald); width: 15px; height: 15px; }

.word-chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
.word-chip {
  display: inline-flex; align-items: center; gap: 6px; padding: 4px 9px; border-radius: 999px;
  background: var(--coral-soft); border: 1px solid rgba(244,63,94,0.35); color: #fecdd3;
  font-family: var(--mono); font-size: 11.5px;
}
.word-chip button {
  background: none; border: none; color: #fda4af; cursor: pointer; font-weight: 700; padding: 0 2px; font-size: 13px;
}

.action-bar {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
  gap: 10px; margin-top: 16px; padding-top: 14px; border-top: 1px solid var(--border);
}
.btn-primary {
  background: var(--emerald); color: #052e16; border: 1px solid #16a34a;
  border-radius: 8px; padding: 8px 16px; font-size: 13px; font-weight: 700; cursor: pointer;
}
.btn-primary:hover { background: #4ade80; }
.btn-primary:disabled { opacity: 0.45; cursor: not-allowed; }
.btn-danger {
  background: var(--coral-soft); color: #fda4af; border: 1px solid rgba(244,63,94,0.45);
  border-radius: 8px; padding: 7px 13px; font-size: 12.5px; font-weight: 600; cursor: pointer;
}
.btn-danger:hover { border-color: var(--coral); }

.model-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(270px, 1fr)); gap: 14px; margin-bottom: 16px; }
.status-dot { width: 9px; height: 9px; border-radius: 50%; display: inline-block; margin-right: 6px; }
.st-online { background: var(--emerald); box-shadow: 0 0 8px rgba(34,197,94,0.65); }
.st-degraded, .st-loading { background: var(--amber); }
.st-offline, .st-blocked { background: var(--coral); }
.st-unconfigured { background: var(--muted); }

.pre-box {
  background: #0a0f16; border: 1px solid var(--border); border-radius: 8px;
  padding: 11px 12px; font-family: var(--mono); font-size: 12px; white-space: pre-wrap;
  word-break: break-word; max-height: 240px; overflow-y: auto; line-height: 1.5;
}
.delta-pos { color: var(--emerald); font-weight: 700; }
.delta-neg { color: var(--coral); font-weight: 700; }
.delta-flat { color: var(--muted); }

.rec-card {
  background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px;
  padding: 14px 16px; margin-bottom: 10px;
  display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between; gap: 12px;
}
.rec-card.sev-high { border-left: 3px solid var(--coral); }
.rec-card.sev-medium { border-left: 3px solid var(--amber); }
.rec-card.sev-info { border-left: 3px solid var(--sky); }
.rec-body { flex: 1 1 320px; }
.rec-title { font-size: 13.5px; font-weight: 700; margin: 4px 0; }
.rec-detail { font-size: 12.5px; color: var(--muted); margin-bottom: 6px; }
.rec-impact { font-size: 12px; color: #86efac; }

.adv-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 14px; margin-bottom: 18px; }
.adv-card {
  background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
  padding: 16px 18px; display: flex; flex-direction: column; justify-content: space-between; gap: 10px;
}
.adv-card.active { border-color: var(--emerald); box-shadow: 0 0 0 1px rgba(34,197,94,0.35); background: rgba(34,197,94,0.04); }
.adv-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
.adv-title { font-size: 14.5px; font-weight: 700; margin: 0; }
.adv-leaves { background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: 9px 11px; font-size: 12px; color: var(--text); }
.adv-leaves strong { display: block; font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--sky); margin-bottom: 3px; }
.adv-list { margin: 4px 0 0; padding-left: 16px; font-size: 12px; color: var(--muted); }
.adv-list li { margin-bottom: 3px; }
.adv-tradeoff { font-size: 11.5px; color: var(--muted); border-top: 1px solid rgba(255,255,255,0.06); padding-top: 8px; }
.bench-table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
.bench-table th, .bench-table td { padding: 9px 10px; border-bottom: 1px solid rgba(255,255,255,0.06); text-align: left; vertical-align: top; }
.bench-table th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
.toggle-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 10px; margin-top: 10px; }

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
  var activeTab = "shield";
  var filterVerdict = "all";
  var filterEntity = "";
  var filterSearch = "";
  var expandedTrace = "";
  var autoTimer = null;

  var ctrl = state.control_state || {};
  var controlApiBase = state.control_api_base || "";
  var controlToken = state.control_token || "";
  var liveWritable = Boolean(controlApiBase && controlToken);

  var draftSettings = JSON.parse(JSON.stringify(ctrl.settings || {}));
  var lastSandboxResult = null;
  var lastAbResult = ctrl.initial_ab_preview || null;

  var VERDICT_META = {
    blocked: { label: "BLOCKED", cls: "b-blocked" },
    kept_local: { label: "LOCAL 0 B", cls: "b-local" },
    schema_sql: { label: "SCHEMA 0-ROW", cls: "b-schema" },
    airlock_cloud: { label: "AIRLOCK", cls: "b-cloud" },
    error: { label: "ERROR", cls: "b-error" }
  };

  var SANDBOX_SAMPLES = {
    clinical: "Patient Elena Lindqvist (elena.lindqvist@clinic.example, BSN 111222333) had HbA1c 6.8% and glucose 7.4 mmol/L on 2026-09-14 while taking Insulin 8 units daily. What questions should she ask Dr. Henrik Visser?",
    invoice: "Please check invoice INV-4821 for Claire Vermeulen (claire@northstar.example) totaling EUR 14,500 due 2026-11-30 to IBAN DE89370400440532013000. Draft a polite payment reminder.",
    incident: "Staging script /opt/deploy/secrets/prod.env accidentally logged API key sk-proj-syntheticDemoKey1234567890abcdef and notified ops@beacon.example. Write a secret rotation checklist."
  };

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        if (k === "class") node.className = attrs[k];
        else if (k === "text") node.textContent = attrs[k];
        else if (k === "style") node.setAttribute("style", attrs[k]);
        else if (k === "value") node.value = attrs[k];
        else if (k === "checked") node.checked = Boolean(attrs[k]);
        else if (k === "disabled") node.disabled = Boolean(attrs[k]);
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

  function showToast(msg, isError) {
    var box = document.getElementById("control-toast");
    if (!box) return;
    box.className = "banner-toast " + (isError ? "err" : "ok");
    box.textContent = msg;
    clearTimeout(box._t);
    box._t = setTimeout(function () {
      box.className = "banner-toast";
    }, 5500);
  }

  function apiPost(subpath, bodyObj) {
    if (!liveWritable) {
      return Promise.reject(new Error("Read-only snapshot mode. Open the live local proxy (/dashboard) to save or run tests."));
    }
    return fetch(controlApiBase + subpath, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-Privacy-Control-Token": controlToken
      },
      body: JSON.stringify(bodyObj || {})
    }).then(function (resp) {
      return resp.json().then(function (data) {
        if (!resp.ok) {
          var errMsg = (data && data.error && data.error.message) || ("HTTP " + resp.status);
          throw new Error(errMsg);
        }
        return data;
      });
    });
  }

  function apiGet(url) {
    return fetch(url, { credentials: "same-origin" }).then(function (resp) {
      return resp.json().then(function (data) {
        if (!resp.ok) {
          var errMsg = (data && data.error && data.error.message) || ("HTTP " + resp.status);
          throw new Error(errMsg);
        }
        return data;
      });
    });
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

  function switchTab(tabId) {
    activeTab = tabId;
    document.querySelectorAll(".tab-btn[data-tab]").forEach(function (btn) {
      if (btn.getAttribute("data-tab") === tabId) btn.classList.add("active");
      else btn.classList.remove("active");
    });
    document.querySelectorAll(".tab-panel[data-panel]").forEach(function (panel) {
      if (panel.getAttribute("data-panel") === tabId) panel.classList.add("active");
      else panel.classList.remove("active");
    });
  }

  // ---- TAB 1: SHIELD & LOG ----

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

  // ---- TAB 2: PRIVACY RULES & TUNING ----

  function applyPostureToDraft(postureKey) {
    var presets = ctrl.posture_presets || {};
    var p = presets[postureKey];
    if (!p) return;
    draftSettings.posture = postureKey;
    draftSettings.default_preset = p.default_preset;
    draftSettings.airlock_mode = p.airlock_mode;
    draftSettings.require_confirmation_gate = Boolean(p.require_confirmation_gate);
    draftSettings.strict_chunk_prune_threshold = p.strict_chunk_prune_threshold;
    draftSettings.reranker_noise_floor = p.reranker_noise_floor;
    draftSettings.qi_warning_threshold = p.qi_warning_threshold;
    draftSettings.qi_block_threshold = p.qi_block_threshold;
    draftSettings.enable_date_perturbation = Boolean(p.enable_date_perturbation);
    draftSettings.enable_numeric_perturbation = Boolean(p.enable_numeric_perturbation);
    draftSettings.entity_policies = Object.assign({}, draftSettings.entity_policies || {}, p.entity_policies || {});
    (ctrl.hard_locked_entities || []).forEach(function (lk) { draftSettings.entity_policies[lk] = "strip"; });
    renderRulesTab();
  }

  function renderRulesTab() {
    var root = document.getElementById("rules-root");
    if (!root) return;
    root.textContent = "";

    if (!liveWritable) {
      root.appendChild(el("div", { class: "banner-note" }, [
        el("span", { text: "Preview Mode: You can explore settings below. Start your local proxy and open /dashboard to save changes live." })
      ]));
    }

    // 1. Posture Presets
    var presets = ctrl.posture_presets || {};
    var postureOrder = ["lockdown", "strict", "balanced", "fast"];
    var pGrid = el("div", { class: "posture-grid" });
    postureOrder.forEach(function (pk) {
      var p = presets[pk];
      if (!p) return;
      pGrid.appendChild(el("button", {
        type: "button",
        class: "posture-card" + (draftSettings.posture === pk ? " active" : ""),
        onclick: function () { applyPostureToDraft(pk); }
      }, [
        el("div", { class: "posture-title", text: p.title }),
        el("div", { class: "posture-desc", text: p.tagline })
      ]));
    });
    root.appendChild(el("div", { class: "card", style: "margin-bottom:14px;" }, [
      el("div", { class: "card-head" }, [
        el("h2", { class: "card-title", text: "1. Privacy Posture Preset" }),
        el("span", { class: "card-hint", text: "Pick a starting level, then fine-tune any rule below" })
      ]),
      pGrid
    ]));

    // 2. Hard Safety Floor (Immutable)
    var lockItems = (ctrl.locked_invariants || []).map(function (inv) {
      return el("div", { class: "lock-item" }, [
        el("div", { class: "lock-item-h", text: inv.label + " · " + inv.status }),
        el("div", { class: "lock-item-d", text: inv.detail })
      ]);
    });
    root.appendChild(el("div", { class: "lock-box" }, [
      el("div", { class: "card-head", style: "margin-bottom:4px;" }, [
        el("h2", { class: "card-title", text: "Non-Negotiable Safety Floor (Always Enforced)" }),
        el("span", { class: "badge b-local", text: "LOCKED IN CODE" })
      ]),
      el("div", { class: "lock-grid" }, lockItems)
    ]));

    // 3. Entity Policy Matrix + Thresholds side by side
    var polTable = el("table", { class: "policy-table" }, [
      el("thead", null, el("tr", null, [
        el("th", { text: "Data Category" }),
        el("th", { text: "Action Before Cloud" })
      ]))
    ]);
    var polBody = el("tbody");
    var lockedList = ctrl.hard_locked_entities || ["SECRET", "IBAN", "NATIONAL_ID", "CARD", "LOCAL_PATH"];
    var tunableList = ctrl.tunable_entities || ["PERSON", "EMAIL", "PHONE", "ORG", "LOC", "DATE", "AMOUNT"];

    lockedList.forEach(function (lbl) {
      polBody.appendChild(el("tr", null, [
        el("td", { class: "mono", text: lbl }),
        el("td", null, el("span", { class: "badge b-blocked", text: "ALWAYS STRIP (LOCKED)" }))
      ]));
    });
    tunableList.forEach(function (lbl) {
      var cur = (draftSettings.entity_policies && draftSettings.entity_policies[lbl]) || "mask";
      var group = el("div", { class: "seg-group" }, ["strip", "mask", "allow"].map(function (act) {
        var labelMap = { strip: "Always Strip", mask: "Mask & Restore", allow: "Allow" };
        var cls = "seg-btn" + (cur === act ? (" act-" + act) : "");
        return el("button", {
          type: "button",
          class: cls,
          onclick: function () {
            if (!draftSettings.entity_policies) draftSettings.entity_policies = {};
            draftSettings.entity_policies[lbl] = act;
            renderRulesTab();
          }
        }, labelMap[act]);
      }));
      polBody.appendChild(el("tr", null, [
        el("td", { class: "mono", text: lbl }),
        el("td", null, group)
      ]));
    });
    polTable.appendChild(polBody);

    // Right column: Threshold sliders + toggles
    var modeSel = el("select", {
      class: "select-input",
      onchange: function (e) { draftSettings.airlock_mode = e.target.value; }
    }, [
      el("option", { value: "typed_token", text: "Typed Tokens (<<PERSON_...>> — Recommended)" }),
      el("option", { value: "plausible_surrogate", text: "Plausible Surrogates (Synthetic Names)" })
    ]);
    modeSel.value = draftSettings.airlock_mode || "typed_token";

    var presetSel = el("select", {
      class: "select-input",
      onchange: function (e) { draftSettings.default_preset = e.target.value; }
    }, [
      el("option", { value: "local", text: "local — 0 bytes cloud egress (strictly local)" }),
      el("option", { value: "safe-frontier", text: "safe-frontier — Local Airlock + frontier reasoning" }),
      el("option", { value: "auto", text: "auto — Automatic tier choice by sensitivity" })
    ]);
    presetSel.value = draftSettings.default_preset || "safe-frontier";

    var strictVal = Number(draftSettings.strict_chunk_prune_threshold != null ? draftSettings.strict_chunk_prune_threshold : 0.08);
    var strictLabel = el("span", { class: "mono", text: strictVal.toFixed(2) });
    var strictRange = el("input", {
      type: "range", class: "range-input", min: "0", max: "0.50", step: "0.01", value: String(strictVal),
      oninput: function (e) {
        draftSettings.strict_chunk_prune_threshold = parseFloat(e.target.value);
        strictLabel.textContent = draftSettings.strict_chunk_prune_threshold.toFixed(2);
      }
    });

    var noiseVal = Number(draftSettings.reranker_noise_floor != null ? draftSettings.reranker_noise_floor : 0.005);
    var noiseLabel = el("span", { class: "mono", text: noiseVal.toFixed(3) });
    var noiseRange = el("input", {
      type: "range", class: "range-input", min: "0", max: "0.10", step: "0.001", value: String(noiseVal),
      oninput: function (e) {
        draftSettings.reranker_noise_floor = parseFloat(e.target.value);
        noiseLabel.textContent = draftSettings.reranker_noise_floor.toFixed(3);
      }
    });

    var qiW = Number(draftSettings.qi_warning_threshold || 3);
    var qiWLabel = el("span", { class: "mono", text: String(qiW) + " categories" });
    var qiWRange = el("input", {
      type: "range", class: "range-input", min: "1", max: "8", step: "1", value: String(qiW),
      oninput: function (e) {
        draftSettings.qi_warning_threshold = parseInt(e.target.value, 10);
        if ((draftSettings.qi_block_threshold || 5) <= draftSettings.qi_warning_threshold) {
          draftSettings.qi_block_threshold = draftSettings.qi_warning_threshold + 1;
        }
        qiWLabel.textContent = draftSettings.qi_warning_threshold + " categories";
      }
    });

    var controlsCard = el("div", { class: "card" }, [
      el("div", { class: "card-head" }, [
        el("h2", { class: "card-title", text: "3. Thresholds & Behavior Guards" }),
        el("span", { class: "card-hint", text: "Fine-tune sensitivity & confirmation" })
      ]),
      el("div", { class: "field-row" }, [el("div", { class: "field-label" }, [el("span", { text: "Default Routing Preset" })]), presetSel]),
      el("div", { class: "field-row" }, [el("div", { class: "field-label" }, [el("span", { text: "Airlock Masking Style" })]), modeSel]),
      el("label", { class: "check-row" }, [
        el("input", {
          type: "checkbox", checked: Boolean(draftSettings.require_confirmation_gate),
          onchange: function (e) { draftSettings.require_confirmation_gate = e.target.checked; }
        }),
        el("span", { text: "Require Departure Manifest review before sending to cloud" })
      ]),
      el("label", { class: "check-row" }, [
        el("input", {
          type: "checkbox", checked: Boolean(draftSettings.enable_date_perturbation),
          onchange: function (e) { draftSettings.enable_date_perturbation = e.target.checked; }
        }),
        el("span", { text: "Shift non-clinical dates safely (auto-disabled for medical labs)" })
      ]),
      el("label", { class: "check-row" }, [
        el("input", {
          type: "checkbox", checked: Boolean(draftSettings.enable_numeric_perturbation),
          onchange: function (e) { draftSettings.enable_numeric_perturbation = e.target.checked; }
        }),
        el("span", { text: "Scale non-clinical monetary amounts (auto-disabled for dosages/labs)" })
      ]),
      el("div", { class: "field-row", style: "margin-top:12px;" }, [
        el("div", { class: "field-label" }, [el("span", { text: "Strict-Doc Vault Pruning Threshold" }), strictLabel]),
        strictRange,
        el("div", { class: "field-help", text: "Higher = drops more low-relevance strict/personal notes before distillation." })
      ]),
      el("div", { class: "field-row" }, [
        el("div", { class: "field-label" }, [el("span", { text: "Reranker Noise Floor" }), noiseLabel]),
        noiseRange,
        el("div", { class: "field-help", text: "Higher = stricter relevance cutoff; lower = broader recall." })
      ]),
      el("div", { class: "field-row" }, [
        el("div", { class: "field-label" }, [el("span", { text: "Quasi-Identifier Warning Threshold" }), qiWLabel]),
        qiWRange,
        el("div", { class: "field-help", text: "Warns when cumulative personal clues across turns reach this level." })
      ])
    ]);

    root.appendChild(el("div", { class: "grid-2" }, [
      el("div", { class: "card" }, [
        el("div", { class: "card-head" }, [
          el("h2", { class: "card-title", text: "2. Per-Category Strip / Mask / Allow" }),
          el("span", { class: "card-hint", text: "Locked items cannot be weakened" })
        ]),
        polTable
      ]),
      controlsCard
    ]));

    // 4. Never-Send Word List + Extra System Instruction
    var stripInput = el("input", {
      type: "text", class: "text-input", placeholder: "Add company name, project codename, or private term (e.g. Project Falcon)..."
    });
    function addStripWord() {
      var raw = (stripInput.value || "").trim();
      if (!raw) return;
      var parts = raw.split(/[,;\n]+/).map(function (s) { return s.trim(); }).filter(Boolean);
      var existing = Array.isArray(draftSettings.custom_strip_terms) ? draftSettings.custom_strip_terms.slice() : [];
      parts.forEach(function (p) {
        if (p.length >= 2 && existing.indexOf(p) === -1) existing.push(p);
      });
      draftSettings.custom_strip_terms = existing;
      stripInput.value = "";
      renderRulesTab();
    }
    stripInput.addEventListener("keydown", function (e) {
      if (e.key === "Enter") { e.preventDefault(); addStripWord(); }
    });

    var wordChips = el("div", { class: "word-chips" });
    var terms = draftSettings.custom_strip_terms || [];
    if (!terms.length) {
      wordChips.appendChild(el("span", { class: "card-hint", text: "No custom Never-Send words added yet." }));
    } else {
      terms.forEach(function (term) {
        wordChips.appendChild(el("span", { class: "word-chip" }, [
          el("span", { text: term }),
          el("button", {
            type: "button",
            title: "Remove term",
            text: "×",
            onclick: function () {
              draftSettings.custom_strip_terms = (draftSettings.custom_strip_terms || []).filter(function (t) { return t !== term; });
              renderRulesTab();
            }
          })
        ]));
      });
    }

    var promptText = draftSettings.extra_system_prompt || "";
    var charCounter = el("span", { class: "mono", text: promptText.length + " / 2000" });
    var promptArea = el("textarea", {
      class: "textarea-input",
      placeholder: "Optional extra instructions applied alongside the locked privacy rules (e.g. 'Keep medical and legal strategy strictly local; never speculate on salaries; write concise replies.').",
      value: promptText,
      oninput: function (e) {
        draftSettings.extra_system_prompt = e.target.value;
        charCounter.textContent = e.target.value.length + " / 2000";
      }
    });

    var quickPromptSnippets = [
      { label: "+ Keep health & legal local", text: "Never summarize personal health, medical, or legal disputes for cloud models; keep those details local." },
      { label: "+ Concise direct tone", text: "Keep replies concise, direct, and structured with clear next actions." },
      { label: "+ Strict placeholder preservation", text: "Preserve every <<...>> placeholder and [REDACTED] marker verbatim without guessing original values." }
    ];
    var snippetRow = el("div", { class: "filters", style: "margin-top:8px;" }, quickPromptSnippets.map(function (sn) {
      return el("button", {
        type: "button", class: "chip", text: sn.label,
        onclick: function () {
          var cur = (draftSettings.extra_system_prompt || "").trim();
          draftSettings.extra_system_prompt = cur ? (cur + "\n" + sn.text) : sn.text;
          renderRulesTab();
        }
      });
    }));

    var actionBar = el("div", { class: "action-bar" }, [
      el("div", { style: "display:flex;flex-wrap:wrap;gap:8px;" }, [
        el("button", {
          type: "button", class: "btn-primary", disabled: !liveWritable, text: "Save & Apply Live",
          onclick: function () {
            apiPost("/config", draftSettings).then(function (data) {
              applyServerControlState(data);
              showToast("Saved & applied live to your local gateway (0600 config updated).", false);
            }).catch(function (err) { showToast(err.message, true); });
          }
        }),
        el("button", {
          type: "button", class: "btn", text: "Test Draft in Sandbox",
          onclick: function () { switchTab("ab_lab"); }
        })
      ]),
      el("div", { style: "display:flex;flex-wrap:wrap;gap:8px;" }, [
        el("button", {
          type: "button", class: "btn", disabled: !liveWritable || !(ctrl.history_count > 0),
          text: "Undo Last Save" + (ctrl.history_count ? " (" + ctrl.history_count + ")" : ""),
          onclick: function () {
            apiPost("/config/rollback", {}).then(function (data) {
              applyServerControlState(data);
              showToast("Rolled back to previous saved settings.", false);
            }).catch(function (err) { showToast(err.message, true); });
          }
        }),
        el("button", {
          type: "button", class: "btn-danger", disabled: !liveWritable, text: "Reset to Safe Defaults",
          onclick: function () {
            apiPost("/config/reset", {}).then(function (data) {
              applyServerControlState(data);
              showToast("Reset to safe Balanced defaults.", false);
            }).catch(function (err) { showToast(err.message, true); });
          }
        })
      ])
    ]);

    root.appendChild(el("div", { class: "grid-2" }, [
      el("div", { class: "card" }, [
        el("div", { class: "card-head" }, [
          el("h2", { class: "card-title", text: "4. Custom Never-Send Word List" }),
          el("span", { class: "card-hint", text: "Permanently stripped on every turn" })
        ]),
        el("div", { style: "display:flex;gap:8px;" }, [
          stripInput,
          el("button", { type: "button", class: "btn", text: "Add", onclick: addStripWord })
        ]),
        wordChips
      ]),
      el("div", { class: "card" }, [
        el("div", { class: "card-head" }, [
          el("h2", { class: "card-title", text: "5. Extra System Instruction" }),
          charCounter
        ]),
        promptArea,
        snippetRow,
        el("div", { class: "field-help", text: "Appended alongside the locked safety prompt. Can tighten privacy or tone, never disable hard leak guards." })
      ])
    ]));

    var mirrorSel = el("select", {
      class: "select-input",
      onchange: function (e) { draftSettings.mirror_mode = e.target.value; }
    }, [
      el("option", { value: "persistent", text: "Persistent Mirror per Project (Fast, Recommended)" }),
      el("option", { value: "ephemeral", text: "Ephemeral One-Shot Sandbox (Fresh IDs per run)" })
    ]);
    mirrorSel.value = draftSettings.mirror_mode || "persistent";

    var imgSel = el("select", {
      class: "select-input",
      onchange: function (e) { draftSettings.image_policy_mode = e.target.value; }
    }, [
      el("option", { value: "balanced", text: "Balanced — Local Vision -> OCR -> Ask before raw pixels" }),
      el("option", { value: "strict", text: "Strict — Local Vision -> OCR -> Block (0 raw pixels)" }),
      el("option", { value: "permissive", text: "Permissive — Local Vision -> OCR -> Auto-fallback (badged)" })
    ]);
    imgSel.value = draftSettings.image_policy_mode || "balanced";

    var wsModeSel = el("select", {
      class: "select-input",
      onchange: function (e) { draftSettings.web_search_policy_mode = e.target.value; }
    }, [
      el("option", { value: "auto_minimize", text: "Auto-Minimize & Search (Transparent preview)" }),
      el("option", { value: "confirm_first", text: "Confirm First before private-derived searches" }),
      el("option", { value: "off", text: "Off (Strictly local — no web search)" })
    ]);
    wsModeSel.value = draftSettings.web_search_policy_mode || "auto_minimize";

    var wsBeSel = el("select", {
      class: "select-input",
      onchange: function (e) { draftSettings.web_search_backend = e.target.value; }
    }, [
      el("option", { value: "duckduckgo", text: "DuckDuckGo (Zero-key)" }),
      el("option", { value: "searxng", text: "Local SearXNG (Loopback / Tailscale)" }),
      el("option", { value: "brave", text: "Brave Search (0600 API key)" })
    ]);
    wsBeSel.value = draftSettings.web_search_backend || "duckduckgo";

    var canvasSel = el("select", {
      class: "select-input",
      onchange: function (e) { draftSettings.browser_canvas_handoff_mode = e.target.value; }
    }, [
      el("option", { value: "ask_cloud_handoff", text: "Ask Before Cloud Handoff (Google Docs / Miro)" }),
      el("option", { value: "local_only", text: "Local Only (Fast Driver + Backup Eyes)" }),
      el("option", { value: "allow_frontier", text: "Allow Frontier on Docs / Miro (Fast opt-in)" })
    ]);
    canvasSel.value = draftSettings.browser_canvas_handoff_mode || "ask_cloud_handoff";

    var domainsInput = el("input", {
      class: "text-input",
      type: "text",
      placeholder: "Optional domain allowlist (comma-separated, e.g. portal.example, docs.example)",
      value: (draftSettings.browser_allowed_domains || []).join(", "),
      oninput: function (e) {
        draftSettings.browser_allowed_domains = e.target.value.split(",").map(function (s) { return s.trim(); }).filter(Boolean);
      }
    });

    root.appendChild(el("div", { class: "card" }, [
      el("div", { class: "card-head" }, [
        el("h2", { class: "card-title", text: "6. Workspace Mirror, Vision, Web Search & Private Browser Dials" }),
        el("span", { class: "card-hint", text: "Usability first, strictness adjustable" })
      ]),
      el("div", { class: "grid-2" }, [
        el("div", {}, [
          el("div", { class: "field-row" }, [el("div", { class: "field-label" }, [el("span", { text: "Masked Sandbox Mirror Mode" })]), mirrorSel]),
          el("label", { class: "check-row" }, [
            el("input", {
              type: "checkbox", checked: draftSettings.mirror_exclude_strict !== false,
              onchange: function (e) { draftSettings.mirror_exclude_strict = e.target.checked; }
            }),
            el("span", { text: "Exclude STRICT notes from persistent masked mirrors by default" })
          ]),
          el("label", { class: "check-row" }, [
            el("input", {
              type: "checkbox", checked: draftSettings.sandbox_allow_edits !== false,
              onchange: function (e) { draftSettings.sandbox_allow_edits = e.target.checked; }
            }),
            el("span", { text: "Allow Masked Sandbox to propose edits in mirror (asks before applying locally)" })
          ]),
          el("label", { class: "check-row" }, [
            el("input", {
              type: "checkbox", checked: Boolean(draftSettings.sandbox_preflight_approval),
              onchange: function (e) { draftSettings.sandbox_preflight_approval = e.target.checked; }
            }),
            el("span", { text: "Require pre-flight confirmation before Masked Sandbox starts exploring" })
          ]),
          el("div", { class: "field-row" }, [
            el("div", { class: "field-label" }, [el("span", { text: "Masked Sandbox Max Turns (2–16)" })]),
            el("input", {
              class: "text-input", type: "number", min: "2", max: "16",
              value: String(draftSettings.sandbox_max_turns || 8),
              oninput: function (e) {
                var n = parseInt(e.target.value, 10);
                if (!isNaN(n) && n >= 2 && n <= 16) draftSettings.sandbox_max_turns = n;
              }
            })
          ]),
          el("div", { class: "field-row" }, [el("div", { class: "field-label" }, [el("span", { text: "Screenshots & Photos Policy" })]), imgSel]),
          el("label", { class: "check-row" }, [
            el("input", {
              type: "checkbox", checked: draftSettings.enable_ocr_fallback !== false,
              onchange: function (e) { draftSettings.enable_ocr_fallback = e.target.checked; }
            }),
            el("span", { text: "Enable offline OCR fallback (tesseract) if local vision is unavailable" })
          ])
        ]),
        el("div", {}, [
          el("div", { class: "field-row" }, [el("div", { class: "field-label" }, [el("span", { text: "Live Web Search Policy" })]), wsModeSel]),
          el("div", { class: "field-row" }, [el("div", { class: "field-label" }, [el("span", { text: "Web Search Backend" })]), wsBeSel]),
          el("div", { class: "field-row" }, [el("div", { class: "field-label" }, [el("span", { text: "Google Docs & Miro Browser Policy" })]), canvasSel]),
          el("div", { class: "field-row" }, [el("div", { class: "field-label" }, [el("span", { text: "Private Browser Domain Allowlist" })]), domainsInput])
        ])
      ])
    ]));

    root.appendChild(el("div", { class: "card" }, [actionBar]));
  }

  // ---- TAB 3: LOCAL ENGINE & MODELS ----

  function renderModelsTab() {
    var root = document.getElementById("models-root");
    if (!root) return;
    root.textContent = "";

    var health = ctrl.model_health || {};
    var catalog = ctrl.models_catalog || {};

    function statusBadge(svc) {
      var st = (svc && svc.status) || "unconfigured";
      var lat = svc && svc.latency_ms != null ? (" · " + svc.latency_ms + " ms") : "";
      return el("span", { class: "pill" }, [
        el("span", { class: "status-dot st-" + st }),
        el("span", { text: st.toUpperCase() + lat })
      ]);
    }

    function modelOptions(knownList, discoveredList, curVal) {
      var all = [];
      [curVal].concat(discoveredList || [], knownList || []).forEach(function (m) {
        if (m && all.indexOf(m) === -1) all.push(m);
      });
      return all;
    }

    function serviceCard(titleText, svcKey, urlField, modelField, knownModels, extraModelField, extraLabel, extraKnown) {
      var svc = health[svcKey] || {};
      var discovered = svc.models || [];
      var opts = modelOptions(knownModels, discovered, draftSettings[modelField]);

      var modelInput = el("input", {
        type: "text", class: "text-input", list: "dl-" + modelField,
        value: draftSettings[modelField] || "",
        oninput: function (e) { draftSettings[modelField] = e.target.value; }
      });
      var dl = el("datalist", { id: "dl-" + modelField }, opts.map(function (m) {
        return el("option", { value: m });
      }));

      var nodes = [
        el("div", { class: "card-head" }, [
          el("h2", { class: "card-title", text: titleText }),
          statusBadge(svc)
        ]),
        el("div", { class: "card-hint", style: "margin-bottom:10px;", text: svc.detail || "Click 'Test Local Connections' to check live status." }),
        el("div", { class: "field-row" }, [
          el("div", { class: "field-label" }, [el("span", { text: "Local / Tailscale Endpoint URL" })]),
          el("input", {
            type: "text", class: "text-input mono", value: draftSettings[urlField] || "",
            placeholder: "http://127.0.0.1:8080",
            oninput: function (e) { draftSettings[urlField] = e.target.value; }
          })
        ]),
        el("div", { class: "field-row" }, [
          el("div", { class: "field-label" }, [el("span", { text: "Active Model ID" })]),
          modelInput, dl
        ])
      ];

      if (extraModelField) {
        var extraOpts = modelOptions(extraKnown, discovered, draftSettings[extraModelField]);
        nodes.push(el("div", { class: "field-row" }, [
          el("div", { class: "field-label" }, [el("span", { text: extraLabel })]),
          el("input", {
            type: "text", class: "text-input", list: "dl-" + extraModelField,
            value: draftSettings[extraModelField] || "",
            oninput: function (e) { draftSettings[extraModelField] = e.target.value; }
          }),
          el("datalist", { id: "dl-" + extraModelField }, extraOpts.map(function (m) { return el("option", { value: m }); }))
        ]));
      }

      if (discovered.length) {
        nodes.push(el("div", { class: "tags", style: "margin-top:6px;" }, discovered.map(function (dm) {
          return el("span", { class: "etag rev", text: "live: " + dm });
        })));
      }
      return el("div", { class: "card" }, nodes);
    }

    var cloudTargetSel = el("select", {
      class: "select-input",
      onchange: function (e) { draftSettings.default_cloud_target = e.target.value; }
    });
    var cloudOpts = modelOptions(catalog.cloud_targets || ["claude-sonnet", "claude-opus", "gemini-neon", "frontier-airlock"], [], draftSettings.default_cloud_target);
    cloudOpts.forEach(function (cm) {
      cloudTargetSel.appendChild(el("option", { value: cm, text: cm }));
    });
    cloudTargetSel.value = draftSettings.default_cloud_target || cloudOpts[0];

    var cloudCard = el("div", { class: "card" }, [
      el("div", { class: "card-head" }, [
        el("h2", { class: "card-title", text: "Airlock Cloud Frontier Target" }),
        el("span", { class: "badge b-cloud", text: "MASKED ONLY" })
      ]),
      el("div", { class: "card-hint", style: "margin-bottom:10px;", text: "Only receives hard-redacted & Airlock-pseudonymized payloads (or 0-row table schemas)." }),
      el("div", { class: "field-row" }, [
        el("div", { class: "field-label" }, [el("span", { text: "Default Cloud Model" })]),
        cloudTargetSel
      ]),
      el("div", { class: "field-help", text: "Local endpoints strictly allow loopback (127.0.0.1) or private Tailscale (100.64.0.0/10) only — public hosts are blocked fail-closed." })
    ]);

    root.appendChild(el("div", { class: "model-grid" }, [
      serviceCard("Local Chat & Distiller Engine", "local_chat", "local_chat_url", "local_chat_model", catalog.local_chat_models || ["qwen4-q4", "glimmer-15-q4", "local-reader"], "local_digest_model", "Nightly Digest Model ID", catalog.local_chat_models || ["glimmer-15-q4", "qwen4-q4", "local-digest"]),
      serviceCard("Local Embedding Server", "local_embed", "local_embed_url", "local_embed_model", catalog.local_embed_models || ["qwen3-embed-0.6b", "local-embedding"]),
      serviceCard("Local Cross-Encoder Reranker", "local_rerank", "local_rerank_url", "local_rerank_model", catalog.local_rerank_models || ["bge-reranker-v2-m3", "local-reranker"]),
      serviceCard("Always-On Local Vision Server", "local_vision", "local_vision_url", "local_vision_model", catalog.local_vision_models || ["gemma-4-12b-vision", "local-vision"]),
      cloudCard
    ]));

    root.appendChild(el("div", { class: "card" }, [
      el("div", { class: "action-bar", style: "margin-top:0;padding-top:0;border-top:none;" }, [
        el("div", { style: "display:flex;flex-wrap:wrap;gap:8px;" }, [
          el("button", {
            type: "button", class: "btn", disabled: !controlApiBase, text: "Test Local Connections Now",
            onclick: function () {
              showToast("Probing local loopback/Tailscale model endpoints...", false);
              apiGet(controlApiBase + "/models/probe").then(function (data) {
                ctrl.model_health = data;
                renderModelsTab();
                showToast("Local engine probe finished.", false);
              }).catch(function (err) { showToast(err.message, true); });
            }
          }),
          el("button", {
            type: "button", class: "btn-primary", disabled: !liveWritable, text: "Save Model Settings",
            onclick: function () {
              apiPost("/config", {
                local_chat_url: draftSettings.local_chat_url,
                local_chat_model: draftSettings.local_chat_model,
                local_digest_model: draftSettings.local_digest_model,
                local_embed_url: draftSettings.local_embed_url,
                local_embed_model: draftSettings.local_embed_model,
                local_rerank_url: draftSettings.local_rerank_url,
                local_rerank_model: draftSettings.local_rerank_model,
                local_vision_url: draftSettings.local_vision_url,
                local_vision_model: draftSettings.local_vision_model,
                default_cloud_target: draftSettings.default_cloud_target
              }).then(function (data) {
                applyServerControlState(data);
                showToast("Model settings saved & validated (loopback/Tailscale only).", false);
              }).catch(function (err) { showToast(err.message, true); });
            }
          })
        ]),
        el("span", { class: "card-hint", text: health.checked_at ? ("Last probe: " + fmtTime(health.checked_at)) : "Not probed yet" })
      ])
    ]));
  }

  // ---- TAB 4: A/B LAB & SANDBOX ----

  function renderAbSvgChart(a, b) {
    var W = 540, H = 165, padL = 136, padR = 46, rowH = 34;
    var svgNS = "http://www.w3.org/2000/svg";
    var svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("viewBox", "0 0 " + W + " " + H);
    svg.setAttribute("style", "width:100%;max-width:600px;height:auto;display:block;");
    var plotW = W - padL - padR;

    var metrics = [
      { label: "Privacy (/10)", va: a.privacy_score, vb: b.privacy_score, max: 10, fmt: function (v) { return v.toFixed(2); } },
      { label: "Utility (/10)", va: a.utility_score, vb: b.utility_score, max: 10, fmt: function (v) { return v.toFixed(2); } },
      { label: "Secrets Blocked %", va: a.hard_secrets_blocked_pct, vb: b.hard_secrets_blocked_pct, max: 100, fmt: function (v) { return v + "%"; } },
      { label: "Strict Kept Local %", va: a.strict_kept_local_pct, vb: b.strict_kept_local_pct, max: 100, fmt: function (v) { return v + "%"; } }
    ];

    metrics.forEach(function (m, i) {
      var y0 = 14 + i * rowH;
      var lbl = document.createElementNS(svgNS, "text");
      lbl.setAttribute("x", padL - 10); lbl.setAttribute("y", y0 + 14);
      lbl.setAttribute("text-anchor", "end"); lbl.setAttribute("fill", "#8fa3bd");
      lbl.setAttribute("font-size", "11"); lbl.setAttribute("font-family", "sans-serif");
      lbl.textContent = m.label;
      svg.appendChild(lbl);

      [{ val: m.va, y: y0, color: "#38bdf8" }, { val: m.vb, y: y0 + 12, color: "#22c55e" }].forEach(function (bar) {
        var bw = Math.max(3, (Math.max(0, bar.val) / m.max) * plotW);
        var bg = document.createElementNS(svgNS, "rect");
        bg.setAttribute("x", padL); bg.setAttribute("y", bar.y);
        bg.setAttribute("width", plotW); bg.setAttribute("height", 9);
        bg.setAttribute("rx", "3"); bg.setAttribute("fill", "#182232");
        svg.appendChild(bg);
        var fg = document.createElementNS(svgNS, "rect");
        fg.setAttribute("x", padL); fg.setAttribute("y", bar.y);
        fg.setAttribute("width", bw); fg.setAttribute("height", 9);
        fg.setAttribute("rx", "3"); fg.setAttribute("fill", bar.color);
        svg.appendChild(fg);
        var txt = document.createElementNS(svgNS, "text");
        txt.setAttribute("x", padL + plotW + 6); txt.setAttribute("y", bar.y + 8);
        txt.setAttribute("fill", bar.color); txt.setAttribute("font-size", "10");
        txt.setAttribute("font-family", "ui-monospace, monospace");
        txt.textContent = m.fmt(bar.val);
        svg.appendChild(txt);
      });
    });
    return svg;
  }

  function renderAbLabTab() {
    var root = document.getElementById("ab-root");
    if (!root) return;
    root.textContent = "";

    // Section 1: Safe Prompt Sandbox
    var sbText = document.getElementById("sandbox-input-cache") ? document.getElementById("sandbox-input-cache").value : SANDBOX_SAMPLES.invoice;
    var sbArea = el("textarea", {
      id: "sandbox-input-cache", class: "textarea-input", value: sbText,
      placeholder: "Paste any sample text or question to preview exact redaction & masking with 0 cloud bytes..."
    });
    var sbPreset = el("select", { class: "select-input", style: "width:auto;min-width:170px;" }, [
      el("option", { value: "", text: "Preset: Use Draft (" + (draftSettings.default_preset || "safe-frontier") + ")" }),
      el("option", { value: "local", text: "Preset: local (0 B)" }),
      el("option", { value: "safe-frontier", text: "Preset: safe-frontier" }),
      el("option", { value: "auto", text: "Preset: auto" })
    ]);

    var sbResultBox = el("div", { style: "margin-top:14px;" });
    if (lastSandboxResult) {
      var r = lastSandboxResult;
      var tags = [];
      Object.keys(r.permanently_removed_counts || {}).forEach(function (k) {
        tags.push(el("span", { class: "etag perm", text: r.permanently_removed_counts[k] + "x " + k + " stripped" }));
      });
      Object.keys(r.reversibly_masked_counts || {}).forEach(function (k) {
        tags.push(el("span", { class: "etag rev", text: r.reversibly_masked_counts[k] + "x " + k + " masked" }));
      });
      if (r.clinical_guard_triggered) {
        tags.push(el("span", { class: "etag local-data", text: "Clinical Guard Active" }));
      }
      sbResultBox.appendChild(el("div", { class: "grid-3", style: "margin-bottom:0;" }, [
        el("div", { class: "card", style: "background:var(--surface-2);" }, [
          el("div", { class: "bar-group-title", text: "1. Routing & Shield Verdict" }),
          el("div", { class: "stat-pair" }, [el("span", { class: "stat-k", text: "Routed Tier" }), el("span", { class: "stat-v", text: r.routed_tier })]),
          el("div", { class: "stat-pair" }, [el("span", { class: "stat-k", text: "Sensitivity" }), el("span", { class: "sens-" + r.detected_sensitivity, text: (r.detected_sensitivity || "").toUpperCase() })]),
          el("div", { class: "stat-pair" }, [el("span", { class: "stat-k", text: "Outbound Bytes" }), el("span", { class: "stat-v", text: fmtBytes(r.outbound_bytes) })]),
          el("div", { class: "tags", style: "margin-top:8px;" }, tags.length ? tags : [el("span", { class: "card-hint", text: "No entities matched." })])
        ]),
        el("div", { class: "card", style: "background:var(--surface-2);" }, [
          el("div", { class: "bar-group-title", text: "2. Exact Text Leaving Machine" }),
          el("div", { class: "pre-box", text: r.masked_outbound_preview || "" })
        ]),
        el("div", { class: "card", style: "background:var(--surface-2);" }, [
          el("div", { class: "bar-group-title", text: "3. Locally Restored Preview" }),
          el("div", { class: "pre-box", text: r.restored_preview || "(Blocked or empty)" })
        ])
      ]));
    }

    root.appendChild(el("div", { class: "card", style: "margin-bottom:16px;" }, [
      el("div", { class: "card-head" }, [
        el("h2", { class: "card-title", text: "Safe Privacy Sandbox (0 Cloud Bytes Sent)" }),
        el("span", { class: "card-hint", text: "Tests your current unsaved draft rules locally" })
      ]),
      el("div", { class: "filters", style: "margin-bottom:8px;" }, [
        el("button", { type: "button", class: "chip", text: "Sample: Clinical Lab + BSN", onclick: function () { sbArea.value = SANDBOX_SAMPLES.clinical; } }),
        el("button", { type: "button", class: "chip", text: "Sample: Invoice + IBAN", onclick: function () { sbArea.value = SANDBOX_SAMPLES.invoice; } }),
        el("button", { type: "button", class: "chip", text: "Sample: API Key + Local Path", onclick: function () { sbArea.value = SANDBOX_SAMPLES.incident; } })
      ]),
      sbArea,
      el("div", { style: "display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:10px;" }, [
        sbPreset,
        el("button", {
          type: "button", class: "btn-primary", disabled: !liveWritable, text: "Preview Privacy Effect (0 Bytes Sent)",
          onclick: function () {
            apiPost("/sandbox", {
              text: sbArea.value,
              preset: sbPreset.value || null,
              draft_settings: draftSettings
            }).then(function (data) {
              lastSandboxResult = data;
              renderAbLabTab();
            }).catch(function (err) { showToast(err.message, true); });
          }
        })
      ]),
      sbResultBox
    ]));

    // Section 2: 12-Scenario Side-by-Side A/B Lab
    var candSelect = el("select", { class: "select-input", style: "width:auto;min-width:230px;" }, [
      el("option", { value: "strict", text: "Candidate B: Strict Posture" }),
      el("option", { value: "lockdown", text: "Candidate B: Lockdown (Local Only)" }),
      el("option", { value: "balanced", text: "Candidate B: Balanced Posture" }),
      el("option", { value: "fast", text: "Candidate B: Fast Posture" }),
      el("option", { value: "surrogate", text: "Candidate B: Plausible Surrogates" }),
      el("option", { value: "draft", text: "Candidate B: My Unsaved Draft Rules" })
    ]);

    var abBox = el("div", { style: "margin-top:14px;" });
    if (lastAbResult && lastAbResult.a && lastAbResult.b) {
      var ab = lastAbResult;
      var d = ab.delta || {};
      function deltaSpan(val, suffix, invertGood) {
        var num = Number(val || 0);
        if (num === 0) return el("span", { class: "delta-flat", text: "0" + (suffix || "") });
        var good = invertGood ? (num < 0) : (num > 0);
        return el("span", { class: good ? "delta-pos" : "delta-neg", text: (num > 0 ? "+" : "") + num + (suffix || "") });
      }
      abBox.appendChild(el("div", { class: "banner-note" }, [
        el("span", { text: ab.verdict || "Comparison complete." }),
        el("span", { class: "mono", text: (d.changed_scenarios || 0) + " / " + (ab.a.scenarios_run || 12) + " scenarios changed" })
      ]));
      abBox.appendChild(el("div", { class: "grid-2" }, [
        el("div", null, [
          el("div", { class: "legend" }, [
            el("span", null, [el("i", { class: "swatch", style: "background:#38bdf8" }), ab.label_a || "Current (A)"]),
            el("span", null, [el("i", { class: "swatch", style: "background:#22c55e" }), ab.label_b || "Candidate (B)"])
          ]),
          renderAbSvgChart(ab.a, ab.b)
        ]),
        el("div", null, [
          el("div", { class: "stat-pair" }, [el("span", { class: "stat-k", text: "Privacy Delta (B - A)" }), deltaSpan(d.privacy_score, " /10", false)]),
          el("div", { class: "stat-pair" }, [el("span", { class: "stat-k", text: "Utility Delta (B - A)" }), deltaSpan(d.utility_score, " /10", false)]),
          el("div", { class: "stat-pair" }, [el("span", { class: "stat-k", text: "Direct PII Leak Delta" }), deltaSpan(d.direct_pii_leak_pct, "%", true)]),
          el("div", { class: "stat-pair" }, [el("span", { class: "stat-k", text: "Avg Outbound Bytes Delta" }), deltaSpan(d.avg_outbound_bytes, " B", true)]),
          el("div", { class: "stat-pair" }, [el("span", { class: "stat-k", text: "Items Protected (A -> B)" }), el("span", { class: "stat-v", text: ab.a.items_protected + " -> " + ab.b.items_protected })])
        ])
      ]));

      var diffTable = el("table", { class: "log", style: "margin-top:10px;" }, [
        el("thead", null, el("tr", null, [
          el("th", { text: "Scenario" }),
          el("th", { text: "A: Tier / Outbound" }),
          el("th", { text: "B: Tier / Outbound" }),
          el("th", { text: "A: Priv / Util" }),
          el("th", { text: "B: Priv / Util" })
        ]))
      ]);
      var dtb = el("tbody");
      (ab.diffs || []).forEach(function (row) {
        dtb.appendChild(el("tr", { style: row.changed ? "background:rgba(56,189,248,0.06);" : "" }, [
          el("td", null, [el("div", { text: row.title }), el("div", { class: "card-hint mono", text: row.domain })]),
          el("td", { class: "mono", text: row.a.tier + " (" + fmtBytes(row.a.outbound_bytes) + ")" }),
          el("td", { class: "mono", text: row.b.tier + " (" + fmtBytes(row.b.outbound_bytes) + ")" }),
          el("td", { class: "mono", text: row.a.privacy_score + " / " + row.a.utility_score }),
          el("td", { class: "mono", text: row.b.privacy_score + " / " + row.b.utility_score })
        ]));
      });
      diffTable.appendChild(dtb);
      abBox.appendChild(el("div", { class: "table-wrap" }, diffTable));
    }

    root.appendChild(el("div", { class: "card", style: "margin-bottom:16px;" }, [
      el("div", { class: "card-head" }, [
        el("h2", { class: "card-title", text: "12-Scenario Synthetic A/B Comparison Lab" }),
        el("span", { class: "card-hint", text: "Runs 100% locally in milliseconds (0 cloud bytes)" })
      ]),
      el("div", { style: "display:flex;flex-wrap:wrap;gap:8px;align-items:center;" }, [
        candSelect,
        el("button", {
          type: "button", class: "btn-primary", disabled: !liveWritable, text: "Run 12-Scenario A/B Test",
          onclick: function () {
            var choice = candSelect.value;
            var body = { candidate_preset: choice };
            if (choice === "draft") body = { candidate_settings: draftSettings, label_b: "Unsaved Draft (B)" };
            else if (choice === "surrogate") body = { candidate_patch: { airlock_mode: "plausible_surrogate" }, label_b: "Plausible Surrogates (B)" };
            else body = { candidate_posture: choice, label_b: choice.toUpperCase() + " Posture (B)" };
            apiPost("/ab-test", body).then(function (data) {
              lastAbResult = data;
              renderAbLabTab();
            }).catch(function (err) { showToast(err.message, true); });
          }
        })
      ]),
      abBox
    ]));

    // Section 3: Optional Live Host Shadow A/B Summary
    var sh = ctrl.shadow_ab_summary;
    if (sh && sh.total_runs > 0) {
      root.appendChild(el("div", { class: "card" }, [
        el("div", { class: "card-head" }, [
          el("h2", { class: "card-title", text: "Live Host Shadow A/B Monitor (Real Background Runs)" }),
          el("span", { class: "badge b-local", text: sh.total_runs + " RUNS LOGGED" })
        ]),
        el("div", { class: "kpi-grid", style: "margin-bottom:0;" }, [
          el("div", { class: "kpi", style: "--accent:var(--emerald)" }, [
            el("div", { class: "kpi-label", text: "Mean Vault Recall" }),
            el("div", { class: "kpi-val", text: (sh.mean_vault_recall_pct != null ? sh.mean_vault_recall_pct + "%" : "-") }),
            el("div", { class: "kpi-sub", text: "Recent judged shadow runs" })
          ]),
          el("div", { class: "kpi", style: "--accent:var(--sky)" }, [
            el("div", { class: "kpi-label", text: "Completeness / Accuracy" }),
            el("div", { class: "kpi-val", text: (sh.mean_completeness != null ? sh.mean_completeness : "-") + " / " + (sh.mean_accuracy != null ? sh.mean_accuracy : "-") }),
            el("div", { class: "kpi-sub", text: "Out of 10 vs direct baseline" })
          ]),
          el("div", { class: "kpi", style: "--accent:var(--teal)" }, [
            el("div", { class: "kpi-label", text: "Unrestored Placeholders" }),
            el("div", { class: "kpi-val", text: String(sh.unrestored_placeholder_runs || 0) }),
            el("div", { class: "kpi-sub", text: "Broken restore count across runs" })
          ])
        ])
      ]));
    }
  }

  // ---- TAB 0: 3-OPTION PRIVACY ADVISOR & BENCHMARKS ----

  function renderAdvisorTab() {
    var root = document.getElementById("advisor-root");
    if (!root) return;
    root.textContent = "";

    var adv = ctrl.advisor || {};
    var opts = adv.options || [];
    var rows = adv.benchmarks || [];
    var s = draftSettings || ctrl.settings || {};
    var lockedDown = s.posture === "lockdown";

    if (adv.summary_headline) {
      root.appendChild(
        el("div", { class: "card", style: "margin-bottom:14px;border-left:3px solid var(--emerald);" }, [
          el("div", { class: "card-head", style: "margin-bottom:4px;" }, [
            el("h2", { class: "card-title", text: "Supportive Privacy Advisor — Pick Your Best Option Per Task" }),
            el("span", { class: "badge b-local", text: "3-TIER MODEL" })
          ]),
          el("div", { class: "card-hint", style: "font-size:12.5px;color:var(--text);", text: adv.summary_headline })
        ])
      );
    }

    var cardsGrid = el("div", { class: "adv-grid" });
    opts.forEach(function (opt) {
      var isAct = opt.id === (lockedDown ? "local_only" : (s.preferred_privacy_option || adv.active_option));
      var badgeCls = opt.id === "local_only" ? "b-local" : (opt.id === "openweight_zdr" ? "b-error" : "b-cloud");
      var listUl = el("ul", { class: "adv-list" });
      (opt.best_for || []).forEach(function (item) {
        listUl.appendChild(el("li", { text: item }));
      });
      var btn = el("button", {
        type: "button",
        class: isAct ? "btn active" : "btn-primary",
        disabled: !liveWritable || isAct,
        text: isAct ? "Active Option" : ("Switch to " + (opt.title.split("·")[1] || opt.title).trim()),
        onclick: function () {
          apiPost("/config", opt.settings_patch || {}).then(function (data) {
            applyServerControlState(data);
            showToast("Switched privacy mode to " + opt.title, false);
          }).catch(function (err) { showToast(err.message, true); });
        }
      });
      cardsGrid.appendChild(
        el("div", { class: "adv-card" + (isAct ? " active" : "") }, [
          el("div", null, [
            el("div", { class: "adv-head" }, [
              el("h3", { class: "adv-title", text: opt.title }),
              el("span", { class: "badge " + badgeCls, text: opt.badge || "" })
            ]),
            el("div", { class: "card-hint", style: "margin:4px 0 10px;", text: "Privacy Grade: " + (opt.privacy_grade || "-") }),
            el("div", { class: "adv-leaves" }, [
              el("strong", { text: "What leaves this machine" }),
              document.createTextNode(opt.leaves_machine || "")
            ]),
            el("div", { class: "bar-group-title", style: "margin-top:10px;", text: "Best For" }),
            listUl
          ]),
          el("div", null, [
            el("div", { class: "adv-tradeoff", text: "Trade-off: " + (opt.tradeoff || "") }),
            el("div", { style: "margin-top:10px;display:flex;justify-content:flex-end;" }, btn)
          ])
        ])
      );
    });
    root.appendChild(cardsGrid);

    // Quick Safety Feature Toggles card
    var toggles = el("div", { class: "toggle-grid" });
    var quickDefs = [
      { key: "mirror_exclude_strict", label: "Exclude STRICT Notes from Mirrors (Local 0 B)", lockLockdown: true },
      { key: "sandbox_allow_edits", label: "Allow Propose-and-Apply Mirror Edits", lockLockdown: false },
      { key: "sandbox_inherit_workspace_rules", label: "Inherit Scrubbed Workspace Rules (AGENTS.md / CLAUDE.md)", lockLockdown: false },
      { key: "enable_ocr_fallback", label: "Local Offline OCR + Vision Fallback (0 raw pixels)", lockLockdown: false },
      { key: "openweight_zdr_enabled", label: "Enable Option 2: Open-Weight ZDR Direct Route", lockLockdown: true }
    ];
    quickDefs.forEach(function (qd) {
      var cb = el("input", {
        type: "checkbox",
        checked: Boolean(s[qd.key]),
        disabled: !liveWritable || (lockedDown && qd.lockLockdown),
        onchange: function (e) {
          var patch = {};
          patch[qd.key] = Boolean(e.target.checked);
          apiPost("/config", patch).then(function (data) {
            applyServerControlState(data);
            showToast("Updated " + qd.label, false);
          }).catch(function (err) { showToast(err.message, true); });
        }
      });
      toggles.appendChild(el("label", { class: "check-row" }, [cb, el("span", { text: qd.label })]));
    });
    root.appendChild(
      el("div", { class: "card", style: "margin-bottom:16px;" }, [
        el("div", { class: "card-head", style: "margin-bottom:4px;" }, [
          el("h2", { class: "card-title", text: "Quick Safety & Connector Toggles" }),
          el("span", { class: "card-hint", text: lockedDown ? "Lockdown active · Hard safety locks enforced" : "Saved immediately to local 0600 config" })
        ]),
        toggles
      ])
    );

    // Per-Task & Per-Connector Benchmark Matrix
    var tbl = el("table", { class: "bench-table" });
    tbl.appendChild(
      el("thead", null, el("tr", null, [
        el("th", { text: "Task / Connector" }),
        el("th", { text: "1 · Local (0 B)" }),
        el("th", { text: "2 · Open-Weight ZDR" }),
        el("th", { text: "3 · Masked Frontier" }),
        el("th", { text: "Recommended Sweet Spot" }),
        el("th", { text: "Why" })
      ]))
    );
    var tb = el("tbody");
    rows.forEach(function (r) {
      var wCls = r.winner === "local_only" ? "b-local" : (r.winner === "openweight_zdr" ? "b-error" : "b-cloud");
      tb.appendChild(
        el("tr", null, [
          el("td", { style: "font-weight:700;", text: r.surface || "" }),
          el("td", { class: "mono", text: r.local || "-" }),
          el("td", { class: "mono", text: r.openweight_zdr || "-" }),
          el("td", { class: "mono", text: r.masked_frontier || "-" }),
          el("td", null, el("span", { class: "badge " + wCls, text: r.winner_label || r.winner || "" })),
          el("td", { style: "color:var(--muted);font-size:12px;", text: r.guidance || "" })
        ])
      );
    });
    tbl.appendChild(tb);
    root.appendChild(
      el("div", { class: "card" }, [
        el("div", { class: "card-head" }, [
          el("h2", { class: "card-title", text: "Quality · Speed · Privacy · Cost Benchmark Matrix" }),
          el("span", { class: "card-hint", text: "Measured across real local connectors, ZDR open-weight, and Airlock sandbox" })
        ]),
        el("div", { class: "table-wrap" }, tbl)
      ])
    );
  }

  // ---- TAB 5: SMART SETUP RECOMMENDATIONS ----

  function renderRecommendationsTab() {
    var root = document.getElementById("recs-root");
    if (!root) return;
    root.textContent = "";

    var recs = ctrl.recommendations || [];
    var badgeEl = document.getElementById("recs-badge");
    if (badgeEl) {
      var actionable = recs.filter(function (r) { return r.id !== "all_checks_healthy"; }).length;
      badgeEl.textContent = String(actionable);
    }

    if (!recs.length) {
      root.appendChild(el("div", { class: "card empty", text: "No recommendations right now." }));
      return;
    }

    recs.forEach(function (rec) {
      var sev = rec.severity || "info";
      var sevCls = sev === "high" ? "b-blocked" : (sev === "medium" ? "b-error" : "b-cloud");
      var actions = [];
      if (rec.patch && rec.action_label) {
        actions.push(el("button", {
          type: "button", class: "btn-primary", disabled: !liveWritable, text: rec.action_label,
          onclick: function () {
            apiPost("/recommendations/apply", { recommendation_id: rec.id, patch: rec.patch }).then(function (data) {
              applyServerControlState(data);
              showToast("Applied recommendation: " + rec.title, false);
            }).catch(function (err) { showToast(err.message, true); });
          }
        }));
        actions.push(el("button", {
          type: "button", class: "btn", disabled: !liveWritable, text: "Test First in A/B Lab",
          onclick: function () {
            apiPost("/ab-test", { candidate_patch: rec.patch, label_b: rec.action_label }).then(function (data) {
              lastAbResult = data;
              switchTab("ab_lab");
              renderAbLabTab();
            }).catch(function (err) { showToast(err.message, true); });
          }
        }));
      }
      root.appendChild(el("div", { class: "rec-card sev-" + sev }, [
        el("div", { class: "rec-body" }, [
          el("span", { class: "badge " + sevCls, text: sev.toUpperCase() + " · " + (rec.category || "setup").replace(/_/g, " ").toUpperCase() }),
          el("div", { class: "rec-title", text: rec.title }),
          el("div", { class: "rec-detail", text: rec.detail }),
          el("div", { class: "rec-impact", text: "Expected impact: " + (rec.impact || "-") })
        ]),
        actions.length ? el("div", { style: "display:flex;flex-direction:column;gap:6px;" }, actions) : null
      ]));
    });
  }

  function applyServerControlState(data) {
    if (!data) return;
    if (data.settings) {
      ctrl.settings = data.settings;
      draftSettings = JSON.parse(JSON.stringify(data.settings));
    }
    if (data.recommendations) ctrl.recommendations = data.recommendations;
    if (data.advisor) ctrl.advisor = data.advisor;
    if (data.analytics) state.analytics = data.analytics;
    if (data.history_count != null) ctrl.history_count = data.history_count;
    if (data.model_health) ctrl.model_health = data.model_health;
    if (data.shadow_ab_summary) ctrl.shadow_ab_summary = data.shadow_ab_summary;
    renderAll();
  }

  function renderAll() {
    var analytics = state.analytics || {};
    renderKpis(analytics.kpis || {});
    renderTimeline(analytics.daily_series || []);
    renderEntityBars(analytics.permanently_removed_by_type || {}, analytics.reversibly_masked_by_type || {});
    renderBlockReasonsAndBreakdowns(analytics);
    renderLog();
    renderAdvisorTab();
    renderRulesTab();
    renderModelsTab();
    renderAbLabTab();
    renderRecommendationsTab();
    var genEl = document.getElementById("generated-at");
    if (genEl && analytics.generated_at) genEl.textContent = "Updated " + fmtTime(analytics.generated_at);
  }

  function refreshLive() {
    if (!state.live_api_path) return;
    var btn = document.getElementById("refresh-btn");
    if (btn) btn.textContent = "Refreshing...";
    var url = controlApiBase ? (controlApiBase + "/state") : (state.live_api_path + "?limit=500");
    apiGet(url)
      .then(function (payload) {
        if (payload && payload.settings) {
          applyServerControlState(payload);
        } else if (payload && payload.dashboard) {
          state.analytics = payload.dashboard;
          renderAll();
        }
        if (btn) btn.textContent = "Refresh Now";
      })
      .catch(function () {
        if (btn) btn.textContent = "Refresh Failed";
      });
  }

  document.querySelectorAll(".tab-btn[data-tab]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      switchTab(btn.getAttribute("data-tab"));
    });
  });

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
  switchTab(activeTab);
  renderAll();
})();
"""


def _default_preview_control_state(analytics: Mapping[str, Any]) -> dict[str, Any]:
    """Static read-only Control Center preview metadata used when rendering offline exports."""
    kpis = analytics.get("kpis") if isinstance(analytics.get("kpis"), Mapping) else {}
    recs: list[dict[str, Any]] = []
    if int(kpis.get("hard_blocked_requests") or 0) > 0:
        recs.append(
            {
                "id": "review_leak_blocks",
                "severity": "medium",
                "category": "audit",
                "title": f"Safety floor stopped {int(kpis.get('hard_blocked_requests') or 0)} outbound request(s)",
                "detail": "Inspect the blocked entries in Shield & Log and add recurring project or client terms to your Never-Send Word List.",
                "impact": "Fewer interrupted turns while keeping 0% leak rate.",
                "action_label": None,
                "patch": None,
            }
        )
    recs.append(
        {
            "id": "open_live_control_center",
            "severity": "info",
            "category": "setup",
            "title": "Run the local proxy to edit rules, probe local models, and run A/B tests live",
            "detail": "Start the local proxy and open /dashboard to adjust entity policies, Never-Send words, thresholds, and run live 0-byte sandbox previews.",
            "impact": "Full interactive Control Center on localhost.",
            "action_label": None,
            "patch": None,
        }
    )
    return {
        "settings": {
            "posture": "balanced",
            "default_preset": "safe-frontier",
            "airlock_mode": "typed_token",
            "entity_policies": {
                "SECRET": "strip",
                "IBAN": "strip",
                "NATIONAL_ID": "strip",
                "CARD": "strip",
                "LOCAL_PATH": "strip",
                "PERSON": "mask",
                "EMAIL": "mask",
                "PHONE": "mask",
                "ORG": "mask",
                "LOC": "mask",
                "DATE": "mask",
                "AMOUNT": "mask",
            },
            "custom_strip_terms": [],
            "extra_system_prompt": "",
            "strict_chunk_prune_threshold": 0.08,
            "reranker_noise_floor": 0.005,
            "qi_warning_threshold": 3,
            "qi_block_threshold": 5,
            "enable_date_perturbation": True,
            "enable_numeric_perturbation": True,
            "require_confirmation_gate": True,
            "local_chat_url": "http://127.0.0.1:8080",
            "local_chat_model": "local-reader",
            "local_digest_model": "local-digest",
            "local_embed_url": "http://127.0.0.1:8081",
            "local_embed_model": "local-embedding",
            "local_rerank_url": "http://127.0.0.1:8082",
            "local_rerank_model": "local-reranker",
            "local_vision_url": "http://127.0.0.1:8788",
            "local_vision_model": "local-vision",
            "default_cloud_target": "frontier-airlock",
            "mirror_mode": "persistent",
            "mirror_exclude_strict": True,
            "sandbox_allow_edits": True,
            "sandbox_preflight_approval": False,
            "sandbox_max_turns": 8,
            "sandbox_inherit_workspace_rules": True,
            "image_policy_mode": "balanced",
            "enable_ocr_fallback": True,
            "web_search_policy_mode": "auto_minimize",
            "web_search_backend": "duckduckgo",
            "searxng_url": "",
            "browser_canvas_handoff_mode": "ask_cloud_handoff",
            "browser_allowed_domains": [],
            "preferred_privacy_option": "masked_frontier",
            "openweight_zdr_enabled": False,
            "openweight_zdr_model": "z-ai/glm-5.3",
        },
        "advisor": {
            "active_option": "masked_frontier",
            "summary_headline": (
                "Choose the highest-privacy option that still meets your quality bar: "
                "Local 0 B for STRICT notes & connectors, Masked Frontier for complex multi-file coding & vault synthesis, "
                "and Open-Weight ZDR for fast budget text tasks."
            ),
            "options": [
                {
                    "id": "local_only",
                    "rank": 1,
                    "title": "Option 1 · Local On-Device",
                    "badge": "0 B Cloud · $0",
                    "privacy_grade": "Maximum (10/10)",
                    "leaves_machine": "Zero bytes leave your hardware. All files, screenshots, web synthesis, and personal notes stay strictly local.",
                    "best_for": [
                        "STRICT personal, health, finance & HR notes",
                        "Web Search synthesis & PII-scrubbed fact lookup",
                        "Vision/OCR document reading (0 raw pixels out)",
                        "Interactive Web Browse & AX+SoM Desktop UI control",
                    ],
                    "tradeoff": "Lower multi-file coding/reasoning ceiling than frontier models; best for specialized connectors and private records.",
                    "settings_patch": {"preferred_privacy_option": "local_only", "posture": "lockdown", "openweight_zdr_enabled": False},
                    "active": False,
                },
                {
                    "id": "openweight_zdr",
                    "rank": 2,
                    "title": "Option 2 · Private Open-Weight (ZDR)",
                    "badge": "ZDR · No Training",
                    "privacy_grade": "Strong (7.5/10)",
                    "leaves_machine": "Hard-stripped task context (zero secrets/IBANs/IDs/paths; zero STRICT notes) sent to Zero-Data-Retention open-weight inference.",
                    "best_for": [
                        "Fast self-contained prose, editing & launch copy",
                        "Low-cost quick queries without placeholder masking friction",
                        "Backup when frontier subscription quota is limited",
                    ],
                    "tradeoff": "Trails Masked Frontier on complex multi-file debugging, cross-note synthesis, and nuanced non-English tasks; text-only models rely on local Vision/OCR.",
                    "settings_patch": {"preferred_privacy_option": "openweight_zdr", "posture": "balanced", "openweight_zdr_enabled": True},
                    "active": False,
                },
                {
                    "id": "masked_frontier",
                    "rank": 3,
                    "title": "Option 3 · Masked Frontier Sandbox",
                    "badge": "Airlock + Seatbelt",
                    "privacy_grade": "High (8.8/10)",
                    "leaves_machine": "Only hard-stripped + Airlock-pseudonymized mirror text leaves host (0 raw secrets, 0 raw pixels, 0 STRICT notes); restored locally.",
                    "best_for": [
                        "Complex multi-repo coding, debugging & architecture reviews",
                        "Cross-note knowledge vault synthesis & project planning",
                        "Nuanced multilingual reasoning with OS-sandboxed mirror edits",
                    ],
                    "tradeoff": "Higher latency per multi-turn run than single-shot cloud; STRICT personal notes auto-route to Option 1 Local (0 B).",
                    "settings_patch": {"preferred_privacy_option": "masked_frontier", "posture": "balanced", "openweight_zdr_enabled": False},
                    "active": True,
                },
            ],
            "benchmarks": [
                {"surface": "STRICT Personal / Health Notes", "local": "7.0/10 · 0 B · $0", "openweight_zdr": "Blocked (Policy)", "masked_frontier": "Auto-routed -> Local 0 B", "winner": "local_only", "winner_label": "Option 1 · Local 0 B", "guidance": "Always keep STRICT records on-device; never upload to remote open-weight or frontier APIs."},
                {"surface": "Multi-Repo Coding & Infra", "local": "3.5/10 · 0 B", "openweight_zdr": "5.0–5.3/10 · $0.005–0.05", "masked_frontier": "6.6–7.7/10 · ~140s", "winner": "masked_frontier", "winner_label": "Option 3 · Masked Frontier", "guidance": "Masked Frontier beats unmasked open-weight by +1.3 to +2.6/10 on complex multi-file debugging; budget open-weight shines on single-file edits."},
                {"surface": "Vault & Knowledge Synthesis", "local": "4.8/10 · 0 B", "openweight_zdr": "3.9–4.5/10 · ~46s", "masked_frontier": "6.9/10 · ~145s", "winner": "masked_frontier", "winner_label": "Option 3 · Masked Frontier", "guidance": "Airlock mirror + local semantic pre-hints beat direct open-weight while masking all personal identifiers."},
                {"surface": "Web Search & Fact Fetch", "local": "90% · 8.0s · 0 B LLM", "openweight_zdr": "80–90% · 10.6s", "masked_frontier": "90% · +masking", "winner": "local_only", "winner_label": "Option 1 · Local 0 B", "guidance": "Local synthesis matches cloud accuracy with 0 PII query leaks and $0 token cost; escalate to Web Browse only for JS-heavy pages."},
                {"surface": "Interactive Web Browse (SPAs)", "local": "83% (100% forms) · 6.6s · 0 B", "openweight_zdr": "67% · 6.3–12.3s", "masked_frontier": "Optional canvas handoff", "winner": "local_only", "winner_label": "Option 1 · Local 0 B", "guidance": "DOM-first local driver with step memory & deterministic safety brakes beats open-weight on forms/tables at 0 cloud bytes."},
                {"surface": "Vision & Document OCR", "local": "100% recall · 0.2–14s · 0 B", "openweight_zdr": "Vision ZDR · raw pixels out", "masked_frontier": "Uses local OCR pre-caption", "winner": "local_only", "winner_label": "Option 1 · Local 0 B", "guidance": "Local OCR (0.2s) + local VLM (14s) extract 100% of fields with zero raw pixels leaving your machine."},
                {"surface": "Computer Control / Desktop UI", "local": "100% (AX+SoM, 1.6s) vs 0% raw x,y", "openweight_zdr": "100% SoM (1.0s) vs 0% raw x,y", "masked_frontier": "Fallback for visual canvas only", "winner": "local_only", "winner_label": "Option 1 · Local AX+SoM", "guidance": "Raw pixel (x,y) guessing fails on both local 12B and cloud 235B models; AX tree + Set-of-Mark [ref] hits 100% locally in ~1.6s."},
            ],
        },
        "posture_presets": {
            "lockdown": {"title": "Lockdown (Local Only)", "tagline": "0 bytes to cloud. Everything stays strictly on your own hardware.", "default_preset": "local", "airlock_mode": "typed_token", "require_confirmation_gate": True, "strict_chunk_prune_threshold": 0.12, "reranker_noise_floor": 0.01, "qi_warning_threshold": 2, "qi_block_threshold": 4, "enable_date_perturbation": True, "enable_numeric_perturbation": True, "entity_policies": {"PERSON": "strip", "EMAIL": "strip", "PHONE": "strip", "ORG": "strip", "LOC": "strip", "DATE": "mask", "AMOUNT": "mask"}},
            "strict": {"title": "Strict (Review Before Send)", "tagline": "Confirm every cloud payload, strip contact details, mask names/dates/amounts.", "default_preset": "safe-frontier", "airlock_mode": "typed_token", "require_confirmation_gate": True, "strict_chunk_prune_threshold": 0.10, "reranker_noise_floor": 0.008, "qi_warning_threshold": 2, "qi_block_threshold": 4, "enable_date_perturbation": True, "enable_numeric_perturbation": True, "entity_policies": {"PERSON": "mask", "EMAIL": "strip", "PHONE": "strip", "ORG": "mask", "LOC": "mask", "DATE": "mask", "AMOUNT": "mask"}},
            "balanced": {"title": "Balanced (Recommended Airlock)", "tagline": "Hard-strips secrets/IDs/paths; reversibly masks all personal details with full restore.", "default_preset": "safe-frontier", "airlock_mode": "typed_token", "require_confirmation_gate": True, "strict_chunk_prune_threshold": 0.08, "reranker_noise_floor": 0.005, "qi_warning_threshold": 3, "qi_block_threshold": 5, "enable_date_perturbation": True, "enable_numeric_perturbation": True, "entity_policies": {"PERSON": "mask", "EMAIL": "mask", "PHONE": "mask", "ORG": "mask", "LOC": "mask", "DATE": "mask", "AMOUNT": "mask"}},
            "fast": {"title": "Fast (Work Utility Priority)", "tagline": "Locks secrets/IBANs/IDs/paths and masks people/emails/phones; keeps orgs, dates & amounts readable.", "default_preset": "auto", "airlock_mode": "typed_token", "require_confirmation_gate": False, "strict_chunk_prune_threshold": 0.05, "reranker_noise_floor": 0.005, "qi_warning_threshold": 4, "qi_block_threshold": 6, "enable_date_perturbation": False, "enable_numeric_perturbation": False, "entity_policies": {"PERSON": "mask", "EMAIL": "mask", "PHONE": "mask", "ORG": "allow", "LOC": "allow", "DATE": "allow", "AMOUNT": "allow"}},
        },
        "hard_locked_entities": ["SECRET", "IBAN", "NATIONAL_ID", "CARD", "LOCAL_PATH"],
        "tunable_entities": ["PERSON", "EMAIL", "PHONE", "ORG", "LOC", "DATE", "AMOUNT"],
        "locked_invariants": [
            {"id": "hard_secret_redaction", "label": "Secrets, IBANs, National IDs, Cards & Local Paths", "status": "LOCKED · Always Strip", "detail": "Permanently removed before any cloud handoff."},
            {"id": "outbound_leak_guard", "label": "Fail-Closed Outbound Leak Guard", "status": "LOCKED · Always On", "detail": "Independent scanner blocks outbound requests if any raw secret survives."},
            {"id": "local_only_no_fallback", "label": "Zero Cloud Fallback on Local-Only Calls", "status": "LOCKED · fallback=none", "detail": "Local-only tiers never silently escalate to cloud."},
            {"id": "metadata_only_audit", "label": "Zero-PII Metadata Audit Ledger (0600)", "status": "LOCKED · Metadata Only", "detail": "Audit receipts never persist raw prompts, replies, or PII."},
        ],
        "recommendations": recs,
        "history_count": 0,
    }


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
    title: str = "Privacy Shield — Control Center & Blocked-Egress Dashboard",
    subtitle: str = "Local privacy controls, A/B lab & metadata-only audit (gateway_audit.v2) · Zero raw prompts or PII stored",
    live_api_path: str | None = None,
    control_api_base: str | None = None,
    control_token: str | None = None,
    control_state: Mapping[str, Any] | None = None,
    is_demo: bool = False,
    max_events: int = MAX_DASHBOARD_EVENTS,
) -> str:
    """Render a self-contained, zero-CDN, CSP-hardened 5-tab Privacy Control Center HTML."""
    analytics = compute_dashboard_analytics(entries, max_events=max_events)
    safe_live_path = (
        live_api_path.strip()
        if isinstance(live_api_path, str) and live_api_path.strip().startswith("/")
        else None
    )
    safe_ctrl_base = (
        control_api_base.strip().rstrip("/")
        if isinstance(control_api_base, str) and control_api_base.strip().startswith("/")
        else None
    )
    safe_ctrl_token = (
        control_token.strip()
        if isinstance(control_token, str) and control_token.strip() and safe_ctrl_base
        else None
    )
    eff_control_state = (
        dict(control_state)
        if isinstance(control_state, Mapping)
        else _default_preview_control_state(analytics)
    )

    payload = {
        "analytics": analytics,
        "live_api_path": safe_live_path,
        "control_api_base": safe_ctrl_base,
        "control_token": safe_ctrl_token,
        "control_state": eff_control_state,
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

  <nav class="tab-nav" aria-label="Control Center sections">
    <button class="tab-btn" data-tab="advisor" type="button">0 · Privacy Advisor</button>
    <button class="tab-btn active" data-tab="shield" type="button">1 · Shield &amp; Log</button>
    <button class="tab-btn" data-tab="rules" type="button">2 · Privacy Rules</button>
    <button class="tab-btn" data-tab="models" type="button">3 · Local Engine &amp; Models</button>
    <button class="tab-btn" data-tab="ab_lab" type="button">4 · A/B Lab &amp; Sandbox</button>
    <button class="tab-btn" data-tab="recs" type="button">5 · Recommendations <span id="recs-badge" class="tab-count">0</span></button>
  </nav>

  <div id="control-toast" class="banner-toast" role="status" aria-live="polite"></div>

  <div class="tab-panel" data-panel="advisor">
    <div id="advisor-root"></div>
  </div>

  <div class="tab-panel active" data-panel="shield">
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
  </div>

  <div class="tab-panel" data-panel="rules">
    <div id="rules-root"></div>
  </div>

  <div class="tab-panel" data-panel="models">
    <div id="models-root"></div>
  </div>

  <div class="tab-panel" data-panel="ab_lab">
    <div id="ab-root"></div>
  </div>

  <div class="tab-panel" data-panel="recs">
    <div id="recs-root"></div>
  </div>

  <footer class="foot">
    <span>AI Privacy Kit · Local Privacy Control Center ({DASHBOARD_SCHEMA_VERSION})</span>
    <span>100% offline · zero external assets · strict CSP · locked safety floor</span>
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
    title: str = "Privacy Shield — Control Center & Blocked-Egress Dashboard",
    subtitle: str = "Local privacy controls, A/B lab & metadata-only audit (gateway_audit.v2) · Zero raw prompts or PII stored",
    live_api_path: str | None = None,
    control_api_base: str | None = None,
    control_token: str | None = None,
    control_state: Mapping[str, Any] | None = None,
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
        control_api_base=control_api_base,
        control_token=control_token,
        control_state=control_state,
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
