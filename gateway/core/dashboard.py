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
MAX_SHIELD_EVENTS = 50
MAX_SHIELD_ITEMS = 40
DEFAULT_DASHBOARD_TITLE = "Privacy Shield"
DEFAULT_DASHBOARD_SUBTITLE = "You decide what AI can see"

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


def build_synthetic_shield_events() -> list[dict[str, Any]]:
    """Return made-up before/after examples for public previews (no real people or accounts)."""

    def _item(label: str, original: str, placeholder: str = "") -> dict[str, str]:
        return {
            "label": label,
            "original": original,
            "placeholder": placeholder or "[Stripped]",
            "action": "masked" if placeholder else "stripped",
        }

    return [
        {
            "event_id": "demo_event_4",
            "timestamp": "2026-12-22T13:05:00Z",
            "product": "connector",
            "summary": "Draft a reply about the kitchen delivery",
            "model": "claude-sonnet",
            "bytes_outbound": 1240,
            "hidden_items": [
                _item("PERSON", "Alex Rivera", "[PERSON_1]"),
                _item("EMAIL", "alex@example.com", "[EMAIL_1]"),
                _item("LOC", "42 Oak Street, Demo City", "[ADDRESS_1]"),
                _item("CUSTOM_REDACTED", "door code DEMO-0000"),
            ],
        },
        {
            "event_id": "demo_event_3",
            "timestamp": "2026-12-22T10:41:00Z",
            "product": "sandbox",
            "summary": "Find the three highest bills in a spreadsheet",
            "model": "claude-sonnet",
            "bytes_outbound": 610,
            "hidden_items": [
                _item("PERSON", "Sam Example", "[PERSON_1]"),
                _item("ORG", "Demo Bakery", "[COMPANY_1]"),
                _item("IBAN", "DEMO-BANK-ACCOUNT-0001"),
            ],
        },
        {
            "event_id": "demo_event_2",
            "timestamp": "2026-12-21T16:40:00Z",
            "product": "sandbox",
            "summary": "Explain a health note in simple words",
            "model": "local",
            "bytes_outbound": 0,
            "hidden_items": [
                _item("PERSON", "Robin Sample", "[PERSON_1]"),
                _item("NATIONAL_ID", "DEMO-ID-0000"),
            ],
        },
        {
            "event_id": "demo_event_1",
            "timestamp": "2026-12-20T08:30:00Z",
            "product": "ops",
            "summary": "Prepare the daily summary",
            "model": "claude-sonnet",
            "bytes_outbound": 2180,
            "hidden_items": [
                _item("PERSON", "Jamie Placeholder", "[PERSON_1]"),
                _item("PHONE", "555-0100", "[PHONE_1]"),
                _item("SECRET", "demo-password-not-real"),
            ],
        },
    ]


_EXPORT_STRIPPED_SECRET_KEYS: frozenset[str] = frozenset({
    "control_token",
    "bearer_token",
    "auth_token",
    "access_token",
    "refresh_token",
    "api_key",
    "x_api_key",
    "authorization",
    "secret",
    "password",
    "passphrase",
    "private_key",
})

# Live local data (real values, folder names, note paths, file edits) that a shared copy must never hold.
_EXPORT_STRIPPED_LIVE_KEYS: frozenset[str] = frozenset({
    "shield_events",
    "mirror_status",
    "mirrors",
    "strict_groups",
    "proposals",
    "proposal_reviews",
    "review_result",
    "review_summary",
    "unified_diff",
})

SYNTHETIC_DEMO_STRICT_EXCLUDED_FILES: tuple[str, ...] = (
    "health/annual-blood-panel.md",
    "health/sleep-log-2026.md",
    "journal/personal-reflections.md",
    "tax/2026-draft-summary.md",
)


def _sanitize_exported_value(value: Any, *, key_name: str = "") -> Any:
    """Recursively strip tokens, custom_strip_terms, strict allowlist/files, and raw shield originals for shareable exports."""
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for raw_k, raw_v in value.items():
            k = str(raw_k)
            k_low = k.strip().lower()
            if k_low in _EXPORT_STRIPPED_SECRET_KEYS or k_low in _EXPORT_STRIPPED_LIVE_KEYS:
                continue
            if k_low in ("custom_strip_terms", "mirror_strict_allowlist", "strict_excluded_files"):
                out[k] = []
                continue
            if k_low == "extra_system_prompt" and isinstance(raw_v, str):
                out[k] = ""
                continue
            if k_low == "hidden_items" and isinstance(raw_v, Sequence) and not isinstance(raw_v, (str, bytes)):
                cleaned_items: list[dict[str, Any]] = []
                for it in raw_v:
                    if isinstance(it, Mapping):
                        cleaned_items.append(
                            {
                                str(ik): _sanitize_exported_value(iv, key_name=str(ik))
                                for ik, iv in it.items()
                                if str(ik).strip().lower() != "original"
                                and str(ik).strip().lower() not in _EXPORT_STRIPPED_SECRET_KEYS
                            }
                        )
                out[k] = cleaned_items
                continue
            out[k] = _sanitize_exported_value(raw_v, key_name=k_low)
        return out
    if isinstance(value, list):
        return [_sanitize_exported_value(item, key_name=key_name) for item in value]
    if isinstance(value, tuple):
        return [_sanitize_exported_value(item, key_name=key_name) for item in value]
    return value


def _sanitize_exported_control_state(raw_state: Mapping[str, Any]) -> dict[str, Any]:
    cleaned = _sanitize_exported_value(dict(raw_state))
    return cleaned if isinstance(cleaned, dict) else {}


def _normalize_shield_events(raw: Any) -> list[dict[str, Any]] | None:
    """Shape local-only shield events for display; `None` means the gateway keeps no such log."""
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        return None

    def _text(value: Any, limit: int) -> str:
        return value[:limit] if isinstance(value, str) else ""

    events: list[dict[str, Any]] = []
    for event in raw[:MAX_SHIELD_EVENTS]:
        if not isinstance(event, Mapping):
            continue
        raw_items = event.get("hidden_items")
        items = raw_items if isinstance(raw_items, Sequence) and not isinstance(raw_items, (str, bytes)) else ()
        norm_items: list[dict[str, str]] = []
        for item in items[:MAX_SHIELD_ITEMS]:
            if not isinstance(item, Mapping):
                continue
            entry: dict[str, str] = {
                "label": _text(item.get("label"), 32),
                "placeholder": _text(item.get("placeholder"), 80),
                "action": "stripped" if item.get("action") == "stripped" else "masked",
            }
            orig_val = _text(item.get("original"), 200)
            if orig_val:
                entry["original"] = orig_val
            norm_items.append(entry)
        events.append(
            {
                "event_id": _text(event.get("event_id"), 64),
                "timestamp": _text(event.get("timestamp"), 40),
                "product": _text(event.get("product"), 32),
                "summary": _text(event.get("summary"), 280),
                "model": _text(event.get("model"), 64),
                "bytes_outbound": _safe_int(event.get("bytes_outbound")),
                "hidden_items": norm_items,
            }
        )
    return events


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
  color-scheme: light dark;
  --bg: #eef3f1;
  --surface: #ffffff;
  --surface-2: #f5f8f7;
  --border: #d8e2de;
  --text: #1d2b29;
  --muted: #566a66;
  --accent: #1c6b5a;
  --accent-ink: #ffffff;
  --accent-soft: #dcefe8;
  --marker: #ffe39a;
  --marker-ink: #4a3500;
  --tape: #27393a;
  --tape-ink: #e9f3f0;
  --good: #1c6b5a;
  --good-soft: #dcefe8;
  --info: #2b5f8f;
  --info-soft: #e0ebf6;
  --ask: #855300;
  --ask-soft: #fbeccb;
  --warn: #a33a2c;
  --warn-soft: #fbe3de;
  --violet: #6a4fa3;
  --violet-soft: #ebe5f7;
  --shadow: 0 1px 2px rgba(29, 43, 41, 0.05), 0 6px 20px rgba(29, 43, 41, 0.05);
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", sans-serif;
  --round: ui-rounded, "SF Pro Rounded", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #141c1d;
    --surface: #1c2628;
    --surface-2: #232f31;
    --border: #324143;
    --text: #e8efed;
    --muted: #a0b2ae;
    --accent: #7fd0b8;
    --accent-ink: #10231e;
    --accent-soft: #21403a;
    --marker: #5c4a17;
    --marker-ink: #ffe9b0;
    --tape: #0d1314;
    --tape-ink: #bfe3d8;
    --good: #8bd6bf;
    --good-soft: #21403a;
    --info: #9cc5ec;
    --info-soft: #20374b;
    --ask: #f0c675;
    --ask-soft: #44371a;
    --warn: #f3a598;
    --warn-soft: #4a2822;
    --violet: #c5b2ee;
    --violet-soft: #372e4d;
    --shadow: none;
  }
}
* { box-sizing: border-box; }
[hidden] { display: none !important; }
html, body {
  margin: 0; padding: 0; background: var(--bg); color: var(--text);
  font-family: var(--sans); font-size: 16px; line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
h1, h2, h3, h4, p { margin: 0; }
h1, h2, h3 { font-family: var(--round); letter-spacing: -0.01em; text-wrap: balance; }
button, input, select, textarea { font: inherit; color: inherit; }
button { cursor: pointer; }
button:disabled { cursor: not-allowed; }
:focus-visible { outline: 3px solid var(--accent); outline-offset: 2px; }
.wrap { max-width: 1080px; margin: 0 auto; padding: 20px 20px 56px; }
.muted { color: var(--muted); }
.small { font-size: 14px; }
.mono { font-family: var(--mono); font-size: 13px; }
.stack > * + * { margin-top: 16px; }

header.top { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px 20px; }
.brand { display: flex; align-items: center; gap: 12px; min-width: 0; }
.shield-icon {
  width: 44px; height: 44px; border-radius: 14px; flex: none; color: var(--accent);
  background: var(--accent-soft); display: flex; align-items: center; justify-content: center;
}
h1 { font-size: 22px; line-height: 1.2; }
.subtitle { color: var(--muted); font-size: 14px; }
.header-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.pill {
  display: inline-flex; align-items: center; gap: 6px; padding: 5px 11px; border-radius: 999px;
  font-size: 13px; background: var(--surface); border: 1px solid var(--border); color: var(--muted);
}
.pill.live { color: var(--good); background: var(--good-soft); border-color: transparent; }
.pill.demo { color: var(--ask); background: var(--ask-soft); border-color: transparent; }
.dot { width: 8px; height: 8px; border-radius: 50%; background: currentColor; display: inline-block; flex: none; }

.btn, .btn-primary, .btn-quiet {
  min-height: 40px; padding: 8px 15px; border-radius: 12px; font-size: 14px; font-weight: 600;
  border: 1px solid var(--border); background: var(--surface); transition: background .18s, border-color .18s, color .18s;
}
.btn:hover:not(:disabled) { border-color: var(--accent); }
.btn[aria-pressed="true"] { background: var(--accent-soft); color: var(--accent); border-color: transparent; }
.btn-primary { background: var(--accent); color: var(--accent-ink); border-color: transparent; }
.btn-primary:hover:not(:disabled) { filter: brightness(1.08); }
.btn-quiet { background: transparent; border-color: transparent; color: var(--accent); padding: 8px 10px; }
.btn-quiet:hover:not(:disabled) { background: var(--accent-soft); }
.btn:disabled, .btn-primary:disabled, .btn-quiet:disabled { opacity: .5; }

.tab-nav {
  position: sticky; top: 0; z-index: 10; display: grid; grid-template-columns: repeat(4, 1fr); gap: 4px;
  margin: 18px 0 24px; padding: 5px; border-radius: 16px; background: var(--surface);
  border: 1px solid var(--border); box-shadow: var(--shadow);
}
.tab-btn {
  min-height: 46px; padding: 6px 8px; border: 0; border-radius: 12px; background: transparent; color: var(--muted);
  font-family: var(--round); font-size: 16px; font-weight: 600; transition: background .2s, color .2s;
}
.tab-btn:hover { color: var(--text); }
.tab-btn[aria-selected="true"] { background: var(--accent-soft); color: var(--accent); }
.tab-panel { animation: rise .25s ease-out; }
@keyframes rise { from { opacity: 0; transform: translateY(5px); } to { opacity: 1; transform: none; } }
.panel-head { margin-bottom: 18px; max-width: 64ch; }
.panel-head h2 { font-size: 27px; line-height: 1.2; margin-bottom: 5px; }
.panel-head p { color: var(--muted); }
.section-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px 16px; margin-bottom: 12px; }
.section-head h2, .section-head h3 { font-size: 20px; }
.section-tools { display: flex; flex-wrap: wrap; gap: 6px; }

.banner-note { padding: 12px 16px; border-radius: 14px; background: var(--ask-soft); color: var(--ask); font-size: 14px; margin-bottom: 18px; }
#control-toast {
  position: fixed; left: 50%; bottom: 24px; z-index: 40; max-width: calc(100vw - 32px);
  display: flex; align-items: center; gap: 12px; padding: 11px 18px; border-radius: 999px;
  background: var(--tape); color: var(--tape-ink); font-size: 15px; box-shadow: 0 8px 30px rgba(0,0,0,.25);
  opacity: 0; visibility: hidden; transform: translate(-50%, 14px); transition: opacity .22s, transform .22s, visibility .22s;
}
#control-toast.show { opacity: 1; visibility: visible; transform: translate(-50%, 0); }
#control-toast.err { background: var(--warn-soft); color: var(--warn); border-radius: 16px; }
#control-toast button { border: 0; background: transparent; color: inherit; font-weight: 700; text-decoration: underline; padding: 4px; }

.preset-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; }
.preset-card {
  display: flex; flex-direction: column; gap: 10px; text-align: left; padding: 18px; border-radius: 20px;
  background: var(--surface); border: 2px solid var(--border); transition: border-color .2s, background .2s, transform .2s;
}
.preset-card:hover:not(:disabled) { border-color: var(--accent); transform: translateY(-2px); }
.preset-card[aria-pressed="true"] { border-color: var(--accent); background: var(--accent-soft); }
.preset-top { display: flex; justify-content: space-between; align-items: center; gap: 8px; min-height: 26px; }
.preset-title { font-family: var(--round); font-size: 18px; font-weight: 700; }
.preset-state { font-size: 13px; font-weight: 600; color: var(--accent); white-space: nowrap; }
.preset-desc { font-size: 15px; }
.preset-trade { font-size: 14px; color: var(--muted); }
.meters { display: grid; grid-template-columns: auto 1fr; gap: 4px 10px; margin-top: auto; padding-top: 4px; font-size: 13px; color: var(--muted); align-items: center; }
.meter { display: flex; gap: 4px; }
.meter i { width: 22px; height: 6px; border-radius: 3px; background: var(--border); }
.meter i.on { background: var(--accent); }

.status-strip { display: grid; grid-template-columns: repeat(4, 1fr); border-radius: 16px; background: var(--surface); border: 1px solid var(--border); margin: 18px 0 30px; }
.status-item { padding: 12px 16px; min-width: 0; }
.status-item + .status-item { border-left: 1px solid var(--border); }
.status-k { font-size: 13px; color: var(--muted); }
.status-v { display: flex; align-items: center; gap: 7px; font-weight: 600; font-variant-numeric: tabular-nums; }
.is-good { color: var(--good); }
.is-ask { color: var(--ask); }
.is-warn { color: var(--warn); }
.is-idle { color: var(--muted); }

.feed { display: grid; gap: 12px; }
.shield-event { padding: 18px 20px; border-radius: 20px; background: var(--surface); border: 1px solid var(--border); box-shadow: var(--shadow); }
.shield-meta { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 2px 14px; font-size: 13px; color: var(--muted); }
.shield-summary { font-family: var(--round); font-size: 17px; font-weight: 600; margin: 3px 0 12px; }
.kept-label { font-size: 14px; color: var(--good); font-weight: 600; margin-bottom: 8px; }
.swap-list { display: flex; flex-wrap: wrap; gap: 8px 10px; list-style: none; margin: 0; padding: 0; }
.swap {
  display: inline-flex; flex-wrap: wrap; align-items: center; gap: 7px; max-width: 100%;
  padding: 5px 6px 5px 7px; border-radius: 12px; background: var(--surface-2); border: 1px solid var(--border);
}
.swap-original {
  background: var(--marker); color: var(--marker-ink); padding: 2px 8px; border-radius: 6px; font-weight: 600;
  overflow-wrap: anywhere; transition: filter .25s, opacity .25s;
}
.swap-original.blurred { filter: blur(5px); opacity: .8; user-select: none; }
.swap-arrow { color: var(--muted); }
.swap-placeholder { font-family: var(--mono); font-size: 13px; background: var(--tape); color: var(--tape-ink); padding: 3px 8px; border-radius: 6px; overflow-wrap: anywhere; }
.swap-placeholder.stripped { font-family: var(--sans); background: transparent; color: var(--warn); border: 1px dashed currentColor; padding: 2px 8px; }
.shield-foot { margin-top: 13px; font-size: 14px; color: var(--muted); }
.empty { padding: 28px 18px; border-radius: 20px; border: 1px dashed var(--border); color: var(--muted); text-align: center; }

.setting-list { display: grid; gap: 14px; }
.setting-card {
  display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.3fr); gap: 14px 32px; padding: 20px 22px;
  border-radius: 20px; background: var(--surface); border: 1px solid var(--border); box-shadow: var(--shadow);
}
.setting-card h3, .brain-block h3 { font-size: 18px; margin-bottom: 3px; }
.setting-desc { font-size: 15px; color: var(--muted); }
.badges { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }
.badge { display: inline-block; white-space: nowrap; padding: 3px 10px; border-radius: 999px; font-size: 13px; font-weight: 600; }
.b-device, .b-local { background: var(--good-soft); color: var(--good); }
.b-masked, .b-cloud { background: var(--info-soft); color: var(--info); }
.b-ask, .b-error { background: var(--ask-soft); color: var(--ask); }
.b-auto, .b-schema { background: var(--violet-soft); color: var(--violet); }
.b-warn, .b-blocked { background: var(--warn-soft); color: var(--warn); }
.b-off { background: var(--surface-2); color: var(--muted); }
.control + .control { margin-top: 18px; padding-top: 16px; border-top: 1px solid var(--border); }
.control-label { font-size: 14px; font-weight: 600; margin-bottom: 7px; }
.seg { display: grid; grid-auto-flow: column; grid-auto-columns: 1fr; gap: 4px; padding: 4px; border-radius: 14px; background: var(--surface-2); border: 1px solid var(--border); }
.seg button {
  min-height: 44px; padding: 7px 8px; border: 0; border-radius: 10px; background: transparent; color: var(--muted);
  font-size: 14px; font-weight: 600; line-height: 1.25; transition: background .2s, color .2s;
}
.seg button:hover:not(:disabled) { color: var(--text); }
.seg button[aria-pressed="true"] { background: var(--accent); color: var(--accent-ink); }
.seg button:disabled { opacity: .55; }
.control-hint { margin-top: 8px; font-size: 14px; color: var(--muted); min-height: 21px; }
.switch-row { display: flex; align-items: center; justify-content: space-between; gap: 16px; }
.switch-row .control-label { margin: 0; font-size: 15px; }
.switch { flex: none; position: relative; width: 54px; height: 32px; padding: 0; border: 0; border-radius: 999px; background: var(--muted); transition: background .2s; }
.switch::after { content: ""; position: absolute; top: 4px; left: 4px; width: 24px; height: 24px; border-radius: 50%; background: #fff; box-shadow: 0 1px 3px rgba(0,0,0,.3); transition: transform .2s ease; }
.switch[aria-checked="true"] { background: var(--accent); }
.switch[aria-checked="true"]::after { transform: translateX(22px); }
.switch:disabled { opacity: .45; }

.brain-block { padding: 20px 22px; border-radius: 20px; background: var(--surface); border: 1px solid var(--border); box-shadow: var(--shadow); }
.brain-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-top: 16px; }
.brain-card { display: flex; flex-direction: column; gap: 9px; text-align: left; padding: 16px; border-radius: 16px; background: var(--surface-2); border: 2px solid var(--border); transition: border-color .2s, background .2s; }
.brain-card:hover:not(:disabled) { border-color: var(--accent); }
.brain-card[aria-pressed="true"] { border-color: var(--accent); background: var(--accent-soft); }
.brain-title { font-family: var(--round); font-weight: 700; font-size: 16px; }
.brain-card dl { margin: 0; font-size: 14px; display: grid; gap: 7px; }
.brain-card dt { color: var(--muted); font-size: 13px; }
.brain-card dd { margin: 0; }
.zdr-panel { margin-top: 14px; padding: 16px; border-radius: 16px; background: var(--surface-2); display: grid; grid-template-columns: 1fr 1fr; gap: 16px 28px; align-items: end; }

.card { padding: 18px 20px; border-radius: 18px; background: var(--surface); border: 1px solid var(--border); min-width: 0; }
.card-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 4px 12px; margin-bottom: 12px; }
.card-title { font-size: 16px; }
.card-hint, .field-help { font-size: 13px; color: var(--muted); }
.grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; }
.grid-3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px; }
.grid-4 { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; }
#panel-ops .grid-2 { align-items: start; }
.big-num { font-family: var(--round); font-size: 28px; font-weight: 700; line-height: 1.2; font-variant-numeric: tabular-nums; }
.stat-pair { display: flex; justify-content: space-between; gap: 12px; padding: 7px 0; font-size: 14px; border-bottom: 1px solid var(--border); }
.stat-pair:last-child { border-bottom: 0; }
.stat-v { font-weight: 600; font-variant-numeric: tabular-nums; text-align: right; overflow-wrap: anywhere; }
.legend { display: flex; flex-wrap: wrap; gap: 6px 14px; font-size: 13px; color: var(--muted); margin-bottom: 8px; }
.legend span { display: inline-flex; align-items: center; gap: 6px; }
.swatch { width: 11px; height: 11px; border-radius: 3px; display: inline-block; }
.c-local { background: var(--good); fill: var(--good); }
.c-schema { background: var(--violet); fill: var(--violet); }
.c-cloud { background: var(--info); fill: var(--info); }
.c-blocked { background: var(--warn); fill: var(--warn); }
.c-error { background: var(--ask); fill: var(--ask); }
.c-track { fill: var(--surface-2); }
.chart { width: 100%; height: auto; display: block; }
.chart text { fill: var(--muted); font-size: 11px; font-family: var(--sans); }
.chart line { stroke: var(--border); }
.bar-row { display: grid; width: 100%; grid-template-columns: 140px 1fr 44px; align-items: center; gap: 10px; padding: 6px; border: 0; border-radius: 8px; background: transparent; text-align: left; font-size: 14px; }
.bar-row:hover, .bar-row[aria-pressed="true"] { background: var(--accent-soft); }
.bar-track { height: 9px; background: var(--surface-2); border-radius: 999px; overflow: hidden; }
.bar-fill { height: 100%; border-radius: 999px; }
.bar-num { text-align: right; font-variant-numeric: tabular-nums; font-weight: 600; }
.group-title { font-size: 13px; font-weight: 600; color: var(--muted); margin: 12px 0 5px; }
.group-title:first-child { margin-top: 0; }
.toolbar { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 10px; margin-bottom: 12px; }
.filters { display: flex; flex-wrap: wrap; gap: 6px; }
.chip { min-height: 34px; padding: 5px 12px; border-radius: 999px; font-size: 13px; font-weight: 600; background: var(--surface-2); border: 1px solid var(--border); color: var(--muted); }
.chip:hover { color: var(--text); }
.chip.active { background: var(--accent-soft); color: var(--accent); border-color: transparent; }
.table-wrap { overflow-x: auto; }
table.log { width: 100%; border-collapse: collapse; font-size: 14px; }
table.log th { text-align: left; padding: 8px 10px; font-size: 13px; color: var(--muted); font-weight: 600; border-bottom: 1px solid var(--border); white-space: nowrap; }
table.log td { padding: 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
table.log td.nowrap { white-space: nowrap; }
.link-btn { border: 0; background: none; padding: 0; color: var(--accent); font-weight: 600; font-size: 14px; white-space: nowrap; text-align: left; }
.tags { display: flex; flex-wrap: wrap; gap: 4px; }
.etag { font-size: 12px; padding: 2px 8px; border-radius: 6px; background: var(--surface-2); white-space: nowrap; }
.etag.perm { background: var(--warn-soft); color: var(--warn); }
.etag.rev { background: var(--good-soft); color: var(--good); }
.etag.local-data { background: var(--violet-soft); color: var(--violet); }
.receipt { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px 18px; margin: 0; font-size: 13px; }
.receipt dt { color: var(--muted); }
.receipt dd { margin: 0; overflow-wrap: anywhere; }

.advanced { margin-top: 40px; border-radius: 20px; background: var(--surface); border: 1px solid var(--border); scroll-margin-top: 80px; }
.advanced > summary { padding: 18px 22px; cursor: pointer; font-family: var(--round); font-weight: 700; font-size: 17px; border-radius: 20px; }
.advanced > summary span { display: block; font-family: var(--sans); font-weight: 400; font-size: 14px; color: var(--muted); }
#advanced-root { padding: 0 22px 22px; }
.adv-section { border-top: 1px solid var(--border); }
.adv-section > summary { padding: 14px 2px; cursor: pointer; font-weight: 600; }
.adv-body { padding: 2px 0 20px; }
.field-row { margin-bottom: 16px; }
.field-label { display: flex; justify-content: space-between; gap: 10px; font-size: 14px; font-weight: 600; margin-bottom: 5px; }
.text-input, .select-input, .textarea-input { width: 100%; min-height: 42px; padding: 8px 12px; border-radius: 10px; background: var(--surface-2); border: 1px solid var(--border); font-size: 15px; }
.textarea-input { min-height: 100px; resize: vertical; font-size: 14px; line-height: 1.5; }
.inline-form { display: flex; flex-wrap: wrap; gap: 8px; }
.inline-form .text-input, .inline-form .select-input { flex: 1 1 220px; width: auto; }
.range-input { width: 100%; accent-color: var(--accent); }
.check-row { display: flex; align-items: flex-start; gap: 10px; padding: 8px 0; font-size: 15px; cursor: pointer; }
.check-row input { width: 18px; height: 18px; margin: 2px 0 0; accent-color: var(--accent); flex: none; }
.policy-row { display: grid; grid-template-columns: 1fr minmax(0, 300px); align-items: center; gap: 12px; padding: 7px 0; font-size: 15px; }
.policy-row .badge { justify-self: start; }
.policy-row .seg button { min-height: 36px; font-size: 13px; }
.word-chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }
.word-chip { display: inline-flex; align-items: center; gap: 4px; padding: 3px 5px 3px 12px; border-radius: 999px; background: var(--marker); color: var(--marker-ink); font-size: 14px; }
.word-chip button { border: 0; background: none; font-size: 17px; line-height: 1; padding: 4px 6px; }
.strict-list { display: grid; gap: 12px; margin-bottom: 14px; }
.strict-row {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px 12px;
  padding: 10px 12px; border-radius: 12px; background: var(--surface-2); border: 1px solid var(--border);
}
.strict-row-info { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; min-width: 0; }
.strict-path { font-family: var(--mono); font-size: 13px; overflow-wrap: anywhere; }
a.btn { display: inline-flex; align-items: center; color: var(--text); text-decoration: none; }
[aria-disabled="true"] { opacity: .5; cursor: progress; }
.btn-warn { min-height: 40px; padding: 8px 15px; border-radius: 12px; font-size: 14px; font-weight: 600; border: 1px solid currentColor; background: transparent; color: var(--warn); }
.btn-warn:hover { background: var(--warn-soft); }
.tab-count { display: inline-block; min-width: 22px; margin-left: 5px; padding: 0 6px; border-radius: 999px; background: var(--ask-soft); color: var(--ask); font-family: var(--sans); font-size: 13px; line-height: 22px; }
.jump-nav { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 26px; }
.jump-nav a { display: inline-flex; align-items: center; text-decoration: none; }
.block + .block { margin-top: 38px; }
.block .setting-list { margin-top: 14px; }
.block h3[tabindex] { scroll-margin-top: 84px; }
.block .section-head h3 { font-size: 22px; }
.setting-card.wide { grid-template-columns: minmax(0, 1fr); gap: 16px; }
.pending-card { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px 20px; margin: -12px 0 30px; padding: 14px 18px; border-radius: 16px; background: var(--surface); border: 1px solid var(--border); }
.pending-card.waiting { background: var(--ask-soft); border-color: transparent; }
.pending-card.waiting strong { color: var(--ask); }
.pending-card.waiting p { color: var(--text); }
.row-card { display: grid; grid-template-columns: minmax(0, 1fr); gap: 12px; padding: 18px 20px; border-radius: 18px; background: var(--surface); border: 1px solid var(--border); box-shadow: var(--shadow); }
.row-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px 16px; }
.row-title { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 10px; min-width: 0; }
.row-title h4 { font-family: var(--round); font-size: 17px; overflow-wrap: anywhere; }
.facts { display: flex; flex-wrap: wrap; gap: 3px 20px; font-size: 14px; color: var(--muted); }
.facts strong { color: var(--text); font-variant-numeric: tabular-nums; }
.edit-files { display: grid; grid-template-columns: minmax(0, 1fr); margin: 0; padding: 0; list-style: none; border-top: 1px solid var(--border); }
.edit-files li { padding: 10px 0; border-bottom: 1px solid var(--border); }
.line-counts { font-family: var(--mono); font-size: 13px; white-space: nowrap; }
.line-counts .plus { color: var(--good); }
.line-counts .minus { color: var(--warn); }
.conflict-note { margin-top: 5px; font-size: 14px; color: var(--warn); }
.diff-toggle > summary { display: inline-block; margin-top: 4px; padding: 5px 0; cursor: pointer; color: var(--accent); font-size: 14px; font-weight: 600; }
.diff-box { max-height: 380px; overflow: auto; border: 1px solid var(--border); border-radius: 10px; background: var(--surface-2); font-family: var(--mono); font-size: 13px; line-height: 1.55; }
.diff-lines { display: inline-block; min-width: 100%; padding: 8px 0; }
.diff-lines span { display: block; min-height: 1.55em; padding: 0 12px; white-space: pre; }
.diff-lines .add { background: var(--good-soft); color: var(--good); }
.diff-lines .del { background: var(--warn-soft); color: var(--warn); }
.diff-lines .hunk { color: var(--info); }
.result-box { display: grid; grid-template-columns: minmax(0, 1fr); gap: 9px; padding: 14px 16px; border-radius: 14px; background: var(--surface-2); border: 1px solid var(--warn); font-size: 14px; overflow-wrap: anywhere; }
.result-box ul { display: grid; gap: 8px; margin: 0; padding: 0; list-style: none; }
.result-box h5 { margin: 0; font-size: 15px; color: var(--warn); }
.inline-note { font-size: 14px; color: var(--muted); overflow-wrap: anywhere; }
.inline-note.bad { color: var(--warn); }
.stale-bar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px 16px; padding: 12px 16px; border-radius: 14px; background: var(--ask-soft); color: var(--ask); font-size: 14px; }
.strict-group { display: grid; grid-template-columns: minmax(0, 1fr); gap: 6px; }
.strict-group-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 6px 14px; padding: 6px 12px 6px 4px; }
.strict-group-head .link-btn { font-size: 16px; min-height: 36px; }
.strict-group-head .link-btn span { color: var(--muted); font-size: 13px; font-weight: 400; }
.seg.seg-s { flex: none; grid-auto-flow: column; padding: 3px; border-radius: 12px; }
.seg.seg-s button { min-height: 36px; padding: 4px 11px; font-size: 13px; text-align: center; white-space: nowrap; }
.strict-group-head .seg { background: transparent; }
button.strict-path { padding: 6px 0; border: 0; background: none; color: var(--accent); text-align: left; text-decoration: underline; text-underline-offset: 3px; }
.mask-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 2px 36px; }
.mask-grid .policy-row { grid-template-columns: minmax(0, 1fr) minmax(0, 250px); }
.locked-line { padding-top: 12px; border-top: 1px solid var(--border); font-size: 14px; color: var(--muted); }
dialog.note-modal { width: min(660px, calc(100vw - 24px)); max-height: min(82vh, 760px); padding: 0; border: 1px solid var(--border); border-radius: 18px; background: var(--surface); color: var(--text); box-shadow: 0 18px 60px rgba(0,0,0,.32); overflow: hidden; }
dialog.note-modal[open] { display: flex; flex-direction: column; }
dialog.note-modal::backdrop { background: rgba(10, 18, 18, .55); }
.note-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 14px; padding: 16px 18px 12px; border-bottom: 1px solid var(--border); }
.note-head h2 { font-family: var(--mono); font-size: 15px; letter-spacing: 0; overflow-wrap: anywhere; }
.note-body { flex: 1 1 auto; overflow-y: auto; padding: 16px 18px 22px; font-size: 15px; overflow-wrap: anywhere; }
.note-body div { min-height: 1.5em; white-space: pre-wrap; }
.note-body .n-head { margin-top: 6px; font-family: var(--round); font-size: 18px; font-weight: 700; }
.note-body .n-item { padding-left: 1.2em; text-indent: -.9em; }
.note-body .n-code { font-family: var(--mono); font-size: 13px; color: var(--muted); }
.save-bar { position: sticky; bottom: 0; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; padding: 14px 0 4px; background: var(--surface); border-top: 1px solid var(--border); }
.pre-box { background: var(--surface-2); border-radius: 10px; padding: 12px; font-family: var(--mono); font-size: 13px; white-space: pre-wrap; overflow-wrap: anywhere; max-height: 260px; overflow-y: auto; }
.rec-card { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px; padding: 14px 0; border-bottom: 1px solid var(--border); }
.rec-card:last-child { border-bottom: 0; }
.rec-body { flex: 1 1 340px; }
.rec-body h4 { font-size: 15px; margin: 6px 0 2px; }

footer.foot { margin-top: 26px; color: var(--muted); font-size: 13px; display: flex; flex-wrap: wrap; justify-content: space-between; gap: 6px 20px; }

@media (max-width: 860px) {
  .setting-card { grid-template-columns: 1fr; }
  .preset-grid, .brain-grid, .grid-2, .grid-3, .zdr-panel, .mask-grid { grid-template-columns: minmax(0, 1fr); }
  .grid-4, .status-strip { grid-template-columns: 1fr 1fr; }
  .status-item:nth-child(3) { border-left: 0; }
  .status-item:nth-child(n+3) { border-top: 1px solid var(--border); }
}
@media (max-width: 560px) {
  .wrap { padding: 14px 16px 48px; }
  .panel-head h2 { font-size: 23px; }
  .tab-btn { position: relative; font-size: 14px; padding: 6px 2px; }
  .tab-count { position: absolute; top: 0; right: 2px; min-width: 18px; padding: 0 5px; font-size: 12px; line-height: 18px; }
  .setting-card, .brain-block, .shield-event { padding: 16px; }
  .setting-card .seg { grid-auto-flow: row; }
  .setting-card .seg button { text-align: left; padding: 9px 12px; }
  .status-item { padding: 10px 12px; }
  .status-v { font-size: 15px; }
  .policy-row, .mask-grid .policy-row { grid-template-columns: minmax(0, 1fr); gap: 4px; }
  .setting-card .seg.seg-s { grid-auto-flow: column; }
  .setting-card .seg.seg-s button { padding: 4px 9px; text-align: center; }
  .row-card { padding: 16px; }
  .strict-row .seg { width: 100%; }
  .bar-row { grid-template-columns: 104px 1fr 40px; }
  #advanced-root { padding: 0 16px 16px; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { animation: none !important; transition: none !important; }
}
"""

_DASHBOARD_JS = r"""
(function () {
  "use strict";

  var dataEl = document.getElementById("dashboard-data");
  var state = JSON.parse(dataEl ? dataEl.textContent : "{}");
  var ctrl = state.control_state || {};
  if (!ctrl.settings) ctrl.settings = {};
  var controlApiBase = state.control_api_base || "";
  var controlToken = state.control_token || "";
  var liveWritable = Boolean(controlApiBase && controlToken);
  var usesApiBase = controlApiBase === "/api";
  var STATE_URL = controlApiBase + (usesApiBase ? "/dashboard" : "/state");
  var SETTINGS_URL = controlApiBase + (usesApiBase ? "/settings" : "/config");

  var draft = clone(ctrl.settings);
  var dirty = {};
  var syncers = [];
  var openSections = {};
  var missingRoutes = {};
  var saveQueue = Promise.resolve();
  var pendingSaves = 0;
  var showAllEvents = false;
  var blurred = readPref("privacy-shield-blur") === "1";
  var filterVerdict = "all";
  var filterEntity = "";
  var filterSearch = "";
  var expandedTrace = "";
  var lastSimResult = null;
  var lastAbResult = ctrl.initial_ab_preview || null;
  var simText = "Please check invoice INV-4821 for Claire Vermeulen (claire@northstar.example) totaling EUR 14,500 due 2026-11-30 to IBAN DE89370400440532013000. Draft a polite payment reminder.";
  var simPreset = "";
  var abChoice = "strict";

  var SIM_SAMPLES = {
    "Health note": "Patient Elena Lindqvist (elena.lindqvist@clinic.example, BSN 111222333) had HbA1c 6.8% and glucose 7.4 mmol/L on 2026-09-14 while taking Insulin 8 units daily. What questions should she ask Dr. Henrik Visser?",
    "Invoice": simText,
    "Password in a file": "Staging script /opt/deploy/secrets/prod.env accidentally logged API key sk-proj-syntheticDemoKey1234567890abcdef and notified ops@beacon.example. Write a secret rotation checklist."
  };

  var VERDICT_META = {
    blocked: { label: "Stopped", cls: "b-blocked" },
    kept_local: { label: "Stayed here", cls: "b-local" },
    schema_sql: { label: "Table layout only", cls: "b-schema" },
    airlock_cloud: { label: "Sent masked", cls: "b-cloud" },
    error: { label: "Error", cls: "b-error" }
  };

  var LABEL_WORDS = {
    PERSON: "Names", EMAIL: "Email addresses", PHONE: "Phone numbers", ORG: "Companies", LOC: "Places",
    DATE: "Dates", AMOUNT: "Amounts", SECRET: "Passwords and keys", IBAN: "Bank accounts",
    NATIONAL_ID: "ID numbers", CARD: "Card numbers", LOCAL_PATH: "File locations",
    CUSTOM_REDACTED: "Your own words", AUTH: "Sign-in tokens"
  };

  var BADGES = {
    device: { text: "Stays on device", cls: "b-device" },
    masked: { text: "Masked before cloud", cls: "b-masked" },
    ask: { text: "Needs your approval", cls: "b-ask" },
    auto: { text: "Auto", cls: "b-auto" },
    off: { text: "Off", cls: "b-off" },
    rawImage: { text: "May send the original image", cls: "b-warn" },
    namesSent: { text: "Names may be sent", cls: "b-warn" },
    upload: { text: "Uploads without asking", cls: "b-warn" },
    missing: { text: "Not available yet", cls: "b-off" },
    driver: { text: "Optional driver", cls: "b-off" },
    sync: { text: "Sync needed", cls: "b-ask" }
  };

  // Lockdown is enforced by the gateway, so these controls cannot change while it is on.
  var LOCKED_IN_LOCKDOWN = [
    "web_search_policy_mode", "image_policy_mode", "comms_personal_mode", "browser_interaction_mode",
    "desktop_control_mode", "sandbox_git_mode", "sandbox_harness_mode", "strict_file_policy"
  ];

  // Each option lists the value the gateway validates first, then accepted spellings
  // from other gateway versions. `gated` options appear only when the gateway reports them.
  var CONNECTOR_CARDS = [
    {
      title: "Personal Chats", desc: "Lets your AI look things up in WhatsApp and Telegram.",
      controls: [{ key: "comms_personal_mode", label: "When may AI read personal chats?", options: [
        { values: ["off"], label: "Never", hint: "Personal chats are never opened.", badges: ["off"] },
        { values: ["on_demand"], label: "Only when I ask", hint: "Recommended. Opened only for your question, and masked first.", badges: ["masked"] },
        { values: ["ask_first"], label: "Ask me first", hint: "You approve each look before it happens.", badges: ["ask", "masked"] }
      ] }]
    },
    {
      title: "Web Search", desc: "Lets your AI look up public facts on the internet.",
      controls: [{ key: "web_search_policy_mode", label: "How should web search work?", options: [
        { values: ["off"], label: "Off", hint: "Your AI never searches the web.", badges: ["off"] },
        { values: ["auto_minimize"], label: "Search privately", hint: "Private details are removed from the search words first.", badges: ["masked", "auto"] },
        { values: ["confirm_first", "always_ask"], label: "Ask me first", hint: "Asks before a search that draws on your private information.", badges: ["ask", "masked"] }
      ] }]
    },
    {
      title: "Private Web Browser", desc: "Lets your AI open websites for you, for example to compare or fill in a form.",
      controls: [{ key: "browser_interaction_mode", label: "What may it do on websites?", options: [
        { values: ["off"], label: "Off", hint: "Your AI cannot open websites.", badges: ["off"] },
        { values: ["read_only"], label: "Read pages only", hint: "It can look, but never clicks or types.", badges: ["masked", "auto"] },
        { values: ["interactive_confirm"], label: "Click & fill, ask first", hint: "It asks you before sending or paying.", badges: ["ask"] },
        { values: ["interactive_auto"], label: "Auto click & fill", hint: "It works on its own, and still asks before payments and sends.", badges: ["auto", "ask"] }
      ] }]
    },
    {
      title: "Desktop Control", tag: "driver", desc: "Lets your AI see and use the apps on this computer. It works only after you add a desktop driver to your setup.",
      controls: [{ key: "desktop_control_mode", label: "What may it do in your apps?", options: [
        { values: ["off"], label: "Off", hint: "Your AI cannot see or use your apps.", badges: ["off"] },
        { values: ["inspect"], label: "View screens only", hint: "It can read what is on screen, but never clicks or types.", badges: ["masked"] },
        { values: ["interactive_confirm"], label: "Click & type with approval", hint: "You approve before it acts.", badges: ["ask"] }
      ] }]
    },
    {
      title: "Images & Screenshots", desc: "Decides what happens when you share a photo or screenshot.",
      controls: [
        { key: "image_policy_mode", label: "Where are images read?", options: [
          { values: ["strict", "local_only"], label: "On this computer only", hint: "The picture itself never leaves this computer.", badges: ["device"] },
          { values: ["balanced"], label: "Here first, then ask", hint: "Read on this computer. Asks you before the original picture is sent.", badges: ["device", "ask"] },
          { values: ["redact_before_cloud"], label: "Hide details, then send", hint: "Private details are covered before the picture is sent.", badges: ["masked"], gated: true },
          { values: ["permissive"], label: "Send if needed", hint: "If this computer cannot read it, the original picture is sent without asking.", badges: ["rawImage"] }
        ] },
        { key: "enable_ocr_fallback", type: "switch", label: "Backup text reader", on: "Reads text in images on this computer when the image model is off.", off: "Images are skipped when the image model is off." }
      ]
    }
  ];

  var REVIEW_CARDS = [
    {
      title: "Local Review Agent", desc: "Local Reconciler Review: a model on this device can check AI edits before they reach your real files. It sends 0 bytes to the cloud.",
      controls: [{ key: "reconciler_review_mode", label: "When should it check edits?", options: [
        { values: ["auto"], label: "Auto", hint: "Recommended. Checks edits that are risky, large or in conflict.", badges: ["device", "auto"] },
        { values: ["always"], label: "Always", hint: "Checks every edit before it is applied.", badges: ["device"] },
        { values: ["off"], label: "Off", hint: "No local check. Conflict, secret and STRICT protection stay on.", badges: ["off"] }
      ] }]
    }
  ];

  var FOLDER_CARDS = [
    {
      title: "Local Projects Access", desc: "Gives your AI a masked copy of your project folders, never the originals.",
      controls: [
        { key: "mirror_auto_onboard_projects", type: "switch", label: "Set up new projects automatically",
          on: "A masked copy is made for any project folder you ask about.",
          off: "You add each project folder yourself.", badgesOn: ["masked", "auto"], badgesOff: ["masked"] },
        { key: "mirror_exclude_strict", type: "switch", label: "Keep top-secret files hidden",
          on: "Your strictest files are left out completely.",
          off: "Your strictest files are included, with private details masked." }
      ]
    },
    {
      title: "Sensitive / Health Files", desc: "Decides what happens when a question matches a private, health, diary, or tax note.",
      controls: [{ key: "strict_file_policy", label: "When a question matches a STRICT file", options: [
        { values: ["auto_local"], label: "Answer locally on this Mac (Recommended)", hint: "Zero bytes leave this Mac. Matching strict notes are answered 100% on-device.", badges: ["device"] },
        { values: ["block_and_notify"], label: "Hide & tell me", hint: "Stops immediately and tells you which files are strict so you can allowlist specific ones.", badges: ["device", "ask"] },
        { values: ["route_zdr"], label: "Route STRICT to ZDR API", hint: "Explicit opt-in: sends matching STRICT files to your configured Zero-Data-Retention API when enabled; fails closed if ZDR is off.", badges: ["namesSent"] },
        { values: ["ask_case_by_case"], label: "Ask case by case", hint: "Explicit opt-in: pauses and asks you to approve one matched STRICT file at a time before any cloud or ZDR send.", badges: ["ask", "masked"] },
        { values: ["allow_masked"], label: "Mask & allow cloud", hint: "Personal names, emails, and IDs are masked before cloud; secrets and keys always stay blocked.", badges: ["masked"] }
      ] }]
    }
  ];

  var SANDBOX_CARDS = [
    {
      title: "Agent Engine", desc: "Native is much faster with live streaming and caching on masked files; Portable inspects every single message on the wire.",
      controls: [{ key: "sandbox_harness_mode", label: "How your sandbox agent runs", options: [
        { values: ["portable"], label: "Portable Loop", hint: "Inspects every single message on the wire with zero extra dependencies.", badges: ["masked"] },
        { values: ["native_antigravity"], label: "Native Antigravity (Fast)", hint: "Much faster with live streaming, caching, and 30+ tool turns on masked files.", badges: ["masked", "auto"] },
        { values: ["auto"], label: "Auto (Recommended)", hint: "Uses Native Antigravity when available on Gemini models, and falls back to Portable Loop.", badges: ["masked", "auto"] }
      ] }]
    },
    {
      title: "Spreadsheets & Data", desc: "Lets your AI answer questions about your tables.",
      controls: [{ key: "sandbox_prefer_deterministic_tables", type: "switch", label: "Calculate on this computer",
        on: "Totals and filters run here, so your raw rows never leave this computer.",
        off: "Your AI may read masked rows to answer.", badgesOn: ["device"], badgesOff: ["masked"] }]
    },
    {
      title: "Time Limit", desc: "Stops long exploration early so your AI always finishes with a clean answer instead of timing out.",
      controls: [{ key: "sandbox_max_wall_seconds", unit: "s", label: "Maximum time per sandbox task", options: [
        { values: [120], label: "Fast (120s)", hint: "Wraps up quickly for short checks and quick edits.", badges: ["auto"] },
        { values: [300], label: "Standard (300s)", hint: "Room for multi-file tasks and medium investigations.", badges: ["auto"] },
        { values: [900], label: "Generous (900s · Recommended)", hint: "Up to 15 minutes for deep multi-repo investigations and long tasks.", badges: ["auto"] }
      ] }]
    },
    {
      title: "Sandbox Freedom & File Edits", desc: "The sandbox is a sealed, offline work area for your AI.",
      controls: [
        { key: "sandbox_edit_approval", label: "When AI wants to change a file", legacy: "sandbox_allow_edits", options: [
          { values: ["ask"], label: "Review first", hint: "You see every change before it is applied.", badges: ["ask"], also: { sandbox_allow_edits: true } },
          { values: ["auto_apply"], label: "Apply automatically", hint: "Safe edits are applied to your files without asking.", badges: ["auto"], also: { sandbox_allow_edits: true } },
          { values: ["read_only"], label: "View only", hint: "Your AI can read, but never change a file.", badges: ["off"], also: { sandbox_allow_edits: false } }
        ] },
        { key: "sandbox_allow_exec", type: "switch", label: "Let AI run code and tests",
          on: "Scripts run inside the offline sandbox only.", off: "Your AI cannot run any code." }
      ]
    },
    {
      title: "Git & Safe Actions", desc: "Decides which finishing steps your AI may take by itself.",
      controls: [
        { key: "sandbox_git_mode", label: "Saving versions with git", options: [
          { values: ["off"], label: "Off", hint: "Your AI never uses git.", badges: ["off"] },
          { values: ["ask"], label: "Ask first", hint: "You approve every commit.", badges: ["ask"] },
          { values: ["auto_commit"], label: "Commit automatically", hint: "Versions are saved on this computer. Uploading still needs you.", badges: ["auto"] },
          { values: ["auto_commit_and_push"], label: "Commit & push", hint: "Versions are also uploaded to your git server without asking.", badges: ["upload"] }
        ] },
        { key: "sandbox_action_approval", label: "Actions, such as adding a task", options: [
          { values: ["auto_safe"], label: "Run safe ones", hint: "Safe actions run by themselves. Risky ones still ask.", badges: ["auto"] },
          { values: ["ask_always"], label: "Ask every time", hint: "You approve every action.", badges: ["ask"] },
          { values: ["off"], label: "Off", hint: "Your AI cannot take actions.", badges: ["off"] }
        ] }
      ]
    },
    {
      title: "Project Rules & Style", desc: "Helps your AI write and code the way you do.",
      controls: [{ key: "sandbox_inherit_workspace_rules", type: "switch", label: "Share my project conventions",
        on: "Your project rules are shared after private details are removed.",
        off: "Your AI does not see your project rules.", badgesOn: ["masked"], badgesOff: ["off"] }]
    }
  ];

  var BRAINS = [
    { id: "local_only", alias: "local", title: "100% Local", sees: "Nothing. Everything runs on this computer.", good: "Personal, health and money questions.", cost: "Simpler answers. Web, personal chats and app control are off.", badges: ["device"],
      patch: { preferred_privacy_option: "local_only", posture: "lockdown", openweight_zdr_enabled: false } },
    { id: "openweight_zdr", title: "Private Zero-Retention Cloud", sees: "Your text without passwords and ID numbers. Names can still be in it.", good: "Quick writing and simple questions.", cost: "You trust the provider's promise not to keep your data.", badges: ["namesSent"],
      patch: { preferred_privacy_option: "openweight_zdr", posture: "balanced", openweight_zdr_enabled: true } },
    { id: "masked_frontier", title: "Masked Frontier AI", sees: "Stand-ins such as [PERSON_1] instead of your private details.", good: "Difficult work: projects, code, long documents.", cost: "A little slower. Real names return on this computer.", badges: ["masked"],
      patch: { preferred_privacy_option: "masked_frontier", posture: "balanced", openweight_zdr_enabled: false } }
  ];

  // These match the presets that the gateway itself enforces.
  var PRESETS = [
    {
      id: "maximum_privacy", title: "Maximum Privacy", privacy: 3, help: 1,
      desc: "Keeps your work on this computer. Cloud AI, web search, personal chats and app control are off.",
      trade: "Trade-off: simpler answers, and your AI cannot change files.",
      patch: {
        posture: "lockdown", default_preset: "local", preferred_privacy_option: "local_only",
        require_confirmation_gate: true, openweight_zdr_enabled: false, sandbox_prefer_deterministic_tables: true,
        sandbox_allow_exec: false, sandbox_allow_edits: false, sandbox_allow_subagents: false, sandbox_edit_approval: "read_only",
        sandbox_git_mode: "off", sandbox_action_approval: "ask_always", sandbox_harness_mode: "portable", mirror_auto_onboard_projects: false,
        strict_file_policy: "block_and_notify", reconciler_review_mode: "always", comms_personal_mode: "off", browser_interaction_mode: "off", desktop_control_mode: "off",
        web_search_policy_mode: "off", image_policy_mode: "strict", browser_canvas_handoff_mode: "local_only"
      }
    },
    {
      id: "balanced", title: "Balanced (Recommended)", privacy: 2, help: 2,
      desc: "Smart cloud AI helps you, but it sees only stand-ins for names and private details.",
      trade: "Trade-off: you still approve changes to your files.",
      patch: {
        posture: "balanced", default_preset: "safe-frontier", preferred_privacy_option: "masked_frontier",
        require_confirmation_gate: true, openweight_zdr_enabled: false, sandbox_prefer_deterministic_tables: true,
        sandbox_allow_exec: true, sandbox_allow_edits: true, sandbox_allow_subagents: true, sandbox_edit_approval: "ask",
        sandbox_git_mode: "ask", sandbox_action_approval: "auto_safe", mirror_auto_onboard_projects: true,
        strict_file_policy: "auto_local", reconciler_review_mode: "auto", comms_personal_mode: "on_demand", browser_interaction_mode: "read_only", desktop_control_mode: "off",
        web_search_policy_mode: "auto_minimize", image_policy_mode: "balanced", browser_canvas_handoff_mode: "ask_cloud_handoff"
      }
    },
    {
      id: "full_assistant", title: "Full Assistant", privacy: 1, help: 3,
      desc: "Edits files, saves versions, and uses websites and apps for you. It asks before sending or paying.",
      trade: "Trade-off: cloud AI can see company names, places, dates and amounts. Names of people stay hidden.",
      patch: {
        posture: "fast", default_preset: "auto", preferred_privacy_option: "masked_frontier",
        require_confirmation_gate: false, openweight_zdr_enabled: false, sandbox_prefer_deterministic_tables: true,
        sandbox_allow_exec: true, sandbox_allow_edits: true, sandbox_allow_subagents: true, sandbox_edit_approval: "auto_apply",
        sandbox_git_mode: "auto_commit", sandbox_action_approval: "auto_safe", mirror_auto_onboard_projects: true,
        strict_file_policy: "auto_local", reconciler_review_mode: "auto", comms_personal_mode: "on_demand", browser_interaction_mode: "interactive_confirm", desktop_control_mode: "interactive_confirm",
        web_search_policy_mode: "auto_minimize", image_policy_mode: "balanced", browser_canvas_handoff_mode: "ask_cloud_handoff"
      }
    }
  ];

  // ---- Small helpers ----

  function clone(v) { return JSON.parse(JSON.stringify(v || {})); }
  function byId(id) { return document.getElementById(id); }
  function has(obj, key) { return Object.prototype.hasOwnProperty.call(obj || {}, key); }

  function readPref(key) {
    try { return window.localStorage.getItem(key); } catch (e) { return null; }
  }
  function writePref(key, val) {
    try { window.localStorage.setItem(key, val); } catch (e) { /* storage is optional */ }
  }

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      var v = attrs[k];
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else if (k === "value") node.value = v;
      else if (k === "checked" || k === "disabled" || k === "hidden" || k === "open") node[k] = Boolean(v);
      else if (k.indexOf("on") === 0 && typeof v === "function") node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v);
    });
    [].concat(children === undefined ? [] : children).forEach(function (c) {
      if (c === null || c === undefined) return;
      node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    });
    return node;
  }

  // Leaves the page alone when nothing changed, so a refresh never steals focus.
  function fill(node, children, always) {
    var next = document.createElement("div");
    [].concat(children).forEach(function (c) { if (c) next.appendChild(c); });
    if (!always && next.innerHTML === node.innerHTML) return;
    node.textContent = "";
    while (next.firstChild) node.appendChild(next.firstChild);
  }

  function fmtBytes(b) {
    var n = Number(b || 0);
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
    return (n / 1048576).toFixed(2) + " MB";
  }
  function fmtNum(n) { return Number(n || 0).toLocaleString(); }
  function plural(n, one, many) { return fmtNum(n) + " " + (n === 1 ? one : many); }
  function fmtTime(iso) { return iso ? String(iso).replace("T", " ").slice(0, 16) : "-"; }
  function friendlyTime(iso) {
    var d = new Date(iso);
    if (!iso || isNaN(d.getTime())) return "";
    return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
  }
  function words(label) { return LABEL_WORDS[label] || String(label || "").replace(/_/g, " ").toLowerCase(); }
  function badge(id) { return el("span", { class: "badge " + BADGES[id].cls, text: BADGES[id].text }); }

  // ---- Feedback, network and saving ----

  function showToast(msg, isError, undo) {
    var box = byId("control-toast");
    fill(box, [el("span", { text: msg }), undo ? el("button", { type: "button", text: "Undo", onclick: undo }) : null]);
    box.className = "show" + (isError ? " err" : "");
    clearTimeout(box._t);
    box._t = setTimeout(function () { box.className = isError ? "err" : ""; }, isError ? 8000 : 4500);
  }
  function showError(err) { showToast(err.message, true); }

  // `guarded` adds the control token to a read, for lists that hold local paths and file text.
  function request(url, body, guarded) {
    var opts = { credentials: "same-origin" };
    if (guarded) opts.headers = { "X-Privacy-Control-Token": controlToken };
    if (body !== undefined) {
      if (!liveWritable) {
        return Promise.reject(new Error("This page is a preview. Open the dashboard on your own gateway to do this."));
      }
      opts.method = "POST";
      opts.headers = { "Content-Type": "application/json", "X-Privacy-Control-Token": controlToken };
      opts.body = JSON.stringify(body);
    }
    return fetch(url, opts).then(function (resp) {
      return resp.json().catch(function () { return {}; }).then(function (data) {
        if (resp.ok) return data;
        var err = new Error((data && data.error && data.error.message) || ("The gateway answered with error " + resp.status + "."));
        err.status = resp.status;
        err.data = data;
        throw err;
      });
    }, function () {
      throw new Error("Cannot reach your local gateway. Check that it is running.");
    });
  }

  // Tries each address in turn. Only "not found" moves on to the next one.
  function postFirst(urls, body) {
    var url = urls.filter(function (u, i) { return !missingRoutes[u] && urls.indexOf(u) === i; })[0];
    if (!url) {
      var none = new Error("Your gateway version does not support this yet.");
      none.status = 404;
      return Promise.reject(none);
    }
    return request(url, body).catch(function (err) {
      if (err.status !== 404) throw err;
      missingRoutes[url] = true;
      return postFirst(urls, body);
    });
  }

  function supports(key) { return has(ctrl.settings, key); }

  function sameValue(key, a, b) {
    if (a === b) return true;
    var pair = [a, b].sort().join("|");
    return (key === "web_search_policy_mode" && pair === "always_ask|confirm_first") ||
      (key === "image_policy_mode" && pair === "local_only|strict") ||
      (key === "preferred_privacy_option" && pair === "local|local_only");
  }

  function supportedPatch(patch) {
    var out = {};
    Object.keys(patch).forEach(function (k) { if (supports(k)) out[k] = patch[k]; });
    return out;
  }

  // Shows the change at once, saves it in order, and goes back if the gateway refuses it.
  function save(patch, opts) {
    opts = opts || {};
    if (!liveWritable) {
      // A real gateway forces these values in lockdown, so the preview does the same.
      Object.assign(ctrl.settings, patch.posture === "lockdown" ? supportedPatch(PRESETS[0].patch) : {}, clone(patch));
      resetDraft();
      renderAll();
      showToast("Preview only. This change is not saved.", false);
      return Promise.resolve();
    }
    var before = clone(ctrl.settings);
    Object.assign(ctrl.settings, clone(patch));
    syncControls();
    pendingSaves += 1;
    var job = saveQueue.then(function () {
      return request(SETTINGS_URL, patch).catch(function (err) {
        if (err.status === 400 && opts.altPatch) return request(SETTINGS_URL, opts.altPatch);
        throw err;
      });
    }).then(function (data) {
      pendingSaves -= 1;
      // The newest choice wins over an older unsaved change to the same setting in Advanced.
      Object.keys(patch).forEach(function (k) { delete dirty[k]; });
      applyState(data);
      var kept = Object.keys(patch).filter(function (k) {
        return typeof patch[k] !== "object" && has(data.settings, k) && !sameValue(k, data.settings[k], patch[k]);
      });
      if (kept.length && !pendingSaves) showToast("Saved, but your gateway kept a stricter choice for one or more settings.", false, undoLast);
      else showToast(opts.message || "Saved", false, undoLast);
    }, function (err) {
      pendingSaves -= 1;
      ctrl.settings = before;
      syncControls();
      showToast("Not saved. " + err.message, true);
    });
    saveQueue = job;
    return job;
  }

  function undoLast() {
    request(controlApiBase + "/config/rollback", {}).then(function (data) {
      resetDraft();
      applyState(data);
      showToast("Change undone", false);
    }).catch(showError);
  }

  function resetDraft() {
    dirty = {};
    draft = clone(ctrl.settings);
  }

  function applyState(data, isPoll) {
    if (!data) return;
    if (data.settings && !pendingSaves) {
      ctrl.settings = data.settings;
      var fresh = clone(data.settings);
      Object.keys(dirty).forEach(function (k) { fresh[k] = draft[k]; });
      draft = fresh;
    }
    ["recommendations", "advisor", "history_count", "model_health", "shadow_ab_summary", "mirror_status", "strict_excluded_files", "capabilities"].forEach(function (k) {
      if (data[k] !== undefined && data[k] !== null) ctrl[k] = data[k];
    });
    if (data.analytics || data.dashboard) state.analytics = data.analytics || data.dashboard;
    if (Array.isArray(data.shield_events)) state.shield_events = data.shield_events;
    renderAll(isPoll);
  }

  // ---- Home ----

  function presetPatch(preset) {
    var base = (ctrl.posture_presets || {})[preset.patch.posture] || {};
    var patch = {};
    Object.keys(base).forEach(function (k) { if (k !== "title" && k !== "tagline") patch[k] = base[k]; });
    return supportedPatch(Object.assign(patch, preset.patch));
  }

  function presetMatches(preset) {
    var patch = presetPatch(preset);
    return Object.keys(patch).every(function (k) {
      var cur = ctrl.settings[k];
      if (k === "entity_policies") {
        return Object.keys(patch[k]).every(function (lbl) { return (cur || {})[lbl] === patch[k][lbl]; });
      }
      // "auto" and "safe-frontier" both mask first, so only local routing makes a difference here.
      if (k === "default_preset") return (cur === "local") === (patch[k] === "local");
      return sameValue(k, cur, patch[k]);
    });
  }

  function choosePreset(preset) {
    var message = preset.title + " is on";
    if (Object.keys(preset.patch).some(function (k) { return !supports(k); })) {
      message += ". Some parts need a newer gateway.";
    }
    if (!liveWritable) { save(presetPatch(preset)); return; }
    postFirst([controlApiBase + "/presets", "/api/presets"], { preset: preset.id }).then(function (data) {
      if (!data.settings) return refreshLive().then(function () { showToast(message, false, undoLast); });
      applyState(data);
      showToast(message, false, undoLast);
    }).catch(function (err) {
      if (err.status === 404) return save(presetPatch(preset), { message: message });
      showError(err);
    });
  }

  function buildPresets() {
    var root = byId("preset-root");
    PRESETS.forEach(function (p) {
      function meter(n) {
        return el("span", { class: "meter", role: "img", "aria-label": n + " out of 3" }, [1, 2, 3].map(function (i) {
          return el("i", { class: i <= n ? "on" : "" });
        }));
      }
      var stateEl = el("span", { class: "preset-state" });
      var btn = el("button", { type: "button", class: "preset-card", "data-preset": p.id, onclick: function () { choosePreset(p); } }, [
        el("span", { class: "preset-top" }, [el("span", { class: "preset-title", text: p.title }), stateEl]),
        el("span", { class: "preset-desc", text: p.desc }),
        el("span", { class: "preset-trade", text: p.trade }),
        el("span", { class: "meters" }, [el("span", { text: "Privacy" }), meter(p.privacy), el("span", { text: "Does for you" }), meter(p.help)])
      ]);
      root.appendChild(btn);
      syncers.push(function () {
        var on = presetMatches(p);
        btn.setAttribute("aria-pressed", String(on));
        stateEl.textContent = on ? "\u2713 On" : "";
      });
    });
    syncers.push(function () { byId("custom-mix").hidden = PRESETS.some(presetMatches); });
  }

  function activeBrain() {
    var id = ctrl.settings.posture === "lockdown" ? "local_only" : ctrl.settings.preferred_privacy_option;
    return BRAINS.filter(function (b) { return b.id === id || b.alias === id; })[0] || BRAINS[2];
  }

  var SERVICES = [
    { key: "local_chat", name: "Main local model", url: "local_chat_url", model: "local_chat_model" },
    { key: "local_embed", name: "Search helper", url: "local_embed_url", model: "local_embed_model" },
    { key: "local_rerank", name: "Result sorter", url: "local_rerank_url", model: "local_rerank_model" },
    { key: "local_vision", name: "Image reader", url: "local_vision_url", model: "local_vision_model" }
  ];

  function renderStatus() {
    var health = ctrl.model_health || {};
    var known = SERVICES.filter(function (s) { return health[s.key] && health[s.key].status !== "unconfigured"; });
    var online = known.filter(function (s) { return health[s.key].status === "online"; }).length;
    var a = state.analytics || {};
    var series = (a.daily_series || []).filter(function (d) { return d.day !== "unknown"; });
    var today = state.is_demo && series.length ? series[series.length - 1].day : new Date().toISOString().slice(0, 10);
    var hidden = series.reduce(function (n, d) { return d.day === today ? n + d.items_protected : n; }, 0);
    var leaks = (a.recent_events || []).filter(function (ev) { return !ev.leak_guard_passed && ev.bytes_outbound > 0; }).length;
    var stopped = ((a.kpis || {}).leak_guard_failures || 0) - leaks;

    function item(key, value, cls, title) {
      return el("div", { class: "status-item", title: title || "" }, [
        el("div", { class: "status-k", text: key }),
        el("div", { class: "status-v " + cls }, [el("span", { class: "dot" }), el("span", { text: value })])
      ]);
    }
    fill(byId("status-strip"), [
      item("Local models", known.length ? (online ? online + " of " + known.length + " online" : "Offline") : "Not checked yet",
        !known.length ? "is-idle" : (online === known.length ? "is-good" : (online ? "is-ask" : "is-warn"))),
      item("Hidden today", plural(hidden, "item", "items"), hidden ? "is-good" : "is-idle"),
      item("Leak check", leaks ? plural(leaks, "leak", "leaks") : "0 leaks", leaks ? "is-warn" : "is-good",
        stopped > 0 ? plural(stopped, "risky request was", "risky requests were") + " stopped before anything left." : "No recorded request left with a failed check."),
      item("AI Brain", activeBrain().title, "is-good")
    ]);
  }

  var PRODUCT_WORDS = { sandbox: "Notes, code & files", connector: "Messages, web & apps", ops: "Background work" };

  function renderSwap(item) {
    var stripped = item.action === "stripped";
    var hasOriginal = Boolean(item.original);
    var original = el("span", { class: "swap-original" + (blurred && hasOriginal ? " blurred" : "") });
    // When blurred, the real text is not in the page at all, so it cannot be copied or guessed from its length.
    original.textContent = hasOriginal ? (blurred ? "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022" : String(item.original)) : words(item.label);
    if (blurred && hasOriginal) original.setAttribute("aria-label", "Hidden value");
    return el("li", { class: "swap", title: words(item.label) }, [
      original,
      el("span", { class: "swap-arrow", "aria-label": "became", text: "\u2192" }),
      el("span", { class: "swap-placeholder" + (stripped ? " stripped" : ""), text: stripped ? "[Stripped]" : String(item.placeholder || "[Masked]") })
    ]);
  }

  function sentLine(bytes, model) {
    if (!Number(bytes)) return "Nothing left this computer.";
    return "Sent to " + (model || "the cloud model") + ": " + fmtBytes(bytes) + " of text without these details.";
  }

  function renderCountEvent(ev) {
    var items = [];
    [["permanently_removed", true], ["reversibly_masked", false]].forEach(function (pair) {
      Object.keys(ev[pair[0]] || {}).forEach(function (label) {
        items.push(el("li", { class: "swap" }, [
          el("span", { class: "swap-original", text: words(label) + ": " + fmtNum(ev[pair[0]][label]) }),
          el("span", { class: "swap-arrow", "aria-label": "became", text: "\u2192" }),
          el("span", { class: "swap-placeholder" + (pair[1] ? " stripped" : ""), text: pair[1] ? "[Stripped]" : "[" + label + "]" })
        ]));
      });
    });
    return shieldCard(ev.timestamp, String(ev.product || "").replace(/_/g, " "), ev.summary, items, sentLine(ev.bytes_outbound, ev.selected_model));
  }

  function shieldCard(ts, source, summary, items, foot) {
    return el("article", { class: "shield-event" }, [
      el("div", { class: "shield-meta" }, [el("span", { text: source }), el("time", { datetime: ts || "", text: friendlyTime(ts) })]),
      el("h3", { class: "shield-summary", text: summary || "Request checked" }),
      items.length ? el("div", { class: "kept-label", text: "Kept on your device (never sent to cloud):" }) : null,
      items.length ? el("ul", { class: "swap-list" }, items) : el("p", { class: "small muted", text: "No private details were found in this request." }),
      el("div", { class: "shield-foot", text: foot })
    ]);
  }

  function renderFeed() {
    var vivid = Array.isArray(state.shield_events);
    var events = vivid ? state.shield_events : ((state.analytics || {}).recent_events || []).filter(function (ev) { return ev.items_protected > 0; });
    var limit = showAllEvents ? events.length : 4;
    byId("feed-note").textContent = vivid
      ? "This list is kept only on this computer."
      : "This view has counts only, so it cannot show the real values.";
    byId("blur-btn").hidden = !vivid || !events.length;
    byId("clear-shield-btn").hidden = !vivid || !events.length;
    var nodes = events.slice(0, limit).map(function (ev) {
      if (!vivid) return renderCountEvent(ev);
      return shieldCard(ev.timestamp, PRODUCT_WORDS[ev.product] || String(ev.product || ""), ev.summary,
        (ev.hidden_items || []).map(renderSwap), sentLine(ev.bytes_outbound, ev.model));
    });
    if (!nodes.length) {
      nodes = [el("div", { class: "empty", text: "Nothing hidden yet. Ask your AI something that contains a name or an email address, and you will see here what stayed private." })];
    }
    if (events.length > 4) {
      nodes.push(el("button", {
        type: "button", class: "btn-quiet", text: showAllEvents ? "Show fewer" : "Show all " + events.length,
        onclick: function () { showAllEvents = !showAllEvents; renderFeed(); }
      }));
    }
    fill(byId("shield-feed"), nodes);
    var blurBtn = byId("blur-btn");
    blurBtn.setAttribute("aria-pressed", String(blurred));
    byId("blur-label").textContent = blurred ? "Show sensitive values" : "Blur sensitive values";
  }

  function clearShieldLog() {
    if (!liveWritable) {
      state.shield_events = [];
      renderFeed();
      showToast("Examples cleared. Reload the page to see them again.", false);
      return;
    }
    postFirst([controlApiBase + "/shield-events/clear", "/api/shield-events/clear"], {}).then(function () {
      state.shield_events = [];
      renderFeed();
      showToast("Local log cleared", false);
    }).catch(function (err) { showToast("Log not cleared. " + err.message, true); });
  }

  // ---- Connector and Sandbox cards ----

  function buildSettingCards(rootId, cards) {
    var root = byId(rootId);
    cards.forEach(function (card) {
      var badges = el("div", { class: "badges" });
      var readers = [];
      var controls = card.controls.map(function (c) {
        var built = c.type === "switch" ? buildSwitch(c) : buildSegment(c);
        readers.push(built.badges);
        return built.node;
      });
      root.appendChild(el("section", { class: "setting-card", "aria-label": card.title }, [
        el("div", null, [
          el("h3", null, [card.title, card.tag ? " " : null, card.tag ? badge(card.tag) : null]),
          el("p", { class: "setting-desc", text: card.desc }), badges
        ]),
        el("div", null, controls)
      ]));
      syncers.push(function () {
        var ids = [];
        readers.forEach(function (read) {
          read().forEach(function (id) { if (ids.indexOf(id) === -1) ids.push(id); });
        });
        fill(badges, ids.map(badge));
      });
    });
  }

  function lockReason(key) {
    if (!supports(key)) return "Your gateway version does not offer this yet.";
    if (ctrl.settings.posture === "lockdown" && LOCKED_IN_LOCKDOWN.indexOf(key) !== -1) {
      return "Locked while everything stays on this computer. Choose another preset on Home to change it.";
    }
    return "";
  }

  function buildSegment(c) {
    var hint = el("div", { class: "control-hint" });
    function legacyOnly() { return !supports(c.key) && c.legacy && supports(c.legacy); }
    function current() {
      var val = legacyOnly() ? (ctrl.settings[c.legacy] ? "ask" : "read_only") : ctrl.settings[c.key];
      return c.options.filter(function (o) { return o.values.indexOf(val) !== -1; })[0];
    }
    var buttons = c.options.map(function (o) {
      return el("button", {
        type: "button", "data-value": o.values[0], text: o.label,
        onclick: function () {
          if (current() === o) return;
          var patch = {}, alt = null;
          patch[c.key] = o.values[0];
          Object.assign(patch, o.also || {});
          if (o.values[1]) { alt = Object.assign({}, patch); alt[c.key] = o.values[1]; }
          save(supportedPatch(patch), { altPatch: alt });
        }
      });
    });
    syncers.push(function () {
      var cur = current();
      var reason = legacyOnly() ? "" : lockReason(c.key);
      buttons.forEach(function (b, i) {
        var o = c.options[i];
        var offered = (((ctrl.setting_choices || {})[c.key]) || []).indexOf(o.values[0]) !== -1;
        b.hidden = Boolean(o.gated) && cur !== o && !offered;
        b.disabled = Boolean(reason) || (legacyOnly() && o.values[0] === "auto_apply");
        b.setAttribute("aria-pressed", String(cur === o));
      });
      hint.textContent = reason || (cur ? cur.hint : (supports(c.key) && ctrl.settings[c.key] !== undefined ? "Custom setting: " + String(ctrl.settings[c.key]) + (c.unit || "") : ""));
    });
    return {
      node: el("div", { class: "control", "data-setting": c.key }, [
        el("div", { class: "control-label", text: c.label }),
        el("div", { class: "seg", role: "group", "aria-label": c.label }, buttons), hint
      ]),
      badges: function () { var cur = current(); return cur ? cur.badges : (supports(c.key) ? ["auto"] : ["missing"]); }
    };
  }

  function buildSwitch(c) {
    var hint = el("div", { class: "control-hint" });
    var btn = el("button", {
      type: "button", class: "switch", role: "switch", "aria-label": c.label,
      onclick: function () {
        var patch = {};
        patch[c.key] = !ctrl.settings[c.key];
        save(patch);
      }
    });
    syncers.push(function () {
      var on = ctrl.settings[c.key] === true;
      var reason = lockReason(c.key);
      btn.disabled = Boolean(reason);
      btn.setAttribute("aria-checked", String(on));
      hint.textContent = reason || (on ? c.on : c.off);
    });
    return {
      node: el("div", { class: "control", "data-setting": c.key }, [
        el("div", { class: "switch-row" }, [el("div", { class: "control-label", text: c.label }), btn]), hint
      ]),
      badges: function () {
        if (!supports(c.key)) return ["missing"];
        return (ctrl.settings[c.key] ? c.badgesOn : c.badgesOff) || [];
      }
    };
  }

  // ---- Live lists: masked folders and pending edits ----

  // The gateway gives these lists only to a page that is open on the same computer.
  var ON_THIS_COMPUTER = /^(localhost|127(\.\d{1,3}){3}|\[::1\])$/.test(window.location.hostname);
  var NO_LIST = { preview: 1, remote: 1, unsupported: 1 };

  function newList() {
    var first = "loading";
    if (!liveWritable) first = "preview";
    else if (usesApiBase && !ctrl.capabilities) first = "unsupported";
    else if (!ON_THIS_COMPUTER) first = "remote";
    return { state: first, items: [], error: "", busy: false, version: 0 };
  }
  var live = { mirrors: newList(), proposals: newList() };
  var editUi = Object.create(null);
  var folderUi = Object.create(null);

  function loadList(kind) {
    var list = live[kind];
    if (NO_LIST[list.state] || list.busy) return Promise.resolve();
    var version = list.version;
    list.busy = true;
    return request(controlApiBase + "/" + kind, undefined, true).then(function (data) {
      list.busy = false;
      // An apply, reject, sync or remove finished in the meantime, so this answer is old.
      if (version !== list.version) return loadList(kind);
      list.state = data.configured === false ? "off" : "ready";
      list.items = Array.isArray(data[kind]) ? data[kind] : [];
      list.error = "";
      renderLists();
    }, function (err) {
      list.busy = false;
      var code = ((err.data || {}).error || {}).code;
      if (err.status === 404) list.state = "unsupported";
      else if (code === "loopback_only") list.state = "remote";
      else {
        list.state = "error";
        list.error = err.status === 403 ? "Your gateway restarted. Reload this page to connect again." : err.message;
      }
      renderLists();
    });
  }
  function loadLists() { loadList("mirrors"); loadList("proposals"); }
  function reloadList(kind) { live[kind].version += 1; return loadList(kind); }
  function renderLists() { renderPending(); renderFolders(); syncStrictFiles(); }

  // Keeps the keyboard focus on the same control when its list is drawn again.
  function fillKeep(node, children) {
    var active = document.activeElement;
    var key = active && node.contains(active) ? active.getAttribute("data-k") : null;
    fill(node, children);
    if (!key || node.contains(document.activeElement)) return;
    var same = [].filter.call(node.querySelectorAll("[data-k]"), function (n) { return n.getAttribute("data-k") === key; })[0];
    if (same) same.focus({ preventScroll: true });
  }

  function emptyBox(text) { return el("div", { class: "empty", text: text }); }
  function listMessage(list, what) {
    return {
      preview: "Open the dashboard on your own gateway to see " + what + " here.",
      remote: "For your safety, " + what + " show only on the computer that runs your gateway.",
      unsupported: "Your gateway version does not show " + what + " yet.",
      off: "This gateway has no storage set for " + what + ".",
      loading: "Loading\u2026",
      error: list.error
    }[list.state] || "";
  }

  // ---- Pending edits ----

  var EDIT_WORDS = { added: "b-local", modified: "b-masked", deleted: "b-warn" };
  var CONFLICT_WORDS = {
    strict_excluded_file: "This file is STRICT. The sandbox can never change it.",
    real_file_modified_since_sync: "Your real file changed after the last sync.",
    real_file_deleted_since_sync: "Your real file was deleted after the last sync.",
    real_file_modified_since_staging: "Your real file changed after your AI made this edit.",
    real_file_deleted_since_staging: "Your real file was deleted after your AI made this edit.",
    real_file_created_since_staging: "A real file with this name was made after your AI made this edit.",
    real_file_already_exists: "A real file with this name already exists.",
    ambiguous_redacted_region_edited: "The edit touches a removed secret.",
    unresolved_placeholders: "A stand-in could not be changed back to the real value."
  };

  function editState(id) { return editUi[id] || (editUi[id] = { open: Object.create(null), busy: "", result: null }); }
  function findEdit(id) { return live.proposals.items.filter(function (p) { return p.proposal_id === id; })[0]; }

  function diffBox(file) {
    var text = String(file.unified_diff || "");
    if (!text) return el("p", { class: "inline-note", text: "No preview for this file." });
    var lines = el("div", { class: "diff-lines" });
    text.replace(/\n$/, "").split("\n").forEach(function (line) {
      var cls = /^(\+\+\+|---|@@)/.test(line) ? "hunk" : (line.charAt(0) === "+" ? "add" : (line.charAt(0) === "-" ? "del" : ""));
      lines.appendChild(el("span", { class: cls, text: line }));
    });
    return el("div", null, [
      el("div", { class: "diff-box", tabindex: "0", role: "region", "aria-label": "Changes in " + file.relpath }, lines),
      text.length >= 16384 ? el("p", { class: "inline-note", text: "Only the first 16 KB is shown." }) : null
    ]);
  }

  function editFile(id, file, index) {
    var ui = editState(id), key = String(index) + ":" + file.project_id + ":" + file.relpath;
    var executable = file.action !== "deleted" && (Number(file.file_mode) & 73) !== 0;
    var body = el("div", null, ui.open[key] ? diffBox(file) : null);
    var toggle = el("details", { class: "diff-toggle", open: Boolean(ui.open[key]), ontoggle: function () {
      if (Boolean(ui.open[key]) === toggle.open) return;
      ui.open[key] = toggle.open;
      var now = ((findEdit(id) || {}).files || [])[index] || file;
      fill(body, toggle.open ? diffBox(now) : null, true);
    } }, [el("summary", { "data-k": "diff:" + id + ":" + key, text: "Show changes" }), body]);
    return el("li", null, [
      el("div", { class: "row-head" }, [
        el("div", { class: "row-title" }, [
          el("span", { class: "badge " + (EDIT_WORDS[file.action] || "b-off"), text: String(file.action || "changed") }),
          el("span", { class: "strict-path", text: String(file.relpath || "") }),
          executable ? el("span", { class: "badge b-ask", title: "This file can run as a program.", text: "+x " + String(file.file_mode_octal || "0755") }) : null,
          file.has_conflict ? el("span", { class: "badge b-warn", text: "Conflict" }) : null
        ]),
        el("span", { class: "line-counts", "aria-label": plural(file.added_lines, "line", "lines") + " added, " + fmtNum(file.removed_lines) + " removed" }, [
          el("span", { class: "plus", text: "+" + fmtNum(file.added_lines) }), " / ", el("span", { class: "minus", text: "-" + fmtNum(file.removed_lines) })
        ])
      ]),
      file.has_conflict ? el("p", { class: "conflict-note", text: CONFLICT_WORDS[file.conflict_reason] || CONFLICT_WORDS[file.status] || String(file.conflict_reason || "This edit is in conflict with your real file.") }) : null,
      toggle
    ]);
  }

  function textList(value) { return Array.isArray(value) ? value.filter(function (v) { return typeof v === "string" && v; }) : []; }

  function plainWarning(text) {
    var code = Object.keys(CONFLICT_WORDS).filter(function (k) { return text.indexOf(k) !== -1; })[0];
    return code ? CONFLICT_WORDS[code] : text.replace(/;\s*pass force_\w+=True to override/i, "");
  }

  // Turns a refused apply into plain words. STRICT files can never be forced.
  function applyResult(err, forced) {
    var data = err.data || {}, review = data.review_result || {};
    var conflicts = textList(data.conflict_files), strict = textList(data.strict_blocked_files);
    var done = textList(data.applied_files).length + textList(data.deleted_files).length;
    var out = {
      title: "These edits were not applied", text: err.message, findings: [], conflicts: conflicts, strict: strict, notes: [],
      canForce: err.status === 409 && !forced && Boolean(data.blocked_by_review || conflicts.length)
    };
    if (data.blocked_by_review) {
      var blocked = review.verdict === "blockers" || review.verdict === "block";
      out.title = blocked ? "The local review found a problem" : "The local review did not finish";
      out.text = (review.summary ? String(review.summary) + " " : "") + "Your real files did not change.";
      out.findings = Array.isArray(review.findings) ? review.findings : [];
      if (review.error) out.notes.push(String(review.error));
    } else if (conflicts.length || strict.length) {
      out.title = done ? "Some edits were not applied" : out.title;
      out.text = done ? plural(done, "file was", "files were") + " updated. The files below did not change." : "Your real files did not change.";
      out.notes = textList(data.warnings).map(plainWarning).filter(function (n, i, all) { return all.indexOf(n) === i; }).slice(0, 5);
    }
    return out;
  }

  function resultBox(id, res) {
    return el("div", { class: "result-box", role: "alert" }, [
      el("h5", { text: res.title }), el("p", { text: res.text }),
      res.findings.length ? el("ul", null, res.findings.slice(0, 20).map(function (f) {
        return el("li", null, [
          el("span", { class: "badge " + (f.severity === "blocker" ? "b-warn" : "b-ask"), text: String(f.severity || "note") }), " ",
          el("span", { class: "strict-path", text: String(f.path || "") }),
          el("div", { text: String(f.summary || "") }),
          f.suggestion ? el("div", { class: "muted", text: String(f.suggestion) }) : null
        ]);
      })) : null,
      res.conflicts.length ? el("p", { text: "In conflict: " + res.conflicts.join(", ") }) : null,
      res.strict.length ? el("p", { text: "STRICT, never changed: " + res.strict.join(", ") }) : null,
      res.notes.length ? el("ul", { class: "muted" }, res.notes.map(function (n) { return el("li", { text: n }); })) : null,
      res.canForce ? el("div", { class: "row-head" }, [
        el("span", { class: "muted", text: "Force writes these edits despite review findings or file conflicts. Your own later changes can be lost." }),
        el("button", { type: "button", class: "btn-warn", "data-k": "force:" + id, "data-action": "force", text: "Force Apply Anyway", onclick: function () { decideEdit(id, "apply", true); } })
      ]) : null
    ]);
  }

  function decideEdit(id, action, force) {
    var ui = editState(id);
    if (ui.busy) return;
    ui.busy = action;
    ui.result = null;
    renderPending();
    request(controlApiBase + "/proposals/" + encodeURIComponent(id) + "/" + action, force ? { force: true } : {}).then(function (data) {
      ui.busy = "";
      if (action === "reject") {
        drop();
        showToast("Edits rejected. Your real files did not change.", false);
      } else {
        var n = textList(data.applied_files).length + textList(data.deleted_files).length;
        if (data.proposal_deleted) drop();
        else {
          ui.result = {
            title: "Some edits are still waiting", text: plural(n, "file was", "files were") + " updated.", findings: [], conflicts: [], strict: [],
            notes: textList(data.skipped_files).concat(textList(data.warnings)).slice(0, 5), canForce: false
          };
        }
        showToast("Applied to " + plural(n, "real file", "real files"), false);
        reloadList("mirrors");
      }
      reloadList("proposals");
    }, function (err) {
      ui.busy = "";
      if (err.status === 404) showToast(err.message, true);
      ui.result = action === "reject"
        ? { title: "These edits were not rejected", text: err.message, findings: [], conflicts: [], strict: [], notes: [], canForce: false }
        : applyResult(err, force);
      renderPending();
      reloadList("proposals");
      if (err.status === 409) reloadList("mirrors");
    });

    function drop() {
      live.proposals.items = live.proposals.items.filter(function (p) { return p.proposal_id !== id; });
      delete editUi[id];
      renderPending();
      if (!document.activeElement || document.activeElement === document.body) byId("pending-title").focus({ preventScroll: true });
    }
  }

  function renderEdit(p) {
    var id = String(p.proposal_id || ""), ui = editState(id), files = Array.isArray(p.files) ? p.files : [];
    var projects = textList(p.project_ids).length ? textList(p.project_ids) : [String(p.project_id || "Folder")];
    var last = p.review_summary;
    function action(name, cls, label, busyLabel) {
      return el("button", {
        type: "button", class: cls, "data-k": name + ":" + id, "data-action": name, "aria-disabled": String(Boolean(ui.busy)),
        text: ui.busy === name ? busyLabel : label, onclick: function () { decideEdit(id, name, false); }
      });
    }
    return el("article", { class: "row-card", "data-proposal": id, "aria-label": "Pending edits in " + projects.join(", ") }, [
      el("div", { class: "row-head" }, [
        el("div", { class: "row-title" }, [
          el("h4", { text: projects.join(", ") }),
          el("span", { class: "badge b-ask", text: plural(files.length, "file", "files") }), el("span", { class: "mono muted", text: id })
        ]),
        el("div", { class: "facts" }, [
          el("span", { text: "Created " + (friendlyTime(p.created_at) || "-") }), el("span", { text: "Expires " + (friendlyTime(p.expires_at) || "-") })
        ])
      ]),
      el("ul", { class: "edit-files" }, files.map(function (f, i) { return editFile(id, f, i); })),
      ui.result ? resultBox(id, ui.result) : (last && last.summary ? el("p", { class: "inline-note", text: "Last local review: " + String(last.summary) }) : null),
      el("div", { class: "filters" }, [
        action("apply", "btn-primary", "Apply", "Checking and applying\u2026"), action("reject", "btn", "Reject", "Rejecting\u2026")
      ])
    ]);
  }

  function renderPending() {
    var list = live.proposals, n = list.items.length;
    byId("pending-refresh").disabled = Boolean(NO_LIST[list.state]);
    var nodes = list.state === "error" ? [el("p", { class: "inline-note bad", role: "alert", text: list.error })] : [];
    if (n) nodes = nodes.concat(list.items.map(renderEdit));
    else if (list.state === "ready") nodes.push(emptyBox("0 pending edits. When your AI changes a file, you see the change here first."));
    else if (list.state === "preview") nodes.push(emptyBox("0 pending edits. " + listMessage(list, "edits from your AI")));
    else if (list.state !== "error") nodes.push(emptyBox(listMessage(list, "pending edits")));
    fillKeep(byId("pending-root"), nodes);

    var count = byId("tab-pending");
    count.hidden = !n;
    count.textContent = n ? String(n) : "";
    if (n) count.setAttribute("aria-label", plural(n, "pending edit", "pending edits"));

    var home = byId("pending-summary"), fileCount = list.items.reduce(function (sum, p) { return sum + Number(p.file_count || 0); }, 0);
    var known = n || list.state === "ready" || list.state === "preview";
    home.className = "pending-card" + (n ? " waiting" : "");
    fillKeep(home, [
      el("div", null, [
        el("strong", { text: known ? plural(n, "pending edit", "pending edits") : "Pending edits" }),
        el("p", { class: "small muted", text: n
          ? "Your AI wants to change " + plural(fileCount, "file", "files") + ". Nothing changes until you apply."
          : (list.state === "ready" ? "No AI edits wait for your review." : listMessage(list, "pending edits")) })
      ]),
      el("button", { type: "button", class: n ? "btn-primary" : "btn", "data-k": "open-pending", text: n ? "Review edits" : "Open Pending Edits", onclick: function () { goTo("pending-title"); } })
    ]);
  }

  // ---- Folders ----

  // Masked copies keep the old choices until the next sync, so each folder remembers the choices it was synced with.
  function maskingChoices() {
    var s = ctrl.settings;
    return JSON.stringify([(s.mirror_strict_allowlist || []).slice().sort(), (s.custom_strip_terms || []).slice().sort(), s.mirror_exclude_strict,
      tunableLabels().map(function (lbl) { return (s.entity_policies || {})[lbl]; })]);
  }
  var firstChoices = maskingChoices();
  var syncedChoices = Object.create(null);
  function needsSync(id) { return (syncedChoices[id] || firstChoices) !== maskingChoices(); }

  function syncFolders(id) {
    var ids = id ? [id] : live.mirrors.items.map(function (m) { return m.project_id; });
    if (ids.some(function (x) { return (folderUi[x] || {}).busy; })) return;
    ids.forEach(function (x) { folderUi[x] = { busy: "sync" }; });
    renderFolders();
    // The choices must be saved first, or the sync would still use the old ones.
    saveQueue.then(function () {
      var choices = maskingChoices();
      return request(controlApiBase + "/mirrors/sync", id ? { project_id: id } : { all: true }).then(function (data) {
        ids.forEach(function (x) { folderUi[x] = {}; });
        (id ? [data] : data.results || []).forEach(function (r) {
          syncedChoices[r.project_id] = choices;
          folderUi[r.project_id] = { note: ["Synced. " + plural(r.synced_files, "file", "files") + " updated, " + fmtNum(r.unchanged_files) + " unchanged."].concat(textList(r.warnings).slice(0, 4)).join(" ") };
        });
        showToast("Masked copies are up to date", false);
      });
    }).catch(function (err) {
      ids.forEach(function (x) { folderUi[x] = { note: "Not synced. " + err.message, bad: true }; });
    }).then(function () {
      renderFolders();
      reloadList("mirrors");
    });
  }

  function removeFolder(id) {
    if ((folderUi[id] || {}).busy) return;
    folderUi[id] = { busy: "remove" };
    renderFolders();
    request(controlApiBase + "/mirrors/remove", { project_id: id }).then(function () {
      delete folderUi[id];
      live.mirrors.items = live.mirrors.items.filter(function (m) { return m.project_id !== id; });
      renderLists();
      showToast("Folder removed from the list. Your real files did not change.", false);
    }, function (err) {
      folderUi[id] = { note: "Not removed. " + err.message, bad: true };
      renderFolders();
    }).then(function () { reloadList("mirrors"); });
  }

  function renderFolder(m) {
    var id = String(m.project_id || ""), ui = folderUi[id] || {};
    function fact(n, one, many) { return el("span", null, [el("strong", { text: fmtNum(n) }), " " + (Number(n) === 1 ? one : many)]); }
    return el("article", { class: "row-card", "data-folder": id }, [
      el("div", { class: "row-head" }, [
        el("div", { class: "row-title" }, [
          el("h4", { text: id }), el("span", { class: "badge b-off", text: m.profile === "vault" ? "Notes" : "Code" }),
          needsSync(id) ? badge("sync") : null,
          m.pending_diffs > 0 ? el("button", { type: "button", class: "link-btn", "data-k": "pending:" + id, text: plural(m.pending_diffs, "pending file edit", "pending file edits"), onclick: function () { goTo("pending-title"); } }) : null
        ]),
        el("div", { class: "filters" }, [
          el("button", { type: "button", class: "btn", "data-k": "sync:" + id, "data-action": "sync", "aria-disabled": String(Boolean(ui.busy)), "aria-label": "Sync Mirror: " + id, text: ui.busy === "sync" ? "Syncing\u2026" : "Sync Mirror", onclick: function () { syncFolders(id); } }),
          el("button", { type: "button", class: "btn-quiet", "data-k": "remove:" + id, "data-action": "remove", "aria-disabled": String(Boolean(ui.busy)), "aria-label": "Remove: " + id, text: ui.busy === "remove" ? "Removing\u2026" : "Remove", onclick: function () { removeFolder(id); } })
        ])
      ]),
      el("div", { class: "facts" }, [
        fact(m.tracked_files, "file tracked", "files tracked"), fact(m.locked_secret_files_count, "secret file locked", "secret files locked"),
        fact(m.strict_excluded_count, "STRICT file left out", "STRICT files left out"),
        el("span", { text: m.last_sync_at ? "Last sync " + friendlyTime(m.last_sync_at) : "Not synced yet" })
      ]),
      ui.note ? el("p", { class: "inline-note" + (ui.bad ? " bad" : ""), role: "status", text: ui.note }) : null
    ]);
  }

  function renderFolders() {
    var list = live.mirrors, nodes = [];
    if (list.state === "error") nodes.push(el("p", { class: "inline-note bad", role: "alert", text: list.error }));
    if (list.items.some(function (m) { return needsSync(m.project_id); })) {
      nodes.push(el("div", { class: "stale-bar" }, [
        el("span", { text: "Your masked copies still use the old choices. Sync them to use the new ones." }),
        el("button", { type: "button", class: "btn", "data-k": "sync-all", text: "Sync all folders", onclick: function () { syncFolders(""); } })
      ]));
    }
    if (list.items.length) nodes = nodes.concat(list.items.map(renderFolder));
    else if (list.state === "ready") nodes.push(emptyBox("No folders yet. Add your first folder below."));
    else if (list.state !== "error") nodes.push(emptyBox(listMessage(list, "your folders")));
    fillKeep(byId("folders-root"), nodes);
    syncFolderForm();
  }

  var syncFolderForm = function () {};
  function buildFolderForm() {
    var busy = false;
    var note = el("p", { class: "inline-note", id: "folder-note", role: "status", text: "Write the full path, or start with ~/." });
    var input = el("input", {
      type: "text", class: "text-input", id: "folder-path", autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder: "~/Documents/my-notes",
      "aria-label": "Folder path", "aria-describedby": "folder-note",
      onkeydown: function (e) { if (e.key === "Enter") { e.preventDefault(); addFolder(); } }
    });
    var kind = el("select", { class: "select-input", id: "folder-kind", "aria-label": "Folder type" }, [
      ["auto", "Find the type for me"], ["vault", "Notes"], ["code", "Code"]
    ].map(function (o) { return el("option", { value: o[0], text: o[1] }); }));
    var button = el("button", { type: "button", class: "btn-primary", id: "folder-add", text: "Add Folder", onclick: addFolder });

    function say(text, bad) { note.textContent = text; note.className = "inline-note" + (bad ? " bad" : ""); }
    function addFolder() {
      var path = input.value.trim();
      if (busy || button.disabled) return;
      if (!path) { say("Write a folder path first.", true); input.focus(); return; }
      busy = true;
      button.textContent = "Adding\u2026";
      button.setAttribute("aria-disabled", "true");
      say("The gateway makes a masked copy. A large folder can take a minute.");
      saveQueue.then(function () {
        var choices = maskingChoices();
        return request(controlApiBase + "/mirrors/onboard", { source_path: path, profile: kind.value }).then(function (data) {
          var p = data.project || {};
          syncedChoices[p.project_id] = choices;
          input.value = "";
          say(["Added " + p.project_id + ". " + plural(p.tracked_files, "file", "files") + " in the masked copy."].concat(textList((data.sync || {}).warnings).slice(0, 4)).join(" "));
          showToast("Folder added", false);
          reloadList("mirrors");
        });
      }).catch(function (err) { say("Not added. " + err.message, true); }).then(function () {
        busy = false;
        button.textContent = "Add Folder";
        button.removeAttribute("aria-disabled");
      });
    }
    byId("folder-form-root").appendChild(el("div", { class: "row-card", style: "margin-top:12px" }, [
      el("div", { class: "inline-form" }, [input, kind, button]), note
    ]));
    syncFolderForm = function () {
      var off = live.mirrors.state !== "ready" && live.mirrors.state !== "error";
      input.disabled = kind.disabled = button.disabled = off;
    };
  }

  // ---- STRICT notes ----

  // Same groups and words as the gateway. They place files that the gateway does not group itself.
  var STRICT_GROUPS = [
    { id: "health", title: "Health", words: "apotheek bloedonderzoek blood clinic dental diagnose diagnosis doctor gezondheid health hospital huisarts lab labs medical medisch mental patient pharmacy prescription psych recept symptom tandarts therapie therapy wellbeing ziekenhuis" },
    { id: "tax_payroll", title: "Tax & Payroll", words: "1099 accounting bank banking belasting belastingaangifte boekhouding btw finance finances financial fiscaal fiscal hypotheek iban invoice irs loonstrook mortgage payroll payslip pensioen pension salaris salarisstrook salary tax taxes vat w2" },
    { id: "legal_hr", title: "Legal & HR", words: "advocaat bsn complaint compliance contract contracts court dispute employee employees gdpr hiring hr lawsuit lawyer legal nda notaris notary paspoort passport performance ssn termination visa will" },
    { id: "personal", title: "Personal", words: "birthday children dagboek diary familie family friends journal kids partner personal persoonlijk private prive reflection reflections relationship relationships vrienden" },
    { id: "other", title: "Other", words: "" }
  ];
  var MAX_ALLOWED = 100;
  var knownFolder = Object.create(null);
  var openGroups = Object.create(null);
  var syncStrictFiles = function () {};

  function groupOf(path) {
    var parts = path.toLowerCase().split(/[^a-z0-9]+/);
    return STRICT_GROUPS.filter(function (g) {
      var list = g.words.split(" ");
      return g.id === "other" || parts.some(function (p) { return p && list.indexOf(p) !== -1; });
    })[0].id;
  }
  // An entry with a wildcard, or without a folder, can match more than one file.
  function isPattern(entry) { return /[*?\[]/.test(entry) || entry.indexOf("/") === -1; }
  function patternMatches(pattern, path) {
    if (pattern.slice(-3) === "/**" && path.indexOf(pattern.slice(0, -2)) === 0) return true;
    var source = "";
    for (var i = 0; i < pattern.length; i += 1) {
      var ch = pattern.charAt(i), end = ch === "[" ? pattern.indexOf("]", i + (pattern.charAt(i + 1) === "!" ? 3 : 2)) : -1;
      if (ch === "*") { if (pattern.charAt(i - 1) !== "*") source += "[\\s\\S]*"; }
      else if (ch === "?") source += "[\\s\\S]";
      else if (end !== -1) {
        source += "[" + pattern.slice(i + 1, end).replace(/[\\\]\[^]/g, "\\$&").replace(/^!/, "^") + "]";
        i = end;
      } else source += ch.replace(/[.+^${}()|\\\[\]]/, "\\$&");
    }
    var re;
    try { re = new RegExp("^" + source + "$"); } catch (e) { return false; }
    return re.test(path) || (pattern.indexOf("/") === -1 && re.test(path.split("/").pop()));
  }

  function buildStrictAllowlist() {
    var host = byId("strict-allowlist-root");
    var listEl = el("div", { class: "strict-list", id: "strict-files-list" });
    var chipsEl = el("div", { class: "word-chips", id: "strict-patterns" });
    var patInput = el("input", {
      id: "strict-pattern-input",
      type: "text",
      class: "text-input",
      "aria-label": "Add relative path or pattern",
      placeholder: "health/summary.md or journal/2026-*.md",
      onkeydown: function (e) { if (e.key === "Enter") { e.preventDefault(); addPattern(); } }
    });
    var addBtn = el("button", { type: "button", class: "btn", text: "Add pattern", onclick: addPattern });

    function getList() { return textList(ctrl.settings.mirror_strict_allowlist).slice(); }

    function normalizePattern(raw) {
      var s = String(raw || "").trim().replace(/\\/g, "/");
      if (!s) return "";
      if (s.charAt(0) === "/" || s.charAt(0) === "~" || /^[A-Za-z]:/.test(s)) return null;
      var parts = s.split("/").filter(function (p) { return p && p !== "."; });
      if (!parts.length || parts.indexOf("..") !== -1 || parts[0].toLowerCase() === ".git") return null;
      return parts.join("/");
    }

    function saveList(list, message) {
      if (list.length > MAX_ALLOWED) {
        showToast("Not saved. You can allow " + MAX_ALLOWED + " files or patterns at most. Use a pattern for a full folder.", true);
        return false;
      }
      save({ mirror_strict_allowlist: list }, { message: message });
      return true;
    }

    function coveredBy(path, list) {
      return list.filter(function (entry) { return entry !== path && isPattern(entry) && patternMatches(entry, path); })[0] || "";
    }

    function setFiles(paths, allow, name) {
      var list = getList(), left = 0;
      if (allow) paths.forEach(function (p) { if (list.indexOf(p) === -1 && !coveredBy(p, list)) list.push(p); });
      else {
        list = list.filter(function (p) { return paths.indexOf(p) === -1; });
        left = paths.filter(function (p) { return coveredBy(p, list); }).length;
      }
      if (JSON.stringify(list) === JSON.stringify(getList())) {
        if (left) showToast("A pattern still allows " + plural(left, "file", "files") + ". Remove the pattern to lock them.", false);
        return;
      }
      saveList(list, (allow ? "Allowed masked: " : "Kept strict: ") + name + (left ? ". A pattern still allows " + plural(left, "file", "files") : ""));
    }

    function addPattern() {
      if (!patInput.value.trim()) return;
      var norm = normalizePattern(patInput.value), list = getList();
      if (!norm) {
        showToast("Use a safe relative path or pattern (no '..' or absolute paths).", true);
        return;
      }
      if (list.indexOf(norm) !== -1) {
        patInput.value = "";
        showToast("This pattern is already on your list.", false);
        return;
      }
      if (saveList(list.concat(norm), "Added strict exception: " + norm)) patInput.value = "";
    }

    host.appendChild(el("section", { class: "setting-card wide", "aria-label": "Strict File Exceptions", "data-setting": "mirror_strict_allowlist" }, [
      el("div", null, [
        el("h3", { text: "Strict File Exceptions" }),
        el("p", { class: "setting-desc", text: "STRICT notes stay out of the masked copy. You can allow a note, with names and contact details masked. The facts in it can then reach the cloud AI." })
      ]),
      listEl,
      el("div", null, [
        el("div", { class: "control-label", text: "Paths and wildcard patterns" }),
        el("div", { class: "inline-form" }, [patInput, addBtn]),
        chipsEl,
        el("div", { class: "control-hint", text: "Secrets, .env files, keys and symlinks always stay blocked. You cannot allow them here." })
      ])
    ]));

    function collect(allowed) {
      var found = Object.create(null);
      function add(path, folder, group) {
        if (typeof path !== "string" || !path) return;
        var row = found[path] || (found[path] = { path: path, folders: [], group: group || groupOf(path) });
        if (folder && row.folders.indexOf(folder) === -1) row.folders.push(folder);
      }
      live.mirrors.items.forEach(function (m) {
        Object.keys(m.strict_groups || {}).forEach(function (g) {
          textList(m.strict_groups[g]).forEach(function (p) { knownFolder[p] = m.project_id; add(p, m.project_id, g); });
        });
      });
      textList(ctrl.strict_excluded_files).forEach(function (p) { add(p); });
      allowed.forEach(function (p) { if (!isPattern(p)) add(p); });
      // A note that a pattern allows also leaves the STRICT list after a sync. Keep it in view while this page is open.
      Object.keys(knownFolder).forEach(function (p) {
        if (coveredBy(p, allowed) && live.mirrors.items.some(function (m) { return m.project_id === knownFolder[p]; })) add(p);
      });
      var rows = Object.keys(found).sort().map(function (p) { return found[p]; });
      // An allowed note leaves the gateway's STRICT list after a sync, so its folder comes from memory or from the only folder.
      rows.forEach(function (row) {
        if (row.folders.length) return;
        if (knownFolder[row.path]) row.folders.push(knownFolder[row.path]);
        else if (live.mirrors.items.length === 1) row.folders.push(live.mirrors.items[0].project_id);
      });
      return rows;
    }

    function choice(key, label, strictOn, allowOn, onpick, lockedBy) {
      return el("div", { class: "seg seg-s", role: "group", "aria-label": "Keep strict or allow masked: " + label }, [
        el("button", { type: "button", "data-k": "strict:" + key, "data-value": "strict", "aria-pressed": String(strictOn), disabled: !supports("mirror_strict_allowlist") || Boolean(lockedBy), text: "Keep STRICT", onclick: function () { onpick(false); } }),
        el("button", { type: "button", "data-k": "allow:" + key, "data-value": "allow", "aria-pressed": String(allowOn), disabled: !supports("mirror_strict_allowlist"), text: "Allow masked", onclick: function () { onpick(true); } })
      ]);
    }

    function fileRow(row, list) {
      var pattern = coveredBy(row.path, list), allowed = Boolean(pattern) || list.indexOf(row.path) !== -1;
      var canOpen = /\.(md|markdown|txt|rst)$/i.test(row.path) && (row.folders.length > 0 || !liveWritable);
      return el("div", { class: "strict-row", "data-strict-path": row.path }, [
        el("div", { class: "strict-row-info" }, [
          canOpen
            ? el("button", { type: "button", class: "strict-path", "data-k": "open:" + row.path, "aria-haspopup": "dialog", title: "Read this note", text: row.path, onclick: function () { openNote(row.folders[0], row.path); } })
            : el("span", { class: "strict-path", text: row.path }),
          live.mirrors.items.length > 1 ? el("span", { class: "card-hint", text: row.folders.join(", ") }) : null,
          pattern ? el("span", { class: "card-hint", text: "Allowed by " + pattern }) : null
        ]),
        choice("file:" + row.path, row.path, !allowed, allowed, function (allow) { setFiles([row.path], allow, row.path); }, pattern)
      ]);
    }

    syncStrictFiles = function () {
      var list = getList(), rows = collect(list), nodes = [];
      patInput.disabled = addBtn.disabled = !supports("mirror_strict_allowlist");
      if (ctrl.settings.mirror_exclude_strict === false) {
        nodes.push(el("p", { class: "inline-note bad", text: "\u201cKeep top-secret files hidden\u201d is off, so every STRICT note is now in the masked copy." }));
      }
      STRICT_GROUPS.forEach(function (g) {
        var inGroup = rows.filter(function (r) { return r.group === g.id; });
        if (!inGroup.length) return;
        var paths = inGroup.map(function (r) { return r.path; });
        var allowed = paths.filter(function (p) { return list.indexOf(p) !== -1 || coveredBy(p, list); }).length;
        var open = openGroups[g.id] === undefined ? inGroup.length <= 8 : openGroups[g.id];
        nodes.push(el("section", { class: "strict-group", "data-strict-group": g.id, "aria-label": g.title }, [
          el("div", { class: "strict-group-head" }, [
            el("button", { type: "button", class: "link-btn", "data-k": "group:" + g.id, "aria-expanded": String(open), onclick: function () { openGroups[g.id] = !open; syncStrictFiles(); } }, [
              (open ? "\u25be " : "\u25b8 ") + g.title + " ", el("span", { text: plural(paths.length, "file", "files") + (allowed ? ", " + allowed + " allowed" : "") })
            ]),
            choice("group:" + g.id, "all " + g.title + " files", allowed === 0, allowed === paths.length, function (allow) { setFiles(paths, allow, g.title); })
          ]),
          open ? inGroup.map(function (r) { return fileRow(r, list); }) : null
        ].reduce(function (all, part) { return all.concat(part); }, [])));
      });
      if (!rows.length) nodes.push(el("p", { class: "card-hint", text: "No STRICT notes found in your folders." }));
      fillKeep(listEl, nodes);
      fillKeep(chipsEl, list.filter(isPattern).map(function (entry) {
        return el("span", { class: "word-chip" }, [el("span", { class: "mono", text: entry }), el("button", {
          type: "button", "data-k": "pattern:" + entry, "aria-label": "Remove pattern " + entry, text: "\u00d7",
          onclick: function () { saveList(getList().filter(function (p) { return p !== entry; }), "Kept strict: " + entry); }
        })]);
      }));
    };
    syncers.push(function () { syncStrictFiles(); });
  }

  // ---- Note preview ----

  var noteTicket = 0;
  function noteLines(text) {
    var inHead = /^---\r?\n/.test(text), code = false;
    return text.split(/\r?\n/).map(function (line, i) {
      if (inHead) {
        if (i > 0 && line === "---") inHead = false;
        return el("div", { class: "n-code", text: line });
      }
      if (/^\s*```/.test(line)) { code = !code; return el("div", { class: "n-code", text: line }); }
      if (code) return el("div", { class: "n-code", text: line });
      if (/^#{1,6}\s/.test(line)) return el("div", { class: "n-head", text: line.replace(/^#{1,6}\s+/, "") });
      if (/^\s*[-*]\s/.test(line)) return el("div", { class: "n-item", text: line.replace(/^\s*[-*]\s+/, "\u2022 ") });
      return el("div", { text: line });
    });
  }

  function openNote(folder, path) {
    var ticket = ++noteTicket, box = byId("note-body"), stateEl = byId("note-state");
    byId("note-title").textContent = path;
    stateEl.textContent = folder ? "From " + folder : "";
    box.textContent = "Loading\u2026";
    if (!byId("note-modal").open) byId("note-modal").showModal();
    byId("note-close").focus();
    if (!liveWritable || !folder) {
      box.textContent = "This is a preview page, so there is no note to read. On your own gateway, the text of the note shows here.";
      return;
    }
    request(controlApiBase + "/mirrors/preview?project=" + encodeURIComponent(folder) + "&path=" + encodeURIComponent(path), undefined, true).then(function (data) {
      if (ticket !== noteTicket) return;
      stateEl.textContent = "From " + folder + ". " + (data.is_allowlisted ? "Allowed: the masked copy gets this note, with names masked." : (data.is_strict ? "STRICT: this note stays out of the masked copy." : "Not STRICT: this note is in the masked copy.")) +
        (data.truncated ? " Only the first 32 KB is shown." : "");
      fill(box, data.content ? noteLines(String(data.content)) : el("p", { class: "muted", text: "This note is empty." }), true);
      box.scrollTop = 0;
    }, function (err) {
      if (ticket === noteTicket) box.textContent = "Cannot show this note. " + err.message;
    });
  }

  function buildNoteModal() {
    var modal = byId("note-modal");
    byId("note-close").addEventListener("click", function () { modal.close(); });
    modal.addEventListener("click", function (e) { if (e.target === modal) modal.close(); });
    // The text of a private note leaves the page when the window closes.
    modal.addEventListener("close", function () { noteTicket += 1; byId("note-body").textContent = ""; });
  }

  // ---- Masking ----

  function tunableLabels() { return ctrl.tunable_entities || ["PERSON", "EMAIL", "PHONE", "ORG", "LOC", "DATE", "AMOUNT"]; }

  function buildMasking() {
    var rowsEl = el("div", { class: "mask-grid" }), lockedEl = el("p", { class: "locked-line" }), warnEl = el("div", { class: "badges" });
    var chipsEl = el("div", { class: "word-chips" }), countEl = el("div", { class: "control-hint" });
    var input = el("input", {
      type: "text", class: "text-input", id: "strip-term-input", autocomplete: "off", "aria-label": "Word to never send", placeholder: "For example: Project Falcon",
      onkeydown: function (e) { if (e.key === "Enter") { e.preventDefault(); addWords(); } }
    });
    var addBtn = el("button", { type: "button", class: "btn", id: "strip-term-add", text: "Add", onclick: addWords });

    function getWords() { return textList(ctrl.settings.custom_strip_terms).slice(); }
    function addWords() {
      var list = getWords(), before = list.length, short = false;
      input.value.split(/[,;\n]+/).forEach(function (raw) {
        var w = raw.trim();
        if (w.length === 1) short = true;
        if (w.length >= 2 && !list.some(function (t) { return t.toLowerCase() === w.toLowerCase(); })) list.push(w);
      });
      if (list.length === before) {
        if (input.value.trim()) showToast(short ? "Use a word of 2 or more characters." : "This word is already on your list.", false);
        return;
      }
      if (list.length > 100) { showToast("Not saved. You can add 100 words at most.", true); return; }
      input.value = "";
      save({ custom_strip_terms: list }, { message: plural(list.length - before, "word is", "words are") + " now never sent" });
    }

    byId("masking-root").appendChild(el("section", { class: "setting-card", "aria-label": "Never-Send Words", "data-setting": "custom_strip_terms" }, [
      el("div", null, [
        el("h3", { text: "Never-Send Words" }),
        el("p", { class: "setting-desc", text: "Client names, project names or other words that must never leave this computer. They are removed from every question." })
      ]),
      el("div", null, [el("div", { class: "inline-form" }, [input, addBtn]), chipsEl, countEl])
    ]));
    byId("masking-root").appendChild(el("section", { class: "setting-card wide", "aria-label": "What Gets Masked", "data-setting": "entity_policies" }, [
      el("div", null, [
        el("h3", { text: "What Gets Masked" }),
        el("p", { class: "setting-desc", text: "Remove: gone for good. Mask: the AI sees a stand-in, and the real value returns on this computer. Allow: the cloud AI reads the real value." }),
        warnEl
      ]),
      rowsEl, lockedEl
    ]));

    syncers.push(function () {
      var policies = ctrl.settings.entity_policies || {}, canMask = supports("entity_policies"), canStrip = supports("custom_strip_terms"), list = getWords();
      fillKeep(rowsEl, tunableLabels().map(function (lbl) {
        var cur = policies[lbl] || "mask";
        return el("div", { class: "policy-row", "data-entity": lbl }, [el("span", { text: words(lbl) }), el("div", { class: "seg seg-s", role: "group", "aria-label": words(lbl) },
          [["strip", "Remove"], ["mask", "Mask"], ["allow", "Allow"]].map(function (o) {
            return el("button", { type: "button", "data-k": lbl + ":" + o[0], "data-value": o[0], "aria-pressed": String(cur === o[0]), disabled: !canMask, text: o[1], onclick: function () {
              var next = Object.assign({}, ctrl.settings.entity_policies);
              if (next[lbl] === o[0]) return;
              next[lbl] = o[0];
              save({ entity_policies: next }, { message: words(lbl) + ": " + o[1].toLowerCase() });
            } });
          }))]);
      }));
      var open = tunableLabels().filter(function (lbl) { return policies[lbl] === "allow"; });
      fill(warnEl, !canMask ? badge("missing") : (open.length ? el("span", { class: "badge b-warn", text: "Cloud AI can read: " + open.map(words).join(", ").toLowerCase() }) : badge("masked")));
      lockedEl.textContent = "Always removed, and you cannot change this: " + (ctrl.hard_locked_entities || ["SECRET", "IBAN", "NATIONAL_ID", "CARD", "LOCAL_PATH"]).map(words).join(", ").toLowerCase() + ".";
      input.disabled = addBtn.disabled = !canStrip;
      fillKeep(chipsEl, list.map(function (term) {
        return el("span", { class: "word-chip" }, [el("span", { text: term }), el("button", {
          type: "button", "data-k": "word:" + term, "aria-label": "Stop removing " + term, text: "\u00d7",
          onclick: function () { save({ custom_strip_terms: getWords().filter(function (t) { return t !== term; }) }, { message: "Word removed from your list" }); }
        })]);
      }));
      countEl.textContent = !canStrip ? lockReason("custom_strip_terms") : (list.length ? list.length + " of 100 words" : "No words yet. Separate more than one word with a comma.");
    });
  }


  function buildBrain() {
    var grid = byId("brain-grid");
    BRAINS.forEach(function (b) {
      var btn = el("button", {
        type: "button", class: "brain-card", "data-brain": b.id,
        onclick: function () {
          if (activeBrain() === b) return;
          var server = ((ctrl.advisor || {}).options || []).filter(function (o) { return o.id === b.id; })[0];
          var patch = Object.assign({}, b.patch, (server && server.settings_patch) || {});
          patch.default_preset = b.id === "local_only" ? "local" : "safe-frontier";
          var alt = b.alias ? Object.assign({}, patch, { preferred_privacy_option: b.alias }) : null;
          save(supportedPatch(patch), { altPatch: alt, message: b.title + " is on" });
        }
      }, [
        el("span", { class: "brain-title", text: b.title }),
        el("span", { class: "badges" }, b.badges.map(badge)),
        el("dl", null, [
          el("div", null, [el("dt", { text: "What the cloud sees" }), el("dd", { text: b.sees })]),
          el("div", null, [el("dt", { text: "Good for" }), el("dd", { text: b.good })]),
          el("div", null, [el("dt", { text: "Trade-off" }), el("dd", { text: b.cost })])
        ])
      ]);
      grid.appendChild(btn);
      syncers.push(function () { btn.setAttribute("aria-pressed", String(activeBrain() === b)); });
    });

    var enabled = buildSwitch({ key: "openweight_zdr_enabled", label: "Private cloud allowed", on: "This provider may receive your questions.", off: "This provider receives nothing." });
    var input = el("input", {
      id: "zdr-model", type: "text", class: "text-input", list: "zdr-models",
      onchange: function () { if (input.value.trim()) save({ openweight_zdr_model: input.value.trim() }); }
    });
    var list = el("datalist", { id: "zdr-models" });
    fill(byId("zdr-panel"), [
      el("div", null, [el("label", { class: "control-label", for: "zdr-model", text: "Model" }), input, list]),
      enabled.node
    ]);
    syncers.push(function () {
      byId("zdr-panel").hidden = activeBrain().id !== "openweight_zdr";
      input.disabled = !supports("openweight_zdr_model");
      if (document.activeElement !== input) input.value = ctrl.settings.openweight_zdr_model || "";
      fill(list, ((ctrl.models_catalog || {}).openweight_zdr_models || [ctrl.settings.openweight_zdr_model || ""]).map(function (m) { return el("option", { value: m }); }));
    });
  }

  // ---- Ops ----

  function statPair(k, v) {
    return el("div", { class: "stat-pair" }, [el("span", { class: "muted", text: k }), el("span", { class: "stat-v", text: v })]);
  }
  function bigCard(label, value, sub) {
    return el("div", { class: "card" }, [
      el("div", { class: "card-hint", text: label }), el("div", { class: "big-num", text: value }), el("div", { class: "card-hint", text: sub })
    ]);
  }

  function probeModels(quiet) {
    if (!controlApiBase) return Promise.resolve();
    return request(controlApiBase + "/models/probe").then(function (data) {
      ctrl.model_health = data;
      renderStatus();
      renderHealth();
      if (!quiet) showToast("Local models checked", false);
    }).catch(function (err) { if (!quiet) showError(err); });
  }

  function renderHealth() {
    var health = ctrl.model_health || {};
    var wordsFor = { online: ["Online", "is-good"], degraded: ["Slow or partly working", "is-ask"], loading: ["Starting", "is-ask"], offline: ["Offline", "is-warn"], blocked: ["Address not allowed", "is-warn"], unconfigured: ["Not set up", "is-idle"] };
    fill(byId("health-grid"), SERVICES.map(function (s) {
      var h = health[s.key] || {};
      var w = wordsFor[h.status] || ["Not checked yet", "is-idle"];
      return el("div", { class: "card" }, [
        el("h3", { class: "card-title", text: s.name }),
        el("div", { class: "status-v " + w[1] }, [el("span", { class: "dot" }), el("span", { text: w[0] + (h.latency_ms != null ? ", " + h.latency_ms + " ms" : "") })]),
        el("div", { class: "card-hint", text: ctrl.settings[s.model] || "No model chosen" })
      ]);
    }));
    byId("health-time").textContent = health.checked_at ? "Checked " + friendlyTime(health.checked_at) : "";
  }

  function renderMirrors() {
    var m = ctrl.mirror_status;
    var nodes = [
      statPair("New projects", ctrl.settings.mirror_auto_onboard_projects === undefined ? "Not reported" : (ctrl.settings.mirror_auto_onboard_projects ? "Added automatically" : "Added by you")),
      statPair("Top-secret files", ctrl.settings.mirror_exclude_strict === false ? "Included, masked" : "Left out"),
      statPair("Copy type", ctrl.settings.mirror_mode === "ephemeral" ? "New copy for each question" : "One copy for each project")
    ];
    if (m && typeof m === "object") {
      if (m.last_sync_at) nodes.push(statPair("Last sync", friendlyTime(m.last_sync_at)));
      (Array.isArray(m.projects) ? m.projects : []).slice(0, 20).forEach(function (p) {
        nodes.push(statPair(String(p.name || "Project"), String(p.status || "ready") + (p.files != null ? ", " + plural(Number(p.files), "file", "files") : "")));
      });
    } else {
      nodes.push(el("p", { class: "card-hint", text: "This gateway does not report sync times." }));
    }
    fill(byId("mirror-box"), nodes);
  }

  function renderQuality() {
    var sh = ctrl.shadow_ab_summary;
    var box = byId("quality-box");
    if (!sh || !(sh.total_runs > 0)) {
      fill(box, el("p", { class: "muted", text: "No background quality runs yet. When they run, you see here how masked answers compare with direct answers." }));
    } else {
      fill(box, el("div", { class: "grid-3" }, [
        bigCard("Notes found", sh.mean_vault_recall_pct != null ? sh.mean_vault_recall_pct + "%" : "-", plural(sh.total_runs, "run", "runs") + " compared"),
        bigCard("Complete / accurate", (sh.mean_completeness != null ? sh.mean_completeness : "-") + " / " + (sh.mean_accuracy != null ? sh.mean_accuracy : "-"), "Out of 10, against a direct answer"),
        bigCard("Names not restored", String(sh.unrestored_placeholder_runs || 0), "Runs that still showed a stand-in")
      ]));
    }
    var rows = (ctrl.advisor || {}).benchmarks || [];
    byId("bench-details").hidden = !rows.length;
    fill(byId("bench-body"), rows.map(function (r) {
      return el("tr", null, [
        el("td", { text: r.surface || "" }), el("td", { text: r.local || "-" }), el("td", { text: r.openweight_zdr || "-" }),
        el("td", { text: r.masked_frontier || "-" }),
        el("td", null, [el("strong", { text: r.winner_label || r.winner || "" }), el("div", { class: "card-hint", text: r.guidance || "" })])
      ]);
    }));
  }

  function renderRecommendations() {
    var recs = ctrl.recommendations || [];
    if (!recs.length) {
      fill(byId("recs-root"), el("p", { class: "muted", text: "No suggestions right now." }));
      return;
    }
    fill(byId("recs-root"), recs.map(function (rec) {
      var sev = rec.severity || "info";
      var actions = rec.patch && rec.action_label ? el("div", { class: "filters" }, [
        el("button", {
          type: "button", class: "btn-primary", disabled: !liveWritable, text: rec.action_label,
          onclick: function () {
            request(controlApiBase + "/recommendations/apply", { recommendation_id: rec.id, patch: rec.patch }).then(function (data) {
              applyState(data);
              showToast("Saved", false, undoLast);
            }).catch(showError);
          }
        }),
        el("button", { type: "button", class: "btn", disabled: !liveWritable, text: "Compare first", onclick: function () { runAb({ candidate_patch: rec.patch, label_b: rec.action_label }); openAdvanced("ab"); } })
      ]) : null;
      return el("div", { class: "rec-card" }, [
        el("div", { class: "rec-body" }, [
          el("span", { class: "badge " + (sev === "high" ? "b-warn" : (sev === "medium" ? "b-ask" : "b-masked")), text: sev === "high" ? "Important" : (sev === "medium" ? "Worth a look" : "Tip") }),
          el("h4", { text: rec.title }), el("p", { class: "small muted", text: rec.detail }), el("p", { class: "small", text: rec.impact || "" })
        ]), actions
      ]);
    }));
  }

  function svgEl(tag, attrs, text) {
    var n = document.createElementNS("http://www.w3.org/2000/svg", tag);
    Object.keys(attrs || {}).forEach(function (k) { n.setAttribute(k, attrs[k]); });
    if (text !== undefined) n.textContent = text;
    return n;
  }

  function renderTimeline(series) {
    var box = byId("timeline-box");
    if (!series || !series.length) { fill(box, el("p", { class: "muted", text: "No activity recorded yet." })); return; }
    var days = series.slice(-14);
    var max = Math.max.apply(null, [1].concat(days.map(function (d) { return d.total; })));
    var W = 620, H = 190, L = 34, plotW = W - L - 14, plotH = H - 44, base = 14 + plotH;
    var svg = svgEl("svg", { viewBox: "0 0 " + W + " " + H, class: "chart", role: "img", "aria-label": "Requests for each day" });
    [0, max].concat(max > 1 ? [Math.round(max / 2)] : []).forEach(function (v) {
      var y = base - (v / max) * plotH;
      svg.appendChild(svgEl("line", { x1: L, x2: W - 14, y1: y, y2: y }));
      svg.appendChild(svgEl("text", { x: L - 6, y: y + 4, "text-anchor": "end" }, String(v)));
    });
    var step = plotW / days.length, barW = Math.max(12, Math.min(38, step * 0.58));
    days.forEach(function (d, i) {
      var x = L + i * step + (step - barW) / 2, y = base, g = svgEl("g");
      g.appendChild(svgEl("title", {}, d.day + ": " + d.total + " requests, " + d.blocked + " stopped, " + d.kept_local + " stayed here, " + d.airlock_cloud + " sent masked, " + d.schema_sql + " table layout only, " + d.items_protected + " items hidden"));
      [["kept_local", "c-local"], ["schema_sql", "c-schema"], ["airlock_cloud", "c-cloud"], ["blocked", "c-blocked"], ["error", "c-error"]].forEach(function (st) {
        if (!d[st[0]]) return;
        var h = (d[st[0]] / max) * plotH;
        y -= h;
        g.appendChild(svgEl("rect", { x: x, y: y, width: barW, height: Math.max(1, h - 1.5), rx: 3, class: st[1] }));
      });
      g.appendChild(svgEl("text", { x: x + barW / 2, y: H - 10, "text-anchor": "middle" }, d.day.length >= 10 ? d.day.slice(5) : d.day));
      svg.appendChild(g);
    });
    fill(box, svg);
  }

  function renderEntityBars() {
    var a = state.analytics || {}, nodes = [];
    var groups = [["Removed for good", a.permanently_removed_by_type || {}, "c-blocked"], ["Replaced, then restored on this computer", a.reversibly_masked_by_type || {}, "c-local"]];
    var max = 1;
    groups.forEach(function (g) { Object.keys(g[1]).forEach(function (k) { max = Math.max(max, g[1][k]); }); });
    groups.forEach(function (g) {
      nodes.push(el("div", { class: "group-title", text: g[0] }));
      var keys = Object.keys(g[1]);
      if (!keys.length) nodes.push(el("div", { class: "card-hint", text: "Nothing yet." }));
      keys.forEach(function (k) {
        nodes.push(el("button", {
          type: "button", class: "bar-row", "aria-pressed": String(filterEntity === k), title: k,
          onclick: function () { filterEntity = filterEntity === k ? "" : k; renderEntityBars(); renderLog(); }
        }, [
          el("span", { text: words(k) }),
          el("span", { class: "bar-track" }, el("div", { class: "bar-fill " + g[2], style: "width:" + Math.max(3, Math.round(g[1][k] / max * 100)) + "%" })),
          el("span", { class: "bar-num", text: fmtNum(g[1][k]) })
        ]));
      });
    });
    fill(byId("entity-bars"), nodes);
  }

  function renderBreakdowns() {
    var a = state.analytics || {};
    var reasons = a.block_reasons || [];
    fill(byId("block-reasons"), reasons.length ? reasons.map(function (r) {
      return el("div", { class: "stat-pair" }, [
        el("button", { type: "button", class: "link-btn", text: r.label, onclick: function () {
          filterVerdict = "blocked"; filterSearch = r.code; byId("search-input").value = r.code; syncFilterChips(); renderLog();
        } }),
        el("span", { class: "stat-v", text: fmtNum(r.count) })
      ]);
    }) : el("p", { class: "muted small", text: "Nothing was stopped." }));

    var tiers = { tier0_schema_exec: "Table layout only", tier1_local: "On this computer", tier3a_airlock: "Masked cloud" };
    var nodes = [];
    [["", a.by_tier, tiers], ["By product", a.by_product, {}], ["By sensitivity", a.by_sensitivity, {}], ["By provider", a.by_provider, {}]].forEach(function (g) {
      var keys = Object.keys(g[1] || {});
      if (!keys.length) return;
      if (g[0]) nodes.push(el("div", { class: "group-title", text: g[0] }));
      keys.forEach(function (k) { nodes.push(statPair(g[2][k] || k.replace(/_/g, " "), fmtNum(g[1][k]))); });
    });
    fill(byId("tier-breakdown"), nodes);

    var k = a.kpis || {};
    fill(byId("kpi-grid"), [
      bigCard("Private items hidden", fmtNum(k.total_items_protected), fmtNum(k.permanently_removed_total) + " removed, " + fmtNum(k.reversibly_masked_total) + " replaced"),
      bigCard("Stayed on this computer", fmtNum(k.zero_egress_requests), "Of " + fmtNum(k.total_requests) + " requests (" + (k.local_protection_pct || 0) + "%)"),
      bigCard("Risky requests stopped", fmtNum(k.hard_blocked_requests), (k.leak_guard_pass_pct == null ? 100 : k.leak_guard_pass_pct) + "% passed the leak check"),
      bigCard("Rows and messages kept", fmtNum((k.table_rows_kept_local || 0) + (k.private_messages_filtered || 0)), fmtBytes(k.total_bytes_outbound) + " of masked text sent in total")
    ]);
  }

  function eventMatches(ev) {
    if (filterVerdict === "blocked" && ev.verdict !== "blocked") return false;
    if (filterVerdict === "kept_local" && ev.bytes_outbound !== 0) return false;
    if (filterVerdict === "perm_stripped" && !Object.keys(ev.permanently_removed || {}).length) return false;
    if (filterVerdict === "airlock_cloud" && ev.verdict !== "airlock_cloud") return false;
    if (filterVerdict === "schema_sql" && ev.verdict !== "schema_sql") return false;
    if (filterVerdict === "strict" && ev.sensitivity !== "strict") return false;
    if (filterEntity && !((ev.permanently_removed || {})[filterEntity] > 0) && !((ev.reversibly_masked || {})[filterEntity] > 0)) return false;
    if (!filterSearch) return true;
    return [
      ev.trace_id, ev.status, ev.tier, ev.sensitivity, ev.product, ev.selected_model, ev.error_code, ev.blocked_reason, ev.summary,
      (ev.providers || []).join(" "), Object.keys(ev.permanently_removed || {}).join(" "), Object.keys(ev.reversibly_masked || {}).join(" ")
    ].join(" ").toLowerCase().indexOf(filterSearch.toLowerCase()) !== -1;
  }

  function renderLog() {
    var events = (state.analytics || {}).recent_events || [];
    var shown = events.filter(eventMatches);
    byId("log-count").textContent = shown.length + " of " + events.length + " requests" + (filterEntity ? ", only with " + words(filterEntity).toLowerCase() : "");
    var rows = [];
    shown.forEach(function (ev) {
      var vm = VERDICT_META[ev.verdict] || VERDICT_META.kept_local;
      var tags = [];
      function add(map, cls) {
        Object.keys(map || {}).forEach(function (k) { tags.push(el("span", { class: "etag " + cls, title: k, text: words(k) + " " + map[k] })); });
      }
      add(ev.permanently_removed, "perm");
      add(ev.reversibly_masked, "rev");
      if (ev.table_rows_kept_local) tags.push(el("span", { class: "etag local-data", text: plural(ev.table_rows_kept_local, "row", "rows") + " kept here" }));
      if (ev.private_messages_filtered) tags.push(el("span", { class: "etag local-data", text: plural(ev.private_messages_filtered, "message", "messages") + " left out" }));
      if (!tags.length) tags.push(el("span", { class: "etag", text: ev.error_code || "None" }));
      var open = expandedTrace === ev.trace_id;
      rows.push(el("tr", null, [
        el("td", null, el("button", {
          type: "button", class: "link-btn", "aria-expanded": String(open), text: fmtTime(ev.timestamp),
          onclick: function () { expandedTrace = open ? "" : ev.trace_id; renderLog(); }
        })),
        el("td", null, el("span", { class: "badge " + vm.cls, text: vm.label })),
        el("td", null, el("div", { class: "tags" }, tags)),
        el("td", { class: "nowrap", text: fmtBytes(ev.bytes_outbound) }),
        el("td", { text: ev.summary || ev.status })
      ]));
      if (open) {
        rows.push(el("tr", null, el("td", { colspan: "5" }, el("dl", { class: "receipt" }, [
          ["Trace ID", ev.trace_id], ["Sensitivity", ev.sensitivity], ["Route and guarantee", ev.tier + ", " + (ev.trust_guarantee || "none")],
          ["Model and providers", (ev.selected_model || "none") + ", " + ((ev.providers || []).join(", ") || "none")],
          ["Product and step", ev.product + (ev.gate_action ? ", " + ev.gate_action : "")], ["Time taken", Math.round(ev.latency_ms || 0) + " ms"],
          ["Stop code", ev.error_code || "none"], ["Leak check", ev.leak_guard_passed ? "Passed" : "Failed, request stopped"],
          ["Notes", ((ev.warnings || []).join("; ") || "none") + (Object.keys(ev.blocked_tiers || {}).length ? " " + JSON.stringify(ev.blocked_tiers) : "")]
        ].map(function (p) { return el("div", null, [el("dt", { text: p[0] }), el("dd", { text: String(p[1] || "-") })]); })))));
      }
    });
    if (!rows.length) rows.push(el("tr", null, el("td", { colspan: "5", class: "muted", text: "No requests match these filters." })));
    fill(byId("log-body"), rows);
  }

  function syncFilterChips() {
    document.querySelectorAll(".chip[data-filter]").forEach(function (n) {
      n.classList.toggle("active", n.getAttribute("data-filter") === filterVerdict);
    });
  }

  // ---- Advanced settings ----

  function setDraft(key, val) {
    draft[key] = val;
    dirty[key] = true;
    syncSaveBar();
  }

  function syncSaveBar() {
    var n = Object.keys(dirty).length, btn = byId("advanced-save");
    if (!btn) return;
    btn.disabled = !liveWritable || !n;
    byId("advanced-note").textContent = !liveWritable ? "Preview only. Changes here are not saved." : (n ? "You have unsaved changes." : "Everything is saved.");
  }

  function field(label, control, help, valueEl) {
    return el("div", { class: "field-row" }, [
      el("label", null, [el("span", { class: "field-label" }, [el("span", { text: label }), valueEl || null]), control]),
      help ? el("div", { class: "field-help", text: help }) : null
    ]);
  }
  function selectField(label, key, options, help) {
    var sel = el("select", { class: "select-input", "data-advanced": key, disabled: !supports(key), onchange: function () { setDraft(key, sel.value); } },
      options.map(function (o) { return el("option", { value: o[0], text: o[1] }); }));
    sel.value = draft[key];
    return field(label, sel, help);
  }
  function checkField(label, key) {
    var box = el("input", { type: "checkbox", "data-advanced": key, checked: draft[key] === true, disabled: !supports(key), onchange: function () { setDraft(key, box.checked); } });
    return el("label", { class: "check-row" }, [box, el("span", { text: label })]);
  }
  function rangeField(label, key, min, max, step, help) {
    var out = el("span", { class: "mono", text: String(draft[key]) });
    var input = el("input", { type: "range", class: "range-input", "data-advanced": key, min: min, max: max, step: step, disabled: !supports(key), oninput: function () {
      setDraft(key, Number(input.value));
      out.textContent = input.value;
    } });
    input.value = draft[key];
    return field(label, input, help, out);
  }
  function textField(label, key, help, options) {
    var isList = Array.isArray(draft[key]);
    var input = el("input", { type: "text", class: "text-input", "data-advanced": key, disabled: !supports(key), value: isList ? draft[key].join(", ") : (draft[key] || ""), oninput: function () {
      setDraft(key, isList ? input.value.split(",").map(function (s) { return s.trim(); }).filter(Boolean) : input.value.trim());
    } });
    var node = field(label, input, help);
    if (options && options.length) {
      input.setAttribute("list", "dl-" + key);
      node.appendChild(el("datalist", { id: "dl-" + key }, options.map(function (m) { return el("option", { value: m }); })));
    }
    return node;
  }
  function section(id, title, children) {
    var d = el("details", { class: "adv-section", "data-section": id, open: Boolean(openSections[id]), ontoggle: function () { openSections[id] = d.open; } }, [
      el("summary", { text: title }), el("div", { class: "adv-body" }, children)
    ]);
    return d;
  }

  function applyPosture(key) {
    var p = (ctrl.posture_presets || {})[key];
    if (!p) return;
    Object.keys(p).forEach(function (k) {
      if (k === "title" || k === "tagline") return;
      setDraft(k, k === "entity_policies" ? Object.assign({}, draft.entity_policies, p[k]) : p[k]);
    });
    setDraft("posture", key);
    renderAdvanced();
  }

  function policySection() {
    var policies = draft.entity_policies || {}, count = { strip: 0, mask: 0, allow: 0 };
    tunableLabels().forEach(function (lbl) { count[policies[lbl] || "mask"] += 1; });
    function pointer(key, title, text, target) {
      return el("div", { "data-advanced": key }, [
        el("h4", { text: title }), el("p", { class: "field-help", text: text }),
        el("button", { type: "button", class: "btn-quiet", text: "Open in Sandbox", onclick: function () { goTo(target); } })
      ]);
    }
    return section("policies", "What gets hidden", el("div", { class: "grid-2" }, [
      pointer("entity_policies", "What Gets Masked", count.strip + " removed, " + count.mask + " masked, " + count.allow + " allowed.", "masking-title"),
      pointer("custom_strip_terms", "Never-Send Words", plural((draft.custom_strip_terms || []).length, "word", "words") + " on your list.", "masking-title")
    ]));
  }

  function promptSection() {
    var count = el("span", { class: "mono", text: (draft.extra_system_prompt || "").length + " / 2000" });
    var area = el("textarea", { class: "textarea-input", maxlength: "2000", "data-advanced": "extra_system_prompt", value: draft.extra_system_prompt || "", oninput: function () {
      setDraft("extra_system_prompt", area.value);
      count.textContent = area.value.length + " / 2000";
    } });
    var snippets = [
      ["Keep health and legal here", "Never summarize personal health, medical, or legal disputes for cloud models; keep those details local."],
      ["Short, direct answers", "Keep replies concise, direct, and structured with clear next actions."],
      ["Never guess hidden values", "Preserve every <<...>> placeholder and [REDACTED] marker verbatim without guessing original values."]
    ];
    return section("prompt", "Extra instruction for your AI", [
      field("Instruction", area, "This can make privacy stricter. It can never switch off the leak check.", count),
      el("div", { class: "filters" }, snippets.map(function (s) {
        return el("button", { type: "button", class: "chip", text: "+ " + s[0], onclick: function () {
          setDraft("extra_system_prompt", ((draft.extra_system_prompt || "").trim() + "\n" + s[1]).trim());
          renderAdvanced();
        } });
      }))
    ]);
  }

  function modelSection() {
    var cat = ctrl.models_catalog || {}, health = ctrl.model_health || {};
    var groups = SERVICES.map(function (s) {
      var known = ((health[s.key] || {}).models || []).concat(cat[s.key + "_models"] || []);
      return el("div", null, [textField(s.name + " address", s.url), textField(s.name + " ID", s.model, "", known)]);
    });
    groups.push(textField("Daily summary model ID", "local_digest_model", "", cat.local_chat_models));
    groups.push(textField("Cloud model", "default_cloud_target", "Receives masked text only.", cat.cloud_targets));
    return section("models", "Local model addresses", [
      el("p", { class: "field-help", text: "Only addresses on this computer or your private Tailscale network are accepted." }),
      el("div", { class: "grid-2" }, groups)
    ]);
  }

  function simulatorSection() {
    var area = el("textarea", { class: "textarea-input", "aria-label": "Text to test", value: simText, oninput: function () { simText = area.value; } });
    var route = el("select", { class: "select-input", "aria-label": "Route", onchange: function () { simPreset = route.value; } }, [
      el("option", { value: "", text: "Use my route" }), el("option", { value: "local", text: "This computer only" }),
      el("option", { value: "safe-frontier", text: "Masked cloud" }), el("option", { value: "auto", text: "Automatic" })
    ]);
    route.value = simPreset;
    var r = lastSimResult, result = null;
    if (r) {
      var counts = [];
      Object.keys(r.permanently_removed_counts || {}).forEach(function (k) { counts.push(el("span", { class: "etag perm", text: words(k) + " " + r.permanently_removed_counts[k] })); });
      Object.keys(r.reversibly_masked_counts || {}).forEach(function (k) { counts.push(el("span", { class: "etag rev", text: words(k) + " " + r.reversibly_masked_counts[k] })); });
      if (r.clinical_guard_triggered) counts.push(el("span", { class: "etag local-data", text: "Health values protected" }));
      result = el("div", { class: "stack" }, [
        el("div", null, [statPair("Route", r.routed_tier || "-"), statPair("Sensitivity", r.detected_sensitivity || "-"), statPair("Would be sent", fmtBytes(r.outbound_bytes))]),
        el("div", { class: "tags" }, counts),
        el("div", { class: "grid-2" }, [
          el("div", null, [el("h4", { text: "What would leave this computer" }), el("div", { class: "pre-box", text: r.masked_outbound_preview || "Nothing" })]),
          el("div", null, [el("h4", { text: "What you would see" }), el("div", { class: "pre-box", text: r.restored_preview || "Nothing, the request was stopped" })])
        ])
      ]);
    }
    return section("simulator", "Privacy simulator", el("div", { class: "stack" }, [
      el("p", { class: "field-help", text: "Test any text with your current choices, including unsaved ones. Nothing is sent to the cloud." }),
      el("div", { class: "filters" }, Object.keys(SIM_SAMPLES).map(function (name) {
        return el("button", { type: "button", class: "chip", text: name, onclick: function () { simText = area.value = SIM_SAMPLES[name]; } });
      })),
      area,
      el("div", { class: "inline-form" }, [route, el("button", { type: "button", class: "btn-primary", disabled: !liveWritable, text: "Test this text", onclick: function () {
        request(controlApiBase + "/sandbox", { text: simText, preset: simPreset || null, draft_settings: draft }).then(function (data) {
          lastSimResult = data;
          renderAdvanced();
        }).catch(showError);
      } })]),
      result
    ]));
  }

  function runAb(body) {
    return request(controlApiBase + "/ab-test", body).then(function (data) {
      lastAbResult = data;
      renderAdvanced();
    }).catch(showError);
  }

  function abChart(a, b) {
    var svg = svgEl("svg", { viewBox: "0 0 540 150", class: "chart", role: "img", "aria-label": "Comparison of current and candidate settings" });
    [["Privacy / 10", "privacy_score", 10], ["Usefulness / 10", "utility_score", 10], ["Secrets stopped %", "hard_secrets_blocked_pct", 100], ["Strict kept here %", "strict_kept_local_pct", 100]].forEach(function (m, i) {
      var y = 10 + i * 35;
      svg.appendChild(svgEl("text", { x: 126, y: y + 14, "text-anchor": "end" }, m[0]));
      [[a, "c-cloud", 0], [b, "c-local", 12]].forEach(function (s) {
        var v = Number(s[0][m[1]] || 0);
        svg.appendChild(svgEl("rect", { x: 136, y: y + s[2], width: 350, height: 9, rx: 3, class: "c-track" }));
        svg.appendChild(svgEl("rect", { x: 136, y: y + s[2], width: Math.max(2, Math.max(0, v) / m[2] * 350), height: 9, rx: 3, class: s[1] }));
        svg.appendChild(svgEl("text", { x: 492, y: y + s[2] + 8 }, String(v)));
      });
    });
    return svg;
  }

  function abSection() {
    var sel = el("select", { class: "select-input", "aria-label": "Compare with", onchange: function () { abChoice = sel.value; } }, [
      ["strict", "Strict"], ["lockdown", "Lockdown"], ["balanced", "Balanced"], ["fast", "Fast"], ["surrogate", "Realistic fake names"], ["draft", "My unsaved changes"]
    ].map(function (o) { return el("option", { value: o[0], text: o[1] }); }));
    sel.value = abChoice;
    var ab = lastAbResult, result = null;
    if (ab && ab.a && ab.b) {
      var d = ab.delta || {};
      result = el("div", { class: "stack" }, [
        el("p", null, [el("strong", { text: ab.verdict || "" })]),
        el("div", { class: "legend" }, [el("span", null, [el("i", { class: "swatch c-cloud" }), ab.label_a || "Current"]), el("span", null, [el("i", { class: "swatch c-local" }), ab.label_b || "Candidate"])]),
        el("div", { class: "grid-2" }, [abChart(ab.a, ab.b), el("div", null, [
          statPair("Privacy change", String(d.privacy_score || 0)), statPair("Usefulness change", String(d.utility_score || 0)),
          statPair("Personal details exposed", (d.direct_pii_leak_pct || 0) + "%"), statPair("Average text sent", (d.avg_outbound_bytes || 0) + " B"),
          statPair("Items protected", ab.a.items_protected + " \u2192 " + ab.b.items_protected), statPair("Examples changed", (d.changed_scenarios || 0) + " of " + (ab.a.scenarios_run || 12))
        ])]),
        el("div", { class: "table-wrap" }, el("table", { class: "log" }, [
          el("thead", null, el("tr", null, ["Example", "Current route", "Candidate route", "Current privacy / use", "Candidate privacy / use"].map(function (t) { return el("th", { text: t }); }))),
          el("tbody", null, (ab.diffs || []).map(function (row) {
            return el("tr", null, [el("td", { text: row.title }), el("td", { text: row.a.tier + ", " + fmtBytes(row.a.outbound_bytes) }), el("td", { text: row.b.tier + ", " + fmtBytes(row.b.outbound_bytes) }),
              el("td", { text: row.a.privacy_score + " / " + row.a.utility_score }), el("td", { text: row.b.privacy_score + " / " + row.b.utility_score })]);
          }))
        ]))
      ]);
    }
    return section("ab", "A/B lab", el("div", { class: "stack" }, [
      el("p", { class: "field-help", text: "Compare your settings with another set on 12 made-up examples. Runs on this computer." }),
      el("div", { class: "inline-form" }, [sel, el("button", { type: "button", class: "btn-primary", disabled: !liveWritable, text: "Compare", onclick: function () {
        if (abChoice === "draft") runAb({ candidate_settings: draft, label_b: "Unsaved changes (B)" });
        else if (abChoice === "surrogate") runAb({ candidate_patch: { airlock_mode: "plausible_surrogate" }, label_b: "Realistic fake names (B)" });
        else runAb({ candidate_posture: abChoice, label_b: sel.options[sel.selectedIndex].text + " (B)" });
      } })]),
      result
    ]));
  }

  function renderAdvanced() {
    var postures = ctrl.posture_presets || {};
    var saveBar = el("div", { class: "save-bar" }, [
      el("span", { id: "advanced-note", class: "small muted", role: "status" }),
      el("div", { class: "filters" }, [
        el("button", { type: "button", class: "btn", disabled: !liveWritable || !(ctrl.history_count > 0), text: "Undo last save", onclick: undoLast }),
        el("button", { type: "button", class: "btn", disabled: !liveWritable, text: "Reset to safe defaults", onclick: function () {
          request(controlApiBase + "/config/reset", {}).then(function (data) {
            resetDraft();
            applyState(data);
            showToast("Safe defaults are back", false, undoLast);
          }).catch(showError);
        } }),
        el("button", { type: "button", class: "btn-primary", id: "advanced-save", text: "Save advanced settings", onclick: function () {
          var patch = {};
          Object.keys(dirty).forEach(function (k) { patch[k] = draft[k]; });
          request(SETTINGS_URL, patch).then(function (data) {
            resetDraft();
            applyState(data);
            showToast("Saved", false, undoLast);
          }).catch(function (err) { showToast("Not saved. " + err.message, true); });
        } })
      ])
    ]);
    fill(byId("advanced-root"), [
      section("posture", "Protection level and routing", [
        el("div", { class: "field-row" }, [
          el("div", { class: "field-label", text: "Protection level" }),
          el("div", { class: "seg", role: "group", "aria-label": "Protection level", "data-advanced": "posture" }, ["lockdown", "strict", "balanced", "fast"].filter(function (k) { return postures[k]; }).map(function (k) {
            return el("button", { type: "button", "aria-pressed": String(draft.posture === k), title: postures[k].tagline, text: k.charAt(0).toUpperCase() + k.slice(1), onclick: function () { applyPosture(k); } });
          })),
          el("div", { class: "field-help", text: (postures[draft.posture] || {}).tagline || "" })
        ]),
        el("div", { class: "grid-2" }, [
          selectField("Where questions go", "default_preset", [["local", "This computer only"], ["safe-frontier", "Masked cloud"], ["auto", "Automatic, by sensitivity"]]),
          selectField("Style of stand-ins", "airlock_mode", [["typed_token", "Labels, such as <<PERSON_1>>"], ["plausible_surrogate", "Realistic fake names"]])
        ]),
        checkField("Show me what leaves before it is sent to the cloud", "require_confirmation_gate"),
        checkField("Shift dates (never for medical results)", "enable_date_perturbation"),
        checkField("Scale amounts (never for doses or lab values)", "enable_numeric_perturbation")
      ]),
      policySection(),
      section("limits", "Detection limits", el("div", { class: "grid-2" }, [
        rangeField("Strict note cutoff", "strict_chunk_prune_threshold", 0, 0.5, 0.01, "Higher leaves out more loosely related strict notes."),
        rangeField("Search noise floor", "reranker_noise_floor", 0, 0.2, 0.001, "Higher keeps only closer matches."),
        rangeField("Warn after this many personal clues", "qi_warning_threshold", 1, 10, 1, "Small clues together can identify a person."),
        rangeField("Stop after this many personal clues", "qi_block_threshold", 2, 12, 1, "Must be higher than the warning number.")
      ])),
      promptSection(),
      section("workspace", "Sandbox, search and browser details", el("div", { class: "grid-2" }, [
        el("div", null, [
          selectField("Masked project copies", "mirror_mode", [["persistent", "One copy for each project"], ["ephemeral", "New copy for each question"]]),
          rangeField("Most steps for each task", "sandbox_max_turns", 2, 16, 1),
          rangeField("Time limit (seconds)", "sandbox_max_wall_seconds", 30, 900, 30, "Stops long exploration early so your AI wraps up cleanly (up to 15 min)."),
          checkField("Ask before the sandbox starts to explore", "sandbox_preflight_approval"),
          checkField("Allow read-only cross-model subagents", "sandbox_allow_subagents"),
          rangeField("Maximum parallel subagents", "sandbox_subagent_max_parallel", 1, 3, 1, "Caps concurrent read-only depth-1 subagents per call (1 to 3).")
        ]),
        el("div", null, [
          selectField("Search service", "web_search_backend", [["duckduckgo", "DuckDuckGo"], ["searxng", "Your own SearXNG"], ["brave", "Brave Search"]]),
          textField("SearXNG address", "searxng_url"),
          selectField("Visual pages, such as Google Docs and Miro", "browser_canvas_handoff_mode", [["ask_cloud_handoff", "Ask before cloud help"], ["local_only", "This computer only"], ["allow_frontier", "Allow cloud help"]]),
          textField("Only allow these websites", "browser_allowed_domains", "Separate with commas. Leave empty to allow all public websites.")
        ])
      ])),
      modelSection(), simulatorSection(), abSection(),
      section("floor", "Protections that are always on", (ctrl.locked_invariants || []).map(function (inv) {
        return el("div", { class: "field-row" }, [el("strong", { text: inv.label }), el("div", { class: "field-help", text: inv.detail })]);
      })),
      saveBar
    ], true);
    syncSaveBar();
  }

  function openAdvanced(sectionId) {
    if (sectionId) openSections[sectionId] = true;
    var d = byId("advanced-drawer");
    d.open = true;
    renderAdvanced();
    d.scrollIntoView({ block: "start" });
    d.querySelector("summary").focus({ preventScroll: true });
  }

  // ---- Page ----

  function syncControls() {
    syncers.forEach(function (fn) { fn(); });
    renderStatus();
  }

  function renderAll(isPoll) {
    var a = state.analytics || {};
    syncControls();
    renderFeed();
    renderHealth();
    renderMirrors();
    renderPending();
    renderFolders();
    renderQuality();
    renderRecommendations();
    renderBreakdowns();
    renderTimeline(a.daily_series);
    renderEntityBars();
    renderLog();
    // A background refresh must not rebuild a form that is open.
    if (!isPoll || !byId("advanced-drawer").open) renderAdvanced();
    byId("generated-at").textContent = a.generated_at ? "Updated " + friendlyTime(a.generated_at) : "";
  }

  function switchTab(id, focus) {
    document.querySelectorAll(".tab-btn[data-tab]").forEach(function (btn) {
      var on = btn.getAttribute("data-tab") === id;
      btn.setAttribute("aria-selected", String(on));
      btn.tabIndex = on ? 0 : -1;
      if (on && focus) btn.focus();
    });
    document.querySelectorAll(".tab-panel[data-panel]").forEach(function (p) { p.hidden = p.getAttribute("data-panel") !== id; });
  }

  function goTo(id) {
    switchTab("sandbox");
    byId(id).scrollIntoView({ block: "start" });
    byId(id).focus({ preventScroll: true });
  }

  function refreshLive() {
    return request(controlApiBase ? STATE_URL : state.live_api_path + "?limit=500").then(function (data) { applyState(data, true); });
  }

  var tabs = [].slice.call(document.querySelectorAll(".tab-btn[data-tab]"));
  tabs.forEach(function (btn, i) {
    btn.addEventListener("click", function () { switchTab(btn.getAttribute("data-tab")); });
    btn.addEventListener("keydown", function (e) {
      var move = e.key === "ArrowRight" ? 1 : (e.key === "ArrowLeft" ? -1 : 0);
      if (!move) return;
      e.preventDefault();
      switchTab(tabs[(i + move + tabs.length) % tabs.length].getAttribute("data-tab"), true);
    });
  });
  document.querySelectorAll(".chip[data-filter]").forEach(function (chip) {
    chip.addEventListener("click", function () { filterVerdict = chip.getAttribute("data-filter"); syncFilterChips(); renderLog(); });
  });
  byId("search-input").addEventListener("input", function (e) { filterSearch = e.target.value.trim(); renderLog(); });
  byId("clear-filters").addEventListener("click", function () {
    filterVerdict = "all"; filterEntity = ""; filterSearch = "";
    byId("search-input").value = "";
    syncFilterChips(); renderEntityBars(); renderLog();
  });
  byId("blur-btn").addEventListener("click", function () {
    blurred = !blurred;
    writePref("privacy-shield-blur", blurred ? "1" : "0");
    renderFeed();
  });
  byId("clear-shield-btn").addEventListener("click", clearShieldLog);
  byId("advanced-btn").addEventListener("click", function () { openAdvanced(); });
  byId("probe-btn").disabled = !controlApiBase;
  byId("probe-btn").addEventListener("click", function () { probeModels(false); });

  var refreshBtn = byId("refresh-btn");
  if (refreshBtn) {
    refreshBtn.addEventListener("click", function () {
      loadLists();
      refreshLive().then(function () { showToast("Up to date", false); }).catch(showError);
    });
    setInterval(function () {
      if (document.hidden || pendingSaves) return;
      loadLists();
      refreshLive().catch(function () { /* the next refresh tries again */ });
    }, 15000);
  }

  buildPresets();
  buildSettingCards("connector-cards", CONNECTOR_CARDS);
  buildBrain();
  buildSettingCards("review-cards", REVIEW_CARDS);
  buildSettingCards("folder-cards", FOLDER_CARDS);
  buildSettingCards("sandbox-cards", SANDBOX_CARDS);
  buildFolderForm();
  buildStrictAllowlist();
  buildMasking();
  buildNoteModal();
  byId("pending-refresh").addEventListener("click", function () {
    loadList("proposals").then(function () {
      if (live.proposals.state === "ready") showToast(plural(live.proposals.items.length, "pending edit", "pending edits"), false);
    });
  });
  syncFilterChips();
  switchTab("home");
  renderAll();
  loadLists();
  if (liveWritable && !(ctrl.model_health || {}).checked_at) probeModels(true);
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
                "title": f"{int(kpis.get('hard_blocked_requests') or 0)} risky request(s) were stopped",
                "detail": "Look at the stopped requests in the Ops log. Add project or client names that return often to your words to always remove.",
                "impact": "Fewer interruptions, with the same protection.",
                "action_label": None,
                "patch": None,
            }
        )
    recs.append(
        {
            "id": "open_live_control_center",
            "severity": "info",
            "category": "setup",
            "title": "Open the dashboard on your own gateway to save changes",
            "detail": "Start the local gateway and open /dashboard. There you can save settings, check local models and test text.",
            "impact": "All controls work, and everything stays on your computer.",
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
            "mirror_auto_onboard_projects": True,
            "mirror_strict_allowlist": [],
            "strict_file_policy": "auto_local",
            "reconciler_review_mode": "auto",
            "sandbox_prefer_deterministic_tables": True,
            "sandbox_allow_exec": True,
            "sandbox_allow_subagents": True,
            "sandbox_subagent_max_parallel": 3,
            "sandbox_edit_approval": "ask",
            "sandbox_git_mode": "ask",
            "sandbox_action_approval": "auto_safe",
            "sandbox_harness_mode": "portable",
            "comms_personal_mode": "on_demand",
            "browser_interaction_mode": "read_only",
            "desktop_control_mode": "off",
            "sandbox_allow_edits": True,
            "sandbox_preflight_approval": False,
            "sandbox_max_turns": 8,
            "sandbox_max_wall_seconds": 900,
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
                    "leaves_machine": "Hard-stripped task context (zero secrets/IBANs/IDs/paths; zero STRICT notes by default — STRICT routing requires explicit strict_file_policy='route_zdr' opt-in) sent to Zero-Data-Retention open-weight inference.",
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
                {"surface": "STRICT Personal / Health Notes", "local": "7.0/10 · 0 B · $0", "openweight_zdr": "Blocked by default (explicit opt-in: route_zdr)", "masked_frontier": "Auto-routed -> Local 0 B", "winner": "local_only", "winner_label": "Option 1 · Local 0 B", "guidance": "By default STRICT records stay on-device (auto_local) or blocked (block_and_notify); routing STRICT notes to a ZDR API requires explicit opt-in via strict_file_policy='route_zdr' with ZDR enabled."},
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
        "strict_excluded_files": [],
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
    title: str = DEFAULT_DASHBOARD_TITLE,
    subtitle: str = DEFAULT_DASHBOARD_SUBTITLE,
    live_api_path: str | None = None,
    control_api_base: str | None = None,
    control_token: str | None = None,
    control_state: Mapping[str, Any] | None = None,
    is_demo: bool = False,
    max_events: int = MAX_DASHBOARD_EVENTS,
    shield_events: Sequence[Mapping[str, Any]] | None = None,
    analytics: Mapping[str, Any] | None = None,
) -> str:
    """Render the self-contained, CSP-hardened Control Center (Home, Connectors, Sandbox, Ops).

    `shield_events` (or `control_state["shield_events"]`) holds real before/after values, so it is
    embedded only in the live page. Snapshots get counts, and demos get synthetic examples.
    """
    eff_analytics = (
        dict(analytics)
        if isinstance(analytics, Mapping)
        else compute_dashboard_analytics(entries, max_events=max_events)
    )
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
        else _default_preview_control_state(eff_analytics)
    )
    state_shield_events = eff_control_state.pop("shield_events", None)
    if not safe_ctrl_token:
        # Offline snapshots and shareable previews must never retain custom_strip_terms,
        # embedded auth/control tokens, or raw shield_events originals.
        eff_control_state = _sanitize_exported_control_state(eff_control_state)
    if is_demo:
        shown_shield_events = build_synthetic_shield_events()
        eff_control_state["strict_excluded_files"] = list(SYNTHETIC_DEMO_STRICT_EXCLUDED_FILES)
        eff_control_state.setdefault(
            "model_health",
            {
                key: {"status": "online", "latency_ms": latency}
                for key, latency in (
                    ("local_chat", 38), ("local_embed", 9), ("local_rerank", 12), ("local_vision", 41)
                )
            },
        )
        eff_control_state.setdefault(
            "shadow_ab_summary",
            {
                "total_runs": 24,
                "mean_vault_recall_pct": 92,
                "mean_completeness": 8.4,
                "mean_accuracy": 8.7,
                "unrestored_placeholder_runs": 0,
            },
        )
    elif safe_ctrl_token:
        shown_shield_events = _normalize_shield_events(
            shield_events if shield_events is not None else state_shield_events
        )
    else:
        shown_shield_events = None

    payload = {
        "analytics": eff_analytics,
        "live_api_path": safe_live_path,
        "control_api_base": safe_ctrl_base,
        "control_token": safe_ctrl_token,
        "control_state": eff_control_state,
        "shield_events": shown_shield_events,
        "is_demo": bool(is_demo),
    }
    csp = dashboard_csp_header()
    safe_title = html.escape(title, quote=True)
    safe_sub = html.escape(subtitle, quote=True)
    data_json = _escape_json_for_script_tag(payload)

    if is_demo:
        mode_pill = '<span class="pill demo"><span class="dot"></span>Synthetic Demo Data</span>'
    elif safe_live_path:
        mode_pill = '<span class="pill live"><span class="dot"></span>Protection is on</span>'
    else:
        mode_pill = '<span class="pill"><span class="dot"></span>Saved copy</span>'
    # The live gateway serves the wizard at /setup. The published demo sits next to it as a file.
    setup_href = "/setup" if safe_live_path or safe_ctrl_base else ("architecture-guide.html" if is_demo else "")
    setup_link = f'<a id="setup-link" class="btn" href="{setup_href}">Setup Wizard</a>' if setup_href else ""
    refresh_button = '<button id="refresh-btn" class="btn" type="button">Refresh</button>' if safe_live_path else ""
    preview_note = (
        ""
        if safe_ctrl_token
        else (
            '<p class="banner-note">This is a preview with example settings. You can try every control, '
            "but nothing is saved. Open the dashboard on your own gateway to make real changes.</p>"
        )
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{html.escape(csp, quote=True)}">
<title>{safe_title}</title>
<link rel="icon" href="data:,">
<style>{_DASHBOARD_CSS}</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="brand">
      <div class="shield-icon" aria-hidden="true">
        <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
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
      {setup_link}
      {refresh_button}
      <button id="advanced-btn" class="btn" type="button">Advanced</button>
    </div>
  </header>

  <nav class="tab-nav" role="tablist" aria-label="Privacy Shield sections">
    <button class="tab-btn" id="tab-home" role="tab" aria-controls="panel-home" aria-selected="true" data-tab="home" type="button">Home</button>
    <button class="tab-btn" id="tab-connectors" role="tab" aria-controls="panel-connectors" aria-selected="false" data-tab="connectors" type="button">Connectors</button>
    <button class="tab-btn" id="tab-sandbox" role="tab" aria-controls="panel-sandbox" aria-selected="false" data-tab="sandbox" type="button">Sandbox<span id="tab-pending" class="tab-count" hidden></span></button>
    <button class="tab-btn" id="tab-ops" role="tab" aria-controls="panel-ops" aria-selected="false" data-tab="ops" type="button">Ops</button>
  </nav>

  {preview_note}

  <main>
  <div class="tab-panel" id="panel-home" role="tabpanel" aria-labelledby="tab-home" data-panel="home">
    <div class="panel-head">
      <h2>How private should your AI be?</h2>
      <p>Choose one. You can change it at any time. <span id="custom-mix" hidden>You now use your own mix of settings.</span></p>
    </div>
    <div id="preset-root" class="preset-grid"></div>
    <div id="status-strip" class="status-strip" role="group" aria-label="Live status"></div>
    <div id="pending-summary" class="pending-card" role="group" aria-label="Pending edits"></div>

    <section aria-labelledby="feed-title">
      <div class="section-head">
        <div>
          <h2 id="feed-title">What Privacy Shield Hid</h2>
          <p id="feed-note" class="small muted"></p>
        </div>
        <div class="section-tools">
          <button id="blur-btn" class="btn" type="button" aria-pressed="false"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true" style="vertical-align:-3px"><path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"></path><circle cx="12" cy="12" r="3"></circle></svg> <span id="blur-label">Blur sensitive values</span></button>
          <button id="clear-shield-btn" class="btn" type="button">Clear local log</button>
        </div>
      </div>
      <div id="shield-feed" class="feed"></div>
    </section>
  </div>

  <div class="tab-panel" id="panel-connectors" role="tabpanel" aria-labelledby="tab-connectors" data-panel="connectors" hidden>
    <div class="panel-head">
      <h2>Messages, Calendar, Web &amp; Apps</h2>
      <p>Choose what your AI may look at outside your files. Each change is saved at once.</p>
    </div>
    <div id="connector-cards" class="setting-list"></div>
  </div>

  <div class="tab-panel" id="panel-sandbox" role="tabpanel" aria-labelledby="tab-sandbox" data-panel="sandbox" hidden>
    <div class="panel-head">
      <h2>Notes, Code, Spreadsheets &amp; AI Brain</h2>
      <p>Choose which AI thinks for you, and what it may do with your files.</p>
    </div>
    <nav class="jump-nav" aria-label="In this section">
      <a class="chip" href="#pending-title">Pending edits</a>
      <a class="chip" href="#folders-title">Folders &amp; STRICT notes</a>
      <a class="chip" href="#masking-title">Masking</a>
      <a class="chip" href="#work-title">AI brain &amp; work rules</a>
    </nav>

    <section class="block" aria-labelledby="pending-title">
      <div class="section-head">
        <div>
          <h3 id="pending-title" tabindex="-1">Pending Edits (Local Reconciler)</h3>
          <p class="small muted">Edits your AI made in a masked copy. Your real files change only when you apply them.</p>
        </div>
        <button id="pending-refresh" class="btn" type="button">Refresh</button>
      </div>
      <div id="pending-root" class="feed"></div>
      <div id="review-cards" class="setting-list"></div>
    </section>

    <section class="block" aria-labelledby="folders-title">
      <div class="section-head">
        <div>
          <h3 id="folders-title" tabindex="-1">Folders &amp; STRICT Notes</h3>
          <p class="small muted">Your AI works in a masked copy of each folder, never in the original.</p>
        </div>
      </div>
      <div id="folders-root" class="feed"></div>
      <div id="folder-form-root"></div>
      <div id="strict-allowlist-root" class="setting-list"></div>
      <div id="folder-cards" class="setting-list"></div>
    </section>

    <section class="block" aria-labelledby="masking-title">
      <div class="section-head">
        <div>
          <h3 id="masking-title" tabindex="-1">Masking</h3>
          <p class="small muted">What the cloud AI sees in place of your private details.</p>
        </div>
      </div>
      <div id="masking-root" class="setting-list"></div>
    </section>

    <section class="block" aria-labelledby="work-title">
      <div class="section-head"><h3 id="work-title" tabindex="-1">AI Brain &amp; Work Rules</h3></div>
      <div class="setting-list">
        <section class="brain-block" aria-label="AI Brain Mode">
          <h3>AI Brain Mode</h3>
          <p class="setting-desc">Where your questions are answered.</p>
          <div id="brain-grid" class="brain-grid"></div>
          <div id="zdr-panel" class="zdr-panel" hidden></div>
        </section>
        <div id="sandbox-cards" class="setting-list"></div>
      </div>
    </section>
  </div>

  <div class="tab-panel stack" id="panel-ops" role="tabpanel" aria-labelledby="tab-ops" data-panel="ops" hidden>
    <div class="panel-head">
      <h2>Health &amp; activity</h2>
      <p>Background work, quality and the full log. You do not need this page for daily use.</p>
    </div>
    <section>
      <div class="section-head">
        <h3>Local models</h3>
        <div class="section-tools"><span id="health-time" class="small muted"></span><button id="probe-btn" class="btn" type="button">Check now</button></div>
      </div>
      <div id="health-grid" class="grid-4"></div>
    </section>
    <div class="grid-2">
      <section class="card"><div class="card-head"><h3 class="card-title">Masked project copies</h3></div><div id="mirror-box"></div></section>
      <section class="card"><div class="card-head"><h3 class="card-title">Suggestions</h3></div><div id="recs-root"></div></section>
    </div>
    <section class="card">
      <div class="card-head"><h3 class="card-title">Answer quality</h3><span class="card-hint">Masked answers compared with direct answers</span></div>
      <div id="quality-box"></div>
      <details id="bench-details" class="adv-section" style="margin-top:14px">
        <summary>Compare the three AI brains by task</summary>
        <div class="table-wrap"><table class="log">
          <thead><tr><th>Task</th><th>100% Local</th><th>Private cloud</th><th>Masked Frontier</th><th>Best choice</th></tr></thead>
          <tbody id="bench-body"></tbody>
        </table></div>
      </details>
    </section>
    <section>
      <div class="section-head"><h3>Privacy log summary</h3><span id="generated-at" class="small muted"></span></div>
      <div id="kpi-grid" class="grid-4"></div>
    </section>
    <div class="grid-2">
      <section class="card">
        <div class="card-head"><h3 class="card-title">Requests by day</h3></div>
        <div class="legend">
          <span><i class="swatch c-local"></i>Stayed here</span>
          <span><i class="swatch c-schema"></i>Table layout only</span>
          <span><i class="swatch c-cloud"></i>Sent masked</span>
          <span><i class="swatch c-blocked"></i>Stopped</span>
          <span><i class="swatch c-error"></i>Error</span>
        </div>
        <div id="timeline-box"></div>
      </section>
      <section class="card"><div class="card-head"><h3 class="card-title">What was hidden</h3><span class="card-hint">Select a type to filter the log</span></div><div id="entity-bars"></div></section>
      <section class="card"><div class="card-head"><h3 class="card-title">Why requests were stopped</h3></div><div id="block-reasons"></div></section>
      <section class="card"><div class="card-head"><h3 class="card-title">Where requests went</h3></div><div id="tier-breakdown"></div></section>
    </div>
    <section class="card">
      <div class="card-head"><h3 class="card-title">All requests</h3><span id="log-count" class="card-hint"></span></div>
      <div class="toolbar">
        <div class="filters">
          <button class="chip" data-filter="all" type="button">All</button>
          <button class="chip" data-filter="blocked" type="button">Stopped</button>
          <button class="chip" data-filter="kept_local" type="button">Stayed here</button>
          <button class="chip" data-filter="perm_stripped" type="button">Removed for good</button>
          <button class="chip" data-filter="airlock_cloud" type="button">Sent masked</button>
          <button class="chip" data-filter="schema_sql" type="button">Table layout only</button>
          <button class="chip" data-filter="strict" type="button">Strict</button>
        </div>
        <div class="inline-form">
          <input id="search-input" class="text-input" type="search" aria-label="Search the log" placeholder="Search the log">
          <button id="clear-filters" class="btn" type="button">Clear filters</button>
        </div>
      </div>
      <div class="table-wrap">
        <table class="log">
          <thead><tr><th>Time (UTC)</th><th>Result</th><th>Hidden</th><th>Sent</th><th>What left this computer</th></tr></thead>
          <tbody id="log-body"></tbody>
        </table>
      </div>
    </section>
  </div>
  </main>

  <details id="advanced-drawer" class="advanced">
    <summary>Advanced Settings<span>Fine control for experts. The standard choices are safe for most people.</span></summary>
    <div id="advanced-root"></div>
  </details>

  <footer class="foot">
    <span>AI Privacy Kit ({DASHBOARD_SCHEMA_VERSION})</span>
    <span>This page loads nothing from the internet.</span>
  </footer>
</div>
<dialog id="note-modal" class="note-modal" aria-labelledby="note-title">
  <div class="note-head">
    <div>
      <h2 id="note-title"></h2>
      <p id="note-state" class="small muted"></p>
    </div>
    <button id="note-close" class="btn" type="button">Close</button>
  </div>
  <div id="note-body" class="note-body" tabindex="0" role="region" aria-label="Note text"></div>
</dialog>
<div id="control-toast" role="status" aria-live="polite"></div>

<script id="dashboard-data" type="application/json">{data_json}</script>
<script>{_DASHBOARD_JS}</script>
</body>
</html>
"""


def export_dashboard_html(
    entries: Sequence[Mapping[str, Any]],
    out_path: Path | str,
    *,
    title: str = DEFAULT_DASHBOARD_TITLE,
    subtitle: str = DEFAULT_DASHBOARD_SUBTITLE,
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
    # Exported HTML snapshots can be shared, so NEVER embed auth/control tokens,
    # custom_strip_terms, extra_system_prompt, or raw shield_events originals.
    sanitized_state = (
        _sanitize_exported_control_state(control_state)
        if isinstance(control_state, Mapping)
        else None
    )
    html_text = render_dashboard_html(
        entries,
        title=title,
        subtitle=subtitle,
        live_api_path=live_api_path,
        control_api_base=control_api_base,
        control_token=None,
        control_state=sanitized_state,
        is_demo=is_demo,
        max_events=max_events,
        shield_events=None,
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
    "build_synthetic_shield_events",
    "compute_dashboard_analytics",
    "dashboard_csp_header",
    "export_dashboard_html",
    "load_ledger_dashboard_entries",
    "render_dashboard_html",
]
